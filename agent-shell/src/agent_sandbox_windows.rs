//! The Windows backend of the agent sandbox (L2-WP11b), per ADR-2026-11-28
//! (`agent-shell/spikes/windows-sandbox`): an AppContainer plus a Job Object around the whole agent
//! process, at parity with the Seatbelt and bubblewrap backends in [`crate::agent_sandbox`].
//!
//! What [`spawn_agent`] gives the agent:
//!
//! - **Its own AppContainer** ([`Container`]): a new profile per session with **no capabilities**,
//!   so no `internetClient`, `internetClientServer` or `privateNetworkClientServer`: no direct
//!   network at all (public addresses are refused, loopback is dropped). The container SID is
//!   granted read, write and delete (never `WRITE_DAC`, `WRITE_OWNER` or delete-child) on the
//!   worktree, the scratch HOME and the harness state folders, and read and execute on the read
//!   roots. An AppContainer token passes an access check only through an ACE naming its SID,
//!   `ALL APPLICATION PACKAGES` or a capability it holds, so the member's profile and other folders
//!   are out of reach unless their ACL grants all packages.
//! - **Protected objects** are cut off from those grants, not denied: a deny ACE naming the
//!   container SID does not stop it (measured on the hosted runners: the container's access check
//!   only adds up ACEs naming its SID). Each one gets, for the session, a protected DACL holding
//!   its current ACEs (inherited ones made explicit, same order) less every ACE naming this
//!   container or all application packages ([`Container::isolate`]); its original ACEs and
//!   inheritance are put back at the end. That covers the deny roots inside a granted root, the
//!   worktree's `.git` (pointer file or folder: readable, never writable, deletable or renamable),
//!   and the `.env*` files at the top of the worktree at launch (neither readable nor writable,
//!   except `.env.example` and `.env.sample`: the Linux backend's coverage). For a git worktree
//!   ([`AgentSandboxSpec::git`]) the shared git folder is granted read only, the admin folder
//!   read and write, and its `commondir`, `gitdir`, `config.worktree`, `locked`, `HEAD`, index and
//!   `info` folder are cut off read only (a missing `config.worktree` gets an empty read-only
//!   stand-in for the session); hooks folders at launch in the other writable folders are read
//!   only. The same set the bubblewrap backend makes read only.
//! - **A Job Object** with `KILL_ON_JOB_CLOSE`, no breakaway, `DIE_ON_UNHANDLED_EXCEPTION`, a bound
//!   on live processes ([`WindowsLimits`]), an optional bound on committed memory, and the UI
//!   restrictions (no clipboard, no other processes' window handles, no system settings, no
//!   desktop switch, no logoff). The process is created suspended, checked, put in the job, then
//!   resumed, so nothing it starts escapes the job. Dropping the [`WindowsAgent`] ends the job.
//! - **A fail-closed launch**: before it is resumed, the child must hold an AppContainer token whose
//!   SID is this session's (a dropped attribute list otherwise runs it with the caller's full
//!   token, ADR finding 1); anything else is killed before it runs.
//! - **Real standard handles** (pipes handed over through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and
//!   no other handle), since a capability-less container cannot open `NUL` (ADR finding 3).
//! - **An allowlisted environment** ([`CONTAINER_ENV`] plus the scratch folders plus the caller's
//!   variables): nothing else of the parent's environment crosses.
//! - **No git and no null device inside, refused visibly** (lead decision (c) for 0.6.0, see
//!   [`crate::windows_refusal`]): a capability-less container cannot open `NUL`, so git (which
//!   opens it at every start) and tools that discard output through it cannot run inside. On
//!   Windows git runs in Core only. An agent program that is git is refused before launch with
//!   [`NEEDS_GIT_OR_NULL_DEVICE`]; with [`WindowsLimits::refusal_shim`] a tool inside that starts
//!   git by name gets the same message from a stand-in first on its `PATH`; and
//!   [`AgentOutput::refusal`] recognises a null-device failure in a finished agent's output.
//!
//! When the agent ends, its grants are removed, every isolated object's DACL is put back and the
//! profile is deleted. Windows also gives the container a private profile folder of its own
//! (its `TEMP` may point there); it is deleted with the profile.
//!
//! Known limit (measured): a capability-less AppContainer cannot open the null device (`NUL`),
//! so a program that opens it fails inside the sandbox. Git does so at every start, so git does
//! not run inside it. Decided for 0.6.0: on Windows git runs in Core only, and a sandboxed tool
//! that needs git or the null device is refused with a clear message (L2-WP11b part 1d).
//!
//! Network: none by default. With [`AgentSandboxSpec::egress_port`] and
//! [`AgentSandboxSpec::egress_bridge`] (the session's `\\.\pipe\` name from `agent-egress`
//! PipeBridge, and the `citrate-egress-forward` program), the agent runs as the forwarder's child;
//! the forwarder listens on 127.0.0.1:<port> inside the container (loopback between processes of
//! one container works, measured) and sends every connection down the pipe to the session relay,
//! the same `EgressProxy` and compiled allowlist as on macOS and Linux. A port without a bridge is
//! refused. The forwarder runs from a per-session copy in the scratch HOME, so an installed
//! forwarder's permissions are never changed (a standard member cannot change them under
//! Program Files).
//!
//! The per-command Windows runner still refuses execution.

use crate::agent_sandbox::{AgentSandboxSpec, ADMIN_INFO, ADMIN_PROTECTED};
use crate::sandbox::{SandboxSummary, SCRATCH_LABEL};
use crate::windows_refusal::{
    is_git_program, refusal_for, GIT_STAND_IN_NAME, NEEDS_GIT_OR_NULL_DEVICE,
};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, ERROR_INSUFFICIENT_BUFFER, HANDLE, HANDLE_FLAG_INHERIT,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW,
    SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AddAce, EqualSid, FreeSid, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorControl, GetTokenInformation, InitializeAcl, TokenAppContainerSid,
    TokenIsAppContainer, TokenOwner, TokenUser, ACE_HEADER, ACL, ACL_REVISION,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, INHERITED_ACE, NO_INHERITANCE,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SE_DACL_PROTECTED,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    STARTUPINFOW,
};

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
const HRESULT_ALREADY_EXISTS: i32 = 0x800700B7_u32 as i32;
/// Exit code of a process ended by the sandbox (refused launch, timeout, session end).
const KILLED_EXIT_CODE: u32 = 1;

/// The parent variables the agent receives (names compared ignoring case): system names and
/// folder paths a Windows program needs to start, none of them a credential. An AppContainer
/// launch without the per-user profile folders fails with `ERROR_ENVVAR_NOT_FOUND` (203, measured
/// in the ADR and again here); [`spawn_agent`] points them at the scratch HOME.
pub const CONTAINER_ENV: &[&str] = &[
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "TEMP",
    "TMP",
    "ALLUSERSPROFILE",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "PUBLIC",
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ComSpec",
    "PATH",
    "PATHEXT",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

/// Read, write and delete in a session folder; never `WRITE_DAC`, `WRITE_OWNER` or delete-child
/// (so a protected file cannot be removed through its folder).
const WRITE_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
/// Read and execute in a read root.
const READ_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
/// Bounds on the session's whole process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsLimits {
    /// Processes alive in the job at once (at least 1).
    pub max_processes: u32,
    /// Committed memory of the whole job, in bytes (`None`: no bound).
    pub job_memory_bytes: Option<usize>,
    /// A folder (Core's, outside every session root) where every permission change is written
    /// down, durably, before it is made; [`recover_journals`] undoes what a crash left behind.
    /// `None`: no journal, so a crash mid-session leaves the changes in place.
    pub journal: Option<PathBuf>,
    /// The `citrate-sandbox-refuse` program (absolute). When set, each session gets a copy named
    /// `git.exe` in its scratch HOME, first on the agent's `PATH`, so a tool that starts git by
    /// name gets [`NEEDS_GIT_OR_NULL_DEVICE`] instead of git's own failure. Core passes it.
    pub refusal_shim: Option<PathBuf>,
}

impl Default for WindowsLimits {
    fn default() -> Self {
        WindowsLimits {
            max_processes: 512,
            job_memory_bytes: None,
            journal: None,
            refusal_shim: None,
        }
    }
}

/// What a finished agent left.
#[derive(Debug)]
pub struct AgentOutput {
    /// The agent's exit code; `None` when it ran out of time and was killed.
    pub code: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl AgentOutput {
    /// [`NEEDS_GIT_OR_NULL_DEVICE`] when the agent failed because it could not open the null
    /// device (git's own message, or a message naming `NUL` with an access-denied error), so the
    /// caller shows the refusal instead of that output.
    pub fn refusal(&self) -> Option<&'static str> {
        if self.code == Some(0) {
            return None;
        }
        refusal_for(&self.stderr)
    }
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// `p` without the `\\?\` prefix `std::fs::canonicalize` adds, as programs and the process
/// creation call expect it (`\\?\C:\x` becomes `C:\x`, `\\?\UNC\s\x` becomes `\\s\x`).
pub fn plain_path(p: &Path) -> PathBuf {
    let s = p.as_os_str().to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

// ------------------------------------------------------------------------------------------
// The per-session AppContainer and its ACEs
// ------------------------------------------------------------------------------------------

/// The well-known `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) and `ALL RESTRICTED APPLICATION
/// PACKAGES` (`S-1-15-2-2`) SIDs, as bytes: an ACE naming either admits every AppContainer.
const ALL_PACKAGES: [[u8; 16]; 2] = [
    [1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0],
    [1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 2, 0, 0, 0],
];
/// `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE`.
const OI_CI: u8 = 3;

/// One ACE as bytes, and the SID inside it for the allowed and denied types (header, mask, SID).
fn ace_sid(ace: &[u8]) -> Option<&[u8]> {
    let t = u32::from(*ace.first()?);
    let typed = t == ACCESS_ALLOWED_ACE_TYPE || t == ACCESS_DENIED_ACE_TYPE;
    (typed && ace.len() > 8).then(|| &ace[8..])
}

/// The ACEs of `dacl` (none for a null DACL), each as its bytes.
fn aces(dacl: *const ACL) -> io::Result<Vec<Vec<u8>>> {
    if dacl.is_null() {
        return Ok(Vec::new());
    }
    let mut size = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is a valid ACL; `size` is a correctly sized output buffer.
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dacl` is a valid, non-null ACL whose first `AclBytesInUse` bytes are its header
    // and ACEs (GetAclInformation above).
    let raw = unsafe { std::slice::from_raw_parts(dacl as *const u8, size.AclBytesInUse as usize) };
    parse_aces(raw, size.AceCount)
}

/// The ACEs of an ACL given as its bytes in use (an 8-byte header, then each ACE, whose size is
/// in its header). Refuses anything that does not fit.
fn parse_aces(raw: &[u8], count: u32) -> io::Result<Vec<Vec<u8>>> {
    let bad = || io::Error::other("an ACL whose ACEs do not fit it");
    let mut out = Vec::new();
    let mut off = size_of::<ACL>();
    for _ in 0..count {
        let head = raw
            .get(off..off + size_of::<ACE_HEADER>())
            .ok_or_else(bad)?;
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        if len < size_of::<ACE_HEADER>() {
            return Err(bad());
        }
        out.push(raw.get(off..off + len).ok_or_else(bad)?.to_vec());
        off += len;
    }
    Ok(out)
}

/// An ACL holding `list` in order (an 8-byte aligned buffer).
fn build_acl(list: &[Vec<u8>]) -> io::Result<Vec<u64>> {
    let total = size_of::<ACL>() + list.iter().map(Vec::len).sum::<usize>();
    let total = total.div_ceil(4) * 4;
    let mut buf = vec![0u64; total.div_ceil(8)];
    let acl: *mut ACL = buf.as_mut_ptr().cast();
    // SAFETY: `buf` is 8-byte aligned and at least `total` bytes.
    if unsafe { InitializeAcl(acl, total as u32, ACL_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }
    for a in list {
        // SAFETY: `a` is a whole ACE; the ACL has room for every one of them.
        if unsafe {
            AddAce(
                acl,
                ACL_REVISION,
                u32::MAX,
                a.as_ptr().cast(),
                a.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(buf)
}

/// ACE types that grant access and carry a SID somewhere this code does not parse
/// (`ACCESS_ALLOWED_OBJECT`, `ACCESS_ALLOWED_CALLBACK`, `ACCESS_ALLOWED_CALLBACK_OBJECT`).
const UNPARSED_ALLOW_TYPES: [u8; 3] = [5, 9, 11];

/// The ACEs an isolated object keeps: every one, inherited ones made explicit and in the same
/// order, except those whose SID `names` matches. Fails closed on an allow ACE whose SID this
/// code cannot read, since it might name the container.
fn cut_off(list: Vec<Vec<u8>>, names: impl Fn(&[u8]) -> bool) -> io::Result<Vec<Vec<u8>>> {
    if list.iter().any(|a| UNPARSED_ALLOW_TYPES.contains(&a[0])) {
        return Err(io::Error::other(
            "the object's ACL holds an allow entry of a kind the sandbox cannot check",
        ));
    }
    Ok(list
        .into_iter()
        .filter(|a| !ace_sid(a).is_some_and(&names))
        .map(|mut a| {
            a[1] &= !(INHERITED_ACE as u8);
            a
        })
        .collect())
}

/// `path` itself (not what it points to) is a symbolic link, a junction or another reparse point.
fn is_reparse_point(path: &Path) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let m = std::fs::symlink_metadata(path)?;
    Ok(m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// An object whose DACL was replaced for the session, and what to put back.
struct Isolated {
    path: Vec<u16>,
    was_protected: bool,
    explicit: Vec<Vec<u8>>,
}

/// A per-session AppContainer profile with no capabilities, and every ACL change made for it.
/// Dropping it puts every changed DACL back and deletes the profile.
pub struct Container {
    name: Vec<u16>,
    profile: String,
    journal: Option<(PathBuf, File)>,
    sid: PSID,
    sid_bytes: Vec<u8>,
    granted: Vec<Vec<u16>>,
    isolated: Vec<Isolated>,
    created: Vec<PathBuf>,
}

// SAFETY: the SID is a heap allocation owned by this value alone (freed once, in Drop) and only
// read after creation; the rest is plain data. Moving it to another thread is sound.
unsafe impl Send for Container {}

impl Container {
    /// A new profile `name` (at most 64 characters). One left behind under the same name is never
    /// reused: the launch is refused.
    fn create(name: &str) -> io::Result<Self> {
        let w = wide(OsStr::new(name));
        let mut sid: PSID = null_mut();
        // SAFETY: `w` is NUL-terminated and outlives the call; no capabilities (null, 0); `sid`
        // receives a SID freed with FreeSid in Drop.
        let hr = unsafe {
            CreateAppContainerProfile(w.as_ptr(), w.as_ptr(), w.as_ptr(), null(), 0, &mut sid)
        };
        if hr == HRESULT_ALREADY_EXISTS {
            return Err(io::Error::other(
                "an AppContainer profile of this name already exists",
            ));
        }
        if hr < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "CreateAppContainerProfile failed: HRESULT {:#010x}",
                hr as u32
            )));
        }
        // SAFETY: `sid` is a valid SID of GetLengthSid bytes.
        let sid_bytes = unsafe {
            std::slice::from_raw_parts(sid as *const u8, GetLengthSid(sid) as usize).to_vec()
        };
        Ok(Container {
            name: w,
            profile: name.to_string(),
            journal: None,
            sid,
            sid_bytes,
            granted: Vec::new(),
            isolated: Vec::new(),
            created: Vec::new(),
        })
    }

    /// Adds one explicit allow ACE for the container SID on `path`, inherited inside a folder.
    fn grant(&mut self, path: &Path, mask: u32) -> io::Result<()> {
        let p = wide(plain_path(path).as_os_str());
        // Recorded first (and journaled), so a partial failure or a crash is still cleaned up.
        self.write_journal(serde_json::json!({ "grant": hex16(&p) }))?;
        self.granted.push(p.clone());
        let inherit = if path.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        };
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inherit,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: self.sid.cast(),
            },
        };
        let (dacl, sd) = read_dacl(&p)?;
        let mut new_dacl: *mut ACL = null_mut();
        // SAFETY: one valid entry; `dacl` points into `sd`, alive until freed below.
        let rc = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
        // SAFETY: `sd` came from GetNamedSecurityInfoW and is no longer used.
        unsafe { LocalFree(sd) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let r = write_dacl(&p, new_dacl, DACL_SECURITY_INFORMATION);
        // SAFETY: `new_dacl` was allocated by SetEntriesInAclW.
        unsafe { LocalFree(new_dacl.cast()) };
        r
    }

    /// The container SID as an `S-1-15-2-...` string.
    pub fn sid_string(&self) -> io::Result<String> {
        let mut out: *mut u16 = null_mut();
        // SAFETY: `self.sid` is a valid SID; `out` receives a LocalAlloc'd string freed below.
        if unsafe { ConvertSidToStringSidW(self.sid, &mut out) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `out` is a NUL-terminated UTF-16 string returned by the call above.
        let s = unsafe {
            let mut n = 0usize;
            while *out.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(out, n))
        };
        // SAFETY: `out` was allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(out.cast()) };
        Ok(s)
    }

    fn names_container(&self, sid: &[u8]) -> bool {
        sid == self.sid_bytes.as_slice() || ALL_PACKAGES.iter().any(|a| sid == a.as_slice())
    }

    /// Cuts `path` off from every grant the container could reach it through. A deny ACE does
    /// not stop an AppContainer (measured: its access check only adds up the ACEs naming its
    /// SID), so instead the object gets a protected DACL: every ACE it has now, inherited ones
    /// made explicit and in the same order, except those naming this container or all
    /// application packages. With `read`, the container may still read (and run) it. Children of
    /// a folder inherit the result.
    fn isolate(&mut self, path: &Path, read: bool) -> io::Result<()> {
        // The DACL calls below resolve links, so a link here would hand the target's access to
        // the container: refuse links and every other reparse point.
        if is_reparse_point(path)? {
            return Err(io::Error::other(format!(
                "{} is a link or reparse point; it cannot be protected",
                path.display()
            )));
        }
        let p = wide(plain_path(path).as_os_str());
        let (dacl, sd) = read_dacl(&p)?;
        let mut control = 0u16;
        let mut rev = 0u32;
        // SAFETY: `sd` is a valid descriptor; both outputs are valid.
        let ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) };
        let list = if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            aces(dacl)
        };
        // SAFETY: `sd` came from GetNamedSecurityInfoW; `dacl` pointed into it.
        unsafe { LocalFree(sd) };
        let list = list?;
        let inherited = |a: &Vec<u8>| u32::from(a[1]) & INHERITED_ACE != 0;
        let saved = Isolated {
            path: p.clone(),
            was_protected: control & SE_DACL_PROTECTED != 0,
            explicit: list.iter().filter(|a| !inherited(a)).cloned().collect(),
        };
        self.write_journal(serde_json::json!({
            "isolate": hex16(&saved.path),
            "was_protected": saved.was_protected,
            "explicit": saved.explicit.iter().map(|a| hex(a)).collect::<Vec<_>>(),
        }))?;
        self.isolated.push(saved);
        let mut kept = cut_off(list, |s| self.names_container(s))?;
        if read {
            let flags = if path.is_dir() { OI_CI } else { 0 };
            let size = 8 + self.sid_bytes.len();
            let mut a = vec![ACCESS_ALLOWED_ACE_TYPE as u8, flags];
            a.extend((size as u16).to_le_bytes());
            a.extend(READ_MASK.to_le_bytes());
            a.extend(&self.sid_bytes);
            kept.push(a);
        }
        let acl = build_acl(&kept)?;
        write_dacl(
            &p,
            acl.as_ptr().cast(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )
    }

    /// Creates the empty file `path` for the session (it must not exist); removed at the end.
    fn stand_in(&mut self, path: &Path) -> io::Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        self.created.push(path.to_path_buf());
        Ok(())
    }

    /// Removes every explicit ACE naming the container SID from `p`.
    fn revoke(&self, p: &[u16]) -> io::Result<()> {
        revoke_sid(p, &self.sid_bytes)
    }

    /// Starts this session's journal in `dir`: a new file named after the profile, holding the
    /// profile and SID, then one line per change, each synced to disk before the change is made.
    fn open_journal(&mut self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{}.journal", self.profile));
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        self.journal = Some((path, f));
        let sid = self.sid_string()?;
        self.write_journal(serde_json::json!({ "profile": self.profile, "sid": sid }))
    }

    fn write_journal(&mut self, entry: serde_json::Value) -> io::Result<()> {
        use std::io::Write as _;
        let Some((_, f)) = self.journal.as_mut() else {
            return Ok(());
        };
        writeln!(f, "{entry}")?;
        f.sync_data()
    }
}

/// Removes every explicit ACE naming the SID `sid` (its bytes) from `p`.
fn revoke_sid(p: &[u16], sid: &[u8]) -> io::Result<()> {
    {
        let (dacl, sd) = read_dacl(p)?;
        let list = aces(dacl);
        // SAFETY: `sd` came from GetNamedSecurityInfoW; `dacl` pointed into it.
        unsafe { LocalFree(sd) };
        let list = list?;
        let n = list.len();
        let kept: Vec<Vec<u8>> = list
            .into_iter()
            .filter(|a| {
                let inherited = u32::from(a[1]) & INHERITED_ACE != 0;
                inherited || ace_sid(a) != Some(sid)
            })
            .collect();
        if kept.len() == n {
            return Ok(());
        }
        let acl = build_acl(&kept)?;
        write_dacl(p, acl.as_ptr().cast(), DACL_SECURITY_INFORMATION)
    }
}

impl Container {
    /// Puts an isolated object's own ACEs and inheritance back as they were.
    fn restore(i: &Isolated) -> io::Result<()> {
        let acl = build_acl(&i.explicit)?;
        let protection = if i.was_protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        write_dacl(
            &i.path,
            acl.as_ptr().cast(),
            DACL_SECURITY_INFORMATION | protection,
        )
    }

    fn token_matches(&self, process: HANDLE) -> io::Result<bool> {
        let mut token: HANDLE = null_mut();
        // SAFETY: `process` is a valid process handle; `token` is checked.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `token` is a fresh handle nothing else owns.
        let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
        let t = token.as_raw_handle() as HANDLE;
        let (mut is_ac, mut len) = (0u32, 0u32);
        // SAFETY: a correctly sized u32 output buffer.
        if unsafe {
            GetTokenInformation(
                t,
                TokenIsAppContainer,
                (&mut is_ac as *mut u32).cast(),
                4,
                &mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if is_ac == 0 {
            return Ok(false);
        }
        // SAFETY: a size query (null buffer) fails with ERROR_INSUFFICIENT_BUFFER by design.
        unsafe { GetTokenInformation(t, TokenAppContainerSid, null_mut(), 0, &mut len) };
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(e);
        }
        let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        // SAFETY: `buf` is pointer-aligned and at least `len` bytes.
        if unsafe {
            GetTokenInformation(
                t,
                TokenAppContainerSid,
                buf.as_mut_ptr().cast(),
                len,
                &mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the buffer now holds a TOKEN_APPCONTAINER_INFORMATION and the SID it points at.
        let sid =
            unsafe { (*(buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)).TokenAppContainer };
        // SAFETY: both SIDs are valid.
        Ok(!sid.is_null() && unsafe { EqualSid(sid, self.sid) } != 0)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let mut undone = true;
        let mut seen: Vec<&Vec<u16>> = Vec::new();
        for p in &self.granted {
            if !seen.contains(&p) {
                seen.push(p);
                undone &= self.revoke(p).is_ok();
            }
        }
        // Later isolations of one object saw the earlier ones' result: undo in reverse.
        for i in self.isolated.iter().rev() {
            undone &= Container::restore(i).is_ok();
        }
        for f in &self.created {
            let _ = std::fs::remove_file(f);
        }
        // SAFETY: `name` is NUL-terminated; `sid` came from CreateAppContainerProfile and is freed
        // exactly once here.
        unsafe {
            DeleteAppContainerProfile(self.name.as_ptr());
            FreeSid(self.sid);
        }
        // A journal is removed only once everything it lists is undone; otherwise the next
        // `recover_journals` tries again.
        if let Some((path, f)) = self.journal.take() {
            drop(f);
            if undone {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A wide path (NUL included) as hex of its little-endian units: lossless for any Windows path.
fn hex16(w: &[u16]) -> String {
    hex(&w.iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>())
}

fn unhex16(s: &str) -> Option<Vec<u16>> {
    let b = unhex(s)?;
    b.len().is_multiple_of(2).then(|| {
        b.chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    })
}

/// One session's journal, read back.
#[derive(Default)]
struct Journal {
    profile: String,
    sid: Vec<u8>,
    grants: Vec<Vec<u16>>,
    isolated: Vec<Isolated>,
}

/// Reads a journal back. Only the last line can be torn (each line is written and synced before
/// its change is made), so an unreadable last line is skipped: that change was never made. Any
/// other unreadable line, or a missing header, means the journal is damaged: it is not replayed.
fn parse_journal(text: &str) -> Result<Journal, String> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut j = Journal::default();
    for (n, line) in lines.iter().enumerate() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            if n + 1 == lines.len() && n > 0 {
                continue;
            }
            return Err(format!("line {} is damaged", n + 1));
        };
        let mut entry = || -> Option<()> {
            if n == 0 {
                j.profile = v.get("profile")?.as_str()?.to_string();
                j.sid = sid_bytes_of(v.get("sid")?.as_str()?)?;
            } else if let Some(g) = v.get("grant").and_then(|g| g.as_str()) {
                j.grants.push(unhex16(g)?);
            } else {
                let p = v.get("isolate").and_then(|p| p.as_str())?;
                j.isolated.push(Isolated {
                    path: unhex16(p)?,
                    was_protected: v.get("was_protected")?.as_bool()?,
                    explicit: v
                        .get("explicit")?
                        .as_array()?
                        .iter()
                        .map(|a| unhex(a.as_str()?))
                        .collect::<Option<Vec<_>>>()?,
                });
            }
            Some(())
        };
        if entry().is_none() {
            return Err(if n == 0 {
                "it has no header".to_string()
            } else {
                format!("line {} is damaged", n + 1)
            });
        }
    }
    if j.profile.is_empty() {
        return Err("it has no header".to_string());
    }
    Ok(j)
}

/// The bytes of an `S-1-15-2-...` SID string.
fn sid_bytes_of(s: &str) -> Option<Vec<u8>> {
    if !s.starts_with("S-1-15-2-") {
        return None;
    }
    let w = wide(OsStr::new(s));
    let mut sid: PSID = null_mut();
    // SAFETY: `w` is NUL-terminated; `sid` is LocalAlloc'd and freed below.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return None;
    }
    // SAFETY: `sid` is a valid SID of GetLengthSid bytes.
    let b = unsafe {
        std::slice::from_raw_parts(sid as *const u8, GetLengthSid(sid) as usize).to_vec()
    };
    // SAFETY: allocated by ConvertStringSidToSidW, freed once.
    unsafe { LocalFree(sid) };
    Some(b)
}

/// Undoes what sessions that ended without cleaning up (a crash, a kill, a power loss) left
/// behind, from their journals in `dir`: each grant is revoked, each protected object gets its
/// own ACEs and inheritance back (last change first), the profile is deleted, and the journal is
/// removed once all of that worked. Run it when Core starts, before any session. Returns how many
/// journals were fully undone; one that could not be undone stays for next time.
///
/// Recovery rewrites permissions with the member's full rights, so its input is checked first:
/// `dir` must be a real folder (not a link or other reparse point), and only plain files owned by
/// this user (or by the default owner of what this process creates) are replayed. A journal that
/// fails a check, or is damaged ([`parse_journal`]), is kept and named in the error, after every
/// other journal was recovered.
pub fn recover_journals(dir: &Path) -> Result<usize, String> {
    match is_reparse_point(dir) {
        Ok(true) => {
            return Err(format!(
                "refused: the sandbox journal folder {} is a link",
                dir.display()
            ))
        }
        Ok(false) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("cannot read the sandbox journal folder: {e}")),
    }
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read the sandbox journal folder: {e}"))?;
    let mut done = 0;
    let mut kept: Vec<String> = Vec::new();
    for e in rd.flatten() {
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("journal") {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let plain = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
            && !is_reparse_point(&path).unwrap_or(true);
        if !plain {
            kept.push(format!("{name} (not a plain file)"));
            continue;
        }
        match owned_by_me(&path) {
            Ok(true) => {}
            Ok(false) => {
                kept.push(format!("{name} (not owned by this user)"));
                continue;
            }
            Err(e) => {
                kept.push(format!("{name} (owner unreadable: {e})"));
                continue;
            }
        }
        let j = match std::fs::read_to_string(&path)
            .map_err(|e| format!("unreadable: {e}"))
            .and_then(|t| parse_journal(&t))
        {
            Ok(j) => j,
            Err(why) => {
                kept.push(format!("{name} ({why})"));
                continue;
            }
        };
        let mut undone = true;
        let mut seen: Vec<&Vec<u16>> = Vec::new();
        for g in &j.grants {
            if !seen.contains(&g) {
                seen.push(g);
                undone &= revoke_sid(g, &j.sid).is_ok();
            }
        }
        for i in j.isolated.iter().rev() {
            undone &= Container::restore(i).is_ok();
        }
        let name = wide(OsStr::new(&j.profile));
        // SAFETY: `name` is NUL-terminated; deleting a profile that is already gone is harmless.
        unsafe { DeleteAppContainerProfile(name.as_ptr()) };
        if undone && std::fs::remove_file(&path).is_ok() {
            done += 1;
        }
    }
    if kept.is_empty() {
        Ok(done)
    } else {
        Err(format!(
            "{done} interrupted session(s) undone; kept for review: {}",
            kept.join(", ")
        ))
    }
}

/// Whether `path` is owned by this process's user, or by the default owner of the objects this
/// process creates (an elevated administrator's new files are owned by the Administrators group).
fn owned_by_me(path: &Path) -> io::Result<bool> {
    let w = wide(path.as_os_str());
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `w` is NUL-terminated; on success `owner` points into `sd`, which is freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let r = if owner.is_null() {
        Ok(false)
    } else {
        my_sids_include(owner)
    };
    // SAFETY: allocated by GetNamedSecurityInfoW, freed once.
    unsafe { LocalFree(sd) };
    r
}

/// Whether `sid` is this process token's user or its default owner.
fn my_sids_include(sid: PSID) -> io::Result<bool> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the current-process pseudo handle; `token` is checked.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh handle nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
    let t = token.as_raw_handle() as HANDLE;
    for class in [TokenUser, TokenOwner] {
        let mut len = 0u32;
        // SAFETY: a size query (null buffer) fails with ERROR_INSUFFICIENT_BUFFER by design.
        unsafe { GetTokenInformation(t, class, null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        // SAFETY: `buf` is pointer-aligned and at least `len` bytes.
        if unsafe { GetTokenInformation(t, class, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: TOKEN_USER and TOKEN_OWNER both begin with the SID pointer, into `buf`.
        let mine = unsafe { *(buf.as_ptr() as *const PSID) };
        // SAFETY: both SIDs are valid.
        if !mine.is_null() && unsafe { EqualSid(mine, sid) } != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `p` with its longest existing prefix resolved (links and case) and the rest appended.
fn resolved_prefix(p: &Path) -> PathBuf {
    let mut rest: Vec<&OsStr> = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            return rest.iter().rev().fold(c, |acc, part| acc.join(part));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name);
                cur = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// Refuses a journal folder a session could reach: relative, a link, or equal to, inside
/// or holding any folder the session may write or read (its write roots, which include the scratch
/// HOME and state folders, and its read roots). Recovery trusts what it finds there.
fn check_journal_dir(spec: &AgentSandboxSpec, dir: &Path) -> Result<(), String> {
    let refuse = |why: &str| {
        Err(format!(
            "refused: the sandbox journal folder {} {why}",
            dir.display()
        ))
    };
    if !dir.is_absolute() {
        return refuse("is relative");
    }
    // It may not exist yet (the first session makes it): compare its longest existing prefix,
    // resolved, plus the rest.
    match is_reparse_point(dir) {
        Ok(false) => {}
        Ok(true) => return refuse("is a link"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return refuse(&format!("is unavailable: {e}")),
    }
    let d = resolved_prefix(dir);
    let reach = spec
        .write_roots()
        .into_iter()
        .chain(spec.read_roots.iter().cloned());
    for r in reach {
        let r = std::fs::canonicalize(&r).unwrap_or(r);
        if d.starts_with(&r) || r.starts_with(&d) {
            return refuse(&format!(
                "overlaps the session folder {}",
                plain_path(&r).display()
            ));
        }
    }
    Ok(())
}

fn read_dacl(p: &[u16]) -> io::Result<(*mut ACL, PSECURITY_DESCRIPTOR)> {
    let mut dacl = std::mem::MaybeUninit::<*mut ACL>::uninit();
    let mut sd = std::mem::MaybeUninit::<PSECURITY_DESCRIPTOR>::uninit();
    // SAFETY: `p` is NUL-terminated; on success both outputs are written (`dacl` points into
    // `sd`, which the caller frees).
    let rc = unsafe {
        GetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl.as_mut_ptr(),
            null_mut(),
            sd.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // SAFETY: the call succeeded, so it wrote both.
    Ok(unsafe { (dacl.assume_init(), sd.assume_init()) })
}

fn write_dacl(p: &[u16], dacl: *const ACL, info: u32) -> io::Result<()> {
    // SAFETY: `p` is NUL-terminated; `dacl` is a valid ACL.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            info,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

/// The `.env*` files at the top of `root`, except the templates (the same rule as
/// `crate::sandbox::env_files`).
fn env_files(root: &Path) -> Vec<PathBuf> {
    crate::sandbox::env_files(&[root.to_path_buf()])
}

// ------------------------------------------------------------------------------------------
// Launch
// ------------------------------------------------------------------------------------------

/// Frees an initialised proc-thread attribute list.
struct AttrList {
    buf: Vec<usize>,
}

impl AttrList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a null list with a size out-pointer asks for the required size.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: `buf` is pointer-aligned and at least `size` bytes.
        if unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(AttrList { buf })
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    /// Adds one attribute; `value` must outlive the process creation that uses this list.
    fn set(&mut self, attr: usize, value: *const c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list is initialised; the caller keeps `value` alive.
        if unsafe {
            UpdateProcThreadAttribute(self.ptr(), 0, attr, value, size, null_mut(), null())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`, deleted exactly once.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

/// An anonymous pipe: (read end, write end). `child_reads` picks which end the child inherits;
/// the other stays in this process and is never inheritable.
fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: both out-pointers are valid; `sa` outlives the call.
    if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both are fresh handles nothing else owns.
    let (r, w) = unsafe {
        (
            OwnedHandle::from_raw_handle(r as RawHandle),
            OwnedHandle::from_raw_handle(w as RawHandle),
        )
    };
    let ours = if child_reads { &w } else { &r };
    // SAFETY: `ours` is a valid handle.
    if unsafe { SetHandleInformation(ours.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((r, w))
}

fn new_job(limits: &WindowsLimits) -> io::Result<OwnedHandle> {
    // SAFETY: default security, unnamed job; the result is checked.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh handle nothing else owns.
    let job = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    info.BasicLimitInformation.ActiveProcessLimit = limits.max_processes.max(1);
    if let Some(bytes) = limits.job_memory_bytes {
        info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.JobMemoryLimit = bytes;
    }
    // SAFETY: a correctly sized, initialised structure that outlives the call.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    // SAFETY: as above.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// A Unicode environment block: the parent's [`CONTAINER_ENV`] variables, then `overrides`
/// (names compared ignoring ASCII case, later ones win), sorted, double-NUL terminated.
fn env_block(overrides: &[(OsString, OsString)]) -> Vec<u16> {
    let key = |k: &OsStr| k.to_string_lossy().to_ascii_uppercase();
    let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| CONTAINER_ENV.iter().any(|n| key(OsStr::new(n)) == key(k)))
        .collect();
    for (k, v) in overrides {
        vars.retain(|(o, _)| key(o) != key(k));
        vars.push((k.clone(), v.clone()));
    }
    vars.sort_by_key(|(k, _)| key(k));
    let mut out = Vec::new();
    for (k, v) in vars {
        out.extend(k.encode_wide());
        out.push(b'=' as u16);
        out.extend(v.encode_wide());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

/// A Windows command line for `exe args` with the MSVC runtime's quoting rules.
fn command_line(exe: &OsStr, args: &[&OsStr]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for (i, a) in std::iter::once(exe).chain(args.iter().copied()).enumerate() {
        if i > 0 {
            out.push(b' ' as u16);
        }
        let w: Vec<u16> = a.encode_wide().collect();
        let needs = w.is_empty()
            || w.iter()
                .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
        if !needs {
            out.extend_from_slice(&w);
            continue;
        }
        out.push(b'"' as u16);
        let mut slashes = 0usize;
        for &c in &w {
            if c == b'\\' as u16 {
                slashes += 1;
                continue;
            }
            let n = if c == b'"' as u16 {
                slashes * 2 + 1
            } else {
                slashes
            };
            out.extend(std::iter::repeat_n(b'\\' as u16, n));
            slashes = 0;
            out.push(c);
        }
        out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
        out.push(b'"' as u16);
    }
    out.push(0);
    out
}

/// A running sandboxed agent. Dropping it ends every process in its job, then removes the
/// session's ACEs and deletes its AppContainer profile.
pub struct WindowsAgent {
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    process: OwnedHandle,
    pid: u32,
    job: Option<OwnedHandle>,
    container: Option<Container>,
}

impl WindowsAgent {
    /// The agent's process id.
    pub fn id(&self) -> u32 {
        self.pid
    }

    pub fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    /// The agent's exit code once it has exited within `t`, otherwise `None` (still running).
    /// Processes it started may still run in the job.
    pub fn wait_timeout(&mut self, t: Duration) -> io::Result<Option<u32>> {
        let ms = u32::try_from(t.as_millis()).unwrap_or(u32::MAX - 1);
        let h = self.process.as_raw_handle() as HANDLE;
        // SAFETY: the process handle is valid.
        match unsafe { WaitForSingleObject(h, ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: the process has exited; `code` is a valid output.
                if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Ends every process in the session's job.
    pub fn kill(&mut self) -> io::Result<()> {
        let Some(job) = &self.job else { return Ok(()) };
        // SAFETY: the job handle is valid.
        if unsafe { TerminateJobObject(job.as_raw_handle() as HANDLE, KILLED_EXIT_CODE) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Processes alive in the session's job.
    pub fn active_processes(&self) -> io::Result<u32> {
        let Some(job) = &self.job else { return Ok(0) };
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: a correctly sized output buffer that outlives the call.
        if unsafe {
            QueryInformationJobObject(
                job.as_raw_handle() as HANDLE,
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    /// Closes the agent's input, collects its output until it exits (or `t` passes, then the
    /// whole job is killed), then ends whatever it left running in the job.
    pub fn wait_with_output(mut self, t: Duration) -> io::Result<AgentOutput> {
        drop(self.stdin.take());
        let reader = |f: Option<File>| {
            std::thread::spawn(move || {
                let mut b = Vec::new();
                if let Some(mut f) = f {
                    let _ = f.read_to_end(&mut b);
                }
                b
            })
        };
        let (out, err) = (reader(self.stdout.take()), reader(self.stderr.take()));
        let code = self.wait_timeout(t)?;
        self.kill()?;
        Ok(AgentOutput {
            code,
            stdout: out.join().unwrap_or_default(),
            stderr: err.join().unwrap_or_default(),
        })
    }
}

impl Drop for WindowsAgent {
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = self.wait_timeout(Duration::from_secs(5));
        // Closing the last job handle ends anything left (KILL_ON_JOB_CLOSE); only then are the
        // grants removed and the profile deleted.
        drop(self.job.take());
        drop(self.container.take());
    }
}

/// What the agent sandbox is on Windows, for the launch record and the approval surfaces.
pub fn summary(spec: &AgentSandboxSpec) -> SandboxSummary {
    let mut w: Vec<String> = spec
        .write_roots()
        .iter()
        .filter(|p| **p != spec.scratch_home)
        .map(|p| plain_path(p).display().to_string())
        .collect();
    let s = format!(
        "Windows AppContainer: no network; writes only in {} and a scratch HOME; reads limited to these folders, the system and the toolchain directories",
        w.join(", ")
    );
    w.push(SCRATCH_LABEL.to_string());
    SandboxSummary {
        backend: "appcontainer".to_string(),
        enforced: true,
        network: "denied".to_string(),
        writable: w,
        readable_extra: spec
            .read_roots
            .iter()
            .map(|p| plain_path(p).display().to_string())
            .collect(),
        summary: s,
    }
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A profile name unique to this process and call, with the session id's safe characters.
fn profile_name(session: &str) -> String {
    let clean: String = session
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(24)
        .collect();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut name = format!(
        "citrate.agent.{}.{}.{nanos}.{clean}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    name.truncate(64);
    name
}

/// Starts `exe args` in `container` (and a new job) with `cwd`, the environment block `env` and
/// piped standard handles. The child is checked to hold this container's token before it runs.
fn launch(
    container: Container,
    exe: &Path,
    args: &[String],
    cwd: &Path,
    env: &[(OsString, OsString)],
    limits: &WindowsLimits,
) -> io::Result<WindowsAgent> {
    let job = new_job(limits)?;
    let (in_r, in_w) = pipe(true)?;
    let (out_r, out_w) = pipe(false)?;
    let (err_r, err_w) = pipe(false)?;
    let inherit: [HANDLE; 3] = [
        in_r.as_raw_handle() as HANDLE,
        out_w.as_raw_handle() as HANDLE,
        err_w.as_raw_handle() as HANDLE,
    ];
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: container.sid,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut attrs = AttrList::new(2)?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
        (&caps as *const SECURITY_CAPABILITIES).cast(),
        size_of::<SECURITY_CAPABILITIES>(),
    )?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        inherit.as_ptr().cast(),
        size_of::<[HANDLE; 3]>(),
    )?;
    let si = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: inherit[0],
            hStdOutput: inherit[1],
            hStdError: inherit[2],
            ..Default::default()
        },
        lpAttributeList: attrs.ptr(),
    };
    let app = wide(exe.as_os_str());
    let argv: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    let mut cmdline = command_line(exe.as_os_str(), &argv);
    let dir = wide(cwd.as_os_str());
    let block = env_block(env);
    let flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_NEW_PROCESS_GROUP
        | CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT;
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: every string is NUL-terminated and outlives the call; `cmdline` is mutable as
    // required; only the three listed handles are inherited (HANDLE_LIST); `si`, its attribute
    // list, `caps` and `inherit` are alive for the call.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            1,
            flags,
            block.as_ptr().cast(),
            dir.as_ptr(),
            (&si as *const STARTUPINFOEXW).cast(),
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(attrs);
    // The child holds its own copies now.
    drop((in_r, out_w, err_w));
    // SAFETY: both handles are fresh and owned only here.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess as RawHandle),
            OwnedHandle::from_raw_handle(pi.hThread as RawHandle),
        )
    };
    let ph = process.as_raw_handle() as HANDLE;
    let refuse = |e: io::Error| {
        // SAFETY: the process is valid and suspended; it never ran.
        unsafe { TerminateProcess(ph, KILLED_EXIT_CODE) };
        e
    };
    match container.token_matches(ph) {
        Ok(true) => {}
        Ok(false) => {
            return Err(refuse(io::Error::other(
                "the child does not hold this session's AppContainer token; it was not started",
            )))
        }
        Err(e) => return Err(refuse(e)),
    }
    // SAFETY: both handles are valid.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle() as HANDLE, ph) } == 0 {
        return Err(refuse(io::Error::last_os_error()));
    }
    // SAFETY: the thread handle is valid; the process was created suspended.
    if unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) } == u32::MAX {
        return Err(refuse(io::Error::last_os_error()));
    }
    Ok(WindowsAgent {
        stdin: Some(File::from(in_w)),
        stdout: Some(File::from(out_r)),
        stderr: Some(File::from(err_r)),
        process,
        pid: pi.dwProcessId,
        job: Some(job),
        container: Some(container),
    })
}

/// Whether the backend works on this machine: a probe AppContainer starts `cmd.exe /c exit 7`
/// with the checks [`spawn_agent`] applies. Probed once per process.
pub fn detect() -> Result<(), String> {
    static DETECTED: OnceLock<Result<(), String>> = OnceLock::new();
    DETECTED
        .get_or_init(|| {
            let root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .ok_or("SystemRoot is not set")?;
            let sys = root.join("System32");
            let container = Container::create(&profile_name("probe"))
                .map_err(|e| format!("cannot create an AppContainer profile: {e}"))?;
            let agent = launch(
                container,
                &sys.join("cmd.exe"),
                &["/c".to_string(), "exit 7".to_string()],
                &sys,
                &[],
                &WindowsLimits::default(),
            )
            .map_err(|e| format!("cannot start a program in an AppContainer: {e}"))?;
            match agent.wait_with_output(Duration::from_secs(30)) {
                Ok(o) if o.code == Some(7) => Ok(()),
                Ok(o) => Err(format!(
                    "the AppContainer probe did not run as expected (exit {:?})",
                    o.code
                )),
                Err(e) => Err(format!("the AppContainer probe failed: {e}")),
            }
        })
        .clone()
}

/// The forwarder's file name in the session's scratch HOME.
const FORWARDER_NAME: &str = "citrate-egress-forward.exe";

/// Copies `program` to `<home>\.citrate-sandbox\bin\<name>` and returns the copy. The scratch
/// HOME belongs to the session, so nothing outside it changes.
fn session_copy(program: &Path, home: &Path, name: &str) -> io::Result<PathBuf> {
    if !program.is_absolute() || !program.is_file() {
        return Err(io::Error::other(format!(
            "{} is not an existing absolute file",
            program.display()
        )));
    }
    let dir = home.join(".citrate-sandbox").join("bin");
    std::fs::create_dir_all(&dir)?;
    let to = dir.join(name);
    std::fs::copy(program, &to)?;
    Ok(to)
}

/// Copies the refusal program to `<home>\.citrate-sandbox\bin\git.exe` (inside the scratch HOME,
/// so the session's grant covers it and nothing outside the session is changed) and returns that
/// folder.
fn git_stand_in(shim: &Path, home: &Path) -> io::Result<PathBuf> {
    if !shim.is_absolute() || !shim.is_file() {
        return Err(io::Error::other(format!(
            "{} is not an existing absolute file",
            shim.display()
        )));
    }
    let dir = home.join(".citrate-sandbox").join("bin");
    std::fs::create_dir_all(&dir)?;
    std::fs::copy(shim, dir.join(GIT_STAND_IN_NAME))?;
    Ok(dir)
}

/// The agent's `PATH` with `first` in front: the caller's `PATH` (any case) when it passes one,
/// otherwise this process's.
fn path_with_first(first: &Path, env: &[(OsString, OsString)]) -> OsString {
    let rest = env
        .iter()
        .rev()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();
    let mut p = first.as_os_str().to_os_string();
    if !rest.is_empty() {
        p.push(";");
        p.push(rest);
    }
    p
}

/// Starts the agent `program args` inside the sandbox `spec` describes, with `env` added to the
/// allowlisted environment. Refuses before anything starts if the spec fails
/// [`AgentSandboxSpec::validate`], the relay channel is incomplete, `program` is not absolute, `program` is
/// git ([`NEEDS_GIT_OR_NULL_DEVICE`]), or any grant or protection cannot be applied.
pub fn spawn_agent(
    session: &str,
    spec: &AgentSandboxSpec,
    program: &Path,
    args: &[String],
    env: &[(OsString, OsString)],
    limits: &WindowsLimits,
) -> Result<WindowsAgent, String> {
    spawn_agent_in(
        session_container(session)?,
        spec,
        program,
        args,
        env,
        limits,
    )
}

/// A new AppContainer for `session`, before anything is granted or started in it: the caller
/// needs its SID ([`Container::sid_string`]) for objects the agent may open, such as the egress
/// relay's pipe. Hand it to [`spawn_agent_in`]; dropping it unused deletes the profile.
pub fn session_container(session: &str) -> Result<Container, String> {
    detect().map_err(|e| format!("refused: {e}"))?;
    Container::create(&profile_name(session))
        .map_err(|e| format!("refused: cannot create the session's AppContainer: {e}"))
}

/// [`spawn_agent`] in a container made by [`session_container`].
pub fn spawn_agent_in(
    mut c: Container,
    spec: &AgentSandboxSpec,
    program: &Path,
    args: &[String],
    env: &[(OsString, OsString)],
    limits: &WindowsLimits,
) -> Result<WindowsAgent, String> {
    spec.validate()?;
    // The relay's only way in is the session's pipe and the forwarder (`agent-egress`): a port
    // without them would be an unchecked route, so it is refused.
    let egress = match (spec.egress_port, &spec.egress_bridge) {
        (None, _) => None,
        (Some(port), Some(b)) => Some((port, b)),
        (Some(_), None) => {
            return Err(
                "refused: an egress port on Windows needs the session's pipe and forwarder"
                    .to_string(),
            )
        }
    };
    if !program.is_absolute() {
        return Err("refused: the agent program must be an absolute path".to_string());
    }
    if is_git_program(program) {
        return Err(NEEDS_GIT_OR_NULL_DEVICE.to_string());
    }
    detect().map_err(|e| format!("refused: {e}"))?;
    let home = plain_path(&spec.scratch_home);
    let roaming = home.join("AppData").join("Roaming");
    let local = home.join("AppData").join("Local");
    for d in [&roaming, &local] {
        std::fs::create_dir_all(d)
            .map_err(|e| format!("refused: cannot prepare the scratch HOME: {e}"))?;
    }
    // The journal folder must be out of every session's reach (checked before any change).
    if let Some(dir) = &limits.journal {
        check_journal_dir(spec, dir)?;
    }
    let stand_in = match &limits.refusal_shim {
        Some(shim) => Some(
            git_stand_in(shim, &home)
                .map_err(|e| format!("refused: cannot place the git stand-in: {e}"))?,
        ),
        None => None,
    };
    // The forwarder runs from a copy in the session's scratch HOME (granted below with the rest
    // of it), so an installed binary's own permissions are never changed: a member cannot change
    // them under Program Files.
    let forwarder = match egress {
        Some((_, b)) => Some(
            session_copy(&b.forwarder, &home, FORWARDER_NAME)
                .map_err(|e| format!("refused: cannot place the egress forwarder: {e}"))?,
        ),
        None => None,
    };
    // The container came from `session_container`; its journal starts before any change.
    if let Some(dir) = &limits.journal {
        c.open_journal(dir)
            .map_err(|e| format!("refused: cannot start the sandbox journal: {e}"))?;
    }
    let apply = |c: &mut Container| -> io::Result<()> {
        let writes = spec.write_roots();
        // The shared git folder first: read only, and the admin folder inside it then gets its
        // own write grant on top.
        if let Some(g) = &spec.git {
            c.grant(&g.common_dir, READ_MASK)?;
        }
        for w in &writes {
            c.grant(w, WRITE_MASK)?;
        }
        for r in &spec.read_roots {
            c.grant(r, READ_MASK)?;
        }
        // Protections go after the grants, so the grants they cut off are already in place.
        let git = spec.worktree.join(".git");
        if std::fs::symlink_metadata(&git).is_ok() {
            c.isolate(&git, true)?;
        }
        if let Some(g) = &spec.git {
            for name in ADMIN_PROTECTED {
                let f = g.admin_dir.join(name);
                if std::fs::symlink_metadata(&f).is_err() && *name == "config.worktree" {
                    // Missing: an empty read-only stand-in, so the agent cannot create one
                    // (removed again when the session ends; an empty file sets nothing).
                    c.stand_in(&f)?;
                }
                if std::fs::symlink_metadata(&f).is_ok() {
                    c.isolate(&f, true)?;
                }
            }
            // `validate` refused a linked `info`; a real one is read only. A missing one stays
            // missing: the admin folder's write grant could create it, as on Linux's tmpfs.
            let info = g.admin_dir.join(ADMIN_INFO);
            if info.is_dir() {
                c.isolate(&info, true)?;
            }
        }
        // Hooks folders of repositories in the other writable folders, read only (the
        // worktree's `.git` is read only as a whole above). Only a real folder; never a link.
        for w in writes.iter().filter(|w| **w != spec.worktree) {
            let hooks = w.join(".git").join("hooks");
            if std::fs::symlink_metadata(&hooks).is_ok_and(|m| m.is_dir()) {
                c.isolate(&hooks, true)?;
            }
        }
        for f in env_files(&spec.worktree) {
            c.isolate(&f, false)?;
        }
        let reachable = |d: &Path| {
            writes
                .iter()
                .chain(&spec.read_roots)
                .any(|r| d.starts_with(r))
        };
        for d in spec
            .deny_roots
            .iter()
            .filter(|d| d.exists() && reachable(d))
        {
            c.isolate(d, false)?;
        }
        Ok(())
    };
    apply(&mut c).map_err(|e| format!("refused: cannot apply the sandbox's permissions: {e}"))?;
    let home_os = home.clone().into_os_string();
    let mut vars: Vec<(OsString, OsString)> = vec![
        ("HOME".into(), home_os.clone()),
        ("USERPROFILE".into(), home_os.clone()),
        ("TEMP".into(), home_os.clone()),
        ("TMP".into(), home_os.clone()),
        ("TMPDIR".into(), home_os),
        ("APPDATA".into(), roaming.into_os_string()),
        ("LOCALAPPDATA".into(), local.into_os_string()),
    ];
    vars.extend(env.iter().cloned());
    if let Some(dir) = stand_in {
        vars.push(("PATH".into(), path_with_first(&dir, env)));
    }
    // With egress, the agent runs as the forwarder's child: the forwarder listens on
    // 127.0.0.1:<port> inside the container and sends each connection down the pipe.
    let (exe, argv) = match egress {
        None => (plain_path(program), args.to_vec()),
        Some((port, b)) => {
            let mut a = vec![
                "--port".to_string(),
                port.to_string(),
                "--pipe".to_string(),
                b.socket.to_string_lossy().into_owned(),
                "--".to_string(),
                plain_path(program).to_string_lossy().into_owned(),
            ];
            a.extend(args.iter().cloned());
            let Some(fwd) = &forwarder else {
                return Err("refused: the egress forwarder was not placed".to_string());
            };
            (plain_path(fwd), a)
        }
    };
    launch(c, &exe, &argv, &plain_path(&spec.cwd), &vars, limits)
        .map_err(|e| format!("refused: the agent could not start in its sandbox: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(exe: &str, args: &[&str]) -> String {
        let a: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let w = command_line(OsStr::new(exe), &a);
        String::from_utf16_lossy(&w[..w.len() - 1])
    }

    #[test]
    fn command_line_quotes_only_what_needs_it() {
        assert_eq!(
            line(r"C:\p.exe", &["write", r"C:\a b\f"]),
            r#"C:\p.exe write "C:\a b\f""#
        );
        assert_eq!(line("p", &[""]), r#"p """#);
        assert_eq!(line("p", &[r#"a"b"#]), r#"p "a\"b""#);
        assert_eq!(line("p", &[r"a b\"]), r#"p "a b\\""#);
    }

    #[test]
    fn the_git_stand_in_comes_first_on_the_agents_path() {
        let first = Path::new(r"C:\s\.citrate-sandbox\bin");
        let given = path_with_first(first, &[("Path".into(), r"C:\a;C:\b".into())]);
        assert_eq!(
            given,
            OsString::from(r"C:\s\.citrate-sandbox\bin;C:\a;C:\b")
        );
        let inherited = path_with_first(first, &[]);
        let mine = std::env::var_os("PATH").unwrap_or_default();
        assert!(inherited
            .to_string_lossy()
            .starts_with(r"C:\s\.citrate-sandbox\bin"));
        assert!(inherited
            .to_string_lossy()
            .ends_with(&*mine.to_string_lossy()));
    }

    #[test]
    fn a_missing_or_relative_stand_in_is_refused() {
        let home = std::env::temp_dir();
        assert!(git_stand_in(Path::new(r"relative\refuse.exe"), &home).is_err());
        assert!(git_stand_in(Path::new(r"C:\no\such\citrate-sandbox-refuse.exe"), &home).is_err());
    }

    #[test]
    fn a_null_device_failure_reads_as_the_refusal() {
        let out = |code, err: &str| AgentOutput {
            code,
            stdout: Vec::new(),
            stderr: err.as_bytes().to_vec(),
        };
        let git = "fatal: could not open '/dev/null' for reading and writing: Permission denied\n";
        assert_eq!(
            out(Some(128), git).refusal(),
            Some(NEEDS_GIT_OR_NULL_DEVICE)
        );
        assert_eq!(
            out(Some(0), git).refusal(),
            None,
            "a success is never a refusal"
        );
        assert_eq!(out(Some(1), "fatal: something else\n").refusal(), None);
    }

    #[test]
    fn env_block_keeps_only_the_allowlist_and_overrides() {
        std::env::set_var("CITRATE_WSB_UNIT_SENTINEL", "secret-value");
        let b = env_block(&[
            ("home".into(), r"C:\s".into()),
            ("HOME".into(), r"C:\t".into()),
        ]);
        assert_eq!(&b[b.len() - 2..], &[0, 0]);
        let text = String::from_utf16_lossy(&b);
        let names: Vec<String> = text
            .split('\0')
            .filter_map(|e| e.split_once('=').map(|(k, _)| k.to_ascii_uppercase()))
            .collect();
        assert!(!names.contains(&"CITRATE_WSB_UNIT_SENTINEL".to_string()));
        assert!(names.contains(&"SYSTEMROOT".to_string()));
        assert_eq!(names.iter().filter(|n| *n == "HOME").count(), 1);
        assert!(text.contains(r"HOME=C:\t"), "the later override wins");
    }

    #[test]
    fn plain_path_strips_only_the_verbatim_prefix() {
        assert_eq!(
            plain_path(Path::new(r"\\?\C:\a\b")),
            PathBuf::from(r"C:\a\b")
        );
        assert_eq!(
            plain_path(Path::new(r"\\?\UNC\srv\share\x")),
            PathBuf::from(r"\\srv\share\x")
        );
        assert_eq!(plain_path(Path::new(r"C:\a")), PathBuf::from(r"C:\a"));
        assert_eq!(
            plain_path(Path::new(r"\\?\Volume{x}\a")),
            PathBuf::from(r"\\?\Volume{x}\a")
        );
    }

    #[test]
    fn profile_names_are_unique_and_short() {
        let a = profile_name("session-with-a-very-long-id-and-odd/chars");
        let b = profile_name("session-with-a-very-long-id-and-odd/chars");
        assert_ne!(a, b);
        assert!(a.len() <= 64, "{a}");
        assert!(!a.contains('/'));
    }

    #[test]
    fn parse_aces_refuses_what_does_not_fit() {
        let mut acl = vec![2u8, 0, 0, 0, 0, 0, 0, 0];
        acl.extend([0u8, 0, 12, 0, 1, 0, 0, 0, 9, 9, 9, 9]);
        assert_eq!(parse_aces(&acl, 1).expect("one").len(), 1);
        assert!(
            parse_aces(&acl, 2).is_err(),
            "a second ACE that is not there"
        );
        let mut short = acl.clone();
        short[10] = 2;
        assert!(
            parse_aces(&short, 1).is_err(),
            "an ACE smaller than its header"
        );
        let mut long = acl.clone();
        long[10] = 40;
        assert!(parse_aces(&long, 1).is_err(), "an ACE past the end");
    }

    #[test]
    fn isolation_drops_container_aces_and_refuses_what_it_cannot_read() {
        let ace = |t: u8, flags: u8, sid: &[u8]| {
            let mut a = vec![t, flags];
            a.extend(((8 + sid.len()) as u16).to_le_bytes());
            a.extend(READ_MASK.to_le_bytes());
            a.extend(sid);
            a
        };
        let mine = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let other = [1u8, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0];
        let list = vec![
            ace(1, 0, &other),
            ace(0, INHERITED_ACE as u8, &mine),
            ace(0, INHERITED_ACE as u8, &ALL_PACKAGES[0]),
            ace(0, INHERITED_ACE as u8, &other),
        ];
        let kept = cut_off(list, |s| s == mine || ALL_PACKAGES.iter().any(|a| s == a)).expect("ok");
        assert_eq!(
            kept.len(),
            2,
            "the container's and all packages' ACEs are gone"
        );
        assert!(
            kept.iter().all(|a| a[1] & INHERITED_ACE as u8 == 0),
            "made explicit"
        );
        assert_eq!(kept[0][0], 1, "order kept: the deny first");
        for t in UNPARSED_ALLOW_TYPES {
            let r = cut_off(vec![ace(t, 0, &other)], |_| false);
            assert!(r.is_err(), "allow type {t} fails closed");
        }
    }

    #[test]
    fn a_journal_reads_back_and_tolerates_a_torn_last_line() {
        let w = wide(OsStr::new(r"C:\w"));
        let p = hex16(&w);
        let text = format!(
            "{{\"profile\":\"citrate.agent.1\",\"sid\":\"S-1-15-2-1-2-3-4-5-6-7\"}}\n\
             {{\"grant\":\"{p}\"}}\n\
             {{\"isolate\":\"{p}\",\"was_protected\":false,\"explicit\":[\"0001\"]}}\n\
             {{\"grant\":\"0"
        );
        let j = parse_journal(&text).expect("journal");
        assert_eq!(j.profile, "citrate.agent.1");
        assert!(!j.sid.is_empty());
        assert_eq!(j.grants, vec![w.clone()]);
        assert_eq!(j.isolated.len(), 1);
        assert_eq!(j.isolated[0].explicit, vec![vec![0u8, 1]]);
        assert!(
            parse_journal("{\"grant\":\"00\"}").is_err(),
            "no header, no journal"
        );
        assert_eq!(unhex16(&p), Some(w));
    }

    #[test]
    fn a_damaged_journal_is_not_replayed() {
        let w = wide(OsStr::new(r"C:\w"));
        let p = hex16(&w);
        let head = "{\"profile\":\"citrate.agent.1\",\"sid\":\"S-1-15-2-1-2-3-4-5-6-7\"}";
        // A bad line that is not the last cannot be a torn write.
        let middle = format!("{head}\n{{\"grant\":\"0\n{{\"grant\":\"{p}\"}}\n");
        assert_eq!(
            parse_journal(&middle).err().as_deref(),
            Some("line 2 is damaged")
        );
        // A complete line with a value that does not decode.
        let bad = format!("{head}\n{{\"grant\":\"zz\"}}\n");
        assert_eq!(
            parse_journal(&bad).err().as_deref(),
            Some("line 2 is damaged")
        );
        // A line of a kind recovery does not know.
        let unknown = format!("{head}\n{{\"other\":1}}\n");
        assert!(parse_journal(&unknown).is_err());
        // A torn header is no journal, not a torn last line.
        assert!(parse_journal("{\"profile\":\"citr").is_err());
        assert!(parse_journal("").is_err());
        // Control: the same journal without the damage reads back.
        let ok = format!("{head}\n{{\"grant\":\"{p}\"}}\n");
        assert_eq!(parse_journal(&ok).expect("journal").grants, vec![w]);
    }

    #[test]
    fn a_running_agent_can_move_to_another_thread() {
        fn send<T: Send>() {}
        send::<WindowsAgent>();
        send::<Container>();
    }

    #[test]
    fn masks_never_let_the_agent_change_permissions() {
        use windows_sys::Win32::Storage::FileSystem::{WRITE_DAC, WRITE_OWNER};
        for m in [WRITE_MASK, READ_MASK] {
            assert_eq!(m & (WRITE_DAC | WRITE_OWNER), 0);
        }
        // Delete-child would let the agent remove a protected file through its folder.
        assert_eq!(
            WRITE_MASK & windows_sys::Win32::Storage::FileSystem::FILE_DELETE_CHILD,
            0
        );
    }
}
