//! L2-WP11a spike (not shipped, not linked by any production crate): can a Windows agent
//! process be confined the way Seatbelt and bubblewrap confine it on macOS and Linux?
//!
//! Candidates measured by `tests/appcontainer.rs` on the `windows-latest` CI runner:
//!
//! - **AppContainer plus a Job Object** ([`AppContainer`]): a per-session AppContainer profile
//!   with **no capabilities** (in particular no `internetClient`,
//!   `internetClientServer` or `privateNetworkClientServer`). The container SID is granted
//!   access only to the folders the session may use ([`AppContainer::grant`]); everything
//!   else is denied by the access check, because an AppContainer token matches an ACE only
//!   when the ACE names its SID, `ALL APPLICATION PACKAGES`, or a capability it holds. The
//!   process is created suspended, put in a Job Object with `KILL_ON_JOB_CLOSE`, then resumed.
//! - **A low-integrity token** ([`run_low_integrity`]): the caller's own token with its
//!   mandatory label lowered to Low. Measured only to record why it is not a sandbox.
//! - **No isolation** ([`run_unsandboxed`]): the same Job Object launch with the caller's
//!   token. This is today's Windows backend (E-12) and the control for every measurement.
//!
//! A future egress proxy channel is prototyped as a named pipe ([`PipeRelay`]) whose security
//! descriptor grants the container SID read and write and carries a Low mandatory label, so a
//! sandboxed process can reach it although it has no network.
//!
//! An AppContainer child never inherits the parent's environment: it gets only the variables
//! in [`CONTAINER_ENV`] plus the caller's overrides, so a token in the developer's shell does
//! not cross the sandbox boundary. The control and Low-integrity launches inherit everything.
#![cfg(windows)]

use std::ffi::{c_void, OsStr};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, LocalFree, DUPLICATE_SAME_ACCESS, ERROR_PIPE_CONNECTED, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SDDL_REVISION_1, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, FreeSid, GetLengthSid, GetTokenInformation, SecurityImpersonation,
    SetTokenInformation, TokenIntegrityLevel, TokenIsAppContainer, TokenPrimary, ACL,
    DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW, STARTUPINFOW,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`: the profile exists from an earlier run.
const HRESULT_ALREADY_EXISTS: i32 = 0x800700B7_u32 as i32;

/// The only parent variables an AppContainer child receives (names compared ignoring case):
/// what Windows programs need to start, all of them system names or folder paths, none of
/// which holds a credential. Everything else, API tokens included, is dropped; callers add
/// what a session needs as overrides. The profile folders are required: with them missing,
/// `CreateProcessW` refuses an AppContainer launch with `ERROR_ENVVAR_NOT_FOUND` (203), as
/// measured on the runner.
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
    "CommonProgramFiles",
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

/// Exit code given to a process ended because its run timed out.
const TIMED_OUT_EXIT_CODE: u32 = 1;

/// What a grant lets the container do in a folder (inherited by everything inside it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read, write, create, delete: the session worktree and scratch HOME.
    Full,
    /// Read and execute: toolchain and system folders a program needs to start.
    ReadExecute,
}

/// A per-session AppContainer profile with no capabilities. Dropping it deletes the profile.
pub struct AppContainer {
    name: Vec<u16>,
    sid: PSID,
}

// SAFETY: the SID is an immutable heap allocation owned by this value; nothing else frees it.
unsafe impl Send for AppContainer {}
// SAFETY: as above; every method only reads the SID.
unsafe impl Sync for AppContainer {}

impl AppContainer {
    /// Create (or reuse, after a crash left it behind) the profile `name` (at most 64
    /// characters) and derive its SID.
    pub fn create(name: &str) -> io::Result<Self> {
        let w = wide(OsStr::new(name));
        let mut sid: PSID = null_mut();
        // SAFETY: `w` is NUL-terminated and outlives the call; no capabilities are passed
        // (null, count 0); `sid` receives a SID freed with FreeSid in Drop.
        let hr = unsafe {
            CreateAppContainerProfile(w.as_ptr(), w.as_ptr(), w.as_ptr(), null(), 0, &mut sid)
        };
        if hr == HRESULT_ALREADY_EXISTS {
            // SAFETY: as above.
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(w.as_ptr(), &mut sid) };
            if hr < 0 {
                return Err(hresult("DeriveAppContainerSidFromAppContainerName", hr));
            }
        } else if hr < 0 {
            return Err(hresult("CreateAppContainerProfile", hr));
        }
        Ok(Self { name: w, sid })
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

    /// Add an inheritable allow ACE for the container SID to `path` (a directory).
    pub fn grant(&self, path: &Path, access: Access) -> io::Result<()> {
        let mask = match access {
            Access::Full => FILE_ALL_ACCESS,
            Access::ReadExecute => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        };
        let p = wide(path.as_os_str());
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `p` is NUL-terminated; `dacl` points into `sd`, which is freed below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                p.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: self.sid.cast(),
            },
        };
        let mut new_dacl: *mut ACL = null_mut();
        // SAFETY: one valid entry; `dacl` is valid while `sd` is alive; `new_dacl` is freed
        // below.
        let rc = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
        // SAFETY: `sd` was allocated by GetNamedSecurityInfoW and is no longer used.
        unsafe { LocalFree(sd) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        // SAFETY: `p` is NUL-terminated; `new_dacl` is a valid ACL.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                p.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null(),
            )
        };
        // SAFETY: `new_dacl` was allocated by SetEntriesInAclW.
        unsafe { LocalFree(new_dacl.cast()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }

    /// Run `exe args` inside this container (and a Job Object) with `cwd` as its current
    /// directory; return its exit code. The process is checked to hold an AppContainer token
    /// before it is resumed; if it does not, it is killed and the run is refused.
    pub fn run(
        &self,
        exe: &Path,
        args: &[&OsStr],
        cwd: &Path,
        timeout: Duration,
    ) -> io::Result<u32> {
        self.run_with_env(exe, args, cwd, &[], timeout)
    }

    /// [`AppContainer::run`] with these variables added to (or replacing, ignoring case) the
    /// [`CONTAINER_ENV`] allowlist, for example a scratch `HOME` inside a granted folder.
    pub fn run_with_env(
        &self,
        exe: &Path,
        args: &[&OsStr],
        cwd: &Path,
        env: &[(&OsStr, &OsStr)],
        timeout: Duration,
    ) -> io::Result<u32> {
        let caps = SECURITY_CAPABILITIES {
            AppContainerSid: self.sid,
            Capabilities: null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        launch(exe, args, cwd, env, timeout, Isolation::AppContainer(&caps))
    }
}

impl Drop for AppContainer {
    fn drop(&mut self) {
        // SAFETY: `name` is NUL-terminated; `sid` came from CreateAppContainerProfile or
        // DeriveAppContainerSidFromAppContainerName and is freed exactly once here.
        unsafe {
            DeleteAppContainerProfile(self.name.as_ptr());
            FreeSid(self.sid);
        }
    }
}

/// Run `exe args` in a Job Object with the caller's own token: today's Windows backend, and
/// the control for every measurement.
pub fn run_unsandboxed(
    exe: &Path,
    args: &[&OsStr],
    cwd: &Path,
    timeout: Duration,
) -> io::Result<u32> {
    launch(exe, args, cwd, &[], timeout, Isolation::None)
}

/// Run `exe args` in a Job Object with the caller's token lowered to Low integrity.
pub fn run_low_integrity(
    exe: &Path,
    args: &[&OsStr],
    cwd: &Path,
    timeout: Duration,
) -> io::Result<u32> {
    let mut own: HANDLE = null_mut();
    // SAFETY: the pseudo-handle of the current process is always valid; `own` is checked.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut own) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `own` is a fresh token handle nothing else owns.
    let own = unsafe { OwnedHandle::from_raw_handle(own as RawHandle) };
    let mut dup: HANDLE = null_mut();
    // SAFETY: `own` is valid and opened with TOKEN_DUPLICATE; `dup` is checked.
    let ok = unsafe {
        DuplicateTokenEx(
            own.as_raw_handle() as HANDLE,
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut dup,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup` is a fresh token handle nothing else owns.
    let dup = unsafe { OwnedHandle::from_raw_handle(dup as RawHandle) };
    let low = wide(OsStr::new("S-1-16-4096"));
    let mut sid: PSID = null_mut();
    // SAFETY: `low` is NUL-terminated; `sid` is LocalAlloc'd and freed below.
    if unsafe { ConvertStringSidToSidW(low.as_ptr(), &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    // SAFETY: `label` and the SID it points at are valid for the call; the length covers both.
    let ok = unsafe {
        SetTokenInformation(
            dup.as_raw_handle() as HANDLE,
            TokenIntegrityLevel,
            (&label as *const TOKEN_MANDATORY_LABEL).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid),
        )
    };
    let err = io::Error::last_os_error();
    // SAFETY: `sid` was allocated by ConvertStringSidToSidW and is no longer referenced.
    unsafe { LocalFree(sid) };
    if ok == 0 {
        return Err(err);
    }
    launch(
        exe,
        args,
        cwd,
        &[],
        timeout,
        Isolation::Token(dup.as_raw_handle() as HANDLE),
    )
}

enum Isolation<'a> {
    None,
    AppContainer(&'a SECURITY_CAPABILITIES),
    Token(HANDLE),
}

/// Frees an initialised proc-thread attribute list.
struct AttrList {
    buf: Vec<usize>,
}

impl AttrList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a null list with a size out-pointer asks for the required size (the call
        // fails with ERROR_INSUFFICIENT_BUFFER by design).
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
        Ok(Self { buf })
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `new` and is deleted exactly once.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

fn launch(
    exe: &Path,
    args: &[&OsStr],
    cwd: &Path,
    env: &[(&OsStr, &OsStr)],
    timeout: Duration,
    iso: Isolation<'_>,
) -> io::Result<u32> {
    let app = wide(exe.as_os_str());
    let block = match iso {
        // Never the parent's environment inside the container, even with no overrides.
        Isolation::AppContainer(_) => Some(env_block(Some(CONTAINER_ENV), env)),
        _ => (!env.is_empty()).then(|| env_block(None, env)),
    };
    let env_ptr: *const c_void = block.as_ref().map_or(null(), |b| b.as_ptr().cast());
    let mut cmdline = command_line(exe.as_os_str(), args);
    let dir = wide(cwd.as_os_str());
    let mut attrs = None;
    let mut si = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        },
        lpAttributeList: null_mut(),
    };
    let mut flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    if block.is_some() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    if let Isolation::AppContainer(caps) = iso {
        let mut list = AttrList::new(1)?;
        // SAFETY: the list is initialised for one attribute; `caps` outlives the process
        // creation below (it is borrowed for this whole function).
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (caps as *const SECURITY_CAPABILITIES).cast::<c_void>(),
                size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = list.ptr();
        flags |= EXTENDED_STARTUPINFO_PRESENT;
        attrs = Some(list);
    }
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: every string is NUL-terminated and outlives the call; `cmdline` is mutable as
    // CreateProcess requires; no handles are inherited; `si` (and its attribute list, held in
    // `attrs`) is valid for the call.
    let ok = unsafe {
        match iso {
            Isolation::Token(token) => CreateProcessAsUserW(
                token,
                app.as_ptr(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                env_ptr,
                dir.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            ),
            _ => CreateProcessW(
                app.as_ptr(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                env_ptr,
                dir.as_ptr(),
                (&si as *const STARTUPINFOEXW).cast(),
                &mut pi,
            ),
        }
    };
    drop(attrs);
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles are fresh and owned only here.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess as RawHandle),
            OwnedHandle::from_raw_handle(pi.hThread as RawHandle),
        )
    };
    if let Isolation::AppContainer(_) = iso {
        // Fail closed: a launch that silently dropped the attribute list (for example without
        // EXTENDED_STARTUPINFO_PRESENT, the red commit of this spike) must never run.
        match token_is_app_container(process.as_raw_handle() as HANDLE) {
            Ok(true) => {}
            Ok(false) => {
                kill(&process);
                return Err(io::Error::other(
                    "the child does not hold an AppContainer token; refusing to run it",
                ));
            }
            Err(e) => {
                kill(&process);
                return Err(e);
            }
        }
    }
    let job = match new_job() {
        Ok(j) => j,
        Err(e) => {
            kill(&process);
            return Err(e);
        }
    };
    // SAFETY: both handles are valid.
    if unsafe {
        AssignProcessToJobObject(
            job.as_raw_handle() as HANDLE,
            process.as_raw_handle() as HANDLE,
        )
    } == 0
    {
        let e = io::Error::last_os_error();
        kill(&process);
        return Err(e);
    }
    // SAFETY: the thread handle is valid (the process was created suspended).
    if unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: the process handle is valid.
    match unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, ms) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            // SAFETY: the job handle is valid.
            unsafe { TerminateJobObject(job.as_raw_handle() as HANDLE, TIMED_OUT_EXIT_CODE) };
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sandboxed run timed out",
            ));
        }
        _ => return Err(io::Error::last_os_error()),
    }
    let mut code = 0u32;
    // SAFETY: the process handle is valid and the process has exited.
    if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(code)
}

/// Whether the primary token of `process` is an AppContainer token.
fn token_is_app_container(process: HANDLE) -> io::Result<bool> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `process` is a valid process handle; `token` is checked.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh handle nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
    let mut is_ac = 0u32;
    let mut len = 0u32;
    // SAFETY: the output buffer is a correctly sized u32 that outlives the call.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenIsAppContainer,
            (&mut is_ac as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(is_ac != 0)
}

/// A Unicode environment block: the parent's variables (all of them, or only those named in
/// `allow`) with `overrides` applied (names compared ignoring ASCII case, as Windows does),
/// sorted, double-NUL terminated.
fn env_block(allow: Option<&[&str]>, overrides: &[(&OsStr, &OsStr)]) -> Vec<u16> {
    let key = |k: &OsStr| k.to_string_lossy().to_ascii_uppercase();
    let allowed = |k: &OsStr| allow.is_none_or(|a| a.iter().any(|n| key(OsStr::new(n)) == key(k)));
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| allowed(k) && !overrides.iter().any(|(o, _)| key(o) == key(k)))
        .collect();
    vars.extend(
        overrides
            .iter()
            .map(|(k, v)| (k.to_os_string(), v.to_os_string())),
    );
    vars.sort_by_key(|(k, _)| key(k));
    let mut out = Vec::new();
    for (k, v) in vars {
        out.extend(k.encode_wide());
        out.push(b'=' as u16);
        out.extend(v.encode_wide());
        out.push(0);
    }
    out.push(0);
    out
}

fn new_job() -> io::Result<OwnedHandle> {
    // SAFETY: default security, unnamed job; the result is checked.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh handle nothing else owns.
    let job = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `info` is a correctly sized, initialised structure that outlives the call.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

fn kill(process: &OwnedHandle) {
    use windows_sys::Win32::System::Threading::TerminateProcess;
    // SAFETY: the process handle is valid; the process is suspended and never ran.
    unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, TIMED_OUT_EXIT_CODE) };
}

/// A one-connection named-pipe server reachable from the given container: the prototype of
/// the channel a sandboxed agent would use to reach the egress proxy without any network.
pub struct PipeRelay {
    name: String,
    handle: OwnedHandle,
}

impl PipeRelay {
    /// Create `\\.\pipe\<leaf>` with a DACL granting SYSTEM, Administrators and the owner full
    /// access and the container SID read and write, labelled Low so the Low-integrity
    /// container may write to it. Remote clients are rejected, and creation fails if any
    /// instance of the name already exists (no squatting by a process that got there first).
    /// The DACL admits the owner's other processes too, so a real relay must also check a
    /// per-session token on every connection (L2-WP10).
    pub fn listen(leaf: &str, container: &AppContainer) -> io::Result<Self> {
        let name = format!(r"\\.\pipe\{leaf}");
        let sddl = format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGW;;;{})S:(ML;;NW;;;LW)",
            container.sid_string()?
        );
        let sddl = wide(OsStr::new(&sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` is LocalAlloc'd and freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wname = wide(OsStr::new(&name));
        // SAFETY: `wname` is NUL-terminated; `sa` and its descriptor are valid for the call.
        let raw = unsafe {
            CreateNamedPipeW(
                wname.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64,
                64,
                0,
                &sa,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: `sd` was allocated by the conversion above and is no longer used.
        unsafe { LocalFree(sd) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(err);
        }
        // SAFETY: `raw` is a fresh pipe handle nothing else owns.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
        Ok(Self { name, handle })
    }

    /// The full pipe path a client opens.
    pub fn path(&self) -> &str {
        &self.name
    }

    /// Serve one client on a thread: read 4 bytes, answer `pong`, return what was read. The
    /// wait is bounded: if no client connects, or a client stops before sending 4 bytes, within
    /// `timeout`, the pending pipe I/O is cancelled and the thread returns an error.
    pub fn serve_once(self, timeout: Duration) -> io::Result<JoinHandle<io::Result<Vec<u8>>>> {
        let done = Arc::new(AtomicBool::new(false));
        let server_done = done.clone();
        let server = std::thread::spawn(move || {
            let r = self.serve();
            server_done.store(true, Ordering::SeqCst);
            r
        });
        // The watchdog owns its own handle to the server thread, so it never touches a handle
        // the caller may close by joining.
        let mut dup: HANDLE = null_mut();
        // SAFETY: the source handle is the live server thread's; `dup` is checked.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                server.as_raw_handle() as HANDLE,
                GetCurrentProcess(),
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a fresh handle owned only by the watchdog.
        let dup = unsafe { OwnedHandle::from_raw_handle(dup as RawHandle) };
        let deadline = Instant::now() + timeout;
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                if Instant::now() >= deadline {
                    // SAFETY: `dup` is a valid thread handle; cancelling I/O the thread is not
                    // waiting on is harmless, so this repeats until the thread has returned.
                    unsafe { CancelSynchronousIo(dup.as_raw_handle() as HANDLE) };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        Ok(server)
    }

    fn serve(self) -> io::Result<Vec<u8>> {
        // SAFETY: the pipe handle is valid; synchronous (no OVERLAPPED).
        let ok = unsafe { ConnectNamedPipe(self.handle.as_raw_handle() as HANDLE, null_mut()) };
        // SAFETY: reads the calling thread's last error.
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            return Err(io::Error::last_os_error());
        }
        let mut file = std::fs::File::from(self.handle);
        let mut got = [0u8; 4];
        file.read_exact(&mut got)?;
        file.write_all(b"pong")?;
        Ok(got.to_vec())
    }
}

/// A Windows command line for `exe args` with the MSVC runtime's quoting rules.
fn command_line(exe: &OsStr, args: &[&OsStr]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for (i, a) in std::iter::once(exe).chain(args.iter().copied()).enumerate() {
        if i > 0 {
            out.push(b' ' as u16);
        }
        quote(a, &mut out);
    }
    out.push(0);
    out
}

fn quote(arg: &OsStr, out: &mut Vec<u16>) {
    let w: Vec<u16> = arg.encode_wide().collect();
    let needs = w.is_empty()
        || w.iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if !needs {
        out.extend_from_slice(&w);
        return;
    }
    out.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &c in &w {
        if c == b'\\' as u16 {
            backslashes += 1;
            continue;
        }
        if c == b'"' as u16 {
            out.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
        }
        backslashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2));
    out.push(b'"' as u16);
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn hresult(call: &str, hr: i32) -> io::Error {
    io::Error::other(format!("{call} failed: HRESULT {:#010x}", hr as u32))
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
    fn this_test_process_is_not_an_app_container() {
        // SAFETY: the pseudo-handle of the current process is always valid.
        let me = unsafe { GetCurrentProcess() };
        assert!(!token_is_app_container(me).expect("query own token"));
    }

    #[test]
    fn env_block_replaces_ignoring_case_and_is_double_nul_terminated() {
        let b = env_block(None, &[(OsStr::new("home"), OsStr::new(r"C:\scratch"))]);
        assert_eq!(&b[b.len() - 2..], &[0, 0]);
        let text = String::from_utf16_lossy(&b);
        let homes: Vec<&str> = text
            .split('\0')
            .filter(|e| e.to_ascii_uppercase().starts_with("HOME="))
            .collect();
        assert_eq!(homes, vec![r"home=C:\scratch"]);
    }

    #[test]
    fn container_env_block_keeps_only_the_allowlist_and_overrides() {
        std::env::set_var("CITRATE_WSB_UNIT_SENTINEL", "secret-value");
        let names = |b: Vec<u16>| -> Vec<String> {
            String::from_utf16_lossy(&b)
                .split('\0')
                .filter_map(|e| e.split_once('=').map(|(k, _)| k.to_ascii_uppercase()))
                .collect()
        };
        let all = names(env_block(None, &[]));
        assert!(all.contains(&"CITRATE_WSB_UNIT_SENTINEL".to_string()));
        let inside = names(env_block(
            Some(CONTAINER_ENV),
            &[(OsStr::new("HOME"), OsStr::new(r"C:\scratch"))],
        ));
        assert!(!inside.contains(&"CITRATE_WSB_UNIT_SENTINEL".to_string()));
        assert!(inside.contains(&"HOME".to_string()));
        assert!(inside.contains(&"SYSTEMROOT".to_string()));
        let allow: Vec<String> = CONTAINER_ENV
            .iter()
            .map(|n| n.to_ascii_uppercase())
            .collect();
        assert!(
            inside.iter().all(|k| k == "HOME" || allow.contains(k)),
            "{inside:?}"
        );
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
}
