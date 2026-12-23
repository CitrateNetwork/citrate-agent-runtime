//! The OS sandbox around a whole agent process (L2-WP09): not one allowlisted command, but a
//! coding agent (Hermes, Codex, Claude Agent and the rest) that runs for a whole session.
//!
//! What the agent process gets ([`AgentSandboxSpec`]):
//!
//! - **Writes** only in the session worktree, its scratch HOME, the harness's own state folders,
//!   and (for a git worktree) the worktree's admin folder in the shared repository
//!   (`<repo>/.git/worktrees/<id>`; its pointer files, `HEAD` and the index stay read only).
//! - **Reads** of those, the system and toolchain folders a program needs to start
//!   ([`crate::sandbox::MACOS_SYSTEM_READ`] less `/dev`, [`crate::sandbox::LINUX_SYSTEM_READ`];
//!   on macOS only the device nodes in [`MACOS_DEVICE_READ`]), the extra read
//!   roots the caller names (the harness install, toolchains), and the shared git folder
//!   (`<repo>/.git`), read only.
//! - **Never**: the member's other files, the keychain, the wallet vault, node data or Citrate app
//!   data. Reads are default-deny, so those are out of reach unless they sit inside an allowed
//!   root; the caller lists them as deny roots anyway and they are denied (or masked) on top of
//!   every allow, so a deny root inside a read root stays unreadable.
//! - **No network**, except TCP to the session's egress relay on 127.0.0.1 when the spec names
//!   its port ([`AgentSandboxSpec::egress_port`], `agent-egress`, L2-WP10). macOS: one Seatbelt
//!   rule, outbound TCP to `localhost:<port>`. Linux: the network stays unshared; the relay's
//!   bridge socket and the `citrate-egress-forward` program ([`EgressBridge`]) are bound in, and
//!   the agent runs under the forwarder, which listens on 127.0.0.1:<port> inside the namespace
//!   and forwards to the socket. A port without a bridge is refused on Linux. Without a port, no
//!   network at all.
//!
//! Protections inside the writable folders, on top of the allows (the same ones the per-command
//! runner enforces, `crate::sandbox`, and the Windows ADR names for L2-WP11b):
//!
//! - The worktree's `.git` (the pointer file of a git worktree, or a folder) cannot be written,
//!   replaced, moved or linked over: a pointer aimed at an agent-made git folder would make Core's
//!   own git (outside the sandbox) read agent-written config. On macOS no `.git` anywhere in the
//!   worktree can be written (case-insensitively), so the agent cannot `git init` there either.
//! - The admin folder's `commondir`, `gitdir`, `config.worktree`, `locked`, `HEAD` and index
//!   cannot be written, and its `info` folder is read only. `commondir`, `gitdir`, `HEAD` and the
//!   index must exist as plain files at launch (a spec without one is refused), so none can be
//!   created from inside the sandbox either.
//! - The shared git folder is read only: its config, hooks, refs and objects included. A git
//!   commit inside the sandbox therefore fails; the session's changes stay in the worktree for
//!   Core to review and keep at close (L1-WP04).
//! - macOS: no hook file other than git's own `*.sample` files, and no removing, moving or
//!   linking over a hooks folder, anywhere in the writable folders. Linux: hooks folders that
//!   exist at launch in the scratch HOME and state folders are read only; a repository the agent
//!   creates later inside its own folders can hold hooks (Core runs git only in the worktree and
//!   the shared repository, with hooks off on its command line).
//! - `.env*` files are neither readable nor writable, except `.env.example` and `.env.sample`
//!   (macOS: at any depth and in any letter case; Linux: only the ones at the top of the worktree
//!   when the session starts; nested ones are not masked).
//!
//! Backends: macOS Seatbelt (`sandbox-exec`, a `(deny default)` profile with every path passed
//! as a `-D` parameter, never spliced into the profile text) and Linux bubblewrap (fresh
//! namespaces with networking unshared, a user namespace in which the agent is [`AGENT_ID`] inside
//! and the member's own non-root user outside (the launch is refused where that cannot be set up,
//! and always while Core runs as root), every capability dropped, a
//! read-only `/proc`, only the named `/etc` files ([`crate::sandbox::LINUX_ETC_READ`]), a new
//! session so the agent cannot push input into a terminal, `--die-with-parent`, and only the
//! session folders bound writable). Windows has no
//! backend until L2-WP11b (AppContainer, ADR-2026-11-28): [`agent_command`] is never reached
//! there because [`crate::sandbox::detect`] reports the backend unavailable.
//!
//! Every check in [`AgentSandboxSpec::validate`] runs before anything starts; a spec that fails
//! one is refused (fail closed).

use crate::sandbox::{
    Backend, SandboxSummary, LINUX_ETC_READ, LINUX_SYSTEM_READ, MACOS_SYSTEM_READ,
};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// A git worktree's link to the shared repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLink {
    /// The shared git folder (`<repo>/.git`): readable, never writable.
    pub common_dir: PathBuf,
    /// This worktree's admin folder (`<common_dir>/worktrees/<id>`): writable, except the files
    /// that point git elsewhere.
    pub admin_dir: PathBuf,
}

/// The Linux channel to the session relay (`agent-egress` bridge): the host-side socket and the
/// forwarder program, both bound into the sandbox at fixed paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressBridge {
    /// The bridge's Unix socket (`citrate_agent_egress::bridge::UnixBridge`).
    pub socket: PathBuf,
    /// The `citrate-egress-forward` executable.
    pub forwarder: PathBuf,
}

/// Where the bridge socket and the forwarder appear inside the Linux sandbox.
pub const EGRESS_SOCKET_IN: &str = "/.citrate-egress/egress.sock";
pub const EGRESS_FORWARD_IN: &str = "/.citrate-egress/forward";

/// Everything the sandbox needs for one agent process. Every path is absolute and canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSandboxSpec {
    /// The session worktree (or the session folder when there is no git): writable.
    pub worktree: PathBuf,
    /// Set when `worktree` is a git worktree of a shared repository.
    pub git: Option<GitLink>,
    /// The session's scratch HOME and TMPDIR: writable.
    pub scratch_home: PathBuf,
    /// The harness's own state folders (for example a `CODEX_HOME`): writable.
    pub state_dirs: Vec<PathBuf>,
    /// Folders (or files) beyond the system set the agent may read: its install, toolchains.
    pub read_roots: Vec<PathBuf>,
    /// Folders (or files) that are never readable or writable, even inside another root:
    /// Citrate app data, the wallet vault, node data, the keychain. They need not exist.
    pub deny_roots: Vec<PathBuf>,
    /// Where the agent starts: inside `worktree`.
    pub cwd: PathBuf,
    /// The session's egress relay port on 127.0.0.1 (`agent-egress`), the agent's only network
    /// route. `None`: no network.
    pub egress_port: Option<u16>,
    /// Linux: the channel to that relay (required with a port on bubblewrap; unused on macOS).
    pub egress_bridge: Option<EgressBridge>,
}

/// Admin-folder files that point git somewhere else, name the session's branch (`HEAD`) or hold
/// its index; never writable from the sandbox. (Core keeps the session's branch from its own record
/// at close, never from `HEAD`.)
pub(crate) const ADMIN_PROTECTED: &[&str] = &[
    "commondir",
    "gitdir",
    "config.worktree",
    "locked",
    "HEAD",
    "index",
];

/// Of those, the ones every linked worktree has; a spec whose admin folder lacks one (or holds a
/// link in its place) is refused, so the agent can never create one from inside the sandbox.
const ADMIN_REQUIRED: &[&str] = &["commondir", "gitdir", "HEAD", "index"];

/// The admin folder's `info` folder (per-worktree settings such as `sparse-checkout`): read only,
/// and never a link.
pub(crate) const ADMIN_INFO: &str = "info";

/// The unprivileged user and group the agent is inside the Linux sandbox (`nobody`).
pub const AGENT_ID: &str = "65534";

/// A Unix socket (never on Windows, whose relay channel is a named pipe, ADR-2026-11-28).
fn is_socket(m: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        m.file_type().is_socket()
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        false
    }
}

/// `\\.\pipe\<leaf>` with a leaf of letters, digits, `.`, `-` and `_` only (the names
/// `agent-egress` PipeBridge accepts).
fn is_session_pipe(p: &Path) -> bool {
    p.to_str()
        .and_then(|s| s.strip_prefix(r"\\.\pipe\"))
        .is_some_and(|leaf| {
            !leaf.is_empty()
                && leaf.len() <= 200
                && leaf
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
        })
}

fn is_canonical_existing(p: &Path) -> bool {
    p.is_absolute() && std::fs::canonicalize(p).map(|c| c == p).unwrap_or(false)
}

/// Absolute, no `.` or `..` parts, and not the file system root. On Windows the drive or `\\?\`
/// prefix that canonical paths carry is part of an absolute path.
fn is_plain_absolute(p: &Path) -> bool {
    p.is_absolute()
        && p.parent().is_some()
        && p.components().all(|c| {
            matches!(
                c,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        })
}

fn within(p: &Path, root: &Path) -> bool {
    p.starts_with(root)
}

impl AgentSandboxSpec {
    /// The folders the agent may write, in bind order.
    pub fn write_roots(&self) -> Vec<PathBuf> {
        let mut w = Vec::new();
        if let Some(g) = &self.git {
            w.push(g.admin_dir.clone());
        }
        w.push(self.worktree.clone());
        w.push(self.scratch_home.clone());
        w.extend(self.state_dirs.iter().cloned());
        w
    }

    /// Refuses a spec the sandbox cannot enforce as described. Runs before anything starts.
    pub fn validate(&self) -> Result<(), String> {
        let named = |what: &str, p: &Path| format!("{what} {}", p.display());
        let mut dirs: Vec<(&str, &Path)> = vec![
            ("the worktree", self.worktree.as_path()),
            ("the scratch HOME", self.scratch_home.as_path()),
            ("the start folder", self.cwd.as_path()),
        ];
        for s in &self.state_dirs {
            dirs.push(("the harness state folder", s.as_path()));
        }
        if let Some(g) = &self.git {
            dirs.push(("the shared git folder", g.common_dir.as_path()));
            dirs.push(("the worktree admin folder", g.admin_dir.as_path()));
        }
        for (what, p) in &dirs {
            if !is_plain_absolute(p) || !is_canonical_existing(p) || !p.is_dir() {
                return Err(format!(
                    "refused: {} must be an existing, absolute, canonical folder",
                    named(what, p)
                ));
            }
        }
        for r in &self.read_roots {
            if !is_plain_absolute(r) || !is_canonical_existing(r) {
                return Err(format!(
                    "refused: {} must exist and be absolute and canonical (not the root folder)",
                    named("the read root", r)
                ));
            }
        }
        for d in &self.deny_roots {
            if !is_plain_absolute(d) {
                return Err(format!(
                    "refused: {} must be absolute (not the root folder)",
                    named("the denied folder", d)
                ));
            }
            if d.exists() && !is_canonical_existing(d) {
                return Err(format!(
                    "refused: {} must be canonical",
                    named("the denied folder", d)
                ));
            }
        }
        if self.egress_port == Some(0) {
            return Err("refused: the egress relay port must not be 0".to_string());
        }
        if let Some(e) = &self.egress_bridge {
            if self.egress_port.is_none() {
                return Err("refused: an egress bridge without a relay port".to_string());
            }
            let meta = |p: &Path| {
                is_plain_absolute(p)
                    .then(|| std::fs::metadata(p).ok())
                    .flatten()
                    .filter(|_| is_canonical_existing(p))
            };
            if cfg!(windows) {
                // Windows: the channel is the session's named pipe (`agent-egress` PipeBridge),
                // which has no file-system entry to canonicalize.
                if !is_session_pipe(&e.socket) {
                    return Err(format!(
                        "refused: the egress channel {} must be a local named pipe",
                        e.socket.display()
                    ));
                }
            } else if !meta(&e.socket).is_some_and(|m| is_socket(&m)) {
                return Err(format!(
                    "refused: the egress socket {} must be an existing, canonical socket",
                    e.socket.display()
                ));
            }
            if !meta(&e.forwarder).is_some_and(|m| m.is_file()) {
                return Err(format!(
                    "refused: the egress forwarder {} must be an existing, canonical file",
                    e.forwarder.display()
                ));
            }
        }
        if !within(&self.cwd, &self.worktree) {
            return Err("refused: the agent must start inside its worktree".to_string());
        }
        let writes = self.write_roots();
        for w in &writes {
            if let Some(d) = self.deny_roots.iter().find(|d| within(w, d)) {
                return Err(format!(
                    "refused: the writable folder {} is inside the denied folder {}",
                    w.display(),
                    d.display()
                ));
            }
        }
        for r in &self.read_roots {
            if let Some(d) = self.deny_roots.iter().find(|d| within(r, d)) {
                return Err(format!(
                    "refused: the read root {} is inside the denied folder {}",
                    r.display(),
                    d.display()
                ));
            }
        }
        if let Some(g) = &self.git {
            let worktrees = g.common_dir.join("worktrees");
            if g.admin_dir.parent() != Some(worktrees.as_path()) {
                return Err(format!(
                    "refused: the worktree admin folder must be a folder of {}",
                    worktrees.display()
                ));
            }
            for w in writes.iter().filter(|w| **w != g.admin_dir) {
                if within(&g.common_dir, w) || within(w, &g.common_dir) {
                    return Err(format!(
                        "refused: the writable folder {} overlaps the shared git folder {}",
                        w.display(),
                        g.common_dir.display()
                    ));
                }
            }
            check_pointer(&self.worktree, &g.admin_dir)?;
            check_admin_files(&g.admin_dir)?;
        }
        Ok(())
    }

    /// The environment the agent's HOME, temp and XDG folders come from (all in the scratch
    /// HOME). The caller clears the rest and adds the harness's own variables.
    pub fn base_env(&self) -> Vec<(&'static str, PathBuf)> {
        let h = &self.scratch_home;
        vec![
            ("HOME", h.clone()),
            ("TMPDIR", h.clone()),
            ("XDG_CONFIG_HOME", h.join(".config")),
            ("XDG_CACHE_HOME", h.join(".cache")),
            ("XDG_DATA_HOME", h.join(".local/share")),
            ("XDG_STATE_HOME", h.join(".local/state")),
        ]
    }

    /// What the sandbox is, for the launch record and the approval surfaces.
    pub fn summary(&self, backend: &Backend) -> SandboxSummary {
        let mut w = self.write_roots();
        w.retain(|p| *p != self.scratch_home);
        let mut r = self.read_roots.clone();
        if let Some(g) = &self.git {
            r.push(g.common_dir.clone());
        }
        let mut sum = SandboxSummary::enforced(backend, &w, &r);
        if self.egress_port.is_some() {
            sum.network = "relay".to_string();
            sum.summary = sum.summary.replacen(
                "no network;",
                "network only through the session's egress relay (listed hosts);",
                1,
            );
        }
        sum
    }
}

/// The worktree's `.git` must be a plain file that points at `admin` (absolute or relative).
fn check_pointer(worktree: &Path, admin: &Path) -> Result<(), String> {
    let ptr = worktree.join(".git");
    let meta = std::fs::symlink_metadata(&ptr)
        .map_err(|e| format!("refused: cannot read the worktree's .git pointer: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("refused: the worktree's .git must be a plain pointer file".to_string());
    }
    let text = std::fs::read_to_string(&ptr)
        .map_err(|e| format!("refused: cannot read the worktree's .git pointer: {e}"))?;
    let target = text
        .trim_end_matches(['\n', '\r'])
        .strip_prefix("gitdir: ")
        .ok_or("refused: the worktree's .git pointer is not a gitdir line")?;
    let resolved = std::fs::canonicalize(worktree.join(target))
        .map_err(|e| format!("refused: the worktree's .git pointer does not resolve: {e}"))?;
    if resolved != admin {
        return Err("refused: the worktree's .git points at another git folder".to_string());
    }
    Ok(())
}

/// The admin folder holds every [`ADMIN_REQUIRED`] file as a plain file, and its `info` is a
/// real folder or absent.
fn check_admin_files(admin: &Path) -> Result<(), String> {
    for name in ADMIN_REQUIRED {
        let plain = std::fs::symlink_metadata(admin.join(name)).is_ok_and(|m| m.is_file());
        if !plain {
            return Err(format!(
                "refused: the worktree admin folder has no plain {name} file (Core launches only a complete worktree)"
            ));
        }
    }
    match std::fs::symlink_metadata(admin.join(ADMIN_INFO)) {
        Ok(m) if !m.is_dir() => Err(format!(
            "refused: the worktree admin folder's {ADMIN_INFO} is not a plain folder"
        )),
        _ => Ok(()),
    }
}

// ------------------------------------------------------------------------------------------
// Seatbelt
// ------------------------------------------------------------------------------------------

/// The system folders the agent reads on macOS: the per-command set less `/dev`. A whole session
/// gets only the device nodes below, never the folder, so the member's terminal devices
/// (`/dev/ttys*`, which the member's own processes can open) stay out of reach.
fn macos_system_read() -> impl Iterator<Item = &'static str> {
    MACOS_SYSTEM_READ.iter().copied().filter(|p| *p != "/dev")
}

/// The device nodes the agent may read on macOS (fixed names, never a caller's path).
pub const MACOS_DEVICE_READ: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/dtracehelper",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
];

/// A case-insensitive regex for a fixed ASCII name (never for a caller's path).
fn ci(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
            } else if c == '.' {
                "\\.".to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The Seatbelt profile for `spec`. Parameters: `Y<i>` system read set, `R<i>` read roots, `C`
/// shared git folder, `W` worktree, `S` scratch HOME, `T<i>` state folders, `A` admin folder,
/// `D<i>` deny roots. No path ever appears in the text.
pub fn agent_seatbelt_profile(spec: &AgentSandboxSpec) -> String {
    let mut p = String::from("(version 1)\n(deny default)\n");
    p.push_str("(allow process-fork)\n(allow process-exec)\n");
    p.push_str("(allow signal (target same-sandbox))\n(allow sysctl-read)\n");
    p.push_str("(allow file-read-metadata)\n");
    p.push_str(
        "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\") (global-name \"com.apple.system.notification_center\") (global-name \"com.apple.system.logger\"))\n",
    );
    p.push_str(
        "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))\n",
    );
    p.push_str("(allow file-read* (literal \"/\")");
    for i in 0..macos_system_read().count() {
        p.push_str(&format!(" (subpath (param \"Y{i}\"))"));
    }
    for d in MACOS_DEVICE_READ {
        p.push_str(&format!(" (literal \"{d}\")"));
    }
    // The process's own descriptors (`/dev/fd/<n>`): a duplicate of what it already holds.
    p.push_str(" (subpath \"/dev/fd\"))\n");
    if !spec.read_roots.is_empty() || spec.git.is_some() {
        p.push_str("(allow file-read*");
        for i in 0..spec.read_roots.len() {
            p.push_str(&format!(" (subpath (param \"R{i}\"))"));
        }
        if spec.git.is_some() {
            p.push_str(" (subpath (param \"C\"))");
        }
        p.push_str(")\n");
    }
    p.push_str("(allow file-read* file-write* (subpath (param \"W\")) (subpath (param \"S\"))");
    for i in 0..spec.state_dirs.len() {
        p.push_str(&format!(" (subpath (param \"T{i}\"))"));
    }
    if spec.git.is_some() {
        p.push_str(" (subpath (param \"A\"))");
    }
    p.push_str(")\n");
    p.push_str(
        "(allow file-write-data (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") (literal \"/dev/stdout\") (literal \"/dev/stderr\") (subpath \"/dev/fd\"))\n",
    );
    p.push_str("(allow file-ioctl (literal \"/dev/dtracehelper\"))\n");
    // L2-WP10: TCP to the relay's loopback port only (a number, never caller text).
    if let Some(port) = spec.egress_port {
        p.push_str(&format!(
            "(allow network-outbound (remote tcp \"localhost:{port}\"))\n"
        ));
    }
    // Protections: Seatbelt applies the last matching rule, so these follow every allow.
    let git = ci(".git");
    p.push_str(&format!(
        "(deny file-write* (require-all (subpath (param \"W\")) (regex #\"/{git}(/|$)\")))\n"
    ));
    if spec.git.is_some() {
        let names: Vec<String> = ADMIN_PROTECTED.iter().map(|n| ci(n)).collect();
        p.push_str(&format!(
            "(deny file-write* (require-all (subpath (param \"A\")) (regex #\"/({})$\")))\n",
            names.join("|")
        ));
        p.push_str(&format!(
            "(deny file-write* (require-all (subpath (param \"A\")) (regex #\"/{}(/[^/]+)?$\")))\n",
            ci(ADMIN_INFO)
        ));
    }
    let hooks = format!("/{git}/{}", ci("hooks"));
    p.push_str(&format!(
        "(deny file-write* (require-all (regex #\"{hooks}/[^/]+$\") (require-not (regex #\"\\.{}$\"))))\n",
        ci("sample")
    ));
    p.push_str(&format!("(deny file-write-unlink (regex #\"{hooks}$\"))\n"));
    p.push_str(&format!(
        "(deny file-write-create (require-all (regex #\"{hooks}$\") (vnode-type SYMLINK)))\n"
    ));
    let env = ci(".env");
    p.push_str(&format!(
        "(deny file-read* file-write* (require-all (regex #\"/{env}[^/]*$\") (require-not (regex #\"/{env}\\.({}|{})$\"))))\n",
        ci("example"),
        ci("sample")
    ));
    for i in 0..spec.deny_roots.len() {
        p.push_str(&format!(
            "(deny file-read* file-write* (subpath (param \"D{i}\")))\n"
        ));
    }
    p
}

/// The `sandbox-exec` argv (after the executable) for `program args` under `spec`.
pub fn agent_seatbelt_command(
    spec: &AgentSandboxSpec,
    program: &Path,
    args: &[String],
) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec!["-p".into(), agent_seatbelt_profile(spec).into()];
    let mut param = |k: String, v: &Path| {
        let mut s = OsString::from(format!("{k}="));
        s.push(v.as_os_str());
        a.push("-D".into());
        a.push(s);
    };
    for (i, y) in macos_system_read().enumerate() {
        param(format!("Y{i}"), Path::new(y));
    }
    for (i, r) in spec.read_roots.iter().enumerate() {
        param(format!("R{i}"), r);
    }
    if let Some(g) = &spec.git {
        param("C".to_string(), &g.common_dir);
        param("A".to_string(), &g.admin_dir);
    }
    param("W".to_string(), &spec.worktree);
    param("S".to_string(), &spec.scratch_home);
    for (i, t) in spec.state_dirs.iter().enumerate() {
        param(format!("T{i}"), t);
    }
    for (i, d) in spec.deny_roots.iter().enumerate() {
        param(format!("D{i}"), d);
    }
    a.push(program.as_os_str().to_owned());
    a.extend(args.iter().map(OsString::from));
    a
}

// ------------------------------------------------------------------------------------------
// bubblewrap
// ------------------------------------------------------------------------------------------

/// The `bwrap` argv (after the executable) for `program args` under `spec`.
pub fn agent_bwrap_command(
    spec: &AgentSandboxSpec,
    program: &Path,
    args: &[String],
) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut push = |xs: &[&std::ffi::OsStr]| a.extend(xs.iter().map(|x| x.to_os_string()));
    push(&[
        "--unshare-all".as_ref(),
        // Always a user namespace, with the agent as an unprivileged user inside, whoever starts
        // it; and no capability inside.
        "--unshare-user".as_ref(),
        "--uid".as_ref(),
        AGENT_ID.as_ref(),
        "--gid".as_ref(),
        AGENT_ID.as_ref(),
        "--cap-drop".as_ref(),
        "ALL".as_ref(),
        "--die-with-parent".as_ref(),
        "--new-session".as_ref(),
        "--dev".as_ref(),
        "/dev".as_ref(),
        "--proc".as_ref(),
        "/proc".as_ref(),
        "--remount-ro".as_ref(),
        "/proc".as_ref(),
        "--tmpfs".as_ref(),
        "/tmp".as_ref(),
    ]);
    let mut bound: Vec<&Path> = Vec::new();
    for y in LINUX_SYSTEM_READ.iter().chain(LINUX_ETC_READ) {
        push(&["--ro-bind-try".as_ref(), y.as_ref(), y.as_ref()]);
        bound.push(Path::new(y));
    }
    for r in &spec.read_roots {
        push(&["--ro-bind".as_ref(), r.as_os_str(), r.as_os_str()]);
        bound.push(r);
    }
    if let Some(g) = &spec.git {
        push(&[
            "--ro-bind".as_ref(),
            g.common_dir.as_os_str(),
            g.common_dir.as_os_str(),
        ]);
        bound.push(&g.common_dir);
    }
    let writes = spec.write_roots();
    for w in &writes {
        push(&["--bind".as_ref(), w.as_os_str(), w.as_os_str()]);
    }
    // Protections go after the writable binds, so they sit on top of them.
    let ptr = spec.worktree.join(".git");
    if std::fs::symlink_metadata(&ptr).is_ok() {
        push(&["--ro-bind".as_ref(), ptr.as_os_str(), ptr.as_os_str()]);
    }
    if let Some(g) = &spec.git {
        for name in ADMIN_PROTECTED {
            let f = g.admin_dir.join(name);
            if std::fs::symlink_metadata(&f).is_ok() {
                push(&["--ro-bind".as_ref(), f.as_os_str(), f.as_os_str()]);
            } else if *name == "config.worktree" {
                // Missing: an empty read-only stand-in, so the agent cannot create one.
                push(&["--ro-bind".as_ref(), "/dev/null".as_ref(), f.as_os_str()]);
            }
        }
        // `validate` refused a linked `info`, so it is a real folder or absent.
        let info = g.admin_dir.join(ADMIN_INFO);
        if info.is_dir() {
            push(&["--ro-bind".as_ref(), info.as_os_str(), info.as_os_str()]);
        } else {
            push(&["--tmpfs".as_ref(), info.as_os_str()]);
            push(&["--remount-ro".as_ref(), info.as_os_str()]);
        }
    }
    // Hooks folders of repositories in the other writable folders (the worktree's `.git` is
    // read only as a whole above). Only a real folder is masked; a link is never followed.
    for w in writes.iter().filter(|w| **w != spec.worktree) {
        let hooks = w.join(".git/hooks");
        if std::fs::symlink_metadata(&hooks).is_ok_and(|m| m.is_dir()) {
            push(&["--ro-bind".as_ref(), hooks.as_os_str(), hooks.as_os_str()]);
        }
    }
    for f in crate::sandbox::env_files(std::slice::from_ref(&spec.worktree)) {
        push(&["--ro-bind".as_ref(), "/dev/null".as_ref(), f.as_os_str()]);
    }
    for d in &spec.deny_roots {
        let visible = bound.iter().any(|b| within(d, b)) || writes.iter().any(|w| within(d, w));
        if !visible {
            continue; // never bound: it does not exist inside the sandbox
        }
        if d.is_dir() {
            push(&["--tmpfs".as_ref(), d.as_os_str()]);
            push(&["--remount-ro".as_ref(), d.as_os_str()]);
        } else {
            push(&["--ro-bind".as_ref(), "/dev/null".as_ref(), d.as_os_str()]);
        }
    }
    // L2-WP10: the relay's bridge socket and the forwarder, at fixed paths; the agent runs under
    // the forwarder, which listens on 127.0.0.1:<port> in this namespace.
    let egress = match (spec.egress_port, &spec.egress_bridge) {
        (Some(port), Some(e)) => {
            push(&[
                "--ro-bind".as_ref(),
                e.forwarder.as_os_str(),
                EGRESS_FORWARD_IN.as_ref(),
                "--bind".as_ref(),
                e.socket.as_os_str(),
                EGRESS_SOCKET_IN.as_ref(),
            ]);
            Some(port)
        }
        _ => None,
    };
    push(&["--chdir".as_ref(), spec.cwd.as_os_str(), "--".as_ref()]);
    if let Some(port) = egress {
        a.extend(
            [
                EGRESS_FORWARD_IN,
                "--port",
                &port.to_string(),
                "--socket",
                EGRESS_SOCKET_IN,
                "--",
            ]
            .map(OsString::from),
        );
    }
    a.push(program.as_os_str().to_owned());
    a.extend(args.iter().map(OsString::from));
    a
}

/// Whether the agent sandbox works on this machine as [`agent_command`] starts it. Never while
/// this process runs as root: the sandbox is built for the member's own unprivileged user, and a
/// user namespace started by root maps the agent back to root outside. On Linux a probe in the
/// same namespaces must then show the agent as [`AGENT_ID`] inside with a single one-id mapping
/// ([`probe_shows_agent_user`]), so a machine where bubblewrap cannot set that up reports the
/// backend unavailable, with the reason, instead of running the agent with more authority. Never
/// either while this Linux process holds an effective capability. The Linux probe runs once per
/// process.
pub fn agent_backend_check(backend: &Backend) -> Result<(), String> {
    static LINUX: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    if runs_as_root() {
        return Err("HIC-3 is not available while Core runs as root".to_string());
    }
    if holds_capabilities() {
        return Err("HIC-3 is not available while Core holds Linux capabilities".to_string());
    }
    match backend {
        Backend::Seatbelt { .. } => Ok(()),
        Backend::Bwrap { exe } => LINUX.get_or_init(|| probe_user(exe)).clone(),
    }
}

/// This process's effective user is root.
fn runs_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// This process holds an effective Linux capability (a non-root process can, for example through
/// file capabilities). Read from `/proc/self/status`; an unreadable status counts as holding one.
fn holds_capabilities() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => !cap_eff_is_zero(&status),
        Err(_) => true,
    }
}

/// The `CapEff:` line of a `/proc/<pid>/status` is all zeros. A missing line counts as not zero.
fn cap_eff_is_zero(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|v| v == 0)
}

/// What the agent sees of its own user: its `/proc/self/status` uid is [`AGENT_ID`] and its
/// `uid_map` is one line mapping exactly that one id. The outer field of that line is relative to
/// bubblewrap's own outer namespace (bwrap nests two user namespaces for an unprivileged launch),
/// so it reads 0 whoever launched it and cannot tell a root launch apart; that is refused before
/// the probe, by [`runs_as_root`].
fn probe_shows_agent_user(out: &str) -> bool {
    let mut lines = out.lines().map(str::trim).filter(|l| !l.is_empty());
    let uid_ok = lines.next() == Some(AGENT_ID);
    let map: Vec<&str> = lines
        .next()
        .map(|l| l.split_whitespace().collect())
        .unwrap_or_default();
    uid_ok
        && lines.next().is_none()
        && map.len() == 3
        && map[0] == AGENT_ID
        && map[1].parse::<u32>().is_ok()
        && map[2] == "1"
}

fn probe_user(exe: &Path) -> Result<(), String> {
    let script = "while read k v rest; do case $k in Uid:) echo $v;; esac; done < /proc/self/status; while read a b c; do echo $a $b $c; done < /proc/self/uid_map";
    let mut a: Vec<OsString> = Vec::new();
    for x in [
        "--unshare-all",
        "--unshare-user",
        "--uid",
        AGENT_ID,
        "--gid",
        AGENT_ID,
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--remount-ro",
        "/proc",
    ] {
        a.push(x.into());
    }
    for y in LINUX_SYSTEM_READ {
        a.extend(["--ro-bind-try".into(), (*y).into(), (*y).into()]);
    }
    a.extend(["--".into(), "/bin/sh".into(), "-c".into(), script.into()]);
    let out = Command::new(exe)
        .args(a)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("the agent sandbox probe could not start: {e}"))?;
    if out.status.success() && probe_shows_agent_user(&String::from_utf8_lossy(&out.stdout)) {
        Ok(())
    } else {
        Err(format!(
            "bubblewrap cannot run the agent as an unprivileged user here (user namespaces may be restricted): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The command that starts the agent `program args` inside the sandbox. Refuses before anything
/// starts if the spec fails [`AgentSandboxSpec::validate`], `program` is not absolute, or the
/// backend cannot run the agent as an unprivileged user ([`agent_backend_check`]). The
/// caller sets the environment (cleared, plus [`AgentSandboxSpec::base_env`]), stdio and process
/// group on the returned command; `program` must be inside a readable root.
pub fn agent_command(
    backend: &Backend,
    spec: &AgentSandboxSpec,
    program: &Path,
    args: &[String],
) -> Result<Command, String> {
    spec.validate()?;
    if !program.is_absolute() {
        return Err("refused: the agent program must be an absolute path".to_string());
    }
    if spec.egress_port.is_some()
        && spec.egress_bridge.is_none()
        && matches!(backend, Backend::Bwrap { .. })
    {
        return Err(
            "refused: the egress relay needs its bridge socket to reach the Linux sandbox"
                .to_string(),
        );
    }
    agent_backend_check(backend).map_err(|e| format!("refused: {e}"))?;
    let (exe, argv) = match backend {
        Backend::Seatbelt { exe } => (exe, agent_seatbelt_command(spec, program, args)),
        Backend::Bwrap { exe } => (exe, agent_bwrap_command(spec, program, args)),
    };
    let mut c = Command::new(exe);
    c.args(argv).current_dir(&spec.cwd);
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_all_zero_cap_eff_counts_as_no_capability() {
        assert!(cap_eff_is_zero("Name:\tx\nCapEff:\t0000000000000000\n"));
        for bad in [
            "CapEff:\t0000000000000400\n",
            "CapEff:\t000001ffffffffff\n",
            "CapEff:\tzz\n",
            "Name:\tx\n",
        ] {
            assert!(!cap_eff_is_zero(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_probe_needs_the_agent_uid_and_one_single_id_mapping() {
        // What bwrap shows inside for an unprivileged launch (measured on a build host).
        assert!(probe_shows_agent_user("65534\n65534 0 1\n"));
        for bad in [
            "0\n65534 0 1\n",
            "65534\n0 0 4294967295\n",
            "65534\n65534 0 2\n",
            "65534\n65534 0 1\n0 0 1\n",
            "65534\n",
            "",
        ] {
            assert!(!probe_shows_agent_user(bad), "{bad:?}");
        }
    }

    #[test]
    fn only_a_plain_local_pipe_name_is_a_session_pipe() {
        assert!(is_session_pipe(Path::new(r"\\.\pipe\citrate-egress-1.a_b")));
        for bad in [
            r"\\.\pipe\",
            r"\\srv\pipe\x",
            r"\\.\pipe\a\b",
            r"\\.\pipe\a b",
            r"C:\pipe\x",
            "/tmp/egress.sock",
        ] {
            assert!(!is_session_pipe(Path::new(bad)), "{bad}");
        }
    }

    #[test]
    fn ci_matches_both_cases_and_escapes_dots() {
        assert_eq!(ci(".git"), "\\.[gG][iI][tT]");
        assert_eq!(ci("config.worktree").matches('[').count(), 14);
    }

    #[cfg(unix)]
    #[test]
    fn plain_absolute_refuses_root_and_dot_parts() {
        assert!(!is_plain_absolute(Path::new("/")));
        assert!(!is_plain_absolute(Path::new("/a/../b")));
        assert!(!is_plain_absolute(Path::new("a/b")));
        assert!(is_plain_absolute(Path::new("/a/b")));
    }
}
