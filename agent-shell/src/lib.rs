//! # citrate-agent-shell — Hermes's shell allowlist runner (HUP-S2.2)
//!
//! "Brain in the sidecar, hands in core": the sidecar hosts the agent loop, and this crate is
//! the piece of it that runs a toolchain program (forge, anvil, slither, npm, read-only git, ...)
//! on the agent's behalf. It is a synchronous library: call [`ShellRunner::run`] from a blocking
//! thread (`tokio::task::spawn_blocking` in the sidecar).
//!
//! What one run guarantees:
//!
//! - **Allowlist by bare name.** The program must be a bare name (`forge`, not `/x/forge`,
//!   `./forge`, or `forge;rm`) that appears on the [`Allowlist`]. Names are restricted to
//!   `[A-Za-z0-9._+-]` and may not start with `-` or `.`.
//! - **Argv only.** No shell is ever involved. Arguments are passed to `execve` literally, so
//!   `$(...)`, `;`, `|` and globs in an argument are plain bytes. Per-program [`ArgPolicy`]
//!   can narrow arguments further (git is limited to read-only subcommands).
//! - **Fixed resolution.** The program is resolved to an absolute path from the policy's fixed
//!   search path (absolute directories only), never from the caller's `PATH` or the cwd.
//! - **Scrubbed environment.** The child sees only `PATH` (the search path), a fresh per-run
//!   scratch `HOME`/`TMPDIR` that is deleted afterwards, `NO_COLOR=1`, a small locale
//!   pass-through set, per-program fixed variables, and request variables whose names the
//!   policy explicitly allows.
//! - **Caller-checked cwd.** The cwd must be absolute and exist; its canonical form is handed to
//!   the caller's check closure, which is where S2.1 folder grants and the S2.8 default-deny
//!   list plug in.
//! - **Wall-clock timeout.** The child leads its own process group; on timeout the whole group
//!   is killed with `SIGKILL`. Leftover group members are also killed when the leader exits.
//!   On Windows the same guarantee comes from a per-run Job Object (`TerminateJobObject`,
//!   `KILL_ON_JOB_CLOSE`); see the Windows section below.
//! - **Cancellation.** [`ShellRunner::run_with_cancel`] takes a [`CancelToken`]. A token
//!   cancelled before the process starts means nothing starts; one cancelled while it runs
//!   kills the whole tree the same way a timeout does, and the report says `cancelled`.
//! - **Capped capture.** stdout and stderr are captured separately up to per-stream byte caps,
//!   with a truncation marker and the true byte count, and drained to EOF so a chatty child
//!   never blocks on a full pipe. HGW-4: a capped stream keeps its first half-cap and its last
//!   half-cap of bytes (the first error and the final cause), with the marker between them.
//! - **A [`RunReport`]** with exit code / signal / timeout / duration that serializes to JSON
//!   for the S1.3 verifiers (`JsonFieldEquals` on `exit_code`, `passed`, ...).
//!
//! - **An OS sandbox when the policy asks for one** ([`sandbox`], US-2.2 AC1): macOS Seatbelt
//!   or Linux bubblewrap with no network, writes only in the caller's write roots (the granted
//!   folder) and the scratch HOME, and reads limited to those, the system and the toolchain
//!   directories. [`sandbox::SandboxMode::Required`] fails closed when no backend works here;
//!   every report says whether the run was isolated ([`RunReport::sandbox`]).
//!
//! Honest scope: the allowlist alone is not a sandbox. Several allowlisted programs execute
//! project code by design (forge scripts and FFI, npm lifecycle scripts, node), so the
//! allowlist bounds *which entry points* the agent can reach; the OS sandbox bounds what they
//! can touch (no network, writes only in the grant), and HIC approval (US-2.2 AC2) and folder
//! grants on the cwd decide whether they run at all. A policy with the sandbox off (the
//! default of [`ShellPolicy::new`]) runs exactly as before and reports `enforced: false`.
//! This crate never holds a key and never signs (Rule 3).
//!
//! ## Windows
//!
//! The same guarantees hold on Windows, with Windows mechanisms (the `win` module):
//!
//! - The process tree is a per-run **Job Object**. The child is created suspended (with
//!   `CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW`), assigned to the job, then resumed.
//!   Ordinary descendants it creates directly with `CreateProcess` remain associated with the
//!   job; timeout and post-exit cleanup use `TerminateJobObject`, and `KILL_ON_JOB_CLOSE` is a
//!   final fallback. Job Objects provide cleanup containment, not an OS sandbox, and do not
//!   cover launches brokered outside the job. [`RunReport::signal`] is always `None` (Windows
//!   has no signals); a killed run reports `timed_out` and exit code 1.
//! - The scratch HOME gets a protected owner-and-SYSTEM-only DACL (the `0700` equivalent).
//!   The child also sees it as `USERPROFILE`, `TEMP`, `TMP`, `APPDATA` and `LOCALAPPDATA`, and
//!   gets the host's `SystemRoot`/`SystemDrive`/`windir`, without which Winsock and the crypto
//!   providers fail to load. These are reserved names (compared case-insensitively, as Windows
//!   does), like `PATH`.
//! - The search path is joined with `;`, and an entry may not contain `;`. A bare name
//!   resolves to `<dir>\\<name>.exe` or `.com` (or `<name>` itself when it already ends in
//!   one of those); `.bat`/`.cmd` are never resolved, because Windows runs them through
//!   `cmd.exe`, which is a shell.
//! - There is no OS sandbox backend on Windows: [`sandbox::SandboxMode::Required`] refuses,
//!   exactly as it does on any host without a working backend.
//!
//! Lifted from `citrate-agent-code` (`agent-code/src/tools/shell_exec.rs`,
//! `git_operations.rs`): the bare-name/relative-path refusal, the cleared environment with a
//! fixed PATH, the isolated scratch HOME, and git's global/system config pinned to `/dev/null`.
//! That crate is async and tied to the legacy tool trait, so the logic is re-homed here as a
//! synchronous, dependency-light library.

pub mod agent_sandbox;
#[cfg(windows)]
pub mod agent_sandbox_windows;
mod git_state;
pub mod sandbox;
#[cfg(windows)]
mod win;
#[cfg(all(test, windows))]
mod windows_job_acceptance_tests;
pub mod windows_refusal;

use sandbox::{Backend, SandboxMode, SandboxPolicy, SandboxSpec, SandboxSummary};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------------------------------
// Errors
// ------------------------------------------------------------------------------------------

/// Why a run was refused or could not start. A run that starts always yields a [`RunReport`]
/// (non-zero exit and timeout are reported, not errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellError {
    /// The program string is not a bare, plain name (path separators, shell metacharacters,
    /// whitespace, NUL, leading `-`/`.`, or empty).
    InvalidProgramName { program: String, reason: String },
    /// The program is a valid name but is not on the allowlist.
    ProgramNotAllowed { program: String },
    /// An argument is refused by the program's [`ArgPolicy`] (or contains NUL).
    ArgumentRefused {
        program: String,
        arg: String,
        reason: String,
    },
    /// A request environment variable is not on the policy's request allowlist.
    EnvRefused { name: String, reason: String },
    /// The cwd is not absolute, does not exist, is not a directory, or the caller's check
    /// refused it.
    CwdRefused { cwd: PathBuf, reason: String },
    /// The program is allowlisted but no executable file of that name is on the search path.
    ProgramNotFound {
        program: String,
        search_path: Vec<PathBuf>,
    },
    /// The policy itself is malformed (for example a relative search-path entry).
    InvalidPolicy { reason: String },
    /// The OS refused to start the process (or the scratch HOME could not be created).
    Spawn { program: String, reason: String },
    /// The policy requires the OS sandbox and no backend works on this machine; nothing ran.
    SandboxUnavailable { reason: String },
    /// The run's [`CancelToken`] was cancelled before the process was started; nothing ran.
    Cancelled { program: String },
}

impl fmt::Display for ShellError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShellError::InvalidProgramName { program, reason } => {
                write!(f, "invalid program name {program:?}: {reason}")
            }
            ShellError::ProgramNotAllowed { program } => {
                write!(f, "program {program:?} is not on the shell allowlist")
            }
            ShellError::ArgumentRefused {
                program,
                arg,
                reason,
            } => write!(f, "{program}: argument {arg:?} refused: {reason}"),
            ShellError::EnvRefused { name, reason } => {
                write!(f, "environment variable {name:?} refused: {reason}")
            }
            ShellError::CwdRefused { cwd, reason } => {
                write!(f, "working directory {} refused: {reason}", cwd.display())
            }
            ShellError::ProgramNotFound {
                program,
                search_path,
            } => {
                let dirs: Vec<String> = search_path
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                write!(
                    f,
                    "program {program:?} is allowlisted but not installed on the search path ({})",
                    dirs.join(":")
                )
            }
            ShellError::InvalidPolicy { reason } => write!(f, "invalid shell policy: {reason}"),
            ShellError::Spawn { program, reason } => {
                write!(f, "could not start {program:?}: {reason}")
            }
            ShellError::SandboxUnavailable { reason } => write!(
                f,
                "the OS sandbox is required but not available on this machine ({reason}); nothing ran"
            ),
            ShellError::Cancelled { program } => {
                write!(f, "{program:?} was cancelled before it started; nothing ran")
            }
        }
    }
}

impl std::error::Error for ShellError {}

impl ShellError {
    /// A short stable tag for logs and tool results.
    pub fn kind(&self) -> &'static str {
        match self {
            ShellError::InvalidProgramName { .. } => "invalid_program_name",
            ShellError::ProgramNotAllowed { .. } => "program_not_allowed",
            ShellError::ArgumentRefused { .. } => "argument_refused",
            ShellError::EnvRefused { .. } => "env_refused",
            ShellError::CwdRefused { .. } => "cwd_refused",
            ShellError::ProgramNotFound { .. } => "program_not_found",
            ShellError::InvalidPolicy { .. } => "invalid_policy",
            ShellError::Spawn { .. } => "spawn_failed",
            ShellError::SandboxUnavailable { .. } => "sandbox_unavailable",
            ShellError::Cancelled { .. } => "cancelled",
        }
    }
}

// ------------------------------------------------------------------------------------------
// Allowlist
// ------------------------------------------------------------------------------------------

/// Read-only git subcommands the agent may run.
pub const GIT_READ_ONLY_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "ls-files",
    "ls-tree",
    "blame",
    "describe",
    "shortlog",
    "merge-base",
];

/// Argument prefixes refused on every git invocation, even under a read-only subcommand:
/// options that write files, select another repository, or hand work to an external program.
pub const GIT_DENIED_ARG_PREFIXES: &[&str] = &[
    "--output",
    "--ext-diff",
    "--textconv",
    "--no-index",
    "--exec",
    "--upload-pack",
    "--receive-pack",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--contents",
    "--ignore-revs-file",
];

/// Exact git option names that are also leading fragments of a denied option, so the
/// abbreviation check in [`denied_git_option`] must not treat them as abbreviations.
const GIT_EXACT_OPTIONS_NOT_ABBREVIATIONS: &[&str] = &["--text"];

/// Git subcommands that render diffs; the runner adds `--no-ext-diff --no-textconv` to them so
/// diff rendering stays inside git itself.
const GIT_DIFF_RENDERING: &[&str] = &["diff", "log", "show"];

/// `git blame` applies textconv drivers by default and does not take `--no-ext-diff`; the
/// runner adds `--no-textconv` to it.
const GIT_TEXTCONV_ONLY: &[&str] = &["blame"];

/// The denied option an argument names, if any. git's option parser accepts unambiguous
/// abbreviations of long options, so a strict leading fragment of a denied option (other than
/// the bare `--` separator and the exact options in [`GIT_EXACT_OPTIONS_NOT_ABBREVIATIONS`])
/// is refused as well.
fn denied_git_option(sub: &str, arg: &str) -> Option<&'static str> {
    if let Some(p) = GIT_DENIED_ARG_PREFIXES
        .iter()
        .find(|p| arg.starts_with(**p))
    {
        return Some(p);
    }
    if arg.starts_with("--") {
        let name = arg.split_once('=').map_or(arg, |(n, _)| n);
        if name.len() > 2 && !GIT_EXACT_OPTIONS_NOT_ABBREVIATIONS.contains(&name) {
            if let Some(p) = GIT_DENIED_ARG_PREFIXES.iter().find(|p| p.starts_with(name)) {
                return Some(p);
            }
        }
    }
    // `git blame -S <file>` reads revisions from an arbitrary file; refuse it, including
    // inside a cluster of short options.
    if sub == "blame" && arg.starts_with('-') && !arg.starts_with("--") && arg.contains('S') {
        return Some("-S");
    }
    None
}

/// How a program's arguments are constrained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgPolicy {
    /// Any argv (still argv-only, never shell-expanded; NUL is always refused).
    Any,
    /// git restricted to [`GIT_READ_ONLY_SUBCOMMANDS`] as the first argument (so no global
    /// options such as `-c` or `--git-dir`), with [`GIT_DENIED_ARG_PREFIXES`] refused anywhere,
    /// and a fixed environment that ignores user/system config and pins repository-local
    /// settings that would otherwise start helper processes.
    GitReadOnly,
}

/// The set of programs the runner will start, by bare name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowlist {
    programs: BTreeMap<String, ArgPolicy>,
    /// Every validated bare name is allowed with [`ArgPolicy::Any`] (names listed explicitly
    /// keep their own policy). For runs a member approves command by command.
    any_program: bool,
}

static ANY_ARGS: ArgPolicy = ArgPolicy::Any;

impl Allowlist {
    /// Nothing allowed.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The hello-mint toolchain (HUP-S2.2): Foundry, the Solidity analyzers and compiler, the
    /// JS toolchain, and read-only git. Deliberately no shells, no generic file tools (cat, ls,
    /// cp, rm), no network clients, and no interpreters beyond node.
    pub fn hello_mint() -> Self {
        let mut a = Self::empty();
        for p in [
            "forge", "anvil", "cast", "slither", "aderyn", "medusa", "solc", "node", "npm", "npx",
            "pnpm",
        ] {
            a = a.allow(p, ArgPolicy::Any);
        }
        a.allow("git", ArgPolicy::GitReadOnly)
    }

    /// Add (or replace) a program. The name is validated at run time like any request, so an
    /// invalid name here can never match.
    pub fn allow(mut self, program: &str, policy: ArgPolicy) -> Self {
        self.programs.insert(program.to_string(), policy);
        self
    }

    /// Remove a program.
    pub fn deny(mut self, program: &str) -> Self {
        self.programs.remove(program);
        self
    }

    /// Any bare program name on the search path, with any argv (still argv-only, resolved from
    /// the fixed search path, never a path). Only for runs a member approves one by one.
    pub fn any_program() -> Self {
        Self {
            programs: BTreeMap::new(),
            any_program: true,
        }
    }

    /// Whether every bare name is allowed.
    pub fn allows_any_program(&self) -> bool {
        self.any_program
    }

    pub fn contains(&self, program: &str) -> bool {
        self.any_program || self.programs.contains_key(program)
    }

    pub fn policy_for(&self, program: &str) -> Option<&ArgPolicy> {
        match self.programs.get(program) {
            Some(p) => Some(p),
            None if self.any_program => Some(&ANY_ARGS),
            None => None,
        }
    }

    /// Allowlisted program names, sorted.
    pub fn programs(&self) -> Vec<String> {
        self.programs.keys().cloned().collect()
    }
}

/// Validate a program name: a bare, plain file name. Everything that could be interpreted by a
/// shell or as a path is refused before the allowlist is even consulted.
pub fn validate_program_name(program: &str) -> Result<(), ShellError> {
    let refuse = |reason: &str| ShellError::InvalidProgramName {
        program: program.to_string(),
        reason: reason.to_string(),
    };
    if program.is_empty() {
        return Err(refuse("empty program name"));
    }
    if program.len() > 64 {
        return Err(refuse("program name longer than 64 bytes"));
    }
    if program.contains('/') || program.contains('\\') {
        return Err(refuse(
            "program must be a bare name resolved from the fixed search path, not a path",
        ));
    }
    if program.starts_with('-') || program.starts_with('.') {
        return Err(refuse("program name may not start with '-' or '.'"));
    }
    if let Some(c) = program
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')))
    {
        return Err(refuse(&format!(
            "character {c:?} is not permitted in a program name (argv-only, no shell)"
        )));
    }
    Ok(())
}

fn check_args(program: &str, policy: &ArgPolicy, args: &[String]) -> Result<(), ShellError> {
    let refuse = |arg: &str, reason: &str| ShellError::ArgumentRefused {
        program: program.to_string(),
        arg: arg.to_string(),
        reason: reason.to_string(),
    };
    if let Some(a) = args.iter().find(|a| a.contains('\0')) {
        return Err(refuse(a, "NUL byte in argument"));
    }
    match policy {
        ArgPolicy::Any => Ok(()),
        ArgPolicy::GitReadOnly => {
            let sub = args
                .first()
                .ok_or_else(|| refuse("", "git needs a read-only subcommand"))?;
            if !GIT_READ_ONLY_SUBCOMMANDS.contains(&sub.as_str()) {
                return Err(refuse(
                    sub,
                    &format!(
                        "only read-only git subcommands are allowed ({}); global options are not",
                        GIT_READ_ONLY_SUBCOMMANDS.join(", ")
                    ),
                ));
            }
            for a in args {
                if let Some(p) = denied_git_option(sub, a) {
                    return Err(refuse(
                        a,
                        &format!("git option {p} is not permitted for the agent"),
                    ));
                }
            }
            Ok(())
        }
    }
}

/// The argv actually executed for `program`: the request args plus any policy-added flags.
fn effective_args(policy: &ArgPolicy, args: &[String]) -> Vec<String> {
    match policy {
        ArgPolicy::Any => args.to_vec(),
        ArgPolicy::GitReadOnly => {
            let mut out = Vec::with_capacity(args.len() + 2);
            if let Some((sub, rest)) = args.split_first() {
                out.push(sub.clone());
                if GIT_DIFF_RENDERING.contains(&sub.as_str()) {
                    out.push("--no-ext-diff".to_string());
                    out.push("--no-textconv".to_string());
                } else if GIT_TEXTCONV_ONLY.contains(&sub.as_str()) {
                    out.push("--no-textconv".to_string());
                }
                out.extend(rest.iter().cloned());
            }
            out
        }
    }
}

/// Environment fixed by a program's policy (applied after the generic fixed set).
fn policy_env(policy: &ArgPolicy) -> Vec<(&'static str, &'static str)> {
    match policy {
        ArgPolicy::Any => Vec::new(),
        ArgPolicy::GitReadOnly => vec![
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_PAGER", "cat"),
            // Command-scope config outranks repository-local config.
            ("GIT_CONFIG_COUNT", "2"),
            ("GIT_CONFIG_KEY_0", "core.fsmonitor"),
            ("GIT_CONFIG_VALUE_0", "false"),
            ("GIT_CONFIG_KEY_1", "core.hooksPath"),
            ("GIT_CONFIG_VALUE_1", "/dev/null"),
        ],
    }
}

// ------------------------------------------------------------------------------------------
// Policy
// ------------------------------------------------------------------------------------------

/// Variables the runner always sets itself; a request can never supply them.
const RESERVED_ENV: &[&str] = &["PATH", "HOME", "TMPDIR", "NO_COLOR"];

/// Windows-only variables the runner sets itself: the scratch directory under every name
/// Windows programs look for it, and the system-location variables the host passes through.
#[cfg(windows)]
const WINDOWS_RESERVED_ENV: &[&str] = &[
    "USERPROFILE",
    "TEMP",
    "TMP",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "SystemDrive",
    "windir",
];

/// Host variables every Windows child gets (when set): Winsock, CryptoAPI and many runtimes
/// fail to initialise without `SystemRoot`.
#[cfg(windows)]
const WINDOWS_SYSTEM_ENV: &[&str] = &["SystemRoot", "SystemDrive", "windir"];

/// Variables under the scratch directory on Windows (besides the portable `HOME`/`TMPDIR`).
#[cfg(windows)]
const WINDOWS_SCRATCH_ENV: &[&str] = &["USERPROFILE", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA"];

#[cfg(unix)]
fn is_reserved_env(name: &str) -> bool {
    RESERVED_ENV.contains(&name)
}

/// Windows environment names are case-insensitive (`Path` is `PATH`), so the check is too.
#[cfg(windows)]
fn is_reserved_env(name: &str) -> bool {
    RESERVED_ENV
        .iter()
        .chain(WINDOWS_RESERVED_ENV)
        .any(|r| r.eq_ignore_ascii_case(name))
}

/// The separator of the child's `PATH` (and so a character no search-path entry may contain).
#[cfg(unix)]
const PATH_LIST_SEP: char = ':';
#[cfg(windows)]
const PATH_LIST_SEP: char = ';';

/// Locale/time variables copied from the host when present.
pub const DEFAULT_PASSTHROUGH_ENV: &[&str] = &["LANG", "LC_ALL", "LC_CTYPE", "TZ"];

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_MAX_TIMEOUT: Duration = Duration::from_secs(900);
pub const DEFAULT_OUTPUT_CAP: usize = 64 * 1024;

/// After the leader exits (or is killed), how long to wait for the output pipes to reach EOF.
/// A process that left the group can hold a pipe open; past this grace the capture so far is
/// reported and `output_incomplete` is set.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// A fresh, fixed bound for Windows Job Object termination and leader reaping. This is
/// deliberately independent of both the requested execution timeout and output drain grace.
#[cfg(windows)]
const WINDOWS_CLEANUP_GRACE: Duration = Duration::from_secs(5);

/// Everything that is fixed about how programs run, independent of a single request.
#[derive(Debug, Clone)]
pub struct ShellPolicy {
    allowlist: Allowlist,
    search_path: Vec<PathBuf>,
    passthrough_env: Vec<String>,
    request_env_allow: Vec<String>,
    default_timeout: Duration,
    max_timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
    sandbox: SandboxPolicy,
    /// Symlinks created in every run's scratch HOME: (path relative to HOME, absolute target).
    home_links: Vec<(PathBuf, PathBuf)>,
    /// Programs an allowlisted program starts itself (medusa runs crytic-compile): under the
    /// sandbox their own directory and Python environment are readable too.
    helper_programs: Vec<String>,
}

impl ShellPolicy {
    /// A policy with the given allowlist and search path. Every search-path entry must be
    /// absolute; programs are only ever resolved from these directories, in order.
    pub fn new(allowlist: Allowlist, search_path: Vec<PathBuf>) -> Result<Self, ShellError> {
        if search_path.is_empty() {
            return Err(ShellError::InvalidPolicy {
                reason: "search path is empty".to_string(),
            });
        }
        for d in &search_path {
            if !d.is_absolute() {
                return Err(ShellError::InvalidPolicy {
                    reason: format!("search path entry {} is not absolute", d.display()),
                });
            }
            if d.to_string_lossy().contains(PATH_LIST_SEP) {
                return Err(ShellError::InvalidPolicy {
                    reason: format!(
                        "search path entry {} contains '{PATH_LIST_SEP}'",
                        d.display()
                    ),
                });
            }
        }
        Ok(Self {
            allowlist,
            search_path,
            passthrough_env: DEFAULT_PASSTHROUGH_ENV
                .iter()
                .map(|s| s.to_string())
                .collect(),
            request_env_allow: Vec::new(),
            default_timeout: DEFAULT_TIMEOUT,
            max_timeout: DEFAULT_MAX_TIMEOUT,
            stdout_cap: DEFAULT_OUTPUT_CAP,
            stderr_cap: DEFAULT_OUTPUT_CAP,
            sandbox: SandboxPolicy::off(),
            home_links: Vec::new(),
            helper_programs: Vec::new(),
        })
    }

    /// Wrap runs in the OS sandbox ([`sandbox`]). Default: off.
    pub fn with_sandbox(mut self, sandbox: SandboxPolicy) -> Self {
        self.sandbox = sandbox;
        self
    }

    pub fn sandbox(&self) -> &SandboxPolicy {
        &self.sandbox
    }

    /// The system directories, in lookup order. User-local toolchain directories (for example
    /// Foundry's `~/.foundry/bin`) are not included; a host that wants them adds them
    /// explicitly, which keeps the decision visible.
    #[cfg(unix)]
    pub fn default_search_path() -> Vec<PathBuf> {
        ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
            .iter()
            .map(PathBuf::from)
            .collect()
    }

    /// The system directories, in lookup order: `%SystemRoot%\\System32`, `%SystemRoot%`,
    /// then Git for Windows' and Node.js's standard install directories under
    /// `%ProgramFiles%`. Locations come from the host's `SystemRoot`/`ProgramFiles` when they
    /// are absolute, else the Windows defaults. As on Unix, per-user toolchain directories are
    /// left to the host to add explicitly.
    #[cfg(windows)]
    pub fn default_search_path() -> Vec<PathBuf> {
        let abs_var = |name: &str, default: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| PathBuf::from(default))
        };
        let system_root = abs_var("SystemRoot", "C:\\Windows");
        let program_files = abs_var("ProgramFiles", "C:\\Program Files");
        vec![
            system_root.join("System32"),
            system_root,
            program_files.join("Git").join("cmd"),
            program_files.join("nodejs"),
        ]
    }

    /// Replace the host variables copied through when present (default: locale + TZ).
    pub fn with_passthrough_env(mut self, names: &[&str]) -> Self {
        self.passthrough_env = names
            .iter()
            .filter(|n| !is_reserved_env(n))
            .map(|s| s.to_string())
            .collect();
        self
    }

    /// Variable names a request may set (for example `FOUNDRY_PROFILE`). Reserved names
    /// (`PATH`, `HOME`, `TMPDIR`, `NO_COLOR`) are ignored.
    pub fn with_request_env_allow(mut self, names: &[&str]) -> Self {
        self.request_env_allow = names
            .iter()
            .filter(|n| !is_reserved_env(n))
            .map(|s| s.to_string())
            .collect();
        self
    }

    /// Symlinks to create in every run's scratch HOME before the program starts, as
    /// `(path relative to HOME, absolute target)`; for example a tool's compiler cache entry
    /// (`.svm/0.8.36/solc-0.8.36`) pointing at the configured compiler, so a program that only
    /// looks there does not try to download it. The relative path must stay inside HOME (plain
    /// components only) and the target must be absolute, else the policy is refused. Nothing is
    /// copied; under the OS sandbox the target must also be readable (a read root).
    pub fn with_home_links(mut self, links: Vec<(PathBuf, PathBuf)>) -> Result<Self, ShellError> {
        for (rel, target) in &links {
            let plain = !rel.as_os_str().is_empty()
                && rel
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)));
            if !plain || !target.is_absolute() {
                return Err(ShellError::InvalidPolicy {
                    reason: format!(
                        "home link {} -> {} must be a plain relative path to an absolute target",
                        rel.display(),
                        target.display()
                    ),
                });
            }
        }
        self.home_links = links;
        Ok(self)
    }

    /// Programs the allowlisted programs start themselves (for example medusa starts
    /// `crytic-compile`, a Python entry point). Each is looked up on the search path like an
    /// allowlisted program; under the OS sandbox its real directory and, for a Python virtual
    /// environment, that environment become readable. They are never run directly: the
    /// allowlist is unchanged.
    pub fn with_helper_programs(mut self, names: &[&str]) -> Self {
        self.helper_programs = names.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn with_default_timeout(mut self, t: Duration) -> Self {
        self.default_timeout = t;
        self
    }

    pub fn with_max_timeout(mut self, t: Duration) -> Self {
        self.max_timeout = t;
        self
    }

    /// Per-stream capture caps in bytes.
    pub fn with_output_caps(mut self, stdout_cap: usize, stderr_cap: usize) -> Self {
        self.stdout_cap = stdout_cap;
        self.stderr_cap = stderr_cap;
        self
    }

    pub fn allowlist(&self) -> &Allowlist {
        &self.allowlist
    }

    pub fn search_path(&self) -> &[PathBuf] {
        &self.search_path
    }

    /// Resolve a validated, allowlisted name to an absolute executable path on the search path.
    #[cfg(unix)]
    pub fn resolve(&self, program: &str) -> Result<PathBuf, ShellError> {
        for dir in &self.search_path {
            let candidate = dir.join(program);
            if let Ok(meta) = std::fs::metadata(&candidate) {
                if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                    return Ok(candidate);
                }
            }
        }
        Err(ShellError::ProgramNotFound {
            program: program.to_string(),
            search_path: self.search_path.clone(),
        })
    }

    /// Resolve a validated, allowlisted name to an absolute executable path on the search path.
    ///
    /// Windows has no execute bit; what makes a file directly executable (without a shell) is
    /// its extension. Each directory is tried for `<name>.exe` then `<name>.com`, or for
    /// `<name>` itself when it already ends in `.exe`/`.com`. `.bat`/`.cmd` are never
    /// candidates: `CreateProcess` runs them through `cmd.exe`, and no shell is ever involved.
    #[cfg(windows)]
    pub fn resolve(&self, program: &str) -> Result<PathBuf, ShellError> {
        let names = windows_exe_names(program);
        for dir in &self.search_path {
            for name in &names {
                let candidate = dir.join(name);
                if std::fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
                    return Ok(candidate);
                }
            }
        }
        Err(ShellError::ProgramNotFound {
            program: program.to_string(),
            search_path: self.search_path.clone(),
        })
    }

    fn effective_timeout(&self, requested: Option<Duration>) -> Duration {
        requested
            .unwrap_or(self.default_timeout)
            .min(self.max_timeout)
    }
}

// ------------------------------------------------------------------------------------------
// Request + report
// ------------------------------------------------------------------------------------------

/// One program invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub timeout: Option<Duration>,
    pub env: Vec<(String, String)>,
}

impl RunRequest {
    pub fn new(program: &str, args: Vec<String>, cwd: &Path) -> Self {
        Self {
            program: program.to_string(),
            args,
            cwd: cwd.to_path_buf(),
            timeout: None,
            env: Vec::new(),
        }
    }

    /// Requested timeout; clamped to the policy maximum.
    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = Some(t);
        self
    }

    /// Request an environment variable; its name must be on the policy's request allowlist.
    pub fn env(mut self, name: &str, value: &str) -> Self {
        self.env.push((name.to_string(), value.to_string()));
        self
    }
}

/// The outcome of a run that started. Serializes to JSON as a verifier input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunReport {
    /// The program name as requested.
    pub program: String,
    /// The absolute path that was executed.
    pub resolved_path: PathBuf,
    /// The argv after the program, exactly as executed (including policy-added flags).
    pub args: Vec<String>,
    /// The canonical working directory.
    pub cwd: PathBuf,
    /// Exit code, when the process exited normally.
    pub exit_code: Option<i32>,
    /// Terminating signal, when the process was killed by one.
    pub signal: Option<i32>,
    /// The wall-clock timeout fired and the process group was killed.
    pub timed_out: bool,
    /// The run's [`CancelToken`] was cancelled while the process ran, and the whole process
    /// tree was killed. Never set together with `timed_out`.
    pub cancelled: bool,
    /// The effective timeout, after clamping.
    pub timeout_ms: u64,
    pub duration_ms: u64,
    /// Captured stdout (lossy UTF-8), capped, with a truncation marker when cut.
    pub stdout: String,
    pub stderr: String,
    /// True byte counts the process wrote, before capping.
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// An output pipe was still open after the drain grace (a process outside the group held
    /// it); the capture is what had arrived by then.
    pub output_incomplete: bool,
    /// Post-start cleanup failed. The run facts remain available, but the run did not pass.
    pub cleanup_error: Option<String>,
    /// Whether (and how) the run was wrapped in the OS sandbox.
    pub sandbox: SandboxSummary,
    /// HGW-2: what the run added to git that would start a program the next time git is used
    /// outside the sandbox (a hook, `core.hooksPath`, an alias, a filter, an include, …), which
    /// the runner then reverted (owner decision 2026-10-15): one line per revert, or per item it
    /// could not revert. Empty (and not serialized) when there was nothing to revert.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub git_warnings: Vec<String>,
}

impl RunReport {
    /// Exited normally with code 0, did not time out, was not cancelled, and completed cleanup.
    pub fn passed(&self) -> bool {
        self.exit_code == Some(0)
            && !self.timed_out
            && !self.cancelled
            && self.cleanup_error.is_none()
    }

    /// The report as a JSON object, plus a derived `passed` field.
    pub fn to_json(&self) -> serde_json::Value {
        match serde_json::to_value(self) {
            Ok(mut v) => {
                if let Some(o) = v.as_object_mut() {
                    o.insert("passed".to_string(), serde_json::Value::Bool(self.passed()));
                }
                v
            }
            Err(e) => serde_json::json!({ "error": format!("report serialization failed: {e}") }),
        }
    }
}

// ------------------------------------------------------------------------------------------
// Cancellation
// ------------------------------------------------------------------------------------------

/// A handle that stops a run started with [`ShellRunner::run_with_cancel`]. Cheap to clone:
/// every clone shares one flag, so a copy can be handed to another thread (a job table, a
/// session stop) while the run blocks on its own thread.
///
/// Cancelling is one-way and permanent. A run whose token is already cancelled when it is
/// about to start the process starts nothing and returns [`ShellError::Cancelled`]. A run
/// that is already running sees the cancel within one poll of its wait loop (at most
/// 25 ms), kills its whole process tree the same way a timeout does (the process group on
/// Unix, which holds the bubblewrap or Seatbelt wrapper and everything inside it; the Job
/// Object on Windows), and reports [`RunReport::cancelled`].
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    /// A token nobody has cancelled yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask every run holding this token (or a clone of it) to stop.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Whether [`CancelToken::cancel`] has been called on this token or any clone of it.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

// ------------------------------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------------------------------

type CwdScope = dyn Fn(&Path) -> Result<Vec<PathBuf>, String> + Send + Sync;

/// Runs allowlisted programs under a [`ShellPolicy`]. `Send + Sync`; share it behind an `Arc`.
pub struct ShellRunner {
    policy: ShellPolicy,
    cwd_scope: Box<CwdScope>,
}

impl fmt::Debug for ShellRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellRunner")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

impl ShellRunner {
    /// `cwd_check` receives the canonical cwd and returns `Err(reason)` to refuse the run. It is
    /// the seam for S2.1 folder grants and the S2.8 default-deny list.
    /// The cwd itself is the only folder a sandboxed run may write (besides the scratch HOME).
    pub fn new<F>(policy: ShellPolicy, cwd_check: F) -> Self
    where
        F: Fn(&Path) -> Result<(), String> + Send + Sync + 'static,
    {
        Self::with_scope(policy, move |cwd: &Path| {
            cwd_check(cwd).map(|()| vec![cwd.to_path_buf()])
        })
    }

    /// `cwd_scope` receives the canonical cwd and returns the folders a sandboxed run may write
    /// (for example the folder grant that covers the cwd), or `Err(reason)` to refuse. Every
    /// root must be absolute and one of them must contain the cwd.
    pub fn with_scope<F>(policy: ShellPolicy, cwd_scope: F) -> Self
    where
        F: Fn(&Path) -> Result<Vec<PathBuf>, String> + Send + Sync + 'static,
    {
        Self {
            policy,
            cwd_scope: Box::new(cwd_scope),
        }
    }

    pub fn policy(&self) -> &ShellPolicy {
        &self.policy
    }

    /// Validate everything about a request without running it (useful for an approval card).
    pub fn plan(&self, req: &RunRequest) -> Result<RunPlan, ShellError> {
        validate_program_name(&req.program)?;
        let arg_policy = self
            .policy
            .allowlist
            .policy_for(&req.program)
            .ok_or_else(|| ShellError::ProgramNotAllowed {
                program: req.program.clone(),
            })?;
        check_args(&req.program, arg_policy, &req.args)?;
        for (name, value) in &req.env {
            if !self.policy.request_env_allow.iter().any(|n| n == name) {
                return Err(ShellError::EnvRefused {
                    name: name.clone(),
                    reason: "not on the policy's request environment allowlist".to_string(),
                });
            }
            if value.contains('\0') {
                return Err(ShellError::EnvRefused {
                    name: name.clone(),
                    reason: "NUL byte in value".to_string(),
                });
            }
        }
        let (cwd, write_roots) = self.check_cwd(&req.cwd)?;
        let resolved_path = self.policy.resolve(&req.program)?;
        let read_roots = self.read_roots(&resolved_path);
        let (backend, sandbox) = match self.policy.sandbox.backend() {
            Ok(b) => {
                let summary = SandboxSummary::enforced(&b, &write_roots, &read_roots);
                (Some(b), summary)
            }
            Err(reason) => match self.policy.sandbox.mode() {
                SandboxMode::Required => return Err(ShellError::SandboxUnavailable { reason }),
                SandboxMode::Preferred | SandboxMode::Off => {
                    (None, SandboxSummary::not_enforced(&reason, &write_roots))
                }
            },
        };
        Ok(RunPlan {
            resolved_path,
            cwd,
            args: effective_args(arg_policy, &req.args),
            arg_policy: arg_policy.clone(),
            timeout: self.policy.effective_timeout(req.timeout),
            write_roots,
            read_roots,
            backend,
            sandbox,
        })
    }

    /// Directories a sandboxed run may read beyond the system set: the search path, the
    /// policy's extra roots, the program's own directory (symlinks resolved), and, for a Python
    /// virtual environment's entry point, that environment. Canonical, without repeats.
    fn read_roots(&self, program: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        let mut add = |p: &Path| {
            if let Ok(c) = std::fs::canonicalize(p) {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        };
        for d in &self.policy.search_path {
            add(d);
        }
        for d in self.policy.sandbox.extra_read_roots() {
            add(d);
        }
        let mut programs = vec![program.to_path_buf()];
        for h in &self.policy.helper_programs {
            if let Some(p) = self
                .policy
                .search_path
                .iter()
                .map(|d| d.join(h))
                .find(|p| p.is_file())
            {
                programs.push(p);
            }
        }
        for prog in programs {
            if let Ok(real) = std::fs::canonicalize(&prog) {
                if let Some(dir) = real.parent() {
                    add(dir);
                    if let Some(env) = dir.parent() {
                        if env.join("pyvenv.cfg").is_file() {
                            add(env);
                        }
                    }
                }
            }
        }
        out
    }

    fn check_cwd(&self, cwd: &Path) -> Result<(PathBuf, Vec<PathBuf>), ShellError> {
        let refuse = |reason: String| ShellError::CwdRefused {
            cwd: cwd.to_path_buf(),
            reason,
        };
        if !cwd.is_absolute() {
            return Err(refuse(
                "working directory must be an absolute path".to_string(),
            ));
        }
        let canonical =
            std::fs::canonicalize(cwd).map_err(|e| refuse(format!("cannot resolve: {e}")))?;
        if !canonical.is_dir() {
            return Err(refuse("not a directory".to_string()));
        }
        let roots = (self.cwd_scope)(&canonical).map_err(|reason| ShellError::CwdRefused {
            cwd: canonical.clone(),
            reason,
        })?;
        let mut write_roots = Vec::with_capacity(roots.len());
        for r in roots {
            if !r.is_absolute() {
                return Err(ShellError::CwdRefused {
                    cwd: canonical,
                    reason: format!("write root {} is not absolute", r.display()),
                });
            }
            let c = std::fs::canonicalize(&r).map_err(|e| ShellError::CwdRefused {
                cwd: canonical.clone(),
                reason: format!("write root {} cannot be resolved: {e}", r.display()),
            })?;
            if !write_roots.contains(&c) {
                write_roots.push(c);
            }
        }
        if !write_roots.iter().any(|r| canonical.starts_with(r)) {
            return Err(ShellError::CwdRefused {
                cwd: canonical,
                reason: "the working directory is not inside the folders this run may write"
                    .to_string(),
            });
        }
        Ok((canonical, write_roots))
    }

    /// Run one request to completion (or timeout). Blocking.
    pub fn run(&self, req: &RunRequest) -> Result<RunReport, ShellError> {
        self.run_with_cancel(req, &CancelToken::new())
    }

    /// Run one request to completion, timeout, or cancellation through `cancel`. Blocking.
    ///
    /// When `cancel` is already cancelled at the moment the process would start, nothing is
    /// started and the result is [`ShellError::Cancelled`]. When it is cancelled while the
    /// process runs, the whole process tree is killed and the report has `cancelled: true`
    /// (and `timed_out: false`). A process that had already exited on its own is reported as
    /// it exited.
    pub fn run_with_cancel(
        &self,
        req: &RunRequest,
        cancel: &CancelToken,
    ) -> Result<RunReport, ShellError> {
        let plan = self.plan(req)?;

        let scratch = ScratchDir::create().map_err(|e| ShellError::Spawn {
            program: req.program.clone(),
            reason: format!("cannot create scratch HOME: {e}"),
        })?;
        for (rel, target) in &self.policy.home_links {
            link_into(scratch.path(), rel, target).map_err(|e| ShellError::Spawn {
                program: req.program.clone(),
                reason: format!("cannot prepare the scratch HOME ({}): {e}", rel.display()),
            })?;
        }

        let mut cmd = match &plan.backend {
            Some(backend) => {
                // Seatbelt matches real paths (`/var` is `/private/var` on macOS).
                let scratch_real =
                    std::fs::canonicalize(scratch.path()).map_err(|e| ShellError::Spawn {
                        program: req.program.clone(),
                        reason: format!("cannot resolve the scratch HOME: {e}"),
                    })?;
                let spec = SandboxSpec {
                    write_roots: plan.write_roots.clone(),
                    read_roots: plan.read_roots.clone(),
                    scratch: scratch_real,
                    cwd: plan.cwd.clone(),
                    masked_files: sandbox::env_files(&plan.write_roots),
                };
                sandbox::wrap(backend, &spec, &plan.resolved_path, &plan.args)
            }
            None => {
                let mut c = Command::new(&plan.resolved_path);
                c.args(&plan.args);
                c
            }
        };
        cmd.current_dir(child_cwd(&plan.cwd))
            .env_clear()
            .env("PATH", join_search_path(&self.policy.search_path))
            .env("HOME", scratch.path())
            .env("TMPDIR", scratch.path())
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Leader of a new process group, so a timeout can kill everything it started.
        #[cfg(unix)]
        cmd.process_group(0);
        // Suspended in a new process group with no console window; `ProcessTree::adopt` puts
        // it in this run's job and resumes it.
        #[cfg(windows)]
        cmd.creation_flags(win::CREATION_FLAGS);
        #[cfg(windows)]
        {
            for name in WINDOWS_SCRATCH_ENV {
                cmd.env(name, scratch.path());
            }
            for name in WINDOWS_SYSTEM_ENV {
                if let Some(v) = std::env::var_os(name) {
                    cmd.env(name, v);
                }
            }
        }
        for name in &self.policy.passthrough_env {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        for (k, v) in policy_env(&plan.arg_policy) {
            cmd.env(k, v);
        }
        for (k, v) in &req.env {
            cmd.env(k, v);
        }

        // HGW-2: every repository in the run's write roots, before it (what the run adds that
        // would make git run a program later is reverted after it).
        let git_before = git_state::snapshot(&plan.write_roots);
        let tree = ProcessTree::prepare().map_err(|e| ShellError::Spawn {
            program: req.program.clone(),
            reason: format!("cannot create the process tree container: {e}"),
        })?;
        // Last point before anything starts: a cancelled token starts nothing.
        if cancel.is_cancelled() {
            return Err(ShellError::Cancelled {
                program: req.program.clone(),
            });
        }
        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| ShellError::Spawn {
            program: req.program.clone(),
            reason: e.to_string(),
        })?;
        let tree = tree.adopt(&mut child).map_err(|e| ShellError::Spawn {
            program: req.program.clone(),
            reason: format!("cannot contain the process tree: {e}"),
        })?;

        let out = Capture::spawn_reader(child.stdout.take(), self.policy.stdout_cap);
        let err = Capture::spawn_reader(child.stderr.take(), self.policy.stderr_cap);

        #[cfg(unix)]
        let (status, ended) = wait_with_deadline(&mut child, &tree, started + plan.timeout, cancel);
        #[cfg(unix)]
        let cleanup_error = None;
        #[cfg(windows)]
        let (status, ended, mut cleanup_error) = {
            let waited = wait_with_deadline(&mut child, &tree, started + plan.timeout, cancel);
            drop(tree);
            (waited.status, waited.ended, waited.cleanup_error)
        };
        let timed_out = ended == WaitEnd::TimedOut;
        let cancelled = ended == WaitEnd::Cancelled;
        // Reap anything the leader left behind in its group. (A group id is not reused while
        // any member is alive; when none is left this is a no-op.)
        #[cfg(unix)]
        tree.kill();
        let duration = started.elapsed();

        let drain_deadline = Instant::now() + DRAIN_GRACE;
        let out = out.finish(drain_deadline);
        let err = err.finish(drain_deadline);
        let output_incomplete = !(out.reached_eof && err.reached_eof);
        #[cfg(windows)]
        if output_incomplete {
            add_cleanup_error(
                &mut cleanup_error,
                "output pipes did not reach EOF before the drain deadline".to_string(),
            );
        }

        let (exit_code, signal) = match status {
            Some(s) => (s.code(), exit_signal(&s)),
            None => (None, None),
        };

        #[cfg(windows)]
        if let Err(e) = scratch.remove() {
            add_cleanup_error(
                &mut cleanup_error,
                format!("cannot remove the scratch HOME after process cleanup: {e}"),
            );
        }

        let git_warnings = git_state::revert_new(&git_before);
        Ok(RunReport {
            program: req.program.clone(),
            resolved_path: plan.resolved_path,
            args: plan.args,
            cwd: plan.cwd,
            exit_code,
            signal,
            timed_out,
            cancelled,
            timeout_ms: duration_ms(plan.timeout),
            duration_ms: duration_ms(duration),
            stdout: out.text,
            stderr: err.text,
            stdout_bytes: out.total,
            stderr_bytes: err.total,
            stdout_truncated: out.truncated,
            stderr_truncated: err.truncated,
            output_incomplete,
            cleanup_error,
            sandbox: plan.sandbox,
            git_warnings,
        })
    }
}

/// A fully validated request: what would run, where, and for how long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPlan {
    pub resolved_path: PathBuf,
    pub cwd: PathBuf,
    /// The argv after the program, including policy-added flags.
    pub args: Vec<String>,
    pub arg_policy: ArgPolicy,
    pub timeout: Duration,
    /// Folders a sandboxed run may write (canonical; one of them holds the cwd).
    pub write_roots: Vec<PathBuf>,
    /// Directories beyond the system set a sandboxed run may read (canonical).
    pub read_roots: Vec<PathBuf>,
    /// The sandbox backend the run will use; `None` when it runs without one.
    pub backend: Option<Backend>,
    /// What the member is shown about the sandbox.
    pub sandbox: SandboxSummary,
}

/// The directory handed to the child as its cwd. On Unix, the canonical cwd itself.
#[cfg(unix)]
fn child_cwd(canonical: &Path) -> &Path {
    canonical
}

/// On Windows `canonicalize` yields a verbatim path (`\\?\C:\x`), which many programs
/// (`cmd.exe`, Git for Windows, Node) refuse or mishandle as a working directory. A verbatim
/// *disk* path is handed over as the equivalent plain drive path (`C:\x`); the grant checks
/// and the report keep the canonical form. Other verbatim forms (UNC, device) are kept.
#[cfg(windows)]
fn child_cwd(canonical: &Path) -> PathBuf {
    use std::path::{Component, Prefix};
    let mut comps = canonical.components();
    if let Some(Component::Prefix(p)) = comps.next() {
        if let Prefix::VerbatimDisk(letter) = p.kind() {
            let mut out = PathBuf::from(format!("{}:\\", char::from(letter)));
            out.extend(comps.filter(|c| !matches!(c, Component::RootDir)));
            return out;
        }
    }
    canonical.to_path_buf()
}

/// The file names a bare program name may resolve to on Windows (see [`ShellPolicy::resolve`]).
#[cfg(windows)]
fn windows_exe_names(program: &str) -> Vec<String> {
    let lower = program.to_ascii_lowercase();
    if lower.ends_with(".exe") || lower.ends_with(".com") {
        vec![program.to_string()]
    } else {
        vec![format!("{program}.exe"), format!("{program}.com")]
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn join_search_path(dirs: &[PathBuf]) -> String {
    dirs.iter()
        .map(|d| d.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(PATH_LIST_SEP.encode_utf8(&mut [0u8; 4]))
}

#[cfg(unix)]
fn kill_group(pgid: libc::pid_t) {
    if pgid > 0 {
        // SAFETY: kill(2) with a negative pid signals a process group; it has no memory
        // effects on this process. An error (no such group) is expected and ignored.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

/// Everything one run started: the child's process group on Unix, its Job Object on Windows.
#[cfg(unix)]
struct ProcessTree {
    pgid: libc::pid_t,
}

#[cfg(unix)]
impl ProcessTree {
    /// Nothing to create up front: the group is the child itself (`process_group(0)`).
    fn prepare() -> std::io::Result<PendingTree> {
        Ok(PendingTree)
    }

    fn kill(&self) {
        kill_group(self.pgid);
    }
}

#[cfg(unix)]
struct PendingTree;

#[cfg(unix)]
impl PendingTree {
    fn adopt(self, child: &mut Child) -> std::io::Result<ProcessTree> {
        Ok(ProcessTree {
            pgid: libc::pid_t::try_from(child.id()).unwrap_or(0),
        })
    }
}

#[cfg(windows)]
struct ProcessTree {
    job: win::Job,
}

#[cfg(windows)]
impl ProcessTree {
    /// The job is created before the spawn so a failure leaves no suspended child behind.
    fn prepare() -> std::io::Result<PendingTree> {
        Ok(PendingTree {
            job: win::Job::new()?,
        })
    }

    fn terminate_and_wait_empty(&self, deadline: Instant) -> std::io::Result<()> {
        self.job.terminate_and_wait_empty(deadline)
    }
}

#[cfg(windows)]
struct PendingTree {
    job: win::Job,
}

#[cfg(windows)]
impl PendingTree {
    /// Assign the suspended child to the job and resume it. If that fails the child never
    /// ran a single instruction of the program; it is terminated and reaped.
    fn adopt(self, child: &mut Child) -> std::io::Result<ProcessTree> {
        match self.job.adopt(child) {
            Ok(()) => Ok(ProcessTree { job: self.job }),
            Err(adopt_error) => {
                let deadline = Instant::now() + WINDOWS_CLEANUP_GRACE;
                let job_cleanup = self.job.terminate_and_wait_empty(deadline);
                let leader_cleanup = kill_and_reap_leader_until(child, deadline);
                match (job_cleanup, leader_cleanup) {
                    (Ok(()), Ok(_)) => Err(adopt_error),
                    (job, leader) => Err(std::io::Error::other(format!(
                        "cannot adopt the suspended process: {adopt_error}; cleanup failed ({})",
                        cleanup_failures(job.err(), leader.err())
                            .unwrap_or_else(|| "unknown cleanup failure".to_string())
                    ))),
                }
            }
        }
    }
}

#[cfg(windows)]
fn cleanup_failures(job: Option<std::io::Error>, leader: Option<std::io::Error>) -> Option<String> {
    match (job, leader) {
        (Some(job), Some(leader)) => Some(format!(
            "Job Object cleanup failed: {job}; process leader cleanup failed: {leader}"
        )),
        (Some(job), None) => Some(format!("Job Object cleanup failed: {job}")),
        (None, Some(leader)) => Some(format!("process leader cleanup failed: {leader}")),
        (None, None) => None,
    }
}

#[cfg(windows)]
fn add_cleanup_error(cleanup_error: &mut Option<String>, error: String) {
    match cleanup_error {
        Some(current) => {
            current.push_str("; ");
            current.push_str(&error);
        }
        None => *cleanup_error = Some(error),
    }
}

#[cfg(windows)]
fn reap_leader_until(
    child: &mut Child,
    deadline: Instant,
) -> std::io::Result<std::process::ExitStatus> {
    let mut sleep = Duration::from_millis(2);
    loop {
        match child.try_wait()? {
            Some(status) => return Ok(status),
            None => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "process leader did not exit before the Windows cleanup deadline",
                    ));
                }
                std::thread::sleep(sleep.min(deadline - now));
                sleep = (sleep * 2).min(Duration::from_millis(25));
            }
        }
    }
}

#[cfg(windows)]
fn kill_and_reap_leader_until(
    child: &mut Child,
    deadline: Instant,
) -> std::io::Result<std::process::ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Ok(status);
    }
    let kill_error = child.kill().err();
    match reap_leader_until(child, deadline) {
        Ok(status) => Ok(status),
        Err(reap_error) => Err(match kill_error {
            Some(kill_error) => std::io::Error::other(format!(
                "could not terminate the process leader: {kill_error}; could not reap it: {reap_error}"
            )),
            None => reap_error,
        }),
    }
}

#[cfg(unix)]
fn exit_signal(s: &std::process::ExitStatus) -> Option<i32> {
    s.signal()
}

/// Windows has no signals: a process ended by the job reports its exit code (1) instead.
#[cfg(windows)]
fn exit_signal(_: &std::process::ExitStatus) -> Option<i32> {
    None
}

/// How the wait loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitEnd {
    /// The leader exited on its own (or waiting on it failed).
    Exited,
    /// The wall-clock deadline passed and the tree was killed.
    TimedOut,
    /// The run's [`CancelToken`] was cancelled and the tree was killed.
    Cancelled,
}

/// The longest the wait loop sleeps between polls, which bounds how late a timeout or a
/// cancel is seen.
const WAIT_POLL_MAX: Duration = Duration::from_millis(25);

/// Poll the child until it exits, the deadline passes, or `cancel` is cancelled; on deadline
/// or cancel kill the whole group and reap the leader. Returns the leader's status (`None`
/// only if waiting failed) and how the wait ended.
#[cfg(unix)]
fn wait_with_deadline(
    child: &mut Child,
    tree: &ProcessTree,
    deadline: Instant,
    cancel: &CancelToken,
) -> (Option<std::process::ExitStatus>, WaitEnd) {
    let mut sleep = Duration::from_millis(2);
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return (Some(s), WaitEnd::Exited),
            Ok(None) => {}
            Err(_) => {
                tree.kill();
                return (child.wait().ok(), WaitEnd::Exited);
            }
        }
        if cancel.is_cancelled() {
            tree.kill();
            return (child.wait().ok(), WaitEnd::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            tree.kill();
            return (child.wait().ok(), WaitEnd::TimedOut);
        }
        std::thread::sleep(sleep.min(deadline - now));
        sleep = (sleep * 2).min(WAIT_POLL_MAX);
    }
}

#[cfg(windows)]
struct WindowsWait {
    status: Option<std::process::ExitStatus>,
    ended: WaitEnd,
    cleanup_error: Option<String>,
}

#[cfg(windows)]
fn finish_windows_cleanup(
    child: &mut Child,
    tree: &ProcessTree,
    deadline: Instant,
) -> (Option<std::process::ExitStatus>, Option<String>) {
    let job_error = tree.terminate_and_wait_empty(deadline).err();
    let leader = kill_and_reap_leader_until(child, deadline);
    let (status, leader_error) = match leader {
        Ok(status) => (Some(status), None),
        Err(error) => (None, Some(error)),
    };
    (status, cleanup_failures(job_error, leader_error))
}

/// Poll the Windows leader until it exits, the execution deadline passes, or `cancel` is
/// cancelled (then the Job Object is terminated). Once adoption has succeeded, every path
/// returns the available run facts and any bounded-cleanup failure.
#[cfg(windows)]
fn wait_with_deadline(
    child: &mut Child,
    tree: &ProcessTree,
    deadline: Instant,
    cancel: &CancelToken,
) -> WindowsWait {
    let mut sleep = Duration::from_millis(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let (_, cleanup_error) =
                    finish_windows_cleanup(child, tree, Instant::now() + WINDOWS_CLEANUP_GRACE);
                return WindowsWait {
                    status: Some(status),
                    ended: WaitEnd::Exited,
                    cleanup_error,
                };
            }
            Ok(None) => {}
            Err(wait_error) => {
                let cleanup_deadline = Instant::now() + WINDOWS_CLEANUP_GRACE;
                let (status, mut cleanup_error) =
                    finish_windows_cleanup(child, tree, cleanup_deadline);
                add_cleanup_error(
                    &mut cleanup_error,
                    format!("cannot query the process leader: {wait_error}"),
                );
                return WindowsWait {
                    status,
                    ended: WaitEnd::Exited,
                    cleanup_error,
                };
            }
        }
        if cancel.is_cancelled() {
            let cleanup_deadline = Instant::now() + WINDOWS_CLEANUP_GRACE;
            let (status, cleanup_error) = finish_windows_cleanup(child, tree, cleanup_deadline);
            return WindowsWait {
                status,
                ended: WaitEnd::Cancelled,
                cleanup_error,
            };
        }
        let now = Instant::now();
        if now >= deadline {
            let cleanup_deadline = Instant::now() + WINDOWS_CLEANUP_GRACE;
            let (status, cleanup_error) = finish_windows_cleanup(child, tree, cleanup_deadline);
            return WindowsWait {
                status,
                ended: WaitEnd::TimedOut,
                cleanup_error,
            };
        }
        std::thread::sleep(sleep.min(deadline - now));
        sleep = (sleep * 2).min(WAIT_POLL_MAX);
    }
}

// ------------------------------------------------------------------------------------------
// Output capture
// ------------------------------------------------------------------------------------------

/// HGW-4: the first half of the cap is kept from the start of the stream and the second half
/// from its end, so a long failing build keeps both its first error and its final cause.
#[derive(Default)]
struct CaptureState {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    total: u64,
}

struct Capture {
    state: Arc<Mutex<CaptureState>>,
    done: Option<mpsc::Receiver<()>>,
}

struct Captured {
    text: String,
    total: u64,
    truncated: bool,
    reached_eof: bool,
}

impl Capture {
    fn spawn_reader<R: Read + Send + 'static>(pipe: Option<R>, cap: usize) -> Self {
        let state = Arc::new(Mutex::new(CaptureState::default()));
        let Some(mut pipe) = pipe else {
            return Self { state, done: None };
        };
        let (tx, rx) = mpsc::channel();
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
                        s.total += n as u64;
                        let head_cap = cap.div_ceil(2);
                        let tail_cap = cap - head_cap;
                        let room = head_cap.saturating_sub(s.head.len());
                        let take = room.min(n);
                        s.head.extend_from_slice(&buf[..take]);
                        if tail_cap > 0 {
                            s.tail.extend(&buf[take..n]);
                            let excess = s.tail.len().saturating_sub(tail_cap);
                            s.tail.drain(..excess);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tx.send(());
        });
        Self {
            state,
            done: Some(rx),
        }
    }

    /// Wait (until `deadline`) for EOF, then render what was kept.
    fn finish(self, deadline: Instant) -> Captured {
        let reached_eof = match &self.done {
            None => true,
            Some(rx) => rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .is_ok(),
        };
        let s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let tail: Vec<u8> = s.tail.iter().copied().collect();
        let kept = (s.head.len() + tail.len()) as u64;
        let truncated = s.total > kept;
        let text = if truncated {
            let omitted = s.total.saturating_sub(kept);
            let mut t = format!(
                "{}\n[truncated: {omitted} bytes omitted]",
                lossy_prefix(&s.head)
            );
            if !tail.is_empty() {
                t.push('\n');
                t.push_str(&lossy_suffix(&tail));
            }
            t
        } else {
            let mut all = s.head.clone();
            all.extend_from_slice(&tail);
            String::from_utf8_lossy(&all).into_owned()
        };
        Captured {
            text,
            total: s.total,
            truncated,
            reached_eof,
        }
    }
}

/// Lossy UTF-8 of a capped prefix: a multi-byte character cut in half by the cap is dropped
/// rather than rendered as a replacement character.
fn lossy_prefix(bytes: &[u8]) -> String {
    let end = bytes.len();
    let mut start = end;
    while start > 0 && end - start < 3 && (bytes[start - 1] & 0xC0) == 0x80 {
        start -= 1;
    }
    let mut keep = end;
    if start > 0 {
        let need = match bytes[start - 1] {
            0xF0..=0xFF => 4,
            0xE0..=0xEF => 3,
            0xC0..=0xDF => 2,
            _ => 1,
        };
        if need > 1 && end - (start - 1) < need {
            keep = start - 1;
        }
    }
    String::from_utf8_lossy(&bytes[..keep]).into_owned()
}

/// Lossy UTF-8 of a capped suffix: continuation bytes of a character cut in half at the start
/// are dropped rather than rendered as a replacement character.
fn lossy_suffix(bytes: &[u8]) -> String {
    let skip = bytes
        .iter()
        .take(3)
        .take_while(|b| (**b & 0xC0) == 0x80)
        .count();
    String::from_utf8_lossy(&bytes[skip..]).into_owned()
}

// ------------------------------------------------------------------------------------------
/// Create `home/rel` as a symlink to `target` (a copy where symlinks are not available).
fn link_into(home: &Path, rel: &Path, target: &Path) -> std::io::Result<()> {
    let at = home.join(rel);
    if let Some(parent) = at.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, &at)
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(target, &at).map(|_| ())
    }
}

// Scratch HOME
// ------------------------------------------------------------------------------------------

/// A fresh, private (0700; on Windows an owner-and-SYSTEM-only protected DACL) directory per
/// run, removed on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create() -> std::io::Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "citrate-shell-{}-{}-{nanos}",
            std::process::id(),
            SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        std::fs::DirBuilder::new().mode(0o700).create(&p)?;
        #[cfg(windows)]
        win::create_private_dir(&p)?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    #[cfg(windows)]
    fn remove(mut self) -> std::io::Result<()> {
        match std::fs::remove_dir_all(&self.0) {
            Ok(()) => {
                self.0.clear();
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.0.clear();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossy_prefix_drops_a_split_trailing_char() {
        let s = "héllo".as_bytes();
        // Cut inside the two-byte 'é'.
        assert_eq!(lossy_prefix(&s[..2]), "h");
        assert_eq!(lossy_prefix(s), "héllo");
        let e = "a€".as_bytes(); // '€' is three bytes
        assert_eq!(lossy_prefix(&e[..3]), "a");
        assert_eq!(lossy_prefix(e), "a€");
    }

    #[test]
    fn git_diff_family_gets_no_external_helpers() {
        let args = vec!["diff".to_string(), "HEAD~1".to_string()];
        assert_eq!(
            effective_args(&ArgPolicy::GitReadOnly, &args),
            vec!["diff", "--no-ext-diff", "--no-textconv", "HEAD~1"]
        );
        let args = vec!["status".to_string()];
        assert_eq!(
            effective_args(&ArgPolicy::GitReadOnly, &args),
            vec!["status"]
        );
        assert_eq!(effective_args(&ArgPolicy::Any, &args), vec!["status"]);
    }

    #[test]
    fn reserved_env_names_cannot_be_allowed_for_requests() {
        let p = ShellPolicy::new(Allowlist::empty(), ShellPolicy::default_search_path())
            .expect("policy")
            .with_request_env_allow(&["PATH", "HOME", "FOUNDRY_PROFILE"]);
        assert_eq!(p.request_env_allow, vec!["FOUNDRY_PROFILE".to_string()]);
    }

    #[test]
    fn error_kinds_are_stable() {
        let e = ShellError::ProgramNotAllowed {
            program: "rm".into(),
        };
        assert_eq!(e.kind(), "program_not_allowed");
        assert!(e.to_string().contains("not on the shell allowlist"));
        let e = ShellError::Cancelled {
            program: "npm".into(),
        };
        assert_eq!(e.kind(), "cancelled");
        assert!(e.to_string().contains("nothing ran"));
    }

    #[test]
    fn a_cancel_token_is_shared_by_its_clones() {
        let a = CancelToken::new();
        let b = a.clone();
        assert!(!a.is_cancelled() && !b.is_cancelled());
        b.cancel();
        assert!(a.is_cancelled() && b.is_cancelled());
        assert!(!CancelToken::new().is_cancelled());
    }

    #[test]
    fn cleanup_failure_is_serialized_and_never_passes() {
        let report = RunReport {
            program: "tool".into(),
            resolved_path: PathBuf::from("tool"),
            args: Vec::new(),
            cwd: PathBuf::from("."),
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            cancelled: false,
            timeout_ms: 1_000,
            duration_ms: 10,
            stdout: "ok".into(),
            stderr: String::new(),
            stdout_bytes: 2,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            output_incomplete: false,
            cleanup_error: Some("scratch removal failed".into()),
            sandbox: SandboxSummary::not_enforced("test", &[]),
            git_warnings: Vec::new(),
        };

        assert!(!report.passed());
        assert_eq!(report.to_json()["passed"], false);
        assert_eq!(report.to_json()["cleanup_error"], "scratch removal failed");

        // A cancelled run never passes, even with exit code 0 and clean cleanup.
        let cancelled = RunReport {
            cleanup_error: None,
            cancelled: true,
            ..report
        };
        assert!(!cancelled.passed());
        assert_eq!(cancelled.to_json()["cancelled"], true);
    }

    #[cfg(unix)]
    #[test]
    fn plan_reports_without_running() {
        let d = std::env::temp_dir();
        let r = ShellRunner::new(
            ShellPolicy::new(Allowlist::hello_mint(), vec![PathBuf::from("/usr/bin")])
                .expect("policy")
                .with_max_timeout(Duration::from_secs(5)),
            |_p: &Path| Ok(()),
        );
        let plan = r
            .plan(&RunRequest::new("git", vec!["log".into()], &d).timeout(Duration::from_secs(60)))
            .expect("plan");
        assert_eq!(plan.resolved_path, PathBuf::from("/usr/bin/git"));
        assert_eq!(plan.args, vec!["log", "--no-ext-diff", "--no-textconv"]);
        assert_eq!(plan.timeout, Duration::from_secs(5));
    }

    #[cfg(windows)]
    #[test]
    fn windows_reserved_env_is_case_insensitive() {
        let p = ShellPolicy::new(Allowlist::empty(), ShellPolicy::default_search_path())
            .expect("policy")
            .with_request_env_allow(&[
                "Path",
                "home",
                "UserProfile",
                "temp",
                "SYSTEMROOT",
                "FOUNDRY_PROFILE",
            ]);
        assert_eq!(p.request_env_allow, vec!["FOUNDRY_PROFILE".to_string()]);
    }

    #[cfg(windows)]
    #[test]
    fn windows_search_path_uses_semicolons_and_accepts_drive_letters() {
        let p = ShellPolicy::default_search_path();
        assert!(p.iter().all(|d| d.is_absolute()));
        assert!(ShellPolicy::new(Allowlist::empty(), p.clone()).is_ok());
        assert!(join_search_path(&p).contains(';'));
        assert!(ShellPolicy::new(Allowlist::empty(), vec![PathBuf::from("C:\\a;C:\\b")]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_resolution_tries_exe_and_com_but_never_scripts() {
        assert_eq!(windows_exe_names("forge"), vec!["forge.exe", "forge.com"]);
        assert_eq!(windows_exe_names("git.EXE"), vec!["git.EXE"]);
        let d = tempfile::tempdir().expect("tempdir");
        std::fs::write(d.path().join("tool.cmd"), b"@echo off").expect("write");
        std::fs::write(d.path().join("tool.bat"), b"@echo off").expect("write");
        let p = ShellPolicy::new(Allowlist::empty(), vec![d.path().to_path_buf()]).expect("policy");
        assert!(matches!(
            p.resolve("tool"),
            Err(ShellError::ProgramNotFound { .. })
        ));
        std::fs::write(d.path().join("tool.exe"), b"MZ").expect("write");
        assert_eq!(
            p.resolve("tool").expect("resolve"),
            d.path().join("tool.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_plan_resolves_a_system_program() {
        let d = std::env::temp_dir();
        let r = ShellRunner::new(
            ShellPolicy::new(
                Allowlist::empty().allow("whoami", ArgPolicy::Any),
                ShellPolicy::default_search_path(),
            )
            .expect("policy"),
            |_p: &Path| Ok(()),
        );
        let plan = r
            .plan(&RunRequest::new("whoami", vec![], &d))
            .expect("plan");
        assert!(plan
            .resolved_path
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("\\system32\\whoami.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_child_cwd_drops_the_verbatim_disk_prefix() {
        assert_eq!(
            child_cwd(Path::new(r"\\?\C:\work\proj")),
            PathBuf::from(r"C:\work\proj")
        );
        assert_eq!(child_cwd(Path::new(r"C:\work")), PathBuf::from(r"C:\work"));
        assert_eq!(
            child_cwd(Path::new(r"\\?\UNC\srv\share\x")),
            PathBuf::from(r"\\?\UNC\srv\share\x")
        );
    }
}
