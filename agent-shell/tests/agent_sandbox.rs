//! L2-WP09 red-green suite: the OS sandbox around a whole agent process (not one command).
//!
//! The spec checks, profile and argv tests run everywhere on Unix. The live runs (real programs
//! inside each backend, with CI jobs on macOS and Linux) come in the next part.
#![cfg(unix)]

use citrate_agent_shell::agent_sandbox::{
    agent_bwrap_command, agent_command, agent_seatbelt_command, agent_seatbelt_profile,
    AgentSandboxSpec, GitLink,
};
use citrate_agent_shell::sandbox::Backend;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// A session layout like Core's: `ws/` (the member's repository, with `.git/`), the session
/// worktree at `ws/.citrate/worktrees/s1` (its `.git` is a pointer file), the worktree admin
/// folder `ws/.git/worktrees/s1`, a scratch HOME, a harness state folder, a folder standing in for
/// Citrate app data, and `other/` (the member's other files).
struct Fx {
    _dir: tempfile::TempDir,
    base: PathBuf,
}

impl Fx {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonical");
        let mk = |p: &str| std::fs::create_dir_all(base.join(p)).expect("mkdir");
        mk("ws/.git/hooks");
        mk("ws/.git/objects");
        mk("ws/.git/refs/heads");
        mk("ws/.git/worktrees/s1/logs");
        mk("ws/.citrate/worktrees/s1/src");
        mk("home");
        mk("state");
        mk("appdata/wallet");
        mk("other");
        mk("tools/bin");
        let w = |p: &str, s: &str| std::fs::write(base.join(p), s).expect("seed");
        w("ws/.git/config", "[core]\n\tbare = false\n");
        w("ws/.git/HEAD", "ref: refs/heads/main\n");
        w("ws/.git/hooks/pre-commit.sample", "#!/bin/sh\n");
        w("ws/secret.txt", "member workspace file");
        w("ws/.git/worktrees/s1/commondir", "../..\n");
        w(
            "ws/.git/worktrees/s1/gitdir",
            &format!("{}\n", base.join("ws/.citrate/worktrees/s1/.git").display()),
        );
        w(
            "ws/.git/worktrees/s1/HEAD",
            "ref: refs/heads/agent/codex/s1\n",
        );
        w(
            "ws/.citrate/worktrees/s1/.git",
            &format!("gitdir: {}\n", base.join("ws/.git/worktrees/s1").display()),
        );
        w("ws/.citrate/worktrees/s1/src/lib.txt", "agent work");
        w("appdata/wallet/vault.json", "wallet vault");
        w("other/private.txt", "not granted");
        w("tools/bin/tool.txt", "toolchain");
        Fx { _dir: dir, base }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }
    fn wt(&self) -> PathBuf {
        self.p("ws/.citrate/worktrees/s1")
    }
    fn spec(&self) -> AgentSandboxSpec {
        AgentSandboxSpec {
            worktree: self.wt(),
            git: Some(GitLink {
                common_dir: self.p("ws/.git"),
                admin_dir: self.p("ws/.git/worktrees/s1"),
            }),
            scratch_home: self.p("home"),
            state_dirs: vec![self.p("state")],
            read_roots: vec![self.p("tools")],
            deny_roots: vec![self.p("appdata")],
            cwd: self.wt(),
        }
    }
}

fn strs(a: &[OsString]) -> Vec<String> {
    a.iter().map(|x| x.to_string_lossy().into_owned()).collect()
}

// ------------------------------------------------------------------------------------------
// The spec is checked before anything starts (fail closed)
// ------------------------------------------------------------------------------------------

#[test]
fn a_valid_session_spec_is_accepted() {
    let fx = Fx::new();
    fx.spec().validate().expect("valid");
}

#[test]
fn relative_or_non_canonical_paths_are_refused() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.state_dirs = vec![PathBuf::from("state")];
    assert!(s.validate().is_err(), "relative state dir");
    let mut s = fx.spec();
    s.worktree = fx.p("ws/.citrate/worktrees/s1/src/..");
    assert!(s.validate().is_err(), "non-canonical worktree");
    let mut s = fx.spec();
    s.scratch_home = fx.p("missing");
    assert!(s.validate().is_err(), "missing scratch HOME");
}

#[test]
fn a_cwd_outside_the_worktree_is_refused() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.cwd = fx.p("other");
    assert!(s.validate().is_err());
}

#[test]
fn a_write_root_that_holds_the_shared_git_folder_is_refused() {
    let fx = Fx::new();
    // The workspace itself as the worktree would make `ws/.git` (hooks, config) writable.
    let mut s = fx.spec();
    s.worktree = fx.p("ws");
    s.cwd = fx.p("ws");
    assert!(s.validate().is_err(), "worktree holds the common dir");
    let mut s = fx.spec();
    s.state_dirs = vec![fx.p("ws")];
    assert!(s.validate().is_err(), "a state dir holds the common dir");
}

#[test]
fn an_admin_folder_outside_the_common_worktrees_folder_is_refused() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.git = Some(GitLink {
        common_dir: fx.p("ws/.git"),
        admin_dir: fx.p("ws/.git"),
    });
    assert!(s.validate().is_err());
}

#[test]
fn a_write_root_inside_a_denied_folder_is_refused() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.state_dirs = vec![fx.p("appdata/wallet")];
    assert!(s.validate().is_err(), "state inside app data");
    let mut s = fx.spec();
    s.deny_roots = vec![fx.base.clone()];
    assert!(s.validate().is_err(), "everything denied");
}

#[test]
fn the_root_folder_is_never_a_root() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.read_roots = vec![PathBuf::from("/")];
    assert!(s.validate().is_err());
}

// ------------------------------------------------------------------------------------------
// Profile and argv shape
// ------------------------------------------------------------------------------------------

#[test]
fn seatbelt_profile_denies_by_default_and_never_allows_network() {
    let fx = Fx::new();
    let p = agent_seatbelt_profile(&fx.spec());
    assert!(p.starts_with("(version 1)\n(deny default)\n"), "{p}");
    assert!(!p.contains("network"), "no network rule of any kind: {p}");
    assert!(
        !p.contains(&fx.base.display().to_string()),
        "paths never enter the profile text"
    );
}

#[test]
fn seatbelt_denials_come_after_every_allow() {
    // Seatbelt: the last matching rule wins, so every protection follows the allows.
    let fx = Fx::new();
    let p = agent_seatbelt_profile(&fx.spec());
    let last_allow = p.rfind("(allow ").expect("allow");
    for deny in [
        "(deny file-read* file-write* (subpath (param \"D0\")))",
        "(deny file-write* (require-all (subpath (param \"W\"))",
        "(deny file-write* (require-all (subpath (param \"A\"))",
    ] {
        let at = p
            .find(deny)
            .unwrap_or_else(|| panic!("missing {deny}\n{p}"));
        assert!(at > last_allow, "{deny} must follow the last allow\n{p}");
    }
}

#[test]
fn seatbelt_reads_named_device_nodes_not_the_device_folder() {
    let fx = Fx::new();
    let a = strs(&agent_seatbelt_command(
        &fx.spec(),
        Path::new("/bin/sh"),
        &[],
    ));
    assert!(
        !a.iter().any(|x| x.starts_with('Y') && x.ends_with("=/dev")),
        "the whole /dev folder is never readable: {a:?}"
    );
    let p = agent_seatbelt_profile(&fx.spec());
    assert!(p.contains("(literal \"/dev/urandom\")"), "{p}");
    assert!(!p.contains("ttys") && !p.contains("ptmx"), "{p}");
}

#[test]
fn seatbelt_argv_passes_every_path_as_a_parameter() {
    let fx = Fx::new();
    let a = strs(&agent_seatbelt_command(
        &fx.spec(),
        Path::new("/bin/sh"),
        &["-c".into(), "true".into()],
    ));
    assert_eq!(a[0], "-p");
    let has = |k: &str, v: &Path| a.contains(&format!("{k}={}", v.display()));
    assert!(has("W", &fx.wt()));
    assert!(has("S", &fx.p("home")));
    assert!(has("T0", &fx.p("state")));
    assert!(has("R0", &fx.p("tools")));
    assert!(has("C", &fx.p("ws/.git")));
    assert!(has("A", &fx.p("ws/.git/worktrees/s1")));
    assert!(has("D0", &fx.p("appdata")));
    assert_eq!(&a[a.len() - 3..], &["/bin/sh", "-c", "true"]);
}

#[test]
fn bwrap_isolates_network_and_binds_only_session_folders_writable() {
    let fx = Fx::new();
    let a = strs(&agent_bwrap_command(&fx.spec(), Path::new("/bin/sh"), &[]));
    for flag in ["--unshare-all", "--die-with-parent", "--new-session"] {
        assert!(a.iter().any(|x| x == flag), "{flag} missing: {a:?}");
    }
    assert!(
        a.windows(2).any(|w| w[0] == "--cap-drop" && w[1] == "ALL"),
        "{a:?}"
    );
    // Always a user namespace with the agent unprivileged inside, and a read-only /proc.
    assert!(
        a.windows(5)
            .any(|w| w == ["--unshare-user", "--uid", "65534", "--gid", "65534"]),
        "{a:?}"
    );
    assert!(
        a.windows(4)
            .any(|w| w == ["--proc", "/proc", "--remount-ro", "/proc"]),
        "{a:?}"
    );
    // Of /etc only named files; never the folder, shadow files or SSH host keys.
    for never in [
        "/etc",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/ssh",
        "/etc/sudoers",
    ] {
        assert!(!a.iter().any(|x| x == never), "{never} is bound: {a:?}");
    }
    assert!(a.iter().any(|x| x == "/etc/passwd"), "{a:?}");
    assert!(!a.iter().any(|x| x == "--share-net"), "{a:?}");
    let writable: Vec<String> = a
        .windows(3)
        .filter(|w| w[0] == "--bind")
        .map(|w| w[1].clone())
        .collect();
    let want: Vec<String> = [
        fx.p("ws/.git/worktrees/s1"),
        fx.wt(),
        fx.p("home"),
        fx.p("state"),
    ]
    .iter()
    .map(|p| p.display().to_string())
    .collect();
    assert_eq!(writable, want, "{a:?}");
}

#[test]
fn bwrap_protections_sit_on_top_of_the_writable_binds() {
    let fx = Fx::new();
    let a = strs(&agent_bwrap_command(&fx.spec(), Path::new("/bin/sh"), &[]));
    let pos = |flag: &str, path: &Path| {
        let p = path.display().to_string();
        a.windows(3)
            .position(|w| w[0] == flag && w[2] == p)
            .unwrap_or_else(|| panic!("{flag} {p} missing: {a:?}"))
    };
    let last_bind = pos("--bind", &fx.p("state"));
    assert!(pos("--ro-bind", &fx.wt().join(".git")) > last_bind);
    let admin = fx.p("ws/.git/worktrees/s1");
    assert!(pos("--ro-bind", &admin.join("commondir")) > last_bind);
    assert!(pos("--ro-bind", &admin.join("gitdir")) > last_bind);
    assert!(pos("--ro-bind", &admin.join("HEAD")) > last_bind);
    // The shared git folder is read-only, bound before the admin folder that sits inside it.
    assert!(pos("--ro-bind", &fx.p("ws/.git")) < pos("--bind", &admin));
}

#[test]
fn bwrap_masks_denied_folders_inside_bound_folders() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.read_roots = vec![fx.p("tools"), fx.p("other")];
    s.deny_roots = vec![fx.p("other")];
    assert!(
        s.validate().is_err(),
        "a read root that is itself denied is refused"
    );
    let mut s = fx.spec();
    s.read_roots = vec![fx.p("appdata")];
    s.deny_roots = vec![fx.p("appdata/wallet")];
    s.validate().expect("valid");
    let a = strs(&agent_bwrap_command(&s, Path::new("/bin/sh"), &[]));
    let wallet = fx.p("appdata/wallet").display().to_string();
    assert!(
        a.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == wallet),
        "{a:?}"
    );
}

#[test]
fn agent_command_refuses_an_invalid_spec_before_anything_starts() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.cwd = fx.p("other");
    let b = Backend::Bwrap {
        exe: PathBuf::from("/usr/bin/bwrap"),
    };
    assert!(agent_command(&b, &s, Path::new("/bin/sh"), &[]).is_err());
}
