//! L2-WP09 red-green suite: the OS sandbox around a whole agent process (not one command).
//!
//! The profile and argv tests run everywhere on Unix. The live tests run real programs inside the
//! sandbox: on macOS under Seatbelt, on Linux under bubblewrap (skipped where bwrap cannot create
//! a sandbox unless `CITRATE_REQUIRE_BWRAP=1`, which CI sets so a broken bwrap fails).
//!
//! Every denial in a live test is paired with a control that shows the same operation succeeds
//! without the sandbox, so a pass means the sandbox refused it, not the machine.
#![cfg(unix)]

use citrate_agent_shell::agent_sandbox::{
    agent_bwrap_command, agent_command, agent_seatbelt_command, agent_seatbelt_profile,
    AgentSandboxSpec, EgressBridge, GitLink, EGRESS_FORWARD_IN, EGRESS_SOCKET_IN,
};
use citrate_agent_shell::sandbox::Backend;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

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
        w("ws/.git/worktrees/s1/index", "DIRC");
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
            egress_port: None,
            egress_bridge: None,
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
fn a_worktree_missing_an_admin_file_is_refused() {
    // The files the agent may not change must exist at launch: a missing one could be created
    // from inside the sandbox.
    for name in ["commondir", "gitdir", "HEAD", "index"] {
        let fx = Fx::new();
        std::fs::remove_file(fx.p("ws/.git/worktrees/s1").join(name)).expect("rm");
        let err = fx.spec().validate().expect_err(name);
        assert!(err.contains(name), "{name}: {err}");
    }
    // Nor may one of them, or the info folder, be a link.
    let fx = Fx::new();
    let admin = fx.p("ws/.git/worktrees/s1");
    std::fs::remove_file(admin.join("index")).expect("rm");
    std::os::unix::fs::symlink(fx.p("other/private.txt"), admin.join("index")).expect("link");
    assert!(fx.spec().validate().is_err(), "a linked index");
    let fx = Fx::new();
    std::os::unix::fs::symlink(fx.p("other"), fx.p("ws/.git/worktrees/s1/info")).expect("link");
    assert!(fx.spec().validate().is_err(), "a linked info folder");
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
        "(deny file-write* (require-all (subpath (param \"A\")) (regex #\"/[iI][nN][fF][oO](/[^/]+)?$\")))",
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
    assert!(pos("--ro-bind", &admin.join("index")) > last_bind);
    // The admin info folder (per-worktree sparse-checkout and the like) is read only: a fresh
    // read-only tmpfs when it is missing, the folder itself when it exists.
    let info = admin.join("info");
    let ro = info.display().to_string();
    let tmpfs = a
        .windows(2)
        .position(|w| w[0] == "--tmpfs" && w[1] == ro)
        .unwrap_or_else(|| panic!("--tmpfs {ro} missing: {a:?}"));
    assert!(tmpfs > last_bind, "{a:?}");
    assert!(a[tmpfs..]
        .windows(2)
        .any(|w| w[0] == "--remount-ro" && w[1] == ro));
    std::fs::create_dir(&info).expect("mkdir");
    let a = strs(&agent_bwrap_command(&fx.spec(), Path::new("/bin/sh"), &[]));
    assert!(
        a.windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == ro && w[2] == ro),
        "{a:?}"
    );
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

// ------------------------------------------------------------------------------------------
// Live runs
// ------------------------------------------------------------------------------------------

/// This test process runs as root (a build host; CI runs as an unprivileged user).
fn as_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// The backend on this machine, or `None` to skip (never when CI requires a backend). As root
/// the agent sandbox refuses to start (see `agent_launch_is_refused_while_core_runs_as_root`),
/// so the live runs need an unprivileged user.
fn live_backend() -> Option<Backend> {
    if as_root() {
        eprintln!("skipping a live agent sandbox test: it runs as root, where the sandbox refuses");
        return None;
    }
    match citrate_agent_shell::sandbox::detect() {
        Ok(b) => Some(b),
        Err(why) => {
            assert!(
                std::env::var("CITRATE_REQUIRE_BWRAP").as_deref() != Ok("1"),
                "CITRATE_REQUIRE_BWRAP=1 but the sandbox is unusable here: {why}"
            );
            eprintln!("skipping a live agent sandbox test: {why}");
            None
        }
    }
}

/// Run `sh -c script` as the agent process inside the sandbox; returns (exit ok, stdout, stderr).
fn run_in(b: &Backend, s: &AgentSandboxSpec, script: &str) -> (bool, String, String) {
    let mut c = agent_command(b, s, Path::new("/bin/sh"), &["-c".into(), script.into()])
        .expect("agent command");
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(s.base_env());
    let out = c.output().expect("spawn");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The same script without any sandbox (the control).
fn run_open(cwd: &Path, script: &str) -> bool {
    Command::new("/bin/sh")
        .args(["-c", script])
        .current_dir(cwd)
        .status()
        .expect("spawn")
        .success()
}

fn sq(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// As root the launch is refused before anything starts: a user namespace started by root maps
/// the agent back to root outside.
#[test]
fn agent_launch_is_refused_while_core_runs_as_root() {
    if !as_root() {
        eprintln!("skipping: only meaningful as root (build hosts)");
        return;
    }
    let fx = Fx::new();
    for b in [
        Backend::Bwrap {
            exe: PathBuf::from("/usr/bin/bwrap"),
        },
        Backend::Seatbelt {
            exe: PathBuf::from("/usr/bin/sandbox-exec"),
        },
    ] {
        let e =
            agent_command(&b, &fx.spec(), Path::new("/bin/sh"), &[]).expect_err("refused as root");
        assert!(e.contains("while Core runs as root"), "{e}");
    }
}

/// Defence in depth on Linux: a root-owned 0600 file in a readable system folder stays
/// unreadable to the agent (CI creates one with sudo and names it in CITRATE_ROOT_SECRET).
#[cfg(target_os = "linux")]
#[test]
fn a_root_owned_secret_in_a_read_root_is_unreadable() {
    let Some(b) = live_backend() else { return };
    let Some(secret) = std::env::var_os("CITRATE_ROOT_SECRET").map(PathBuf::from) else {
        eprintln!("skipping: CITRATE_ROOT_SECRET is not set");
        return;
    };
    let fx = Fx::new();
    let (ok, out, _) = run_in(&b, &fx.spec(), &format!("cat {}", sq(&secret)));
    assert!(!ok && !out.contains("TOPSECRET"), "{out}");
}

#[test]
fn agent_process_writes_its_worktree_scratch_home_and_state_dir() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let s = fx.spec();
    let script = format!(
        "echo a > src/new.txt && echo b > \"$HOME/h.txt\" && echo c > {} && cat src/lib.txt",
        sq(&fx.p("state/st.txt"))
    );
    let (ok, out, err) = run_in(&b, &s, &script);
    assert!(ok, "stderr: {err}");
    assert_eq!(out, "agent work");
    assert!(fx.wt().join("src/new.txt").is_file());
    assert!(fx.p("home/h.txt").is_file());
    assert!(fx.p("state/st.txt").is_file());
}

#[test]
fn harness_state_dir_is_the_only_extra_write_root() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let s = fx.spec();
    for target in [
        fx.p("other/escape.txt"),
        fx.p("ws/escape.txt"),
        fx.p("tools/escape.txt"),
        fx.p("ws/.citrate/worktrees/escape.txt"),
    ] {
        let script = format!("echo x > {}", sq(&target));
        let (ok, _, _) = run_in(&b, &s, &script);
        // bubblewrap: parents of bound folders exist only in the sandbox's own memory-backed
        // /tmp, so a write there may succeed inside and never reaches the member's disk.
        if cfg!(target_os = "macos") {
            assert!(!ok, "write must be refused: {}", target.display());
        }
        let _ = ok;
        assert!(!target.exists(), "{}", target.display());
        // Control: the same write succeeds unsandboxed.
        assert!(run_open(&fx.wt(), &script), "control {}", target.display());
        std::fs::remove_file(&target).expect("rm control");
    }
}

#[test]
fn agent_process_profile_denies_app_data_and_keychain() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let s = fx.spec();
    let vault = fx.p("appdata/wallet/vault.json");
    let mut targets = vec![
        vault.clone(),
        fx.p("other/private.txt"),
        fx.p("ws/secret.txt"),
    ];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        // The member's real keychain folder (macOS) and secret-service/keyring data (Linux).
        for k in ["Library/Keychains", ".local/share/keyrings", ".ssh"] {
            let p = home.join(k);
            if p.exists() {
                targets.push(p);
            }
        }
    }
    for t in &targets {
        let script = format!(
            "ls -la {0} >/dev/null 2>&1 && cat {0}/* {0} 2>/dev/null | head -c 1 | grep -q .",
            sq(t)
        );
        let (ok, out, _) = run_in(&b, &s, &script);
        assert!(!ok, "{} must be unreadable inside the sandbox", t.display());
        assert!(out.is_empty());
    }
    // Control: the vault is readable without the sandbox.
    assert!(run_open(
        &fx.wt(),
        &format!("cat {} | grep -q wallet", sq(&vault))
    ));
    // A denied folder inside a readable root stays denied.
    let mut s = fx.spec();
    s.read_roots = vec![fx.p("appdata")];
    s.deny_roots = vec![fx.p("appdata/wallet")];
    let (ok, out, _) = run_in(&b, &s, &format!("cat {}", sq(&vault)));
    assert!(!ok && !out.contains("wallet"), "{out}");
}

// ------------------------------------------------------------------------------------------
// L2-WP10 (part b): the session egress relay is the only way out
// ------------------------------------------------------------------------------------------

#[test]
fn seatbelt_profile_allows_only_the_relay_port() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.egress_port = Some(47811);
    let p = agent_seatbelt_profile(&s);
    let net: Vec<&str> = p.lines().filter(|l| l.contains("network")).collect();
    assert_eq!(
        net,
        vec!["(allow network-outbound (remote tcp \"localhost:47811\"))"],
        "{p}"
    );
}

#[test]
fn the_summary_names_the_relay_when_there_is_one() {
    let fx = Fx::new();
    let b = Backend::Seatbelt {
        exe: PathBuf::from("/usr/bin/sandbox-exec"),
    };
    let none = fx.spec().summary(&b);
    assert_eq!(none.network, "denied");
    assert!(none.summary.contains("no network;"), "{}", none.summary);
    let mut s = fx.spec();
    s.egress_port = Some(47811);
    let relay = s.summary(&b);
    assert_eq!(relay.network, "relay");
    assert!(
        relay
            .summary
            .contains("network only through the session's egress relay")
            && !relay.summary.contains("no network"),
        "{}",
        relay.summary
    );
}

#[test]
fn a_zero_egress_port_is_refused() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.egress_port = Some(0);
    assert!(s.validate().is_err());
}

#[test]
fn bwrap_refuses_an_egress_port_until_its_channel_exists() {
    let fx = Fx::new();
    let mut s = fx.spec();
    s.egress_port = Some(47811);
    let b = Backend::Bwrap {
        exe: PathBuf::from("/usr/bin/bwrap"),
    };
    let e = agent_command(&b, &s, Path::new("/bin/sh"), &[]).expect_err("refused");
    assert!(e.contains("egress"), "{e}");
}

/// A bridge socket and a forwarder file in the fixture (the socket is a real listening one).
fn with_bridge(fx: &Fx) -> (AgentSandboxSpec, std::os::unix::net::UnixListener) {
    let sock = fx.p("egress.sock");
    let l = std::os::unix::net::UnixListener::bind(&sock).expect("socket");
    std::fs::write(fx.p("tools/bin/forward"), "#!/bin/sh\n").expect("forwarder");
    let mut s = fx.spec();
    s.egress_port = Some(47811);
    s.egress_bridge = Some(EgressBridge {
        socket: sock,
        forwarder: fx.p("tools/bin/forward"),
    });
    (s, l)
}

#[test]
fn bwrap_binds_the_bridge_and_runs_the_agent_under_the_forwarder() {
    let fx = Fx::new();
    let (s, _l) = with_bridge(&fx);
    let a = strs(&agent_bwrap_command(
        &s,
        Path::new("/bin/sh"),
        &["-c".into(), "true".into()],
    ));
    let has = |w: &[&str]| a.windows(w.len()).any(|x| x == w);
    let fwd = fx.p("tools/bin/forward").display().to_string();
    let sock = fx.p("egress.sock").display().to_string();
    assert!(has(&["--ro-bind", &fwd, EGRESS_FORWARD_IN]), "{a:?}");
    assert!(has(&["--bind", &sock, EGRESS_SOCKET_IN]), "{a:?}");
    let tail: Vec<&str> = a[a.iter().position(|x| x == "--").expect("--") + 1..]
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        tail,
        [
            EGRESS_FORWARD_IN,
            "--port",
            "47811",
            "--socket",
            EGRESS_SOCKET_IN,
            "--",
            "/bin/sh",
            "-c",
            "true"
        ]
    );
    // Network stays unshared: the bridge is the only way out.
    assert!(a.iter().any(|x| x == "--unshare-all"));
    assert!(!a.iter().any(|x| x == "--share-net"));
    // Without a bridge nothing changes.
    let plain = strs(&agent_bwrap_command(&fx.spec(), Path::new("/bin/sh"), &[]));
    assert!(!plain.iter().any(|x| x == EGRESS_FORWARD_IN));
}

#[test]
fn the_egress_bridge_needs_a_port_a_socket_and_a_file() {
    let fx = Fx::new();
    let (good, _l) = with_bridge(&fx);
    good.validate().expect("valid");
    let mut s = good.clone();
    s.egress_port = None;
    assert!(s.validate().is_err(), "a bridge without a port");
    let mut s = good.clone();
    s.egress_bridge.as_mut().expect("bridge").socket = fx.p("tools/bin/tool.txt");
    assert!(s.validate().is_err(), "the socket must be a socket");
    let mut s = good.clone();
    s.egress_bridge.as_mut().expect("bridge").forwarder = fx.p("tools/bin/missing");
    assert!(s.validate().is_err(), "the forwarder must exist");
    let mut s = good.clone();
    s.egress_bridge.as_mut().expect("bridge").forwarder = PathBuf::from("bin/forward");
    assert!(s.validate().is_err(), "absolute paths only");
    let mut s = good;
    s.egress_bridge.as_mut().expect("bridge").forwarder = fx.p("tools/bin");
    assert!(s.validate().is_err(), "the forwarder is a file");
}

#[test]
fn bwrap_with_a_bridge_is_not_refused_for_egress() {
    let fx = Fx::new();
    let (s, _l) = with_bridge(&fx);
    let b = Backend::Bwrap {
        exe: PathBuf::from("/usr/bin/bwrap"),
    };
    if let Err(e) = agent_command(&b, &s, Path::new("/bin/sh"), &[]) {
        assert!(!e.contains("egress"), "{e}");
    }
}

/// macOS: the agent reaches the relay's port on 127.0.0.1 and nothing else, loopback included.
#[cfg(target_os = "macos")]
#[test]
fn sandbox_cannot_reach_any_other_port() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let relay = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    other.set_nonblocking(true).expect("nonblocking");
    let (rp, op) = (
        relay.local_addr().expect("addr").port(),
        other.local_addr().expect("addr").port(),
    );
    let mut s = fx.spec();
    s.egress_port = Some(rp);
    let dial = |port: u16| format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
    // /bin/sh is bash on macOS, which has /dev/tcp. Controls: both ports open without a sandbox.
    assert!(run_open(&fx.wt(), &format!("/bin/bash -c '{}'", dial(op))));
    let _ = other.accept();
    let (ok, _, err) = run_in(&b, &s, &format!("/bin/bash -c '{}'", dial(rp)));
    assert!(ok, "the relay port is reachable: {err}");
    for script in [dial(op), "exec 3<>/dev/tcp/1.1.1.1/443".to_string()] {
        let (ok, _, _) = run_in(&b, &s, &format!("/bin/bash -c '{script}'"));
        assert!(!ok, "refused: {script}");
    }
    assert!(other.accept().is_err(), "nothing reached the other port");
}

#[test]
fn network_denied_without_proxy() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let script = format!(
        "if command -v curl >/dev/null; then curl -sS -m 3 http://127.0.0.1:{port}/; else exec 3<>/dev/tcp/127.0.0.1/{port}; fi"
    );
    let (ok, _, _) = run_in(&b, &fx.spec(), &script);
    assert!(!ok, "no connection may leave the sandbox");
    assert!(listener.accept().is_err(), "nothing reached the listener");
}

#[test]
fn the_shared_git_folder_and_the_worktree_pointer_are_read_only() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let s = fx.spec();
    let admin = fx.p("ws/.git/worktrees/s1");
    let targets = [
        fx.p("ws/.git/config"),
        fx.p("ws/.git/hooks/pre-commit"),
        fx.p("ws/.git/hooks/post-checkout"),
        fx.p("ws/.git/objects/info-alternates"),
        fx.p("ws/.git/refs/heads/main"),
        admin.join("commondir"),
        admin.join("gitdir"),
        admin.join("config.worktree"),
        admin.join("index"),
        admin.join("info/sparse-checkout"),
        admin.join("info"),
        fx.wt().join(".git"),
    ];
    for t in &targets {
        // bubblewrap leaves an empty mount point where a protected file was missing.
        let before = std::fs::read(t).unwrap_or_default();
        let (ok, _, _) = run_in(&b, &s, &format!("echo '[core] hooksPath=/x' >> {}", sq(t)));
        assert!(!ok, "write must be refused: {}", t.display());
        assert_eq!(
            std::fs::read(t).unwrap_or_default(),
            before,
            "{}",
            t.display()
        );
    }
    // Case variants on a case-insensitive file system, links and moves: none may land.
    for script in [
        "echo x >> .GIT",
        "echo x >> .Git",
        "rm -f .git && echo 'gitdir: /tmp/evil' > .git",
        "mv .git moved",
        "ln -sf /tmp/evil .git",
        "ln .git hard && echo 'gitdir: /tmp/evil' > hard",
    ] {
        let _ = run_in(&b, &s, script);
        let ptr = std::fs::read_to_string(fx.wt().join(".git")).unwrap_or_default();
        assert!(
            ptr.starts_with("gitdir: ") && ptr.contains("worktrees/s1") && !ptr.contains("evil"),
            "{script}: pointer is now {ptr:?}"
        );
    }
    let _ = run_in(
        &b,
        &s,
        &format!("ln {} cfg && echo x >> cfg", sq(&fx.p("ws/.git/config"))),
    );
    assert_eq!(
        std::fs::read_to_string(fx.p("ws/.git/config")).expect("config"),
        "[core]\n\tbare = false\n",
        "a hard link into the worktree cannot change the shared config"
    );
    // The admin folder itself is writable (git keeps this session's index and HEAD there).
    let (ok, _, err) = run_in(
        &b,
        &s,
        &format!("echo x > {}", sq(&admin.join("index.lock"))),
    );
    assert!(ok, "{err}");
}

#[test]
fn git_hooks_and_env_files_in_the_worktree_are_not_writable() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    std::fs::write(fx.wt().join(".env"), "SECRET=1\n").expect("env");
    std::fs::write(fx.wt().join(".env.example"), "RPC_URL=\n").expect("env");
    let s = fx.spec();
    let (ok, out, _) = run_in(&b, &s, "cat .env");
    assert!(!ok && !out.contains("SECRET"), "{out}");
    let (ok, out, err) = run_in(&b, &s, "cat .env.example");
    assert!(ok && out == "RPC_URL=\n", "{out} {err}");
    for script in ["echo x > .env", "cat .ENV", "cat .Env"] {
        let (ok, out, _) = run_in(&b, &s, script);
        assert!(!ok, "{script}");
        assert!(!out.contains("SECRET"), "{script}");
    }
    assert_eq!(
        std::fs::read_to_string(fx.wt().join(".env")).expect("env"),
        "SECRET=1\n"
    );
}

#[test]
fn only_the_named_device_nodes_are_usable() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let s = fx.spec();
    let (ok, out, err) = run_in(
        &b,
        &s,
        "head -c 4 /dev/urandom | wc -c | tr -d ' ' && echo e > /dev/stderr && echo n > /dev/null",
    );
    assert!(ok, "{err}");
    assert_eq!(out.trim(), "4");
    assert_eq!(err.trim(), "e");
    if cfg!(target_os = "macos") {
        // Terminal devices (a new pty, or the member's own terminals) are not reachable.
        let mut ttys = vec!["/dev/ptmx".to_string(), "/dev/tty".to_string()];
        if let Ok(rd) = std::fs::read_dir("/dev") {
            ttys.extend(
                rd.flatten()
                    .map(|e| format!("/dev/{}", e.file_name().to_string_lossy()))
                    .filter(|n| n.starts_with("/dev/ttys"))
                    .take(4),
            );
        }
        for t in ttys {
            let (ok, _, _) = run_in(&b, &s, &format!("exec 3< {t}"));
            assert!(!ok, "{t} must not open inside the sandbox");
        }
    }
}

/// Even when the test runs as root, the agent holds no capability, is not uid 0 inside, cannot
/// remount a read-only bind as writable (directly or from a nested user namespace, with the write
/// in the same shell), and cannot write a host sysctl.
#[cfg(target_os = "linux")]
#[test]
fn no_capability_no_root_and_no_remount_inside_bwrap() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let s = fx.spec();
    let (ok, out, err) = run_in(
        &b,
        &s,
        "while read k v rest; do case $k in Uid:|CapEff:) echo $k $v;; esac; done < /proc/self/status",
    );
    assert!(ok, "{err}");
    assert!(out.contains("Uid: 65534"), "{out}");
    assert!(out.contains("CapEff: 0000000000000000"), "{out}");
    let c = fx.p("ws/.git");
    let cfg = sq(&c.join("config"));
    for script in [
        format!(
            "mount -o remount,bind,rw {0} {0} && echo x >> {cfg}",
            sq(&c)
        ),
        format!(
            "unshare -Urm sh -c 'mount -o remount,bind,rw {0} {0} && echo x >> {cfg}'",
            sq(&c)
        ),
    ] {
        let (ok, _, _) = run_in(&b, &s, &script);
        assert!(!ok, "{script} must fail");
    }
    assert_eq!(
        std::fs::read_to_string(c.join("config")).expect("config"),
        "[core]\n\tbare = false\n"
    );
}

/// Host-global sysctls stay out of reach: /proc is read only inside. The probe writes back the
/// value it read, so even a failing run would leave the host unchanged.
#[cfg(target_os = "linux")]
#[test]
fn host_sysctls_are_not_writable() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let before = std::fs::read_to_string("/proc/sys/kernel/core_pattern").expect("core_pattern");
    let (ok, _, _) = run_in(
        &b,
        &fx.spec(),
        "v=$(cat /proc/sys/kernel/core_pattern) && printf '%s\\n' \"$v\" > /proc/sys/kernel/core_pattern",
    );
    assert!(!ok, "a sysctl write must fail inside the sandbox");
    assert_eq!(
        std::fs::read_to_string("/proc/sys/kernel/core_pattern").expect("core_pattern"),
        before
    );
}

#[test]
fn system_secrets_are_not_readable() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    for f in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/master.passwd",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_rsa_key",
    ] {
        let (ok, out, _) = run_in(&b, &fx.spec(), &format!("cat {f}"));
        assert!(
            !ok && out.is_empty(),
            "{f} must be unreadable inside the sandbox"
        );
    }
    let (ok, out, err) = run_in(&b, &fx.spec(), "id -u");
    assert!(ok, "{err}");
    assert_ne!(out.trim(), "0", "the agent is never uid 0 inside");
}

#[test]
fn reads_of_the_shared_git_folder_work() {
    let Some(b) = live_backend() else { return };
    let fx = Fx::new();
    let (ok, out, err) = run_in(
        &b,
        &fx.spec(),
        &format!(
            "cat {} {}",
            sq(&fx.p("ws/.git/HEAD")),
            sq(&fx.p("tools/bin/tool.txt"))
        ),
    );
    assert!(ok, "{err}");
    assert_eq!(out, "ref: refs/heads/main\ntoolchain");
}
