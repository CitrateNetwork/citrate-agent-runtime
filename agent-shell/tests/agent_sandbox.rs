//! L2-WP09 red-green suite: the OS sandbox around a whole agent process (not one command).
//!
//! This part: the spec is checked before anything starts. The profile, argv and live tests come
//! with the backends.
#![cfg(unix)]

use citrate_agent_shell::agent_sandbox::{AgentSandboxSpec, GitLink};
use std::path::PathBuf;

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
