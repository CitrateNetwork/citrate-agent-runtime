//! 0.6.3 AI-8 red-green suite for cancelling a run (`ShellRunner::run_with_cancel`).
//!
//! These tests run real system binaries (`/bin/sh`, `/bin/sleep`) and cancel them from another
//! thread, so they prove against the OS that a cancel stops the whole process tree, that a
//! token cancelled before the start starts nothing, and that a run nobody cancels is unchanged.
#![cfg(unix)] // Real Unix binaries; the Windows job path is covered by tests/windows.rs.

use citrate_agent_shell::{
    Allowlist, ArgPolicy, CancelToken, RunRequest, ShellError, ShellPolicy, ShellRunner,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn runner() -> Arc<ShellRunner> {
    let allow = Allowlist::empty()
        .allow("sh", ArgPolicy::Any)
        .allow("sleep", ArgPolicy::Any)
        .allow("echo", ArgPolicy::Any);
    let policy = ShellPolicy::new(
        allow,
        vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")],
    )
    .expect("policy");
    Arc::new(ShellRunner::new(policy, |_p: &Path| Ok(())))
}

fn req(program: &str, args: &[&str], cwd: &Path) -> RunRequest {
    RunRequest::new(program, args.iter().map(|s| s.to_string()).collect(), cwd)
        .timeout(Duration::from_secs(60))
}

fn pid_alive(pid: i32) -> bool {
    // `ps -p` prints a state only for a live (or zombie) pid; a zombie is already dead.
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("ps");
    let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
    out.status.success() && !stat.is_empty() && !stat.starts_with('Z')
}

/// Cancel `token` from another thread once `ready` returns true (or after `max`).
fn cancel_when(
    token: &CancelToken,
    max: Duration,
    ready: impl Fn() -> bool + Send + 'static,
) -> std::thread::JoinHandle<Instant> {
    let token = token.clone();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        while !ready() && t0.elapsed() < max {
            std::thread::sleep(Duration::from_millis(10));
        }
        let at = Instant::now();
        token.cancel();
        at
    })
}

#[test]
fn a_running_command_cancelled_from_another_thread_stops_quickly() {
    let d = tempfile::tempdir().expect("tempdir");
    let token = CancelToken::new();
    let t0 = Instant::now();
    let canceller = cancel_when(&token, Duration::from_millis(200), || false);
    let r = runner()
        .run_with_cancel(&req("sleep", &["30"], d.path()), &token)
        .expect("run");
    let elapsed = t0.elapsed();
    let cancelled_at = canceller.join().expect("canceller");
    assert!(r.cancelled, "{r:?}");
    assert!(!r.timed_out, "{r:?}");
    assert!(!r.passed());
    assert_eq!(r.exit_code, None);
    assert_eq!(r.signal, Some(9), "the tree is killed with SIGKILL");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
    assert!(
        elapsed >= Duration::from_millis(150),
        "returned before the cancel: {elapsed:?}"
    );
    assert!(
        cancelled_at.elapsed() < Duration::from_secs(1),
        "the cancel took {:?} to take effect",
        cancelled_at.elapsed()
    );
    let v = r.to_json();
    assert_eq!(v["cancelled"], serde_json::json!(true));
    assert_eq!(v["timed_out"], serde_json::json!(false));
    assert_eq!(v["passed"], serde_json::json!(false));
}

#[test]
fn cancel_kills_a_background_grandchild_too() {
    let d = tempfile::tempdir().expect("tempdir");
    let pidfile = d.path().join("pidfile");
    let token = CancelToken::new();
    let watched = pidfile.clone();
    let canceller = cancel_when(&token, Duration::from_secs(10), move || {
        std::fs::read_to_string(&watched)
            .map(|s| s.ends_with('\n'))
            .unwrap_or(false)
    });
    let t0 = Instant::now();
    let r = runner()
        .run_with_cancel(
            &req(
                "sh",
                &["-c", "sleep 30 & echo $! > pidfile; wait"],
                d.path(),
            ),
            &token,
        )
        .expect("run");
    canceller.join().expect("canceller");
    assert!(r.cancelled, "{r:?}");
    assert!(!r.timed_out, "{r:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "took {:?}",
        t0.elapsed()
    );
    let grandchild: i32 = std::fs::read_to_string(&pidfile)
        .expect("pidfile")
        .trim()
        .parse()
        .expect("grandchild pid");
    let deadline = Instant::now() + Duration::from_secs(3);
    while pid_alive(grandchild) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !pid_alive(grandchild),
        "grandchild {grandchild} survived the cancel"
    );
}

#[test]
fn a_token_cancelled_before_the_run_starts_nothing() {
    let d = tempfile::tempdir().expect("tempdir");
    let marker = d.path().join("started");
    let token = CancelToken::new();
    token.cancel();
    let err = runner()
        .run_with_cancel(&req("sh", &["-c", "echo x > started"], d.path()), &token)
        .unwrap_err();
    assert!(
        matches!(&err, ShellError::Cancelled { program } if program == "sh"),
        "{err:?}"
    );
    assert_eq!(err.kind(), "cancelled");
    assert!(err.to_string().contains("nothing ran"), "{err}");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !marker.exists(),
        "the process ran although the token was cancelled"
    );
}

#[test]
fn a_run_nobody_cancels_is_unchanged() {
    let d = tempfile::tempdir().expect("tempdir");
    let token = CancelToken::new();
    let r = runner()
        .run_with_cancel(&req("echo", &["hello"], d.path()), &token)
        .expect("run");
    assert!(!r.cancelled);
    assert!(!r.timed_out);
    assert!(r.passed());
    assert_eq!(r.stdout, "hello\n");
    assert_eq!(r.to_json()["cancelled"], serde_json::json!(false));
    // The plain `run` reports `cancelled: false` too.
    let r = runner().run(&req("echo", &["hi"], d.path())).expect("run");
    assert!(!r.cancelled);
    assert!(r.passed());
}

#[test]
fn a_timeout_is_still_reported_as_a_timeout_not_a_cancel() {
    let d = tempfile::tempdir().expect("tempdir");
    let token = CancelToken::new();
    let r = runner()
        .run_with_cancel(
            &req("sleep", &["30"], d.path()).timeout(Duration::from_millis(300)),
            &token,
        )
        .expect("run");
    assert!(r.timed_out, "{r:?}");
    assert!(!r.cancelled, "{r:?}");
}

#[test]
fn cancelling_after_the_process_exited_keeps_its_exit() {
    let d = tempfile::tempdir().expect("tempdir");
    let token = CancelToken::new();
    let r = runner()
        .run_with_cancel(&req("echo", &["done"], d.path()), &token)
        .expect("run");
    token.cancel();
    assert!(!r.cancelled);
    assert!(r.passed());
    // A cancelled token stays cancelled for every clone and refuses the next run.
    let clone = token.clone();
    assert!(clone.is_cancelled());
    let err = runner()
        .run_with_cancel(&req("echo", &["again"], d.path()), &clone)
        .unwrap_err();
    assert_eq!(err.kind(), "cancelled");
}
