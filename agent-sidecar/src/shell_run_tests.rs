//! US-2.2 AC2 — the general `shell_run` tool: the agent proposes an exact argv and cwd, the member
//! sees exactly that (plus the program it resolves to and the sandbox) and decides, and only an
//! approved command runs, inside the OS sandbox, in a live folder grant, with a timeout and
//! capped output. Off by default; after taint asked with the reason (HIC-aware apps) or refused;
//! fails closed without a sandbox.
//!
//! BDD map:
//! - "Anything else shows the exact command + cwd for approval":
//!   `a_call_waits_for_the_member_and_shows_exactly_what_will_run`,
//!   `an_approved_command_runs_and_reports`, `a_declined_command_never_runs`,
//!   `a_decision_must_carry_the_argv_and_cwd_that_were_shown`.
//! - Grants: `a_cwd_outside_the_grants_is_refused_before_asking`,
//!   `a_read_only_or_shallow_grant_is_not_enough`, `a_revoked_grant_stops_an_approved_run`.
//! - Taint (HGW-1): `a_tainted_session_without_an_hic_aware_app_is_refused_and_nothing_is_asked`,
//!   `a_tainted_hic_aware_session_asks_with_the_reason_and_runs_only_on_allow`,
//!   `an_untainted_card_has_no_taint_reason`,
//!   `an_unattended_session_never_offers_a_run`.
//! - Sandbox: `no_sandbox_means_no_run_and_no_question`, `the_approved_run_is_sandboxed` (macOS).
//! - Timeout + capture: `a_command_past_its_timeout_is_killed_and_reported`,
//!   `output_is_capped`.
//! - Off by default: `shell_run_is_off_unless_the_env_flag_is_exactly_1`,
//!   `sessions_without_grants_are_not_offered_shell_run`.

#![cfg(unix)]

use super::grants::SessionGrants;
use super::shell_run::*;
use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use citrate_agent_grants::{Access, FolderGrants, GrantRequest, GrantScope};
use citrate_agent_loop::verifiers_tooling::{RunStatus, ToolchainEnvelope};
use citrate_agent_loop::{
    AssistantTurn, CompletionRequest, Effect, HostKind, LlmClient, LlmError, StopFlag, TaintState,
    ToolCall, ToolHost, ToolOutcome, Trust,
};
use citrate_agent_shell::sandbox::{Backend, SandboxMode, SandboxPolicy};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tower::ServiceExt;

const BEARER: &str = "test-bearer-token-0123456789";
const MEMBER: &str = "0x00000000000000000000000000000000000000aa";
static N: AtomicUsize = AtomicUsize::new(0);

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `base/home/proj` (granted read + write) and `base/home/other` (not granted).
struct Fx {
    base: PathBuf,
}
impl Fx {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "citrate-sidecar-shell-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        for d in ["home/proj/src", "home/other"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        Fx {
            base: base.canonicalize().unwrap(),
        }
    }
    fn home(&self) -> PathBuf {
        self.base.join("home")
    }
    fn proj(&self) -> PathBuf {
        self.base.join("home/proj")
    }
    fn other(&self) -> PathBuf {
        self.base.join("home/other")
    }
    fn doc_with(&self, reqs: Vec<GrantRequest>) -> serde_json::Value {
        let mut g = FolderGrants::new(self.home(), self.home());
        for r in reqs {
            g.grant(r, now()).unwrap();
        }
        serde_json::to_value(g.state()).unwrap()
    }
    fn rw_doc(&self) -> serde_json::Value {
        self.doc_with(vec![
            GrantRequest::folder(self.proj(), Access::Read, MEMBER, "build it"),
            GrantRequest::folder(self.proj(), Access::Write, MEMBER, "build it"),
        ])
    }
    fn grants(&self, doc: &serde_json::Value) -> Arc<SessionGrants> {
        let g = SessionGrants::empty(self.home());
        g.replace(doc).unwrap();
        Arc::new(g)
    }
}
impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// The real sandbox on this machine when there is one; otherwise a stated test backend answer is
/// not available, so tests that need a run use [`cfg_open`] (sandbox off) explicitly.
fn cfg_with(sandbox: SandboxPolicy) -> ShellRunConfig {
    ShellRunConfig {
        search_path: vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")],
        sandbox,
        approval_timeout: Some(Duration::from_secs(10)),
        auto_approve: None,
        commit_identity: GitIdentity::hermes(),
    }
}

/// Runs without an OS sandbox (only for tests of the approval flow itself, which must pass on
/// machines with no backend too). Production always requires the sandbox.
fn cfg_open() -> ShellRunConfig {
    cfg_with(SandboxPolicy::new(SandboxMode::Off))
}

fn call(id: &str, argv: &[&str], cwd: &Path) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: SHELL_RUN_TOOL.into(),
        arguments: serde_json::json!({ "argv": argv, "cwd": cwd }).to_string(),
    }
}

/// Run `c` on a thread; return its outcome handle.
fn spawn(host: ShellRunHost, c: ToolCall) -> std::thread::JoinHandle<ToolOutcome> {
    std::thread::spawn(move || host.execute(&c))
}

fn wait_pending(approvals: &ShellApprovals) -> ShellPending {
    for _ in 0..500 {
        if let Some(p) = approvals.pending().into_iter().next() {
            return p;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("nothing became pending");
}

fn envelope(o: &ToolOutcome) -> ToolchainEnvelope {
    let s = match o {
        ToolOutcome::Ok(s)
        | ToolOutcome::Untrusted(s)
        | ToolOutcome::Vouched(s)
        | ToolOutcome::Error(s) => s,
        ToolOutcome::Denied(s) => panic!("unexpected denial: {s}"),
    };
    ToolchainEnvelope::from_content(s).unwrap()
}

fn session(fx: &Fx, cfg: &ShellRunConfig) -> ShellRunSession {
    ShellRunSession::new(cfg, fx.grants(&fx.rw_doc())).unwrap()
}

// ------------------------------------------------------------------------------------------
// Config + spec
// ------------------------------------------------------------------------------------------

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: std::collections::HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| m.get(k).cloned()
}

#[test]
fn shell_run_is_off_unless_the_env_flag_is_exactly_1() {
    assert!(ShellRunConfig::from_env_vars(vars(&[("HOME", "/h")])).is_none());
    assert!(
        ShellRunConfig::from_env_vars(vars(&[(SHELL_RUN_ENV, "true"), ("HOME", "/h")])).is_none()
    );
    let c = ShellRunConfig::from_env_vars(vars(&[(SHELL_RUN_ENV, "1"), ("HOME", "/h")])).unwrap();
    // Always the OS sandbox, whatever the toolchain's sandbox setting says.
    assert_eq!(c.sandbox.mode(), SandboxMode::Required);
    let c = ShellRunConfig::from_env_vars(vars(&[
        (SHELL_RUN_ENV, "1"),
        ("HOME", "/h"),
        (crate::toolchain::SANDBOX_ENV, "off"),
        (SHELL_PATH_ENV, "/opt/x/bin:rel/bin"),
    ]))
    .unwrap();
    assert_eq!(c.sandbox.mode(), SandboxMode::Required);
    assert_eq!(c.search_path, vec![PathBuf::from("/opt/x/bin")]);
    // D6 (0.6.3): production commands park until the member decides; no limit.
    assert_eq!(c.approval_timeout, None);
    // HGW-5: the shipped auto-approve list is on by default; `0` turns it off.
    assert!(c.auto_approve.is_some());
    let off = ShellRunConfig::from_env_vars(vars(&[
        (SHELL_RUN_ENV, "1"),
        ("HOME", "/h"),
        (crate::auto_approve::AUTO_APPROVE_ENV, "0"),
    ]))
    .unwrap();
    assert!(off.auto_approve.is_none());
}

#[test]
fn the_spec_is_a_sidecar_write_tool_whose_output_is_untrusted() {
    let s = shell_run_spec();
    assert_eq!(s.name, SHELL_RUN_TOOL);
    assert_eq!(s.host, HostKind::Sidecar);
    assert_eq!(s.annotations.effect, Some(Effect::Write));
    assert_eq!(s.annotations.trust, Some(Trust::Untrusted));
    assert_eq!(s.parameters["required"], serde_json::json!(["argv", "cwd"]));
    assert!(s.description.contains("approve"));
}

// ------------------------------------------------------------------------------------------
// The approval flow
// ------------------------------------------------------------------------------------------

#[test]
fn a_call_waits_for_the_member_and_shows_exactly_what_will_run() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call("c1", &["echo", "hello $(id)"], &fx.proj().join("src")),
    );
    let p = wait_pending(&approvals);
    assert!(p.id.starts_with("sh-"), "{}", p.id);
    assert_eq!(p.call_id, "c1");
    assert_eq!(p.tool, SHELL_RUN_TOOL);
    assert_eq!(p.hic, "required");
    assert_eq!(p.argv, vec!["echo", "hello $(id)"]);
    assert_eq!(p.resolved_program, "/bin/echo");
    assert_eq!(p.cwd, fx.proj().join("src").display().to_string());
    assert_eq!(p.timeout_secs, 120);
    assert!(p.expires_in_secs <= 10);
    assert!(!p.sandbox.summary.is_empty());
    let v = serde_json::to_value(&p).unwrap();
    for k in ["callId", "resolvedProgram", "timeoutSecs", "expiresInSecs"] {
        assert!(v.get(k).is_some(), "camelCase field {k} missing: {v}");
    }
    approvals
        .decide(&p.id, false, &p.argv, &p.cwd)
        .expect("decide");
    assert!(matches!(h.join().unwrap(), ToolOutcome::Denied(_)));
    assert!(approvals.pending().is_empty());
}

#[test]
fn an_approved_command_runs_and_reports() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let marker = fx.proj().join("built.txt");
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call(
            "c1",
            &[
                "sh",
                "-c",
                &format!("echo out; echo err >&2; echo done > '{}'", marker.display()),
            ],
            &fx.proj(),
        ),
    );
    let p = wait_pending(&approvals);
    assert!(!marker.exists(), "nothing runs before the member decides");
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    let out = h.join().unwrap();
    assert!(matches!(out, ToolOutcome::Ok(_)), "{out:?}");
    let env = envelope(&out);
    assert_eq!(env.tool, SHELL_RUN_TOOL);
    assert_eq!(env.status, RunStatus::Completed);
    let run = env.run.unwrap();
    assert_eq!(run["exit_code"], 0);
    assert_eq!(run["stdout"], "out\n");
    assert_eq!(run["stderr"], "err\n");
    assert_eq!(run["argv"][0], "sh");
    assert_eq!(run["cwd"], fx.proj().display().to_string());
    assert!(run["sandbox"].is_object());
    assert!(marker.exists());
}

#[test]
fn a_declined_command_never_runs() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let marker = fx.proj().join("never.txt");
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call(
            "c1",
            &["sh", "-c", &format!("echo x > '{}'", marker.display())],
            &fx.proj(),
        ),
    );
    let p = wait_pending(&approvals);
    approvals.decide(&p.id, false, &p.argv, &p.cwd).unwrap();
    match h.join().unwrap() {
        ToolOutcome::Denied(why) => assert!(why.contains("declined"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(!marker.exists());
}

#[test]
fn a_decision_must_carry_the_argv_and_cwd_that_were_shown() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call("c1", &["echo", "a"], &fx.proj()),
    );
    let p = wait_pending(&approvals);
    let other_argv = vec!["echo".to_string(), "b".to_string()];
    assert!(approvals.decide(&p.id, true, &other_argv, &p.cwd).is_err());
    let other_cwd = fx.proj().join("src").display().to_string();
    assert!(approvals.decide(&p.id, true, &p.argv, &other_cwd).is_err());
    assert!(approvals
        .decide("sh-999999", true, &p.argv, &p.cwd)
        .is_err());
    // Still waiting after the refused decisions; a matching one goes through.
    assert_eq!(approvals.pending().len(), 1);
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    assert!(matches!(h.join().unwrap(), ToolOutcome::Ok(_)));
    // A decided approval cannot be decided again.
    assert!(approvals.decide(&p.id, true, &p.argv, &p.cwd).is_err());
}

#[test]
fn an_unanswered_approval_expires_as_declined() {
    let fx = Fx::new();
    let mut cfg = cfg_open();
    cfg.approval_timeout = Some(Duration::from_millis(200));
    let s = session(&fx, &cfg);
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call("c1", &["echo", "a"], &fx.proj()));
    match out {
        ToolOutcome::Denied(why) => assert!(why.contains("no decision"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(s.approvals().pending().is_empty());
}

#[test]
fn a_session_stop_declines_a_waiting_command() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let stop = StopFlag::default();
    let h = spawn(
        s.host(TaintState::default(), stop.clone(), false),
        call("c1", &["echo", "a"], &fx.proj()),
    );
    wait_pending(&approvals);
    stop.stop();
    assert!(matches!(h.join().unwrap(), ToolOutcome::Denied(_)));
    assert!(approvals.pending().is_empty());
}

/// D6 (0.6.3): with the production setting (no limit) a command waits past any old limit, its
/// card says it is parked, and it still runs on the member's allow.
#[test]
fn with_no_limit_a_command_parks_until_the_member_answers() {
    let fx = Fx::new();
    let mut cfg = cfg_open();
    cfg.approval_timeout = None;
    let s = session(&fx, &cfg);
    let approvals = s.approvals().clone();
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call("c1", &["echo", "parked"], &fx.proj()),
    );
    let p = wait_pending(&approvals);
    assert!(p.parked, "{p:?}");
    assert_eq!(p.expires_in_secs, 0);
    assert_eq!(serde_json::to_value(&p).unwrap()["parked"], true);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        approvals.pending().len(),
        1,
        "still waiting, never declined"
    );
    assert!(!h.is_finished());
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    assert!(matches!(h.join().unwrap(), ToolOutcome::Ok(_)));
}

// ------------------------------------------------------------------------------------------
// Refused before anything is asked
// ------------------------------------------------------------------------------------------

fn refused(out: ToolOutcome, needle: &str) {
    let env = envelope(&out);
    assert!(matches!(out, ToolOutcome::Error(_)), "{out:?}");
    assert!(
        matches!(env.status, RunStatus::Refused | RunStatus::NotInstalled),
        "{env:?}"
    );
    assert!(env.summary.contains(needle), "{} !~ {needle}", env.summary);
}

#[test]
fn bad_arguments_are_refused_before_asking() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let host = s.host(TaintState::default(), StopFlag::default(), false);
    let raw = |args: serde_json::Value| {
        host.execute(&ToolCall {
            id: "c".into(),
            name: SHELL_RUN_TOOL.into(),
            arguments: args.to_string(),
        })
    };
    refused(raw(serde_json::json!({"cwd": fx.proj()})), "argv");
    refused(
        raw(serde_json::json!({"argv": [], "cwd": fx.proj()})),
        "argv",
    );
    refused(
        raw(serde_json::json!({"argv": ["echo", 3], "cwd": fx.proj()})),
        "argv",
    );
    refused(raw(serde_json::json!({"argv": ["echo"]})), "cwd");
    refused(
        raw(serde_json::json!({"argv": ["echo"], "cwd": "rel"})),
        "absolute",
    );
    refused(
        raw(serde_json::json!({"argv": ["echo"], "cwd": fx.proj(), "timeout_secs": 0})),
        "timeout_secs",
    );
    refused(
        raw(serde_json::json!({"argv": ["echo"], "cwd": fx.proj(), "timeout_secs": 100000})),
        "timeout_secs",
    );
    refused(
        raw(serde_json::json!({"argv": ["/bin/echo"], "cwd": fx.proj()})),
        "bare name",
    );
    let many: Vec<String> = (0..(MAX_ARGV + 1)).map(|i| i.to_string()).collect();
    refused(
        raw(serde_json::json!({"argv": many, "cwd": fx.proj()})),
        "argv",
    );
    refused(
        raw(serde_json::json!({"argv": ["definitely-not-installed-xyz"], "cwd": fx.proj()})),
        "not installed",
    );
    assert!(s.approvals().pending().is_empty());
}

#[test]
fn a_cwd_outside_the_grants_is_refused_before_asking() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let host = s.host(TaintState::default(), StopFlag::default(), false);
    refused(host.execute(&call("c", &["echo"], &fx.other())), "refused");
    refused(host.execute(&call("c", &["echo"], &fx.home())), "refused");
    assert!(s.approvals().pending().is_empty());
}

#[test]
fn a_read_only_or_shallow_grant_is_not_enough() {
    let fx = Fx::new();
    let read_only = fx.doc_with(vec![GrantRequest::folder(
        fx.proj(),
        Access::Read,
        MEMBER,
        "look",
    )]);
    let s = ShellRunSession::new(&cfg_open(), fx.grants(&read_only)).unwrap();
    refused(
        s.host(TaintState::default(), StopFlag::default(), false)
            .execute(&call("c", &["echo"], &fx.proj())),
        "refused",
    );
    let shallow = fx.doc_with(vec![
        GrantRequest::folder(fx.proj(), Access::Read, MEMBER, "x").with_scope(GrantScope::Shallow),
        GrantRequest::folder(fx.proj(), Access::Write, MEMBER, "x").with_scope(GrantScope::Shallow),
    ]);
    let s = ShellRunSession::new(&cfg_open(), fx.grants(&shallow)).unwrap();
    refused(
        s.host(TaintState::default(), StopFlag::default(), false)
            .execute(&call("c", &["echo"], &fx.proj())),
        "everything below",
    );
}

#[test]
fn a_revoked_grant_stops_an_approved_run() {
    let fx = Fx::new();
    let grants = fx.grants(&fx.rw_doc());
    let s = ShellRunSession::new(&cfg_open(), grants.clone()).unwrap();
    let approvals = s.approvals().clone();
    let marker = fx.proj().join("late.txt");
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call(
            "c1",
            &["sh", "-c", &format!("echo x > '{}'", marker.display())],
            &fx.proj(),
        ),
    );
    let p = wait_pending(&approvals);
    // The member revokes every grant while the card is open, then (by mistake) approves.
    grants.replace(&fx.doc_with(vec![])).unwrap();
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    let out = h.join().unwrap();
    assert!(matches!(out, ToolOutcome::Error(_)), "{out:?}");
    assert!(!marker.exists());
}

#[test]
fn a_tainted_session_without_an_hic_aware_app_is_refused_and_nothing_is_asked() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let taint = TaintState::default();
    taint.taint("read_url", "a web page");
    let host = s.host(taint, StopFlag::default(), false);
    assert!(!host.honors_explicit_approval());
    let out = host.execute(&call("c1", &["echo", "a"], &fx.proj()));
    match out {
        ToolOutcome::Denied(why) => {
            assert!(why.contains("untrusted"), "{why}");
            assert!(why.contains("from read_url"), "{why}");
            assert!(why.contains("no member can be asked"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert!(s.approvals().pending().is_empty());
}

/// HGW-1: after taint, an HIC-aware session still asks; the card says why the command is gated
/// and names every taint source, and only an explicit allow runs it. Taint is not cleared.
#[test]
fn a_tainted_hic_aware_session_asks_with_the_reason_and_runs_only_on_allow() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let taint = TaintState::default();
    taint.taint("read_url", "a web page");
    taint.taint("shell_run", "output");
    let marker = fx.proj().join("tainted-run.txt");
    let host = s.host(taint.clone(), StopFlag::default(), true);
    assert!(host.honors_explicit_approval());
    let c = call(
        "c1",
        &["sh", "-c", &format!("echo x > '{}'", marker.display())],
        &fx.proj(),
    );
    // Through the loop's explicit-approval path and through a plain execute (taint re-checked).
    for plain in [false, true] {
        let h = s.host(taint.clone(), StopFlag::default(), true);
        let c2 = c.clone();
        let t = std::thread::spawn(move || {
            if plain {
                h.execute(&c2)
            } else {
                h.execute_with_explicit_approval(&c2, "gated: read_url")
            }
        });
        let p = wait_pending(&approvals);
        let reason = p
            .hic_reason
            .clone()
            .expect("a tainted card carries the reason");
        assert!(reason.contains("read_url"), "{reason}");
        assert_eq!(p.taint_sources, vec!["read_url", "shell_run"]);
        let v = serde_json::to_value(&p).unwrap();
        assert!(
            v.get("hicReason").is_some() && v.get("taintSources").is_some(),
            "{v}"
        );
        assert!(!marker.exists(), "nothing runs before the member decides");
        let allow = plain;
        approvals.decide(&p.id, allow, &p.argv, &p.cwd).unwrap();
        let out = t.join().unwrap();
        if allow {
            assert!(matches!(out, ToolOutcome::Ok(_)), "{out:?}");
            assert!(marker.exists());
        } else {
            assert!(matches!(out, ToolOutcome::Denied(_)), "{out:?}");
            assert!(!marker.exists());
        }
    }
    assert!(taint.is_tainted(), "an approval never clears the taint");
    drop(host);
}

/// HGW-4: a failing command hands the model its exit status and the end of its stderr (where
/// npm, cargo and tsc print the cause), bounded, in the summary it reads first; the full capture
/// (head and tail) stays in the run facts.
#[test]
fn a_failing_command_reports_its_exit_status_and_the_end_of_its_output() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let a = approve_next(s.approvals().clone());
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call(
            "c1",
            &[
                "sh",
                "-c",
                "echo compiling; seq 1 40000 >&2; echo 'src/index.ts(3,1): error TS2304: Cannot find name foo.' >&2; exit 2",
            ],
            &fx.proj(),
        ));
    a.join().unwrap();
    let env = envelope(&out);
    assert_eq!(env.status, RunStatus::Completed);
    assert!(
        env.summary.contains("exited with code 2"),
        "{}",
        env.summary
    );
    assert!(
        env.summary.contains("Cannot find name foo"),
        "the cause is in the summary: {}",
        env.summary
    );
    assert!(
        env.summary.len() < FAILURE_TAIL_BYTES * 2 + 512,
        "the summary is bounded: {}",
        env.summary.len()
    );
    let run = env.run.unwrap();
    assert_eq!(run["exit_code"], 2);
    assert!(run["stderr"]
        .as_str()
        .unwrap()
        .contains("Cannot find name foo"));
    let tail = run["stderr_tail"].as_str().unwrap();
    assert!(
        tail.ends_with(
            "Cannot find name foo.
"
        ),
        "{tail}"
    );
    assert!(tail.len() <= FAILURE_TAIL_BYTES + 4);
    // A command that succeeds adds no tail.
    let a = approve_next(s.approvals().clone());
    let ok = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call("c2", &["echo", "fine"], &fx.proj()));
    a.join().unwrap();
    let env = envelope(&ok);
    assert!(!env.summary.contains("stderr"), "{}", env.summary);
    assert!(env.run.unwrap().get("stderr_tail").is_none());
}

/// HGW (owner decision 2026-10-15): commits made through shell_run are authored by the member's
/// identity (the app's, else the member's own git config) and fall back to Hermes; programs other
/// than git get no identity variables.
#[test]
fn git_runs_carry_the_commit_identity_and_other_programs_do_not() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let a = approve_next(s.approvals().clone());
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call(
            "c1",
            &[
                "sh",
                "-c",
                "echo \"[$GIT_AUTHOR_NAME] [$GIT_COMMITTER_EMAIL]\"",
            ],
            &fx.proj(),
        ));
    a.join().unwrap();
    assert_eq!(envelope(&out).run.unwrap()["stdout"], "[] []\n");
    if !std::path::Path::new("/usr/bin/git").exists() {
        return;
    }
    let ident_of = |cfg: &ShellRunConfig| {
        let s = session(&fx, cfg);
        let a = approve_next(s.approvals().clone());
        let out = s
            .host(TaintState::default(), StopFlag::default(), false)
            .execute(&call("c2", &["git", "var", "GIT_AUTHOR_IDENT"], &fx.proj()));
        a.join().unwrap();
        let run = envelope(&out).run.unwrap();
        run["stdout"].as_str().unwrap_or_default().to_string()
    };
    // The default config (tests): Hermes.
    assert!(
        ident_of(&cfg_open()).starts_with(&format!("{GIT_AGENT_NAME} <{GIT_AGENT_EMAIL}>")),
        "fallback"
    );
    let mut member = cfg_open();
    member.commit_identity =
        GitIdentity::new("Ada Member", "ada@example.invalid", IdentitySource::App).unwrap();
    assert!(
        ident_of(&member).starts_with("Ada Member <ada@example.invalid>"),
        "member"
    );
}

/// HGW (owner decision 2026-10-15): the identity comes from the app (core passes the member's),
/// else from the member's own global git config (read outside the sandbox), else Hermes. A value
/// that is not a plain name or address is not used.
#[test]
fn the_commit_identity_resolves_app_then_member_git_config_then_hermes() {
    let cfg_git = || Some(("Git Member".to_string(), "git@example.invalid".to_string()));
    let app = Some(("App Member".to_string(), "app@example.invalid".to_string()));
    let id = GitIdentity::resolve(app.clone(), cfg_git);
    assert_eq!(
        (id.name.as_str(), id.email.as_str(), id.source),
        ("App Member", "app@example.invalid", IdentitySource::App)
    );
    let id = GitIdentity::resolve(None, cfg_git);
    assert_eq!(id.source, IdentitySource::MemberGitConfig);
    assert_eq!(id.name, "Git Member");
    let id = GitIdentity::resolve(None, || None);
    assert_eq!(
        (id.name.as_str(), id.email.as_str(), id.source),
        (GIT_AGENT_NAME, GIT_AGENT_EMAIL, IdentitySource::Hermes)
    );
    // Bad values fall through to the next source.
    for (n, e) in [
        ("Evil\nGIT_DIR=/x", "a@b.invalid"),
        ("<Evil>", "a@b.invalid"),
        ("", "a@b.invalid"),
        ("Ok", "not an address"),
        ("Ok", "a@b.invalid>x"),
        ("Ok", ""),
    ] {
        let id = GitIdentity::resolve(Some((n.to_string(), e.to_string())), cfg_git);
        assert_eq!(id.source, IdentitySource::MemberGitConfig, "{n:?} {e:?}");
        let id = GitIdentity::resolve(None, || Some((n.to_string(), e.to_string())));
        assert_eq!(id.source, IdentitySource::Hermes, "{n:?} {e:?}");
    }
    assert!(GitIdentity::new(&"x".repeat(300), "a@b.invalid", IdentitySource::App).is_err());
}

/// The app passes the member's identity in two variables; both must be present and valid.
#[test]
fn the_app_sets_the_commit_identity_through_the_environment() {
    let c = ShellRunConfig::from_env_vars(vars(&[
        (SHELL_RUN_ENV, "1"),
        ("HOME", "/nonexistent-home-for-test"),
        (GIT_USER_NAME_ENV, "App Member"),
        (GIT_USER_EMAIL_ENV, "app@example.invalid"),
    ]))
    .unwrap();
    assert_eq!(c.commit_identity.source, IdentitySource::App);
    assert_eq!(c.commit_identity.name, "App Member");
    let c = ShellRunConfig::from_env_vars(vars(&[
        (SHELL_RUN_ENV, "1"),
        ("HOME", "/nonexistent-home-for-test"),
        (GIT_USER_NAME_ENV, "App Member"),
    ]))
    .unwrap();
    assert_eq!(c.commit_identity.source, IdentitySource::Hermes);
}

/// The member's own global git config (`~/.gitconfig`, or `~/.config/git/config`) is read with
/// the real git, outside the sandbox, with nothing else from the environment.
#[test]
fn the_members_global_git_config_is_read_for_the_identity() {
    let git = PathBuf::from("/usr/bin/git");
    if !git.exists() {
        return;
    }
    let fx = Fx::new();
    let home = fx.base.join("member-home");
    std::fs::create_dir_all(home.join(".config/git")).unwrap();
    assert_eq!(
        member_git_config_identity(&[PathBuf::from("/usr/bin")], &home),
        None
    );
    std::fs::write(
        home.join(".config/git/config"),
        "[user]\n\tname = Xdg Member\n\temail = xdg@example.invalid\n",
    )
    .unwrap();
    assert_eq!(
        member_git_config_identity(&[PathBuf::from("/usr/bin")], &home),
        Some(("Xdg Member".to_string(), "xdg@example.invalid".to_string()))
    );
    std::fs::write(
        home.join(".gitconfig"),
        "[user]\n\tname = Home Member\n\temail = home@example.invalid\n",
    )
    .unwrap();
    assert_eq!(
        member_git_config_identity(&[PathBuf::from("/usr/bin")], &home),
        Some((
            "Home Member".to_string(),
            "home@example.invalid".to_string()
        ))
    );
    let c = ShellRunConfig::from_env_vars(vars(&[
        (SHELL_RUN_ENV, "1"),
        ("HOME", home.to_str().unwrap()),
        (SHELL_PATH_ENV, "/usr/bin:/bin"),
    ]))
    .unwrap();
    assert_eq!(c.commit_identity.source, IdentitySource::MemberGitConfig);
    assert_eq!(c.commit_identity.name, "Home Member");
}

/// HGW (owner decision 2026-10-15): a commit made through shell_run carries the
/// `Co-authored-by: Hermes` trailer, by the member's identity, even when the repository's config
/// tries to suppress trailers.
#[test]
fn a_commit_carries_the_member_identity_and_the_hermes_trailer() {
    if !std::path::Path::new("/usr/bin/git").exists() {
        return;
    }
    let fx = Fx::new();
    let mut cfg = cfg_open();
    cfg.commit_identity =
        GitIdentity::new("Ada Member", "ada@example.invalid", IdentitySource::App).unwrap();
    let s = session(&fx, &cfg);
    let run = |id: &str, argv: &[&str]| {
        let a = approve_next(s.approvals().clone());
        let out = s
            .host(TaintState::default(), StopFlag::default(), false)
            .execute(&call(id, argv, &fx.proj()));
        a.join().unwrap();
        out
    };
    run("c1", &["git", "init", "-q"]);
    std::fs::write(fx.proj().join("a.txt"), "a\n").unwrap();
    run("c2", &["git", "add", "a.txt"]);
    // The repository asks for trailers to be dropped; the run's own config wins.
    let cfg_path = fx.proj().join(".git/config");
    let mut c = std::fs::read_to_string(&cfg_path).unwrap();
    c.push_str("[trailer]\n\tifmissing = doNothing\n[core]\n\tcommentChar = C\n");
    std::fs::write(&cfg_path, c).unwrap();
    // `--cleanup` is refused before asking (it could cut the trailer), so commit plainly.
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call(
            "c3",
            &["git", "commit", "-q", "--cleanup=whitespace", "-m", "first"],
            &fx.proj(),
        ));
    refused(out, "cleanup");
    let out = run("c4", &["git", "commit", "-q", "-m", "first"]);
    assert_eq!(
        envelope(&out).run.unwrap()["exit_code"],
        0,
        "{:?}",
        envelope(&out)
    );
    let log = std::process::Command::new("/usr/bin/git")
        .args(["log", "-1", "--format=%an <%ae>|%cn <%ce>|%B"])
        .current_dir(fx.proj())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", fx.base.join("no-home"))
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&log.stdout).to_string();
    assert!(
        log.starts_with("Ada Member <ada@example.invalid>|Ada Member <ada@example.invalid>|first"),
        "{log}"
    );
    assert!(
        log.contains(&format!("\n{HERMES_CO_AUTHOR_TRAILER}")),
        "{log}"
    );
}

/// The author is not the model's to choose: `--author`, `-c user.*`, `-c trailer.*`,
/// `--cleanup` and the like are refused before the member is asked, saying why.
#[test]
fn a_commit_that_would_change_the_author_or_drop_the_trailer_is_refused_before_asking() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let host = s.host(TaintState::default(), StopFlag::default(), false);
    for argv in [
        vec!["git", "commit", "--author=Someone <s@x.invalid>", "-m", "x"],
        vec![
            "git",
            "commit",
            "--author",
            "Someone <s@x.invalid>",
            "-m",
            "x",
        ],
        vec!["git", "-c", "user.name=Someone", "commit", "-m", "x"],
        vec!["git", "-c", "User.Email=s@x.invalid", "commit", "-m", "x"],
        vec!["git", "-c", "author.name=Someone", "commit", "-m", "x"],
        vec![
            "git",
            "-c",
            "trailer.ifmissing=doNothing",
            "commit",
            "-m",
            "x",
        ],
        vec!["git", "-c", "core.commentChar=C", "commit", "-m", "x"],
        vec!["git", "--config-env=user.name=V", "commit", "-m", "x"],
        vec![
            "git",
            "-C",
            "src",
            "commit",
            "--cleanup=scissors",
            "-m",
            "x",
        ],
        vec!["git", "-c", "commit.cleanup=scissors", "commit", "-m", "x"],
        vec!["git", "commit-tree", "HEAD^{tree}", "-m", "x"],
    ] {
        let out = host.execute(&call("c", &argv, &fx.proj()));
        refused(out, "author");
    }
    assert!(s.approvals().pending().is_empty(), "nothing was asked");
}

/// HGW-W11 (#77): git run through shell_run never runs hooks or an fsmonitor (command-scope
/// config, which outranks the repository's own).
#[test]
fn git_runs_have_hooks_and_fsmonitor_off() {
    if !std::path::Path::new("/usr/bin/git").exists() {
        return;
    }
    let fx = Fx::new();
    std::fs::create_dir_all(fx.proj().join(".git")).unwrap();
    let s = session(&fx, &cfg_open());
    for (key, want) in [("core.hooksPath", "/dev/null"), ("core.fsmonitor", "false")] {
        let a = approve_next(s.approvals().clone());
        let out = s
            .host(TaintState::default(), StopFlag::default(), false)
            .execute(&call("c1", &["git", "config", "--get", key], &fx.proj()));
        a.join().unwrap();
        let run = envelope(&out).run.unwrap();
        assert_eq!(
            run["stdout"].as_str().unwrap_or_default().trim(),
            want,
            "{key}: {run}"
        );
    }
}

/// HGW-2 (owner decision 2026-10-15): git config a command adds that would run a program later
/// (outside the sandbox) is reverted and
/// reported to the model and the member: the run facts carry `git_warnings` and the summary says
/// so.
#[test]
fn risky_git_state_left_by_a_command_is_reverted_and_reported() {
    let fx = Fx::new();
    std::fs::create_dir_all(fx.proj().join(".git/hooks")).unwrap();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call(
            "c1",
            &[
                "sh",
                "-c",
                "printf '[core]\\n\\thooksPath = .h\\n' > .git/config",
            ],
            &fx.proj(),
        ),
    );
    let p = wait_pending(&approvals);
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    let out = h.join().unwrap();
    let env = envelope(&out);
    let facts = env.run.expect("run facts");
    let w = facts["git_warnings"].to_string();
    assert!(w.contains("core.hookspath"), "{w}");
    assert!(w.contains("reverted"), "{w}");
    assert!(env.summary.contains("were undone"), "{}", env.summary);
    let cfg = std::fs::read_to_string(fx.proj().join(".git/config")).unwrap();
    assert!(
        !cfg.contains("hooksPath"),
        "the risky key was reverted: {cfg}"
    );
    assert!(
        env.summary.contains("outside the sandbox"),
        "{}",
        env.summary
    );
}

#[test]
fn an_untainted_card_has_no_taint_reason() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), true),
        call("c1", &["echo", "a"], &fx.proj()),
    );
    let p = wait_pending(&approvals);
    assert!(p.hic_reason.is_none());
    assert!(p.taint_sources.is_empty());
    let v = serde_json::to_value(&p).unwrap();
    assert!(
        v.get("hicReason").is_none() && v.get("taintSources").is_none(),
        "{v}"
    );
    approvals.decide(&p.id, false, &p.argv, &p.cwd).unwrap();
    assert!(matches!(h.join().unwrap(), ToolOutcome::Denied(_)));
}

#[test]
fn no_sandbox_means_no_run_and_no_question() {
    let fx = Fx::new();
    let cfg = cfg_with(
        SandboxPolicy::new(SandboxMode::Required)
            .with_backend(Err("no sandbox program here".into())),
    );
    let s = session(&fx, &cfg);
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call("c1", &["echo", "a"], &fx.proj()));
    refused(out, "sandbox");
    assert!(s.approvals().pending().is_empty());
}

// ------------------------------------------------------------------------------------------
// Timeout + capture
// ------------------------------------------------------------------------------------------

fn approve_next(approvals: Arc<ShellApprovals>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let p = wait_pending(&approvals);
        approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    })
}

#[test]
fn a_command_past_its_timeout_is_killed_and_reported() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let a = approve_next(s.approvals().clone());
    let c = ToolCall {
        id: "c1".into(),
        name: SHELL_RUN_TOOL.into(),
        arguments:
            serde_json::json!({"argv": ["sleep", "30"], "cwd": fx.proj(), "timeout_secs": 1})
                .to_string(),
    };
    let started = std::time::Instant::now();
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&c);
    a.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(10));
    let env = envelope(&out);
    assert!(matches!(out, ToolOutcome::Error(_)));
    assert_eq!(env.status, RunStatus::TimedOut);
    assert_eq!(env.run.unwrap()["timed_out"], true);
}

/// #169: **Stop cancels a command that is already running.** The command writes a marker (so the
/// test knows it started) and then sleeps far past the test's patience. The session's Stop is
/// latched while it runs: the run must end at once with `cancelled: true`, not when the command
/// would have finished, and `passed()` must be false.
#[test]
fn a_session_stop_cancels_the_running_command() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let approvals = s.approvals().clone();
    let stop = StopFlag::default();
    let marker = fx.proj().join("started");
    let h = spawn(
        s.host(TaintState::default(), stop.clone(), false),
        call(
            "c1",
            &["sh", "-c", "echo started > started; exec sleep 30"],
            &fx.proj(),
        ),
    );
    let p = wait_pending(&approvals);
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    for _ in 0..500 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "the approved command never started");
    let stopped = std::time::Instant::now();
    stop.stop();
    let out = h.join().unwrap();
    assert!(
        stopped.elapsed() < Duration::from_secs(10),
        "Stop did not cancel the running command: it kept running for {:?} after Stop",
        stopped.elapsed()
    );
    let env = envelope(&out);
    assert_eq!(
        env.run.as_ref().expect("run facts")["cancelled"],
        true,
        "{env:?}"
    );
}

#[test]
fn output_is_capped() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_open());
    let a = approve_next(s.approvals().clone());
    let out = s
        .host(TaintState::default(), StopFlag::default(), false)
        .execute(&call(
            "c1",
            &["sh", "-c", "yes x | head -c 200000"],
            &fx.proj(),
        ));
    a.join().unwrap();
    let run = envelope(&out).run.unwrap();
    assert_eq!(run["stdout_truncated"], true);
    assert_eq!(run["stdout_bytes"], 200000);
    assert!(run["stdout"].as_str().unwrap().len() < OUTPUT_CAP + 100);
}

// ------------------------------------------------------------------------------------------
// macOS: the approved run is sandboxed (Seatbelt)
// ------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[test]
fn the_approved_run_is_sandboxed() {
    let fx = Fx::new();
    let s = session(&fx, &cfg_with(SandboxPolicy::new(SandboxMode::Required)));
    let approvals = s.approvals().clone();
    let inside = fx.proj().join("src/ok.txt");
    let outside = fx.other().join("escape.txt");
    let h = spawn(
        s.host(TaintState::default(), StopFlag::default(), false),
        call(
            "c1",
            &[
                "sh",
                "-c",
                &format!(
                    "echo ok > '{}'; echo x > '{}'; exit 0",
                    inside.display(),
                    outside.display()
                ),
            ],
            &fx.proj(),
        ),
    );
    let p = wait_pending(&approvals);
    assert!(p.sandbox.enforced);
    assert_eq!(p.sandbox.backend, "seatbelt");
    assert_eq!(p.sandbox.network, "denied");
    assert!(p
        .sandbox
        .writable
        .contains(&fx.proj().display().to_string()));
    approvals.decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    let run = envelope(&h.join().unwrap()).run.unwrap();
    assert_eq!(run["sandbox"]["enforced"], true);
    assert!(inside.exists(), "a write in the grant is allowed");
    assert!(!outside.exists(), "a write outside the grant is denied");
    assert!(
        run["stderr"]
            .as_str()
            .unwrap()
            .contains("Operation not permitted"),
        "{run}"
    );
}

#[test]
fn backend_override_reaches_the_card() {
    // A machine whose backend is bubblewrap shows that on the card (the argv is built, not run).
    let fx = Fx::new();
    let cfg = cfg_with(SandboxPolicy::new(SandboxMode::Required).with_backend(Ok(
        Backend::Bwrap {
            exe: PathBuf::from("/usr/bin/bwrap"),
        },
    )));
    let s = session(&fx, &cfg);
    let approvals = s.approvals().clone();
    let stop = StopFlag::default();
    let h = spawn(
        s.host(TaintState::default(), stop.clone(), false),
        call("c1", &["echo", "a"], &fx.proj()),
    );
    let p = wait_pending(&approvals);
    assert_eq!(p.sandbox.backend, "bwrap");
    assert!(p.sandbox.summary.contains("Linux bubblewrap"));
    stop.stop();
    assert!(matches!(h.join().unwrap(), ToolOutcome::Denied(_)));
}

// ------------------------------------------------------------------------------------------
// Sessions + routes
// ------------------------------------------------------------------------------------------

struct Script(Mutex<Vec<AssistantTurn>>);
impl LlmClient for Script {
    fn complete(&self, _req: &CompletionRequest) -> Result<AssistantTurn, LlmError> {
        let mut t = self.0.lock().unwrap();
        Ok(if t.is_empty() {
            AssistantTurn::text("(done)")
        } else {
            t.remove(0)
        })
    }
}

fn manager(
    fx: &Fx,
    turns: Vec<AssistantTurn>,
    cfg: Option<ShellRunConfig>,
) -> Arc<sessions::SessionManager> {
    let script = Arc::new(Script(Mutex::new(turns)));
    let mut mgr = sessions::SessionManager::new(
        Arc::new(move |_ep: &sessions::LlmEndpoint| script.clone() as Arc<dyn LlmClient>),
        Duration::from_secs(5),
    )
    .with_grants_home(fx.home());
    if let Some(c) = cfg {
        mgr = mgr.with_shell_run(Arc::new(c));
    }
    Arc::new(mgr)
}

fn create_req(grants: Option<serde_json::Value>, unattended: bool) -> sessions::CreateSessionReq {
    let mut b = serde_json::json!({
        "model": "gemma-4",
        "systemPrompt": "You are Hermes.",
        "llm": {"baseUrl": "http://127.0.0.1:18080/v1", "bearer": "k"},
        "tools": [],
        "maxToolsPerRequest": 8,
        "unattended": unattended,
    });
    if let Some(g) = grants {
        b["grants"] = g;
    }
    serde_json::from_value(b).unwrap()
}

fn app_for(mgr: Arc<sessions::SessionManager>) -> axum::Router {
    app(Arc::new(AppState {
        estop: EmergencyStop::new(),
        queue: Arc::new(ApprovalQueue::new()),
        skills: vec![],
        dispatch: None,
        bearer: BEARER.to_string(),
        run_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SKILLS)),
        sessions: mgr,
    }))
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {BEARER}"))
        .header("content-type", "application/json")
        .body(match body {
            Some(b) => Body::from(b.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[test]
fn sessions_without_grants_are_not_offered_shell_run() {
    let fx = Fx::new();
    let mgr = manager(&fx, vec![], Some(cfg_open()));
    let id = mgr.create(create_req(None, false)).unwrap();
    assert!(!mgr
        .get(&id)
        .unwrap()
        .tool_names()
        .contains(&SHELL_RUN_TOOL.to_string()));
    let id = mgr.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    assert!(mgr
        .get(&id)
        .unwrap()
        .tool_names()
        .contains(&SHELL_RUN_TOOL.to_string()));
    // Off: never offered, even with grants.
    let off = manager(&fx, vec![], None);
    let id = off.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    assert!(!off
        .get(&id)
        .unwrap()
        .tool_names()
        .contains(&SHELL_RUN_TOOL.to_string()));
}

#[test]
fn a_session_tool_may_not_claim_the_shell_run_name() {
    let fx = Fx::new();
    let mgr = manager(&fx, vec![], Some(cfg_open()));
    let mut req = create_req(Some(fx.rw_doc()), false);
    req.tools = vec![serde_json::from_value(serde_json::json!({
        "name": SHELL_RUN_TOOL, "description": "x", "parameters": {"type": "object"}, "host": "core"
    }))
    .unwrap()];
    assert!(matches!(
        mgr.create(req),
        Err(sessions::SessionError::Invalid(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_member_decides_through_the_routes_and_the_result_reaches_the_event_log() {
    let fx = Fx::new();
    let marker = fx.proj().join("routed.txt");
    let c = call(
        "call_0",
        &[
            "sh",
            "-c",
            &format!("echo routed > '{}'; echo hi", marker.display()),
        ],
        &fx.proj(),
    );
    let mgr = manager(
        &fx,
        vec![AssistantTurn::tools(vec![c]), AssistantTurn::text("Done.")],
        Some(cfg_open()),
    );
    let id = mgr.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    let app = app_for(mgr.clone());
    mgr.send(&id, "build it".into(), None).unwrap();
    // The card's data appears on the pending route.
    let mut pending = serde_json::Value::Null;
    for _ in 0..300 {
        let (st, body) = send(&app, "GET", &format!("/sessions/{id}/shell/pending"), None).await;
        assert_eq!(st, StatusCode::OK);
        if body["pending"].as_array().is_some_and(|a| !a.is_empty()) {
            pending = body["pending"][0].clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pending["callId"], "call_0", "{pending}");
    assert_eq!(pending["hic"], "required");
    // A decision with a different argv is refused (409) and nothing runs.
    let (st, _) = send(
        &app,
        "POST",
        &format!("/sessions/{id}/shell/decide"),
        Some(serde_json::json!({"id": pending["id"], "allow": true, "argv": ["sh"], "cwd": pending["cwd"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(!marker.exists());
    let (st, body) = send(
        &app,
        "POST",
        &format!("/sessions/{id}/shell/decide"),
        Some(serde_json::json!({"id": pending["id"], "allow": true, "argv": pending["argv"], "cwd": pending["cwd"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // The run report is in the session's event log as the tool result.
    let s = mgr.get(&id).unwrap();
    let mut result = serde_json::Value::Null;
    for _ in 0..300 {
        let page = s.events_after(0);
        if let Some(e) = page
            .events
            .iter()
            .map(|e| serde_json::to_value(&e.event).unwrap())
            .find(|e| e["type"] == "tool_result")
        {
            result = e;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(result["status"], "ok", "{result}");
    let env = ToolchainEnvelope::from_content(result["content"].as_str().unwrap()).unwrap();
    assert_eq!(env.run.unwrap()["stdout"], "hi\n");
    assert!(marker.exists());
    // Bad bodies and unknown sessions.
    let (st, _) = send(
        &app,
        "POST",
        &format!("/sessions/{id}/shell/decide"),
        Some(serde_json::json!({"id": 1})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = send(&app, "GET", "/sessions/nope/shell/pending", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shell_routes_need_the_bearer() {
    let fx = Fx::new();
    let mgr = manager(&fx, vec![], Some(cfg_open()));
    let id = mgr.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    let app = app_for(mgr);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/sessions/{id}/shell/pending"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unattended_session_never_offers_a_run() {
    let fx = Fx::new();
    let marker = fx.proj().join("daemon.txt");
    let c = call(
        "call_0",
        &["sh", "-c", &format!("echo x > '{}'", marker.display())],
        &fx.proj(),
    );
    let mgr = manager(
        &fx,
        vec![AssistantTurn::tools(vec![c]), AssistantTurn::text("ok")],
        Some(cfg_open()),
    );
    let id = mgr.create(create_req(Some(fx.rw_doc()), true)).unwrap();
    mgr.send(&id, "build it".into(), None).unwrap();
    let s = mgr.get(&id).unwrap();
    let mut result = serde_json::Value::Null;
    for _ in 0..300 {
        if let Some(e) = s
            .events_after(0)
            .events
            .iter()
            .map(|e| serde_json::to_value(&e.event).unwrap())
            .find(|e| e["type"] == "tool_result")
        {
            result = e;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(result["status"], "denied", "{result}");
    assert!(s.shell_pending().unwrap_or_default().is_empty());
    assert!(!marker.exists());
}

/// HUP-S2.6: every member decision on a `shell_run` command lands in the decision log the nightly
/// anchor batches: a refused (mismatched) allow closes as failed, the real allow as completed, and
/// a deny is recorded as denied. (One session per command keeps each log entry easy to find.)
#[tokio::test(flavor = "multi_thread")]
async fn shell_run_decisions_are_recorded_for_the_anchor() {
    use citrate_agent_records::{Decision, DecisionLog, Entry, LogConfig, Outcome};
    let fx = Fx::new();
    let records_dir = fx.home().join("records");
    let (log, _) = DecisionLog::open(&records_dir, LogConfig::default()).unwrap();
    let log = Arc::new(log);
    let mgr_for = |cmd: &str| {
        let c = call("call_0", &["sh", "-c", cmd], &fx.proj());
        let script = Arc::new(Script(Mutex::new(vec![
            AssistantTurn::tools(vec![c]),
            AssistantTurn::text("Done."),
        ])));
        Arc::new(
            sessions::SessionManager::new(
                Arc::new(move |_ep: &sessions::LlmEndpoint| script.clone() as Arc<dyn LlmClient>),
                Duration::from_secs(5),
            )
            .with_grants_home(fx.home())
            .with_shell_run(Arc::new(cfg_open()))
            .with_records(log.clone()),
        )
    };
    async fn pending_of(app: &axum::Router, id: &str) -> serde_json::Value {
        for _ in 0..300 {
            let (_, body) = send(app, "GET", &format!("/sessions/{id}/shell/pending"), None).await;
            if body["pending"].as_array().is_some_and(|a| !a.is_empty()) {
                return body["pending"][0].clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no pending shell_run");
    }
    // Session A: a mismatched allow (409), then the real allow.
    let a = mgr_for("echo one");
    let a_id = a.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    let a_app = app_for(a.clone());
    a.send(&a_id, "build it".into(), None).unwrap();
    let p = pending_of(&a_app, &a_id).await;
    let url = format!("/sessions/{a_id}/shell/decide");
    let (st, _) = send(
        &a_app,
        "POST",
        &url,
        Some(serde_json::json!({"id": p["id"], "allow": true, "argv": ["sh"], "cwd": p["cwd"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = send(
        &a_app,
        "POST",
        &url,
        Some(serde_json::json!({"id": p["id"], "allow": true, "argv": p["argv"], "cwd": p["cwd"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Session B: a deny.
    let b = mgr_for("echo two");
    let b_id = b.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    let b_app = app_for(b.clone());
    b.send(&b_id, "build it".into(), None).unwrap();
    let p = pending_of(&b_app, &b_id).await;
    let (st, _) = send(
        &b_app,
        "POST",
        &format!("/sessions/{b_id}/shell/decide"),
        Some(
            serde_json::json!({"id": p["id"], "allow": false, "argv": p["argv"], "cwd": p["cwd"]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut recs = citrate_agent_records::read::page(&records_dir, None, 10_000).unwrap();
    recs.sort_by_key(|r| r.record.seq);
    let decisions: Vec<(u64, Decision)> = recs
        .iter()
        .filter_map(|r| match &r.record.entry {
            Entry::Decision(d) if d.kind == "shell.run" => Some((r.record.seq, d.decision)),
            _ => None,
        })
        .collect();
    let outcome = |seq: u64| {
        recs.iter().find_map(|r| match &r.record.entry {
            Entry::Outcome(o) if o.decision_seq == seq => Some(o.outcome),
            _ => None,
        })
    };
    assert_eq!(decisions.len(), 3, "{decisions:?}");
    assert_eq!(decisions[0].1, Decision::Approved);
    assert_eq!(outcome(decisions[0].0), Some(Outcome::Failed));
    assert_eq!(decisions[1].1, Decision::Approved);
    assert_eq!(outcome(decisions[1].0), Some(Outcome::Completed));
    assert_eq!(decisions[2].1, Decision::Denied);
}

/// #169: **Revoke cancels a command that is already running.** A session runs a command in a
/// granted folder; the document is then replaced, exactly as core does when the member revokes,
/// with one that no longer covers that folder. The run must end at once with `cancelled: true`
/// instead of finishing first.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_grant_cancels_the_running_command() {
    let fx = Fx::new();
    let mgr = manager(
        &fx,
        vec![
            AssistantTurn::tools(vec![call(
                "call_0",
                &["sh", "-c", "echo started > started; exec sleep 30"],
                &fx.proj(),
            )]),
            AssistantTurn::text("Done."),
        ],
        Some(cfg_open()),
    );
    let id = mgr.create(create_req(Some(fx.rw_doc()), false)).unwrap();
    mgr.send(&id, "run it".into(), None).unwrap();
    let s = mgr.get(&id).unwrap();
    let mut pending = None;
    for _ in 0..500 {
        pending = s.shell_pending().unwrap_or_default().into_iter().next();
        if pending.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let p = pending.expect("no pending shell_run");
    s.shell_decide(&p.id, true, &p.argv, &p.cwd).unwrap();
    let marker = fx.proj().join("started");
    for _ in 0..500 {
        if marker.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(marker.exists(), "the approved command never started");

    // The revoke: the project folder is no longer granted, so the running command is cancelled.
    let revoked = fx.doc_with(vec![
        GrantRequest::folder(fx.other(), Access::Read, MEMBER, "look"),
        GrantRequest::folder(fx.other(), Access::Write, MEMBER, "look"),
    ]);
    let revoked_at = std::time::Instant::now();
    s.replace_grants(&revoked).expect("the revoke is accepted");

    let mut result = serde_json::Value::Null;
    for _ in 0..500 {
        if let Some(e) = s
            .events_after(0)
            .events
            .iter()
            .map(|e| serde_json::to_value(&e.event).unwrap())
            .find(|e| e["type"] == "tool_result")
        {
            result = e;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        revoked_at.elapsed() < Duration::from_secs(10),
        "Revoke did not cancel the running command: it kept running for {:?} after the revoke",
        revoked_at.elapsed()
    );
    let env = ToolchainEnvelope::from_content(
        result["content"]
            .as_str()
            .unwrap_or_else(|| panic!("no tool result: {result}")),
    )
    .expect("envelope");
    assert_eq!(
        env.run.as_ref().expect("run facts")["cancelled"],
        true,
        "{env:?}"
    );
}
