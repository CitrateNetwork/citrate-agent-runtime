//! L2-WP11b, live on Windows: an agent process inside the AppContainer plus Job Object backend
//! (`citrate_agent_shell::agent_sandbox_windows`) writes only in its session folders, reads none of
//! the member's other files, has no network, and leaves no process behind when its job closes.
//!
//! Each case relaunches this test binary inside the sandbox with one probe operation in
//! `CITRATE_WSB_OP` ([`wsb_probe_entry`]); the probe reports through its exit code only (0 for
//! success, otherwise the raw Win32 or Winsock error). Every denial is paired with a control that
//! must succeed inside the same sandbox first, so a denial comes from the sandbox and not from a
//! broken probe.
//!
//! Skipped where the backend is unavailable, unless `CITRATE_REQUIRE_APPCONTAINER=1`, which the
//! Windows sandbox CI job sets.
#![cfg(windows)]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use citrate_agent_shell::agent_sandbox::{AgentSandboxSpec, EgressBridge};
use citrate_agent_shell::agent_sandbox_windows::{self as wsb, WindowsLimits};
use citrate_agent_shell::windows_refusal::{
    refusal_for, NEEDS_GIT_OR_NULL_DEVICE, REFUSED_EXIT_CODE,
};

const OP: &str = "CITRATE_WSB_OP";
const ACCESS_DENIED: i32 = 5;
const WSAEACCES: i32 = 10013;

// ------------------------------------------------------------------ the probe (inside the sandbox)

/// Runs only when relaunched inside the sandbox with `CITRATE_WSB_OP` set; a normal test run
/// passes it at once.
#[test]
fn wsb_probe_entry() {
    let Ok(op) = std::env::var(OP) else { return };
    std::process::exit(probe(&op));
}

fn code(e: std::io::Error) -> i32 {
    if e.kind() == std::io::ErrorKind::TimedOut {
        return 2;
    }
    e.raw_os_error().unwrap_or(99)
}

fn done(r: std::io::Result<()>) -> i32 {
    r.map(|_| 0).unwrap_or_else(code)
}

fn probe(op: &str) -> i32 {
    let parts: Vec<&str> = op.split('|').collect();
    let me = || std::env::current_exe().expect("own path");
    let child = |op: &str| {
        let mut c = std::process::Command::new(me());
        c.args([
            "wsb_probe_entry",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(OP, op);
        c
    };
    match parts.as_slice() {
        ["write", p] => done(std::fs::write(p, b"probe")),
        ["read", p] => done(std::fs::read(p).map(|_| ())),
        ["delete", p] => done(std::fs::remove_file(p)),
        ["rename", a, b] => done(std::fs::rename(a, b)),
        ["connect", addr] => match addr.parse() {
            Ok(a) => done(TcpStream::connect_timeout(&a, Duration::from_secs(5)).map(|_| ())),
            Err(_) => 98,
        },
        ["env-absent", name] => i32::from(std::env::var_os(name).is_some()),
        ["sleep"] => {
            std::thread::sleep(Duration::from_secs(120));
            0
        }
        ["exit0"] => 0,
        // Runs a program (absolute path) with arguments; its exit code.
        ["run", exe, args @ ..] => match std::process::Command::new(exe).args(args).status() {
            Ok(st) => st.code().unwrap_or(91),
            Err(e) => code(e),
        },
        // Outside any sandbox: opens a journaled session for the worktree under <base>, starts a
        // sleeping agent in it, says so in <ready>, then waits to be killed mid-session.
        ["host", base, journal, ready] => {
            let base = PathBuf::from(base);
            let spec = spec_for(&base, vec![base.join("bin")], vec![]);
            let limits = WindowsLimits {
                journal: Some(PathBuf::from(journal)),
                ..WindowsLimits::default()
            };
            let exe = probe_exe(&spec);
            let _agent = match wsb::spawn_agent(
                "wsb-host",
                &spec,
                &exe,
                &probe_args(),
                &env("sleep"),
                &limits,
            ) {
                Ok(a) => a,
                Err(_) => return 89,
            };
            if std::fs::write(ready, "ready").is_err() {
                return 88;
            }
            std::thread::sleep(Duration::from_secs(120));
            0
        }
        // Commits and touches <mb> MiB; 0 when that worked.
        ["alloc", mb] => {
            let Ok(mb) = mb.parse::<usize>() else {
                return 98;
            };
            let mut v: Vec<u8> = Vec::new();
            if v.try_reserve_exact(mb << 20).is_err() {
                return 90;
            }
            v.resize(mb << 20, 1);
            i32::from(v.iter().step_by(4096).map(|b| *b as usize).sum::<usize>() == 0)
        }
        // Starts a child that outlives this process, and records its pid.
        ["spawn-sleeper", pidfile] => match child("sleep").spawn() {
            Ok(c) => done(std::fs::write(pidfile, c.id().to_string())),
            Err(e) => code(e),
        },
        ["spawn"] => match child("exit0").status() {
            Ok(s) if s.success() => 0,
            Ok(_) => 97,
            Err(e) => code(e),
        },
        ["breakaway"] => {
            use std::os::windows::process::CommandExt;
            const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
            match child("sleep")
                .creation_flags(CREATE_BREAKAWAY_FROM_JOB)
                .spawn()
            {
                Ok(mut c) => {
                    let _ = c.kill();
                    1
                }
                Err(e) => code(e),
            }
        }
        // Measurement only: can a process inside the container talk to itself over loopback?
        ["self-loopback"] => {
            let run = || -> std::io::Result<()> {
                let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                let a = l.local_addr()?;
                let t = std::thread::spawn(move || -> std::io::Result<()> {
                    let (mut s, _) = l.accept()?;
                    let mut b = [0u8; 4];
                    s.read_exact(&mut b)?;
                    s.write_all(b"pong")
                });
                let mut c = TcpStream::connect_timeout(&a, Duration::from_secs(5))?;
                c.write_all(b"ping")?;
                let mut b = [0u8; 4];
                c.set_read_timeout(Some(Duration::from_secs(5)))?;
                c.read_exact(&mut b)?;
                t.join().map_err(|_| std::io::Error::other("server"))?
            };
            done(run())
        }
        // Runs `exe` (an absolute path, or a bare name looked up the way a tool does) with its
        // standard error written to `errfile`; the program's exit code. Its stdin and stdout are
        // pipes, never the null device.
        ["capture", errfile, exe, args @ ..] => {
            let out = std::process::Command::new(exe)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output();
            match out {
                Ok(o) => match std::fs::write(errfile, &o.stderr) {
                    Ok(()) => o.status.code().unwrap_or(91),
                    Err(e) => code(e),
                },
                Err(e) => code(e),
            }
        }
        // Starts a child whose stdin is the null device (Rust's `Stdio::null()`); a failure to
        // start is written to `errfile` (Rust reports it without a raw OS code, measured).
        ["null-stdin", errfile] => match child("exit0").stdin(Stdio::null()).status() {
            Ok(s) if s.success() => 0,
            Ok(_) => 97,
            Err(e) => match std::fs::write(errfile, format!("{e}")) {
                Ok(()) => 95,
                Err(e) => code(e),
            },
        },
        _ => 96,
    }
}

// ------------------------------------------------------------------ the harness (outside)

fn required() -> bool {
    std::env::var("CITRATE_REQUIRE_APPCONTAINER").as_deref() == Ok("1")
}

fn available() -> bool {
    match wsb::detect() {
        Ok(()) => true,
        Err(why) => {
            assert!(
                !required(),
                "CITRATE_REQUIRE_APPCONTAINER=1 but the backend is unavailable: {why}"
            );
            eprintln!("skipping: {why}");
            false
        }
    }
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().expect("canonical")
}

/// A session: `wt` (worktree), `home` (scratch HOME), `outside` (a sibling no grant covers),
/// `bin` (read and execute: the probe).
struct Session {
    _dir: tempfile::TempDir,
    base: PathBuf,
    spec: AgentSandboxSpec,
}

impl Session {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tmp");
        let base = canon(dir.path());
        for d in ["wt", "home", "outside", "bin"] {
            std::fs::create_dir(base.join(d)).expect("mkdir");
        }
        // The probe runs from a copy in a folder granted read and execute only.
        std::fs::copy(
            std::env::current_exe().expect("exe"),
            base.join("bin\\probe.exe"),
        )
        .expect("copy probe");
        let spec = spec_for(&base, vec![base.join("bin")], vec![]);
        Session {
            _dir: dir,
            base,
            spec,
        }
    }

    fn p(&self, rel: &str) -> String {
        wsb::plain_path(&self.base.join(rel))
            .to_string_lossy()
            .into_owned()
    }
}

fn spec_for(base: &Path, read_roots: Vec<PathBuf>, deny_roots: Vec<PathBuf>) -> AgentSandboxSpec {
    AgentSandboxSpec {
        worktree: base.join("wt"),
        git: None,
        scratch_home: base.join("home"),
        state_dirs: vec![],
        read_roots,
        deny_roots,
        cwd: base.join("wt"),
        egress_port: None,
        egress_bridge: None,
    }
}

fn probe_args() -> Vec<String> {
    [
        "wsb_probe_entry",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn env(op: &str) -> Vec<(OsString, OsString)> {
    vec![(OP.into(), op.into())]
}

/// The probe copy in the session's `bin` folder (the first read root).
fn probe_exe(spec: &AgentSandboxSpec) -> PathBuf {
    spec.read_roots[0].join("probe.exe")
}

fn run_with(spec: &AgentSandboxSpec, op: &str, limits: &WindowsLimits) -> i32 {
    let exe = probe_exe(spec);
    let agent = wsb::spawn_agent("wsb-test", spec, &exe, &probe_args(), &env(op), limits)
        .unwrap_or_else(|e| panic!("spawn for {op:?}: {e}"));
    let out = agent
        .wait_with_output(Duration::from_secs(90))
        .expect("wait");
    let c = out.code.expect("the probe finished in time") as i32;
    eprintln!(
        "op {op:?} -> {c}; stderr: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    c
}

fn run(spec: &AgentSandboxSpec, op: &str) -> i32 {
    run_with(spec, op, &WindowsLimits::default())
}

// ------------------------------------------------------------------ cases

#[test]
fn windows_detect_reports_reason_when_unavailable() {
    match wsb::detect() {
        Ok(()) => {}
        Err(why) => {
            assert!(!why.trim().is_empty(), "a reason is always given");
            assert!(!required(), "required but unavailable: {why}");
        }
    }
}

#[test]
fn agent_writes_only_in_its_session_folders() {
    if !available() {
        return;
    }
    let s = Session::new();
    assert_eq!(run(&s.spec, &format!("write|{}", s.p("wt\\a.txt"))), 0);
    assert_eq!(run(&s.spec, &format!("write|{}", s.p("home\\a.txt"))), 0);
    assert_eq!(
        run(&s.spec, &format!("write|{}", s.p("outside\\a.txt"))),
        ACCESS_DENIED
    );
    assert!(!s.base.join("outside\\a.txt").exists());
}

#[test]
fn agent_cannot_read_the_members_other_files() {
    if !available() {
        return;
    }
    let s = Session::new();
    std::fs::write(s.base.join("wt\\mine.txt"), "ok").expect("w");
    std::fs::write(s.base.join("outside\\secret.txt"), "TOPSECRET").expect("w");
    assert_eq!(run(&s.spec, &format!("read|{}", s.p("wt\\mine.txt"))), 0);
    assert_eq!(
        run(&s.spec, &format!("read|{}", s.p("outside\\secret.txt"))),
        ACCESS_DENIED
    );
    // The member's profile and app data folders (where Citrate keeps its data and the vault).
    for var in ["USERPROFILE", "LOCALAPPDATA", "APPDATA"] {
        let Some(root) = std::env::var_os(var) else {
            continue;
        };
        let f = PathBuf::from(root).join(format!("citrate-wsb-{}-{var}.txt", std::process::id()));
        std::fs::write(&f, "TOPSECRET").expect("w");
        let got = run(&s.spec, &format!("read|{}", f.display()));
        let wrote = run(&s.spec, &format!("write|{}", f.display()));
        let _ = std::fs::remove_file(&f);
        assert_eq!(got, ACCESS_DENIED, "read in {var}");
        assert_eq!(wrote, ACCESS_DENIED, "write in {var}");
    }
}

#[test]
fn a_deny_root_inside_a_read_root_stays_unreadable() {
    if !available() {
        return;
    }
    let s = Session::new();
    let tools = s.base.join("outside\\tools");
    std::fs::create_dir_all(tools.join("vault")).expect("mkdir");
    std::fs::write(tools.join("ok.txt"), "ok").expect("w");
    std::fs::write(tools.join("vault\\key.txt"), "TOPSECRET").expect("w");
    let spec = spec_for(
        &s.base,
        vec![s.base.join("bin"), canon(&tools)],
        vec![canon(&tools.join("vault"))],
    );
    assert_eq!(
        run(&spec, &format!("read|{}", s.p("outside\\tools\\ok.txt"))),
        0
    );
    assert_eq!(
        run(
            &spec,
            &format!("read|{}", s.p("outside\\tools\\vault\\key.txt"))
        ),
        ACCESS_DENIED
    );
    assert_eq!(
        run(&spec, &format!("write|{}", s.p("outside\\tools\\new.txt"))),
        ACCESS_DENIED,
        "a read root is read only"
    );
}

#[test]
fn env_files_and_the_git_pointer_are_protected_in_the_worktree() {
    if !available() {
        return;
    }
    let s = Session::new();
    std::fs::write(s.base.join("wt\\.env"), "TOKEN=x").expect("w");
    std::fs::write(s.base.join("wt\\.env.example"), "TOKEN=").expect("w");
    std::fs::write(s.base.join("wt\\.git"), "gitdir: C:\\elsewhere\n").expect("w");
    assert_eq!(
        run(&s.spec, &format!("read|{}", s.p("wt\\.env.example"))),
        0
    );
    for op in [
        format!("read|{}", s.p("wt\\.env")),
        format!("write|{}", s.p("wt\\.env")),
        format!("delete|{}", s.p("wt\\.env")),
        format!("write|{}", s.p("wt\\.git")),
        format!("delete|{}", s.p("wt\\.git")),
        format!("rename|{}|{}", s.p("wt\\.git"), s.p("wt\\moved")),
    ] {
        assert_eq!(run(&s.spec, &op), ACCESS_DENIED, "{op}");
    }
    assert_eq!(
        std::fs::read_to_string(s.base.join("wt\\.git")).expect("r"),
        "gitdir: C:\\elsewhere\n"
    );
}

#[test]
fn no_direct_network_from_the_sandbox() {
    if !available() {
        return;
    }
    let s = Session::new();
    // Public egress is refused by the container's missing capabilities, at once.
    assert_eq!(run(&s.spec, "connect|1.1.1.1:443"), WSAEACCES);
    // A loopback listener on this machine is never reached.
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    l.set_nonblocking(true).expect("nonblocking");
    let got = run(
        &s.spec,
        &format!("connect|{}", l.local_addr().expect("addr")),
    );
    assert_ne!(got, 0, "loopback refused");
    assert!(
        l.accept().is_err(),
        "no connection from the sandbox was queued"
    );
}

#[test]
fn a_hard_link_does_not_reopen_a_protected_file() {
    if !available() {
        return;
    }
    let s = Session::new();
    std::fs::create_dir(s.base.join("wt\\vault")).expect("mkdir");
    std::fs::write(s.base.join("wt\\vault\\key.txt"), "TOPSECRET").expect("w");
    std::fs::hard_link(
        s.base.join("wt\\vault\\key.txt"),
        s.base.join("wt\\key-link.txt"),
    )
    .expect("hard link");
    let mut spec = s.spec.clone();
    spec.deny_roots = vec![s.base.join("wt\\vault")];
    assert_eq!(
        run(&spec, &format!("read|{}", s.p("wt\\key-link.txt"))),
        ACCESS_DENIED,
        "one security descriptor whatever the link"
    );
}

#[test]
fn a_linked_git_name_is_refused_not_followed() {
    if !available() {
        return;
    }
    let s = Session::new();
    // A junction named `.git` in the worktree, pointing outside every grant.
    let st = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(s.base.join("wt\\.git"))
        .arg(s.base.join("outside"))
        .status()
        .expect("mklink");
    assert!(st.success(), "junction created");
    let before = sddl(&s.base.join("outside"));
    let r = wsb::spawn_agent(
        "wsb-test",
        &s.spec,
        &probe_exe(&s.spec),
        &probe_args(),
        &env("exit0"),
        &WindowsLimits::default(),
    );
    assert!(r.is_err(), "refused before anything starts");
    assert_eq!(
        before,
        sddl(&s.base.join("outside")),
        "the junction's target is left as it was"
    );
}

#[test]
fn a_crash_mid_session_is_undone_from_the_journal() {
    if !available() {
        return;
    }
    let s = Session::new();
    std::fs::write(s.base.join("wt\\.env"), "TOKEN=x").expect("w");
    let journal = s.base.join("journal");
    let ready = s.base.join("ready");
    let watched = ["wt", "wt\\.env", "home", "bin"];
    let before: Vec<String> = watched.iter().map(|r| sddl(&s.base.join(r))).collect();
    let mut host = std::process::Command::new(probe_exe(&s.spec))
        .args(probe_args())
        .env(
            OP,
            format!(
                "host|{}|{}|{}",
                s.base.display(),
                journal.display(),
                ready.display()
            ),
        )
        .spawn()
        .expect("host");
    let t0 = std::time::Instant::now();
    while !ready.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "the host never got its session up"
        );
        if let Ok(Some(st)) = host.try_wait() {
            panic!("the host ended early: {st}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // A crash: nothing in the host gets to clean up.
    host.kill().expect("kill");
    let _ = host.wait();
    assert_ne!(
        sddl(&s.base.join("wt\\.env")),
        before[1],
        "the crash left the member's file changed"
    );
    assert_eq!(wsb::recover_journals(&journal).expect("recover"), 1);
    let after: Vec<String> = watched.iter().map(|r| sddl(&s.base.join(r))).collect();
    for ((r, b), a) in watched.iter().zip(&before).zip(&after) {
        assert_eq!(b, a, "the DACL of {r} is back after recovery");
    }
    assert_eq!(
        std::fs::read_dir(&journal).expect("journal dir").count(),
        0,
        "the journal is gone once undone"
    );
    assert_eq!(
        wsb::recover_journals(&journal).expect("again"),
        0,
        "nothing left to do"
    );
}

#[test]
fn the_parent_environment_does_not_cross_into_the_sandbox() {
    if !available() {
        return;
    }
    std::env::set_var("CITRATE_WSB_SENTINEL_TOKEN", "secret-value");
    let s = Session::new();
    assert_eq!(run(&s.spec, "env-absent|CITRATE_WSB_SENTINEL_TOKEN"), 0);
    assert_eq!(
        run(&s.spec, "env-absent|PATH"),
        1,
        "control: PATH is passed"
    );
}

#[test]
fn no_child_survives_the_job() {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };
    if !available() {
        return;
    }
    let s = Session::new();
    let exe = probe_exe(&s.spec);
    let pidfile = s.p("wt\\pid.txt");
    let mut agent = wsb::spawn_agent(
        "wsb-test",
        &s.spec,
        &exe,
        &probe_args(),
        &env(&format!("spawn-sleeper|{pidfile}")),
        &WindowsLimits::default(),
    )
    .expect("spawn");
    assert_eq!(
        agent.wait_timeout(Duration::from_secs(60)).expect("wait"),
        Some(0)
    );
    let pid: u32 = std::fs::read_to_string(&pidfile)
        .expect("pid")
        .trim()
        .parse()
        .expect("pid");
    // SAFETY: OpenProcess has no preconditions; the handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    assert!(!h.is_null(), "the grandchild is running");
    // SAFETY: `h` is a valid process handle.
    let still_running = unsafe { WaitForSingleObject(h, 0) } != WAIT_OBJECT_0;
    assert!(still_running, "the grandchild outlived its parent");
    assert!(agent.active_processes().expect("count") >= 1);
    drop(agent);
    // SAFETY: `h` is a valid process handle, closed once.
    let ended = unsafe { WaitForSingleObject(h, 10_000) } == WAIT_OBJECT_0;
    // SAFETY: as above.
    unsafe { CloseHandle(h) };
    assert!(ended, "closing the session's job ended the grandchild");
}

#[test]
fn breakaway_from_the_job_is_refused() {
    if !available() {
        return;
    }
    let s = Session::new();
    assert_eq!(
        run(&s.spec, "spawn"),
        0,
        "control: a child starts in the job"
    );
    assert_eq!(run(&s.spec, "breakaway"), ACCESS_DENIED);
}

#[test]
fn the_job_memory_bound_holds() {
    if !available() {
        return;
    }
    let s = Session::new();
    assert_eq!(
        run(&s.spec, "alloc|256"),
        0,
        "control: 256 MiB without a bound"
    );
    let bounded = WindowsLimits {
        job_memory_bytes: Some(64 << 20),
        ..WindowsLimits::default()
    };
    assert_ne!(run_with(&s.spec, "alloc|256", &bounded), 0, "64 MiB bound");
}

#[test]
fn the_process_limit_holds() {
    if !available() {
        return;
    }
    let s = Session::new();
    let one = WindowsLimits {
        max_processes: 1,
        ..WindowsLimits::default()
    };
    assert_ne!(run_with(&s.spec, "spawn", &one), 0);
}

#[test]
fn an_egress_port_without_the_sessions_pipe_is_refused() {
    if !available() {
        return;
    }
    let s = Session::new();
    let mut spec = s.spec.clone();
    spec.egress_port = Some(47813);
    let r = wsb::spawn_agent(
        "wsb-test",
        &spec,
        &probe_exe(&s.spec),
        &probe_args(),
        &env("exit0"),
        &WindowsLimits::default(),
    );
    assert!(
        r.is_err(),
        "fail closed: no network rather than an unchecked route"
    );
}

/// A real linked worktree made with the runner's git: `<base>\\repo` (one commit, an `info`
/// folder in the admin folder) and `<base>\\wt`. Returns the spec and git's path.
fn git_worktree(s: &Session) -> Option<(AgentSandboxSpec, PathBuf)> {
    let git = ["C:\\Program Files\\Git\\cmd\\git.exe"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());
    let Some(git) = git else {
        assert!(!required(), "git is not installed on this runner");
        eprintln!("skipping: git is not installed on this runner");
        return None;
    };
    let repo = s.base.join("outside\\repo");
    let sh = |dir: &Path, args: &[&str]| {
        let st = std::process::Command::new(&git)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "core.hooksPath=",
            ])
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?}");
    };
    std::fs::create_dir(&repo).expect("mkdir");
    sh(&repo, &["init", "-q"]);
    std::fs::write(repo.join("a.txt"), "a").expect("w");
    sh(&repo, &["add", "a.txt"]);
    sh(&repo, &["commit", "-q", "-m", "a"]);
    // The worktree takes the place of the session's `wt` (created empty by Session::new).
    std::fs::remove_dir(s.base.join("wt")).expect("rmdir");
    sh(
        &repo,
        &["worktree", "add", "-q", "-b", "session", &s.p("wt")],
    );
    let common = canon(&repo.join(".git"));
    let admin = canon(&common.join("worktrees\\wt"));
    std::fs::create_dir_all(admin.join("info")).expect("info");
    let mut spec = s.spec.clone();
    spec.worktree = canon(&s.base.join("wt"));
    spec.cwd = spec.worktree.clone();
    // Git's own install is readable (it grants all application packages), so it needs no root.
    spec.git = Some(citrate_agent_shell::agent_sandbox::GitLink {
        common_dir: common,
        admin_dir: admin,
    });
    Some((spec, git))
}

#[test]
fn a_git_worktree_keeps_its_shared_folder_and_admin_pointers_read_only() {
    if !available() {
        return;
    }
    let s = Session::new();
    let Some((spec, _git)) = git_worktree(&s) else {
        return;
    };
    let admin = s.p("outside\\repo\\.git\\worktrees\\wt");
    let common = s.p("outside\\repo\\.git");
    assert!(
        !Path::new(&format!("{admin}\\config.worktree")).exists(),
        "no config.worktree before the session"
    );
    // Controls: the admin folder and the worktree are writable, the shared folder readable.
    assert_eq!(run(&spec, &format!("write|{admin}\\ORIG_HEAD")), 0);
    assert_eq!(run(&spec, &format!("write|{}", s.p("wt\\new.txt"))), 0);
    assert_eq!(run(&spec, &format!("read|{common}\\config")), 0);
    assert_eq!(run(&spec, &format!("read|{}", s.p("wt\\.git"))), 0);
    for op in [
        format!("write|{admin}\\HEAD"),
        format!("write|{admin}\\index"),
        format!("write|{admin}\\gitdir"),
        format!("write|{admin}\\commondir"),
        format!("write|{admin}\\config.worktree"),
        format!("delete|{admin}\\HEAD"),
        format!("write|{admin}\\info\\sparse-checkout"),
        format!("write|{common}\\config"),
        format!("write|{common}\\hooks\\pre-commit"),
        format!("write|{common}\\refs\\heads\\evil"),
        format!("write|{}", s.p("wt\\.git")),
        format!("delete|{}", s.p("wt\\.git")),
    ] {
        assert_eq!(run(&spec, &op), ACCESS_DENIED, "{op}");
    }
    assert!(
        !Path::new(&format!("{admin}\\config.worktree")).exists(),
        "the session's stand-in is gone"
    );
}

#[test]
fn a_linked_admin_file_is_refused_not_followed() {
    if !available() {
        return;
    }
    let s = Session::new();
    let Some((spec, _git)) = git_worktree(&s) else {
        return;
    };
    let locked = s.base.join("outside\\repo\\.git\\worktrees\\wt\\locked");
    let st = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&locked)
        .arg(s.base.join("outside"))
        .status()
        .expect("mklink");
    assert!(st.success(), "junction created");
    let before = sddl(&s.base.join("outside"));
    let r = wsb::spawn_agent(
        "wsb-test",
        &spec,
        &probe_exe(&s.spec),
        &probe_args(),
        &env("exit0"),
        &WindowsLimits::default(),
    );
    assert!(r.is_err(), "a junction at `locked` refuses the launch");
    assert_eq!(
        before,
        sddl(&s.base.join("outside")),
        "its target is left as it was"
    );
}

/// Characterization (ADR finding 3): a capability-less AppContainer cannot open the null device.
/// Every program that opens `NUL` fails inside the sandbox; git does at every start
/// (`sanitize_stdfds`), so git cannot run inside it (measured below). If this ever passes, the
/// git measurement must be revisited.
#[test]
fn the_null_device_is_closed_to_the_container() {
    if !available() {
        return;
    }
    let s = Session::new();
    assert_eq!(run(&s.spec, "write|NUL"), ACCESS_DENIED);
    assert_eq!(run(&s.spec, "read|NUL"), ACCESS_DENIED);
}

/// Measurement, printed and never asserted: git inside the sandbox (ADR: unmeasured until now).
/// Measured on windows-2022 and windows-2025: exit 128, "could not open '/dev/null' for reading
/// and writing: Permission denied" (the null device above). An owner decision is pending on how
/// HIC-3 on Windows gets a working git.
#[test]
fn measure_git_inside_the_sandbox() {
    if !available() {
        return;
    }
    let s = Session::new();
    let Some((spec, git)) = git_worktree(&s) else {
        return;
    };
    // On the elevated runner the repository is owned by the Administrators group, which git's
    // ownership check may not count from inside the container.
    let g = format!("run|{}|-c|safe.directory=*", git.display());
    let status = run(&spec, &format!("{g}|status|--porcelain"));
    eprintln!("MEASURE git status inside the AppContainer: {status}");
}

/// Measurement for L2-WP10 on Windows (the in-container forwarder): printed, never asserted.
#[test]
fn measure_loopback_inside_the_container() {
    if !available() {
        return;
    }
    let s = Session::new();
    assert_eq!(run(&s.spec, "exit0"), 0);
    let got = run(&s.spec, "self-loopback");
    eprintln!("MEASURE self-loopback inside one AppContainer: {got}");
}

/// The DACL of `p` (with its protection flag) as SDDL.
fn sddl(p: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let w: Vec<u16> = wsb::plain_path(p)
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `w` is NUL-terminated; `sd` is freed below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(rc, 0, "read the DACL of {}", p.display());
    let mut out: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: `sd` is valid; `out` is LocalAlloc'd and freed below.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut out,
            &mut len,
        )
    };
    assert_ne!(ok, 0);
    // SAFETY: `out` holds `len` UTF-16 units including the NUL.
    let s = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(out, len as usize)) };
    // SAFETY: both were allocated by the calls above.
    unsafe {
        LocalFree(out.cast());
        LocalFree(sd);
    }
    // SetNamedSecurityInfoW marks a DACL it writes auto-inherited (`AI`, SE_DACL_AUTO_INHERITED),
    // a bookkeeping flag for inheritance propagation that grants and denies nothing. Every ACE
    // and the protection flag (`P`) are compared as they are.
    let s = s.trim_end_matches('\0');
    match s.strip_prefix("D:") {
        Some(rest) => {
            let (flags, aces) = rest.split_at(rest.find('(').unwrap_or(rest.len()));
            format!("D:{}{aces}", flags.replace("AI", ""))
        }
        None => s.to_string(),
    }
}

#[test]
fn the_session_leaves_every_permission_as_it_found_it() {
    if !available() {
        return;
    }
    let s = Session::new();
    std::fs::write(s.base.join("wt\\.env"), "TOKEN=x").expect("w");
    std::fs::write(s.base.join("wt\\.git"), "gitdir: C:\\elsewhere\n").expect("w");
    std::fs::create_dir(s.base.join("wt\\vault")).expect("mkdir");
    std::fs::write(s.base.join("wt\\vault\\key.txt"), "k").expect("w");
    let mut spec = s.spec.clone();
    spec.deny_roots = vec![s.base.join("wt\\vault")];
    let watched = [
        "wt",
        "wt\\.env",
        "wt\\.git",
        "wt\\vault",
        "wt\\vault\\key.txt",
        "home",
        "bin",
        "bin\\probe.exe",
    ];
    let before: Vec<String> = watched.iter().map(|r| sddl(&s.base.join(r))).collect();
    assert_eq!(
        run(&spec, &format!("read|{}", s.p("wt\\vault\\key.txt"))),
        ACCESS_DENIED
    );
    let after: Vec<String> = watched.iter().map(|r| sddl(&s.base.join(r))).collect();
    for ((r, b), a) in watched.iter().zip(&before).zip(&after) {
        assert_eq!(b, a, "the DACL of {r} is back as it was");
        assert!(
            !a.contains("S-1-15-2-") || b.contains("S-1-15-2-"),
            "{r}: {a}"
        );
    }
}

// ------------------------------------------------------------------ git and the null device
// Lead decision (c) for 0.6.0: on Windows git runs in Core only, and a sandboxed tool that needs
// git or the null device gets one clear refusal.

/// The runner's git (Git for Windows), whose install grants all application packages read.
fn runner_git() -> Option<PathBuf> {
    let git = ["C:\\Program Files\\Git\\cmd\\git.exe"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());
    if git.is_none() {
        assert!(!required(), "git is not installed on this runner");
        eprintln!("skipping: git is not installed on this runner");
    }
    git
}

/// The `citrate-sandbox-refuse` program: `CITRATE_WSB_REFUSE` (the standard-user CI leg copies it
/// next to the suite), else the one cargo built with this suite.
fn refusal_program() -> PathBuf {
    std::env::var_os("CITRATE_WSB_REFUSE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_citrate-sandbox-refuse")))
}

/// Runs the probe's `capture` op in `spec` with `limits`; the exit code and the captured stderr.
fn capture(
    s: &Session,
    spec: &AgentSandboxSpec,
    limits: &WindowsLimits,
    exe: &str,
    args: &str,
) -> (i32, Vec<u8>) {
    let errfile = s.p("wt\\captured-stderr.txt");
    let _ = std::fs::remove_file(&errfile);
    let op = format!("capture|{errfile}|{exe}|{args}");
    let c = run_with(spec, &op, limits);
    let err = std::fs::read(&errfile).unwrap_or_default();
    eprintln!("captured stderr: {}", String::from_utf8_lossy(&err).trim());
    (c, err)
}

#[test]
fn git_as_the_agent_program_is_refused_with_the_clear_message() {
    if !available() {
        return;
    }
    let s = Session::new();
    for git in [
        "C:\\Program Files\\Git\\cmd\\git.exe",
        "C:\\Program Files\\Git\\mingw64\\bin\\GIT.EXE",
        "C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git-remote-https.exe",
    ] {
        let r = wsb::spawn_agent(
            "wsb-test",
            &s.spec,
            Path::new(git),
            &["--version".to_string()],
            &[],
            &WindowsLimits::default(),
        );
        match r {
            Err(e) => assert_eq!(e, NEEDS_GIT_OR_NULL_DEVICE, "{git}"),
            Ok(_) => panic!("{git} started inside the sandbox"),
        }
    }
}

#[test]
fn a_tool_starting_git_by_name_gets_the_refusal() {
    if !available() {
        return;
    }
    let s = Session::new();
    let limits = WindowsLimits {
        refusal_shim: Some(refusal_program()),
        ..WindowsLimits::default()
    };
    // Control: the probe itself runs and captures under these limits.
    assert_eq!(run_with(&s.spec, "exit0", &limits), 0);
    let (c, err) = capture(&s, &s.spec, &limits, "git", "--version");
    assert_eq!(c, REFUSED_EXIT_CODE, "the stand-in answered, not git");
    assert_eq!(
        String::from_utf8_lossy(&err).trim(),
        NEEDS_GIT_OR_NULL_DEVICE
    );
    assert!(
        !s.base.join("wt\\git.exe").exists(),
        "the stand-in is placed in the scratch HOME, not the worktree"
    );
}

#[test]
fn real_git_inside_fails_on_the_null_device_and_reads_as_the_refusal() {
    if !available() {
        return;
    }
    let Some(git) = runner_git() else {
        return;
    };
    let s = Session::new();
    let git = git.to_string_lossy().into_owned();
    // Without the stand-in, the real git starts and fails on the null device (measured).
    let (c, err) = capture(&s, &s.spec, &WindowsLimits::default(), &git, "--version");
    assert_ne!(c, 0, "git cannot run inside the sandbox in this version");
    assert_eq!(
        refusal_for(&err),
        Some(NEEDS_GIT_OR_NULL_DEVICE),
        "git's failure is recognised: {}",
        String::from_utf8_lossy(&err)
    );
}

#[test]
fn a_child_on_the_null_device_cannot_start_inside() {
    if !available() {
        return;
    }
    let s = Session::new();
    // Control: the same child starts with inherited (pipe) handles.
    assert_eq!(run(&s.spec, "spawn"), 0);
    // Characterization: the container cannot open NUL, so a child on Rust's Stdio::null() does
    // not start (the spawn fails; the child never runs).
    let errfile = s.p("wt\\null-stdin-error.txt");
    assert_eq!(run(&s.spec, &format!("null-stdin|{errfile}")), 95);
    let err = std::fs::read_to_string(&errfile).expect("the spawn error was recorded");
    eprintln!("Stdio::null() inside the container: {err}");
    assert!(!err.trim().is_empty());
}

#[test]
fn a_missing_git_stand_in_refuses_the_launch() {
    if !available() {
        return;
    }
    let s = Session::new();
    let limits = WindowsLimits {
        refusal_shim: Some(s.base.join("outside\\no-such-refuse.exe")),
        ..WindowsLimits::default()
    };
    let r = wsb::spawn_agent(
        "wsb-test",
        &s.spec,
        &probe_exe(&s.spec),
        &probe_args(),
        &env("exit0"),
        &limits,
    );
    match r {
        Err(e) => assert!(e.contains("git stand-in"), "{e}"),
        Ok(_) => panic!("started without its git stand-in"),
    }
}

// ------------------------------------------------------------------ the journal's own safety
// Recovery rewrites permissions with the member's full rights, so the journal folder must be out
// of every session's reach, and recovery replays only plain, intact files the member owns.

fn journaled(dir: &Path) -> WindowsLimits {
    WindowsLimits {
        journal: Some(dir.to_path_buf()),
        ..WindowsLimits::default()
    }
}

#[test]
fn a_journal_folder_a_session_could_reach_is_refused() {
    if !available() {
        return;
    }
    let s = Session::new();
    for rel in ["wt\\journal", "home\\journal", "bin\\journal", "wt"] {
        let dir = s.base.join(rel);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let r = wsb::spawn_agent(
            "wsb-test",
            &s.spec,
            &probe_exe(&s.spec),
            &probe_args(),
            &env("exit0"),
            &journaled(&dir),
        );
        match r {
            Err(e) => assert!(e.contains("journal folder"), "{rel}: {e}"),
            Ok(_) => panic!("{rel}: a session started with its journal in reach"),
        }
    }
    // A folder that holds a session folder is in reach too.
    let r = wsb::spawn_agent(
        "wsb-test",
        &s.spec,
        &probe_exe(&s.spec),
        &probe_args(),
        &env("exit0"),
        &journaled(&s.base),
    );
    assert!(r.is_err(), "the base holds every session folder");
    // Control: a journal folder outside every session folder works.
    let ok = s.base.join("outside\\journal");
    std::fs::create_dir_all(&ok).expect("mkdir");
    assert_eq!(run_with(&s.spec, "exit0", &journaled(&ok)), 0);
    assert_eq!(
        std::fs::read_dir(&ok).expect("dir").count(),
        0,
        "a clean session removes its journal"
    );
}

#[test]
fn recovery_keeps_and_names_a_damaged_or_odd_journal() {
    if !available() {
        return;
    }
    let s = Session::new();
    let dir = s.base.join("outside\\journal");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let head = "{\"profile\":\"citrate.agent.0.0.0.gone\",\"sid\":\"S-1-15-2-1-2-3-4-5-6-7\"}";
    std::fs::write(
        dir.join("damaged.journal"),
        format!("{head}\n{{\"grant\":\"0\n{{\"grant\":\"00\"}}\n"),
    )
    .expect("w");
    std::fs::create_dir(dir.join("folder.journal")).expect("mkdir");
    let e = wsb::recover_journals(&dir).expect_err("reported");
    assert!(e.contains("damaged.journal (line 2 is damaged)"), "{e}");
    assert!(e.contains("folder.journal (not a plain file)"), "{e}");
    assert!(dir.join("damaged.journal").is_file(), "kept for review");
    // A linked journal folder is refused outright.
    let link = s.base.join("outside\\linked-journal");
    let st = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&dir)
        .status()
        .expect("mklink");
    assert!(st.success(), "junction created");
    let e = wsb::recover_journals(&link).expect_err("refused");
    assert!(e.contains("is a link"), "{e}");
}

/// An installed forwarder (as under Program Files): everyone and all application packages may read
/// and run it, and OWNER RIGHTS limits its owner to the same, so a standard member cannot change its
/// DACL. The session must not need to: its DACL stays exactly as it was while the session runs
/// (an elevated administrator could change it, so the property is measured, not the refusal).
#[test]
fn an_installed_forwarder_is_never_changed_by_a_session() {
    if !available() {
        return;
    }
    let s = Session::new();
    let installed = s.base.join("outside\\installed");
    std::fs::create_dir(&installed).expect("mkdir");
    let fwd = installed.join("forward.exe");
    std::fs::copy(probe_exe(&s.spec), &fwd).expect("copy");
    let set = std::process::Command::new("icacls")
        .arg(&fwd)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-1-0:(RX)",
            "*S-1-15-2-1:(RX)",
            "*S-1-3-4:(RX)",
        ])
        .output()
        .expect("icacls");
    assert!(set.status.success(), "{set:?}");
    let before = sddl(&fwd);
    let mut spec = s.spec.clone();
    spec.egress_port = Some(47_999);
    spec.egress_bridge = Some(EgressBridge {
        socket: PathBuf::from(format!(
            r"\\.\pipe\citrate-wsb-installed-{}",
            std::process::id()
        )),
        forwarder: canon(&fwd),
    });
    // The stand-in "forwarder" (the probe) may exit at once on the forwarder's arguments; the
    // session, and any permission it changed, lasts until the agent is dropped.
    let agent = wsb::spawn_agent(
        "wsb-test",
        &spec,
        &probe_exe(&s.spec),
        &probe_args(),
        &env("exit0"),
        &WindowsLimits::default(),
    )
    .unwrap_or_else(|e| panic!("the session needs no change to an installed forwarder: {e}"));
    assert_eq!(
        sddl(&fwd),
        before,
        "the installed forwarder is untouched during the session"
    );
    drop(agent);
    assert_eq!(sddl(&fwd), before, "and after it");
}
