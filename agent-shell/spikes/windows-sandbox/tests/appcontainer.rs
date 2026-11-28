//! L2-WP11a measurements on a real Windows machine (the `windows-latest` CI runner).
//!
//! Every denial is paired with a control: the same probe, the same operation, run with the
//! caller's token in the same kind of Job Object, must succeed first. A denial therefore
//! comes from the sandbox candidate, not from the machine. The probe reports only through its
//! exit code (see `src/bin/wsb-probe.rs`): `0` success, otherwise the raw OS error code.
#![cfg(windows)]

use citrate_windows_sandbox_spike::{
    run_low_integrity, run_unsandboxed, Access, AppContainer, PipeRelay,
};
use std::ffi::OsStr;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ERROR_ACCESS_DENIED: u32 = 5;
/// `WSAEACCES`: Winsock refused the connect by policy (the AppContainer has no network
/// capability).
const WSAEACCES: u32 = 10013;
/// Winsock codes for ordinary connectivity failures, which say nothing about the sandbox:
/// network down, network unreachable, timed out, refused, host unreachable.
const CONNECTIVITY: [u32; 5] = [10050, 10051, 10060, 10061, 10065];
/// The probe's code for a connect that got no answer at all (see `wsb-probe.rs`).
const PROBE_TIMED_OUT: u32 = 0xE000_0003;
/// The probe's code for `env` when the variable is not set.
const PROBE_ABSENT: u32 = 0xE000_0004;
const T: Duration = Duration::from_secs(30);

/// A session layout: a worktree the container may use, a sibling folder it may not, and a
/// copy of the probe in a folder granted read and execute only.
struct Session {
    _base: tempfile::TempDir,
    worktree: PathBuf,
    outside: PathBuf,
    probe: PathBuf,
    ac: AppContainer,
}

fn session(tag: &str) -> Session {
    let base = tempfile::tempdir().expect("tempdir");
    let worktree = base.path().join("worktree");
    let outside = base.path().join("outside");
    let bin = base.path().join("bin");
    for d in [&worktree, &outside, &bin] {
        std::fs::create_dir(d).expect("mkdir");
    }
    std::fs::write(outside.join("secret.txt"), b"not for the agent").expect("seed secret");
    let probe = bin.join("wsb-probe.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_wsb-probe"), &probe).expect("copy probe");
    let ac = AppContainer::create(&format!("citrate.wsb.{tag}.{}", std::process::id()))
        .expect("AppContainer profile");
    ac.grant(&worktree, Access::Full).expect("grant worktree");
    ac.grant(&bin, Access::ReadExecute)
        .expect("grant probe folder");
    Session {
        _base: base,
        worktree,
        outside,
        probe,
        ac,
    }
}

fn os(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn refs(v: &[String]) -> Vec<&OsStr> {
    v.iter().map(OsStr::new).collect()
}

impl Session {
    fn sandboxed(&self, args: &[String]) -> u32 {
        self.ac
            .run(&self.probe, &refs(args), &self.worktree, T)
            .expect("sandboxed probe started")
    }
    fn sandboxed_env(&self, args: &[String], env: &[(&OsStr, &OsStr)]) -> u32 {
        self.ac
            .run_with_env(&self.probe, &refs(args), &self.worktree, env, T)
            .expect("sandboxed probe started")
    }
    fn control(&self, args: &[String]) -> u32 {
        run_unsandboxed(&self.probe, &refs(args), &self.worktree, T).expect("control probe started")
    }
    fn low(&self, args: &[String]) -> u32 {
        run_low_integrity(&self.probe, &refs(args), &self.worktree, T)
            .expect("low-integrity probe started")
    }
}

fn p(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn appcontainer_writes_inside_the_granted_worktree() {
    let s = session("wt");
    let f = s.worktree.join("made-in-sandbox.txt");
    assert_eq!(
        s.sandboxed(&os(&["write", &p(&f)])),
        0,
        "write inside the worktree"
    );
    assert_eq!(std::fs::read(&f).expect("file exists"), b"probe");
    assert_eq!(
        s.sandboxed(&os(&["read", &p(&f)])),
        0,
        "read inside the worktree"
    );
}

#[test]
fn appcontainer_denies_write_outside_worktree() {
    let s = session("wo");
    let control = s.outside.join("control.txt");
    assert_eq!(
        s.control(&os(&["write", &p(&control)])),
        0,
        "control write must succeed"
    );
    let f = s.outside.join("escape.txt");
    let code = s.sandboxed(&os(&["write", &p(&f)]));
    println!("MEASURE appcontainer write-outside exit={code}");
    assert_eq!(code, ERROR_ACCESS_DENIED);
    assert!(!f.exists(), "nothing written outside the worktree");
}

#[test]
fn appcontainer_denies_read_outside_worktree() {
    let s = session("ro");
    let secret = s.outside.join("secret.txt");
    assert_eq!(
        s.control(&os(&["read", &p(&secret)])),
        0,
        "control read must succeed"
    );
    let code = s.sandboxed(&os(&["read", &p(&secret)]));
    println!("MEASURE appcontainer read-outside exit={code}");
    assert_eq!(code, ERROR_ACCESS_DENIED);
}

#[test]
fn appcontainer_gets_no_parent_environment() {
    // A credential in the developer's shell must not cross the boundary, with or without
    // overrides; overrides and the start-up allowlist do.
    std::env::set_var("CITRATE_WSB_SENTINEL_TOKEN", "not-for-the-agent");
    let s = session("env");
    let sentinel = os(&["env", "CITRATE_WSB_SENTINEL_TOKEN"]);
    assert_eq!(
        s.control(&sentinel),
        0,
        "control sees the parent's variable"
    );
    assert_eq!(s.sandboxed(&sentinel), PROBE_ABSENT, "no overrides");
    let home = s.worktree.clone().into_os_string();
    let ov = [(OsStr::new("HOME"), home.as_os_str())];
    assert_eq!(
        s.sandboxed_env(&sentinel, &ov),
        PROBE_ABSENT,
        "with overrides"
    );
    assert_eq!(
        s.sandboxed_env(&os(&["env", "HOME"]), &ov),
        0,
        "an override is passed"
    );
    assert_eq!(
        s.sandboxed(&os(&["env", "SystemRoot"])),
        0,
        "the allowlist is passed"
    );
}

#[test]
fn appcontainer_denies_direct_network() {
    let s = session("net");
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let loopback = listener.local_addr().expect("addr").to_string();
    let pending = || match listener.accept() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(e) => panic!("loopback accept: {e}"),
    };
    let drain = || {
        let t = Instant::now();
        while !pending() {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "control connection never queued"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    // Loopback: the control connects and is drained, the sandboxed connect gets nowhere, no
    // connection from it is queued, and the listener still answers afterwards.
    assert_eq!(
        s.control(&os(&["connect", &loopback])),
        0,
        "control connect to loopback"
    );
    drain();
    let code = s.sandboxed(&os(&["connect", &loopback]));
    println!("MEASURE appcontainer connect {loopback} exit={code:#x}");
    assert!(
        code == PROBE_TIMED_OUT || code == WSAEACCES,
        "loopback connect must be dropped or refused by policy, got exit {code:#x}"
    );
    assert!(
        !pending(),
        "no connection from the sandbox reached the listener"
    );
    assert_eq!(
        s.control(&os(&["connect", &loopback])),
        0,
        "listener still answers"
    );
    drain();

    // Public: only the policy refusal counts as a denial. An ordinary connectivity failure is
    // inconclusive, and only when the control now fails too; otherwise the test fails.
    let public = "1.1.1.1:443";
    assert_eq!(
        s.control(&os(&["connect", public])),
        0,
        "control connect to {public}"
    );
    let code = s.sandboxed(&os(&["connect", public]));
    println!("MEASURE appcontainer connect {public} exit={code:#x}");
    if code == WSAEACCES {
        return;
    }
    assert!(
        CONNECTIVITY.contains(&code) || code == PROBE_TIMED_OUT,
        "public connect must be refused with WSAEACCES (10013), got exit {code:#x}"
    );
    let again = s.control(&os(&["connect", public]));
    assert_ne!(
        again, 0,
        "the control connects, so exit {code:#x} is not explained by connectivity and is not the policy denial"
    );
    println!("INCONCLUSIVE public egress: the control also failed now (exit {again:#x}); not counted as a denial");
}

#[test]
fn appcontainer_reaches_proxy_channel() {
    let s = session("pipe");
    let relay = PipeRelay::listen(&format!("citrate-wsb-{}", std::process::id()), &s.ac)
        .expect("pipe relay");
    let path = relay.path().to_string();
    let server = relay.serve_once(T).expect("relay server");
    let started = Instant::now();
    let code = s.sandboxed(&os(&["pipe", &path]));
    println!(
        "MEASURE appcontainer named-pipe exit={code} in {:?}",
        started.elapsed()
    );
    // Bounded: the relay cancels its own wait after T.
    let got = server.join().expect("server thread");
    assert_eq!(
        code, 0,
        "the sandboxed probe reaches the relay and reads its reply"
    );
    assert_eq!(got.expect("relay read"), b"ping");
}

#[test]
fn relay_wait_is_bounded() {
    let s = session("pipeto");
    let short = Duration::from_millis(500);
    let limit = Duration::from_secs(10);

    // No client ever connects.
    let relay = PipeRelay::listen(&format!("citrate-wsb-nc-{}", std::process::id()), &s.ac)
        .expect("pipe relay");
    let t = Instant::now();
    let r = relay
        .serve_once(short)
        .expect("relay server")
        .join()
        .expect("server thread");
    assert!(r.is_err(), "no client: the server gives up, got {r:?}");
    assert!(t.elapsed() < limit, "no client: ended in {:?}", t.elapsed());

    // A client connects, sends 2 of the 4 bytes and keeps the pipe open.
    let relay = PipeRelay::listen(&format!("citrate-wsb-half-{}", std::process::id()), &s.ac)
        .expect("pipe relay");
    let path = relay.path().to_string();
    let server = relay.serve_once(short).expect("relay server");
    let mut client = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open relay as a client");
    client.write_all(b"pi").expect("partial request");
    let t = Instant::now();
    let r = server.join().expect("server thread");
    assert!(
        r.is_err(),
        "incomplete request: the server gives up, got {r:?}"
    );
    assert!(
        t.elapsed() < limit,
        "incomplete request: ended in {:?}",
        t.elapsed()
    );
    drop(client);
}

#[test]
fn low_integrity_denies_write_outside_worktree() {
    let s = session("lw");
    let f = s.outside.join("escape.txt");
    let code = s.low(&os(&["write", &p(&f)]));
    println!("MEASURE low-integrity write-outside exit={code}");
    assert_eq!(
        code, ERROR_ACCESS_DENIED,
        "no write-up from Low to Medium objects"
    );
}

#[test]
fn low_integrity_is_not_a_read_or_network_sandbox() {
    let s = session("lr");
    let secret = s.outside.join("secret.txt");
    let read = s.low(&os(&["read", &p(&secret)]));
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let net = s.low(&os(&[
        "connect",
        &listener.local_addr().expect("addr").to_string(),
    ]));
    println!("MEASURE low-integrity read-outside exit={read} connect-loopback exit={net}");
    assert_eq!(read, 0, "a Low token still reads the member's files");
    assert_eq!(net, 0, "a Low token still has the network");
}

/// Node, Python and Git inside the container, first with no grant beyond the worktree, then
/// with read and execute granted on each tool's install folder. Opt-in (CI sets
/// `CITRATE_WSB_MEASURE=1`) because the second pass changes ACLs on the machine's tool
/// folders, which is fine on a throwaway runner and not on a developer's machine.
#[test]
fn toolchain_inside_appcontainer_measurement() {
    if std::env::var_os("CITRATE_WSB_MEASURE").is_none() {
        println!("SKIP toolchain measurement: set CITRATE_WSB_MEASURE=1 on a throwaway machine");
        return;
    }
    let s = session("tc");
    // Each pass writes its own output file (or repo), so every result is independent evidence.
    let args_for = |tool: &str, pass: &str| -> (Vec<String>, Option<PathBuf>) {
        let f = s.worktree.join(format!("{tool}-{pass}.txt"));
        match tool {
            "node" => (
                os(&[
                    "-e",
                    "require('fs').writeFileSync(process.argv[1],'ok')",
                    &p(&f),
                ]),
                Some(f),
            ),
            "python" => (
                os(&[
                    "-c",
                    "import sys; open(sys.argv[1],'w').write('ok')",
                    &p(&f),
                ]),
                Some(f),
            ),
            _ => (
                os(&["init", "-q", &p(&s.worktree.join(format!("repo-{pass}")))]),
                None,
            ),
        }
    };
    // Exit 0 and the expected output in the worktree.
    let worked = |code: &std::io::Result<u32>, out: &Option<PathBuf>| {
        matches!(code, Ok(0))
            && out
                .as_ref()
                .is_none_or(|f| std::fs::read(f).ok().as_deref() == Some(&b"ok"[..]))
    };
    // A scratch HOME inside the worktree, as the design gives every agent (Git reads its
    // global config from HOME and fails closed on a config it may not read).
    let home = s.worktree.join(".home");
    std::fs::create_dir(&home).expect("scratch home");
    let home_os = home.clone().into_os_string();
    let scratch_env: [(&OsStr, &OsStr); 2] = [
        (OsStr::new("HOME"), home_os.as_os_str()),
        (OsStr::new("XDG_CONFIG_HOME"), home_os.as_os_str()),
    ];
    for (tool, up) in [("node", 1), ("python", 1), ("git", 2)] {
        let found = std::process::Command::new("where.exe")
            .arg(tool)
            .output()
            .expect("where");
        let exe = PathBuf::from(
            String::from_utf8_lossy(&found.stdout)
                .lines()
                .next()
                .unwrap_or_else(|| panic!("{tool} is on the runner's PATH"))
                .trim(),
        );
        let (args, out) = args_for(tool, "control");
        let control = run_unsandboxed(&exe, &refs(&args), &s.worktree, T);
        assert!(worked(&control, &out), "control run of {tool}: {control:?}");
        let (args, no_grant_out) = args_for(tool, "no-grant");
        let before = s.ac.run(&exe, &refs(&args), &s.worktree, T);
        let mut root = exe.clone();
        for _ in 0..up {
            root.pop();
        }
        let t = Instant::now();
        s.ac.grant(&root, Access::ReadExecute)
            .expect("grant tool folder");
        let grant_time = t.elapsed();
        let (args, granted_out) = args_for(tool, "granted");
        let after = s.ac.run(&exe, &refs(&args), &s.worktree, T);
        let (args, home_out) = args_for(tool, "scratch-home");
        let after_home =
            s.ac.run_with_env(&exe, &refs(&args), &s.worktree, &scratch_env, T);
        println!(
            "MEASURE toolchain {tool} exe={} root={} no-grant={before:?} granted={after:?} granted+scratch-home={after_home:?} grant-time={grant_time:?}",
            exe.display(),
            root.display()
        );
        // The cases the ADR records as working are checked; Git stays a labelled diagnostic.
        match tool {
            "node" => {
                assert!(
                    worked(&before, &no_grant_out),
                    "node with no grant: {before:?}"
                );
                assert!(worked(&after, &granted_out), "node granted: {after:?}");
                assert!(
                    worked(&after_home, &home_out),
                    "node granted, scratch HOME: {after_home:?}"
                );
            }
            "python" => {
                assert!(worked(&after, &granted_out), "python granted: {after:?}");
                assert!(
                    worked(&after_home, &home_out),
                    "python granted, scratch HOME: {after_home:?}"
                );
            }
            _ => println!(
                "DIAGNOSTIC git results above are recorded, not asserted (ADR: unresolved)"
            ),
        }
    }
    // Git still exits 128 above: run it as the probe's child so its own message is captured
    // into the worktree, with the scratch HOME, then also without system-level config.
    let log = s.worktree.join("git.log");
    let git = String::from_utf8_lossy(
        &std::process::Command::new("where.exe")
            .arg("git")
            .output()
            .expect("where")
            .stdout,
    )
    .lines()
    .next()
    .map(|l| l.trim().to_string())
    .expect("git on PATH");
    let repo = p(&s.worktree.join("repo-diag"));
    let args = os(&["exec", &p(&log), &git, "init", "-q", &repo]);
    let nosystem: [(&OsStr, &OsStr); 3] = [
        scratch_env[0],
        scratch_env[1],
        (OsStr::new("GIT_CONFIG_NOSYSTEM"), OsStr::new("1")),
    ];
    for (label, env) in [
        ("scratch-home", &scratch_env[..]),
        ("scratch-home+nosystem", &nosystem[..]),
    ] {
        let _ = std::fs::remove_dir_all(&repo);
        let code =
            s.ac.run_with_env(&s.probe, &refs(&args), &s.worktree, env, T);
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        println!(
            "MEASURE toolchain git-diag {label} exit={code:?} output={:?}",
            text.trim()
        );
    }
}
