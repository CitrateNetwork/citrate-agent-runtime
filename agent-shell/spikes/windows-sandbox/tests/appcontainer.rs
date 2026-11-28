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
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ERROR_ACCESS_DENIED: u32 = 5;
/// The probe's code for a connect that got no answer at all (see `wsb-probe.rs`).
const PROBE_TIMED_OUT: u32 = 0xE000_0003;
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
fn appcontainer_denies_direct_network() {
    let s = session("net");
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let loopback = listener.local_addr().expect("addr").to_string();
    let mut results = Vec::new();
    for target in [loopback.as_str(), "1.1.1.1:443"] {
        assert_eq!(
            s.control(&os(&["connect", target])),
            0,
            "control connect to {target}"
        );
        let code = s.sandboxed(&os(&["connect", target]));
        println!("MEASURE appcontainer connect {target} exit={code:#x}");
        results.push((target.to_string(), code));
    }
    for (target, code) in results {
        // No connection either way: refused by Winsock (WSA* codes), or dropped so the
        // connect never completes. Anything else (0, a crash code) fails.
        assert!(
            (10000..12000).contains(&code) || code == PROBE_TIMED_OUT,
            "connect to {target} must not complete, got exit {code:#x}"
        );
    }
}

#[test]
fn appcontainer_reaches_proxy_channel() {
    let s = session("pipe");
    let relay = PipeRelay::listen(&format!("citrate-wsb-{}", std::process::id()), &s.ac)
        .expect("pipe relay");
    let path = relay.path().to_string();
    let server = relay.serve_once();
    let started = Instant::now();
    let code = s.sandboxed(&os(&["pipe", &path]));
    println!(
        "MEASURE appcontainer named-pipe exit={code} in {:?}",
        started.elapsed()
    );
    if code != 0 {
        // Release the server thread before failing.
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path);
    }
    let got = server.join().expect("server thread");
    assert_eq!(
        code, 0,
        "the sandboxed probe reaches the relay and reads its reply"
    );
    assert_eq!(got.expect("relay read"), b"ping");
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
    let out = |tool: &str| s.worktree.join(format!("{tool}.txt"));
    let tools: [(&str, usize, Vec<String>); 3] = [
        (
            "node",
            1,
            os(&[
                "-e",
                "require('fs').writeFileSync(process.argv[1],'ok')",
                &p(&out("node")),
            ]),
        ),
        (
            "python",
            1,
            os(&[
                "-c",
                "import sys; open(sys.argv[1],'w').write('ok')",
                &p(&out("python")),
            ]),
        ),
        ("git", 2, os(&["init", "-q", &p(&s.worktree.join("repo"))])),
    ];
    // A scratch HOME inside the worktree, as the design gives every agent (Git reads its
    // global config from HOME and fails closed on a config it may not read).
    let home = s.worktree.join(".home");
    std::fs::create_dir(&home).expect("scratch home");
    let home_os = home.clone().into_os_string();
    let scratch_env: [(&OsStr, &OsStr); 2] = [
        (OsStr::new("HOME"), home_os.as_os_str()),
        (OsStr::new("XDG_CONFIG_HOME"), home_os.as_os_str()),
    ];
    for (tool, up, args) in tools {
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
        let control = run_unsandboxed(&exe, &refs(&args), &s.worktree, T).expect("control start");
        assert_eq!(control, 0, "control run of {tool}");
        let _ = std::fs::remove_file(out(tool));
        let _ = std::fs::remove_dir_all(s.worktree.join("repo"));
        let before = s.ac.run(&exe, &refs(&args), &s.worktree, T);
        let mut root = exe.clone();
        for _ in 0..up {
            root.pop();
        }
        let t = Instant::now();
        s.ac.grant(&root, Access::ReadExecute)
            .expect("grant tool folder");
        let grant_time = t.elapsed();
        let after = s.ac.run(&exe, &refs(&args), &s.worktree, T);
        let _ = std::fs::remove_dir_all(s.worktree.join("repo"));
        let after_home =
            s.ac.run_with_env(&exe, &refs(&args), &s.worktree, &scratch_env, T);
        println!(
            "MEASURE toolchain {tool} exe={} root={} no-grant={before:?} granted={after:?} granted+scratch-home={after_home:?} grant-time={grant_time:?}",
            exe.display(),
            root.display()
        );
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
