//! L2-WP11b (part 2a), live on Windows: the named-pipe bridge into the AppContainer agent sandbox.
//! A program inside the session's container reaches the relay through the pipe; a program in
//! another session's container cannot open it; and nothing inside a container can put up a server
//! instance under the bridge's name.
//!
//! The probe is this test binary relaunched inside the sandbox with one operation in
//! `CITRATE_WSB_OP`; it reports through its exit code (0 success, else the raw Win32 error).
//! Skipped where the backend is unavailable, unless `CITRATE_REQUIRE_APPCONTAINER=1`.
#![cfg(windows)]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;

use citrate_agent_egress::pipe_bridge::{Overlapped, PipeBridge};
use citrate_agent_shell::agent_sandbox::AgentSandboxSpec;
use citrate_agent_shell::agent_sandbox_windows::{self as wsb, WindowsLimits};

const OP: &str = "CITRATE_WSB_OP";
const ACCESS_DENIED: i32 = 5;

#[test]
fn wsb_probe_entry() {
    let Ok(op) = std::env::var(OP) else { return };
    std::process::exit(probe(&op));
}

fn code(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(99)
}

fn probe(op: &str) -> i32 {
    let parts: Vec<&str> = op.split('|').collect();
    match parts.as_slice() {
        ["pipe", path] => {
            let p = match Overlapped::open(path) {
                Ok(p) => p,
                Err(e) => return code(e),
            };
            if let Err(e) = p.write_all(b"ping") {
                return code(e);
            }
            let mut b = [0u8; 4];
            let mut got = 0;
            while got < 4 {
                match p.read(&mut b[got..]) {
                    Ok(0) => return 97,
                    Ok(n) => got += n,
                    Err(e) => return code(e),
                }
            }
            if &b == b"pong" {
                0
            } else {
                96
            }
        }
        // Reads until the end: 0 when the bridge passes the relay's `bye` and then its close.
        ["pipe-eof", path] => {
            let p = match Overlapped::open(path) {
                Ok(p) => p,
                Err(e) => return code(e),
            };
            let mut got = Vec::new();
            let mut b = [0u8; 64];
            loop {
                match p.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&b[..n]),
                    Err(e) => return code(e),
                }
            }
            if got == b"bye" {
                0
            } else {
                94
            }
        }
        ["pipe-serve", path] => {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
            use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};
            let w: Vec<u16> = std::ffi::OsStr::new(path)
                .encode_wide()
                .chain([0])
                .collect();
            // SAFETY: `w` is NUL-terminated; default security; the handle is closed below.
            let h = unsafe {
                CreateNamedPipeW(
                    w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE,
                    255,
                    64,
                    64,
                    0,
                    std::ptr::null(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return code(std::io::Error::last_os_error());
            }
            // SAFETY: `h` is a valid handle owned here.
            unsafe { CloseHandle(h) };
            0
        }
        _ => 95,
    }
}

fn available() -> bool {
    match wsb::detect() {
        Ok(()) => true,
        Err(why) => {
            assert!(
                std::env::var("CITRATE_REQUIRE_APPCONTAINER").as_deref() != Ok("1"),
                "CITRATE_REQUIRE_APPCONTAINER=1 but the backend is unavailable: {why}"
            );
            eprintln!("skipping: {why}");
            false
        }
    }
}

/// A stand-in relay that answers `pong` to `ping`.
fn relay() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let a = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut b = [0u8; 4];
                if s.read_exact(&mut b).is_ok() && &b == b"ping" {
                    let _ = s.write_all(b"pong");
                }
            });
        }
    });
    a
}

struct Session {
    _dir: tempfile::TempDir,
    spec: AgentSandboxSpec,
}

fn session() -> Session {
    let dir = tempfile::tempdir().expect("tmp");
    let base = dir.path().canonicalize().expect("canonical");
    for d in ["wt", "home", "bin"] {
        std::fs::create_dir(base.join(d)).expect("mkdir");
    }
    std::fs::copy(
        std::env::current_exe().expect("exe"),
        base.join("bin\\probe.exe"),
    )
    .expect("copy probe");
    let spec = AgentSandboxSpec {
        worktree: base.join("wt"),
        git: None,
        scratch_home: base.join("home"),
        state_dirs: vec![],
        read_roots: vec![base.join("bin")],
        deny_roots: vec![],
        cwd: base.join("wt"),
        egress_port: None,
        egress_bridge: None,
    };
    Session { _dir: dir, spec }
}

fn probe_exe(spec: &AgentSandboxSpec) -> PathBuf {
    spec.read_roots[0].join("probe.exe")
}

fn run_in(c: wsb::Container, spec: &AgentSandboxSpec, op: &str) -> i32 {
    let args: Vec<String> = [
        "wsb_probe_entry",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let env: Vec<(OsString, OsString)> = vec![(OP.into(), op.into())];
    let agent = wsb::spawn_agent_in(
        c,
        spec,
        &probe_exe(spec),
        &args,
        &env,
        &WindowsLimits::default(),
    )
    .unwrap_or_else(|e| panic!("spawn for {op:?}: {e}"));
    let out = agent
        .wait_with_output(Duration::from_secs(90))
        .expect("wait");
    let c = out.code.expect("the probe finished in time") as i32;
    eprintln!("op {op:?} -> {c}");
    c
}

fn leaf(tag: &str) -> String {
    format!("citrate-egress-test-{}-{tag}", std::process::id())
}

#[test]
fn the_sessions_container_reaches_the_relay_through_the_pipe() {
    if !available() {
        return;
    }
    let s = session();
    let c = wsb::session_container("pipe-a").expect("container");
    let bridge =
        PipeBridge::start(&leaf("a"), &c.sid_string().expect("sid"), relay()).expect("bridge");
    assert_eq!(run_in(c, &s.spec, &format!("pipe|{}", bridge.path())), 0);
    assert!(bridge.is_running(), "still accepting after a connection");
}

/// A stand-in relay that says `bye` and closes at once.
fn closing_relay() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let a = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.write_all(b"bye");
        }
    });
    a
}

#[test]
fn the_relay_closing_ends_the_agents_connection() {
    if !available() {
        return;
    }
    let s = session();
    let c = wsb::session_container("pipe-eof").expect("container");
    let bridge = PipeBridge::start(&leaf("e"), &c.sid_string().expect("sid"), closing_relay())
        .expect("bridge");
    // A bridge that kept the pipe open would leave the probe waiting until the 90 s bound.
    assert_eq!(
        run_in(c, &s.spec, &format!("pipe-eof|{}", bridge.path())),
        0
    );
}

/// Review B1: every instance in use is a passing state, not the end of the bridge.
#[test]
fn the_bridge_survives_every_instance_being_in_use() {
    if !available() {
        return;
    }
    let c = wsb::session_container("pipe-cap").expect("container");
    let bridge =
        PipeBridge::start(&leaf("f"), &c.sid_string().expect("sid"), relay()).expect("bridge");
    // This process owns the pipe, so it may open it too: take every instance.
    let max = citrate_agent_egress::MAX_RELAYS;
    let mut held = Vec::new();
    let t0 = std::time::Instant::now();
    while held.len() < max {
        match Overlapped::open(bridge.path()) {
            Ok(p) => held.push(p),
            Err(_) if t0.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => panic!("only {} of {max} instances opened: {e}", held.len()),
        }
    }
    let busy = Overlapped::open(bridge.path());
    assert!(busy.is_err(), "the cap holds");
    assert!(bridge.is_running(), "a full bridge is still running");
    drop(held);
    // A new connection reaches the relay once instances are free again.
    let p = Overlapped::open_waiting(bridge.path(), Duration::from_secs(30)).expect("open");
    p.write_all(b"ping").expect("ping");
    let mut b = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        let n = p.read(&mut b[got..]).expect("read");
        assert_ne!(n, 0, "the relay answered");
        got += n;
    }
    assert_eq!(&b, b"pong");
    assert!(bridge.is_running());
}

#[test]
fn another_sessions_container_cannot_open_the_pipe() {
    if !available() {
        return;
    }
    let s = session();
    let mine = wsb::session_container("pipe-mine").expect("container");
    let other = wsb::session_container("pipe-other").expect("container");
    let bridge =
        PipeBridge::start(&leaf("b"), &mine.sid_string().expect("sid"), relay()).expect("bridge");
    assert_eq!(
        run_in(other, &s.spec, &format!("pipe|{}", bridge.path())),
        ACCESS_DENIED
    );
    // Control: the session's own container gets through.
    assert_eq!(run_in(mine, &s.spec, &format!("pipe|{}", bridge.path())), 0);
}

#[test]
fn the_agent_cannot_put_up_an_instance_of_the_bridge_pipe() {
    if !available() {
        return;
    }
    let s = session();
    let c = wsb::session_container("pipe-squat").expect("container");
    let bridge =
        PipeBridge::start(&leaf("c"), &c.sid_string().expect("sid"), relay()).expect("bridge");
    assert_eq!(
        run_in(c, &s.spec, &format!("pipe-serve|{}", bridge.path())),
        ACCESS_DENIED
    );
}

#[test]
fn a_pipe_name_already_taken_is_refused() {
    if !available() {
        return;
    }
    let c = wsb::session_container("pipe-twice").expect("container");
    let sid = c.sid_string().expect("sid");
    let _first = PipeBridge::start(&leaf("d"), &sid, relay()).expect("bridge");
    assert!(PipeBridge::start(&leaf("d"), &sid, relay()).is_err());
}

#[test]
fn bad_names_and_sids_are_refused() {
    let relay: SocketAddr = (Ipv4Addr::LOCALHOST, 9).into();
    for (leaf, sid) in [
        ("ok", "S-1-5-21-1"),
        ("ok", "S-1-15-2-1)(A;;GA;;;WD"),
        ("a\\b", "S-1-15-2-1-2-3-4-5-6-7"),
        ("", "S-1-15-2-1-2-3-4-5-6-7"),
        ("ok", "S-1-15-2-1"),
        ("ok", "S-1-15-2-2"),
        ("ok", "S-1-15-2-1-2-3-4-5-6-x"),
    ] {
        assert!(PipeBridge::start(leaf, sid, relay).is_err(), "{leaf} {sid}");
    }
}
