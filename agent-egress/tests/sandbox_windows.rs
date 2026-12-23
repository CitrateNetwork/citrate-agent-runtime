//! L2-WP11b (part 2b), live on Windows: an agent in the AppContainer sandbox reaches the session
//! relay through the in-container forwarder and the named-pipe bridge, and reaches nothing else.
//! The relay is the same `EgressProxy` and compiled allowlist the macOS and Linux sandboxes use.
//!
//! The probe is this test binary relaunched inside the sandbox (under the forwarder) with one
//! operation in `CITRATE_WSB_OP`; it reports through its exit code.
//! Skipped where the backend is unavailable, unless `CITRATE_REQUIRE_APPCONTAINER=1`.
#![cfg(windows)]

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use citrate_agent_egress::pipe_bridge::PipeBridge;
use citrate_agent_egress::{
    ConnectRecord, Connector, EgressConfig, EgressProxy, RecordSink, Resolver,
};
use citrate_agent_shell::agent_sandbox::{AgentSandboxSpec, EgressBridge};
use citrate_agent_shell::agent_sandbox_windows::{self as wsb, WindowsLimits};

const OP: &str = "CITRATE_WSB_OP";
const WSAEACCES: i32 = 10013;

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

/// `CONNECT <target>` to the forwarder on 127.0.0.1:<port>: 0 for a 200 whose tunnel echoes
/// `ping`, the status code otherwise (403, 407, ...), or a raw error.
fn connect_proxy(port: &str, target: &str, auth: &str) -> i32 {
    let Ok(port) = port.parse::<u16>() else {
        return 98;
    };
    let mut s = match TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_secs(5),
    ) {
        Ok(s) => s,
        Err(e) => return code(e),
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    let auth = if auth.is_empty() {
        String::new()
    } else {
        format!("Proxy-Authorization: Basic {auth}\r\n")
    };
    if let Err(e) = write!(
        s,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n"
    ) {
        return code(e);
    }
    let mut r = BufReader::new(s.try_clone().expect("clone"));
    let mut status = String::new();
    if r.read_line(&mut status).is_err() {
        return 97;
    }
    let num: i32 = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(96);
    if num != 200 {
        return num;
    }
    let mut l = String::new();
    while r.read_line(&mut l).is_ok() && l != "\r\n" && !l.is_empty() {
        l.clear();
    }
    if s.write_all(b"ping").is_err() {
        return 95;
    }
    let mut b = [0u8; 4];
    if r.read_exact(&mut b).is_err() {
        return 94;
    }
    if &b == b"ping" {
        0
    } else {
        93
    }
}

fn probe(op: &str) -> i32 {
    let parts: Vec<&str> = op.split('|').collect();
    match parts.as_slice() {
        ["connect-proxy", port, target, auth] => connect_proxy(port, target, auth),
        ["connect", addr] => match addr.parse() {
            Ok(a) => TcpStream::connect_timeout(&a, Duration::from_secs(5))
                .map(|_| 0)
                .unwrap_or_else(code),
            Err(_) => 98,
        },
        _ => 92,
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

struct OneName;
impl Resolver for OneName {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        match host {
            "registry.npmjs.org" => Ok(vec!["104.16.1.34".parse().expect("ip")]),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such host",
            )),
        }
    }
}

/// Dials a local echo server whatever address the relay checked.
struct ToEcho(SocketAddr);
impl Connector for ToEcho {
    fn connect(&self, _addr: SocketAddr, _t: Duration) -> std::io::Result<TcpStream> {
        TcpStream::connect(self.0)
    }
}

#[derive(Default)]
struct Kept(Mutex<Vec<ConnectRecord>>);
impl RecordSink for Kept {
    fn record(&self, r: ConnectRecord) {
        self.0.lock().expect("lock").push(r);
    }
}

fn echo_server() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let a = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut b = [0u8; 1024];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || s.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    a
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().expect("canonical")
}

/// The agent, inside its AppContainer, speaks CONNECT to the forwarder's loopback port; the bytes
/// go through the session's pipe to the real relay, which checks the token and the list.
#[test]
fn the_agent_reaches_a_listed_host_only_through_the_real_relay() {
    if !available() {
        return;
    }
    let kept = Arc::new(Kept::default());
    let mut cfg = EgressConfig::new("live-win-1", kept.clone());
    cfg.resolver = Arc::new(OneName);
    cfg.connector = Arc::new(ToEcho(echo_server()));
    let proxy = EgressProxy::start(cfg).expect("relay");
    let creds = proxy
        .proxy_url()
        .strip_prefix("http://")
        .and_then(|r| r.split_once('@'))
        .map(|(u, _)| u.to_string())
        .expect("credentials");
    let basic = base64::engine::general_purpose::STANDARD.encode(creds);

    let dir = tempfile::tempdir().expect("tmp");
    let base = canon(dir.path());
    for d in ["wt", "home", "bin"] {
        std::fs::create_dir(base.join(d)).expect("mkdir");
    }
    std::fs::copy(
        std::env::current_exe().expect("exe"),
        base.join("bin\\probe.exe"),
    )
    .expect("copy probe");
    std::fs::copy(
        env!("CARGO_BIN_EXE_citrate-egress-forward"),
        base.join("bin\\forward.exe"),
    )
    .expect("copy forwarder");
    // A host loopback listener the agent must not reach.
    let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    other.set_nonblocking(true).expect("nonblocking");
    // Each probe is one session: its own container, its own pipe for that container's SID, and
    // the forwarder on its own port, all in front of the one relay.
    let run = |n: u16, op: &str| -> i32 {
        let c = wsb::session_container("egress-live").expect("container");
        let leaf = format!("citrate-egress-live-{}-{n}", std::process::id());
        let bridge =
            PipeBridge::start(&leaf, &c.sid_string().expect("sid"), proxy.addr()).expect("bridge");
        let port = 47821 + n;
        let spec = AgentSandboxSpec {
            worktree: base.join("wt"),
            git: None,
            scratch_home: base.join("home"),
            state_dirs: vec![],
            read_roots: vec![base.join("bin")],
            deny_roots: vec![],
            cwd: base.join("wt"),
            egress_port: Some(port),
            egress_bridge: Some(EgressBridge {
                socket: PathBuf::from(bridge.path()),
                forwarder: base.join("bin\\forward.exe"),
            }),
        };
        let op = op.replace("{port}", &port.to_string());
        let args: Vec<String> = [
            "wsb_probe_entry",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let env: Vec<(OsString, OsString)> = vec![(OP.into(), op.clone().into())];
        let agent = wsb::spawn_agent_in(
            c,
            &spec,
            &base.join("bin\\probe.exe"),
            &args,
            &env,
            &WindowsLimits::default(),
        )
        .unwrap_or_else(|e| panic!("spawn for {:?}: {e}", op.replace(&basic, "<session token>")));
        let out = agent
            .wait_with_output(Duration::from_secs(90))
            .expect("wait");
        let got = out.code.expect("the probe finished in time") as i32;
        // The session's proxy credentials never go into the log.
        let shown = op.replace(&basic, "<session token>");
        eprintln!(
            "op {shown:?} -> {got}; stderr: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        got
    };
    assert_eq!(
        run(
            0,
            &format!("connect-proxy|{{port}}|registry.npmjs.org:443|{basic}")
        ),
        0,
        "a listed host is reached through the relay, bytes untouched"
    );
    assert_eq!(
        run(
            1,
            &format!("connect-proxy|{{port}}|exfil.example.com:443|{basic}")
        ),
        403
    );
    assert_eq!(run(2, "connect-proxy|{port}|registry.npmjs.org:443|"), 407);
    assert_eq!(run(3, "connect|1.1.1.1:443"), WSAEACCES, "no direct route");
    let got = run(4, &format!("connect|{}", other.local_addr().expect("addr")));
    assert_ne!(got, 0, "the host's other loopback ports stay out of reach");
    assert!(other.accept().is_err(), "nothing reached the host listener");
    let recs = kept.0.lock().expect("lock").clone();
    assert!(recs.iter().all(|r| r.session == "live-win-1"), "{recs:?}");
    assert!(recs.len() >= 3, "{recs:?}");
}
