//! L2-WP10 (part b2b), live on Linux: an agent under bubblewrap reaches the session relay through
//! the Unix-socket bridge and the in-namespace forwarder, and reaches nothing else.
//!
//! Skipped where bwrap cannot create a sandbox (or as root, where the agent sandbox refuses to
//! start) unless `CITRATE_REQUIRE_BWRAP=1`, which the Linux sandbox CI job sets.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};

use citrate_agent_egress::bridge::UnixBridge;
use citrate_agent_shell::agent_sandbox::{agent_command, AgentSandboxSpec, EgressBridge};
use citrate_agent_shell::sandbox::Backend;

fn backend() -> Option<Backend> {
    let required = std::env::var("CITRATE_REQUIRE_BWRAP").as_deref() == Ok("1");
    // The effective uid, read from /proc.
    let root = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .map(|l| l.split_whitespace().nth(2) == Some("0"))
        })
        .unwrap_or(false);
    if root {
        assert!(
            !required,
            "CITRATE_REQUIRE_BWRAP=1 but the test runs as root"
        );
        eprintln!("skipping: runs as root, where the agent sandbox refuses");
        return None;
    }
    match citrate_agent_shell::sandbox::detect() {
        Ok(b @ Backend::Bwrap { .. }) => Some(b),
        Ok(_) => None,
        Err(why) => {
            assert!(
                !required,
                "CITRATE_REQUIRE_BWRAP=1 but bwrap is unusable: {why}"
            );
            eprintln!("skipping: {why}");
            None
        }
    }
}

/// A stand-in relay that answers `pong` to `ping`.
fn relay() -> std::net::SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let a = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut b = [0u8; 4];
            if s.read_exact(&mut b).is_ok() && &b == b"ping" {
                let _ = s.write_all(b"pong");
            }
        }
    });
    a
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().expect("canonical")
}

#[test]
fn sandbox_cannot_reach_any_other_port() {
    let Some(b) = backend() else { return };
    let dir = tempfile::tempdir().expect("tmp");
    let base = canon(dir.path());
    for d in ["wt", "home"] {
        std::fs::create_dir(base.join(d)).expect("mkdir");
    }
    let bridge = UnixBridge::start(&base.join("egress"), relay()).expect("bridge");
    // A host loopback listener the agent must not reach (it is in another namespace anyway).
    let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    other.set_nonblocking(true).expect("nonblocking");
    let op = other.local_addr().expect("addr").port();
    let port = 47811;
    let spec = AgentSandboxSpec {
        worktree: base.join("wt"),
        git: None,
        scratch_home: base.join("home"),
        state_dirs: vec![],
        read_roots: vec![],
        deny_roots: vec![],
        cwd: base.join("wt"),
        egress_port: Some(port),
        egress_bridge: Some(EgressBridge {
            socket: canon(bridge.socket_path()),
            forwarder: canon(Path::new(env!("CARGO_BIN_EXE_citrate-egress-forward"))),
        }),
    };
    let run = |script: &str| -> (bool, String) {
        let mut c = agent_command(
            &b,
            &spec,
            Path::new("/bin/bash"),
            &["-c".into(), script.into()],
        )
        .expect("agent command");
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(spec.base_env());
        let out = c.output().expect("spawn");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let (ok, out) = run(&format!(
        "exec 3<>/dev/tcp/127.0.0.1/{port} && printf ping >&3 && head -c 4 <&3"
    ));
    assert!(
        ok && out == "pong",
        "the relay is reachable through the bridge: {out:?}"
    );
    for target in [format!("127.0.0.1/{op}"), "1.1.1.1/443".to_string()] {
        let (ok, _) = run(&format!("timeout 5 bash -c 'exec 3<>/dev/tcp/{target}'"));
        assert!(!ok, "refused: {target}");
    }
    assert!(other.accept().is_err(), "nothing reached the host listener");
}

// ---------------------------------------------------------------- the whole chain, live

struct OneName;
impl citrate_agent_egress::Resolver for OneName {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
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
struct ToEcho(std::net::SocketAddr);
impl citrate_agent_egress::Connector for ToEcho {
    fn connect(
        &self,
        _addr: std::net::SocketAddr,
        _t: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        std::net::TcpStream::connect(self.0)
    }
}

#[derive(Default)]
struct Kept(std::sync::Mutex<Vec<citrate_agent_egress::ConnectRecord>>);
impl citrate_agent_egress::RecordSink for Kept {
    fn record(&self, r: citrate_agent_egress::ConnectRecord) {
        self.0.lock().expect("lock").push(r);
    }
}

fn echo_server() -> std::net::SocketAddr {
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

/// The agent, under bubblewrap, speaks CONNECT to the forwarder's port; the bytes go through the
/// bridge socket to the real relay, which checks the session token and the list, then tunnels.
#[test]
fn the_agent_reaches_a_listed_host_only_through_the_real_relay() {
    use base64::Engine as _;
    let Some(b) = backend() else { return };
    let kept = std::sync::Arc::new(Kept::default());
    let mut cfg = citrate_agent_egress::EgressConfig::new("live-1", kept.clone());
    cfg.resolver = std::sync::Arc::new(OneName);
    cfg.connector = std::sync::Arc::new(ToEcho(echo_server()));
    let proxy = citrate_agent_egress::EgressProxy::start(cfg).expect("relay");
    let url = proxy.proxy_url();
    let creds = url
        .strip_prefix("http://")
        .and_then(|r| r.split_once('@'))
        .map(|(u, _)| u.to_string())
        .expect("credentials");
    let basic = base64::engine::general_purpose::STANDARD.encode(creds);

    let dir = tempfile::tempdir().expect("tmp");
    let base = canon(dir.path());
    for d in ["wt", "home"] {
        std::fs::create_dir(base.join(d)).expect("mkdir");
    }
    let bridge = UnixBridge::start(&base.join("egress"), proxy.addr()).expect("bridge");
    let port = 47812;
    let spec = AgentSandboxSpec {
        worktree: base.join("wt"),
        git: None,
        scratch_home: base.join("home"),
        state_dirs: vec![],
        read_roots: vec![],
        deny_roots: vec![],
        cwd: base.join("wt"),
        egress_port: Some(port),
        egress_bridge: Some(EgressBridge {
            socket: canon(bridge.socket_path()),
            forwarder: canon(Path::new(env!("CARGO_BIN_EXE_citrate-egress-forward"))),
        }),
    };
    let ask = |target: &str, auth: &str| -> String {
        let script = format!(
            "exec 3<>/dev/tcp/127.0.0.1/{port} || exit 9; \
             printf 'CONNECT {target} HTTP/1.1\\r\\n{auth}\\r\\n' >&3; \
             IFS= read -r status <&3; printf '%s|' \"$status\"; \
             case \"$status\" in *' 200 '*) read -r _ <&3; printf ping >&3; head -c 4 <&3;; esac"
        );
        let mut c = agent_command(&b, &spec, Path::new("/bin/bash"), &["-c".into(), script])
            .expect("agent command");
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(spec.base_env());
        String::from_utf8_lossy(&c.output().expect("spawn").stdout).into_owned()
    };
    let auth = format!("Proxy-Authorization: Basic {basic}\\r\\n");
    let ok = ask("registry.npmjs.org:443", &auth);
    assert!(ok.contains(" 200 ") && ok.ends_with("|ping"), "{ok:?}");
    assert!(ask("exfil.example.com:443", &auth).contains(" 403 "));
    assert!(ask("registry.npmjs.org:443", "").contains(" 407 "));
    let recs = kept.0.lock().expect("lock").clone();
    assert!(recs.iter().all(|r| r.session == "live-1"), "{recs:?}");
}
