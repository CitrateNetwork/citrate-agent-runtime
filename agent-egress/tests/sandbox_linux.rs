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
