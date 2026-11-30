//! L2-WP10 (part b2a): the Linux channel from inside the agent's network namespace to the session
//! relay, tested without a namespace: the host-side bridge (a Unix socket that forwards to the
//! relay's loopback port) and the in-namespace forwarder (a loopback port that forwards to that
//! socket, then runs the agent program).
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use citrate_agent_egress::bridge::{forward_loopback_to_socket, UnixBridge, SOCKET_NAME};

/// A stand-in for the relay: echoes every byte back.
fn echo() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let a = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    a
}

fn round_trip<S: Read + Write>(s: &mut S, msg: &[u8]) -> Vec<u8> {
    s.write_all(msg).expect("send");
    let mut back = vec![0u8; msg.len()];
    s.read_exact(&mut back).expect("echo");
    back
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .expect("port")
        .port()
}

#[test]
fn unix_bridge_carries_bytes_to_the_relay_both_ways() {
    let dir = tempfile::tempdir().expect("tmp");
    let b = UnixBridge::start(&dir.path().join("egress"), echo()).expect("bridge");
    let mut s = UnixStream::connect(b.socket_path()).expect("connect");
    assert_eq!(round_trip(&mut s, b"CONNECT x:443"), b"CONNECT x:443");
    assert_eq!(
        b.socket_path().file_name().and_then(|n| n.to_str()),
        Some(SOCKET_NAME)
    );
}

#[test]
fn the_bridge_folder_is_new_and_owner_only() {
    let dir = tempfile::tempdir().expect("tmp");
    let at = dir.path().join("egress");
    let b = UnixBridge::start(&at, echo()).expect("bridge");
    let mode = std::fs::metadata(&at).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "{mode:o}");
    // An existing folder (someone else's, or a stale one) is refused, never reused.
    drop(b);
    let again = tempfile::tempdir().expect("tmp");
    let pre = again.path().join("egress");
    std::fs::create_dir(&pre).expect("mkdir");
    assert!(UnixBridge::start(&pre, echo()).is_err());
}

#[test]
fn a_stopped_bridge_removes_its_socket() {
    let dir = tempfile::tempdir().expect("tmp");
    let b = UnixBridge::start(&dir.path().join("egress"), echo()).expect("bridge");
    let sock = b.socket_path().to_path_buf();
    drop(b);
    let end = Instant::now() + Duration::from_secs(2);
    while sock.exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!sock.exists());
    assert!(UnixStream::connect(&sock).is_err());
}

#[test]
fn relay_down_means_the_bridge_closes_the_connection() {
    let dir = tempfile::tempdir().expect("tmp");
    let dead: SocketAddr = (Ipv4Addr::LOCALHOST, free_port()).into();
    let b = UnixBridge::start(&dir.path().join("egress"), dead).expect("bridge");
    let mut s = UnixStream::connect(b.socket_path()).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let _ = s.write_all(b"CONNECT x:443\r\n\r\n");
    let mut buf = [0u8; 16];
    assert_eq!(s.read(&mut buf).unwrap_or(0), 0, "closed, nothing relayed");
}

#[test]
fn loopback_forwarder_reaches_the_relay_through_the_socket_only() {
    let dir = tempfile::tempdir().expect("tmp");
    let b = UnixBridge::start(&dir.path().join("egress"), echo()).expect("bridge");
    let port = free_port();
    let sock = b.socket_path().to_path_buf();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("bind");
    std::thread::spawn(move || forward_loopback_to_socket(listener, &sock));
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    let msg: Vec<u8> = (0u8..=255).cycle().take(10_000).collect();
    assert_eq!(round_trip(&mut s, &msg), msg);
    s.shutdown(Shutdown::Both).ok();
}

fn forward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_citrate-egress-forward")
}

#[test]
fn forward_bin_runs_the_program_with_the_port_open_and_returns_its_status() {
    let dir = tempfile::tempdir().expect("tmp");
    let b = UnixBridge::start(&dir.path().join("egress"), echo()).expect("bridge");
    let port = free_port();
    // The program talks to the relay through the forwarder's port, then exits 7.
    let script = format!(
        "exec 3<>/dev/tcp/127.0.0.1/{port} && printf ping >&3 && head -c 4 <&3 | grep -q ping && exit 7"
    );
    let st = Command::new(forward_bin())
        .args(["--port", &port.to_string(), "--socket"])
        .arg(b.socket_path())
        .args(["--", "/bin/bash", "-c", &script])
        .status()
        .expect("run");
    assert_eq!(st.code(), Some(7));
}

#[test]
fn forward_bin_refuses_bad_arguments_without_running_anything() {
    let marker = tempfile::tempdir().expect("tmp");
    let touched = marker.path().join("ran");
    let prog = format!("touch {}", touched.display());
    for args in [
        vec![
            "--port",
            "0",
            "--socket",
            "/nonexistent/s",
            "--",
            "/bin/sh",
            "-c",
            &prog,
        ],
        vec![
            "--port", "x", "--socket", "/tmp/s", "--", "/bin/sh", "-c", &prog,
        ],
        vec!["--socket", "/tmp/s", "--", "/bin/sh", "-c", &prog],
        vec!["--port", "8080", "--socket", "/tmp/s", "/bin/sh"],
        vec![
            "--port", "8080", "--socket", "relative", "--", "/bin/sh", "-c", &prog,
        ],
    ] {
        let st = Command::new(forward_bin())
            .args(&args)
            .status()
            .expect("run");
        assert_eq!(st.code(), Some(125), "{args:?}");
    }
    assert!(!Path::new(&touched).exists(), "the program never ran");
}
