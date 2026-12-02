//! WP07 CH-12: the ACP selector must not change the prior HTTP process contract.
//! Baseline: parent of WP07b (#130), 3c56c437, routes non-worker arguments to
//! control_plane and serves open /health plus bearer-gated /status.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_citrate-agent-sidecar")
}

fn request(port: u16, route: &str, bearer: Option<&str>) -> std::io::Result<String> {
    let mut conn = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().expect("loopback"),
        Duration::from_millis(200),
    )?;
    conn.set_read_timeout(Some(Duration::from_secs(2)))?;
    let auth = bearer.map_or(String::new(), |b| format!("Authorization: Bearer {b}\r\n"));
    write!(
        conn,
        "GET {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{auth}\r\n"
    )?;
    let mut response = String::new();
    conn.read_to_string(&mut response)?;
    Ok(response)
}

fn http_process(args: &[&str]) {
    http_process_with_port_hook(args, |_| None);
}

#[test]
fn an_occupied_reserved_port_does_not_fail_the_http_contract() {
    let mut first = true;
    http_process_with_port_hook(&[], |listener| {
        if first {
            first = false;
            Some(listener)
        } else {
            None
        }
    });
    assert!(!first, "the collision was exercised");
}

fn http_process_with_port_hook(
    args: &[&str],
    mut on_reserved_port: impl FnMut(TcpListener) -> Option<TcpListener>,
) {
    let dir = tempfile::tempdir().expect("scratch");
    let bearer_file = dir.path().join("bearer");
    std::fs::write(&bearer_file, "test-only-http-bearer\n").expect("bearer");
    let capsules = dir.path().join("capsules");
    std::fs::create_dir(&capsules).expect("capsules");
    // The sidecar binds its own socket, so reserving an ephemeral port here and then dropping
    // it cannot be atomic. If another listener wins that handoff, retry with a fresh port. A
    // sidecar failure while the port is free is still a hard test failure.
    let mut attempts = 0;
    let (_child, port, health) = loop {
        attempts += 1;
        let listener = TcpListener::bind("127.0.0.1:0").expect("test port");
        let port = listener.local_addr().expect("local addr").port();
        let held_port = on_reserved_port(listener);

        let child = Command::new(binary())
            .args(args)
            .env_clear()
            .env("CITRATE_HERMES_ADDR", format!("127.0.0.1:{port}"))
            .env("CITRATE_HERMES_TOKEN_FILE", &bearer_file)
            .env("CITRATE_HERMES_CAPSULES", &capsules)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("launch sidecar");
        let mut child = Running(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        let health = loop {
            if let Some(status) = child.0.try_wait().expect("child state") {
                let port_taken =
                    held_port.is_some() || TcpListener::bind(("127.0.0.1", port)).is_err();
                if port_taken && attempts < 3 {
                    break None;
                }
                panic!("HTTP sidecar exited before bind: {status}");
            }
            if let Ok(response) = request(port, "/health", None) {
                break Some(response);
            }
            assert!(Instant::now() < deadline, "HTTP sidecar did not bind");
            thread::sleep(Duration::from_millis(50));
        };
        drop(held_port);
        if let Some(health) = health {
            break (child, port, health);
        }
    };
    assert!(health.starts_with("HTTP/1.1 200 "), "health status");
    assert!(
        health.contains("{\"status\":\"ok\"}"),
        "pre-WP07 health body"
    );
    let denied = request(port, "/status", None).expect("anonymous status");
    assert!(
        denied.starts_with("HTTP/1.1 401 "),
        "status must need bearer"
    );
    let status =
        request(port, "/status", Some("test-only-http-bearer")).expect("authorized status");
    assert!(status.starts_with("HTTP/1.1 200 "), "authorized status");
    let body = status.split_once("\r\n\r\n").expect("HTTP body").1;
    let json: serde_json::Value = serde_json::from_str(body).expect("status JSON");
    assert_eq!(json["running"], true);
    assert_eq!(json["skills"], 0);
}

#[test]
fn default_and_unrecognized_flags_keep_pre_acp_http_routes() {
    http_process(&[]);
    http_process(&["--acpx"]);
}

#[test]
fn exact_acp_flag_does_not_start_http_without_route() {
    let child = Command::new(binary())
        .arg("--acp")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch ACP sidecar");
    let mut child = Running(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.0.try_wait().expect("child state") {
            assert!(
                !status.success(),
                "ACP must refuse missing route before initialize"
            );
            let mut stderr = String::new();
            child
                .0
                .stderr
                .take()
                .expect("stderr pipe")
                .read_to_string(&mut stderr)
                .expect("stderr");
            assert!(
                stderr.contains("CITRATE_ROUTE_BASE_URL is required for --acp"),
                "the exact ACP selector must reach ACP route validation"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "ACP did not fail closed promptly"
        );
        thread::sleep(Duration::from_millis(50));
    }
}
