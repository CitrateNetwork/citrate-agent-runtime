//! Every HTTP client in this workspace selects reqwest's rustls backend.
//!
//! citrate-wallet-core (citrate-chain) turns on reqwest's default features, so in the sidecar, CLI
//! and cron builds reqwest also compiles native-tls, and a plain `Client::builder()` or
//! `Client::new()` picks it: the host OpenSSL (Security framework on macOS, OpenSSL 3.0 on Ubuntu
//! 22.04/24.04), with no post-quantum group and TLS 1.2 still on. `.use_rustls_tls()` puts the
//! client on rustls, which takes the provider `citrate_agent_pq_tls::install` set.
//! agent-browser is exempt: it only talks to the local Chromium DevTools endpoint over http.
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if !matches!(name, "target" | "tests" | ".git" | "agent-browser" | "agent-pq-tls") {
                rust_files(&p, out);
            }
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

#[test]
fn every_http_client_selects_the_rustls_backend() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    let mut bad = Vec::new();
    for f in &files {
        let src = std::fs::read_to_string(f).expect("read");
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let builder = code.contains("Client::builder()")
                && code.contains("reqwest::")
                && !lines[i..(i + 3).min(lines.len())]
                    .iter()
                    .any(|l| l.contains(".use_rustls_tls()"));
            let plain = code.contains("reqwest::Client::new()")
                || code.contains("reqwest::blocking::Client::new()")
                || code.contains("reqwest::get(")
                || code.contains("reqwest::blocking::get(");
            if builder || plain {
                bad.push(format!("{}:{}: {}", f.display(), i + 1, code));
            }
        }
    }
    assert!(files.len() > 50, "scan found too few files: {}", files.len());
    assert!(
        bad.is_empty(),
        "HTTP clients that do not select the rustls backend:\n{}",
        bad.join("\n")
    );
}
