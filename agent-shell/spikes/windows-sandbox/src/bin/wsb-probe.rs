//! The probe the WP11a spike runs inside each sandbox candidate. It performs exactly one
//! operation and reports the outcome only through its exit code, because the sandboxed child
//! gets no inherited handles (no stdout to read):
//!
//! - `0`: the operation succeeded;
//! - the raw Win32 or Winsock error code when the OS refused it (for example `5`,
//!   `ERROR_ACCESS_DENIED`, or `10013`, `WSAEACCES`);
//! - [`TIMED_OUT`] when a connect got no answer within its timeout (no OS code: the
//!   packets were dropped, not refused);
//! - [`NO_OS_CODE`] when it failed without an OS error code otherwise (an unexpected pipe
//!   reply);
//! - [`USAGE`] for a malformed command line;
//! - [`ABSENT`] when `env` finds no such variable.
//!
//! Operations: `write <file>`, `read <file>`, `connect <ip:port>` (5 s timeout),
//! `pipe <\\.\pipe\name>` (send `ping`, expect `pong`), `env <NAME>` (is the variable set in
//! the probe's environment), and `exec <log> <program> [args]`
//! (run a program as the probe's own child, so with the same token, write its stdout and
//! stderr to `<log>`, and exit with its exit code; if capturing fails, write why to `<log>`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const NO_OS_CODE: u32 = 0xE000_0001;
const USAGE: u32 = 0xE000_0002;
const TIMED_OUT: u32 = 0xE000_0003;
const ABSENT: u32 = 0xE000_0004;

fn code(e: &std::io::Error) -> u32 {
    match e.raw_os_error() {
        Some(c) if c != 0 => c as u32,
        _ if e.kind() == std::io::ErrorKind::TimedOut => TIMED_OUT,
        _ => NO_OS_CODE,
    }
}

fn run(args: &[String]) -> u32 {
    match args {
        [op, target] if op == "write" => match std::fs::write(target, b"probe") {
            Ok(()) => 0,
            Err(e) => code(&e),
        },
        [op, target] if op == "read" => match std::fs::read(target) {
            Ok(_) => 0,
            Err(e) => code(&e),
        },
        [op, name] if op == "env" => match std::env::var_os(name) {
            Some(_) => 0,
            None => ABSENT,
        },
        [op, target] if op == "connect" => {
            let Ok(addr) = target.parse::<SocketAddr>() else {
                return USAGE;
            };
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(_) => 0,
                Err(e) => code(&e),
            }
        }
        [op, target] if op == "pipe" => {
            let mut pipe = match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(target)
            {
                Ok(p) => p,
                Err(e) => return code(&e),
            };
            if let Err(e) = pipe.write_all(b"ping") {
                return code(&e);
            }
            let mut reply = [0u8; 4];
            match pipe.read_exact(&mut reply) {
                Ok(()) if &reply == b"pong" => 0,
                Ok(()) => NO_OS_CODE,
                Err(e) => code(&e),
            }
        }
        [op, log, program, rest @ ..] if op == "exec" => {
            match std::process::Command::new(program).args(rest).output() {
                Ok(out) => {
                    let mut text = out.stdout;
                    text.extend_from_slice(&out.stderr);
                    if let Err(e) = std::fs::write(log, text) {
                        return code(&e);
                    }
                    out.status.code().map_or(NO_OS_CODE, |c| c as u32)
                }
                Err(e) => {
                    // Record why, then try again with no stdio pipes to tell a pipe failure
                    // from a spawn failure.
                    let retry = std::process::Command::new(program)
                        .args(rest)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                    let note = format!("output() failed: {e} ({e:?}); without pipes: {retry:?}");
                    let _ = std::fs::write(log, note);
                    code(&e)
                }
            }
        }
        _ => USAGE,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args) as i32);
}
