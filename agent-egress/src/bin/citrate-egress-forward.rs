//! `citrate-egress-forward --port <p> --socket <abs path> -- <program> [args...]` (Unix), or
//! `--pipe \\.\pipe\<name>` instead of `--socket` (Windows).
//!
//! Runs inside the Linux agent sandbox (L2-WP10 part b2a, see `citrate_agent_egress::bridge`):
//! listens on 127.0.0.1:<p>, forwards every connection to the bridge socket bound into the
//! sandbox, and runs the agent program as its child, exiting with the child's status. Bad
//! arguments, or a port it cannot listen on, exit 125 before the program starts.

#[cfg(unix)]
fn main() {
    use std::net::{Ipv4Addr, TcpListener};
    use std::path::PathBuf;

    let fail = |why: &str| -> ! {
        eprintln!("citrate-egress-forward: {why}");
        std::process::exit(125)
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(sep) = args.iter().position(|a| a == "--") else {
        fail("usage: --port <p> --socket <path> -- <program> [args...]")
    };
    let (opts, rest) = (&args[..sep], &args[sep + 1..]);
    let (mut port, mut socket) = (None, None);
    let mut it = opts.iter();
    while let Some(k) = it.next() {
        match (k.as_str(), it.next()) {
            ("--port", Some(v)) => port = v.parse::<u16>().ok().filter(|p| *p != 0),
            ("--socket", Some(v)) => socket = Some(PathBuf::from(v)).filter(|p| p.is_absolute()),
            _ => fail("unknown or incomplete option"),
        }
    }
    let (Some(port), Some(socket), Some(program)) = (port, socket, rest.first()) else {
        fail("a non-zero --port, an absolute --socket and a program are required")
    };
    let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) else {
        fail("cannot listen on the egress port")
    };
    std::thread::spawn(move || {
        citrate_agent_egress::bridge::forward_loopback_to_socket(listener, &socket)
    });
    let status = match std::process::Command::new(program)
        .args(&rest[1..])
        .status()
    {
        Ok(s) => s,
        Err(_) => fail("cannot start the program"),
    };
    use std::os::unix::process::ExitStatusExt;
    std::process::exit(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
    )
}

/// Windows (L2-WP11b, `citrate_agent_egress::pipe_bridge`):
/// `citrate-egress-forward --port <p> --pipe \\.\pipe\<name> -- <program> [args...]`, run as the
/// agent's parent inside its AppContainer. Same exits as on Unix.
#[cfg(windows)]
fn main() {
    use std::net::{Ipv4Addr, TcpListener};

    let fail = |why: &str| -> ! {
        eprintln!("citrate-egress-forward: {why}");
        std::process::exit(125)
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(sep) = args.iter().position(|a| a == "--") else {
        fail("usage: --port <p> --pipe <\\\\.\\pipe\\name> -- <program> [args...]")
    };
    let (opts, rest) = (&args[..sep], &args[sep + 1..]);
    let (mut port, mut pipe) = (None, None);
    let mut it = opts.iter();
    while let Some(k) = it.next() {
        match (k.as_str(), it.next()) {
            ("--port", Some(v)) => port = v.parse::<u16>().ok().filter(|p| *p != 0),
            ("--pipe", Some(v)) => pipe = Some(v.clone()).filter(|p| p.starts_with(r"\\.\pipe\")),
            _ => fail("unknown or incomplete option"),
        }
    }
    let (Some(port), Some(pipe), Some(program)) = (port, pipe, rest.first()) else {
        fail("a non-zero --port, a local --pipe and a program are required")
    };
    let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) else {
        fail("cannot listen on the egress port")
    };
    std::thread::spawn(move || {
        citrate_agent_egress::pipe_bridge::forward_loopback_to_pipe(listener, &pipe)
    });
    let status = match std::process::Command::new(program)
        .args(&rest[1..])
        .status()
    {
        Ok(s) => s,
        Err(_) => fail("cannot start the program"),
    };
    std::process::exit(status.code().unwrap_or(1))
}

#[cfg(not(any(unix, windows)))]
fn main() {
    eprintln!("citrate-egress-forward: no sandbox channel on this platform");
    std::process::exit(125)
}
