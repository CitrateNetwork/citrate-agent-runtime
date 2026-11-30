//! L2-WP10 (part b2a): the channel from inside the Linux agent sandbox to the session relay.
//!
//! bubblewrap gives the agent its own network namespace, so the relay's 127.0.0.1 port on the
//! host is not reachable from inside. The channel is a Unix socket instead:
//!
//! - [`UnixBridge`] (host side, Core) creates a new owner-only folder, listens on one socket in
//!   it ([`SOCKET_NAME`]) and forwards every connection, byte for byte, to the relay's loopback
//!   address. The relay still checks the session token, so the bridge grants nothing the relay
//!   would not.
//! - The sandbox binds that one socket file in, and runs the agent under the
//!   `citrate-egress-forward` program, which listens on 127.0.0.1:<port> inside the namespace,
//!   forwards each connection to the socket ([`forward_loopback_to_socket`]) and runs the agent
//!   program as its child. The agent's proxy variables name that port.
//!
//! No bytes are read or changed on the way. A relay that is down closes the bridged connection;
//! a bridge that is stopped removes its socket, so the agent then has no route at all.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The socket's file name inside the bridge folder.
pub const SOCKET_NAME: &str = "egress.sock";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Copies until EOF or error, then half-closes the other side.
fn pump<R: Read, W: Write>(mut src: R, mut dst: W, close: impl FnOnce(&W)) {
    let mut buf = [0u8; 16 * 1024];
    while let Ok(k) = src.read(&mut buf) {
        if k == 0 || dst.write_all(&buf[..k]).is_err() {
            break;
        }
    }
    close(&dst);
}

fn splice_unix_tcp(u: UnixStream, t: TcpStream) {
    let (Ok(u2), Ok(t2)) = (u.try_clone(), t.try_clone()) else {
        return;
    };
    let up = std::thread::spawn(move || {
        pump(u2, t2, |t| {
            let _ = t.shutdown(Shutdown::Write);
        })
    });
    pump(t, u, |u| {
        let _ = u.shutdown(Shutdown::Write);
    });
    let _ = up.join();
}

/// The host-side end: one socket in a new owner-only folder, forwarding to the relay.
pub struct UnixBridge {
    dir: PathBuf,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
}

impl UnixBridge {
    /// Creates `dir` (it must not exist; mode 0700) and listens on `dir/egress.sock`, forwarding
    /// each connection to `relay`.
    pub fn start(dir: &Path, relay: SocketAddr) -> io::Result<UnixBridge> {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        let socket = dir.join(SOCKET_NAME);
        let listener = UnixListener::bind(&socket)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        std::thread::Builder::new()
            .name("citrate-egress-bridge".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(client) = conn else { continue };
                    let _ = std::thread::Builder::new()
                        .name("citrate-egress-bridge-conn".into())
                        .spawn(
                            move || match TcpStream::connect_timeout(&relay, CONNECT_TIMEOUT) {
                                Ok(t) => splice_unix_tcp(client, t),
                                Err(_) => {
                                    let _ = client.shutdown(Shutdown::Both);
                                }
                            },
                        );
                }
            })?;
        Ok(UnixBridge {
            dir: dir.to_path_buf(),
            socket,
            stop,
        })
    }

    /// The socket the sandbox binds in.
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }
}

impl Drop for UnixBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the flag and drops the listener, then remove the path.
        let _ = UnixStream::connect(&self.socket);
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// The in-namespace end: forwards every connection on `listener` (127.0.0.1:<port> inside the
/// sandbox) to the bridge socket at `socket`. Runs until the listener fails.
pub fn forward_loopback_to_socket(listener: TcpListener, socket: &Path) {
    for conn in listener.incoming() {
        let Ok(client) = conn else { continue };
        let socket = socket.to_path_buf();
        let _ = std::thread::Builder::new()
            .name("citrate-egress-forward".into())
            .spawn(move || match UnixStream::connect(&socket) {
                Ok(u) => splice_unix_tcp(u, client),
                Err(_) => {
                    let _ = client.shutdown(Shutdown::Both);
                }
            });
    }
}
