//! L2-WP11b (part 2): the channel from inside the Windows agent sandbox to the session relay.
//!
//! A capability-less AppContainer has no network, and loopback TCP to this machine is dropped
//! (ADR-2026-11-28 finding 2), so the relay's 127.0.0.1 port is not reachable from inside. The
//! channel is a named pipe instead (ADR decision 3), the Windows counterpart of
//! [`crate::bridge`]'s Unix socket:
//!
//! - [`PipeBridge`] (host side, Core) creates `\\.\pipe\<name>` whose DACL admits SYSTEM,
//!   Administrators, the owner and the session's container SID (read and write), with a Low
//!   mandatory label so the container can open it. The container gets read and `FILE_WRITE_DATA`
//!   only ([`CLIENT_ACCESS`]), never `FILE_CREATE_PIPE_INSTANCE` (part of `GENERIC_WRITE` on a pipe),
//!   so the agent cannot put up a server instance under the bridge's name. The first instance is created with
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a name another process holds already is refused; remote
//!   clients are rejected. Every connection is forwarded, byte for byte, to the relay's loopback
//!   address. The relay still checks the session token, so the pipe grants nothing the relay would
//!   not (the DACL also admits the member's other processes; the token binds the session).
//! - Inside the sandbox, `citrate-egress-forward --pipe` listens on 127.0.0.1:<port> and forwards
//!   each connection to the pipe ([`forward_loopback_to_pipe`]); the agent's proxy variables name
//!   that port. (Loopback between processes of one AppContainer works; measured on the hosted
//!   runners, L2-WP11b part 1.)
//!
//! Both ends use overlapped I/O ([`Overlapped`]): a pipe handle opened for synchronous I/O
//! serializes reads and writes across threads, so a two-way splice on it would deadlock.

use std::ffi::OsStr;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_READ, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Pipe instances (so connections) at once: the relay's own tunnel bound. More opens fail inside
/// the sandbox with ERROR_PIPE_BUSY instead of costing Core a thread each.
const MAX_INSTANCES: u32 = crate::MAX_RELAYS as u32;
/// What a client of the bridge pipe may do: read, and write data. Nothing else, in particular not
/// `FILE_CREATE_PIPE_INSTANCE`.
pub const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;
const BUF: u32 = 16 * 1024;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// A pipe handle opened for overlapped I/O, used from two threads at once (one reading, one
/// writing); each call waits for its own operation.
pub struct Overlapped {
    handle: OwnedHandle,
}

// SAFETY: the handle is a kernel object usable from any thread; each operation has its own
// OVERLAPPED and event.
unsafe impl Sync for Overlapped {}

fn event() -> io::Result<OwnedHandle> {
    // SAFETY: an unnamed manual-reset event; the result is checked.
    let e = unsafe { CreateEventW(null(), 1, 0, null()) };
    if e.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(e as RawHandle) })
}

impl Overlapped {
    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle() as HANDLE
    }

    /// Runs one overlapped operation and waits for it. `start` issues it.
    fn op(&self, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
        let ev = event()?;
        let mut ov = OVERLAPPED {
            hEvent: ev.as_raw_handle() as HANDLE,
            ..Default::default()
        };
        if start(&mut ov) == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
        }
        let mut n = 0u32;
        // SAFETY: `ov` stays alive until the wait returns; the handle is valid.
        if unsafe { GetOverlappedResult(self.raw(), &ov, &mut n, 1) } == 0 {
            let e = io::Error::last_os_error();
            // SAFETY: as above; cancelling a finished operation is harmless.
            unsafe { CancelIoEx(self.raw(), &ov) };
            return Err(e);
        }
        Ok(n)
    }

    /// Reads up to `buf.len()` bytes; 0 at the end (or a broken pipe).
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(BUF as usize) as u32;
        let p = buf.as_mut_ptr();
        // SAFETY: `p` is valid for `len` bytes until the operation completes inside `op`.
        match self.op(|ov| unsafe { ReadFile(self.raw(), p, len, null_mut(), ov) }) {
            Ok(n) => Ok(n as usize),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let len = buf.len().min(BUF as usize) as u32;
            let p = buf.as_ptr();
            // SAFETY: `p` is valid for `len` bytes until the operation completes inside `op`.
            let n = self.op(|ov| unsafe { WriteFile(self.raw(), p, len, null_mut(), ov) })?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }

    /// Cancels this process's pending I/O on the handle (a waiting read returns an error).
    fn cancel(&self) {
        // SAFETY: the handle is valid; cancelling when nothing is pending is harmless.
        unsafe { CancelIoEx(self.raw(), null()) };
    }

    /// Opens `path` (`\\.\pipe\...`) as a client.
    pub fn open(path: &str) -> io::Result<Overlapped> {
        let w = wide(path);
        // SAFETY: `w` is NUL-terminated; the result is checked.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh handle nothing else owns.
        Ok(Overlapped {
            handle: unsafe { OwnedHandle::from_raw_handle(h as RawHandle) },
        })
    }
}

impl Overlapped {
    /// [`Overlapped::open`], waiting up to `within` while every instance is in use, or while
    /// the name is briefly absent (all instances had closed and the bridge is making the next).
    pub fn open_waiting(path: &str, within: Duration) -> io::Result<Overlapped> {
        let end = std::time::Instant::now() + within;
        loop {
            match Overlapped::open(path) {
                Err(e)
                    if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
                        && std::time::Instant::now() < end =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    let left = end.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return Err(e);
                    }
                    let w = wide(path);
                    let ms = u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1);
                    // SAFETY: `w` is NUL-terminated; the wait is bounded.
                    unsafe { WaitNamedPipeW(w.as_ptr(), ms) };
                }
                r => return r,
            }
        }
    }
}

/// Splices a pipe and a TCP stream both ways. A pipe has no half-close: when the TCP side ends,
/// the pending pipe read is cancelled (repeatedly, until that direction has stopped) and the pipe
/// is closed, so the other end sees the connection end instead of waiting forever.
fn splice(p: Overlapped, t: TcpStream) {
    let p = Arc::new(p);
    let (p2, Ok(mut t2)) = (p.clone(), t.try_clone()) else {
        return;
    };
    let stopped = Arc::new(AtomicBool::new(false));
    let up_stopped = stopped.clone();
    let up = std::thread::spawn(move || {
        let mut b = vec![0u8; BUF as usize];
        loop {
            match p2.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if io::Write::write_all(&mut t2, &b[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = t2.shutdown(Shutdown::Write);
        up_stopped.store(true, Ordering::SeqCst);
    });
    let mut t = t;
    let mut b = vec![0u8; BUF as usize];
    loop {
        match io::Read::read(&mut t, &mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if p.write_all(&b[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = t.shutdown(Shutdown::Both);
    while !stopped.load(Ordering::SeqCst) {
        p.cancel();
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = up.join();
    // The last reference: the pipe closes here.
    drop(p);
}

/// The host-side end: a named pipe the session's container can open, forwarding to the relay.
pub struct PipeBridge {
    path: String,
    stop: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
}

fn instance(path: &str, sddl: &str, first: bool) -> io::Result<Overlapped> {
    let s = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `s` is NUL-terminated; `sd` is LocalAlloc'd and freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            s.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated; `sa` and its descriptor are valid for the call.
    let h = unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_INSTANCES,
            BUF,
            BUF,
            0,
            &sa,
        )
    };
    let e = io::Error::last_os_error();
    // SAFETY: allocated by the conversion above, no longer used.
    unsafe { LocalFree(sd) };
    if h == INVALID_HANDLE_VALUE {
        return Err(e);
    }
    // SAFETY: a fresh handle nothing else owns.
    Ok(Overlapped {
        handle: unsafe { OwnedHandle::from_raw_handle(h as RawHandle) },
    })
}

impl PipeBridge {
    /// Creates `\\.\pipe\<leaf>` for the container `container_sid` (`S-1-15-2-...`) and forwards
    /// every connection to `relay`. Fails if any process already holds that pipe name.
    pub fn start(leaf: &str, container_sid: &str, relay: SocketAddr) -> io::Result<PipeBridge> {
        // An AppContainer SID: S-1-15-2 and seven sub-authorities. Never the all-packages SIDs
        // (S-1-15-2-1, S-1-15-2-2), which would admit every container.
        let parts: Vec<&str> = container_sid.split('-').collect();
        let ok_sid = parts.len() == 11
            && parts[..4] == ["S", "1", "15", "2"]
            && parts[4..]
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 10 && p.chars().all(|c| c.is_ascii_digit()));
        let ok_leaf = !leaf.is_empty()
            && leaf.len() <= 200
            && leaf
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
        if !ok_sid || !ok_leaf {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad pipe name or container SID",
            ));
        }
        let path = format!(r"\\.\pipe\{leaf}");
        let sddl =
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;{CLIENT_ACCESS:#x};;;{container_sid})S:(ML;;NW;;;LW)");
        let mut next = Some(instance(&path, &sddl, true)?);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let running = Arc::new(AtomicBool::new(true));
        let alive = running.clone();
        let p = path.clone();
        std::thread::Builder::new()
            .name("citrate-egress-pipe".into())
            .spawn(move || {
                while let Some(server) = next.take() {
                    let connected = server
                        // SAFETY: the pipe handle is valid; `ov` outlives the operation in `op`.
                        .op(|ov| unsafe { ConnectNamedPipe(server.raw(), ov) })
                        .map(|_| ())
                        .or_else(|e| {
                            if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
                                Ok(())
                            } else {
                                Err(e)
                            }
                        });
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    // Serve this connection first: at the instance cap the next instance can only
                    // be made once some connection has ended.
                    if connected.is_ok() {
                        let _ = std::thread::Builder::new()
                            .name("citrate-egress-pipe-conn".into())
                            .spawn(move || {
                                if let Ok(t) = TcpStream::connect_timeout(&relay, CONNECT_TIMEOUT) {
                                    splice(server, t);
                                }
                            });
                    }
                    // All instances in use is a normal, passing state: wait for one to end. Any
                    // other failure ends the bridge (no route, never an open one).
                    next = loop {
                        if stopping.load(Ordering::SeqCst) {
                            break None;
                        }
                        match instance(&p, &sddl, false) {
                            Ok(i) => break Some(i),
                            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            Err(_) => break None,
                        }
                    };
                }
                alive.store(false, Ordering::SeqCst);
            })?;
        Ok(PipeBridge {
            path,
            stop,
            running,
        })
    }

    /// Whether the bridge still accepts connections. It stops when it is dropped, or when Windows
    /// refuses a new pipe instance; then the agent has no route out (never an open one), and the
    /// caller should report the session's egress as down.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// The pipe the sandbox's forwarder opens.
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl Drop for PipeBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the waiting instance so the loop sees the flag; no new instance is made after it.
        let _ = Overlapped::open(&self.path);
    }
}

/// The in-sandbox end: forwards every connection on `listener` (127.0.0.1:<port> inside the
/// container) to the bridge pipe at `pipe`. Runs until the listener fails.
pub fn forward_loopback_to_pipe(listener: TcpListener, pipe: &str) {
    for conn in listener.incoming() {
        let Ok(client) = conn else { continue };
        let pipe = pipe.to_string();
        let _ = std::thread::Builder::new()
            .name("citrate-egress-forward".into())
            .spawn(
                move || match Overlapped::open_waiting(&pipe, CONNECT_TIMEOUT) {
                    Ok(p) => splice(p, client),
                    Err(_) => {
                        let _ = client.shutdown(Shutdown::Both);
                    }
                },
            );
    }
}
