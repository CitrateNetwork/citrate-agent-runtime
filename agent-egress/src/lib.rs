//! The agent sandbox's egress relay (L2-WP10, part a): the only network route out of a HIC-3
//! agent session.
//!
//! One [`EgressProxy`] per session listens on 127.0.0.1 and speaks HTTP `CONNECT` only. The
//! sandboxed agent is given its URL in `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` (and the lower
//! case forms) with `NO_PROXY` empty ([`EgressProxy::sandbox_env`]); the sandbox backends (part b)
//! let the agent reach this port and nothing else, so a relay that is not running means no
//! network, never open network.
//!
//! A tunnel is opened only when every check holds:
//! - the request carries the session's token as Basic proxy credentials (constant-time compare);
//!   each session's relay mints its own, so one session's token never opens another's relay;
//! - the target is a name in [`COMPILED_ALLOWLIST`] on port 443, matched exactly (case and one
//!   trailing dot aside; no wildcards, no subdomains, no address literals), or the configured
//!   devnet port on 127.0.0.1;
//! - every address the name resolves to is public ([`citrate_agent_guard::net::is_public_ip`]),
//!   so a listed name pointed at this machine or the LAN is refused; the relay dials the address
//!   it checked and never resolves twice.
//!
//! A refused name is not resolved at all. The tunnel copies bytes both ways and nothing else: no
//! TLS is terminated and no certificate authority is handed to the sandbox. Every connection,
//! allowed or not, produces one [`ConnectRecord`] (`egress.connect`: session, host, port,
//! decision, bytes) for the HIC outbox, at most `records_per_minute` a minute; the rest are
//! counted ([`EgressProxy::suppressed_records`]).
//!
//! Data source (Rule 7): the compiled-in list below (public names only; owner sign-off Q-6), the
//! system resolver, and the session id Core assigns.

#[cfg(windows)]
pub mod pipe_bridge;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use citrate_agent_guard::net::is_public_ip;

#[cfg(unix)]
pub mod bridge;

/// The hosts a sandboxed agent may reach (port 443 only): package registries (npm, PyPI and its
/// file host, crates.io with its index and static hosts, the Go module proxy and its checksum
/// database), GitHub (web, API, codeload, raw and release asset hosts), the Solidity compiler
/// binaries host and the Citrate RPC.
pub const COMPILED_ALLOWLIST: &[&str] = &[
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "binaries.soliditylang.org",
    "rpc.citrate.ai",
];

/// The one port a listed name is reached on.
pub const ALLOWED_PORT: u16 = 443;
/// The record kind in the HIC outbox.
pub const RECORD_KIND: &str = "egress.connect";
/// Tunnels open at once; more are refused.
pub const MAX_RELAYS: usize = 64;
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A tunnel with no bytes in either direction for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// The longest host a record keeps (a DNS name's limit).
const MAX_RECORD_HOST: usize = 253;
const MAX_HEAD: u64 = 8 * 1024;
const PROXY_USER: &str = "agent";

/// The exact names a relay allows.
#[derive(Debug, Clone)]
pub struct Allowlist {
    names: Vec<String>,
}

fn normalize(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

impl Allowlist {
    /// [`COMPILED_ALLOWLIST`].
    pub fn compiled() -> Self {
        Self::from_names(COMPILED_ALLOWLIST)
    }

    pub fn from_names(names: &[&str]) -> Self {
        Allowlist {
            names: names.iter().map(|n| normalize(n)).collect(),
        }
    }

    pub fn allows(&self, host: &str, port: u16) -> bool {
        let h = normalize(host);
        port == ALLOWED_PORT && self.names.contains(&h)
    }
}

/// Name resolution (the system resolver in production).
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        Ok((host, 0u16).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

/// The outbound dial (a plain TCP connect in production).
pub trait Connector: Send + Sync {
    fn connect(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
}

pub struct DirectConnector;

impl Connector for DirectConnector {
    fn connect(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&addr, timeout)
    }
}

/// What the relay did with one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    NotListed,
    NotPublic,
    Unresolved,
    BadToken,
    BadRequest,
    Busy,
    ConnectFailed,
}

/// One `egress.connect` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRecord {
    pub session: String,
    pub host: String,
    pub port: u16,
    pub decision: Decision,
    /// Bytes from the agent to the host, and back (0 unless allowed).
    pub bytes_out: u64,
    pub bytes_in: u64,
}

/// Where records go (Core's HIC outbox).
pub trait RecordSink: Send + Sync {
    fn record(&self, r: ConnectRecord);
}

pub struct EgressConfig {
    pub session: String,
    pub allow: Allowlist,
    /// The local devnet's port, reachable on 127.0.0.1 (none: no loopback at all).
    pub devnet_port: Option<u16>,
    pub resolver: Arc<dyn Resolver>,
    pub connector: Arc<dyn Connector>,
    pub sink: Arc<dyn RecordSink>,
    pub records_per_minute: u32,
    /// [`IDLE_TIMEOUT`] in production.
    pub idle_timeout: Duration,
}

impl EgressConfig {
    /// The production shape: the compiled list, the system resolver, direct dials, 600 records a
    /// minute, no devnet.
    pub fn new(session: impl Into<String>, sink: Arc<dyn RecordSink>) -> Self {
        EgressConfig {
            session: session.into(),
            allow: Allowlist::compiled(),
            devnet_port: None,
            resolver: Arc::new(SystemResolver),
            connector: Arc::new(DirectConnector),
            sink,
            records_per_minute: 600,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

struct Recorder {
    sink: Arc<dyn RecordSink>,
    per_minute: u32,
    window: Mutex<(Instant, u32)>,
    suppressed: AtomicU64,
}

impl Recorder {
    fn emit(&self, r: ConnectRecord) {
        let admit = {
            let mut w = self.window.lock().unwrap_or_else(|p| p.into_inner());
            if w.0.elapsed() >= Duration::from_secs(60) {
                *w = (Instant::now(), 0);
            }
            let ok = w.1 < self.per_minute;
            if ok {
                w.1 += 1;
            }
            ok
        };
        if admit {
            self.sink.record(r);
        } else {
            self.suppressed.fetch_add(1, Ordering::SeqCst);
        }
    }
}

struct Ctx {
    cfg: EgressConfig,
    expected_auth: String,
    recorder: Arc<Recorder>,
}

/// A running relay. Dropping it closes the listener; open tunnels end with their peers.
pub struct EgressProxy {
    addr: SocketAddr,
    token: String,
    stop: Arc<AtomicBool>,
    recorder: Arc<Recorder>,
}

impl EgressProxy {
    pub fn start(cfg: EgressConfig) -> io::Result<EgressProxy> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|_| io::Error::other("no randomness"))?;
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let recorder = Arc::new(Recorder {
            sink: cfg.sink.clone(),
            per_minute: cfg.records_per_minute,
            window: Mutex::new((Instant::now(), 0)),
            suppressed: AtomicU64::new(0),
        });
        let ctx = Arc::new(Ctx {
            cfg,
            expected_auth: format!("{PROXY_USER}:{token}"),
            recorder: recorder.clone(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let live = Arc::new(AtomicUsize::new(0));
        std::thread::Builder::new()
            .name("citrate-agent-egress".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(client) = conn else { continue };
                    let (ctx, done) = (ctx.clone(), live.clone());
                    if live.fetch_add(1, Ordering::SeqCst) >= MAX_RELAYS {
                        live.fetch_sub(1, Ordering::SeqCst);
                        refuse(&ctx, client, 503, "", 0, Decision::Busy);
                        continue;
                    }
                    let spawned = std::thread::Builder::new()
                        .name("citrate-agent-egress-relay".into())
                        .spawn(move || {
                            serve(&ctx, client);
                            done.fetch_sub(1, Ordering::SeqCst);
                        });
                    if spawned.is_err() {
                        live.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            })?;
        Ok(EgressProxy {
            addr,
            token,
            stop,
            recorder,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The proxy URL the sandbox is given, carrying the session's credentials.
    pub fn proxy_url(&self) -> String {
        format!("http://{PROXY_USER}:{}@{}", self.token, self.addr)
    }

    /// The environment the sandboxed agent starts with: every proxy variable names this relay and
    /// nothing is exempt from it.
    pub fn sandbox_env(&self) -> Vec<(String, String)> {
        let url = self.proxy_url();
        let mut env: Vec<(String, String)> = [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "https_proxy",
            "http_proxy",
            "all_proxy",
        ]
        .iter()
        .map(|k| (k.to_string(), url.clone()))
        .collect();
        env.push(("NO_PROXY".into(), String::new()));
        env.push(("no_proxy".into(), String::new()));
        env
    }

    /// Records dropped by the per-minute bound (the connections themselves were still decided).
    pub fn suppressed_records(&self) -> u64 {
        self.recorder.suppressed.load(Ordering::SeqCst)
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the flag and drops the listener.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
    }
}

/// The host as a record keeps it: at most [`MAX_RECORD_HOST`] characters, anything that cannot be
/// in a host name or an address literal replaced by `?` (records are rendered in the HIC outbox).
fn record_host(host: &str) -> String {
    host.chars()
        .take(MAX_RECORD_HOST)
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".-:[]".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn record(ctx: &Ctx, host: &str, port: u16, decision: Decision, out: u64, inn: u64) {
    ctx.recorder.emit(ConnectRecord {
        session: ctx.cfg.session.clone(),
        host: record_host(host),
        port,
        decision,
        bytes_out: out,
        bytes_in: inn,
    });
}

fn refuse(ctx: &Ctx, mut client: TcpStream, code: u16, host: &str, port: u16, d: Decision) {
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        502 => "Bad Gateway",
        _ => "Service Unavailable",
    };
    let extra = if code == 407 {
        "Proxy-Authenticate: Basic realm=\"citrate-agent-egress\"\r\n"
    } else {
        ""
    };
    let _ = write!(
        client,
        "HTTP/1.1 {code} {reason}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = client.shutdown(Shutdown::Both);
    record(ctx, host, port, d, 0, 0);
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// `host:port` or `[v6]:port`.
fn split_target(t: &str) -> Option<(String, u16)> {
    let (h, p) = t.rsplit_once(':')?;
    let h = h
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h);
    (!h.is_empty()).then_some(())?;
    Some((h.to_string(), p.parse().ok()?))
}

/// The address to dial for an authorised CONNECT, or the refusal.
fn decide(ctx: &Ctx, host: &str, port: u16) -> Result<SocketAddr, (u16, Decision)> {
    let h = normalize(host);
    if ctx.cfg.devnet_port == Some(port) && (h == "127.0.0.1" || h == "localhost") {
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    if !ctx.cfg.allow.allows(&h, port) {
        return Err((403, Decision::NotListed));
    }
    let ips = ctx
        .cfg
        .resolver
        .resolve(&h)
        .map_err(|_| (502, Decision::Unresolved))?;
    let first = *ips.first().ok_or((502, Decision::Unresolved))?;
    if !ips.iter().all(|ip| is_public_ip(*ip)) {
        return Err((403, Decision::NotPublic));
    }
    Ok(SocketAddr::new(first, port))
}

fn serve(ctx: &Ctx, client: TcpStream) {
    if client.set_read_timeout(Some(HEAD_TIMEOUT)).is_err() {
        return;
    }
    let Ok(read_half) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half.take(MAX_HEAD));
    let mut lines = Vec::new();
    loop {
        let mut l = String::new();
        match reader.read_line(&mut l) {
            Ok(0) | Err(_) => return refuse(ctx, client, 400, "", 0, Decision::BadRequest),
            Ok(_) if l == "\r\n" || l == "\n" => break,
            Ok(_) => lines.push(l.trim_end().to_string()),
        }
    }
    let leftover = reader.buffer().to_vec();
    let mut first = lines.first().map(|l| l.split(' ')).into_iter().flatten();
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let (host, port) = split_target(target).unwrap_or_default();
    let authed = lines.iter().skip(1).any(|l| {
        let Some((k, v)) = l.split_once(':') else {
            return false;
        };
        let v = v.trim();
        k.trim().eq_ignore_ascii_case("proxy-authorization")
            && v.len() > 6
            && v[..6].eq_ignore_ascii_case("basic ")
            && base64::engine::general_purpose::STANDARD
                .decode(v[6..].trim())
                .is_ok_and(|c| ct_eq(&c, ctx.expected_auth.as_bytes()))
    });
    if !authed {
        return refuse(ctx, client, 407, &host, port, Decision::BadToken);
    }
    if method != "CONNECT" {
        return refuse(ctx, client, 405, &host, port, Decision::BadRequest);
    }
    if host.is_empty() {
        return refuse(ctx, client, 400, "", 0, Decision::BadRequest);
    }
    let addr = match decide(ctx, &host, port) {
        Ok(a) => a,
        Err((code, d)) => return refuse(ctx, client, code, &host, port, d),
    };
    let Ok(upstream) = ctx.cfg.connector.connect(addr, CONNECT_TIMEOUT) else {
        return refuse(ctx, client, 502, &host, port, Decision::ConnectFailed);
    };
    let (out, inn) = tunnel(client, upstream, &leftover, ctx.cfg.idle_timeout);
    record(ctx, &host, port, Decision::Allowed, out, inn);
}

/// When the tunnel last carried a byte in either direction, shared by both pumps.
struct Activity {
    start: Instant,
    last_ms: AtomicU64,
    idle: Duration,
}

impl Activity {
    fn touch(&self) {
        self.last_ms
            .store(self.start.elapsed().as_millis() as u64, Ordering::SeqCst);
    }
    fn idle(&self) -> bool {
        let now = self.start.elapsed().as_millis() as u64;
        now.saturating_sub(self.last_ms.load(Ordering::SeqCst)) >= self.idle.as_millis() as u64
    }
}

/// Copies until EOF, an error, or the tunnel is idle both ways, then half-closes `dst`. A read
/// timeout is only a tick: traffic the other way keeps this direction open.
fn pump(mut src: TcpStream, mut dst: TcpStream, act: &Activity) -> u64 {
    let mut n = 0u64;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                if dst.write_all(&buf[..k]).is_err() {
                    break;
                }
                n += k as u64;
                act.touch();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if act.idle() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = dst.shutdown(Shutdown::Write);
    n
}

/// The tunnel: bytes both ways, untouched. Returns (agent to host, host to agent).
fn tunnel(
    mut client: TcpStream,
    mut upstream: TcpStream,
    leftover: &[u8],
    idle: Duration,
) -> (u64, u64) {
    let tick = (idle / 4).clamp(Duration::from_millis(20), Duration::from_secs(30));
    let act = Arc::new(Activity {
        start: Instant::now(),
        last_ms: AtomicU64::new(0),
        idle,
    });
    let ok = client.set_read_timeout(Some(tick)).is_ok()
        && upstream.set_read_timeout(Some(tick)).is_ok()
        && client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .is_ok()
        && upstream.write_all(leftover).is_ok();
    let (Ok(c2), Ok(u2), true) = (client.try_clone(), upstream.try_clone(), ok) else {
        return (0, 0);
    };
    let up_act = act.clone();
    let up = std::thread::spawn(move || pump(c2, u2, &up_act));
    let inn = pump(upstream, client, &act);
    let out = up.join().unwrap_or(0) + leftover.len() as u64;
    (out, inn)
}
