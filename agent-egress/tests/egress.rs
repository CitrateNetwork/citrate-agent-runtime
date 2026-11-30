//! L2-WP10 (part a): the session egress relay, end to end over real loopback sockets.
//!
//! Name resolution and the outbound connect are the two seams a test replaces: a fake resolver
//! answers for the listed names, and a fake connector records the address the relay asked for and
//! hands back a socket to a local echo server. Everything between them (the CONNECT parse, the
//! token, the allowlist, the public-address check, the tunnel and the records) is the real code.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use citrate_agent_egress::{
    Allowlist, ConnectRecord, Connector, Decision, EgressConfig, EgressProxy, RecordSink, Resolver,
    COMPILED_ALLOWLIST,
};

const NPM: &str = "registry.npmjs.org";
const PUBLIC: &str = "104.16.1.34";

// ---------------------------------------------------------------- fixtures

#[derive(Default)]
struct FakeResolver {
    answers: HashMap<String, Vec<IpAddr>>,
    calls: Mutex<Vec<String>>,
}

impl FakeResolver {
    fn with(pairs: &[(&str, &[&str])]) -> Arc<Self> {
        let mut answers = HashMap::new();
        for (h, ips) in pairs {
            answers.insert(
                h.to_string(),
                ips.iter().map(|s| s.parse().expect("ip")).collect(),
            );
        }
        Arc::new(FakeResolver {
            answers,
            calls: Mutex::new(Vec::new()),
        })
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }
}

impl Resolver for FakeResolver {
    fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.calls.lock().expect("lock").push(host.to_string());
        self.answers
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host"))
    }
}

/// Records each address asked for and connects to the echo server instead.
struct FakeConnector {
    echo: SocketAddr,
    asked: Mutex<Vec<SocketAddr>>,
}

impl Connector for FakeConnector {
    fn connect(&self, addr: SocketAddr, _timeout: Duration) -> std::io::Result<TcpStream> {
        self.asked.lock().expect("lock").push(addr);
        TcpStream::connect(self.echo)
    }
}

#[derive(Default)]
struct Records(Mutex<Vec<ConnectRecord>>);

impl RecordSink for Records {
    fn record(&self, r: ConnectRecord) {
        self.0.lock().expect("lock").push(r);
    }
}

impl Records {
    fn all(&self) -> Vec<ConnectRecord> {
        self.0.lock().expect("lock").clone()
    }
    /// Waits for `n` records (a tunnel's record lands when it closes).
    fn wait_for(&self, n: usize) -> Vec<ConnectRecord> {
        let end = Instant::now() + Duration::from_secs(5);
        while self.all().len() < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.all()
    }
}

/// An echo server that also keeps every byte it received.
fn echo_server() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let keep = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let keep = keep.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    keep.lock().expect("lock").extend_from_slice(&buf[..n]);
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, seen)
}

struct Rig {
    proxy: EgressProxy,
    resolver: Arc<FakeResolver>,
    connector: Arc<FakeConnector>,
    records: Arc<Records>,
    echo_seen: Arc<Mutex<Vec<u8>>>,
}

fn rig_with(resolver: Arc<FakeResolver>, devnet_port: Option<u16>, per_minute: u32) -> Rig {
    let (echo, echo_seen) = echo_server();
    let connector = Arc::new(FakeConnector {
        echo,
        asked: Mutex::new(Vec::new()),
    });
    let records = Arc::new(Records::default());
    let mut cfg = EgressConfig::new("sess-a", records.clone());
    cfg.resolver = resolver.clone();
    cfg.connector = connector.clone();
    cfg.devnet_port = devnet_port;
    cfg.records_per_minute = per_minute;
    let proxy = EgressProxy::start(cfg).expect("start");
    Rig {
        proxy,
        resolver,
        connector,
        records,
        echo_seen,
    }
}

fn rig() -> Rig {
    rig_with(FakeResolver::with(&[(NPM, &[PUBLIC])]), None, 600)
}

/// `user:password` from the proxy URL the sandbox is given.
fn creds_of(p: &EgressProxy) -> String {
    let url = p.proxy_url();
    let rest = url.strip_prefix("http://").expect("http proxy url");
    let (userinfo, _) = rest.split_once('@').expect("credentials in the url");
    userinfo.to_string()
}

/// Sends a CONNECT (with `creds` as Basic proxy auth when given) and returns the status code and
/// the open stream.
fn connect_via(p: &EgressProxy, target: &str, creds: Option<&str>) -> (u16, TcpStream) {
    let mut s = TcpStream::connect(p.addr()).expect("reach the proxy");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(c) = creds {
        let b = base64::engine::general_purpose::STANDARD.encode(c);
        req.push_str(&format!("Proxy-Authorization: Basic {b}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).expect("send");
    // Byte by byte, so nothing after the head (a host that speaks first) is read here.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
        head.push(b[0]);
    }
    let code = String::from_utf8_lossy(&head)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, s)
}

fn connect(p: &EgressProxy, target: &str) -> u16 {
    let c = creds_of(p);
    connect_via(p, target, Some(&c)).0
}

// ---------------------------------------------------------------- the spec's red list

#[test]
fn only_listed_hosts_connect() {
    let r = rig_with(
        FakeResolver::with(&[(NPM, &[PUBLIC]), ("exfil.example.com", &[PUBLIC])]),
        None,
        600,
    );
    assert_eq!(connect(&r.proxy, &format!("{NPM}:443")), 200);
    assert_eq!(connect(&r.proxy, "exfil.example.com:443"), 403);
    // A listed name on another port, an IP literal and a listed name's subdomain are not listed.
    assert_eq!(connect(&r.proxy, &format!("{NPM}:22")), 403);
    assert_eq!(connect(&r.proxy, &format!("{PUBLIC}:443")), 403);
    assert_eq!(connect(&r.proxy, &format!("evil.{NPM}:443")), 403);
    // A refused name is never resolved: the lookup itself would leak it to DNS.
    assert_eq!(r.resolver.calls(), vec![NPM.to_string()]);
}

#[test]
fn rebinding_to_private_ip_refused() {
    for answer in [
        &["127.0.0.1"][..],
        &["10.1.2.3"][..],
        &["::1"][..],
        &["::ffff:192.168.1.1"][..],
        &[PUBLIC, "169.254.169.254"][..],
    ] {
        let r = rig_with(FakeResolver::with(&[(NPM, answer)]), None, 600);
        assert_eq!(connect(&r.proxy, &format!("{NPM}:443")), 403, "{answer:?}");
        assert!(
            r.connector.asked.lock().expect("lock").is_empty(),
            "nothing is dialled for {answer:?}"
        );
        assert_eq!(r.records.wait_for(1)[0].decision, Decision::NotPublic);
    }
}

#[test]
fn connect_uses_the_checked_address() {
    let r = rig();
    assert_eq!(connect(&r.proxy, &format!("{NPM}:443")), 200);
    let want: SocketAddr = format!("{PUBLIC}:443").parse().expect("addr");
    assert_eq!(*r.connector.asked.lock().expect("lock"), vec![want]);
    // Resolved once: the address dialled is the one checked, never a second lookup.
    assert_eq!(r.resolver.calls(), vec![NPM.to_string()]);
}

#[test]
fn no_tls_interception() {
    let r = rig();
    let c = creds_of(&r.proxy);
    let (code, mut s) = connect_via(&r.proxy, &format!("{NPM}:443"), Some(&c));
    assert_eq!(code, 200);
    // A TLS ClientHello prefix goes through byte for byte and comes back byte for byte: the relay
    // reads nothing into it and adds nothing to it.
    let hello: Vec<u8> = [
        0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
    ]
    .into_iter()
    .chain((0u8..=255).cycle().take(4000))
    .collect();
    s.write_all(&hello).expect("send");
    let mut back = vec![0u8; hello.len()];
    s.read_exact(&mut back).expect("echo");
    assert_eq!(back, hello);
    assert_eq!(*r.echo_seen.lock().expect("lock"), hello);
    // The sandbox is given no certificate authority to trust.
    for (k, _) in r.proxy.sandbox_env() {
        for ca in [
            "SSL_CERT",
            "CA_CERT",
            "CA_BUNDLE",
            "EXTRA_CA",
            "CAFILE",
            "CAINFO",
        ] {
            assert!(!k.to_ascii_uppercase().contains(ca), "{k}");
        }
    }
}

#[test]
fn token_bound_to_session() {
    let a = rig();
    let b = rig();
    let target = format!("{NPM}:443");
    assert_eq!(connect_via(&a.proxy, &target, None).0, 407);
    assert_eq!(
        connect_via(&a.proxy, &target, Some(&creds_of(&b.proxy))).0,
        407
    );
    let user = creds_of(&a.proxy)
        .split_once(':')
        .expect("user:pass")
        .0
        .to_string();
    assert_eq!(
        connect_via(&a.proxy, &target, Some(&format!("{user}:wrong"))).0,
        407
    );
    assert_eq!(connect(&a.proxy, &target), 200);
    assert_ne!(creds_of(&a.proxy), creds_of(&b.proxy));
    let recs = a.records.wait_for(4);
    assert_eq!(
        recs.iter()
            .filter(|r| r.decision == Decision::BadToken)
            .count(),
        3
    );
    assert!(recs.iter().all(|r| r.session == "sess-a"));
    assert!(a.connector.asked.lock().expect("lock").len() == 1);
}

#[test]
fn every_connection_recorded() {
    let r = rig_with(
        FakeResolver::with(&[(NPM, &[PUBLIC]), ("pypi.org", &["10.0.0.9"])]),
        None,
        600,
    );
    let c = creds_of(&r.proxy);
    let (code, mut s) = connect_via(&r.proxy, &format!("{NPM}:443"), Some(&c));
    assert_eq!(code, 200);
    s.write_all(b"0123456789").expect("send");
    let mut back = [0u8; 10];
    s.read_exact(&mut back).expect("echo");
    s.shutdown(Shutdown::Both).ok();
    drop(s);
    assert_eq!(connect(&r.proxy, "exfil.example.com:443"), 403);
    assert_eq!(connect(&r.proxy, "pypi.org:443"), 403);
    let recs = r.records.wait_for(3);
    assert_eq!(recs.len(), 3, "{recs:?}");
    let by = |d: Decision| {
        recs.iter()
            .find(|x| x.decision == d)
            .cloned()
            .expect("record")
    };
    let ok = by(Decision::Allowed);
    assert_eq!((ok.host.as_str(), ok.port), (NPM, 443));
    assert_eq!((ok.bytes_out, ok.bytes_in), (10, 10));
    let nl = by(Decision::NotListed);
    assert_eq!(
        (nl.host.as_str(), nl.bytes_out, nl.bytes_in),
        ("exfil.example.com", 0, 0)
    );
    assert_eq!(by(Decision::NotPublic).host, "pypi.org");
}

#[test]
fn proxy_down_means_no_network_not_open_network() {
    let r = rig();
    let addr = r.proxy.addr();
    let env: HashMap<String, String> = r.proxy.sandbox_env().into_iter().collect();
    // Every proxy variable names this relay, and nothing is exempt from it.
    for k in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
    ] {
        assert_eq!(env.get(k), Some(&r.proxy.proxy_url()), "{k}");
    }
    for k in ["NO_PROXY", "no_proxy"] {
        assert_eq!(env.get(k).map(String::as_str), Some(""), "{k}");
    }
    assert!(addr.ip().is_loopback());
    drop(r.proxy);
    // With the relay gone the sandbox's one route out is closed, not opened.
    let end = Instant::now() + Duration::from_secs(2);
    let mut refused = false;
    while Instant::now() < end {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
            refused = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(refused, "the relay still answers after it was stopped");
}

// ---------------------------------------------------------------- the rest of the shape

#[test]
fn devnet_loopback_port_only() {
    let r = rig_with(FakeResolver::with(&[(NPM, &[PUBLIC])]), Some(8545), 600);
    assert_eq!(connect(&r.proxy, "127.0.0.1:8545"), 200);
    assert_eq!(connect(&r.proxy, "localhost:8545"), 200);
    assert_eq!(connect(&r.proxy, "127.0.0.1:8546"), 403);
    assert_eq!(connect(&r.proxy, "127.0.0.1:22"), 403);
    let want: SocketAddr = "127.0.0.1:8545".parse().expect("addr");
    assert_eq!(*r.connector.asked.lock().expect("lock"), vec![want, want]);
    // No devnet configured: loopback is refused like any unlisted target.
    let none = rig();
    assert_eq!(connect(&none.proxy, "127.0.0.1:8545"), 403);
}

#[test]
fn non_connect_requests_refused() {
    let r = rig();
    let mut s = TcpStream::connect(r.proxy.addr()).expect("reach");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let c = base64::engine::general_purpose::STANDARD.encode(creds_of(&r.proxy));
    s.write_all(
        format!(
            "GET http://{NPM}/ HTTP/1.1\r\nHost: {NPM}\r\nProxy-Authorization: Basic {c}\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("send");
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).expect("status");
    assert!(line.starts_with("HTTP/1.1 405"), "{line}");
    assert!(r.connector.asked.lock().expect("lock").is_empty());
    assert_eq!(r.records.wait_for(1)[0].decision, Decision::BadRequest);
}

#[test]
fn records_are_rate_bounded() {
    let r = rig_with(FakeResolver::with(&[(NPM, &[PUBLIC])]), None, 3);
    for _ in 0..10 {
        assert_eq!(connect(&r.proxy, "exfil.example.com:443"), 403);
    }
    std::thread::sleep(Duration::from_millis(100));
    let recs = r.records.all();
    assert_eq!(recs.len(), 3, "at most the per-minute budget: {recs:?}");
    // Every connection is still refused; the ones past the budget are counted, not lost.
    assert_eq!(r.proxy.suppressed_records(), 7);
}

#[test]
fn compiled_allowlist_is_exact_public_names() {
    for need in [
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
        "crates.io",
        "index.crates.io",
        "static.crates.io",
        "proxy.golang.org",
        "github.com",
        "api.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "binaries.soliditylang.org",
        "rpc.citrate.ai",
    ] {
        assert!(COMPILED_ALLOWLIST.contains(&need), "{need}");
    }
    let list = Allowlist::compiled();
    for name in COMPILED_ALLOWLIST {
        assert!(
            !name.contains('*') && !name.starts_with('.'),
            "{name}: exact names only"
        );
        assert!(
            name.parse::<IpAddr>().is_err(),
            "{name}: no address literals"
        );
        assert_eq!(*name, name.to_ascii_lowercase());
        assert!(list.allows(name, 443) && !list.allows(name, 80), "{name}");
        assert!(
            list.allows(&name.to_ascii_uppercase(), 443),
            "{name}: case-insensitive"
        );
        assert!(
            list.allows(&format!("{name}."), 443),
            "{name}: trailing dot"
        );
    }
    assert!(!list.allows("localhost", 443));
}

// ---------------------------------------------------------------- review follow-ups (security#216)

/// N1: a refused request's host reaches the record bounded and with only host characters.
#[test]
fn refusal_records_carry_a_bounded_clean_host() {
    let r = rig();
    let long = format!("{}\u{202e}x\u{7}y", "a".repeat(300));
    let mut s = TcpStream::connect(r.proxy.addr()).expect("reach");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(format!("CONNECT {long}:443 HTTP/1.1\r\n\r\n").as_bytes())
        .expect("send");
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).expect("status");
    assert!(line.starts_with("HTTP/1.1 407"), "{line}");
    let rec = r.records.wait_for(1)[0].clone();
    assert!(rec.host.chars().count() <= 253, "{}", rec.host.len());
    assert!(
        rec.host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]?".contains(c)),
        "{:?}",
        rec.host
    );
}

/// N4: a long one-way download (the agent sends nothing) is not cut by the idle bound while
/// bytes still flow the other way; a tunnel idle both ways is closed.
#[test]
fn one_way_traffic_keeps_the_tunnel_open() {
    // A host that streams 20 chunks 60 ms apart, then waits (never reads).
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let host = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            for _ in 0..20 {
                if s.write_all(b"chunk").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
    let records = Arc::new(Records::default());
    let mut cfg = EgressConfig::new("sess-a", records.clone());
    cfg.resolver = FakeResolver::with(&[(NPM, &[PUBLIC])]);
    cfg.connector = Arc::new(FakeConnector {
        echo: host,
        asked: Mutex::new(Vec::new()),
    });
    cfg.idle_timeout = Duration::from_millis(300);
    let proxy = EgressProxy::start(cfg).expect("start");
    let c = creds_of(&proxy);
    let (code, mut s) = connect_via(&proxy, &format!("{NPM}:443"), Some(&c));
    assert_eq!(code, 200);
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    // 1.2 s of downstream-only traffic, four times the idle bound.
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    while got.len() < 100 {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    assert_eq!(got.len(), 100, "all 20 chunks arrived");
    // Then idle both ways: the relay closes the tunnel within a few idle bounds.
    let start = Instant::now();
    let closed = matches!(s.read(&mut buf), Ok(0));
    assert!(closed, "an idle tunnel is closed");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    let rec = records.wait_for(1)[0].clone();
    assert_eq!((rec.decision, rec.bytes_in), (Decision::Allowed, 100));
}
