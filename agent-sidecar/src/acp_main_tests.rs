//! L1-WP07b (planset v060, lanes/L1_AGENT_RUNTIME.md WP07; slices on citrate-agent-runtime #123):
//! `citrate-agent-sidecar --acp`. The ACP tests drive the sidecar's own session manager over the
//! real ACP wire (an in-process duplex pipe) from the SDK's `Client` role, with a scripted model.

use super::acp_main::{is_acp, mcp_config_from, route_from, SidecarSessions, ACP_ARG};
use super::sessions::{self, SessionManager};
use agent_acp::{serve, SessionBuilder};
use agent_client_protocol::v1::schema::{
    InitializeRequest, NewSessionRequest, PromptRequest, SessionNotification,
};
use agent_client_protocol::{ByteStreams, Client, Error};
use citrate_agent_loop::{AssistantTurn, CompletionRequest, LlmClient, LlmError};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
// The agent-mcp-host fixture, loaded once by mcp_session_tests.
use super::mcp_session_tests::fixture_logic;

const TOKEN: &str = "cmp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn cast<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).expect("a valid ACP message")
}

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| m.get(k).cloned()
}

fn full_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("CITRATE_ROUTE_BASE_URL", "http://127.0.0.1:47300/v1"),
        ("CITRATE_ROUTE_TOKEN", TOKEN),
        ("CITRATE_ROUTE_MODEL", "gemma-4"),
    ]
}

#[test]
fn acp_mode_only_with_the_flag() {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(ACP_ARG, "--acp");
    assert!(is_acp(&v(&["--acp"])));
    // CH-12: without the flag the binary is the HTTP control plane (or a worker), as before.
    assert!(!is_acp(&v(&[])));
    assert!(!is_acp(&v(&["--worker", "toolchain"])));
    assert!(!is_acp(&v(&["--acpx"])));
    assert!(!is_acp(&v(&["serve", "--acp"])));
}

#[test]
fn route_comes_from_the_launch_env() {
    let r = route_from(env(&full_env())).expect("a full route");
    assert_eq!(r.base_url, "http://127.0.0.1:47300/v1");
    assert_eq!(r.model, "gemma-4");
    assert!(
        !format!("{r:?}").contains(TOKEN),
        "the token is never printed"
    );
}

#[test]
fn route_refuses_a_missing_variable_or_a_token_that_is_not_a_route_token() {
    for missing in [
        "CITRATE_ROUTE_BASE_URL",
        "CITRATE_ROUTE_TOKEN",
        "CITRATE_ROUTE_MODEL",
    ] {
        let e: Vec<_> = full_env()
            .into_iter()
            .filter(|(k, _)| *k != missing)
            .collect();
        let err = route_from(env(&e)).expect_err("refused");
        assert!(err.contains(missing), "{err}");
    }
    let key = format!("{}{}", "sk-", "proj-TESTONLYxxxxxxxxxxxxxxxxxxxxxxxx");
    let mut e = full_env();
    e[1] = ("CITRATE_ROUTE_TOKEN", key.as_str());
    let err = route_from(env(&e)).expect_err("a vendor key is not a route token");
    assert!(
        !err.contains(&key),
        "the refusal never carries the value: {err}"
    );
    let mut e = full_env();
    e[0] = ("CITRATE_ROUTE_BASE_URL", "http://10.0.0.5:47300/v1");
    assert!(route_from(env(&e)).is_err(), "plain http only to loopback");
}

/// Answers each model call from a script, then "(done)".
struct Script(Mutex<Vec<AssistantTurn>>);
impl LlmClient for Script {
    fn complete(&self, _req: &CompletionRequest) -> Result<AssistantTurn, LlmError> {
        let mut t = self.0.lock().unwrap();
        Ok(if t.is_empty() {
            AssistantTurn::text("(done)")
        } else {
            t.remove(0)
        })
    }
}

fn sessions_with(turns: Vec<AssistantTurn>) -> (Arc<SessionManager>, Arc<SidecarSessions>) {
    let script: Arc<dyn LlmClient> = Arc::new(Script(Mutex::new(turns)));
    let mgr = Arc::new(SessionManager::new(
        Arc::new(move |_ep: &sessions::LlmEndpoint| script.clone()),
        Duration::from_secs(5),
    ));
    let route = route_from(env(&full_env())).expect("route");
    let b = Arc::new(SidecarSessions::new(
        mgr.clone(),
        route,
        "You are Hermes.".into(),
    ));
    (mgr, b)
}

/// Runs the sidecar's ACP agent on one end of a pipe and `body` as the client on the other;
/// returns what `body` returned and every `session/update` the client received.
async fn with_agent<F, Fut>(b: Arc<SidecarSessions>, body: F) -> (Value, Vec<Value>)
where
    F: FnOnce(agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Agent>) -> Fut
        + Send
        + 'static,
    Fut: std::future::Future<Output = Result<Value, Error>> + Send,
{
    let (a, c) = tokio::io::duplex(1 << 16);
    let (ar, aw) = tokio::io::split(a);
    let (cr, cw) = tokio::io::split(c);
    let agent = tokio::spawn(serve(
        b as Arc<dyn SessionBuilder>,
        ByteStreams::new(aw.compat_write(), ar.compat()),
    ));
    let updates = Arc::new(Mutex::new(Vec::new()));
    let (u, out) = (updates.clone(), Arc::new(Mutex::new(Value::Null)));
    let o2 = out.clone();
    Client
        .v1()
        .name("test-client")
        .on_receive_notification(
            async move |n: SessionNotification, _cx| {
                u.lock()
                    .unwrap()
                    .push(serde_json::to_value(&n.update).map_err(Error::into_internal_error)?);
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(
            ByteStreams::new(cw.compat_write(), cr.compat()),
            async move |cx| {
                *o2.lock().unwrap() = body(cx).await?;
                Ok(())
            },
        )
        .await
        .expect("the client session ran");
    agent.abort();
    let v = out.lock().unwrap().clone();
    let ups = updates.lock().unwrap().clone();
    (v, ups)
}

async fn open(
    cx: &agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Agent>,
    mcp_servers: Value,
) -> Result<String, Error> {
    cx.send_request(cast::<InitializeRequest>(
        json!({"protocolVersion": 1, "clientCapabilities": {}}),
    ))
    .block_task()
    .await?;
    let new = cx
        .send_request(cast::<NewSessionRequest>(
            json!({"cwd": "/tmp/ws", "mcpServers": mcp_servers}),
        ))
        .block_task()
        .await?;
    Ok(new.session_id.to_string())
}

fn chunks(ups: &[Value]) -> String {
    ups.iter()
        .filter(|u| u["sessionUpdate"] == "agent_message_chunk")
        .filter_map(|u| u.pointer("/content/text").and_then(Value::as_str))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_acp_turn_runs_the_same_gates_as_an_http_turn() {
    // No tool returned this address, so the final-answer deploy-claim check (core#681) must
    // remove it before the client sees the answer, exactly as it does for an HTTP session.
    let addr = "0x52908400098527886E0F7030069857D2E4169EE7";
    let fabricated = format!("All done! Your contract is deployed at {addr}.");
    let (mgr, b) = sessions_with(vec![AssistantTurn::text(&fabricated)]);
    let (stop, ups) = with_agent(b, |cx| async move {
        let sid = open(&cx, json!([])).await?;
        let r = cx
            .send_request(cast::<PromptRequest>(
                json!({"sessionId": sid, "prompt": [{"type": "text", "text": "deploy my token"}]}),
            ))
            .block_task()
            .await?;
        serde_json::to_value(r.stop_reason).map_err(Error::into_internal_error)
    })
    .await;
    assert_eq!(stop, json!("end_turn"));
    let text = chunks(&ups);
    assert!(
        !text.contains(addr),
        "the unchecked claim never reaches the client: {text}"
    );
    assert!(
        text.contains("no contract was deployed"),
        "the check's own statement replaces the claim: {text}"
    );
    // The same metering record an HTTP turn appends.
    let recs = mgr.metering().records().expect("metering records");
    assert_eq!(recs.len(), 1, "one metering record per turn");
}

#[test]
fn session_mcp_servers_take_only_http_entries_with_a_valid_name() {
    let bearer = format!("cgw_{}", "cd".repeat(32));
    let ok = json!([{"type": "http", "name": "citrate", "url": "http://127.0.0.1:47400/mcp",
        "headers": [{"name": "Authorization", "value": format!("Bearer {bearer}")}]}]);
    let cfg = mcp_config_from(&ok).expect("one http server");
    assert_eq!(cfg.servers.len(), 1);
    assert_eq!(cfg.servers[0].name, "citrate");
    assert_eq!(cfg.servers[0].bearer.as_deref(), Some(bearer.as_str()));
    assert!(mcp_config_from(&json!([]))
        .expect("none")
        .servers
        .is_empty());
    for bad in [
        // A command the client names is never started from session/new.
        json!([{"name": "x", "command": "/bin/sh", "args": [], "env": []}]),
        json!([{"type": "sse", "name": "x", "url": "http://127.0.0.1:1/sse", "headers": []}]),
        // Plain http only to loopback.
        json!([{"type": "http", "name": "x", "url": "http://10.0.0.5/mcp", "headers": []}]),
        // A header other than Authorization: Bearer.
        json!([{"type": "http", "name": "x", "url": "http://127.0.0.1:1/mcp", "headers": [{"name": "Cookie", "value": "a=b"}]}]),
        json!([{"type": "http", "name": "Bad Name", "url": "http://127.0.0.1:1/mcp", "headers": []}]),
        json!([{"type": "http", "name": "x", "url": "http://127.0.0.1:1/mcp", "headers": []},
               {"type": "http", "name": "x", "url": "http://127.0.0.1:2/mcp", "headers": []}]),
    ] {
        let err = mcp_config_from(&bad).expect_err("refused");
        assert!(
            !err.contains("a=b"),
            "no header value in the refusal: {err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_whose_mcp_server_is_unreachable_is_refused() {
    let (mgr, b) = sessions_with(vec![]);
    let (v, _) = with_agent(b, |cx| async move {
        // Nothing listens on port 1: the session must not open without the tools it was given.
        let servers = json!([{"type": "http", "name": "citrate", "url": "http://127.0.0.1:1/mcp", "headers": []}]);
        match open(&cx, servers).await {
            Ok(sid) => Ok(json!({"opened": sid})),
            Err(e) => Ok(json!({"refused": e.to_string()})),
        }
    })
    .await;
    assert!(v.get("refused").is_some(), "{v}");
    assert_eq!(mgr.count(), 0, "no sidecar session was made");
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_stop_at_the_sidecar_table_size() {
    let (mgr, b) = sessions_with(vec![]);
    let (v, _) = with_agent(b, |cx| async move {
        let mut opened = 0;
        for _ in 0..sessions::MAX_SESSIONS {
            open(&cx, json!([])).await?;
            opened += 1;
        }
        let extra = open(&cx, json!([])).await;
        Ok(json!({"opened": opened, "extraRefused": extra.is_err()}))
    })
    .await;
    assert_eq!(v["opened"], json!(sessions::MAX_SESSIONS));
    assert_eq!(
        v["extraRefused"],
        json!(true),
        "never evicts a live ACP session"
    );
    assert_eq!(mgr.count(), sessions::MAX_SESSIONS);
}

/// A real streamable-HTTP MCP server (the agent-mcp-host fixture) that records the Authorization
/// header of every request. Returns its URL and the record.
fn start_recording_mcp_server() -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    use axum::response::IntoResponse;
    type Fx = Arc<Mutex<fixture_logic::Fixture>>;
    type Seen = Arc<Mutex<Vec<Option<String>>>>;
    async fn endpoint(
        axum::extract::State((fx, seen)): axum::extract::State<(Fx, Seen)>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        seen.lock().unwrap().push(auth);
        let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
            return axum::http::StatusCode::BAD_REQUEST.into_response();
        };
        let is_init = msg["method"] == "initialize";
        let out = fx.lock().unwrap().handle(&msg).into_iter().next();
        match out {
            Some(fixture_logic::Out::Msg(v)) => {
                let mut r = ([("content-type", "application/json")], v.to_string()).into_response();
                if is_init {
                    r.headers_mut()
                        .insert("mcp-session-id", "acp-fx".parse().unwrap());
                }
                r
            }
            Some(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            None => axum::http::StatusCode::ACCEPTED.into_response(),
        }
    }
    let fx: Fx = Arc::new(Mutex::new(fixture_logic::Fixture::new(None, false)));
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let state = (fx, seen.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let _ = tx.send(l.local_addr().expect("addr"));
            let app = axum::Router::new()
                .route("/mcp", axum::routing::post(endpoint))
                .with_state(state);
            let _ = axum::serve(l, app).await;
        });
    });
    (format!("http://{}/mcp", rx.recv().expect("addr")), seen)
}

/// Reviewer-H on #131: the session's own MCP host must be on the CALL path (registry_for) and in
/// its taint, not only in what is offered.
#[tokio::test(flavor = "multi_thread")]
async fn an_acp_session_calls_its_own_mcp_server_with_its_bearer() {
    let (url, seen) = start_recording_mcp_server();
    let bearer = format!("cgw_{}", "ef".repeat(32));
    let call = AssistantTurn::tools(vec![citrate_agent_loop::ToolCall {
        id: "c1".into(),
        name: "mcp__citrate__echo".into(),
        arguments: json!({"text": "from acp"}).to_string(),
    }]);
    let (mgr, b) = sessions_with(vec![call, AssistantTurn::text("done")]);
    let servers = json!([{"type": "http", "name": "citrate", "url": url,
        "headers": [{"name": "Authorization", "value": format!("Bearer {bearer}")}]}]);
    let (stop, ups) = with_agent(b, |cx| async move {
        let sid = open(&cx, servers).await?;
        let r = cx
            .send_request(cast::<PromptRequest>(
                json!({"sessionId": sid, "prompt": [{"type": "text", "text": "echo it"}]}),
            ))
            .block_task()
            .await?;
        serde_json::to_value(r.stop_reason).map_err(Error::into_internal_error)
    })
    .await;
    assert_eq!(stop, json!("end_turn"));
    let result = ups
        .iter()
        .find(|u| u["sessionUpdate"] == "tool_call_update" && u["toolCallId"] == "c1")
        .unwrap_or_else(|| panic!("a tool_call_update for c1: {ups:?}"));
    assert_eq!(result["status"], json!("completed"), "{result}");
    assert!(
        result.to_string().contains("echo: from acp"),
        "the server's answer: {result}"
    );
    let auth = seen.lock().unwrap().clone();
    let want = format!("Bearer {bearer}");
    assert!(auth.len() >= 3, "handshake, list and call: {auth:?}");
    assert!(
        auth.iter().all(|a| a.as_deref() == Some(want.as_str())),
        "{auth:?}"
    );
    // MCP output is untrusted: the sidecar session is tainted by that server's tool.
    let id = mgr
        .list()
        .first()
        .map(|s| s.id.clone())
        .expect("one sidecar session");
    let sources = mgr
        .get(&id)
        .expect("session")
        .taint()
        .sources()
        .expect("readable");
    assert!(sources.iter().any(|s| s.contains("citrate")), "{sources:?}");
}
