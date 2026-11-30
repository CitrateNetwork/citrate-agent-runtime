//! L1-WP07a (planset v060, lanes/L1_AGENT_RUNTIME.md WP07; slices on citrate-agent-runtime #123):
//! Hermes as an ACP agent. Every test drives the agent over the real ACP wire (an in-process
//! duplex pipe) from the SDK's own `Client` role, with a scripted model.
use agent_acp::{serve, BuiltSession, NewSession, SessionBuilder};
use agent_client_protocol::v1::schema::{
    AuthenticateRequest, CancelNotification, InitializeRequest, NewSessionRequest, PromptRequest,
    SessionNotification,
};
use agent_client_protocol::{ByteStreams, Client, Error};
use citrate_agent_loop::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

fn cast<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).expect("a valid ACP message")
}

/// Answers each model call from a script (repeating the last turn when it runs out) and counts calls.
struct Scripted {
    turns: Vec<AssistantTurn>,
    calls: Mutex<usize>,
    /// The messages of the latest model request (WP07c: a loaded session's history reaches it).
    last: Mutex<Vec<Message>>,
}
impl LlmClient for Scripted {
    fn complete(&self, req: &CompletionRequest) -> Result<AssistantTurn, LlmError> {
        *self.last.lock().unwrap() = req.messages.clone();
        let mut n = self.calls.lock().unwrap();
        let t = self
            .turns
            .get(*n)
            .or(self.turns.last())
            .cloned()
            .unwrap_or_else(|| AssistantTurn::text(""));
        *n += 1;
        Ok(t)
    }
}

struct Fixed(&'static str);
impl ToolHost for Fixed {
    fn execute(&self, _c: &ToolCall) -> ToolOutcome {
        ToolOutcome::Ok(self.0.into())
    }
}

/// A builder like the sidecar's: one model, one core tool, the loop's own step budget of 8.
struct Builder {
    llm: Arc<Scripted>,
    seen: Mutex<Vec<NewSession>>,
    /// WP07c: a history store, as the sidecar keeps one; `None` keeps nothing.
    store: Option<Mutex<std::collections::HashMap<String, Vec<Message>>>>,
}
impl SessionBuilder for Builder {
    fn keeps_history(&self) -> bool {
        self.store.is_some()
    }
    fn save(&self, id: &str, history: &[Message]) {
        if let Some(s) = &self.store {
            s.lock().unwrap().insert(id.to_string(), history.to_vec());
        }
    }
    fn load(&self, id: &str) -> Option<Vec<Message>> {
        self.store.as_ref()?.lock().unwrap().get(id).cloned()
    }
    fn build(&self, s: &NewSession) -> Result<BuiltSession, String> {
        self.seen.lock().unwrap().push(s.clone());
        let spec = ToolSpec {
            name: "node_status".into(),
            description: "Read the node's block height.".into(),
            parameters: json!({"type": "object"}),
            host: HostKind::Core,
            annotations: Default::default(),
        };
        Ok(BuiltSession {
            cfg: LoopConfig {
                model: "m".into(),
                system_prompt: "You are Hermes.".into(),
                max_steps: 8,
                max_tool_calls_per_step: 4,
                max_tokens: 256,
            },
            opts: TurnOptions::default(),
            llm: self.llm.clone(),
            tools: Arc::new(
                ToolRegistry::new(vec![spec])
                    .with_host(HostKind::Core, Arc::new(Fixed("height 5"))),
            ),
            turn: None,
        })
    }
}

fn builder(turns: Vec<AssistantTurn>) -> Arc<Builder> {
    Arc::new(Builder {
        llm: Arc::new(Scripted {
            turns,
            calls: Mutex::new(0),
            last: Mutex::new(vec![]),
        }),
        seen: Mutex::new(vec![]),
        store: None,
    })
}

fn builder_with_store(turns: Vec<AssistantTurn>) -> Arc<Builder> {
    Arc::new(Builder {
        llm: Arc::new(Scripted {
            turns,
            calls: Mutex::new(0),
            last: Mutex::new(vec![]),
        }),
        seen: Mutex::new(vec![]),
        store: Some(Mutex::new(Default::default())),
    })
}

fn tool(id: &str, name: &str) -> AssistantTurn {
    AssistantTurn::tools(vec![ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: "{}".into(),
    }])
}

/// Runs the agent on one end of a pipe and `body` as the client on the other; returns what `body`
/// returned and every `session/update` the client received.
async fn with_agent<F, Fut>(b: Arc<Builder>, body: F) -> (Value, Vec<Value>)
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

async fn init_and_new(
    cx: &agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Agent>,
) -> Result<(Value, String), Error> {
    let init = cx
        .send_request(cast::<InitializeRequest>(
            json!({"protocolVersion": 1, "clientCapabilities": {}}),
        ))
        .block_task()
        .await?;
    let init = serde_json::to_value(&init).map_err(Error::into_internal_error)?;
    let new = cx
        .send_request(cast::<NewSessionRequest>(
            json!({"cwd": "/tmp/ws", "mcpServers": []}),
        ))
        .block_task()
        .await?;
    Ok((init, new.session_id.to_string()))
}

async fn prompt(
    cx: &agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Agent>,
    sid: &str,
    text: &str,
) -> Result<Value, Error> {
    let r = cx
        .send_request(cast::<PromptRequest>(
            json!({"sessionId": sid, "prompt": [{"type": "text", "text": text}]}),
        ))
        .block_task()
        .await?;
    serde_json::to_value(r.stop_reason).map_err(Error::into_internal_error)
}

#[tokio::test(flavor = "multi_thread")]
async fn initialize_is_keyless() {
    let (init, _) = with_agent(builder(vec![]), |cx| async move {
        Ok(init_and_new(&cx).await?.0)
    })
    .await;
    let methods = init.get("authMethods").cloned().unwrap_or(json!([]));
    assert_eq!(
        methods,
        json!([]),
        "no sign-in method: Hermes reaches models through core's proxy"
    );
    // session/load is served from WP07c; until then the agent does not claim it.
    assert_ne!(
        init.pointer("/agentCapabilities/loadSession"),
        Some(&json!(true)),
        "{init}"
    );
    assert_eq!(init["protocolVersion"], json!(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticate_with_key_shape_refused() {
    let key = format!("{}{}", "sk-ant-", "api03-TESTONLYxxxxxxxxxxxxxxxxxxxx");
    let k2 = key.clone();
    let (v, _) = with_agent(builder(vec![]), |cx| async move {
        init_and_new(&cx).await?;
        let r = cx
            .send_request(cast::<AuthenticateRequest>(json!({"methodId": k2})))
            .block_task()
            .await;
        Ok(match r {
            Ok(_) => json!({"accepted": true}),
            Err(e) => {
                json!({"accepted": false, "error": serde_json::to_value(&e).unwrap_or(Value::Null)})
            }
        })
    })
    .await;
    assert_eq!(v["accepted"], json!(false), "{v}");
    assert!(
        !v.to_string().contains(&key),
        "the refusal never echoes the value: {v}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_runs_loop_with_same_step_budget() {
    // A model that never stops calling tools: the loop's own budget of 8 steps ends the turn.
    let b = builder(vec![tool("c", "node_status")]);
    let llm = b.llm.clone();
    let (stop, _) = with_agent(b.clone(), |cx| async move {
        let (_, sid) = init_and_new(&cx).await?;
        prompt(&cx, &sid, "loop forever").await
    })
    .await;
    assert_eq!(stop, json!("max_turn_requests"));
    assert_eq!(
        *llm.calls.lock().unwrap(),
        8,
        "the same step budget as the HTTP sessions"
    );
    let seen = b.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].cwd, std::path::PathBuf::from("/tmp/ws"));
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_calls_surface_as_acp_tool_call_updates() {
    let b = builder(vec![
        tool("c1", "node_status"),
        AssistantTurn::text("Your node is at height 5."),
    ]);
    let (stop, ups) = with_agent(b, |cx| async move {
        let (_, sid) = init_and_new(&cx).await?;
        prompt(&cx, &sid, "what is my height?").await
    })
    .await;
    assert_eq!(stop, json!("end_turn"));
    let kinds: Vec<&str> = ups
        .iter()
        .filter_map(|u| u["sessionUpdate"].as_str())
        .collect();
    let call = ups
        .iter()
        .find(|u| u["sessionUpdate"] == "tool_call")
        .expect("a tool_call update");
    assert_eq!(call["toolCallId"], "c1");
    assert_eq!(call["title"], "node_status");
    let done = ups
        .iter()
        .find(|u| u["sessionUpdate"] == "tool_call_update")
        .expect("a tool_call_update");
    assert_eq!(done["toolCallId"], "c1");
    assert_eq!(done["status"], "completed");
    assert!(done.to_string().contains("height 5"), "{done}");
    let text: String = ups
        .iter()
        .filter(|u| u["sessionUpdate"] == "agent_message_chunk")
        .filter_map(|u| u.pointer("/content/text").and_then(Value::as_str))
        .collect();
    assert_eq!(text, "Your node is at height 5.", "{kinds:?}");
    let first_call = kinds.iter().position(|k| *k == "tool_call").unwrap();
    let first_chunk = kinds
        .iter()
        .position(|k| *k == "agent_message_chunk")
        .unwrap();
    assert!(
        first_call < first_chunk,
        "updates arrive in loop order: {kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prompt_for_an_unknown_session_is_an_error() {
    let (v, _) = with_agent(builder(vec![]), |cx| async move {
        init_and_new(&cx).await?;
        Ok(json!(prompt(&cx, "no-such-session", "hi").await.is_err()))
    })
    .await;
    assert_eq!(v, json!(true));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_ends_the_turn_as_cancelled() {
    // A model that keeps calling tools, slowly: session/cancel stops the loop before its budget.
    struct Slow(Mutex<usize>);
    impl LlmClient for Slow {
        fn complete(&self, _r: &CompletionRequest) -> Result<AssistantTurn, LlmError> {
            *self.0.lock().unwrap() += 1;
            std::thread::sleep(std::time::Duration::from_millis(150));
            Ok(tool("c", "node_status"))
        }
    }
    struct SlowBuilder(Arc<Slow>);
    impl SessionBuilder for SlowBuilder {
        fn build(&self, s: &NewSession) -> Result<BuiltSession, String> {
            let mut b = builder(vec![]).build(s)?;
            b.llm = self.0.clone();
            Ok(b)
        }
    }
    let slow = Arc::new(Slow(Mutex::new(0)));
    let (a, c) = tokio::io::duplex(1 << 16);
    let (ar, aw) = tokio::io::split(a);
    let (cr, cw) = tokio::io::split(c);
    let agent = tokio::spawn(serve(
        Arc::new(SlowBuilder(slow.clone())) as Arc<dyn SessionBuilder>,
        ByteStreams::new(aw.compat_write(), ar.compat()),
    ));
    let stop = Arc::new(Mutex::new(Value::Null));
    let s2 = stop.clone();
    Client
        .v1()
        .name("test-client")
        .connect_with(
            ByteStreams::new(cw.compat_write(), cr.compat()),
            async move |cx| {
                let (_, sid) = init_and_new(&cx).await?;
                let sent = cx.send_request(cast::<PromptRequest>(
                    json!({"sessionId": sid, "prompt": [{"type": "text", "text": "go"}]}),
                ));
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                cx.send_notification(cast::<CancelNotification>(json!({"sessionId": sid})))?;
                let r = sent.block_task().await?;
                *s2.lock().unwrap() =
                    serde_json::to_value(r.stop_reason).map_err(Error::into_internal_error)?;
                Ok(())
            },
        )
        .await
        .expect("client ran");
    agent.abort();
    assert_eq!(*stop.lock().unwrap(), json!("cancelled"));
    assert!(
        *slow.0.lock().unwrap() < 8,
        "stopped before the step budget"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_cap_is_enforced() {
    let (v, _) = with_agent(builder(vec![]), |cx| async move {
        // init_and_new opens the first session.
        init_and_new(&cx).await?;
        let mut ok = 1;
        for _ in 1..agent_acp::MAX_SESSIONS + 2 {
            let r = cx
                .send_request(cast::<NewSessionRequest>(
                    json!({"cwd": "/tmp/ws", "mcpServers": []}),
                ))
                .block_task()
                .await;
            if r.is_ok() {
                ok += 1;
            }
        }
        Ok(json!(ok))
    })
    .await;
    assert_eq!(v, json!(agent_acp::MAX_SESSIONS));
}

// ---------------------------------------------------------------------------------------------
// L1-WP07c: session/load from the saved history
// ---------------------------------------------------------------------------------------------

async fn load(
    cx: &agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Agent>,
    sid: &str,
) -> Result<(), Error> {
    cx.send_request(
        cast::<agent_client_protocol::v1::schema::LoadSessionRequest>(
            json!({"sessionId": sid, "cwd": "/tmp/ws", "mcpServers": []}),
        ),
    )
    .block_task()
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn initialize_advertises_load_only_with_a_store() {
    let (init, _) = with_agent(builder_with_store(vec![]), |cx| async move {
        Ok(init_and_new(&cx).await?.0)
    })
    .await;
    assert_eq!(
        init.pointer("/agentCapabilities/loadSession"),
        Some(&json!(true)),
        "{init}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_load_resumes_saved_history() {
    let b = builder_with_store(vec![AssistantTurn::text("Noted: 42.")]);
    // First connection: one turn, then the client goes away.
    let (sid, _) = with_agent(b.clone(), |cx| async move {
        let (_, sid) = init_and_new(&cx).await?;
        prompt(&cx, &sid, "remember 42").await?;
        Ok(json!(sid))
    })
    .await;
    let sid = sid.as_str().expect("a session id").to_string();
    // Second connection (as after a restart of the client): load it, then ask again.
    let s2 = sid.clone();
    let (stop, ups) = with_agent(b.clone(), |cx| async move {
        cx.send_request(cast::<InitializeRequest>(
            json!({"protocolVersion": 1, "clientCapabilities": {}}),
        ))
        .block_task()
        .await?;
        load(&cx, &s2).await?;
        prompt(&cx, &s2, "what did I ask you to remember?").await
    })
    .await;
    assert_eq!(stop, json!("end_turn"));
    let replay: Vec<(String, String)> = ups
        .iter()
        .filter_map(|u| {
            Some((
                u["sessionUpdate"].as_str()?.to_string(),
                u.pointer("/content/text")?.as_str()?.to_string(),
            ))
        })
        .collect();
    assert_eq!(
        replay[0],
        ("user_message_chunk".to_string(), "remember 42".to_string()),
        "{replay:?}"
    );
    assert_eq!(
        replay[1],
        ("agent_message_chunk".to_string(), "Noted: 42.".to_string()),
        "{replay:?}"
    );
    let seen: Vec<String> = b
        .llm
        .last
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.content.clone())
        .collect();
    assert!(
        seen.iter().any(|c| c == "remember 42"),
        "the loaded history reaches the model: {seen:?}"
    );
    assert!(seen.iter().any(|c| c == "Noted: 42."), "{seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn load_of_an_unknown_session_is_an_error() {
    let (v, _) = with_agent(builder_with_store(vec![]), |cx| async move {
        init_and_new(&cx).await?;
        Ok(json!(load(&cx, "hermes-never-made").await.is_err()))
    })
    .await;
    assert_eq!(v, json!(true));
}

#[tokio::test(flavor = "multi_thread")]
async fn session_ids_differ_across_agent_processes() {
    // Two agents (as two processes would be) never hand out the same id, so a saved history is
    // never loaded into another session.
    let (a, _) = with_agent(builder(vec![]), |cx| async move {
        Ok(json!(init_and_new(&cx).await?.1))
    })
    .await;
    let (b, _) = with_agent(builder(vec![]), |cx| async move {
        Ok(json!(init_and_new(&cx).await?.1))
    })
    .await;
    assert_ne!(a, b);
}
