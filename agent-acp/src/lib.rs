//! citrate-agent-acp (L1-WP07a, planset v060 lanes/L1_AGENT_RUNTIME.md WP07; slices on #123):
//! Hermes as an Agent Client Protocol agent.
//!
//! The ACP SDK's `Agent` role (`agent-client-protocol` =5.6.1, the release Citrate Core's host
//! pins) in front of the sidecar's own turn loop (`citrate_agent_loop::run_turn_with`). A
//! [`SessionBuilder`] hands each new session its loop config, options, model and tools, so the
//! sidecar (WP07b) gives ACP sessions the same loop, tools and gates as its HTTP sessions.
//!
//! - `initialize`: no auth methods (Hermes reaches models through Core's proxy and never takes a
//!   key); `loadSession` is not claimed until `session/load` is served (WP07c).
//! - `authenticate`: always refused, and the refusal never carries what was sent.
//! - `session/new`: the builder makes the session from its `cwd` and `mcpServers`.
//! - `session/prompt`: the text blocks, joined, run one loop turn on a blocking thread; the loop's
//!   events stream as `session/update` (message chunks, `tool_call`, `tool_call_update`, `plan`);
//!   the outcome is the stop reason (`end_turn`, `max_turn_requests`, `cancelled`) or an error.
//! - `session/cancel`: stops the running turn before its next model call or tool run.
//!
//! `citrate-agent-sidecar --acp` (WP07b) serves this agent over stdio.

use agent_client_protocol::v1::schema::{
    AuthenticateRequest, CancelNotification, InitializeRequest, InitializeResponse,
    NewSessionRequest, NewSessionResponse, PromptRequest, PromptResponse, SessionNotification,
};
use agent_client_protocol::{Agent, ConnectTo, Error};
use citrate_agent_loop::{
    run_turn_with, Event, EventSink, LlmClient, LoopConfig, Message, RunOutcome, StopFlag,
    ToolRegistry, TurnOptions,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

/// The most live sessions one agent process holds.
pub const MAX_SESSIONS: usize = 16;
/// The name this agent gives in `initialize`.
pub const AGENT_NAME: &str = "citrate-hermes";

/// What `session/new` asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct NewSession {
    pub cwd: PathBuf,
    /// The `mcpServers` array as the client sent it.
    pub mcp_servers: Value,
}

/// One session's loop: the same pieces an HTTP session runs with.
pub struct BuiltSession {
    pub cfg: LoopConfig,
    pub opts: TurnOptions,
    pub llm: Arc<dyn LlmClient>,
    pub tools: Arc<ToolRegistry>,
    /// L1-WP07b: runs each turn in place of the bare loop over the parts above. The sidecar sets
    /// it so an ACP turn goes through the same gates as an HTTP turn (deploy guard, final-answer
    /// claim check, metering). `None`: the turn is `run_turn_with` over `cfg`, `opts`, `llm` and
    /// `tools`.
    pub turn: Option<Arc<dyn TurnRunner>>,
}

/// L1-WP07b: one prompt turn of a session, run by the builder that made it.
pub trait TurnRunner: Send + Sync {
    /// Run one turn: append to `history`, stream events to `sink`, stop before the next model
    /// call or tool run once `stop` is set.
    fn run(
        &self,
        sink: &dyn EventSink,
        stop: &StopFlag,
        history: &mut Vec<Message>,
        text: &str,
    ) -> RunOutcome;
}

/// Makes a session's loop. The sidecar implements it from the same path as its HTTP sessions.
pub trait SessionBuilder: Send + Sync {
    /// `Err(reason)` refuses the session; the reason is sent to the client.
    fn build(&self, s: &NewSession) -> Result<BuiltSession, String>;
}

struct Live {
    built: BuiltSession,
    history: Mutex<Vec<Message>>,
    /// The running turn's stop flag (a fresh one per turn).
    stop: Mutex<StopFlag>,
    busy: AtomicBool,
}

type Sessions = Arc<Mutex<HashMap<String, Arc<Live>>>>;

fn cast<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, Error> {
    serde_json::from_value(v).map_err(Error::into_internal_error)
}

fn sessions_of(s: &Sessions) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Live>>> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// Streams one turn's loop events to the client as `session/update`.
struct AcpSink {
    cx: agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Client>,
    sid: String,
    streamed: AtomicBool,
}

impl AcpSink {
    fn send(&self, update: Value) {
        if let Ok(n) = cast::<SessionNotification>(json!({"sessionId": self.sid, "update": update}))
        {
            // A client that went away ends the connection; the turn still finishes on its own.
            let _ = self.cx.send_notification(n);
        }
    }
    fn chunk(&self, text: &str) {
        self.send(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}));
    }
}

/// The `session/update` for one loop event, or `None` for events ACP has no update for.
pub fn update_for(ev: &Event) -> Option<Value> {
    match ev {
        Event::AssistantDelta { text, .. } if !text.is_empty() => Some(
            json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}),
        ),
        Event::ToolCall { call, .. } => {
            let input = serde_json::from_str::<Value>(&call.arguments)
                .unwrap_or_else(|_| Value::String(call.arguments.clone()));
            Some(
                json!({"sessionUpdate": "tool_call", "toolCallId": call.id, "title": call.name,
                "kind": "other", "status": "in_progress", "rawInput": input}),
            )
        }
        Event::ToolResult {
            call_id,
            status,
            content,
            ..
        } => Some(json!({
            "sessionUpdate": "tool_call_update", "toolCallId": call_id,
            "status": if *status == "ok" { "completed" } else { "failed" },
            "content": [{"type": "content", "content": {"type": "text", "text": content}}]
        })),
        Event::Plan { steps } => Some(json!({"sessionUpdate": "plan", "entries": steps.iter()
            .map(|s| json!({"content": s, "priority": "medium", "status": "pending"})).collect::<Vec<_>>()})),
        _ => None,
    }
}

impl EventSink for AcpSink {
    fn emit(&self, ev: Event) {
        match &ev {
            Event::AssistantDelta { text, .. } if !text.is_empty() => {
                self.streamed.store(true, SeqCst)
            }
            // A model that answered without streaming: its whole answer is one chunk.
            Event::Final { content } if !self.streamed.load(SeqCst) && !content.is_empty() => {
                self.chunk(content);
                return;
            }
            _ => {}
        }
        if let Some(u) = update_for(&ev) {
            self.send(u);
        }
    }
}

/// The prompt's text blocks, joined by newlines (other block kinds are not read in WP07a).
pub fn prompt_text(prompt: &Value) -> String {
    prompt
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// The ACP stop reason for a loop outcome; `Err` for a failed turn.
pub fn stop_reason(outcome: &RunOutcome) -> Result<&'static str, String> {
    match outcome {
        RunOutcome::Answered(_) => Ok("end_turn"),
        RunOutcome::StepLimit => Ok("max_turn_requests"),
        RunOutcome::Stopped => Ok("cancelled"),
        RunOutcome::Failed(why) => Err(why.clone()),
    }
}

/// Serve one ACP client on `transport` until it disconnects.
pub async fn serve(
    builder: Arc<dyn SessionBuilder>,
    transport: impl ConnectTo<Agent> + 'static,
) -> Result<(), Error> {
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let next = Arc::new(AtomicU64::new(1));
    let (s_new, s_prompt, s_cancel) = (sessions.clone(), sessions.clone(), sessions);
    Agent
        .v1()
        .name(AGENT_NAME)
        .on_receive_request(
            // ACP has one stable protocol version (1); the agent answers with it.
            async move |_req: InitializeRequest, responder, _cx| {
                let mut resp = serde_json::to_value(InitializeResponse::new(
                    agent_client_protocol::schema::ProtocolVersion::LATEST,
                ))
                .map_err(Error::into_internal_error)?;
                resp["authMethods"] = json!([]);
                resp["agentInfo"] =
                    json!({"name": AGENT_NAME, "version": env!("CARGO_PKG_VERSION")});
                responder.respond(cast::<InitializeResponse>(resp)?)
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            // Hermes has no sign-in of its own: never accept, never echo what was sent.
            async move |_req: AuthenticateRequest, responder, _cx| {
                responder.respond_with_error(Error::invalid_params())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |req: NewSessionRequest, responder, _cx| {
                let v = serde_json::to_value(&req).map_err(Error::into_internal_error)?;
                let ns = NewSession {
                    cwd: PathBuf::from(v["cwd"].as_str().unwrap_or_default()),
                    mcp_servers: v.get("mcpServers").cloned().unwrap_or_else(|| json!([])),
                };
                if sessions_of(&s_new).len() >= MAX_SESSIONS {
                    return responder.respond_with_error(
                        Error::internal_error().data(json!("too many sessions")),
                    );
                }
                let built = match builder.build(&ns) {
                    Ok(b) => b,
                    Err(why) => {
                        return responder
                            .respond_with_error(Error::internal_error().data(json!(why)))
                    }
                };
                let sid = format!("hermes-{}", next.fetch_add(1, SeqCst));
                let live = Live {
                    built,
                    history: Mutex::new(Vec::new()),
                    stop: Mutex::new(StopFlag::default()),
                    busy: AtomicBool::new(false),
                };
                {
                    // The cap is checked again where the session is added, under one guard, so
                    // two concurrent session/new calls never pass it together.
                    let mut all = sessions_of(&s_new);
                    if all.len() >= MAX_SESSIONS {
                        drop(all);
                        return responder.respond_with_error(
                            Error::internal_error().data(json!("too many sessions")),
                        );
                    }
                    all.insert(sid.clone(), Arc::new(live));
                }
                responder.respond(cast::<NewSessionResponse>(json!({"sessionId": sid}))?)
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |n: CancelNotification, _cx| {
                if let Some(live) = sessions_of(&s_cancel).get(&n.session_id.to_string()) {
                    live.stop.lock().unwrap_or_else(|e| e.into_inner()).stop();
                }
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .on_receive_request(
            async move |req: PromptRequest, responder, cx| {
                let sid = req.session_id.to_string();
                let Some(live) = sessions_of(&s_prompt).get(&sid).cloned() else {
                    return responder.respond_with_error(
                        Error::invalid_params().data(json!("unknown session")),
                    );
                };
                if live.busy.swap(true, SeqCst) {
                    return responder.respond_with_error(
                        Error::invalid_request().data(json!("a turn is already running")),
                    );
                }
                let text = prompt_text(
                    &serde_json::to_value(&req.prompt).map_err(Error::into_internal_error)?,
                );
                let stop = StopFlag::default();
                *live.stop.lock().unwrap_or_else(|e| e.into_inner()) = stop.clone();
                let sink = AcpSink {
                    cx: cx.clone(),
                    sid,
                    streamed: AtomicBool::new(false),
                };
                cx.spawn(async move {
                    let l2 = live.clone();
                    let ran = tokio::task::spawn_blocking(move || {
                        let mut history = l2.history.lock().unwrap_or_else(|e| e.into_inner());
                        let b = &l2.built;
                        match &b.turn {
                            Some(t) => t.run(&sink, &stop, &mut history, &text),
                            None => run_turn_with(
                                &b.cfg,
                                &b.opts,
                                b.llm.as_ref(),
                                b.tools.as_ref(),
                                &sink,
                                &stop,
                                &mut history,
                                &text,
                            ),
                        }
                    })
                    .await;
                    live.busy.store(false, SeqCst);
                    let outcome = ran.map_err(Error::into_internal_error)?;
                    match stop_reason(&outcome) {
                        Ok(reason) => responder
                            .respond(cast::<PromptResponse>(json!({"stopReason": reason}))?),
                        Err(why) => {
                            responder.respond_with_error(Error::internal_error().data(json!(why)))
                        }
                    }
                })
            },
            agent_client_protocol::on_receive_request!(),
        )
        .connect_to(transport)
        .await
}
