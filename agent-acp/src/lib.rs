//! citrate-agent-acp (L1-WP07a, planset v060 lanes/L1_AGENT_RUNTIME.md WP07; slices on #123):
//! Hermes as an Agent Client Protocol agent.
//!
//! The ACP SDK's `Agent` role (`agent-client-protocol` =5.6.1, the release Citrate Core's host
//! pins) in front of the sidecar's own turn loop (`citrate_agent_loop::run_turn_with`). A
//! [`SessionBuilder`] hands each new session its loop config, options, model and tools, so the
//! sidecar (WP07b) gives ACP sessions the same loop, tools and gates as its HTTP sessions.
//!
//! - `initialize`: no auth methods (Hermes reaches models through Core's proxy and never takes a
//!   key); `loadSession` only when the builder keeps histories (WP07c).
//! - `session/load`: the builder's saved history, replayed as `session/update`, then resumed.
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
    LoadSessionRequest, LoadSessionResponse, NewSessionRequest, NewSessionResponse, PromptRequest,
    PromptResponse, SessionNotification,
};
use agent_client_protocol::{Agent, ConnectTo, Error};
use citrate_agent_loop::{
    run_turn_with, Event, EventSink, LlmClient, LoopConfig, Message, Role, RunOutcome, StopFlag,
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
    /// L1-WP07c: whether this builder keeps session histories. `initialize` advertises
    /// `loadSession` only when it does.
    fn keeps_history(&self) -> bool {
        false
    }
    /// Keep session `id`'s history; called after each turn. The default keeps nothing.
    fn save(&self, id: &str, history: &[Message]) {
        let _ = (id, history);
    }
    /// Session `id`'s saved history, if this builder kept one.
    fn load(&self, id: &str) -> Option<Vec<Message>> {
        let _ = id;
        None
    }
}

/// Process-wide session counter: with the process id and start time it makes ids that differ
/// across agents and processes, so a saved history is never loaded into another session.
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

fn new_session_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = NEXT_SESSION.fetch_add(1, SeqCst);
    format!("hermes-{:x}-{:x}-{n}", std::process::id(), nanos)
}

/// Add a live session unless the process already holds [`MAX_SESSIONS`]; one guard for both.
/// A session already registered under `id` is returned instead of being replaced (two loads of
/// one id share one session). `None`: the cap is reached.
fn add_capped(sessions: &Sessions, id: &str, live: Arc<Live>) -> Option<Arc<Live>> {
    let mut all = sessions_of(sessions);
    if let Some(existing) = all.get(id) {
        return Some(existing.clone());
    }
    if all.len() >= MAX_SESSIONS {
        return None;
    }
    all.insert(id.to_string(), live.clone());
    Some(live)
}

fn replay_update(m: &Message) -> Option<Value> {
    if m.content.is_empty() {
        return None;
    }
    let kind = match m.role {
        Role::User => "user_message_chunk",
        Role::Assistant => "agent_message_chunk",
        _ => return None,
    };
    Some(json!({"sessionUpdate": kind, "content": {"type": "text", "text": m.content}}))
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
    let (s_new, s_prompt, s_cancel, s_load) = (
        sessions.clone(),
        sessions.clone(),
        sessions.clone(),
        sessions,
    );
    let (b_init, b_new, b_load, b_prompt) =
        (builder.clone(), builder.clone(), builder.clone(), builder);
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
                if b_init.keeps_history() {
                    resp["agentCapabilities"]["loadSession"] = json!(true);
                }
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
                let built = match b_new.build(&ns) {
                    Ok(b) => b,
                    Err(why) => {
                        return responder
                            .respond_with_error(Error::internal_error().data(json!(why)))
                    }
                };
                let sid = new_session_id();
                let live = Live {
                    built,
                    history: Mutex::new(Vec::new()),
                    stop: Mutex::new(StopFlag::default()),
                    busy: AtomicBool::new(false),
                };
                // The cap is checked again where the session is added, under one guard, so two
                // concurrent session/new calls never pass it together.
                if add_capped(&s_new, &sid, Arc::new(live)).is_none() {
                    return responder.respond_with_error(
                        Error::internal_error().data(json!("too many sessions")),
                    );
                }
                responder.respond(cast::<NewSessionResponse>(json!({"sessionId": sid}))?)
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            // L1-WP07c: resume a session from its saved history; its turns are replayed as
            // session/update before the answer, as ACP asks.
            async move |req: LoadSessionRequest, responder, cx| {
                let v = serde_json::to_value(&req).map_err(Error::into_internal_error)?;
                let sid = v["sessionId"].as_str().unwrap_or_default().to_string();
                let existing = sessions_of(&s_load).get(&sid).cloned();
                let live = match existing {
                    Some(l) => l,
                    None => {
                        let Some(history) = b_load.load(&sid) else {
                            return responder.respond_with_error(
                                Error::invalid_params().data(json!("unknown session")),
                            );
                        };
                        let ns = NewSession {
                            cwd: PathBuf::from(v["cwd"].as_str().unwrap_or_default()),
                            mcp_servers: v.get("mcpServers").cloned().unwrap_or_else(|| json!([])),
                        };
                        let built = match b_load.build(&ns) {
                            Ok(b) => b,
                            Err(why) => {
                                return responder
                                    .respond_with_error(Error::internal_error().data(json!(why)))
                            }
                        };
                        let live = Arc::new(Live {
                            built,
                            history: Mutex::new(history),
                            stop: Mutex::new(StopFlag::default()),
                            busy: AtomicBool::new(false),
                        });
                        match add_capped(&s_load, &sid, live) {
                            Some(l) => l,
                            None => {
                                return responder.respond_with_error(
                                    Error::internal_error().data(json!("too many sessions")),
                                )
                            }
                        }
                    }
                };
                let turns = live
                    .history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                for u in turns.iter().filter_map(replay_update) {
                    cx.send_notification(cast::<SessionNotification>(
                        json!({"sessionId": sid, "update": u}),
                    )?)?;
                }
                responder.respond(cast::<LoadSessionResponse>(json!({}))?)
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
                    sid: sid.clone(),
                    streamed: AtomicBool::new(false),
                };
                let keep = b_prompt.clone();
                cx.spawn(async move {
                    let l2 = live.clone();
                    let ran = tokio::task::spawn_blocking(move || {
                        let mut history = l2.history.lock().unwrap_or_else(|e| e.into_inner());
                        let b = &l2.built;
                        let outcome = match &b.turn {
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
                        };
                        // L1-WP07c: the builder keeps the history for session/load.
                        keep.save(&sid, &history);
                        outcome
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
