//! L1-WP07b (planset v060, lanes/L1_AGENT_RUNTIME.md WP07; slices on citrate-agent-runtime #123):
//! `citrate-agent-sidecar --acp`, Hermes as an Agent Client Protocol agent over stdio.
//!
//! Citrate Core spawns the binary with `--acp` as its only argument and speaks ACP on the child's
//! stdin and stdout (`agent-acp`, SDK `=5.6.1`). Without the flag the binary is the HTTP control
//! plane, as before (CH-12). Each ACP session is a sidecar session made by the same
//! [`SessionManager::create`] as `POST /sessions`, and each prompt turn runs
//! [`SessionManager::acp_turn`], the same gated turn as `POST /sessions/:id/messages`.
//!
//! The model route comes only from the launch environment Core sets for an ACP agent
//! (`agent_auth::launch_env` and the agent's route wiring): [`ROUTE_BASE_ENV`], [`ROUTE_TOKEN_ENV`]
//! (a scoped `cmp_` route token, never a vendor key) and [`ROUTE_MODEL_ENV`]. The system prompt is
//! read from the file named by [`PROMPT_FILE_ENV`]. Every one of them is required: nothing has a
//! default, so a missing variable stops the agent before it answers `initialize`.
//!
//! Honest scope (WP07b part 1): `mcpServers` in `session/new` are refused until the sidecar
//! serves them (part 2, where Core's tools arrive through the one gateway entry); the HTTP
//! session's MCP allowlist (`CITRATE_HERMES_MCP`) is not used over ACP; capsule skills are not
//! offered (their chain effects are approved over HTTP); answers are sent once checked, not
//! streamed, so a corrected answer is the only text the client sees.

use std::sync::Arc;

use agent_acp::{BuiltSession, NewSession, SessionBuilder, TurnRunner};
use citrate_agent_loop::{Event, EventSink, Message, RunOutcome, StopFlag};
use serde_json::json;

use crate::sessions::{self, SessionManager};

/// The argument that selects ACP mode. It must be the first and only argument.
pub const ACP_ARG: &str = "--acp";
/// The proxy's loopback base URL for this agent's route (Core: `agent_auth::ROUTE_BASE_ENV`).
pub const ROUTE_BASE_ENV: &str = "CITRATE_ROUTE_BASE_URL";
/// The scoped route token (Core: `agent_auth::ROUTE_TOKEN_ENV`).
pub const ROUTE_TOKEN_ENV: &str = "CITRATE_ROUTE_TOKEN";
/// The model the route is bound to.
pub const ROUTE_MODEL_ENV: &str = "CITRATE_ROUTE_MODEL";
/// The file holding Hermes's system prompt for ACP sessions (written by Core).
pub const PROMPT_FILE_ENV: &str = "CITRATE_HERMES_ACP_PROMPT_FILE";
/// The largest system prompt file read.
pub const MAX_PROMPT_BYTES: u64 = 64 * 1024;

/// Whether these arguments (without the program name) select ACP mode.
pub fn is_acp(args: &[String]) -> bool {
    args.len() == 1 && args[0] == ACP_ARG
}

/// The model route of this agent process.
pub struct AcpRoute {
    pub base_url: String,
    pub model: String,
    token: String,
}

impl std::fmt::Debug for AcpRoute {
    // Never print the token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcpRoute")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

fn is_route_token(s: &str) -> bool {
    s.strip_prefix("cmp_")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The route from the launch environment (`get` reads one variable). A refusal names the
/// variable, never its value.
pub fn route_from(get: impl Fn(&str) -> Option<String>) -> Result<AcpRoute, String> {
    let need = |k: &str| {
        get(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{k} is required for --acp"))
    };
    let base_url = need(ROUTE_BASE_ENV)?;
    sessions::validate_endpoint(&base_url).map_err(|e| format!("{ROUTE_BASE_ENV}: {e}"))?;
    let token = need(ROUTE_TOKEN_ENV)?;
    if !is_route_token(&token) {
        return Err(format!(
            "{ROUTE_TOKEN_ENV} must be a Citrate route token (cmp_ and 64 hex characters); Hermes never takes a vendor key"
        ));
    }
    let model = need(ROUTE_MODEL_ENV)?;
    if model.len() > 200 || model.chars().any(char::is_control) {
        return Err(format!("{ROUTE_MODEL_ENV} is not a model id"));
    }
    Ok(AcpRoute {
        base_url,
        model,
        token,
    })
}

/// Hermes's system prompt from the file named by [`PROMPT_FILE_ENV`].
pub fn prompt_from(get: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let path = get(PROMPT_FILE_ENV)
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| format!("{PROMPT_FILE_ENV} is required for --acp"))?;
    let len = std::fs::metadata(&path)
        .map_err(|e| format!("{PROMPT_FILE_ENV}: {e}"))?
        .len();
    if len > MAX_PROMPT_BYTES {
        return Err(format!(
            "{PROMPT_FILE_ENV}: larger than {MAX_PROMPT_BYTES} bytes"
        ));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{PROMPT_FILE_ENV}: {e}"))?;
    if text.trim().is_empty() {
        return Err(format!("{PROMPT_FILE_ENV}: the prompt file is empty"));
    }
    Ok(text)
}

/// Makes each ACP session a sidecar session.
pub struct SidecarSessions {
    manager: Arc<SessionManager>,
    route: AcpRoute,
    system_prompt: String,
}

impl SidecarSessions {
    pub fn new(manager: Arc<SessionManager>, route: AcpRoute, system_prompt: String) -> Self {
        Self {
            manager,
            route,
            system_prompt,
        }
    }
}

fn refusal(e: sessions::SessionError) -> String {
    match e {
        sessions::SessionError::Invalid(why) => why,
        other => format!("{other:?}"),
    }
}

impl SessionBuilder for SidecarSessions {
    fn build(&self, s: &NewSession) -> Result<BuiltSession, String> {
        if s.mcp_servers.as_array().is_some_and(|a| !a.is_empty()) {
            return Err(
                "MCP servers from session/new are not served by this Hermes build yet".into(),
            );
        }
        // The sidecar table replaces its least recently used idle session when full; an ACP
        // session is refused instead, so a live one is never dropped.
        if self.manager.count() >= sessions::MAX_SESSIONS {
            return Err(format!(
                "this agent already holds {} sessions",
                sessions::MAX_SESSIONS
            ));
        }
        let req: sessions::CreateSessionReq = serde_json::from_value(json!({
            "model": self.route.model,
            "systemPrompt": self.system_prompt,
            "llm": {"baseUrl": self.route.base_url, "bearer": self.route.token, "proxied": true},
        }))
        .map_err(|e| e.to_string())?;
        let id = self.manager.create(req).map_err(refusal)?;
        let (cfg, opts, llm, tools) = self
            .manager
            .loop_parts(&id)
            .ok_or_else(|| "the session closed while it was opened".to_string())?;
        Ok(BuiltSession {
            cfg,
            opts,
            llm,
            tools: Arc::new(tools),
            turn: Some(Arc::new(SidecarTurn {
                manager: self.manager.clone(),
                id,
            })),
        })
    }
}

/// One ACP session's turns, run by the sidecar session `id`.
struct SidecarTurn {
    manager: Arc<SessionManager>,
    id: String,
}

/// Passes every event but the answer's streamed text: the client gets the checked answer once,
/// from `final`, never text the deploy-claim check may still remove.
struct CheckedOnly<'a>(&'a dyn EventSink);
impl EventSink for CheckedOnly<'_> {
    fn emit(&self, ev: Event) {
        if !matches!(ev, Event::AssistantDelta { .. }) {
            self.0.emit(ev);
        }
    }
}

impl TurnRunner for SidecarTurn {
    fn run(
        &self,
        sink: &dyn EventSink,
        stop: &StopFlag,
        history: &mut Vec<Message>,
        text: &str,
    ) -> RunOutcome {
        self.manager
            .acp_turn(&self.id, &CheckedOnly(sink), stop, history, text)
    }
}

/// Serve one ACP client on this process's stdin and stdout until it disconnects.
pub async fn serve_stdio() -> Result<(), String> {
    use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
    let env = |k: &str| std::env::var(k).ok();
    let route = route_from(env)?;
    let prompt = prompt_from(env)?;
    // No MCP allowlist over ACP: MCP servers come from session/new (part 2).
    let manager = crate::production_sessions_with(None);
    let builder = Arc::new(SidecarSessions::new(manager.clone(), route, prompt));
    let served = agent_acp::serve(
        builder,
        agent_client_protocol::ByteStreams::new(
            tokio::io::stdout().compat_write(),
            tokio::io::stdin().compat(),
        ),
    )
    .await
    .map_err(|e| e.to_string());
    let _ = tokio::task::spawn_blocking(move || manager.shutdown_children()).await;
    served
}
