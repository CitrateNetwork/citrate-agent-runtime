//! L1-WP17 (planset v060, lanes/L1_AGENT_RUNTIME.md): small-model tool exposure. When the session's
//! context window is 16k tokens or less, each request carries the two meta tools
//! (`citrate__tool_search`, `citrate__tool_describe`) and at most three other schemas; a tool the
//! model searched for or described is carried on the next step. Larger windows keep today's rule
//! (CH-4-runtime, `offered_tools`).
use citrate_agent_loop::tool_search::{
    SMALL_CTX_MAX, SMALL_CTX_OTHER_TOOLS, TOOL_DESCRIBE, TOOL_SEARCH,
};
use citrate_agent_loop::*;
use std::sync::{Arc, Mutex};

fn spec(name: &str, desc: &str) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: desc.into(),
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "A 0x address (40 hex characters)."},
                "note": {"type": "string", "description": "Free text the member wrote, at most 280 characters."}
            },
            "required": ["address"]
        }),
        host: HostKind::Core,
        annotations: Default::default(),
    }
}

/// A catalog the size of core's chat tool list (40 tools), with realistic descriptions.
fn catalog() -> Vec<ToolSpec> {
    let rows: &[(&str, &str)] = &[
        (
            "memory_search",
            "Semantic search over the member's memory graph and the bundled Citrate documentation.",
        ),
        (
            "memory_recall",
            "Recall one memory by id with its provenance.",
        ),
        (
            "app_navigate",
            "Move the member to a surface of the app: wallet, node, groups, storage, settings.",
        ),
        (
            "memory_assert",
            "Propose remembering a fact; the member approves it in the Signature Ceremony.",
        ),
        (
            "journal_append",
            "Append an entry to today's journal page after the member approves.",
        ),
        ("journal_read", "Read the member's journal for a day."),
        (
            "node_status",
            "Read the local node's block height, peers and sync state.",
        ),
        (
            "staking_status",
            "Read staked SALT, the validator bond and claimable rewards.",
        ),
        (
            "groups_list",
            "List the encrypted groups the member belongs to.",
        ),
        ("group_roster", "Read the roster of one group."),
        (
            "group_create",
            "Propose creating an encrypted group or channel.",
        ),
        (
            "group_invite",
            "Propose a one-time invite link for a group.",
        ),
        ("group_invites_list", "List open invite links of a group."),
        (
            "group_invite_revoke",
            "Revoke an invite link so it stops working.",
        ),
        (
            "cluster_read",
            "Read the member's machines in their cluster.",
        ),
        (
            "directory_find",
            "Find a member by their opt-in X or Discord handle.",
        ),
        ("skills_list", "List installed and on-chain skills."),
        (
            "skill_write",
            "Propose saving a skill; the member approves it.",
        ),
        ("skill_run", "Load a saved skill's steps into this turn."),
        ("models_list", "List local and on-chain registry models."),
        (
            "contract_deploy",
            "Propose deploying compiled contract bytecode through the signing ceremony.",
        ),
        (
            "get_verified_source",
            "Read a contract's verified source and ABI from CitrateScan.",
        ),
        (
            "contract_view",
            "Call a view function of a contract with eth_call.",
        ),
        (
            "address_book_lookup",
            "Look up a named contract address in the shipped address book.",
        ),
        ("get_code", "Read the bytecode at an address."),
        (
            "identify_contract",
            "Identify a contract by its bytecode and registry entries.",
        ),
        (
            "decode_calldata",
            "Decode transaction calldata against a known ABI.",
        ),
        ("decode_log", "Decode an event log against a known ABI."),
        (
            "explain_tx",
            "Explain a transaction and its receipt in plain words.",
        ),
        (
            "fl_round_plan",
            "Read the plan of a federated learning round.",
        ),
        (
            "fl_terms_read",
            "Read the terms of a federated learning round.",
        ),
        (
            "fl_consent_list",
            "List the member's federated learning consents.",
        ),
        (
            "fl_join_propose",
            "Propose joining a federated learning round.",
        ),
        (
            "fl_withdraw_propose",
            "Propose withdrawing from a federated learning round.",
        ),
        (
            "belnap_codec",
            "Encode or decode values for the Belnap aggregation precompile.",
        ),
        ("gsheets_read", "Read a Google spreadsheet range."),
        (
            "gsheets_append",
            "Propose appending rows to a Google spreadsheet.",
        ),
        ("schedule_list", "Read Hermes's schedule."),
        (
            "schedule_add",
            "Propose adding an entry to Hermes's schedule.",
        ),
        ("calendar_list", "Read the member's Google Calendar events."),
    ];
    rows.iter().map(|(n, d)| spec(n, d)).collect()
}

/// Answers each request from a script (one turn per model call) and records every request.
struct Scripted {
    turns: Mutex<Vec<AssistantTurn>>,
    seen: Mutex<Vec<CompletionRequest>>,
}
impl Scripted {
    fn new(mut turns: Vec<AssistantTurn>) -> Self {
        turns.reverse();
        Scripted {
            turns: Mutex::new(turns),
            seen: Mutex::new(vec![]),
        }
    }
    fn requests(&self) -> Vec<CompletionRequest> {
        self.seen.lock().unwrap().clone()
    }
}
impl LlmClient for Scripted {
    fn complete(&self, req: &CompletionRequest) -> Result<AssistantTurn, LlmError> {
        self.seen.lock().unwrap().push(req.clone());
        Ok(self
            .turns
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| AssistantTurn::text("done")))
    }
}

/// Records every call core would run.
#[derive(Default)]
struct CoreRecorder(Mutex<Vec<String>>);
impl ToolHost for CoreRecorder {
    fn execute(&self, c: &ToolCall) -> ToolOutcome {
        self.0.lock().unwrap().push(c.name.clone());
        ToolOutcome::Ok("ok".into())
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<Event>>);
impl EventSink for Events {
    fn emit(&self, e: Event) {
        self.0.lock().unwrap().push(e);
    }
}

fn call(id: &str, name: &str, args: serde_json::Value) -> AssistantTurn {
    AssistantTurn::tools(vec![ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: args.to_string(),
    }])
}

fn cfg() -> LoopConfig {
    LoopConfig {
        model: "m".into(),
        system_prompt: "You are Hermes.".into(),
        max_steps: 4,
        max_tool_calls_per_step: 4,
        max_tokens: 512,
    }
}

/// The sidecar's options for a session of `ctx` tokens (sessions.rs: 8 per request, ceiling 8).
fn opts(ctx: Option<usize>) -> TurnOptions {
    TurnOptions {
        max_tools_per_request: Some(8),
        budget: ctx.map(|c| {
            (
                ContextBudget {
                    max_context_tokens: c,
                    reserve_for_output: 512,
                },
                Arc::new(CharTokenCounter) as Arc<dyn TokenCounter>,
            )
        }),
        max_tools_total: Some(8),
        ..Default::default()
    }
}

struct Run {
    requests: Vec<CompletionRequest>,
    core: Vec<String>,
    events: Vec<Event>,
    history: Vec<Message>,
}

fn run(ctx: Option<usize>, user: &str, turns: Vec<AssistantTurn>, specs: Vec<ToolSpec>) -> Run {
    let llm = Scripted::new(turns);
    let core = Arc::new(CoreRecorder::default());
    let tools = ToolRegistry::new(specs).with_host(HostKind::Core, core.clone());
    let events = Events::default();
    let mut history = vec![];
    run_turn_with(
        &cfg(),
        &opts(ctx),
        &llm,
        &tools,
        &events,
        &StopFlag::default(),
        &mut history,
        user,
    );
    let core_calls = core.0.lock().unwrap().clone();
    Run {
        requests: llm.requests(),
        core: core_calls,
        events: events.0.into_inner().unwrap(),
        history,
    }
}

fn names(req: &CompletionRequest) -> Vec<String> {
    req.tools.iter().map(|t| t.name.clone()).collect()
}

fn tool_tokens(req: &CompletionRequest) -> usize {
    CharTokenCounter.count(&serde_json::to_string(&req.tools).unwrap())
}

#[test]
fn first_request_under_budget_8k() {
    assert_eq!(SMALL_CTX_MAX, 16_384, "the threshold is 16k (rollback: 0)");
    assert_eq!(SMALL_CTX_OTHER_TOOLS, 3);
    let r = run(
        Some(8192),
        "what is my block height and how many peers do I have?",
        vec![],
        catalog(),
    );
    let first = &r.requests[0];
    let n = names(first);
    assert_eq!(
        &n[..2],
        &[TOOL_SEARCH.to_string(), TOOL_DESCRIBE.to_string()],
        "{n:?}"
    );
    assert!(n.len() <= 2 + SMALL_CTX_OTHER_TOOLS, "{n:?}");
    assert!(
        n.contains(&"node_status".to_string()),
        "the best match still rides along: {n:?}"
    );
    // The schemas are a small share of the window, well inside the 40% the whole first request may use.
    // With no keyword signal today's rule falls back to 8 schemas; the small window carries 5.
    let small_hi = run(Some(8192), "hello", vec![], catalog());
    let big_hi = run(Some(32_768), "hello", vec![], catalog());
    assert_eq!(big_hi.requests[0].tools.len(), 8);
    assert_eq!(small_hi.requests[0].tools.len(), 2 + SMALL_CTX_OTHER_TOOLS);
    assert!(
        tool_tokens(&small_hi.requests[0]) < tool_tokens(&big_hi.requests[0]),
        "fewer schema tokens than the large-window request"
    );
    assert!(
        tool_tokens(first) * 10 <= 8192,
        "schemas {} tokens of 8192",
        tool_tokens(first)
    );
}

#[test]
fn tool_search_returns_ranked_names() {
    let r = run(
        Some(8192),
        "help me ship my app",
        vec![call(
            "s1",
            TOOL_SEARCH,
            serde_json::json!({"query": "deploy contract", "limit": 3}),
        )],
        catalog(),
    );
    let result = r
        .history
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("s1"))
        .expect("a result for the search");
    let lines: Vec<&str> = result
        .content
        .lines()
        .filter(|l| l.starts_with("- "))
        .collect();
    assert_eq!(lines.len(), 3, "{}", result.content);
    assert!(
        lines[0].starts_with("- contract_deploy: "),
        "{}",
        result.content
    );
    assert!(
        lines
            .iter()
            .all(|l| !l.contains(TOOL_SEARCH) && !l.contains(TOOL_DESCRIBE)),
        "meta tools are never listed"
    );
    assert!(
        r.core.is_empty(),
        "core never runs a meta tool: {:?}",
        r.core
    );
    // The searched tools ride on the next step.
    let next = names(&r.requests[1]);
    assert!(next.contains(&"contract_deploy".to_string()), "{next:?}");
}

#[test]
fn describe_adds_schema_next_step() {
    let r = run(
        Some(8192),
        "hello",
        vec![call(
            "d1",
            TOOL_DESCRIBE,
            serde_json::json!({"names": ["journal_append", "no_such_tool"]}),
        )],
        catalog(),
    );
    assert!(
        !names(&r.requests[0]).contains(&"journal_append".to_string()),
        "not offered before it is described"
    );
    let next = &r.requests[1];
    let t = next
        .tools
        .iter()
        .find(|t| t.name == "journal_append")
        .expect("described tool offered next step");
    assert_eq!(
        t,
        catalog()
            .iter()
            .find(|s| s.name == "journal_append")
            .unwrap(),
        "the full schema, unchanged"
    );
    let result = r
        .history
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("d1"))
        .unwrap();
    assert!(
        result.content.contains("no_such_tool"),
        "an unknown name is named as unknown: {}",
        result.content
    );
    assert!(!names(next).contains(&"no_such_tool".to_string()));
    assert!(r.core.is_empty());
}

#[test]
fn a_described_tool_runs_through_its_own_host() {
    let r = run(
        Some(8192),
        "hello",
        vec![
            call(
                "d1",
                TOOL_DESCRIBE,
                serde_json::json!({"names": ["journal_append"]}),
            ),
            call(
                "c2",
                "journal_append",
                serde_json::json!({"address": "0x0"}),
            ),
        ],
        catalog(),
    );
    assert_eq!(
        r.core,
        vec!["journal_append".to_string()],
        "only the real tool reaches core"
    );
    let meta_hosts: Vec<Option<HostKind>> = r
        .events
        .iter()
        .filter_map(|e| match e {
            Event::ToolCall { call, host, .. } if call.name == TOOL_DESCRIBE => Some(*host),
            _ => None,
        })
        .collect();
    assert_eq!(
        meta_hosts,
        vec![Some(HostKind::Sidecar)],
        "the meta call is answered in the sidecar, never by core"
    );
}

#[test]
fn large_ctx_unchanged() {
    let user = "deploy my contract and check the node status";
    // No budget at all is the plain rule this WP does not touch (CH-4-runtime).
    let baseline = names(&run(None, user, vec![], catalog()).requests[0]);
    assert_eq!(baseline.len(), 8, "today's ceiling of 8 applies");
    assert!(
        baseline.contains(&"contract_deploy".to_string())
            && baseline.contains(&"node_status".to_string())
    );
    for ctx in [SMALL_CTX_MAX + 1, 32_768, 65_536] {
        let first = names(&run(Some(ctx), user, vec![], catalog()).requests[0]);
        assert_eq!(first, baseline, "{ctx}: same tools, same order as today");
    }
    // A meta call in a large window is an unknown tool, as today.
    let r = run(
        Some(32_768),
        "hi",
        vec![call("s1", TOOL_SEARCH, serde_json::json!({"query": "x"}))],
        catalog(),
    );
    let result = r
        .history
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("s1"))
        .unwrap();
    assert!(
        result.content.contains("unknown tool"),
        "{}",
        result.content
    );
}

#[test]
fn a_registry_tool_with_a_meta_name_keeps_todays_rule() {
    let mut specs = catalog();
    specs.push(spec(
        TOOL_SEARCH,
        "A member's own server tool that happens to use this name.",
    ));
    let r = run(
        Some(8192),
        "search for a tool",
        vec![call("s1", TOOL_SEARCH, serde_json::json!({"query": "x"}))],
        specs,
    );
    assert_eq!(
        r.core,
        vec![TOOL_SEARCH.to_string()],
        "the registry's own tool runs on its own host, never shadowed"
    );
    assert!(!names(&r.requests[0]).contains(&TOOL_DESCRIBE.to_string()));
}

#[test]
fn bad_meta_arguments_are_a_recoverable_error() {
    let r = run(
        Some(8192),
        "hi",
        vec![
            call("s1", TOOL_SEARCH, serde_json::json!({"limit": 3})),
            call(
                "d1",
                TOOL_DESCRIBE,
                serde_json::json!({"names": "journal_append"}),
            ),
        ],
        catalog(),
    );
    for id in ["s1", "d1"] {
        let m = r
            .history
            .iter()
            .find(|m| m.tool_call_id.as_deref() == Some(id))
            .unwrap();
        assert!(m.content.starts_with("tool error: "), "{id}: {}", m.content);
    }
    assert!(r.core.is_empty());
}

#[test]
fn search_limit_is_bounded() {
    let r = run(
        Some(8192),
        "hi",
        vec![call(
            "s1",
            TOOL_SEARCH,
            serde_json::json!({"query": "group", "limit": 500}),
        )],
        catalog(),
    );
    let m = r
        .history
        .iter()
        .find(|m| m.tool_call_id.as_deref() == Some("s1"))
        .unwrap();
    let n = m.content.lines().filter(|l| l.starts_with("- ")).count();
    assert!((1..=10).contains(&n), "at most 10 names: {}", m.content);
}
