//! L1-WP17 (planset v060, lanes/L1_AGENT_RUNTIME.md): small-model tool exposure.
//!
//! Tool schemas are the largest fixed cost in a small model's context. When the session's window
//! is [`SMALL_CTX_MAX`] tokens or less, each request carries two meta tools and at most
//! [`SMALL_CTX_OTHER_TOOLS`] other schemas (pinned first, then retrieval):
//!
//! - [`TOOL_SEARCH`] `{ query, limit? }` lists matching tool names with a one-line description;
//! - [`TOOL_DESCRIBE`] `{ names[] }` names the tools whose full schemas the model wants.
//!
//! A tool the model searched for or described in this conversation rides on the next requests
//! with its full schema, unchanged (progressive disclosure), as does a tool it already called. The
//! loop answers both meta tools itself from the session's own tool specs: no host and no core gate
//! ever sees them, they change nothing, and their output is the same names and descriptions a
//! larger window carries as schemas. Above the threshold, or when the session's own tools already
//! use a meta name, nothing changes (CH-4-runtime). Rollback: set [`SMALL_CTX_MAX`] to 0.

use crate::{
    keyword_scores, Effect, HostKind, Message, Role, ToolAnnotations, ToolCall, ToolSelector,
    ToolSpec, Trust,
};

/// The search meta tool.
pub const TOOL_SEARCH: &str = "citrate__tool_search";
/// The describe meta tool.
pub const TOOL_DESCRIBE: &str = "citrate__tool_describe";
/// Windows of at most this many tokens get the meta tools (16k: the T0 plan and below).
pub const SMALL_CTX_MAX: usize = 16_384;
/// Schemas besides the meta tools that retrieval may add to a small-window request.
pub const SMALL_CTX_OTHER_TOOLS: usize = 3;
/// The most schemas one small-window request carries, meta tools and disclosed tools included.
pub const SMALL_CTX_MAX_SCHEMAS: usize = 8;
/// Names one search lists by default, and at most.
pub const SEARCH_DEFAULT_LIMIT: usize = 5;
pub const SEARCH_MAX_LIMIT: usize = 10;
/// Names one describe call takes at most.
pub const DESCRIBE_MAX_NAMES: usize = 8;
/// A listed description is cut to this many characters.
const LINE_CHARS: usize = 120;

/// Whether a session with this window gets the meta tools: a known window of at most
/// [`SMALL_CTX_MAX`], and no tool of the session's own already named like a meta tool.
pub fn applies(max_context_tokens: Option<usize>, specs: &[ToolSpec]) -> bool {
    max_context_tokens.is_some_and(|c| c <= SMALL_CTX_MAX)
        && !specs.iter().any(|s| is_meta(&s.name))
}

/// Is `name` one of the two meta tools?
pub fn is_meta(name: &str) -> bool {
    name == TOOL_SEARCH || name == TOOL_DESCRIBE
}

fn meta_annotations() -> ToolAnnotations {
    ToolAnnotations {
        read_only: true,
        destructive: false,
        idempotent: true,
        open_world: false,
        effect: Some(Effect::None),
        trust: Some(Trust::Trusted),
    }
}

/// The two meta tool schemas, search first.
pub fn meta_specs() -> [ToolSpec; 2] {
    [
        ToolSpec {
            name: TOOL_SEARCH.into(),
            description: "Find tools by what they do. Returns tool names with one line each; the \
                          tools it lists are offered on your next step."
                .into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "What you want to do, in a few words."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": SEARCH_MAX_LIMIT}
                },
                "required": ["query"]
            }),
            host: HostKind::Sidecar,
            annotations: meta_annotations(),
        },
        ToolSpec {
            name: TOOL_DESCRIBE.into(),
            description: "Ask for the full schemas of tools by name; they are offered on your \
                          next step."
                .into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "names": {"type": "array", "items": {"type": "string"}, "maxItems": DESCRIBE_MAX_NAMES}
                },
                "required": ["names"]
            }),
            host: HostKind::Sidecar,
            annotations: meta_annotations(),
        },
    ]
}

fn one_line(desc: &str) -> String {
    let first = desc.lines().next().unwrap_or("").trim();
    if first.chars().count() <= LINE_CHARS {
        first.to_string()
    } else {
        let cut: String = first.chars().take(LINE_CHARS).collect();
        format!("{cut}...")
    }
}

fn args_of(call: &ToolCall) -> Result<serde_json::Value, String> {
    let raw = if call.arguments.trim().is_empty() {
        "{}"
    } else {
        call.arguments.as_str()
    };
    serde_json::from_str(raw)
        .map_err(|_| "the arguments were not valid JSON; retry with a JSON object".to_string())
}

/// The names a search call lists, best first (never a meta tool).
fn search_names<'a>(
    args: &serde_json::Value,
    specs: &'a [ToolSpec],
    selector: &dyn ToolSelector,
) -> Result<(String, Vec<&'a ToolSpec>, bool), String> {
    let query = args
        .get("query")
        .and_then(|v| v.as_str())
        .filter(|q| !q.trim().is_empty())
        .ok_or_else(|| format!("{TOOL_SEARCH} needs a query (what you want to do)"))?;
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .map_or(SEARCH_DEFAULT_LIMIT, |n| {
            (n as usize).clamp(1, SEARCH_MAX_LIMIT)
        });
    let pool: Vec<ToolSpec> = specs
        .iter()
        .filter(|s| !is_meta(&s.name))
        .cloned()
        .collect();
    let worded = keyword_scores(query, &pool).iter().any(|s| *s > 0);
    let picked = selector
        .select(query, &pool, limit)
        .into_iter()
        .filter_map(|p| specs.iter().find(|s| s.name == p.name && !is_meta(&s.name)))
        .take(limit)
        .collect();
    Ok((query.to_string(), picked, worded))
}

/// The names a describe call asks for, as given (bounded), and which of them exist.
fn describe_names(args: &serde_json::Value) -> Result<Vec<String>, String> {
    let arr = args
        .get("names")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{TOOL_DESCRIBE} needs names: a list of tool names"))?;
    Ok(arr
        .iter()
        .filter_map(|v| v.as_str())
        .take(DESCRIBE_MAX_NAMES)
        .map(str::to_string)
        .collect())
}

/// The loop's answer to a meta call: `Ok(text)` or `Err(reason)` (shown as a tool error).
pub fn answer(
    call: &ToolCall,
    specs: &[ToolSpec],
    selector: &dyn ToolSelector,
) -> Result<String, String> {
    let args = args_of(call)?;
    if call.name == TOOL_SEARCH {
        let (query, picked, worded) = search_names(&args, specs, selector)?;
        if picked.is_empty() {
            return Ok(format!("No tools match \"{query}\"."));
        }
        let head = if worded {
            format!("Tools for \"{query}\", best first (offered on your next step):")
        } else {
            format!("No tool name or description has these words; closest tools for \"{query}\" (offered on your next step):")
        };
        let lines: Vec<String> = picked
            .iter()
            .map(|s| format!("- {}: {}", s.name, one_line(&s.description)))
            .collect();
        return Ok(format!("{head}\n{}", lines.join("\n")));
    }
    let asked = describe_names(&args)?;
    let (known, unknown): (Vec<&String>, Vec<&String>) = asked
        .iter()
        .partition(|n| !is_meta(n) && specs.iter().any(|s| &s.name == *n));
    let mut out = if known.is_empty() {
        "No schema added.".to_string()
    } else {
        format!(
            "Offered on your next step with their full schemas: {}.",
            known
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    if !unknown.is_empty() {
        out.push_str(&format!(
            " Unknown tools (use {TOOL_SEARCH} to find names): {}.",
            unknown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(out)
}

/// The tools the model searched for or described in this conversation, most recent first. Read
/// from the loop's own records: a describe call's names, and the `- name:` lines of a search
/// result the loop wrote for that call id. Only names in `specs` count.
pub fn disclosed(history: &[Message], specs: &[ToolSpec]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |n: &str| {
        if !is_meta(n) && specs.iter().any(|s| s.name == n) && !out.iter().any(|o| o == n) {
            out.push(n.to_string());
        }
    };
    for m in history.iter().rev().filter(|m| m.role == Role::Assistant) {
        for c in m.tool_calls.iter().rev().filter(|c| is_meta(&c.name)) {
            if c.name == TOOL_DESCRIBE {
                if let Ok(names) = args_of(c).and_then(|a| describe_names(&a)) {
                    names.iter().for_each(|n| push(n));
                }
                continue;
            }
            let result = history
                .iter()
                .find(|r| r.role == Role::Tool && r.tool_call_id.as_deref() == Some(c.id.as_str()));
            if let Some(r) = result {
                for l in r.content.lines().filter_map(|l| l.strip_prefix("- ")) {
                    if let Some((name, _)) = l.split_once(": ") {
                        push(name);
                    }
                }
            }
        }
    }
    out
}

/// The schemas for one small-window request: the two meta tools, then pinned tools, then
/// disclosed tools and tools already called (most recent first), then retrieval while fewer than
/// [`SMALL_CTX_OTHER_TOOLS`] others ride along; at most [`SMALL_CTX_MAX_SCHEMAS`] in all.
pub fn offered_small(
    specs: &[ToolSpec],
    history: &[Message],
    user: &str,
    pinned: &[String],
    selector: &dyn ToolSelector,
) -> Vec<ToolSpec> {
    let mut out: Vec<ToolSpec> = meta_specs().to_vec();
    let add = |out: &mut Vec<ToolSpec>, s: &ToolSpec| {
        if out.len() < SMALL_CTX_MAX_SCHEMAS && !out.iter().any(|o| o.name == s.name) {
            out.push(s.clone());
        }
    };
    for s in specs.iter().filter(|s| pinned.iter().any(|p| p == &s.name)) {
        add(&mut out, s);
    }
    let mut carried: Vec<String> = disclosed(history, specs);
    for name in history
        .iter()
        .rev()
        .flat_map(|m| m.tool_calls.iter().rev().map(|c| c.name.as_str()))
    {
        if !is_meta(name) && !carried.iter().any(|c| c == name) {
            carried.push(name.to_string());
        }
    }
    for name in &carried {
        if let Some(s) = specs.iter().find(|s| &s.name == name) {
            add(&mut out, s);
        }
    }
    let rest: Vec<ToolSpec> = specs
        .iter()
        .filter(|s| !out.iter().any(|o| o.name == s.name))
        .cloned()
        .collect();
    for s in selector.select(user, &rest, SMALL_CTX_OTHER_TOOLS) {
        if out.len() - 2 >= SMALL_CTX_OTHER_TOOLS {
            break;
        }
        add(&mut out, &s);
    }
    out
}
