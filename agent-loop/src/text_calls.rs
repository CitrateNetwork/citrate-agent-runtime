//! HERMES-TOOLS-066 (core 0.6.6): tool calls the model wrote as text.
//!
//! The loop asks for OpenAI-style structured `tool_calls`. llama-server turns Gemma 4's native
//! call (`<|tool_call>call:name{key:<|"|>value<|"|>}<tool_call|>`) into one only when the model
//! starts it with the `<|tool_call>` special token (that token also triggers the lazy grammar).
//! The bundled E4B Q4_0 model sometimes drifts into look-alikes (`<call>name{...}<tool_call|>`,
//! `call:name{...}`, a bare `name{...}`), and other local models write `<tool_call>{json}
//! </tool_call>`. Those reached the member as chat text and nothing ran (0.6.5 owner report).
//!
//! This module reads those forms into ordinary [`ToolCall`]s (which then pass every gate a
//! structured call passes: unknown-tool and argument checks, the call policy, HIC and taint),
//! removes any such markup from what the member sees ([`StreamGuard`] while streaming,
//! [`extract`] for the finished text), and recognises a reply that claims a change on the device
//! ([`claims_a_change`]) so the loop can refuse to let a claim stand in for a tool result.

use crate::ToolCall;
use serde_json::{Map, Value};

/// Gemma 4's string delimiter.
const QUOTE: &str = "<|\"|>";
/// Openers that start a call: after them comes `call:name{...}`, `name{...}` or `{json}`.
const TAG_OPENERS: [&str; 3] = ["<|tool_call>", "<tool_call>", "<call>"];
/// Markup that is never prose, even on its own.
const STRAY_TOKENS: [&str; 4] = ["<tool_call|>", "</tool_call>", "<call|>", "</call>"];
/// What may follow a call to close it.
const TERMINATORS: [&str; 4] = ["<tool_call|>", "</tool_call>", "<call|>", "</call>"];
/// Deepest nesting read in a call's arguments.
const MAX_DEPTH: usize = 64;

/// Shown to the member when markup could not be read.
pub const UNREADABLE_NOTICE: &str = "Hermes wrote a step the app could not read, so it could not run that step. Nothing was changed by it, and Hermes was asked to try again.";
/// Sent to the model when markup could not be read.
pub const UNREADABLE_TO_MODEL: &str = "(Citrate app) Your last reply contained a tool call written as text that could not be read, or that was not the last thing in the reply, so nothing ran. Call the tool again through the tool-calling interface with valid arguments, or tell the member plainly what you could not do.";
/// Shown to the member when a reply described a change no tool made.
pub const CLAIM_NOTICE: &str = "Hermes described a change, but no tool ran in this reply, so nothing was changed. Hermes was asked to check.";
/// Sent to the model when a reply described a change no tool made.
pub const NO_TOOL_RAN_TO_MODEL: &str = "(Citrate app) No tool ran in this turn, so nothing was created or changed on this device. If the member asked for a change, make it now with a tool call; otherwise say plainly that it has not been done.";
/// Appended to a final answer that still describes a change no tool made.
pub const NO_TOOL_RAN_NOTE: &str = "(Checked by Citrate: no tool ran during this reply, so this reply did not create or change anything on your device.)";
/// The answer when the model's only output was markup that could not be read.
pub const UNREADABLE_ANSWER: &str =
    "I could not run that step: the tool call I wrote could not be read. Nothing was changed.";

/// What [`extract`] found in a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// The reply with every piece of markup removed.
    pub content: String,
    /// The calls read, in order, with ids `text_call_<step>_<n>`.
    pub calls: Vec<ToolCall>,
    /// How many calls were started but could not be read.
    pub unreadable: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opener {
    /// One of [`TAG_OPENERS`] (its length).
    Tag(usize),
    /// `call:` before a known tool name and `{`.
    CallPrefix,
    /// A known tool name directly followed by `{`.
    BareName,
    /// One of [`STRAY_TOKENS`] (its length).
    Stray(usize),
    /// Gemma's string delimiter outside any call we could start.
    Quote,
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

/// The literal strings that start markup, for the stream guard: every fixed opener, plus
/// `call:<name>` and `<name>{` for the given tool names.
fn literal_openers(names: &[String]) -> Vec<String> {
    let mut v: Vec<String> = TAG_OPENERS
        .iter()
        .chain(STRAY_TOKENS.iter())
        .map(|s| s.to_string())
        .collect();
    v.push(QUOTE.to_string());
    for n in names.iter().filter(|n| !n.is_empty()) {
        v.push(format!("call:{n}"));
        v.push(format!("{n}{{"));
    }
    v
}

/// The earliest markup at or after `from`.
fn find_opener(text: &str, from: usize, known: &dyn Fn(&str) -> bool) -> Option<(usize, Opener)> {
    let mut best: Option<(usize, Opener)> = None;
    let mut consider = |at: usize, o: Opener| {
        if best.is_none_or(|(b, _)| at < b) {
            best = Some((at, o));
        }
    };
    let hay = &text[from..];
    for t in TAG_OPENERS {
        if let Some(i) = hay.find(t) {
            consider(from + i, Opener::Tag(t.len()));
        }
    }
    for t in STRAY_TOKENS {
        if let Some(i) = hay.find(t) {
            consider(from + i, Opener::Stray(t.len()));
        }
    }
    if let Some(i) = hay.find(QUOTE) {
        consider(from + i, Opener::Quote);
    }
    // `name{` and `call:name{` for known names: scan identifier runs.
    let bytes = text.as_bytes();
    let mut i = from;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap_or(' ');
        if !is_ident(c) {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        while i < text.len() && text[i..].chars().next().is_some_and(is_ident) {
            i += 1;
        }
        if bytes.get(i) == Some(&b'{') {
            let word = &text[start..i];
            if known(word) {
                if start >= 5 && &text[start - 5..start] == "call:" && start - 5 >= from {
                    consider(start - 5, Opener::CallPrefix);
                } else {
                    consider(start, Opener::BareName);
                }
            }
        }
    }
    best
}

/// A Gemma-style value reader (`{key:<|"|>v<|"|>,n:1,list:[...]}`); also takes JSON strings,
/// quoted keys and bare words, which small models mix in.
struct Reader<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }
    fn ws(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if c.is_whitespace() {
                self.i += c.len_utf8();
            } else {
                break;
            }
        }
    }
    fn eat(&mut self, lit: &str) -> bool {
        if self.rest().starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }
    fn gemma_string(&mut self) -> Option<String> {
        if !self.eat(QUOTE) {
            return None;
        }
        let end = self.rest().find(QUOTE)?;
        let s = self.rest()[..end].to_string();
        self.i += end + QUOTE.len();
        Some(s)
    }
    fn json_string(&mut self) -> Option<String> {
        let mut it = serde_json::Deserializer::from_str(self.rest()).into_iter::<Value>();
        match it.next() {
            Some(Ok(Value::String(s))) => {
                self.i += it.byte_offset();
                Some(s)
            }
            _ => None,
        }
    }
    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        let r = self.rest();
        if r.starts_with(QUOTE) {
            return self.gemma_string().map(Value::String);
        }
        match r.chars().next()? {
            '"' => self.json_string().map(Value::String),
            '{' => self.dict(depth + 1),
            '[' => self.array(depth + 1),
            _ => {
                let end = r.find([',', '}', ']']).unwrap_or(r.len());
                let word = r[..end].trim();
                if word.is_empty() || word.contains('<') {
                    return None;
                }
                self.i += end;
                Some(
                    serde_json::from_str::<Value>(word)
                        .unwrap_or_else(|_| Value::String(word.to_string())),
                )
            }
        }
    }
    fn key(&mut self) -> Option<String> {
        self.ws();
        if self.rest().starts_with(QUOTE) {
            return self.gemma_string();
        }
        if self.rest().starts_with('"') {
            return self.json_string();
        }
        let r = self.rest();
        let end = r.find([':', '}', ','])?;
        let k = r[..end].trim();
        if k.is_empty() || k.contains('<') {
            return None;
        }
        self.i += end;
        Some(k.to_string())
    }
    fn dict(&mut self, depth: usize) -> Option<Value> {
        if !self.eat("{") {
            return None;
        }
        let mut m = Map::new();
        self.ws();
        if self.eat("}") {
            return Some(Value::Object(m));
        }
        loop {
            let k = self.key()?;
            self.ws();
            if !self.eat(":") {
                return None;
            }
            let v = self.value(depth)?;
            m.insert(k, v);
            self.ws();
            if self.eat(",") {
                continue;
            }
            if self.eat("}") {
                return Some(Value::Object(m));
            }
            return None;
        }
    }
    fn array(&mut self, depth: usize) -> Option<Value> {
        if !self.eat("[") {
            return None;
        }
        let mut v = Vec::new();
        self.ws();
        if self.eat("]") {
            return Some(Value::Array(v));
        }
        loop {
            v.push(self.value(depth)?);
            self.ws();
            if self.eat(",") {
                continue;
            }
            if self.eat("]") {
                return Some(Value::Array(v));
            }
            return None;
        }
    }
    fn ident(&mut self) -> Option<String> {
        let r = self.rest();
        let end = r.find(|c: char| !is_ident(c)).unwrap_or(r.len());
        if end == 0 {
            return None;
        }
        self.i += end;
        Some(r[..end].to_string())
    }
    fn terminator(&mut self) {
        let save = self.i;
        self.ws();
        if !TERMINATORS.iter().any(|t| self.eat(t)) {
            self.i = save;
        }
    }
}

/// `{"name": ..., "arguments": ...}` (arguments as an object or a JSON string).
fn json_call(r: &mut Reader<'_>) -> Option<(String, String)> {
    let mut it = serde_json::Deserializer::from_str(r.rest()).into_iter::<Value>();
    let v = match it.next() {
        Some(Ok(v)) => v,
        _ => return None,
    };
    let off = it.byte_offset();
    let name = v.get("name")?.as_str()?.to_string();
    if name.is_empty() {
        return None;
    }
    let args = match v.get("arguments").or_else(|| v.get("parameters")) {
        None | Some(Value::Null) => "{}".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(o @ Value::Object(_)) => o.to_string(),
        Some(_) => return None,
    };
    r.i += off;
    Some((name, args))
}

/// `name{gemma dict}`; the arguments come back as a JSON object string.
fn gemma_call(r: &mut Reader<'_>) -> Option<(String, String)> {
    let name = r.ident()?;
    if !r.rest().starts_with('{') {
        return None;
    }
    let args = r.dict(1)?;
    Some((name, args.to_string()))
}

/// Read the call that starts at `at` with `opener`. On success: the call and where it ends.
fn read_call(text: &str, at: usize, opener: Opener) -> Option<(String, String, usize)> {
    let mut r = Reader { s: text, i: at };
    let parsed = match opener {
        Opener::Tag(len) => {
            r.i += len;
            r.ws();
            if r.rest().starts_with('{') {
                json_call(&mut r)
            } else {
                r.eat("call:");
                gemma_call(&mut r)
            }
        }
        Opener::CallPrefix => {
            r.i += "call:".len();
            gemma_call(&mut r)
        }
        Opener::BareName => gemma_call(&mut r),
        Opener::Stray(_) | Opener::Quote => None,
    }?;
    r.terminator();
    Some((parsed.0, parsed.1, r.i))
}

/// Where unreadable markup starting at `at` ends: just past the next terminator, else the end of
/// the line (for a stray delimiter) or of the text.
fn unreadable_end(text: &str, at: usize, opener: Opener) -> usize {
    let rest = &text[at..];
    let term = TERMINATORS
        .iter()
        .filter_map(|t| rest.find(t).map(|i| i + t.len()))
        .min();
    match opener {
        Opener::Quote => {
            let line = rest.find('\n').unwrap_or(rest.len()).max(QUOTE.len());
            at + term.map_or(line, |t| t.min(line))
        }
        _ => at + term.unwrap_or(rest.len()),
    }
}

/// Join what is left around the markup: the text before the first markup keeps its start (it is
/// what the stream guard already showed), later pieces become their own paragraphs.
fn join(pieces: &[&str]) -> String {
    let mut out = pieces
        .first()
        .map(|p| p.trim_end().to_string())
        .unwrap_or_default();
    for p in pieces
        .iter()
        .skip(1)
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
    {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(p);
    }
    out
}

/// Read every tool call written as text in `text`. `None` when there is no markup at all (the
/// text is shown as it is). `known` says whether a bare name is one of the session's tools; a
/// bare `name{...}` or `call:name{...}` counts only for known names, so prose is left alone.
pub fn extract(text: &str, step: u32, known: &dyn Fn(&str) -> bool) -> Option<Extracted> {
    let mut pos = 0;
    let mut search = 0;
    let mut pieces: Vec<&str> = Vec::new();
    let mut calls = Vec::new();
    let mut unreadable = 0;
    let mut found = false;
    // Set once a call is read; prose after it means the call was mid-explanation.
    let mut after_call = false;
    let mut mid_text = false;
    while let Some((at, opener)) = find_opener(text, search, known) {
        // Markup inside a code span or fence is quoted text, never a call.
        if let Some((start, end)) = next_code_span(text, search) {
            if start <= at {
                search = end;
                continue;
            }
        }
        found = true;
        let piece = &text[pos..at];
        if after_call && !piece.trim().is_empty() {
            mid_text = true;
        }
        pieces.push(piece);
        match read_call(text, at, opener) {
            Some((name, arguments, end)) => {
                calls.push(ToolCall {
                    id: format!("text_call_{step}_{}", calls.len()),
                    name,
                    arguments,
                });
                after_call = true;
                pos = end;
            }
            None => {
                if !matches!(opener, Opener::Stray(_)) {
                    unreadable += 1;
                }
                pos = match opener {
                    Opener::Stray(len) => at + len,
                    _ => unreadable_end(text, at, opener),
                };
            }
        }
        search = pos;
    }
    if !found {
        return None;
    }
    let tail = &text[pos..];
    if after_call && !tail.trim().is_empty() {
        mid_text = true;
    }
    pieces.push(tail);
    // A call written as text runs only as the last thing in the reply. One followed by more prose
    // (or code) may be an example or a plan the model is describing, so none of them run: the
    // reply is treated as unreadable (notice to the member, a retry for the model).
    if mid_text && !calls.is_empty() {
        unreadable += calls.len();
        calls.clear();
    }
    Some(Extracted {
        content: join(&pieces),
        calls,
        unreadable,
    })
}

/// The first Markdown code span or fence that starts at or after `from`: `(start, end)`, end
/// exclusive. A run of three or more backticks (or tildes) at the start of a line opens a fence
/// that runs to a closing line of the same character at least as long, or to the end of the text.
/// Any other backtick run opens an inline span closed by the next run of the same length; a run
/// with no partner is a literal backtick and is skipped.
fn next_code_span(text: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let run = |i: usize, c: u8| bytes[i..].iter().take_while(|&&b| b == c).count();
    let mut i = from;
    while i < bytes.len() {
        let c = bytes[i];
        if c != b'`' && c != b'~' {
            i += 1;
            continue;
        }
        let n = run(i, c);
        let line_start = text[..i].rfind('\n').map_or(0, |l| l + 1);
        let at_line_start = text[line_start..i].trim().is_empty();
        if n >= 3 && at_line_start {
            // Fence: find a closing line made of the same character, at least n long.
            let mut line = text[i..].find('\n').map(|l| i + l + 1);
            while let Some(l) = line {
                let rest = &text[l..];
                let trimmed = rest.trim_start_matches([' ', '\t']);
                let off = l + (rest.len() - trimmed.len());
                if off < bytes.len() && bytes[off] == c && run(off, c) >= n {
                    let close = off + run(off, c);
                    let end = text[close..].find('\n').map_or(text.len(), |e| close + e);
                    return Some((i, end));
                }
                line = text[l..].find('\n').map(|e| l + e + 1);
            }
            return Some((i, text.len()));
        }
        if c == b'`' {
            // Inline span: the next backtick run of exactly n.
            let mut j = i + n;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let m = run(j, b'`');
                    if m == n {
                        return Some((i, j + m));
                    }
                    j += m;
                } else {
                    j += 1;
                }
            }
        }
        i += n;
    }
    None
}

/// Keeps tool-call markup out of the streamed text. Text is passed on as it arrives, except a
/// tail that could still turn into markup (and trailing whitespace) is held back until it is
/// known not to; from the first markup on, nothing more of the step is shown. What it shows is
/// always a prefix of [`extract`]'s cleaned text for the same reply.
pub struct StreamGuard {
    openers: Vec<String>,
    buf: String,
    stopped: bool,
}

impl StreamGuard {
    /// `names`: the session's tool names (a bare `name{` or `call:name` starts markup).
    pub fn new(names: &[String]) -> Self {
        StreamGuard {
            openers: literal_openers(names),
            buf: String::new(),
            stopped: false,
        }
    }

    /// Add streamed text; returns what may be shown now.
    pub fn push(&mut self, delta: &str) -> String {
        if self.stopped {
            return String::new();
        }
        self.buf.push_str(delta);
        let first = self
            .openers
            .iter()
            .filter_map(|o| self.buf.find(o.as_str()))
            .min();
        if let Some(at) = first {
            self.stopped = true;
            let shown = self.buf[..at].trim_end().to_string();
            self.buf.clear();
            return shown;
        }
        // Hold back the longest tail that is a proper prefix of an opener.
        let mut hold = 0;
        for o in &self.openers {
            for k in (1..o.len().min(self.buf.len() + 1)).rev() {
                if k > hold && o.is_char_boundary(k) && self.buf.ends_with(&o[..k]) {
                    hold = k;
                    break;
                }
            }
        }
        let cut = self.buf.len() - hold;
        let safe_end = self.buf[..cut].trim_end().len();
        let shown = self.buf[..safe_end].to_string();
        self.buf.drain(..safe_end);
        shown
    }

    /// The end of the stream: whatever is still held, unless markup began.
    pub fn finish(&mut self) -> String {
        if self.stopped {
            return String::new();
        }
        std::mem::take(&mut self.buf)
    }
}

const CLAIM_PHRASES: &[&str] = &[
    "i created",
    "i've created",
    "i have created",
    "i made",
    "i've made",
    "i have made",
    "i wrote",
    "i've written",
    "i have written",
    "i saved",
    "i've saved",
    "i have saved",
    "i added",
    "i've added",
    "i have added",
    "i deleted",
    "i've deleted",
    "i have deleted",
    "i removed",
    "i've removed",
    "i have removed",
    "i moved",
    "i've moved",
    "i have moved",
    "i renamed",
    "i've renamed",
    "i have renamed",
    "i copied",
    "i've copied",
    "i have copied",
    "i updated",
    "i've updated",
    "i have updated",
    "i edited",
    "i've edited",
    "i have edited",
    "i successfully",
    "has been created",
    "have been created",
    "was created",
    "were created",
    "has been saved",
    "was saved",
    "has been written",
    "was written",
    "has been deleted",
    "was deleted",
    "has been removed",
    "was removed",
    "has been moved",
    "was moved",
    "has been renamed",
    "was renamed",
    "has been added",
    "was added",
    "has been updated",
    "was updated",
    "created successfully",
    "saved successfully",
    "written successfully",
];
const CLAIM_OBJECTS: &[&str] = &[
    "file",
    "folder",
    "directory",
    "desktop",
    "document",
    ".txt",
    ".md",
];
const NEGATIONS: &[&str] = &[
    "not ",
    "n't",
    "never",
    "unable",
    "cannot",
    "failed",
    "could not",
];

/// Whether `answer` tells the member that something on the device was created or changed (a
/// file, a folder, a document). Negated sentences, questions and plans do not count.
pub fn claims_a_change(answer: &str) -> bool {
    let lower = answer.to_lowercase().replace(". ", "\n");
    lower
        .split(['\n', '!', '?'])
        .filter(|s| !NEGATIONS.iter().any(|n| s.contains(n)))
        .any(|s| {
            CLAIM_PHRASES.iter().any(|p| s.contains(p))
                && CLAIM_OBJECTS.iter().any(|o| s.contains(o))
        })
}
