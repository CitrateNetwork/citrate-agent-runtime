//! HERMES-TOOLS-066 (core 0.6.6): a tool call the model wrote as text (Gemma 4's native
//! `<|tool_call>call:name{...}<tool_call|>`, the degraded forms a small quantized model drifts
//! into, or `<tool_call>{json}</tool_call>`) is run like a structured call, never shown to the
//! member, and never left to stand in for a result. Driven offline with scripted turns.
use citrate_agent_loop::text_calls::{self, StreamGuard};
use citrate_agent_loop::*;
use std::sync::{Arc, Mutex};

const Q: &str = "<|\"|>";

fn known(name: &str) -> bool {
    matches!(name, "shell_run" | "fs_write" | "node_status")
}

// ---- extraction -------------------------------------------------------------------------------

#[test]
fn gemma_native_call_is_read_with_its_arguments_as_json() {
    let text = format!(
        "Let's look first. <|tool_call>call:shell_run{{argv:[{Q}ls{Q},{Q}-la{Q}],cwd:{Q}~/Desktop/test-folder{Q},timeout:30,dry:false}}<tool_call|>"
    );
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert_eq!(x.calls.len(), 1);
    assert_eq!(x.calls[0].name, "shell_run");
    let args: serde_json::Value = serde_json::from_str(&x.calls[0].arguments).unwrap();
    assert_eq!(
        args,
        serde_json::json!({"argv": ["ls", "-la"], "cwd": "~/Desktop/test-folder", "timeout": 30, "dry": false})
    );
    assert_eq!(x.content, "Let's look first.");
    assert_eq!(x.unreadable, 0);
}

#[test]
fn the_owner_reported_degraded_form_is_read_too() {
    // The 0.6.5 report: `<call>` instead of the `<|tool_call>` token, `<tool_call|>` after.
    let text = format!(
        "Let's run ls to verify the contents of the test-folder first ... <call>shell_run{{argv:[{Q}ls{Q}],cwd:{Q}~/desktop/test-folder{Q}}}<tool_call|>"
    );
    let x = text_calls::extract(&text, 2, &known).expect("markup found");
    assert_eq!(x.calls.len(), 1, "{x:?}");
    assert_eq!(x.calls[0].name, "shell_run");
    assert_eq!(x.calls[0].id, "text_call_2_0");
    let args: serde_json::Value = serde_json::from_str(&x.calls[0].arguments).unwrap();
    assert_eq!(args["argv"], serde_json::json!(["ls"]));
    assert_eq!(args["cwd"], "~/desktop/test-folder");
    assert!(!x.content.contains('<'), "{}", x.content);
    assert!(x.content.starts_with("Let's run ls"));
}

#[test]
fn bare_call_prefix_and_bare_known_name_are_read_but_unknown_bare_words_are_prose() {
    let a = format!("call:fs_write{{path:{Q}/tmp/a.txt{Q},content:{Q}hi{Q}}}<tool_call|>");
    let x = text_calls::extract(&a, 1, &known).expect("markup found");
    assert_eq!(x.calls[0].name, "fs_write");
    let b = format!("fs_write{{path:{Q}/tmp/b.txt{Q},content:{Q}x{Q}}}");
    let x = text_calls::extract(&b, 1, &known).expect("markup found");
    assert_eq!(x.calls[0].name, "fs_write");
    // Prose and code that merely look similar are left alone.
    assert!(text_calls::extract("Please call: me later {soon}", 1, &known).is_none());
    assert!(text_calls::extract("let s = format!{x}; recall: done", 1, &known).is_none());
    assert!(text_calls::extract("A plain answer.", 1, &known).is_none());
}

#[test]
fn json_tool_call_tags_are_read() {
    let text = r#"<tool_call>{"name": "node_status", "arguments": {}}</tool_call>
<tool_call>
{"name": "fs_write", "arguments": "{\"path\":\"/tmp/c\",\"content\":\"z\"}"}
</tool_call>"#;
    let x = text_calls::extract(text, 3, &known).expect("markup found");
    assert_eq!(x.calls.len(), 2);
    assert_eq!(x.calls[0].name, "node_status");
    assert_eq!(x.calls[0].arguments, "{}");
    assert_eq!(x.calls[1].name, "fs_write");
    let args: serde_json::Value = serde_json::from_str(&x.calls[1].arguments).unwrap();
    assert_eq!(args["path"], "/tmp/c");
    assert_eq!(x.content, "");
}

#[test]
fn several_native_calls_and_nested_values_are_read_in_order() {
    let text = format!(
        "<|tool_call>call:node_status{{}}<tool_call|><|tool_call>call:fs_write{{path:{Q}/tmp/d{Q},meta:{{tags:[{Q}a{Q},1.5,null,true]}},content:{Q}line, with: punctuation}}{Q}}}<tool_call|>"
    );
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert_eq!(x.calls.len(), 2);
    assert_eq!(x.calls[0].arguments, "{}");
    let args: serde_json::Value = serde_json::from_str(&x.calls[1].arguments).unwrap();
    assert_eq!(
        args["meta"]["tags"],
        serde_json::json!(["a", 1.5, null, true])
    );
    assert_eq!(args["content"], "line, with: punctuation}");
    assert_eq!(x.calls[1].id, "text_call_1_1");
}

#[test]
fn markup_that_cannot_be_read_is_removed_and_counted() {
    let text = format!("I'll do it now. <|tool_call>call:shell_run{{argv:[{Q}ls<tool_call|> Done!");
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert!(x.calls.is_empty());
    assert_eq!(x.unreadable, 1);
    assert!(!x.content.contains("tool_call"), "{}", x.content);
    assert!(!x.content.contains(Q), "{}", x.content);
    assert!(x.content.starts_with("I'll do it now."));
}

#[test]
fn a_stray_string_delimiter_is_unreadable_markup() {
    let text = format!("ok\nmystery_tool{{x:{Q}1{Q}}}\nmore");
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert!(x.calls.is_empty());
    assert_eq!(x.unreadable, 1);
    assert!(!x.content.contains(Q));
}

// ---- the stream guard ----------------------------------------------------------------------------

fn stream(pieces: &[&str]) -> String {
    let mut g = StreamGuard::new(&["shell_run".to_string(), "fs_write".to_string()]);
    let mut out = String::new();
    for p in pieces {
        out.push_str(&g.push(p));
    }
    out.push_str(&g.finish());
    out
}

#[test]
fn the_stream_guard_never_lets_markup_through_even_split_across_pieces() {
    let shown = stream(&[
        "Let's run ls first. <|to",
        "ol_call>call:shell_run{argv:[<|\"",
        "|>ls<|\"|>]}<tool_call|>",
    ]);
    assert_eq!(shown, "Let's run ls first.");
    let shown = stream(&["first ... <ca", "ll>shell_run{argv:[]}"]);
    assert_eq!(shown, "first ...");
    let shown = stream(&["now fs_wr", "ite{path:<|\"|>/x<|\"|>}"]);
    assert_eq!(shown, "now");
}

#[test]
fn the_stream_guard_passes_plain_text_through_unchanged() {
    let text = "Here is a < sign, a call: to action, and code `a < b`.\n\nBye. ";
    let pieces: Vec<&str> = text.split_inclusive(' ').collect();
    assert_eq!(stream(&pieces), text);
}

#[test]
fn what_the_guard_showed_is_always_a_prefix_of_the_cleaned_text() {
    let raw = format!("Checking the folder now.   <call>shell_run{{argv:[{Q}ls{Q}]}}<tool_call|>\nThen I'll report.");
    let shown = stream(&[&raw[..20], &raw[20..31], &raw[31..]]);
    let x = text_calls::extract(&raw, 1, &known).unwrap();
    assert!(
        x.content.starts_with(&shown),
        "shown {shown:?} cleaned {:?}",
        x.content
    );
}

// ---- claims -------------------------------------------------------------------------------------

#[test]
fn a_change_claim_is_recognised_and_a_refusal_or_plan_is_not() {
    for claim in [
        "I created a folder called test-folder on your Desktop and added hello.txt to it.",
        "Done! The file has been created at ~/Desktop/test-folder/hello.txt.",
        "I've written the notes file.",
        "I successfully saved your document.",
        "The folder was created.",
    ] {
        assert!(text_calls::claims_a_change(claim), "{claim}");
    }
    for fine in [
        "I have not created the folder yet.",
        "I couldn't create the file: permission denied.",
        "Shall I create a folder on your Desktop?",
        "To create a file, I need your approval.",
        "Your node is validating.",
        "I was unable to write the file.",
    ] {
        assert!(!text_calls::claims_a_change(fine), "{fine}");
    }
}

// ---- through the loop -----------------------------------------------------------------------------

struct ScriptLlm {
    turns: Mutex<Vec<AssistantTurn>>,
    seen: Mutex<Vec<CompletionRequest>>,
    /// Stream each scripted turn's text in pieces of this many bytes.
    piece: usize,
}
impl ScriptLlm {
    fn new(turns: Vec<AssistantTurn>) -> Self {
        let mut t = turns;
        t.reverse();
        ScriptLlm {
            turns: Mutex::new(t),
            seen: Mutex::new(vec![]),
            piece: 7,
        }
    }
}
impl LlmClient for ScriptLlm {
    fn complete(&self, req: &CompletionRequest) -> Result<AssistantTurn, LlmError> {
        self.seen.lock().unwrap().push(req.clone());
        Ok(self
            .turns
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| AssistantTurn::text("(script exhausted)")))
    }
    fn complete_streaming(
        &self,
        req: &CompletionRequest,
        on_delta: &mut dyn FnMut(&str),
    ) -> Result<(AssistantTurn, Option<TokenUsage>), LlmError> {
        let t = self.complete(req)?;
        let bytes = t.content.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let mut end = (at + self.piece).min(bytes.len());
            while !t.content.is_char_boundary(end) {
                end += 1;
            }
            on_delta(&t.content[at..end]);
            at = end;
        }
        Ok((t, None))
    }
}

struct RecordingHost {
    calls: Mutex<Vec<ToolCall>>,
    result: ToolOutcome,
}
impl ToolHost for RecordingHost {
    fn execute(&self, call: &ToolCall) -> ToolOutcome {
        self.calls.lock().unwrap().push(call.clone());
        self.result.clone()
    }
}

#[derive(Default)]
struct Sink(Mutex<Vec<Event>>);
impl EventSink for Sink {
    fn emit(&self, ev: Event) {
        self.0.lock().unwrap().push(ev);
    }
}
impl Sink {
    fn kinds(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().iter().map(Event::kind).collect()
    }
    fn streamed(&self) -> String {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::AssistantDelta { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect()
    }
    fn notices(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::Notice { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect()
    }
    fn final_text(&self) -> Option<String> {
        self.0.lock().unwrap().iter().find_map(|e| match e {
            Event::Final { content } => Some(content.clone()),
            _ => None,
        })
    }
}

fn effectful(name: &str) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: format!("{name} tool"),
        parameters: serde_json::json!({"type": "object"}),
        host: HostKind::Sidecar,
        annotations: ToolAnnotations {
            effect: Some(Effect::Write),
            trust: Some(Trust::Trusted),
            ..Default::default()
        },
    }
}

fn cfg(max_steps: u32) -> LoopConfig {
    LoopConfig {
        model: "gemma-4".into(),
        system_prompt: "You are Hermes.".into(),
        max_steps,
        max_tool_calls_per_step: 4,
        max_tokens: 512,
    }
}

fn registry(result: ToolOutcome) -> (ToolRegistry, Arc<RecordingHost>) {
    let host = Arc::new(RecordingHost {
        calls: Mutex::new(vec![]),
        result,
    });
    let reg = ToolRegistry::new(vec![effectful("shell_run"), effectful("fs_write")])
        .with_host(HostKind::Sidecar, host.clone());
    (reg, host)
}

#[test]
fn a_native_text_call_runs_and_the_loop_continues_to_the_answer() {
    let llm = ScriptLlm::new(vec![
        AssistantTurn::text(format!(
            "Let's run ls first ... <call>shell_run{{argv:[{Q}ls{Q}],cwd:{Q}~/Desktop/test-folder{Q}}}<tool_call|>"
        )),
        AssistantTurn::text("The folder holds hello.txt."),
    ]);
    let (reg, host) = registry(ToolOutcome::Ok("hello.txt".into()));
    let sink = Sink::default();
    let mut history = vec![];
    let out = run_turn(
        &cfg(6),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut history,
        "list it",
    );
    assert_eq!(
        out,
        RunOutcome::Answered("The folder holds hello.txt.".into())
    );
    let ran = host.calls.lock().unwrap().clone();
    assert_eq!(ran.len(), 1);
    assert_eq!(ran[0].name, "shell_run");
    assert_eq!(
        sink.kinds(),
        vec![
            "step_start",
            "assistant_delta",
            "tool_call",
            "tool_result",
            "step_end",
            "step_start",
            "assistant_delta",
            "final",
            "done"
        ]
    );
    let streamed = sink.streamed();
    assert!(
        !streamed.contains("<call>") && !streamed.contains(Q),
        "{streamed}"
    );
    // History carries the call as a structured call, so the next request shows the model its own
    // call in the template's native form, and the tool result follows it.
    assert_eq!(history[1].tool_calls.len(), 1);
    assert!(!history[1].content.contains("shell_run{"));
    assert_eq!(history[2].role, Role::Tool);
    let second = &llm.seen.lock().unwrap()[1];
    assert!(second.messages.iter().any(|m| m.role == Role::Tool));
}

#[test]
fn an_unreadable_call_is_never_shown_and_the_model_is_told_nothing_ran() {
    let llm = ScriptLlm::new(vec![
        AssistantTurn::text(format!("On it. <|tool_call>call:shell_run{{argv:[{Q}ls")),
        AssistantTurn::tools(vec![ToolCall {
            id: "c2".into(),
            name: "shell_run".into(),
            arguments: r#"{"argv":["ls"]}"#.into(),
        }]),
        AssistantTurn::text("It holds hello.txt."),
    ]);
    let (reg, host) = registry(ToolOutcome::Ok("hello.txt".into()));
    let sink = Sink::default();
    let mut history = vec![];
    let out = run_turn(
        &cfg(6),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut history,
        "list it",
    );
    assert_eq!(out, RunOutcome::Answered("It holds hello.txt.".into()));
    assert_eq!(
        host.calls.lock().unwrap().len(),
        1,
        "only the readable retry ran"
    );
    assert!(!sink.streamed().contains("tool_call"));
    let notes = sink.notices();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("could not run that step"), "{}", notes[0]);
    // The model was told, in the next request, that nothing ran.
    let second = &llm.seen.lock().unwrap()[1];
    let told = second
        .messages
        .iter()
        .any(|m| m.role == Role::User && m.content.contains("nothing ran"));
    assert!(told, "{:?}", second.messages);
}

#[test]
fn a_claimed_change_with_no_tool_result_is_sent_back_once_then_annotated() {
    let claim = "I created test-folder on your Desktop and added hello.txt.";
    let llm = ScriptLlm::new(vec![AssistantTurn::text(claim), AssistantTurn::text(claim)]);
    let (reg, host) = registry(ToolOutcome::Ok("ok".into()));
    let sink = Sink::default();
    let mut history = vec![];
    let out = run_turn(
        &cfg(6),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut history,
        "make a folder",
    );
    assert!(host.calls.lock().unwrap().is_empty());
    let RunOutcome::Answered(answer) = out else {
        panic!("answered")
    };
    assert!(
        answer.starts_with(claim),
        "the streamed text stays a prefix: {answer}"
    );
    assert!(answer.contains(text_calls::NO_TOOL_RAN_NOTE), "{answer}");
    assert_eq!(sink.final_text().as_deref(), Some(answer.as_str()));
    assert_eq!(llm.seen.lock().unwrap().len(), 2, "one retry, not a loop");
    let second = &llm.seen.lock().unwrap()[1];
    assert!(second
        .messages
        .iter()
        .any(|m| m.role == Role::User && m.content.contains("No tool ran")));
}

#[test]
fn a_change_claim_backed_by_a_tool_result_this_turn_is_left_alone() {
    let llm = ScriptLlm::new(vec![
        AssistantTurn::text(format!(
            "<|tool_call>call:fs_write{{path:{Q}/tmp/t/hello.txt{Q},content:{Q}hi{Q}}}<tool_call|>"
        )),
        AssistantTurn::text("I created hello.txt in /tmp/t."),
    ]);
    let (reg, _host) = registry(ToolOutcome::Ok("{\"written\":true}".into()));
    let sink = Sink::default();
    let mut history = vec![];
    let out = run_turn(
        &cfg(6),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut history,
        "write it",
    );
    assert_eq!(
        out,
        RunOutcome::Answered("I created hello.txt in /tmp/t.".into())
    );
    assert!(sink.notices().is_empty());
}

#[test]
fn a_claimed_change_after_a_denied_call_is_still_unbacked() {
    let llm = ScriptLlm::new(vec![
        AssistantTurn::text(format!(
            "<call>fs_write{{path:{Q}/tmp/x{Q},content:{Q}a{Q}}}<tool_call|>"
        )),
        AssistantTurn::text("I saved the file /tmp/x."),
        AssistantTurn::text("I saved the file /tmp/x."),
    ]);
    let (reg, _host) = registry(ToolOutcome::Denied("the member declined".into()));
    let sink = Sink::default();
    let mut history = vec![];
    let out = run_turn(
        &cfg(6),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut history,
        "save it",
    );
    let RunOutcome::Answered(answer) = out else {
        panic!("answered")
    };
    assert!(answer.contains(text_calls::NO_TOOL_RAN_NOTE), "{answer}");
}

#[test]
fn structured_calls_are_unchanged_and_stray_markup_in_their_text_is_removed() {
    let llm = ScriptLlm::new(vec![
        AssistantTurn {
            content: "checking <tool_call|>".into(),
            tool_calls: vec![ToolCall {
                id: "s1".into(),
                name: "shell_run".into(),
                arguments: r#"{"argv":["ls"]}"#.into(),
            }],
        },
        AssistantTurn::text("Listed."),
    ]);
    let (reg, host) = registry(ToolOutcome::Ok("a".into()));
    let sink = Sink::default();
    let mut history = vec![];
    run_turn(
        &cfg(6),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut history,
        "ls",
    );
    let ran = host.calls.lock().unwrap().clone();
    assert_eq!(ran.len(), 1);
    assert_eq!(ran[0].id, "s1");
    assert_eq!(history[1].content, "checking");
}

// ---- quoted examples and calls mid-explanation (REV on #173) ------------------------------------

#[test]
fn markup_in_a_fenced_block_or_an_inline_code_span_is_quoted_text_and_never_a_call() {
    let fenced = format!(
        "To write a file, a call looks like this:\n```\n<|tool_call>call:fs_write{{path:{Q}/tmp/x{Q},content:{Q}hi{Q}}}<tool_call|>\n```\nTell me if you want that."
    );
    assert!(text_calls::extract(&fenced, 1, &known).is_none());
    let tilde = format!("~~~text\n<call>shell_run{{argv:[{Q}rm{Q}]}}<tool_call|>\n~~~");
    assert!(text_calls::extract(&tilde, 1, &known).is_none());
    let unclosed = format!("Example:\n```\nfs_write{{path:{Q}/tmp/y{Q}}}");
    assert!(text_calls::extract(&unclosed, 1, &known).is_none());
    let inline = format!(
        "The form is `<call>shell_run{{argv:[{Q}ls{Q}]}}<tool_call|>` and ``fs_write{{path:{Q}/a{Q}}}`` too."
    );
    assert!(text_calls::extract(&inline, 1, &known).is_none());
}

#[test]
fn a_real_call_after_a_quoted_example_still_runs() {
    let text = format!(
        "The form is `fs_write{{...}}`. Writing it now.\n<|tool_call>call:fs_write{{path:{Q}/tmp/z{Q},content:{Q}a `tick` and ```fence```{Q}}}<tool_call|>"
    );
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert_eq!(x.calls.len(), 1, "{x:?}");
    assert_eq!(x.unreadable, 0);
    let args: serde_json::Value = serde_json::from_str(&x.calls[0].arguments).unwrap();
    assert_eq!(args["content"], "a `tick` and ```fence```");
    assert!(x.content.contains("`fs_write{...}`"), "{}", x.content);
}

#[test]
fn a_call_followed_by_more_prose_is_not_run_and_counts_as_unreadable() {
    let text = format!(
        "I would run <call>shell_run{{argv:[{Q}rm{Q},{Q}-rf{Q},{Q}x{Q}]}}<tool_call|> but only if you agree."
    );
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert!(x.calls.is_empty(), "{x:?}");
    assert_eq!(x.unreadable, 1);
    assert!(!x.content.contains("shell_run"), "{}", x.content);
    // Two calls with prose between them: neither runs.
    let two = format!(
        "<|tool_call>call:node_status{{}}<tool_call|> then later <|tool_call>call:node_status{{}}<tool_call|>"
    );
    let x = text_calls::extract(&two, 1, &known).expect("markup found");
    assert!(x.calls.is_empty());
    assert_eq!(x.unreadable, 2);
    // A call followed by a code block is mid-explanation too.
    let code_after = format!("<call>node_status{{}}<tool_call|>\n```\nexample\n```");
    let x = text_calls::extract(&code_after, 1, &known).expect("markup found");
    assert!(x.calls.is_empty());
}

#[test]
fn a_call_at_the_end_with_only_whitespace_or_a_stray_terminator_after_it_runs() {
    let text = format!("Checking. <call>node_status{{}}<tool_call|>\n  <tool_call|>\n");
    let x = text_calls::extract(&text, 1, &known).expect("markup found");
    assert_eq!(x.calls.len(), 1, "{x:?}");
    assert_eq!(x.unreadable, 0);
}

#[test]
fn a_quoted_example_in_a_reply_runs_nothing_and_reaches_the_member_as_written() {
    let reply = format!(
        "Here is the form:\n```\n<|tool_call>call:fs_write{{path:{Q}/tmp/x{Q},content:{Q}hi{Q}}}<tool_call|>\n```"
    );
    let llm = ScriptLlm::new(vec![AssistantTurn::text(reply.clone())]);
    let (reg, host) = registry(ToolOutcome::Ok("written".into()));
    let sink = Sink::default();
    let out = run_turn(
        &cfg(4),
        &llm,
        &reg,
        &sink,
        &StopFlag::default(),
        &mut vec![],
        "how do you write a file?",
    );
    assert_eq!(out, RunOutcome::Answered(reply));
    assert!(host.calls.lock().unwrap().is_empty(), "nothing ran");
    assert!(sink.notices().is_empty());
}
