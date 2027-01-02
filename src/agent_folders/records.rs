//! What the lines of an agent's record say it did with files.
//!
//! A call is what the model asked for, not what happened: a use is known from
//! the result of the call, and a refused or failed call is none. Which tools
//! name a file, and in which argument, is published
//! (`agent_visibility_params::agent_folders`); the shapes of the lines are the
//! formats' own. A shell command is not read: its text says no folder for
//! sure.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::agent_transcripts::launch::{file_url_path, line_timestamp, structured_blocks};
use crate::agent_transcripts::parsing::is_permission_denial_text;
use crate::agent_visibility_params::{AgentFileAct, AgentFileArgument, AgentFileCallJSON};

/// Files one call names that are looked at.
const MAX_FILES_PER_CALL: usize = 256;
/// Longest text taken for a path.
const MAX_PATH_BYTES: usize = 16 * 1024;

/// A file or a folder a call names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Named {
    pub text: String,
    /// `File`, `Folder`, or a pattern's folder: never `Patch`.
    pub names: AgentFileArgument,
    pub act: AgentFileAct,
}

/// What became of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Done,
    /// Refused, or ended with an error.
    Failed,
    /// The record does not say.
    Untold,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Event {
    /// The directory the session works in from here on.
    Directory(String),
    /// The model answered, or called a tool: its session is at work.
    Acted,
    Call {
        id: Option<String>,
        named: Vec<Named>,
    },
    Result {
        id: String,
        outcome: Outcome,
    },
    /// Files a record names once they were used.
    Used(Vec<Named>),
    /// The record starts with a copy of another session's.
    Copied,
}

/// The formats of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// `message.content[]` with `tool_use` and `tool_result` blocks.
    Blocks,
    /// Codex: a `payload` per line.
    Payloads,
    /// OpenClaw and Pi: a message per line, a result being a message of its
    /// own (`toolResult`).
    Messages,
}

/// The tools of one agent that name files.
pub(super) struct FileCalls {
    by_tool: HashMap<String, Vec<AgentFileCallJSON>>,
}

impl FileCalls {
    pub fn new(published: &[AgentFileCallJSON]) -> Self {
        let mut by_tool: HashMap<String, Vec<AgentFileCallJSON>> = HashMap::new();
        for entry in published {
            for tool in &entry.tools {
                by_tool
                    .entry(tool.trim().to_lowercase())
                    .or_default()
                    .push(entry.clone());
            }
        }
        Self { by_tool }
    }

    /// What the call of `tool` with `input` names.
    pub fn named(&self, tool: &str, input: &Value) -> Vec<Named> {
        let mut named = Vec::new();
        for entry in self
            .by_tool
            .get(&tool.trim().to_lowercase())
            .into_iter()
            .flatten()
        {
            let mut texts = Vec::new();
            match input {
                // A patch may be the whole input.
                Value::String(text) if entry.names == AgentFileArgument::Patch => {
                    texts.push(text.as_str());
                }
                _ => {
                    for argument in &entry.arguments {
                        texts_at(input, argument, &mut texts);
                    }
                }
            }
            for text in texts {
                if entry.names == AgentFileArgument::Patch {
                    patched_files(text, &mut named);
                } else {
                    push(&mut named, text, entry.names, entry.act);
                }
            }
        }
        named
    }
}

fn push(named: &mut Vec<Named>, text: &str, names: AgentFileArgument, act: AgentFileAct) {
    let text = text.trim_matches(['\r', '\n']);
    if text.trim().is_empty() || text.len() > MAX_PATH_BYTES || named.len() >= MAX_FILES_PER_CALL {
        return;
    }
    named.push(Named {
        text: file_url_path(text),
        names,
        act,
    });
}

/// The texts `argument` holds: a text, or a list of them. `files.path` is the
/// `path` of every item of `files`.
fn texts_at<'a>(input: &'a Value, argument: &str, texts: &mut Vec<&'a str>) {
    let (key, below) = match argument.split_once('.') {
        Some((key, below)) => (key, Some(below)),
        None => (argument, None),
    };
    let Some(value) = input.get(key) else {
        return;
    };
    let items = match value {
        Value::Array(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    for item in items.iter().take(MAX_FILES_PER_CALL) {
        match below {
            Some(below) if item.is_object() => texts_at(item, below, texts),
            _ => texts.extend(item.as_str()),
        }
    }
}

/// The files a patch in the `*** Begin Patch` form names.
fn patched_files(patch: &str, named: &mut Vec<Named>) {
    const HEADERS: [(&str, AgentFileAct); 4] = [
        ("*** Add File: ", AgentFileAct::Change),
        ("*** Update File: ", AgentFileAct::Change),
        ("*** Move to: ", AgentFileAct::Change),
        ("*** Delete File: ", AgentFileAct::Remove),
    ];
    for line in patch.lines() {
        for (header, act) in HEADERS {
            if let Some(path) = line.strip_prefix(header) {
                push(named, path.trim(), AgentFileArgument::File, act);
            }
        }
    }
}

impl Shape {
    /// Whether a line may say something: most of a record is text and
    /// results, which need not be parsed. `waiting`: calls wait for a result.
    pub fn is_worth_parsing(self, line: &str, waiting: bool) -> bool {
        let holds = |markers: &[&str]| markers.iter().any(|marker| line.contains(marker));
        match self {
            Self::Blocks => holds(&["\"assistant\""]) || (waiting && holds(&["\"tool_result\""])),
            Self::Payloads => holds(&[
                "\"response_item\"",
                "\"session_meta\"",
                "\"turn_context\"",
                "\"item_completed\"",
                "\"patch_apply_end\"",
            ]),
            Self::Messages => {
                holds(&["\"assistant\"", "\"session\"", "\"nestedCalls\""])
                    || (waiting && holds(&["\"toolResult\""]))
            }
        }
    }

    /// When the line was written, and what it says.
    pub fn read(self, line: &Value, calls: &FileCalls) -> (Option<DateTime<Utc>>, Vec<Event>) {
        let mut events = Vec::new();
        match self {
            Self::Blocks => read_blocks(line, calls, &mut events),
            Self::Payloads => read_payload(line, calls, &mut events),
            Self::Messages => read_message(line, calls, &mut events),
        }
        (line_timestamp(line), events)
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("").trim()
}

fn directory(value: &Value) -> Option<Event> {
    let directory = text(value, "cwd");
    (!directory.is_empty()).then(|| Event::Directory(file_url_path(directory)))
}

fn id_of(block: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .map(|key| text(block, key))
        .find(|id| !id.is_empty())
        .map(str::to_string)
}

// ---- Claude Code, Claude Desktop, Cursor, and the lines made of Cline's ----

fn read_blocks(line: &Value, calls: &FileCalls, events: &mut Vec<Event>) {
    events.extend(directory(line));
    let role = line
        .get("message")
        .map(|message| text(message, "role"))
        .filter(|role| !role.is_empty())
        .unwrap_or_else(|| text(line, "role"));
    if role == "assistant" || text(line, "type") == "assistant" {
        events.push(Event::Acted);
    }
    for block in structured_blocks(line) {
        match text(block, "type") {
            "tool_use" => events.push(Event::Call {
                id: id_of(block, &["id"]),
                named: calls.named(
                    text(block, "name"),
                    block.get("input").unwrap_or(&Value::Null),
                ),
            }),
            "tool_result" => {
                if let Some(id) = id_of(block, &["tool_use_id"]) {
                    // Without the field, a refusal is known by its words.
                    let failed = block
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| {
                            is_permission_denial_text(&start_of(block.get("content")))
                        });
                    events.push(Event::Result {
                        id,
                        outcome: done_if(!failed),
                    });
                }
            }
            _ => {}
        }
    }
}

/// The start of a result's text, where a refusal is said.
fn start_of(content: Option<&Value>) -> String {
    let text = match content {
        Some(Value::String(text)) => text.as_str(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .find_map(|block| block.get("text").and_then(Value::as_str))
            .unwrap_or(""),
        _ => "",
    };
    text.chars().take(1_000).collect()
}

// ---- Codex ----------------------------------------------------------------

fn read_payload(line: &Value, calls: &FileCalls, events: &mut Vec<Event>) {
    let Some(payload) = line.get("payload") else {
        return;
    };
    match text(line, "type") {
        "session_meta" => {
            if !text(payload, "forked_from_id").is_empty() {
                events.push(Event::Copied);
            }
            events.extend(directory(payload));
        }
        "turn_context" => events.extend(directory(payload)),
        "response_item" => match text(payload, "type") {
            "message" if text(payload, "role") == "assistant" => events.push(Event::Acted),
            "function_call" | "custom_tool_call" => {
                events.push(Event::Acted);
                let parsed;
                let input = match payload.get("arguments").or_else(|| payload.get("input")) {
                    // The arguments of a function are JSON in a text, the
                    // input of a custom tool is a text of its own.
                    Some(Value::String(arguments)) => {
                        parsed = serde_json::from_str::<Value>(arguments)
                            .ok()
                            .filter(Value::is_object)
                            .unwrap_or_else(|| Value::String(arguments.clone()));
                        &parsed
                    }
                    Some(input) => input,
                    None => &Value::Null,
                };
                events.push(Event::Call {
                    id: id_of(payload, &["call_id", "id"]),
                    named: calls.named(text(payload, "name"), input),
                });
            }
            "function_call_output" | "custom_tool_call_output" => {
                if let Some(id) = id_of(payload, &["call_id"]) {
                    events.push(Event::Result {
                        id,
                        outcome: codex_outcome(payload.get("output")),
                    });
                }
            }
            _ => {}
        },
        "event_msg" => match text(payload, "type") {
            "item_completed" => {
                let Some(item) = payload.get("item") else {
                    return;
                };
                if text(item, "type") == "FileChange" && text(item, "status") == "completed" {
                    events.push(Event::Used(changed_files(item.get("changes"))));
                }
            }
            "patch_apply_end" if payload.get("success").and_then(Value::as_bool) == Some(true) => {
                events.push(Event::Used(changed_files(payload.get("changes"))));
            }
            _ => {}
        },
        _ => {}
    }
}

/// `{<path>: {"type": "add" | "update" | "delete", "move_path": ...}}`.
fn changed_files(changes: Option<&Value>) -> Vec<Named> {
    let mut named = Vec::new();
    for (path, change) in changes.and_then(Value::as_object).into_iter().flatten() {
        // `{"add": {...}}` in the older form.
        let is_delete = text(change, "type") == "delete" || change.get("delete").is_some();
        let act = if is_delete {
            AgentFileAct::Remove
        } else {
            AgentFileAct::Change
        };
        push(&mut named, path, AgentFileArgument::File, act);
        let moved = change
            .get("move_path")
            .or_else(|| change.get("update")?.get("move_path"))
            .and_then(Value::as_str);
        if let Some(moved) = moved {
            push(
                &mut named,
                moved,
                AgentFileArgument::File,
                AgentFileAct::Change,
            );
        }
    }
    named
}

/// The result of a Codex tool: an object, the same in a text, or a text that
/// starts with the exit code. Tools that only answer with a text say nothing
/// of how they ended.
fn codex_outcome(output: Option<&Value>) -> Outcome {
    let parsed;
    let output = match output {
        Some(Value::String(output)) => match serde_json::from_str::<Value>(output) {
            Ok(object) if object.is_object() => {
                parsed = object;
                &parsed
            }
            _ => return codex_text_outcome(output),
        },
        Some(output) => output,
        None => return Outcome::Untold,
    };
    if let Some(success) = output.get("success").and_then(Value::as_bool) {
        return done_if(success);
    }
    let code = output
        .get("metadata")
        .and_then(|metadata| metadata.get("exit_code"))
        .and_then(Value::as_i64);
    match code {
        Some(code) => done_if(code == 0),
        None => codex_text_outcome(text(output, "output")),
    }
}

fn codex_text_outcome(output: &str) -> Outcome {
    if is_permission_denial_text(output) {
        return Outcome::Failed;
    }
    let code = output
        .trim_start()
        .strip_prefix("Exit code: ")
        .and_then(|rest| rest.lines().next()?.trim().parse::<i64>().ok());
    match code {
        Some(code) => done_if(code == 0),
        None => Outcome::Untold,
    }
}

fn done_if(done: bool) -> Outcome {
    if done {
        Outcome::Done
    } else {
        Outcome::Failed
    }
}

// ---- OpenClaw and Pi ------------------------------------------------------

fn read_message(line: &Value, calls: &FileCalls, events: &mut Vec<Event>) {
    if text(line, "type") == "session" {
        events.extend(directory(line));
        return;
    }
    let Some(message) = line.get("message") else {
        return;
    };
    match text(message, "role") {
        "assistant" => {
            events.push(Event::Acted);
            let blocks = message.get("content").and_then(Value::as_array);
            for block in blocks.into_iter().flatten() {
                if text(block, "type") == "toolCall" {
                    events.push(Event::Call {
                        id: id_of(block, &["id"]),
                        named: calls.named(text(block, "name"), arguments_of(block).as_ref()),
                    });
                }
            }
        }
        "toolResult" => {
            let outcome = message_outcome(message);
            // The calls a script of the tool made while it ran, each with
            // what became of it.
            let nested = message
                .get("nestedCalls")
                .and_then(|nested| nested.get("calls"))
                .and_then(Value::as_array);
            for call in nested.into_iter().flatten() {
                if text(call, "status") == "completed" {
                    events.push(Event::Used(
                        calls.named(text(call, "name"), arguments_of(call).as_ref()),
                    ));
                }
            }
            if let Some(id) = id_of(message, &["toolCallId"]) {
                events.push(Event::Result { id, outcome });
            }
        }
        _ => {}
    }
}

fn arguments_of(call: &Value) -> std::borrow::Cow<'_, Value> {
    use std::borrow::Cow;
    match call.get("arguments") {
        Some(Value::String(arguments)) => {
            Cow::Owned(serde_json::from_str(arguments).unwrap_or(Value::Null))
        }
        Some(arguments) => Cow::Borrowed(arguments),
        None => Cow::Owned(Value::Null),
    }
}

/// `isError` is not all: OpenClaw returns some errors as a result that is
/// none, with the status in `details`.
fn message_outcome(message: &Value) -> Outcome {
    let is_error = message.get("isError").and_then(Value::as_bool);
    if is_error == Some(true) {
        return Outcome::Failed;
    }
    let status = message
        .get("details")
        .map(|details| text(details, "status"))
        .unwrap_or("");
    match (status, is_error) {
        ("" | "ok" | "success" | "completed", Some(false)) => Outcome::Done,
        ("error" | "failed" | "denied" | "blocked" | "timeout" | "aborted", _) => Outcome::Failed,
        _ => Outcome::Untold,
    }
}

// ---- Hermes ---------------------------------------------------------------

/// The calls of a Hermes message (`tool_calls`, the shape of the OpenAI API):
/// `[{"id", "function": {"name", "arguments": <JSON in a text>}}]`.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(super) fn hermes_calls(tool_calls: &str, calls: &FileCalls) -> Vec<(String, Vec<Named>)> {
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(tool_calls) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|call| {
            let function = call.get("function")?;
            let id = id_of(call, &["id", "call_id"])?;
            let named = calls.named(text(function, "name"), arguments_of(function).as_ref());
            Some((id, named))
        })
        .collect()
}

/// The result of a Hermes tool is an object, `{"error": ...}` when it failed.
/// Notes for the model may follow the object.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(super) fn hermes_outcome(content: &str) -> Outcome {
    let first = serde_json::Deserializer::from_str(content)
        .into_iter::<Value>()
        .next();
    let Some(Ok(Value::Object(result))) = first else {
        let refused =
            content.trim_start().starts_with("BLOCKED") || is_permission_denial_text(content);
        return if refused {
            Outcome::Failed
        } else {
            Outcome::Untold
        };
    };
    let error = match result.get("error") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(error)) => !error.trim().is_empty(),
        Some(_) => true,
    };
    let success = result.get("success").and_then(Value::as_bool);
    let status = result.get("status").and_then(Value::as_str).unwrap_or("");
    done_if(
        !error
            && success != Some(false)
            && !matches!(status, "error" | "failed" | "blocked" | "denied"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn calls(entries: Value) -> FileCalls {
        let entries: Vec<AgentFileCallJSON> = serde_json::from_value(entries).unwrap();
        FileCalls::new(&entries)
    }

    fn names(named: &[Named]) -> Vec<(&str, AgentFileAct)> {
        named
            .iter()
            .map(|named| (named.text.as_str(), named.act))
            .collect()
    }

    #[test]
    fn a_call_names_what_its_published_arguments_hold() {
        use AgentFileAct::*;
        let calls = calls(json!([
            {"tools": ["Read", "NotebookRead"], "arguments": ["file_path", "notebook_path"], "names": "file", "act": "read"},
            {"tools": ["read_files"], "arguments": ["paths", "files.path"], "names": "file", "act": "read"},
            {"tools": ["apply_patch"], "arguments": ["input"], "names": "patch", "act": "change"}
        ]));
        // Not the other arguments, nor another tool.
        let read = calls.named(
            "read",
            &json!({"file_path": "/w/a.rs", "prompt": "/etc/passwd"}),
        );
        assert_eq!(names(&read), [("/w/a.rs", Read)]);
        assert!(calls
            .named("Bash", &json!({"file_path": "/w/a.rs"}))
            .is_empty());
        assert!(calls.named("Read", &json!({"file_path": "  "})).is_empty());
        assert!(calls.named("Read", &json!({"file_path": 4})).is_empty());
        assert!(calls.named("Read", &json!("/w/a.rs")).is_empty());

        let many =
            json!({"paths": ["/w/a", 1, "/w/b"], "files": [{"path": "/w/c"}, {"x": 1}, "/w/d"]});
        assert_eq!(
            names(&calls.named("read_files", &many)),
            [
                ("/w/a", Read),
                ("/w/b", Read),
                ("/w/c", Read),
                ("/w/d", Read)
            ]
        );

        let patch = "*** Begin Patch\n*** Add File: a.md\n+*** Delete File: not-this\n*** Update File: b.rs\n*** Move to: c/b.rs\n@@\n-x\n+y\n*** Delete File: d.rs\n*** End Patch\n";
        let expected = [
            ("a.md", Change),
            ("b.rs", Change),
            ("c/b.rs", Change),
            ("d.rs", Remove),
        ];
        for input in [json!(patch), json!({"input": patch})] {
            assert_eq!(names(&calls.named("apply_patch", &input)), expected);
        }
    }

    #[test]
    fn the_outcome_of_a_codex_call_is_what_its_record_says() {
        for (output, outcome) in [
            (
                json!("{\"output\":\"Success.\",\"metadata\":{\"exit_code\":0}}"),
                Outcome::Done,
            ),
            (
                json!("{\"output\":\"no\",\"metadata\":{\"exit_code\":1}}"),
                Outcome::Failed,
            ),
            (
                json!("Exit code: 0\nWall time: 0.1 seconds\nOutput:\nSuccess."),
                Outcome::Done,
            ),
            (
                json!("Exit code: 1\nWall time: 0 seconds\nOutput:\n"),
                Outcome::Failed,
            ),
            (json!({"content": "x", "success": true}), Outcome::Done),
            (json!({"content": "x", "success": false}), Outcome::Failed),
            (json!("L1: fn main() {}"), Outcome::Untold),
            (
                json!("Permission to use this tool has been denied"),
                Outcome::Failed,
            ),
            (json!(null), Outcome::Untold),
        ] {
            assert_eq!(codex_outcome(Some(&output)), outcome, "{output}");
        }
        assert_eq!(codex_outcome(None), Outcome::Untold);
    }

    #[test]
    fn an_error_openclaw_returns_as_a_result_is_an_error() {
        for (message, outcome) in [
            (json!({"isError": false}), Outcome::Done),
            (
                json!({"isError": false, "details": {"status": "ok"}}),
                Outcome::Done,
            ),
            (
                json!({"isError": false, "details": {"status": "error"}}),
                Outcome::Failed,
            ),
            (json!({"isError": true}), Outcome::Failed),
            (json!({}), Outcome::Untold),
            (
                json!({"isError": false, "details": {"status": "approval-pending"}}),
                Outcome::Untold,
            ),
        ] {
            assert_eq!(message_outcome(&message), outcome, "{message}");
        }
    }

    #[test]
    fn a_hermes_result_says_its_error() {
        for (content, outcome) in [
            ("{\"content\": \"1|x\", \"total_lines\": 1}", Outcome::Done),
            ("{\"content\": \"1|x\", \"error\": null}", Outcome::Done),
            ("{\"error\": \"File not found: /w/x\"}", Outcome::Failed),
            ("{\"success\": false}", Outcome::Failed),
            (
                "{\"bytes_written\": 4}\n\n[Note: read it again]",
                Outcome::Done,
            ),
            ("BLOCKED: the user denied this", Outcome::Failed),
            ("something else", Outcome::Untold),
        ] {
            assert_eq!(hermes_outcome(content), outcome, "{content}");
        }
    }
}
