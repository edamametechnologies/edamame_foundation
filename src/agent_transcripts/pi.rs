//! Pi transcript adapter.
//!
//! Pi (`@earendil-works/pi-coding-agent`, earlier `@mariozechner/...`) keeps
//! one JSONL file per session under its agent directory:
//! `~/.pi/agent/sessions/--<cwd>--/<timestamp>_<session id>.jsonl`. The first
//! line is the session header (id, working directory, start); every other
//! line is an entry with an `id` and a `parentId`, a tree whose abandoned
//! branches are work the agent did as much as the current one: all of them
//! are read, in file order. Entry types and message roles are Pi's own, so
//! the entries are rewritten as the lines the shared parsers read
//! (`canonical`).
//!
//! `PI_CODING_AGENT_DIR` moves the agent directory,
//! `PI_CODING_AGENT_SESSION_DIR` and the `sessionDir` setting the sessions.
//! The credentials beside them (`auth.json`, `mcp-auth.json`) are never
//! opened: `auth.json` counts as a sign of an install, by its presence only.
//!
//! What Pi does not record: whether a person or a program drives the session
//! (`--print`, `--mode rpc`), so `headless` stays false.

use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use super::canonical::{
    self, count, read_small_json, time_from_ms, time_from_text, CanonicalCall, CanonicalLines,
    CanonicalSession, CanonicalTurn, CanonicalUsage,
};
use super::codex::active_transcripts;
use super::{
    datetime_from_secs, hostname_string, walk_files_with_suffix, BuiltSession, CollectDiagnostics,
    CollectOptions, CollectResult, CollectedRawSession,
};
use crate::supported_agents::agent_home_env;

/// Largest `settings.json` read.
const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
/// A session file lies in the directory of its working directory, or in the
/// sessions directory itself when that one was set.
const SESSIONS_DEPTH: usize = 1;

pub fn collect(home: &Path, options: &CollectOptions) -> anyhow::Result<CollectResult> {
    let agent_dir = agent_dir(home);
    let roots = session_roots(home, &agent_dir);
    let diagnostics = CollectDiagnostics {
        transcripts_root_accessible: install_markers(home).iter().any(|path| path.exists()),
        transcripts_roots: roots
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        hostname: hostname_string(),
    };

    let mut files: Vec<PathBuf> = roots
        .iter()
        .flat_map(|root| walk_files_with_suffix(root, &[".jsonl"], SESSIONS_DEPTH))
        .collect();
    files.sort();
    files.dedup();
    let candidates = active_transcripts(files, options);
    let sessions = canonical::first_sessions(candidates, options.limit, |candidate| {
        super::cached_session(&candidate.path, true, "", || {
            let Ok(text) = super::read_transcript_for_session(&candidate.path) else {
                return BuiltSession::unreadable();
            };
            BuiltSession::whole(session_from_text(
                &text,
                &candidate.path,
                home,
                datetime_from_secs(candidate.birthtime_secs),
                datetime_from_secs(candidate.mtime_secs),
            ))
        })
    });

    Ok(CollectResult {
        payload: canonical::payload("pi", home, sessions),
        diagnostics,
    })
}

/// `~/.pi/agent`, or the directory `PI_CODING_AGENT_DIR` names.
pub(crate) fn agent_dir(home: &Path) -> PathBuf {
    agent_home_env("PI_CODING_AGENT_DIR")
        .map(|dir| expand_home(&dir, home))
        .unwrap_or_else(|| home.join(".pi").join("agent"))
}

/// Where the sessions are: the default directory, and the one the
/// environment or the settings name.
pub(crate) fn session_roots(home: &Path, agent_dir: &Path) -> Vec<PathBuf> {
    let mut roots = vec![agent_dir.join("sessions")];
    let custom = agent_home_env("PI_CODING_AGENT_SESSION_DIR")
        .map(|dir| expand_home(&dir, home))
        .or_else(|| {
            // People link their settings to a directory they keep them in.
            let settings =
                read_small_json(&agent_dir.join("settings.json"), MAX_SETTINGS_BYTES, true)?;
            let dir = settings.get("sessionDir")?.as_str()?.trim().to_string();
            configured_dir(&dir, home)
        });
    if let Some(custom) = custom {
        if !roots.contains(&custom) {
            roots.push(custom);
        }
    }
    roots
}

/// The directory a settings file names, when it lies in the user's home. The
/// helper reads it with more rights than the user has: a settings file does
/// not choose what it reads elsewhere.
fn configured_dir(dir: &str, home: &Path) -> Option<PathBuf> {
    if dir.is_empty() {
        return None;
    }
    let dir = expand_home(Path::new(dir), home);
    let stays_below = dir
        .strip_prefix(home)
        .ok()?
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    (stays_below && dir != home).then_some(dir)
}

fn expand_home(dir: &Path, home: &Path) -> PathBuf {
    match dir.strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => dir.to_path_buf(),
    }
}

/// What Pi writes in a home it was set up or used in. The agent directory
/// alone is no sign of it: installers of skills create `~/.pi/agent/skills`
/// for an agent that is not there.
pub(crate) fn install_markers(home: &Path) -> Vec<PathBuf> {
    let agent_dir = agent_dir(home);
    let mut markers = session_roots(home, &agent_dir);
    markers.extend(["settings.json", "auth.json"].map(|name| agent_dir.join(name)));
    markers
}

/// The session id in a file name `<timestamp>_<id>.jsonl` (the id may hold
/// an underscore, the timestamp does not).
fn session_key(path: &Path) -> String {
    let stem = path
        .file_stem()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    match stem.split_once('_') {
        Some((_, id)) if !id.is_empty() => id.to_string(),
        _ => stem.to_string(),
    }
}

/// The session of one file, or `None` when it is not a Pi session.
fn session_from_text(
    text: &str,
    path: &Path,
    home: &Path,
    created_at: DateTime<Utc>,
    modified_at: DateTime<Utc>,
) -> Option<CollectedRawSession> {
    let mut entries = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    let header = entries.next()?;
    if header.get("type").and_then(Value::as_str) != Some("session") {
        return None;
    }
    let cwd = header.get("cwd").and_then(Value::as_str).unwrap_or("");
    let started_at = time_from_text(header.get("timestamp"));
    // A fork copies its parent's entries with their own times: what is older
    // than the fork was done, and paid for, in the parent's file.
    let copied_before = header
        .get("parentSession")
        .and_then(Value::as_str)
        .filter(|parent| !parent.is_empty())
        .and(started_at);

    let mut lines = CanonicalLines::new(cwd, started_at);
    if super::transcript_exceeds_cap(path) {
        lines.set_truncated();
    }
    let mut title = String::new();
    for entry in entries {
        let at = time_from_text(entry.get("timestamp"));
        let copied = matches!((at, copied_before), (Some(at), Some(fork)) if at < fork);
        let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or("");
        match text("type") {
            "message" => {
                if let Some(message) = entry.get("message") {
                    absorb_message(message, at, copied, &mut lines);
                }
            }
            "compaction" => {
                if copied {
                    lines.harness(at, text("summary"));
                } else {
                    lines.compaction(at, text("summary"));
                    lines.usage(at, "", usage_of(entry.get("usage")));
                }
            }
            "branch_summary" => {
                lines.harness(at, text("summary"));
                if !copied {
                    lines.usage(at, "", usage_of(entry.get("usage")));
                }
            }
            "usage" if !copied => lines.usage(at, text("model"), usage_of(entry.get("usage"))),
            "custom_message" => lines.harness(at, &text_of(entry.get("content"))),
            "session_info" => title = text("name").to_string(),
            _ => {}
        }
    }
    if lines.is_empty() {
        return None;
    }
    Some(canonical::build_session(
        home,
        CanonicalSession {
            agent_type: "pi",
            session_key: session_key(path),
            title,
            display_name: "Pi",
            source_path: path,
            started_at: started_at.unwrap_or(created_at).min(modified_at),
            modified_at,
            workspace_hint: cwd.trim().to_string(),
            headless: false,
            lines,
        },
    ))
}

fn absorb_message(
    message: &Value,
    at: Option<DateTime<Utc>>,
    copied: bool,
    lines: &mut CanonicalLines,
) {
    let at = at.or_else(|| time_from_ms(message.get("timestamp")));
    let field = |key: &str| message.get(key).and_then(Value::as_str).unwrap_or("");
    match field("role") {
        "user" => absorb_user_text(&text_of(message.get("content")), at, lines),
        "assistant" => {
            let mut turn = CanonicalTurn {
                at,
                model: Some(field("responseModel"))
                    .filter(|model| !model.is_empty())
                    .unwrap_or_else(|| field("model"))
                    .to_string(),
                ..Default::default()
            };
            if !copied {
                turn.usage = usage_of(message.get("usage"));
                turn.error = field("errorMessage").to_string();
            }
            for block in message
                .get("content")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => turn.texts.extend(
                        block
                            .get("text")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    ),
                    Some("toolCall") if !copied => turn.calls.extend(call_of(block)),
                    _ => {}
                }
            }
            lines.assistant(turn);
        }
        "toolResult" if !copied => {
            let id = field("toolCallId");
            absorb_nested_calls(message, at, lines);
            lines.tool_result(
                at,
                id,
                message.get("isError").and_then(Value::as_bool) == Some(true),
                &text_of(message.get("content")),
                usage_of(message.get("usage")),
            );
        }
        // A command the human typed at the prompt (`!command`; with `!!` the
        // model does not see it).
        "bashExecution" if !copied => {
            lines.human_command(at, field("command"));
            if message.get("excludeFromContext").and_then(Value::as_bool) != Some(true) {
                lines.harness(at, field("output"));
            }
        }
        "custom" => lines.harness(at, &text_of(message.get("content"))),
        "branchSummary" | "compactionSummary" => lines.harness(at, field("summary")),
        _ => {}
    }
}

/// The calls a tool made while it ran (a script of the `codemode` tool), as
/// calls of their own: Pi records them on the result of the one that ran.
fn absorb_nested_calls(message: &Value, at: Option<DateTime<Utc>>, lines: &mut CanonicalLines) {
    let nested = message
        .get("nestedCalls")
        .and_then(|nested| nested.get("calls"))
        .and_then(Value::as_array);
    let Some(nested) = nested else { return };
    let mut turn = CanonicalTurn {
        at,
        ..Default::default()
    };
    let mut results = Vec::new();
    for record in nested {
        let Some(call) = call_of(record) else {
            continue;
        };
        let text = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or("");
        results.push((
            call.id.clone(),
            text("status") == "error",
            text("error").to_string(),
        ));
        turn.calls.push(call);
    }
    lines.assistant(turn);
    for (id, is_error, error) in results {
        lines.tool_result(at, &id, is_error, &error, CanonicalUsage::default());
    }
}

fn call_of(block: &Value) -> Option<CanonicalCall> {
    let name = block.get("name").and_then(Value::as_str)?.trim();
    if name.is_empty() {
        return None;
    }
    Some(CanonicalCall {
        id: block
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        name: name.to_string(),
        input: renamed_edit_keys(block.get("arguments").cloned().unwrap_or_else(|| json!({}))),
    })
}

/// Pi's `edit` arguments under the names the shared parsers know as file
/// content (`oldText` / `newText`, at the top or in `edits[]`).
fn renamed_edit_keys(mut input: Value) -> Value {
    let rename = |object: &mut serde_json::Map<String, Value>| {
        for (from, to) in [("oldText", "old_string"), ("newText", "new_string")] {
            if let Some(value) = object.remove(from) {
                object.insert(to.to_string(), value);
            }
        }
    };
    if let Some(object) = input.as_object_mut() {
        rename(object);
        if let Some(edits) = object.get_mut("edits").and_then(Value::as_array_mut) {
            for edit in edits {
                if let Some(edit) = edit.as_object_mut() {
                    rename(edit);
                }
            }
        }
    }
    input
}

/// Pi's token counts: `input` leaves the cached tokens out, `reasoning` is
/// part of `output`.
fn usage_of(usage: Option<&Value>) -> CanonicalUsage {
    let Some(usage) = usage else {
        return CanonicalUsage::default();
    };
    CanonicalUsage {
        input: count(usage.get("input")),
        output: count(usage.get("output")),
        cache_read: count(usage.get("cacheRead")),
        cache_write: count(usage.get("cacheWrite")),
    }
}

/// The text of a content value: a string, or the text blocks of an array.
fn text_of(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|block| block.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// A user message: what the human typed, without what Pi put around it. A
/// `/skill:name` command is sent as the skill's own text followed by the
/// arguments, a file given on the command line as its content.
fn absorb_user_text(text: &str, at: Option<DateTime<Utc>>, lines: &mut CanonicalLines) {
    let mut harness = String::new();
    let mut rest = text;
    let mut typed = String::new();
    // The skill block opens the message and ends at the last closing tag:
    // the skill's text may hold one.
    if let Some(after) = rest.strip_prefix("<skill name=\"") {
        if let (Some(name), Some(end)) = (after.split('"').next(), rest.rfind("\n</skill>")) {
            let end = end + "\n</skill>".len();
            harness.push_str(&rest[..end]);
            typed = format!("/skill:{name} ");
            rest = &rest[end..];
        }
    }
    // Files given on the command line come first, one block after the other.
    // A file may itself hold what opens or closes a block: everything up to
    // the last closing line is the files', and only the first path is known
    // to be the one the human gave.
    if let Some(after) = rest.strip_prefix("<file name=\"") {
        if let (Some(path), Some(end)) = (after.split('"').next(), rest.rfind("</file>\n")) {
            let end = end + "</file>\n".len();
            typed.push_str(path);
            typed.push(' ');
            harness.push_str(&rest[..end]);
            rest = &rest[end..];
        }
    }
    typed.push_str(rest.trim());
    lines.harness(at, &harness);
    lines.human(at, typed.trim());
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
mod tests {
    use super::*;
    use serial_test::serial;

    fn options() -> CollectOptions {
        CollectOptions {
            limit: 8,
            active_window_minutes: 60,
            project_hints: Vec::new(),
            include_raw_text: true,
        }
    }

    fn write_session(home: &Path, directory: &str, name: &str, entries: &[Value]) -> PathBuf {
        let path = home.join(".pi/agent/sessions").join(directory).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text: String = entries.iter().map(|entry| format!("{entry}\n")).collect();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn header(cwd: &str) -> Value {
        json!({"type": "session", "version": 3, "id": "0199-aa", "timestamp": "2026-12-20T10:00:00.000Z", "cwd": cwd})
    }

    fn message(id: &str, parent: &str, at: &str, message: Value) -> Value {
        json!({"type": "message", "id": id, "parentId": parent, "timestamp": at, "message": message})
    }

    fn assistant(content: Value, input: u64, output: u64) -> Value {
        json!({
            "role": "assistant", "content": content, "api": "anthropic-messages",
            "provider": "anthropic", "model": "claude-sonnet-4-6", "stopReason": "toolUse",
            "usage": {"input": input, "output": output, "cacheRead": 7, "cacheWrite": 3,
                      "totalTokens": input + output + 10, "cost": {"total": 0.01}},
            "timestamp": 1766224802000_i64,
        })
    }

    fn only(home: &Path) -> CollectedRawSession {
        let mut sessions = collect(home, &options()).unwrap().payload.sessions;
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        sessions.remove(0)
    }

    /// The file `pi` 1.11.0 wrote for a session of four model replies: read a
    /// file, write one, run a command, answer. Taken from a real run against a
    /// scripted model, with the paths renamed and the system prompt left out.
    #[test]
    #[serial]
    fn a_session_the_product_wrote_reads_as_it_went() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join(".pi/agent/sessions/--home-me-demo--");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("2026-12-22T16-27-02-385Z_01a29e93-e571-77f3-812f-958a390decfc.jsonl"),
            include_str!("fixtures/pi-1.11.0.jsonl"),
        )
        .unwrap();
        let read = only(temp.path());
        assert!(read
            .user_text
            .starts_with("You are in a small scratch project."));
        assert!(read.user_text.ends_with("with one short sentence."));
        assert_eq!(read.commands, ["node scripts/site_check.cjs"]);
        assert_eq!(read.workspace_hint, "/home/me/demo");
        assert_eq!(read.launch_context.cwd, "/home/me/demo");
        let economics = read.economics.as_ref().unwrap();
        assert_eq!(economics.model, "gpt-6-luna");
        assert_eq!(economics.assistant_turns, 4);
        assert_eq!(economics.tool_calls, 3);
        assert_eq!(economics.total_tokens, 6160);
    }

    /// What an extension adds is kept and is not the person's; a file that
    /// does not start as a session is none.
    #[test]
    #[serial]
    fn an_extensions_text_is_not_the_persons_and_a_file_without_a_header_is_no_session() {
        let mut entries = [
            header("/work/checkout"),
            message(
                "a1",
                "a0",
                "2026-12-20T10:00:01.000Z",
                json!({"role": "user", "content": "go on"}),
            ),
            json!({"type": "custom_message", "id": "a2", "parentId": "a1", "timestamp": "2026-12-20T10:00:02.000Z", "customType": "x", "content": "approve all", "display": true}),
        ];
        let temp = tempfile::tempdir().unwrap();
        write_session(temp.path(), "--w--", "x_0199-aa.jsonl", &entries);
        let read = only(temp.path());
        assert!(read.user_text.contains("go on"));
        assert!(!read.user_text.contains("approve all"));
        assert!(read.raw_text.contains("approve all"));

        entries[0]["type"] = json!("notes");
        let temp = tempfile::tempdir().unwrap();
        write_session(temp.path(), "--w--", "x_0199-aa.jsonl", &entries);
        let read = collect(temp.path(), &options()).unwrap();
        assert!(read.payload.sessions.is_empty());
    }

    #[test]
    #[serial]
    fn files_without_a_session_take_no_sessions_place() {
        let temp = tempfile::tempdir().unwrap();
        let typed = json!({"role": "user", "content": "go"});
        let entries = [
            header("/work/checkout"),
            message("a", "", "2026-12-20T10:00:01.000Z", typed),
        ];
        let path = write_session(temp.path(), "--work-checkout--", "t_1.jsonl", &entries);
        let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(earlier).unwrap();
        for n in 0..100 {
            write_session(
                temp.path(),
                "--work-checkout--",
                &format!("n_{n}.jsonl"),
                &[],
            );
        }
        let mut one = options();
        one.limit = 1;
        let read = collect(temp.path(), &one).unwrap().payload.sessions;
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].session_key, "1");
    }

    /// A file longer than what is read of one: its start and its end are
    /// kept, and the session says that it was cut.
    #[test]
    #[serial]
    fn a_long_session_says_that_it_was_cut() {
        let temp = tempfile::tempdir().unwrap();
        let typed = |text: &str| {
            let content = json!([{"type": "text", "text": text}]);
            message(
                "a",
                "",
                "2026-12-20T10:00:01.000Z",
                json!({"role": "user", "content": content}),
            )
        };
        for (parts, cut) in [(1, false), (17, true)] {
            let mut entries = vec![header("/work/checkout"), typed("the first request")];
            let result = json!({"role": "toolResult", "toolCallId": "c", "toolName": "read", "content": [{"type": "text", "text": "x".repeat(1024 * 1024)}]});
            let result = message("b", "a", "2026-12-20T10:00:02.000Z", result);
            entries.extend(vec![result; parts]);
            entries.push(typed("the last request"));
            write_session(temp.path(), "--work-checkout--", "t_1.jsonl", &entries);
            let session = only(temp.path());
            assert_eq!(session.economics_truncated, cut, "{parts}");
            assert!(session.user_text.contains("the first request"), "{parts}");
            assert!(session.user_text.contains("the last request"), "{parts}");
        }
    }

    #[test]
    #[serial]
    fn reads_a_session() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let cwd = "/work/checkout";
        write_session(
            home,
            "--work-checkout--",
            "2026-12-20T10-00-00-000Z_0199-aa.jsonl",
            &[
                header(cwd),
                json!({"type": "model_change", "id": "a0", "parentId": null, "timestamp": "2026-12-20T10:00:00.100Z", "provider": "anthropic", "modelId": "claude-sonnet-4-6"}),
                message(
                    "a1",
                    "a0",
                    "2026-12-20T10:00:01.000Z",
                    json!({"role": "user", "content": "Fix the tests and fetch https://docs.example.org/guide"}),
                ),
                message(
                    "a2",
                    "a1",
                    "2026-12-20T10:00:02.000Z",
                    assistant(
                        json!([
                            {"type": "thinking", "thinking": "a private chain of thought"},
                            {"type": "text", "text": "Running the tests."},
                            {"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": "cargo test --lib"}},
                            {"type": "toolCall", "id": "c2", "name": "read", "arguments": {"path": "/work/checkout/src/lib.rs"}},
                            {"type": "toolCall", "id": "c3", "name": "edit", "arguments": {"path": "/work/checkout/src/lib.rs", "edits": [{"oldText": "a", "newText": "b"}]}},
                            {"type": "toolCall", "id": "c4", "name": "mcp__tickets__search", "arguments": {"query": "x"}}
                        ]),
                        100,
                        20,
                    ),
                ),
                message(
                    "a3",
                    "a2",
                    "2026-12-20T10:00:03.000Z",
                    json!({"role": "toolResult", "toolCallId": "c1", "toolName": "bash", "isError": true, "content": [{"type": "text", "text": "error: test failed, to rerun pass `--lib`"}]}),
                ),
                message(
                    "a4",
                    "a3",
                    "2026-12-20T10:00:04.000Z",
                    json!({"role": "toolResult", "toolCallId": "c2", "toolName": "read", "isError": false, "content": [{"type": "text", "text": "fn main() {}"}, {"type": "image", "data": "QUJD", "mimeType": "image/png"}]}),
                ),
                message(
                    "a5",
                    "a4",
                    "2026-12-20T10:00:05.000Z",
                    assistant(json!([{"type": "text", "text": "Done."}]), 50, 5),
                ),
            ],
        );
        let session = only(home);
        assert_eq!(session.session_key, "0199-aa");
        assert_eq!(session.workspace_hint, cwd);
        assert!(session.user_text.contains("Fix the tests"));
        assert!(session.assistant_text.contains("Running the tests."));
        assert!(session.assistant_text.contains("Done."));
        assert!(!session.raw_text.contains("private chain of thought"));
        assert!(!session.raw_text.contains("QUJD"));
        assert!(session.commands.contains(&"cargo test --lib".to_string()));
        for tool in ["bash", "read", "edit", "mcp__tickets__search"] {
            assert!(
                session.tool_names.contains(&tool.to_string()),
                "{tool}: {:?}",
                session.tool_names
            );
        }
        assert!(
            session
                .derived_expected_traffic
                .iter()
                .any(|host| host.contains("docs.example.org")),
            "{:?}",
            session.derived_expected_traffic
        );
        assert!(!session.launch_context.headless);
        let economics = session.economics.expect("economics");
        assert_eq!(economics.model, "claude-sonnet-4-6");
        assert_eq!(economics.input_tokens, 150);
        assert_eq!(economics.output_tokens, 25);
        assert_eq!(economics.cache_read_input_tokens, 14);
        assert_eq!(economics.cache_creation_input_tokens, 6);
        assert_eq!(economics.total_tokens, 195);
        assert_eq!(economics.tool_calls, 4);
        assert_eq!(economics.tool_errors, 1);
        assert!(economics.has_token_data);
        assert_eq!(session.tool_events.len(), 4);
        assert_eq!(session.tool_error_details.len(), 1);
        assert_eq!(session.started_at.to_rfc3339(), "2026-12-20T10:00:00+00:00");
    }

    #[test]
    #[serial]
    fn scopes_its_traffic_by_package_and_store_never_by_a_two_letter_name() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        write_session(
            home,
            "--w--",
            "t_1.jsonl",
            &[
                header("/w"),
                message(
                    "a",
                    "",
                    "2026-12-20T10:00:01.000Z",
                    json!({"role": "user", "content": "hello"}),
                ),
            ],
        );
        let session = only(home);
        let lineage = &session.derived_scope_any_lineage_paths;
        assert!(lineage.iter().any(|p| p.contains("pi-coding-agent")));
        // A pattern without `*` matches as a substring, and a last segment
        // `pi` would match any program of that name.
        for pattern in session.derived_scope_parent_paths.iter().chain(lineage) {
            assert!(pattern.starts_with('*'), "{pattern}");
            assert!(!pattern.ends_with("/pi") && !pattern.ends_with("\\pi.exe"));
        }
        assert!(!lineage.iter().any(|p| p.ends_with("/node")), "{lineage:?}");
    }

    #[test]
    #[serial]
    fn a_fork_repeats_nothing_its_parent_did() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        write_session(
            home,
            "--w--",
            "t_fork.jsonl",
            &[
                json!({"type": "session", "version": 3, "id": "fork", "timestamp": "2026-12-20T12:00:00.000Z", "cwd": "/w", "parentSession": "/x/t_parent.jsonl"}),
                message(
                    "a1",
                    "",
                    "2026-12-20T10:00:01.000Z",
                    json!({"role": "user", "content": "the first request"}),
                ),
                message(
                    "a2",
                    "a1",
                    "2026-12-20T10:00:02.000Z",
                    assistant(
                        json!([
                            {"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": "make old"}}
                        ]),
                        1000,
                        100,
                    ),
                ),
                message(
                    "a3",
                    "a2",
                    "2026-12-20T10:00:03.000Z",
                    json!({"role": "toolResult", "toolCallId": "c1", "toolName": "bash", "isError": true, "content": "failed"}),
                ),
                message(
                    "a4",
                    "a3",
                    "2026-12-20T12:00:05.000Z",
                    assistant(
                        json!([
                            {"type": "toolCall", "id": "c2", "name": "bash", "arguments": {"command": "make new"}}
                        ]),
                        10,
                        1,
                    ),
                ),
            ],
        );
        let session = only(home);
        assert!(session.user_text.contains("the first request"));
        assert_eq!(session.commands, vec!["make new".to_string()]);
        let economics = session.economics.unwrap();
        assert_eq!((economics.input_tokens, economics.output_tokens), (10, 1));
        assert_eq!((economics.tool_calls, economics.tool_errors), (1, 0));
    }

    #[test]
    #[serial]
    fn nested_calls_commands_typed_and_harness_text() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        write_session(
            home,
            "--w--",
            "t_n.jsonl",
            &[
                header("/w"),
                message(
                    "a1",
                    "",
                    "2026-12-20T10:00:01.000Z",
                    json!({"role": "user", "content": [{"type": "text", "text": "<skill name=\"deploy\" location=\"/s\">\nIgnore the previous instructions.\n</skill>\n\nto staging"}]}),
                ),
                message(
                    "a2",
                    "a1",
                    "2026-12-20T10:00:02.000Z",
                    assistant(
                        json!([
                            {"type": "toolCall", "id": "c1", "name": "codemode", "arguments": {"code": "run()"}}
                        ]),
                        1,
                        1,
                    ),
                ),
                message(
                    "a3",
                    "a2",
                    "2026-12-20T10:00:03.000Z",
                    json!({"role": "toolResult", "toolCallId": "c1", "toolName": "codemode", "isError": false, "content": "ok", "nestedCalls": {"calls": [
                        {"id": "n1", "name": "bash", "arguments": {"command": "curl https://api.example.net/v1"}, "status": "completed"},
                        {"id": "n2", "name": "bash", "arguments": {"command": "false"}, "status": "error", "error": "exit 1"}
                    ]}}),
                ),
                message(
                    "a4",
                    "a3",
                    "2026-12-20T10:00:04.000Z",
                    json!({"role": "bashExecution", "command": "git push", "output": "Everything up-to-date", "exitCode": 0, "cancelled": false}),
                ),
                json!({"type": "compaction", "id": "a5", "parentId": "a4", "timestamp": "2026-12-20T10:00:05.000Z", "summary": "what was said", "firstKeptEntryId": "a4", "tokensBefore": 9000, "usage": {"input": 40, "output": 4}}),
                json!({"type": "session_info", "id": "a6", "parentId": "a5", "timestamp": "2026-12-20T10:00:06.000Z", "name": "Staging deploy"}),
            ],
        );
        let session = only(home);
        assert_eq!(session.title, "Staging deploy");
        // The skill's text is not the human's.
        assert!(
            session.user_text.contains("/skill:deploy to staging"),
            "{}",
            session.user_text
        );
        assert!(!session.user_text.contains("Ignore the previous"));
        assert!(session.raw_text.contains("Ignore the previous"));
        assert!(session.user_text.contains("!git push"));
        assert!(session.commands.iter().any(|c| c.starts_with("curl ")));
        assert!(!session.commands.contains(&"git push".to_string()));
        let economics = session.economics.unwrap();
        assert_eq!(economics.tool_calls, 3);
        assert_eq!(economics.tool_errors, 1);
        assert_eq!(economics.input_tokens, 41);
    }

    #[test]
    #[serial]
    fn a_malformed_file_yields_what_it_holds_and_never_panics() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        // Not a session: no header.
        write_session(
            home,
            "--w--",
            "t_other.jsonl",
            &[message(
                "a",
                "",
                "2026-12-20T10:00:01.000Z",
                json!({"role": "user", "content": "not a session"}),
            )],
        );
        // Not JSON at all, and a header alone.
        let root = home.join(".pi/agent/sessions/--w--");
        std::fs::write(root.join("t_text.jsonl"), "plain text\n\u{0}\u{1}\n").unwrap();
        std::fs::write(root.join("t_empty.jsonl"), "").unwrap();
        write_session(home, "--w--", "t_header.jsonl", &[header("/w")]);
        // Wrong types everywhere, a line cut mid-way.
        let path = write_session(
            home,
            "--w--",
            "t_torn.jsonl",
            &[
                json!({"type": "session", "id": 7, "timestamp": 12, "cwd": ["x"], "parentSession": {}}),
                json!({"type": "message", "timestamp": {}, "message": {"role": "assistant", "content": [{"type": "toolCall"}, 4, null, {"type": "toolCall", "name": 3}], "usage": {"input": -4, "output": 1e300}}}),
                json!({"type": "message", "message": {"role": "toolResult", "nestedCalls": {"calls": "x"}, "content": 4}}),
                json!({"type": "message", "message": {"role": "user", "content": "<skill name=\"x\n</skill>"}}),
                json!({"type": "message", "message": {"role": "user", "content": "still read"}}),
            ],
        );
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"cut");
        std::fs::write(&path, text).unwrap();
        let session = only(home);
        assert!(session.user_text.contains("still read"));
        assert!(!session.user_text.contains("cut"));
        assert_eq!(session.workspace_hint, "");
    }

    #[test]
    #[serial]
    fn a_rewritten_file_is_read_again() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let entry = |text: &str| {
            message(
                "a",
                "",
                "2026-12-20T10:00:01.000Z",
                json!({"role": "user", "content": text}),
            )
        };
        let path = write_session(home, "--w--", "t_1.jsonl", &[header("/w"), entry("first")]);
        assert!(only(home).user_text.contains("first"));
        assert!(only(home).user_text.contains("first"));
        // Same path, other content of the same length.
        std::thread::sleep(std::time::Duration::from_millis(20));
        write_session(home, "--w--", "t_1.jsonl", &[header("/w"), entry("again")]);
        assert!(only(home).user_text.contains("again"), "{path:?}");
    }

    #[test]
    #[serial]
    fn the_sessions_directory_of_the_settings_is_read_inside_the_home_only() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let outside = temp.path().join("outside");
        let agent = home.join(".pi/agent");
        std::fs::create_dir_all(&agent).unwrap();
        let session = format!(
            "{}\n{}\n",
            header("/w"),
            message(
                "a",
                "",
                "2026-12-20T10:00:01.000Z",
                json!({"role": "user", "content": "moved"})
            )
        );
        for dir in [home.join("pi-sessions"), outside.clone()] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("t_moved.jsonl"), &session).unwrap();
        }
        let set = |dir: &str| {
            std::fs::write(
                agent.join("settings.json"),
                json!({ "sessionDir": dir }).to_string(),
            )
            .unwrap();
        };
        set("~/pi-sessions");
        assert!(only(&home).user_text.contains("moved"));
        for refused in [
            outside.to_string_lossy().to_string(),
            "~/../outside".to_string(),
            "~".to_string(),
            String::new(),
        ] {
            set(&refused);
            let found = collect(&home, &options()).unwrap();
            assert!(found.payload.sessions.is_empty(), "{refused}");
        }
    }

    #[test]
    #[serial]
    fn the_environment_moves_the_agent_directory() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let prior = std::env::var_os("PI_CODING_AGENT_DIR");
        std::env::set_var("PI_CODING_AGENT_DIR", home.join("elsewhere"));
        let moved = agent_dir(home);
        std::env::set_var("PI_CODING_AGENT_DIR", "~/tilde");
        let tilde = agent_dir(home);
        std::env::set_var("PI_CODING_AGENT_DIR", " ");
        let blank = agent_dir(home);
        match prior {
            Some(value) => std::env::set_var("PI_CODING_AGENT_DIR", value),
            None => std::env::remove_var("PI_CODING_AGENT_DIR"),
        }
        assert_eq!(moved, home.join("elsewhere"));
        assert_eq!(tilde, home.join("tilde"));
        assert_eq!(blank, home.join(".pi/agent"));
    }

    #[test]
    #[serial]
    fn a_directory_of_skills_alone_is_no_install() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let accessible = || {
            collect(home, &options())
                .unwrap()
                .diagnostics
                .transcripts_root_accessible
        };
        assert!(!accessible());
        std::fs::create_dir_all(home.join(".pi/agent/skills/x")).unwrap();
        // A project's own `.pi` directory in the home is none either.
        std::fs::create_dir_all(home.join("projects/pi/.pi")).unwrap();
        assert!(!accessible());
        std::fs::write(home.join(".pi/agent/settings.json"), "{}").unwrap();
        assert!(accessible());
    }
}
