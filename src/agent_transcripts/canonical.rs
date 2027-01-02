//! Transcripts whose own shape the shared parsers do not read, rewritten as
//! the lines they do.
//!
//! The economics, the tool events, the denylist events, the error details and
//! core's own readers all read one JSONL shape: a line per message, with
//! `message.role`, `message.content[]` blocks (`text`, `tool_use`,
//! `tool_result`), `message.usage` and a `timestamp`. Pi writes its own entry
//! types and block names, Cline one JSON document per session. Their adapters
//! hand each message to a [`CanonicalLines`], which writes that shape, so
//! every consumer reads them without a branch per agent.
//!
//! What a session holds that is not worth carrying never enters: images, the
//! model's reasoning, system prompts and tool declarations. What the harness
//! itself writes as a user turn (an attached file, a mode notice, a recovery
//! message) is kept under `harness_text`, which the parsers do not read as
//! prose: the secret and prompt-injection scans see it, the human's words do
//! not include it.
//!
//! Memory is bounded whatever the file holds: the first
//! [`super::SESSION_HEAD_BYTES`] of lines and the most recent ones up to
//! [`super::MAX_TRANSCRIPT_BYTES`] are kept, as `read_transcript_for_session`
//! does for a transcript read as it is.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};

use crate::regular_file;

use super::parsing::{
    classify_open_files_excluding_sensitive, extract_commands, extract_paths, extract_ports,
    extract_tool_names, extract_traffic, infer_process_paths, parse_jsonl_transcript,
};
use super::{
    launch, observer_agent_instance_id, CollectedPayload, CollectedRawSession,
    MAX_TRANSCRIPT_BYTES, SESSION_HEAD_BYTES,
};

// Resource bounds (not detection data): they cap memory whatever a file holds.

/// Bytes kept of one text (a tool's output, a file body).
const MAX_TEXT_BYTES: usize = 1024 * 1024;
/// Commands and tool names kept per session.
const MAX_NAMED_ITEMS: usize = 512;
/// Characters kept of a title, of a model's name and of a provider's error
/// message.
const MAX_LABEL_CHARS: usize = 500;
/// Longest working directory taken: it is stamped on every line of the
/// session, and nobody works in a longer one.
const MAX_DIRECTORY_BYTES: usize = 4096;

/// Token counts of one model request, the four buckets disjoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CanonicalUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

impl CanonicalUsage {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn to_json(self) -> Value {
        json!({
            "input_tokens": self.input,
            "output_tokens": self.output,
            "cache_read_input_tokens": self.cache_read,
            "cache_creation_input_tokens": self.cache_write,
        })
    }
}

/// One tool call of an assistant message.
#[derive(Debug, Clone)]
pub(crate) struct CanonicalCall {
    pub id: String,
    pub name: String,
    pub input: Value,
}

/// One assistant message.
#[derive(Debug, Clone, Default)]
pub(crate) struct CanonicalTurn {
    pub at: Option<DateTime<Utc>>,
    pub model: String,
    pub texts: Vec<String>,
    pub calls: Vec<CanonicalCall>,
    pub usage: CanonicalUsage,
    /// The provider's error, when the request failed.
    pub error: String,
    /// Calls of this message were left out.
    pub cut: bool,
}

/// A session rewritten line by line.
#[derive(Debug, Default)]
pub(crate) struct CanonicalLines {
    head: String,
    head_full: bool,
    tail: VecDeque<String>,
    tail_bytes: usize,
    /// Lines, or part of a text, were left out.
    truncated: bool,
    /// Messages written: a file that yields none is not a session.
    messages: usize,
    /// The directory the harness works in, stamped on the lines that carry a
    /// call (what a relative command runs in).
    cwd: String,
    commands: Vec<String>,
    tool_names: Vec<String>,
    seen_commands: BTreeSet<String>,
    seen_tool_names: BTreeSet<String>,
    /// The human's words that are no message (a command typed at the prompt).
    human_lines: Vec<String>,
}

impl CanonicalLines {
    /// Starts the session: its working directory and when it started.
    pub fn new(cwd: &str, started_at: Option<DateTime<Utc>>) -> Self {
        let mut lines = Self {
            cwd: directory(cwd),
            ..Self::default()
        };
        let mut header = Map::new();
        header.insert("type".into(), json!("session"));
        if !lines.cwd.is_empty() {
            header.insert("cwd".into(), json!(lines.cwd));
        }
        stamp(&mut header, started_at);
        lines.push(header);
        lines
    }

    /// Whether any message was written.
    pub fn is_empty(&self) -> bool {
        self.messages == 0
    }

    /// The working directory, when the transcript names it after its start.
    pub fn set_cwd(&mut self, cwd: &str) {
        self.cwd = directory(cwd);
    }

    pub fn set_truncated(&mut self) {
        self.truncated = true;
    }

    /// Whether anything was left out.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// A turn of the human (or of the program that drives the session).
    pub fn human(&mut self, at: Option<DateTime<Utc>>, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        let text = self.bounded(text);
        self.message(
            at,
            json!({"role": "user", "content": [{"type": "text", "text": text}]}),
        );
    }

    /// A command the human typed for the harness to run (Pi's `!command`):
    /// the human's words, not a tool call of the model.
    pub fn human_command(&mut self, at: Option<DateTime<Utc>>, command: &str) {
        let command = command.trim();
        if command.is_empty() {
            return;
        }
        let command = self.bounded(command);
        let mut line = Map::new();
        line.insert("type".into(), json!("human_command"));
        line.insert("harness_text".into(), json!(command));
        stamp(&mut line, at);
        self.messages += 1;
        self.push(line);
        if self.human_lines.len() < MAX_NAMED_ITEMS {
            self.human_lines.push(format!("!{command}"));
        }
    }

    /// Text in the model's context that neither the human nor the model
    /// wrote.
    pub fn harness(&mut self, at: Option<DateTime<Utc>>, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        let text = self.bounded(text);
        let mut line = Map::new();
        line.insert("type".into(), json!("harness"));
        line.insert("harness_text".into(), json!(text));
        stamp(&mut line, at);
        self.push(line);
    }

    /// The conversation was compacted here.
    pub fn compaction(&mut self, at: Option<DateTime<Utc>>, summary: &str) {
        let summary = self.bounded(summary);
        let mut line = Map::new();
        line.insert("type".into(), json!("system"));
        line.insert("subtype".into(), json!("compact_boundary"));
        line.insert("harness_text".into(), json!(summary));
        stamp(&mut line, at);
        self.push(line);
    }

    /// Tokens of a request that is no message of the conversation.
    pub fn usage(&mut self, at: Option<DateTime<Utc>>, model: &str, usage: CanonicalUsage) {
        if usage.is_empty() {
            return;
        }
        let mut line = Map::new();
        line.insert("type".into(), json!("usage"));
        if !model.trim().is_empty() {
            line.insert("model".into(), json!(model.trim()));
        }
        line.insert("usage".into(), usage.to_json());
        stamp(&mut line, at);
        self.push(line);
    }

    /// A message of the model.
    pub fn assistant(&mut self, turn: CanonicalTurn) {
        self.truncated |= turn.cut;
        let mut content = Vec::new();
        for text in &turn.texts {
            if !text.trim().is_empty() {
                let text = self.bounded(text);
                content.push(json!({"type": "text", "text": text}));
            }
        }
        for call in turn.calls {
            self.note_call(&call);
            content.push(json!({
                "type": "tool_use",
                "id": call.id,
                "name": call.name,
                "input": call.input,
            }));
        }
        let error: String = turn.error.chars().take(MAX_LABEL_CHARS).collect();
        if content.is_empty() && turn.usage.is_empty() && error.trim().is_empty() {
            return;
        }
        let mut message = Map::new();
        message.insert("role".into(), json!("assistant"));
        if !turn.model.trim().is_empty() {
            message.insert("model".into(), json!(turn.model.trim()));
        }
        message.insert("content".into(), Value::Array(content));
        if !turn.usage.is_empty() {
            message.insert("usage".into(), turn.usage.to_json());
        }
        if !error.trim().is_empty() {
            message.insert("error_message".into(), json!(error.trim()));
        }
        self.message(turn.at, Value::Object(message));
    }

    /// The result of the call `id`.
    pub fn tool_result(
        &mut self,
        at: Option<DateTime<Utc>>,
        id: &str,
        is_error: bool,
        content: &str,
        usage: CanonicalUsage,
    ) {
        let content = self.bounded(content);
        let mut message = Map::new();
        message.insert("role".into(), json!("user"));
        message.insert(
            "content".into(),
            json!([{
                "type": "tool_result",
                "tool_use_id": id,
                "is_error": is_error,
                "content": content,
            }]),
        );
        if !usage.is_empty() {
            message.insert("usage".into(), usage.to_json());
        }
        self.message(at, Value::Object(message));
    }

    fn message(&mut self, at: Option<DateTime<Utc>>, message: Value) {
        let mut line = Map::new();
        if let Some(role) = message.get("role") {
            line.insert("type".into(), role.clone());
        }
        if !self.cwd.is_empty() {
            line.insert("cwd".into(), json!(self.cwd));
        }
        stamp(&mut line, at);
        line.insert("message".into(), message);
        self.messages += 1;
        self.push(line);
    }

    /// The tool and the command a call names, for the session's lists.
    fn note_call(&mut self, call: &CanonicalCall) {
        let name = call.name.trim();
        if !name.is_empty()
            && self.tool_names.len() < MAX_NAMED_ITEMS
            && self.seen_tool_names.insert(name.to_string())
        {
            self.tool_names.push(name.to_string());
        }
        let Some(command) = call.input.get("command").and_then(Value::as_str) else {
            return;
        };
        let command = command.trim();
        if !command.is_empty()
            && self.commands.len() < MAX_NAMED_ITEMS
            && self.seen_commands.insert(command.to_string())
        {
            self.commands.push(command.to_string());
        }
    }

    /// `text`, cut at [`MAX_TEXT_BYTES`] on a character boundary.
    fn bounded<'a>(&mut self, text: &'a str) -> &'a str {
        if text.len() <= MAX_TEXT_BYTES {
            return text;
        }
        self.truncated = true;
        let mut end = MAX_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    }

    fn push(&mut self, line: Map<String, Value>) {
        let mut line = Value::Object(line).to_string();
        line.push('\n');
        if !self.head_full {
            if self.head.len() + line.len() <= SESSION_HEAD_BYTES as usize {
                self.head.push_str(&line);
                return;
            }
            self.head_full = true;
        }
        self.tail_bytes += line.len();
        self.tail.push_back(line);
        let budget = (MAX_TRANSCRIPT_BYTES - SESSION_HEAD_BYTES) as usize;
        while self.tail_bytes > budget {
            let Some(dropped) = self.tail.pop_front() else {
                break;
            };
            self.tail_bytes -= dropped.len();
            self.truncated = true;
        }
    }

    pub fn into_text(self) -> String {
        let mut text = self.head;
        text.reserve(self.tail_bytes);
        for line in &self.tail {
            text.push_str(line);
        }
        text
    }
}

fn directory(cwd: &str) -> String {
    Some(cwd.trim())
        .filter(|cwd| cwd.len() <= MAX_DIRECTORY_BYTES)
        .unwrap_or_default()
        .to_string()
}

/// A model's name, which every turn after it repeats.
pub(crate) fn model_name(name: &str) -> String {
    name.trim().chars().take(MAX_LABEL_CHARS).collect()
}

fn stamp(line: &mut Map<String, Value>, at: Option<DateTime<Utc>>) {
    if let Some(at) = at {
        line.insert(
            "timestamp".into(),
            json!(at.to_rfc3339_opts(SecondsFormat::Millis, true)),
        );
    }
}

/// What an adapter knows of a session besides its lines.
pub(crate) struct CanonicalSession<'a> {
    pub agent_type: &'a str,
    pub session_key: String,
    /// The title the harness gave the session, if any.
    pub title: String,
    /// Name of the agent in the title of a session that has none.
    pub display_name: &'a str,
    pub source_path: &'a Path,
    pub started_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub workspace_hint: String,
    /// A program started the session, as its harness recorded it.
    pub headless: bool,
    pub lines: CanonicalLines,
}

/// The collected session of a rewritten transcript, with every derived field.
pub(crate) fn build_session(home: &Path, session: CanonicalSession<'_>) -> CollectedRawSession {
    let home_str = home.to_string_lossy().to_string();
    let CanonicalSession {
        agent_type,
        session_key,
        title,
        display_name,
        source_path,
        started_at,
        modified_at,
        workspace_hint,
        headless,
        mut lines,
    } = session;

    let truncated = lines.truncated;
    let called_tools = std::mem::take(&mut lines.tool_names);
    let called_commands = std::mem::take(&mut lines.commands);
    let human_lines = std::mem::take(&mut lines.human_lines);
    let mut parsed = parse_jsonl_transcript(&lines.into_text());
    for line in human_lines {
        if !parsed.user_text.is_empty() {
            parsed.user_text.push_str("\n\n");
        }
        parsed.user_text.push_str(&line);
    }

    let combined = format!(
        "{}\n\n{}\n\n{}",
        parsed.user_text, parsed.assistant_text, parsed.raw_text
    );
    let extracted_paths = extract_paths(&combined, &home_str);
    let tool_names = merged(
        called_tools,
        extract_tool_names(&parsed.raw_text, &parsed.assistant_text),
    );
    let commands = merged(
        called_commands,
        extract_commands(&parsed.raw_text, &parsed.assistant_text),
    );
    // Hosts and ports come from what was said and what the calls ask for,
    // never from a tool's output (see `openclaw.rs`).
    let hint_text = format!(
        "{}\n\n{}\n\n{}",
        parsed.user_text, parsed.assistant_text, parsed.tool_input_text
    );
    let llm_hosts = crate::agent_visibility_params::agent_llm_hosts(agent_type);
    let traffic = extract_traffic(&hint_text, &commands, &llm_hosts);
    let ports = extract_ports(&hint_text, &commands);
    let inferred = infer_process_paths(&commands, &home_str);
    let expected_open = classify_open_files_excluding_sensitive(&extracted_paths, &home_str);

    let title: String = Some(title.trim())
        .filter(|title| !title.is_empty())
        .or_else(|| first_non_empty_line(&parsed.user_text))
        .map(|title| title.chars().take(MAX_LABEL_CHARS).collect())
        .unwrap_or_else(|| format!("{display_name} session {session_key}"));

    let (scope_parent_paths, scope_lineage_paths) =
        crate::agent_visibility_params::agent_scope_paths(agent_type);
    let (mut launch_context, agent_launches) = launch::launch_facts_of_lines(&parsed.raw_text);
    launch_context.headless = headless;

    let mut session = CollectedRawSession {
        session_key,
        harness_process: None,
        title,
        user_text: parsed.user_text,
        assistant_text: parsed.assistant_text,
        raw_text: parsed.raw_text,
        tool_names,
        commands,
        derived_expected_traffic: traffic,
        derived_expected_local_open_ports: ports,
        derived_expected_process_paths: inferred.process_paths,
        derived_expected_parent_paths: inferred.parent_paths,
        derived_expected_grandparent_paths: Vec::new(),
        derived_scope_process_paths: Vec::new(),
        derived_scope_parent_paths: scope_parent_paths,
        derived_scope_grandparent_paths: Vec::new(),
        derived_scope_any_lineage_paths: scope_lineage_paths,
        derived_expected_open_files: expected_open,
        source_path: source_path.to_string_lossy().to_string(),
        started_at,
        modified_at,
        economics_raw_text: String::new(),
        economics_truncated: truncated,
        economics: None,
        tool_error_details: Vec::new(),
        context_tokens_used: None,
        context_token_limit: None,
        context_usage_percent: None,
        workspace_hint,
        tool_events: Vec::new(),
        denylist_bypass_events: Vec::new(),
        launch_context,
        agent_launches,
    };
    // The file itself is not what the parsers read: nothing is read from it
    // again (`finish_session` would take a large one as it is).
    super::derive_session_facts(&mut session);
    session
}

/// The payload of `sessions`.
pub(crate) fn payload(
    agent_type: &str,
    home: &Path,
    sessions: Vec<CollectedRawSession>,
) -> CollectedPayload {
    let now = Utc::now();
    CollectedPayload {
        window_start: sessions.iter().map(|s| s.started_at).min().unwrap_or(now),
        window_end: sessions.iter().map(|s| s.modified_at).max().unwrap_or(now),
        agent_type: agent_type.to_string(),
        agent_instance_id: observer_agent_instance_id(agent_type, home),
        source_kind: agent_type.to_string(),
        sessions,
    }
}

/// `first`, then what `more` adds to it.
fn merged(first: Vec<String>, more: Vec<String>) -> Vec<String> {
    let mut seen: BTreeSet<String> = first.iter().cloned().collect();
    let mut out = first;
    for item in more {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn first_non_empty_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !(line.starts_with('<') && line.ends_with('>')))
}

/// A UNIX time in milliseconds.
pub(crate) fn time_from_ms(value: Option<&Value>) -> Option<DateTime<Utc>> {
    let ms = value?
        .as_i64()
        .or_else(|| value?.as_f64().map(|f| f as i64))?;
    (ms > 0)
        .then(|| DateTime::<Utc>::from_timestamp_millis(ms))
        .flatten()
}

/// An RFC 3339 time.
pub(crate) fn time_from_text(value: Option<&Value>) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value?.as_str()?.trim())
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

/// A token count.
pub(crate) fn count(value: Option<&Value>) -> u64 {
    value
        .and_then(|v| {
            v.as_u64().or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && *f > 0.0)
                    .map(|f| f as u64)
            })
        })
        .unwrap_or(0)
}

/// `path` is absolute, on whichever platform it was written.
pub(crate) fn is_absolute_directory(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.starts_with("\\\\")
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

/// Files that gave no session looked at in one collection before the rest are
/// left. Each is remembered until it changes (`session_cache`).
const MAX_FILES_WITHOUT_A_SESSION: usize = 512;

/// The first `limit` sessions that `read` finds in `files`, in their order. A
/// file without one (another file of the agent's, one of another project, one
/// that cannot be read) takes no session's place.
pub(crate) fn first_sessions<F, S>(
    files: Vec<F>,
    limit: usize,
    mut read: impl FnMut(&F) -> Option<S>,
) -> Vec<S> {
    let mut sessions = Vec::new();
    for (looked_at, file) in files.iter().enumerate() {
        if is_enough(limit, sessions.len(), looked_at) {
            break;
        }
        sessions.extend(read(file));
    }
    sessions
}

/// Whether a collection that found `sessions` in the `looked_at` files it
/// looked at ends there: it has its `limit`, or too many files gave none.
pub(crate) fn is_enough(limit: usize, sessions: usize, looked_at: usize) -> bool {
    sessions >= limit.max(1) || looked_at - sessions >= MAX_FILES_WITHOUT_A_SESSION
}

/// Reads a small JSON file (a settings or manifest file) of at most
/// `max_bytes`; `None` when it is missing, larger, not a regular file or not
/// JSON.
pub(crate) fn read_small_json(path: &Path, max_bytes: u64, follow_links: bool) -> Option<Value> {
    let file = regular_file::open(path, follow_links).ok()?;
    let bytes = regular_file::read_open(file, max_bytes).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_session_keeps_its_start_and_its_most_recent_part() {
        let mut lines = CanonicalLines::new("/w", None);
        lines.human(None, "the first request");
        let filler = "x".repeat(700 * 1024);
        for i in 0..40 {
            lines.tool_result(
                None,
                &format!("c{i}"),
                false,
                &filler,
                CanonicalUsage::default(),
            );
        }
        lines.human(None, "the last request");
        assert!(lines.truncated);
        let text = lines.into_text();
        assert!(text.len() as u64 <= MAX_TRANSCRIPT_BYTES, "{}", text.len());
        assert!(text.contains("the first request"));
        assert!(text.contains("the last request"));
        assert!(text.contains("\"c39\"") && !text.contains("\"c5\""));
        // Every line kept is whole.
        for line in text.lines() {
            serde_json::from_str::<Value>(line).expect("a whole line");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_small_file_is_read_when_it_is_a_regular_one() {
        use regular_file::testing;
        let temp = tempfile::tempdir().unwrap();
        let [file, link, pipe] = ["f", "link", "pipe"].map(|name| temp.path().join(name));
        std::fs::write(&file, "\u{feff}{\"a\": 1}").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        testing::put_a_pipe_at(&pipe);
        let read = |path: &Path, bytes: u64, follow: bool| {
            let path = path.to_path_buf();
            testing::answers("read_small_json", move || {
                read_small_json(&path, bytes, follow)
            })
        };
        assert_eq!(read(&file, 11, false), Some(json!({"a": 1})));
        assert_eq!(read(&file, 10, false), None);
        assert_eq!(read(&link, 11, true), Some(json!({"a": 1})));
        assert_eq!(read(&link, 11, false), None);
        assert_eq!(read(&pipe, 11, true), None);
    }

    #[test]
    fn one_huge_text_is_cut_on_a_character_boundary() {
        let mut lines = CanonicalLines::new("", None);
        lines.human(None, &"é".repeat(MAX_TEXT_BYTES));
        assert!(lines.truncated);
        assert!(lines.head.len() + lines.tail_bytes < MAX_TEXT_BYTES + 1024);
    }

    #[test]
    fn absolute_directories_of_every_platform() {
        for path in ["/home/u/x", "C:\\Users\\u", "D:/w", "\\\\server\\share"] {
            assert!(is_absolute_directory(path), "{path}");
        }
        for path in ["", ".", "x/y", "C:", "~/x"] {
            assert!(!is_absolute_directory(path), "{path}");
        }
    }

    #[test]
    fn a_collection_ends_at_its_sessions_or_at_its_bound() {
        let first = |count: usize, limit: usize, holds: fn(&usize) -> bool| {
            let mut looked_at = 0;
            let read = first_sessions((0..count).collect(), limit, |file| {
                looked_at += 1;
                holds(file).then_some(*file)
            });
            (read, looked_at)
        };
        assert_eq!(first(9, 2, |file| file % 3 == 2), (vec![2, 5], 6));
        assert_eq!(first(9, 0, |_| true), (vec![0], 1));
        let bound = MAX_FILES_WITHOUT_A_SESSION;
        assert_eq!(first(bound * 2, 2, |_| false), (vec![], bound));
    }
}
