//! Cursor transcript adapter.
//!
//! Mirrors the JS adapter at
//! `edamame_cursor/adapters/session_prediction_adapter.mjs`.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use super::parsing::{
    classify_open_files_excluding_sensitive, classify_sensitive_paths, extract_commands,
    extract_paths, extract_ports, extract_tool_names, extract_traffic, ParsedTranscript,
};
use super::{
    birthtime_secs, datetime_from_secs, hostname_string, mtime_secs_not_after,
    observer_agent_instance_id, walk_files_with_suffix, CollectDiagnostics, CollectOptions,
    CollectResult, CollectedPayload, CollectedRawSession,
};

/// `scopeParentPaths` from `edamame_cursor/service/config.mjs`.
const CURSOR_SCOPE_PARENT_PATHS: &[&str] = &[
    // Not the folder's name: the vendor's macOS download is named
    // `Grok Build.app` since 2026-11-30, and its program is still `Cursor`.
    "*.app/Contents/MacOS/Cursor",
    "*/Cursor Helper*",
    "*/Cursor/Cursor.exe",
    "*\\Cursor\\Cursor.exe",
    "*/Cursor/Cursor Helper*.exe",
    "*\\Cursor\\Cursor Helper*.exe",
    "*/Programs/Cursor/",
    "*\\Programs\\Cursor\\",
    "*/AppData/Local/Programs/Cursor",
    "*\\AppData\\Local\\Programs\\Cursor",
    "*/WindowsApps/Cursor*",
    "*\\WindowsApps\\Cursor*",
    "/tmp/.mount_cursor*",
    "*/cursor/cursor",
    "/opt/cursor*",
    "*/.local/bin/cursor",
    "/usr/bin/cursor",
    "/usr/local/bin/cursor",
    "*/flatpak/",
    "/snap/bin/cursor",
    "*/snap/cursor/",
    "*/node",
    "*/node.exe",
    "*\\node.exe",
    "*/cursor_edamame_mcp.mjs",
];

pub fn collect(home: &Path, options: &CollectOptions) -> anyhow::Result<CollectResult> {
    let projects_root = home.join(".cursor").join("projects");
    let roots = vec![projects_root.clone()];
    let mut diagnostics = CollectDiagnostics {
        transcripts_root_accessible: projects_root.is_dir(),
        transcripts_roots: roots
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        hostname: hostname_string(),
    };

    let candidates = if diagnostics.transcripts_root_accessible {
        gather_cursor_transcripts(&projects_root, options)
    } else {
        Vec::new()
    };

    let agent_instance_id = observer_agent_instance_id("cursor", home);
    let now = Utc::now();
    if candidates.is_empty() {
        return Ok(CollectResult {
            payload: CollectedPayload {
                window_start: now,
                window_end: now,
                agent_type: "cursor".to_string(),
                agent_instance_id,
                source_kind: "cursor".to_string(),
                sessions: Vec::new(),
            },
            diagnostics,
        });
    }

    let workspace_root = home.to_string_lossy().to_string();
    let home_str = home.to_string_lossy().to_string();
    let mut sessions: Vec<CollectedRawSession> = Vec::new();
    // The agent's own model traffic, declared on every session: CloudModel
    // data (`agent_visibility_params::agent_llm_hosts`).
    let llm_hosts = crate::agent_visibility_params::agent_llm_hosts("cursor");

    for (looked_at, candidate) in candidates.into_iter().enumerate() {
        if super::canonical::is_enough(options.limit, sessions.len(), looked_at) {
            break;
        }
        // The built session is a pure function of the transcript bytes plus the
        // per-host-constant `workspace_root`/`home_str` and the Cursor path
        // constants, so it is cached by (path, mtime, size) and the whole
        // parse+extract pass is skipped when the file is unchanged. The
        // window-independent build means a session built during a 24h collect is
        // reused verbatim when the window widens to 7d. `context_tokens_used` is
        // NOT part of the cached session (it is `None` here) and is re-attached
        // from live `state.vscdb` after the loop on every call.
        let session = match super::get_or_build_session(
            &candidate.preferred_source,
            candidate.preferred_source_is_jsonl,
            |parsed: ParsedTranscript| {
                let combined = format!(
                    "{}\n\n{}\n\n{}",
                    parsed.user_text, parsed.assistant_text, parsed.raw_text
                );
                let extracted_paths = extract_paths(&combined, &workspace_root);
                let tool_names = extract_tool_names(&parsed.raw_text, &parsed.assistant_text);
                let commands = extract_commands(&parsed.raw_text, &parsed.assistant_text);
                // Traffic and port hints derive from what the agent SAID and
                // the tool-call arguments it issued -- never from tool RESULT
                // bodies (in `raw_text`), whose every domain-shaped string
                // would inflate the egress allowlist (e.g. URLs inside
                // WebSearch results) and whose every port a listing shows
                // (`netstat`, `lsof`) would read as one the agent opens
                // (FP-DIV-15).
                let hint_text = format!(
                    "{}\n\n{}\n\n{}",
                    parsed.user_text, parsed.assistant_text, parsed.tool_input_text
                );
                let traffic = extract_traffic(&hint_text, &commands, &llm_hosts);
                let ports = extract_ports(&hint_text, &commands);
                let inferred = super::parsing::infer_process_paths(&commands, &workspace_root);
                let expected_open =
                    classify_open_files_excluding_sensitive(&extracted_paths, &home_str);
                let _expected_sensitive = classify_sensitive_paths(&extracted_paths, &home_str);

                let session_id = transcript_session_id(&candidate.preferred_source);
                let title = first_non_empty_line(&parsed.user_text)
                    .unwrap_or_else(|| format!("Cursor session {}", session_id));
                let started_at = datetime_from_secs(candidate.birthtime_secs);
                let modified_at = datetime_from_secs(candidate.mtime_secs);

                CollectedRawSession {
                    session_key: session_id,
                    harness_process: None,
                    title,
                    user_text: parsed.user_text.clone(),
                    assistant_text: parsed.assistant_text.clone(),
                    raw_text: parsed.raw_text.clone(),
                    tool_names,
                    commands,
                    derived_expected_traffic: traffic,
                    derived_expected_local_open_ports: ports,
                    derived_expected_process_paths: inferred.process_paths,
                    derived_expected_parent_paths: inferred.parent_paths,
                    derived_expected_grandparent_paths: Vec::new(),
                    derived_scope_process_paths: Vec::new(),
                    derived_scope_parent_paths: CURSOR_SCOPE_PARENT_PATHS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    derived_scope_grandparent_paths: Vec::new(),
                    derived_scope_any_lineage_paths: super::agent_identity_lineage_paths(
                        "cursor",
                        CURSOR_SCOPE_PARENT_PATHS,
                    ),
                    derived_expected_open_files: expected_open,
                    source_path: candidate.preferred_source.to_string_lossy().to_string(),
                    started_at,
                    modified_at,
                    economics_raw_text: String::new(),
                    economics_truncated: false,
                    economics: None,
                    tool_error_details: Vec::new(),
                    // Populated below by attach_cursor_context_usage() on desktop.
                    context_tokens_used: None,
                    context_token_limit: None,
                    context_usage_percent: None,
                    // Cursor's source_path already carries the project path, so
                    // slug derivation needs no separate cwd hint.
                    workspace_hint: String::new(),
                    tool_events: Vec::new(),
                    denylist_bypass_events: Vec::new(),
                    launch_context: Default::default(),
                    agent_launches: Vec::new(),
                }
            },
        ) {
            Some(session) => session,
            None => continue,
        };
        sessions.push(session);
    }

    // Cursor does not persist billed token usage or dollar cost on disk (both
    // live server-side). Its Electron `state.vscdb` does, however, carry a
    // per-conversation context-window occupancy snapshot keyed by exactly the
    // UUID we use as `session_key`. Attach it (best-effort, desktop-only) so the
    // economics UI can surface context-window pressure for Cursor where it
    // cannot surface a cost. Any failure (no DB, unreadable, schema drift) is
    // swallowed -- enrichment is purely additive.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    attach_cursor_context_usage(home, &mut sessions);

    let (window_start, window_end) = window_bounds(&sessions, now);
    diagnostics.transcripts_root_accessible = projects_root.is_dir();

    Ok(CollectResult {
        payload: CollectedPayload {
            window_start,
            window_end,
            agent_type: "cursor".to_string(),
            agent_instance_id,
            source_kind: "cursor".to_string(),
            sessions,
        },
        diagnostics,
    })
}

#[derive(Debug, Clone)]
struct TranscriptCandidate {
    preferred_source: PathBuf,
    preferred_source_is_jsonl: bool,
    mtime_secs: u64,
    birthtime_secs: u64,
}

fn gather_cursor_transcripts(root: &Path, options: &CollectOptions) -> Vec<TranscriptCandidate> {
    let mut files = walk_files_with_suffix(root, &[".txt", ".jsonl"], 6);
    files.retain(|path| {
        path.to_string_lossy().contains("agent-transcripts")
            && matches_hint(path, &options.project_hints)
    });

    let now_secs = Utc::now().timestamp() as u64;
    // Strict active-window filter: only include sessions modified within
    // `active_window_minutes` of now. A 38-hour-old chat is concluded work
    // whose intent was already ingested earlier; re-including it just
    // bloats the prompt with stale derived paths/commands.
    let active_cutoff = now_secs.saturating_sub(options.active_window_minutes.saturating_mul(60));

    let mut by_session: std::collections::HashMap<String, TranscriptGroup> =
        std::collections::HashMap::new();
    for path in files {
        // A modification time later than the read time is read as the time
        // it was first read so.
        let mtime = mtime_secs_not_after(&path, now_secs);
        if mtime < active_cutoff {
            continue;
        }
        let session_id = transcript_session_id(&path);
        let entry = by_session.entry(session_id).or_default();
        let is_jsonl = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.eq_ignore_ascii_case("jsonl"))
            .unwrap_or(false);
        let birth = birthtime_secs(&path);
        if is_jsonl {
            if mtime >= entry.jsonl_mtime {
                entry.jsonl_path = Some(path.clone());
                entry.jsonl_mtime = mtime;
            }
        } else if mtime >= entry.txt_mtime {
            entry.txt_path = Some(path.clone());
            entry.txt_mtime = mtime;
        }
        entry.latest_mtime = entry.latest_mtime.max(mtime);
        entry.earliest_birth = if entry.earliest_birth == 0 {
            birth
        } else if birth == 0 {
            entry.earliest_birth
        } else {
            entry.earliest_birth.min(birth)
        };
    }

    let mut candidates: Vec<TranscriptCandidate> = by_session
        .into_values()
        .filter(|group| group.latest_mtime > 0)
        .map(|group| {
            let (preferred, is_jsonl) = match (&group.txt_path, &group.jsonl_path) {
                (Some(txt), Some(jsonl)) => {
                    if group.txt_mtime >= group.jsonl_mtime {
                        (txt.clone(), false)
                    } else {
                        (jsonl.clone(), true)
                    }
                }
                (Some(txt), None) => (txt.clone(), false),
                (None, Some(jsonl)) => (jsonl.clone(), true),
                (None, None) => return None,
            };
            Some(TranscriptCandidate {
                preferred_source: preferred,
                preferred_source_is_jsonl: is_jsonl,
                mtime_secs: group.latest_mtime,
                birthtime_secs: if group.earliest_birth > 0 {
                    group.earliest_birth
                } else {
                    group.latest_mtime
                },
            })
        })
        .flatten()
        .collect();

    candidates.sort_by(|left, right| right.mtime_secs.cmp(&left.mtime_secs));
    candidates
}

#[derive(Debug, Clone, Default)]
struct TranscriptGroup {
    txt_path: Option<PathBuf>,
    txt_mtime: u64,
    jsonl_path: Option<PathBuf>,
    jsonl_mtime: u64,
    latest_mtime: u64,
    earliest_birth: u64,
}

fn matches_hint(path: &Path, hints: &[String]) -> bool {
    if hints.is_empty() {
        return true;
    }
    let lower = path.to_string_lossy().to_lowercase();
    hints
        .iter()
        .any(|hint| lower.contains(&hint.to_lowercase()))
}

fn transcript_session_id(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if let Some(stem) = name.strip_suffix(".jsonl") {
        return stem.to_string();
    }
    if let Some(stem) = name.strip_suffix(".txt") {
        return stem.to_string();
    }
    name.to_string()
}

fn first_non_empty_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !(line.starts_with('<') && line.ends_with('>')))
        .map(str::to_string)
}

fn window_bounds(
    sessions: &[CollectedRawSession],
    fallback: DateTime<Utc>,
) -> (DateTime<Utc>, DateTime<Utc>) {
    if sessions.is_empty() {
        return (fallback, fallback);
    }
    let start = sessions
        .iter()
        .map(|s| s.started_at)
        .min()
        .unwrap_or(fallback);
    let end = sessions
        .iter()
        .map(|s| s.modified_at)
        .max()
        .unwrap_or(fallback);
    (start, end)
}

/// Resolve Cursor's Electron global-storage `state.vscdb` for `home`.
///
/// Cursor persists per-conversation context-window occupancy
/// (`contextTokensUsed` / `contextTokenLimit` / `contextUsagePercent`) inside
/// the `cursorDiskKV` table keyed by `composerData:<conversationId>`, where
/// `<conversationId>` is exactly the transcript UUID we expose as
/// `session_key`. Returns `None` when the file is absent.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn cursor_state_vscdb_path(home: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let path = home
        .join("Library")
        .join("Application Support")
        .join("Cursor")
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    #[cfg(target_os = "linux")]
    let path = home
        .join(".config")
        .join("Cursor")
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    #[cfg(target_os = "windows")]
    let path = home
        .join("AppData")
        .join("Roaming")
        .join("Cursor")
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

/// Best-effort: enrich `sessions` in place with Cursor's per-conversation
/// context-window snapshot from `state.vscdb`. Never fails the collection --
/// logs at debug and returns on any error (no DB, locked, schema drift).
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn attach_cursor_context_usage(home: &Path, sessions: &mut [CollectedRawSession]) {
    if sessions.is_empty() {
        return;
    }
    let db_path = match cursor_state_vscdb_path(home) {
        Some(p) => p,
        None => return,
    };
    if let Err(e) = read_cursor_context_usage(&db_path, sessions) {
        tracing::debug!(
            target: "agent_transcripts::cursor",
            error = %e,
            "cursor context-usage enrichment skipped"
        );
    }
}

/// Point-lookup `composerData:<session_key>` for each collected session and
/// attach the context-window numbers. Opens the (potentially large, live) DB
/// read-only with no mutex -- the lookups are indexed unique-key reads so the
/// concurrent-writer window is tiny, and a torn/locked read just propagates as
/// an error the caller swallows.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn read_cursor_context_usage(
    db_path: &Path,
    sessions: &mut [CollectedRawSession],
) -> anyhow::Result<()> {
    use rusqlite::types::ValueRef;

    let conn = super::database::Database::open(crate::regular_file::open(db_path, true)?)?;
    if !conn.has_table("cursorDiskKV") {
        return Ok(());
    }
    let mut stmt = conn.prepare("SELECT value FROM cursorDiskKV WHERE key = ?1 LIMIT 1")?;

    for session in sessions.iter_mut() {
        let key = format!("composerData:{}", session.session_key);
        // The value column may be TEXT or BLOB depending on Cursor build; read
        // either into raw bytes and parse as JSON.
        let raw = stmt.query_row(rusqlite::params![key], |row| match row.get_ref(0)? {
            ValueRef::Text(b) | ValueRef::Blob(b) => Ok(Some(b.to_vec())),
            _ => Ok(None),
        });
        // Missing, or longer than what is read: this session has no numbers.
        let Ok(Some(bytes)) = raw else {
            continue;
        };
        let Ok(doc) = serde_json::from_slice::<ContextUsage>(&bytes) else {
            continue;
        };

        let tokens = |count: Option<f64>| count.filter(|c| *c >= 0.0).map(|c| c as u64);
        let (used, limit) = (tokens(doc.used), tokens(doc.limit));
        let pct = doc
            .percent
            .filter(|p| *p >= 0.0)
            // Some builds store only used+limit; derive percent when missing.
            .or_else(|| match (used, limit) {
                (Some(u), Some(l)) if l > 0 => Some((u as f64 / l as f64) * 100.0),
                _ => None,
            });

        // Only attach when at least one signal is present and sane.
        if used.is_some() || limit.is_some() || pct.is_some() {
            session.context_tokens_used = used;
            session.context_token_limit = limit;
            session.context_usage_percent = pct;
        }
    }
    Ok(())
}

/// What is read of a `composerData` document. The rest of it, the whole
/// conversation, is passed over without being kept. Some Cursor builds store
/// the counts as floats.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
#[derive(serde::Deserialize)]
struct ContextUsage {
    #[serde(rename = "contextTokensUsed")]
    used: Option<f64>,
    #[serde(rename = "contextTokenLimit")]
    limit: Option<f64>,
    #[serde(rename = "contextUsagePercent")]
    percent: Option<f64>,
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
mod context_usage_tests {
    use super::*;

    const ID: &str = "0a0a0a0a-0000-4000-8000-000000000001";

    /// The context numbers of the session `ID`, with `schema` in the database.
    fn context_of(schema: &str) -> (Option<u64>, Option<u64>, Option<f64>) {
        let temp = tempfile::tempdir().unwrap();
        let session = temp.path().join(format!(
            ".cursor/projects/w/agent-transcripts/{ID}/{ID}.jsonl"
        ));
        std::fs::create_dir_all(session.parent().unwrap()).unwrap();
        std::fs::write(
            session,
            r#"{"role":"user","message":{"content":[{"type":"text","text":"hello"}]}}"#,
        )
        .unwrap();
        let options = CollectOptions::default();
        let read = |home: &Path| collect(home, &options).unwrap().payload.sessions;
        let mut sessions = read(temp.path());
        assert_eq!(sessions.len(), 1);
        // Another one, looked up first.
        sessions.insert(0, sessions[0].clone());
        sessions[0].session_key = "other".to_string();
        let database = temp.path().join("state.vscdb");
        let written = rusqlite::Connection::open(&database).unwrap();
        written.execute_batch(schema).unwrap();
        drop(written);
        read_cursor_context_usage(&database, &mut sessions).unwrap();
        let session = &sessions[1];
        (
            session.context_tokens_used,
            session.context_token_limit,
            session.context_usage_percent,
        )
    }

    #[test]
    #[serial_test::serial]
    fn the_context_numbers_of_a_conversation_are_read() {
        let holding = |document: &str| {
            context_of(&format!(
                "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
                 INSERT INTO cursorDiskKV VALUES ('composerData:{ID}', '{document}')"
            ))
        };
        for (document, read) in [
            (
                r#"{"conversation":[{"a":{}}],"contextTokensUsed":50,"contextTokenLimit":200}"#,
                (Some(50), Some(200), Some(25.0)),
            ),
            (
                r#"{"contextTokensUsed":50.0,"contextTokenLimit":null,"contextUsagePercent":2.5}"#,
                (Some(50), None, Some(2.5)),
            ),
            (r#"{"contextTokensUsed":-1}"#, (None, None, None)),
            (r#"{"other":1}"#, (None, None, None)),
            ("[1]", (None, None, None)),
        ] {
            assert_eq!(holding(document), read, "{document}");
        }
    }

    /// A document longer than what is read leaves its own session without
    /// numbers, and no other.
    #[test]
    #[serial_test::serial]
    fn a_document_too_long_to_read_is_one_sessions() {
        let read = context_of(&format!(
            "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB);
             INSERT INTO cursorDiskKV VALUES
             ('composerData:other', zeroblob(65 * 1024 * 1024)),
             ('composerData:{ID}', '{{\"contextTokensUsed\":50}}')"
        ));
        assert_eq!(read, (Some(50), None, None));
    }

    #[test]
    #[serial_test::serial]
    fn only_a_table_holds_the_context_numbers() {
        let read = context_of(&format!(
            "CREATE VIEW cursorDiskKV AS
             SELECT 'composerData:{ID}' AS key, '{{\"contextTokensUsed\":50}}' AS value"
        ));
        assert_eq!(read, (None, None, None));
    }
}
