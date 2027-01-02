//! Unit tests for the per-agent transcript adapters.
//!
//! Each test seeds a synthetic home directory under `tempfile::tempdir`,
//! drops representative transcript files, and asserts that
//! `agent_transcripts::collect(...)` produces a payload that
//! `RawReasoningSessionPayload::validate_and_normalize` would accept (we
//! cannot import the core type from foundation, so we re-validate the
//! invariants here directly).

#![cfg(all(
    test,
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]

use std::fs::File;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serial_test::serial;

use super::{collect, collect_to_json, CollectOptions};

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, contents).expect("write file");
}

/// Stamp `path`'s mtime to `seconds_ago` seconds in the past. Used to
/// simulate stale transcripts that should fall outside the active-window
/// filter. Uses the stable `File::set_modified` API (Rust 1.75+) to avoid
/// pulling in a dev-dep just for this.
fn make_stale(path: &Path, seconds_ago: u64) {
    let target = SystemTime::now()
        .checked_sub(Duration::from_secs(seconds_ago))
        .expect("time math");
    let f = File::options()
        .write(true)
        .open(path)
        .expect("open for set_modified");
    f.set_modified(target).expect("set_modified");
}

fn options() -> CollectOptions {
    // Use a very generous active window for unit tests so freshly-written
    // fixture files (mtime = now) always qualify regardless of any small
    // clock skew or delays during the test run.
    CollectOptions {
        limit: 4,
        active_window_minutes: 60,
        project_hints: Vec::new(),
        include_raw_text: true,
    }
}

#[test]
fn cursor_collects_txt_and_jsonl() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let txn_dir = home.join(".cursor/projects/some-project/agent-transcripts");
    write(
        &txn_dir.join("session-a.txt"),
        "user:\nplease run cargo build\n\nassistant:\nRunning `cargo build` now.\n",
    );
    let result = collect("cursor", home, &options()).expect("cursor collect");
    assert_eq!(result.payload.agent_type, "cursor");
    assert!(
        result.diagnostics.transcripts_root_accessible,
        "transcripts root should be accessible"
    );
    assert_eq!(
        result.payload.sessions.len(),
        1,
        "expected one session, got {:?}",
        result.payload.sessions
    );
    let session = &result.payload.sessions[0];
    assert!(session.user_text.contains("cargo build"));
    assert!(session.assistant_text.contains("Running `cargo build`"));
    assert!(session
        .derived_expected_traffic
        .iter()
        .any(|h| h == "crates.io:443"));
    assert_declares_model_traffic(session, "cursor");
}

#[test]
fn collect_to_json_ships_derived_data_without_the_texts_on_request() {
    // The helper boundary carries only what the caller asked for: with
    // `include_raw_text: false` the four transcript texts are empty in the
    // JSON, while every derived field -- economics, expected traffic --
    // is still there. With the default the texts ride along as before.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    write(
        &home.join(".cursor/projects/some-project/agent-transcripts/session-a.txt"),
        "user:\nplease run cargo build\n\nassistant:\nRunning `cargo build` now.\n",
    );
    let derived_only = CollectOptions {
        include_raw_text: false,
        ..options()
    };
    let json = collect_to_json("cursor", home, &derived_only).expect("collect_to_json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    let session = &value["payload"]["sessions"][0];
    for field in [
        "raw_text",
        "user_text",
        "assistant_text",
        "economics_raw_text",
    ] {
        assert_eq!(
            session[field].as_str(),
            Some(""),
            "{field} must be stripped when include_raw_text is false"
        );
    }
    assert!(
        session["economics"].is_object(),
        "economics must be precomputed on the collection side: {session}"
    );
    assert!(
        session["tool_error_details"].is_array(),
        "tool error details must be precomputed on the collection side: {session}"
    );
    assert!(session["derived_expected_traffic"]
        .as_array()
        .expect("traffic array")
        .iter()
        .any(|h| h == "crates.io:443"));
    // Round-trips into the typed struct a core consumer deserializes.
    let typed: super::CollectResult = serde_json::from_str(&json).expect("typed round-trip");
    assert!(typed.payload.sessions[0].economics.is_some());

    let json = collect_to_json("cursor", home, &options()).expect("collect_to_json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert!(value["payload"]["sessions"][0]["user_text"]
        .as_str()
        .unwrap_or_default()
        .contains("cargo build"));
}

#[test]
fn active_window_excludes_stale_sessions_across_agents() {
    // The collectors must apply `active_window_minutes` as a strict
    // filter: a session whose mtime is older than the active window has
    // already had its intent ingested by an earlier tick and should not
    // come back in. This test exercises every per-agent adapter to
    // guarantee none of them regress to a recency-only filter.
    //
    // Strategy:
    //   1. Drop a "fresh" transcript and a "stale" transcript per agent.
    //   2. Backdate the stale transcript well past the active window.
    //   3. Collect with active_window_minutes = 1 minute.
    //   4. Assert: only the fresh transcript appears in the payload.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let stale_age_secs = 60 * 60; // 1 hour ago, comfortably past 1-minute window

    let line =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"FRESH\"}]}}\n";
    let line_stale =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"STALE\"}]}}\n";

    // Cursor: fresh and stale agent-transcripts under .cursor/projects.
    let cursor_fresh = home.join(".cursor/projects/proj/agent-transcripts/fresh/fresh.jsonl");
    let cursor_stale = home.join(".cursor/projects/proj/agent-transcripts/stale/stale.jsonl");
    write(&cursor_fresh, line);
    write(&cursor_stale, line_stale);
    make_stale(&cursor_stale, stale_age_secs);

    // Claude Code: fresh and stale projects.
    let cc_fresh = home.join(".claude/projects/fresh/fresh.jsonl");
    let cc_stale = home.join(".claude/projects/stale/stale.jsonl");
    write(&cc_fresh, line);
    write(&cc_stale, line_stale);
    make_stale(&cc_stale, stale_age_secs);

    // OpenClaw: fresh and stale agents.
    let oc_fresh = home.join(".openclaw/agents/main/sessions/fresh.jsonl");
    let oc_stale = home.join(".openclaw/agents/main/sessions/stale.jsonl");
    write(&oc_fresh, line);
    write(&oc_stale, line_stale);
    make_stale(&oc_stale, stale_age_secs);

    let opts = CollectOptions {
        limit: 10,
        active_window_minutes: 1,
        project_hints: Vec::new(),
        include_raw_text: true,
    };

    for agent in &["cursor", "claude_code", "openclaw"] {
        let result = collect(agent, home, &opts).expect("collect");
        let texts: Vec<String> = result
            .payload
            .sessions
            .iter()
            .map(|s| s.user_text.clone())
            .collect();
        assert!(
            texts.iter().any(|t| t.contains("FRESH")),
            "{}: expected FRESH session in payload, got {:?}",
            agent,
            texts
        );
        assert!(
            !texts.iter().any(|t| t.contains("STALE")),
            "{}: stale session should be filtered out, got {:?}",
            agent,
            texts
        );
    }
}

#[test]
fn claude_code_ignores_tool_results_spill() {
    // The harness spills oversized tool output to
    // `<session-uuid>/tool-results/<id>.txt`, beside the real transcript. Those
    // files match the `.txt` suffix the walker accepts, so before the
    // `tool-results` skip each one was ingested as its own session: placeholder
    // title, empty user_text, and whatever the tool printed -- which for a
    // process listing or an env dump means secrets in the behavioural model.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let projects = home.join(".claude/projects/sample");
    let line_user =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"list the fleet\"}]}}";
    write(
        &projects.join("session-1.jsonl"),
        &format!("{}\n", line_user),
    );
    write(
        &projects.join("session-1/tool-results/b8ettck2b.txt"),
        "ANTHROPIC_API_KEY=sk-ant-should-never-be-ingested\n",
    );
    write(
        &projects.join("session-1/tool-results/bonsfyzoe.txt"),
        "some other spilled tool output\n",
    );

    let result = collect("claude_code", home, &options()).expect("claude_code collect");
    assert_eq!(
        result.payload.sessions.len(),
        1,
        "only the .jsonl transcript is a session, got {:?}",
        result
            .payload
            .sessions
            .iter()
            .map(|s| s.source_path.clone())
            .collect::<Vec<_>>()
    );
    let session = &result.payload.sessions[0];
    assert!(session.source_path.ends_with("session-1.jsonl"));
    assert!(session.user_text.contains("list the fleet"));
    assert!(
        !session.raw_text.contains("sk-ant-should-never-be-ingested"),
        "spilled tool output must not reach session text"
    );
}

#[test]
fn claude_code_collects_jsonl() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let projects = home.join(".claude/projects/sample");
    let line_user =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"deploy to staging\"}]}}";
    let line_assistant = "{\"role\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"running kubectl apply -f deploy.yaml\"}]}}";
    write(
        &projects.join("session-1.jsonl"),
        &format!("{}\n{}\n", line_user, line_assistant),
    );
    let result = collect("claude_code", home, &options()).expect("claude_code collect");
    assert_eq!(result.payload.agent_type, "claude_code");
    assert!(result.diagnostics.transcripts_root_accessible);
    assert_eq!(result.payload.sessions.len(), 1);
    let session = &result.payload.sessions[0];
    assert!(session.user_text.contains("deploy to staging"));
    assert!(session.assistant_text.contains("kubectl apply"));
    assert!(session
        .commands
        .iter()
        .any(|c| c.starts_with("kubectl apply")));
    assert_declares_model_traffic(session, "claude_code");
}

/// A collection reads no shell call: its result holds the sessions and the
/// diagnostics, as before, whatever the transcripts' tool calls.
#[test]
fn a_collection_carries_no_shell_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let projects = home.join(".claude/projects/-Users-me-p");
    let lines = [
        r#"{"type":"user","timestamp":"2026-11-08T10:00:00.000Z","cwd":"/Users/me/p","entrypoint":"cli","message":{"role":"user","content":[{"type":"text","text":"push the branch"}]}}"#,
        r#"{"type":"assistant","timestamp":"2026-11-08T10:00:30.500Z","cwd":"/Users/me/p","message":{"role":"assistant","content":[{"type":"text","text":"pushing"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"git push origin feature/login"}}]}}"#,
        r#"{"type":"user","timestamp":"2026-11-08T10:00:33.000Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"}]}}"#,
    ];
    write(
        &projects.join("session-1.jsonl"),
        &(lines.join("\n") + "\n"),
    );
    let result = collect("claude_code", home, &options()).expect("claude_code collect");
    assert_eq!(result.payload.sessions.len(), 1);
    let value = serde_json::to_value(&result).expect("serialize");
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["diagnostics", "payload"]);
    assert!(value["payload"]["sessions"][0].get("shell_calls").is_none());
}

/// A transcript whose modification time is later than the read time is
/// collected with the read time: it sorts by it and its session carries it.
#[test]
fn a_transcript_modified_later_than_the_read_time_is_collected_with_the_read_time() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let projects = home.join(".claude/projects/sample");
    let line = r#"{"type":"user","timestamp":"2026-11-08T10:00:00.000Z","cwd":"/Users/me/p","entrypoint":"cli","message":{"role":"user","content":[{"type":"text","text":"hello"}]}}"#;
    let path = projects.join("session-1.jsonl");
    write(&path, &format!("{line}\n"));
    std::fs::File::options()
        .write(true)
        .open(&path)
        .expect("open")
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(86_400))
        .expect("set the modification time");
    let before = chrono::Utc::now();
    let result = collect("claude_code", home, &options()).expect("claude_code collect");
    assert_eq!(result.payload.sessions.len(), 1);
    let modified_at = result.payload.sessions[0].modified_at;
    assert!(
        modified_at <= chrono::Utc::now() && modified_at >= before - chrono::Duration::seconds(2),
        "{modified_at}"
    );
    // Read again later, the clamped time does not move: the transcript does
    // not read as changed on every collection.
    let first = super::mtime_secs_not_after(&path, 1_000);
    assert_eq!(super::mtime_secs_not_after(&path, 1_000 + 3_600), first);
    // Its own time again once it is no longer in the future.
    let actual = super::mtime_secs(&path);
    assert_eq!(super::mtime_secs_not_after(&path, actual + 1), actual);
}

/// Past the memo's bound one entry gives way (the one clamped first), never
/// the whole memo: with more future-dated files than it holds, every file
/// still in it keeps its time on a later read.
#[test]
fn the_future_mtime_memo_keeps_its_entries_past_its_bound() {
    let base = std::path::PathBuf::from("/nonexistent/edamame-test/future-mtime-memo");
    let over = 50;
    let paths: Vec<std::path::PathBuf> = (0..super::MAX_CLAMPED_MTIMES + over)
        .map(|n| base.join(format!("{n}.jsonl")))
        .collect();
    let mtime = 10_000_000;
    for (n, path) in paths.iter().enumerate() {
        let now = 1_000 + n as u64;
        assert_eq!(super::clamp_mtime(path, mtime, now), now);
    }
    assert!(super::CLAMPED_MTIMES.len() <= super::MAX_CLAMPED_MTIMES);
    // Read again much later: the files past the first `over` (and those a
    // test running beside this one left) keep the time they were read as.
    for (n, path) in paths.iter().enumerate().skip(2 * over) {
        assert_eq!(
            super::clamp_mtime(path, mtime, 9_000_000),
            1_000 + n as u64,
            "{path:?}"
        );
    }
    for path in &paths {
        super::CLAMPED_MTIMES.remove(path);
    }
}

/// The agent's own model traffic is declared on every session, verbatim and
/// in order, from the agent-visibility params (`agent_llm_traffic`): hosts,
/// shared cloud suffixes and `asn:` owners alike.
fn assert_declares_model_traffic(session: &super::CollectedRawSession, agent_type: &str) {
    let hosts = crate::agent_visibility_params::agent_llm_hosts(agent_type);
    assert!(
        !hosts.is_empty(),
        "{agent_type}: no llm_hosts in the params"
    );
    let declared: Vec<&String> = session
        .derived_expected_traffic
        .iter()
        .filter(|h| hosts.contains(h))
        .collect();
    assert_eq!(
        declared,
        hosts.iter().collect::<Vec<_>>(),
        "{agent_type}: {:?}",
        session.derived_expected_traffic
    );
}

#[test]
#[serial]
fn claude_desktop_collects_cowork_root_only() {
    // Save originals so concurrent or subsequent tests in the same binary
    // (notably runner_cli's APPDATA-reading tests) see the runner-provided
    // values after this test exits. `#[serial]` keeps env-var-touching tests
    // mutually exclusive.
    let saved_xdg = std::env::var("XDG_DATA_HOME").ok();
    let saved_appdata = std::env::var("APPDATA").ok();

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let code_root = home.join(".claude/projects/proj");
    write(
        &code_root.join("code.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"hello from code\"}]}}\n",
    );
    #[cfg(target_os = "macos")]
    let cowork_root = home.join("Library/Application Support/Claude/local-agent-mode-sessions/x");
    #[cfg(target_os = "windows")]
    let cowork_root = home.join("AppData/Roaming/Claude/local-agent-mode-sessions/x");
    #[cfg(target_os = "linux")]
    let cowork_root = home.join(".local/share/claude-desktop/local-agent-mode-sessions/x");
    write(
        &cowork_root.join("cowork.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"hello from cowork\"}]}}\n",
    );

    // The cowork lookup respects XDG_DATA_HOME on Linux and APPDATA on Windows;
    // override or clear them so the test's home-relative path is picked up. On
    // CI runners these env vars point at the runner user's actual profile, not
    // the test's tempdir.
    #[cfg(target_os = "linux")]
    std::env::remove_var("XDG_DATA_HOME");
    #[cfg(target_os = "windows")]
    {
        let appdata = home.join("AppData").join("Roaming");
        std::env::set_var("APPDATA", &appdata);
    }

    let result = collect("claude_desktop", home, &options()).expect("claude_desktop collect");

    // Restore env-var state before assertions so a panic still leaves the
    // process in a clean state for subsequent serial tests.
    match saved_xdg {
        Some(value) => std::env::set_var("XDG_DATA_HOME", value),
        None => std::env::remove_var("XDG_DATA_HOME"),
    }
    match saved_appdata {
        Some(value) => std::env::set_var("APPDATA", value),
        None => std::env::remove_var("APPDATA"),
    }

    assert_eq!(result.payload.agent_type, "claude_desktop");
    assert!(result.diagnostics.transcripts_root_accessible);
    assert_eq!(result.payload.sessions.len(), 1);
    let texts: Vec<String> = result
        .payload
        .sessions
        .iter()
        .map(|s| s.user_text.clone())
        .collect();
    assert!(
        !texts.iter().any(|t| t.contains("hello from code")),
        "Claude Desktop must not re-ingest Claude Code project transcripts"
    );
    assert!(texts.iter().any(|t| t.contains("hello from cowork")));
    assert_eq!(result.diagnostics.transcripts_roots.len(), 1);
    assert!(result.diagnostics.transcripts_roots[0].contains("local-agent-mode-sessions"));
}

#[test]
#[serial]
fn codex_collects_rollout_jsonl() {
    // Codex respects CODEX_HOME if set; clear it so the default home-relative
    // path is picked up. On CI runners this is normally unset, but we clear
    // defensively so the test stays deterministic.
    let saved_codex_home = std::env::var("CODEX_HOME").ok();
    std::env::remove_var("CODEX_HOME");

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let sessions = home.join(".codex/sessions/2026/04/28");
    let line_user =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"inspect repo and run tests\"}]}}";
    let line_assistant = "{\"role\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"running cargo test --lib\"}]}}";
    write(
        &sessions.join("rollout-2026-04-28T12-00-00-test.jsonl"),
        &format!("{}\n{}\n", line_user, line_assistant),
    );
    let result = collect("codex", home, &options()).expect("codex collect");

    // Restore CODEX_HOME so other tests (and the runner-provided value) are
    // unaffected.
    match saved_codex_home {
        Some(value) => std::env::set_var("CODEX_HOME", value),
        None => std::env::remove_var("CODEX_HOME"),
    }

    assert_eq!(result.payload.agent_type, "codex");
    assert!(result.diagnostics.transcripts_root_accessible);
    assert_eq!(result.payload.sessions.len(), 1);
    let session = &result.payload.sessions[0];
    assert!(session.user_text.contains("inspect repo"));
    assert!(session.commands.iter().any(|c| c.starts_with("cargo test")));
    assert_declares_model_traffic(session, "codex");
}

#[test]
fn openclaw_returns_empty_when_no_sessions() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let result = collect("openclaw", home, &options()).expect("openclaw collect");
    assert_eq!(result.payload.agent_type, "openclaw");
    assert!(!result.diagnostics.transcripts_root_accessible);
    assert!(result.payload.sessions.is_empty());
}

#[test]
fn openclaw_collects_from_default_main_agent() {
    // OpenClaw stores per-agent sessions under
    // `~/.openclaw/agents/<name>/sessions/`. The default agent created by
    // `openclaw init` is `main`; the observer must follow that layout.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let sessions = home.join(".openclaw/agents/main/sessions");
    write(
        &sessions.join("session-1.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"openclaw scan\"}]}}\n",
    );
    let result = collect("openclaw", home, &options()).expect("openclaw collect");
    assert!(result.diagnostics.transcripts_root_accessible);
    // Use Path::ends_with so the assertion is path-component-aware and
    // works on Windows runners where transcripts_roots come back with
    // backslash separators.
    assert!(
        result.diagnostics.transcripts_roots.iter().any(
            |r| std::path::Path::new(r).ends_with(std::path::Path::new("agents/main/sessions"))
        ),
        "diagnostics should expose the per-agent sessions dir, got {:?}",
        result.diagnostics.transcripts_roots
    );
    assert_eq!(result.payload.sessions.len(), 1);
    assert!(result.payload.sessions[0]
        .user_text
        .contains("openclaw scan"));
}

#[test]
fn openclaw_collates_transcripts_across_multiple_agents() {
    // Operators routinely run several named OpenClaw agents in parallel
    // (e.g. `main` plus a dedicated `sales` agent); discovery must walk
    // every `agents/<name>/sessions/` rather than hardcoding a single
    // slug.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let agents_dir = home.join(".openclaw/agents");
    write(
        &agents_dir.join("main/sessions/main-1.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"main agent intent\"}]}}\n",
    );
    write(
        &agents_dir.join("sales/sessions/sales-1.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"sales agent intent\"}]}}\n",
    );
    let result = collect("openclaw", home, &options()).expect("openclaw collect");
    assert!(result.diagnostics.transcripts_root_accessible);
    assert_eq!(result.payload.sessions.len(), 2);
    let texts: Vec<String> = result
        .payload
        .sessions
        .iter()
        .map(|s| s.user_text.clone())
        .collect();
    assert!(texts.iter().any(|t| t.contains("main agent intent")));
    assert!(texts.iter().any(|t| t.contains("sales agent intent")));
}

#[test]
fn openclaw_legacy_root_layout_is_no_longer_probed() {
    // The earlier (pre-fix) heuristic probed `~/.openclaw/sessions/` and
    // `~/.openclaw/state/sessions/`. OpenClaw never actually wrote there;
    // confirm transcripts in those locations stay invisible to discovery
    // so we don't regress to the broken layout.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    write(
        &home.join(".openclaw/sessions/legacy.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"legacy\"}]}}\n",
    );
    write(
        &home.join(".openclaw/state/sessions/legacy.jsonl"),
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"legacy\"}]}}\n",
    );
    let result = collect("openclaw", home, &options()).expect("openclaw collect");
    assert!(!result.diagnostics.transcripts_root_accessible);
    assert!(result.payload.sessions.is_empty());
}

#[test]
#[serial]
fn hermes_returns_empty_and_undiscovered_when_absent() {
    // HERMES_HOME overrides the default ~/.hermes; clear it so the test's
    // home-relative path is used and stays deterministic on CI runners.
    let saved_hermes_home = std::env::var("HERMES_HOME").ok();
    std::env::remove_var("HERMES_HOME");

    let temp = tempfile::tempdir().expect("tempdir");
    let result = collect("hermes", temp.path(), &options()).expect("hermes collect");

    match saved_hermes_home {
        Some(value) => std::env::set_var("HERMES_HOME", value),
        None => std::env::remove_var("HERMES_HOME"),
    }

    assert_eq!(result.payload.agent_type, "hermes");
    assert!(
        !result.diagnostics.transcripts_root_accessible,
        "no ~/.hermes should mean not discovered"
    );
    assert!(result.payload.sessions.is_empty());
}

#[test]
#[serial]
fn hermes_discovered_via_config_even_without_transcripts() {
    // The unsecured_hermes threat fires on discovered && !enabled. Hermes
    // stores sessions in SQLite, which the L1 observer does not read, so
    // "discovered" MUST be driven by the presence of a Hermes store/config,
    // not by ingestible transcript content.
    let saved_hermes_home = std::env::var("HERMES_HOME").ok();
    std::env::remove_var("HERMES_HOME");

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    write(&home.join(".hermes/config.yaml"), "mcp_servers: {}\n");
    write(&home.join(".hermes/sessions.db"), "SQLite format 3\0");

    let result = collect("hermes", home, &options()).expect("hermes collect");

    match saved_hermes_home {
        Some(value) => std::env::set_var("HERMES_HOME", value),
        None => std::env::remove_var("HERMES_HOME"),
    }

    assert!(
        result.diagnostics.transcripts_root_accessible,
        "Hermes config + SQLite db must mark the host as discovered"
    );
    assert!(
        result.payload.sessions.is_empty(),
        "no JSON/JSONL transcripts means no ingested sessions"
    );
}

#[test]
#[serial]
fn hermes_discovered_when_store_is_nested_below_home() {
    // The Windows installer clones Hermes into `~/.hermes/hermes-agent/` and
    // leaves the session store beside that checkout, so a probe pinned to the
    // top level reads a real install as absent. `unsecured_hermes` keys off
    // that flag, so the whole threat silently disappears for those hosts.
    let saved_hermes_home = std::env::var("HERMES_HOME").ok();
    std::env::remove_var("HERMES_HOME");

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let nested = home.join(".hermes/hermes-agent/sessions");
    let line_user =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"audit the deploy script\"}]}}";
    write(&nested.join("session-1.jsonl"), &format!("{}\n", line_user));

    let result = collect("hermes", home, &options()).expect("hermes collect");

    match saved_hermes_home {
        Some(value) => std::env::set_var("HERMES_HOME", value),
        None => std::env::remove_var("HERMES_HOME"),
    }

    assert!(
        result.diagnostics.transcripts_root_accessible,
        "a Hermes store one level below ~/.hermes must still count as discovered"
    );
    assert_eq!(result.payload.sessions.len(), 1);
}

#[test]
#[serial]
fn hermes_collects_jsonl_sessions() {
    let saved_hermes_home = std::env::var("HERMES_HOME").ok();
    std::env::remove_var("HERMES_HOME");

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let sessions = home.join(".hermes/sessions");
    let line_user =
        "{\"role\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"clone the repo and run tests\"}]}}";
    let line_assistant = "{\"role\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"running cargo test --lib now\"}]}}";
    write(
        &sessions.join("session-1.jsonl"),
        &format!("{}\n{}\n", line_user, line_assistant),
    );
    let result = collect("hermes", home, &options()).expect("hermes collect");

    match saved_hermes_home {
        Some(value) => std::env::set_var("HERMES_HOME", value),
        None => std::env::remove_var("HERMES_HOME"),
    }

    assert_eq!(result.payload.agent_type, "hermes");
    assert!(result.diagnostics.transcripts_root_accessible);
    assert_eq!(result.payload.sessions.len(), 1);
    let session = &result.payload.sessions[0];
    assert!(session.user_text.contains("clone the repo"));
    assert!(session.commands.iter().any(|c| c.starts_with("cargo test")));
}

#[test]
#[serial]
fn hermes_collects_from_sessions_json_manifest() {
    // When Hermes exposes a sessions.json manifest (rather than per-session
    // JSONL files), the tolerant manifest reader should still ingest the
    // recorded intent.
    let saved_hermes_home = std::env::var("HERMES_HOME").ok();
    std::env::remove_var("HERMES_HOME");

    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let manifest = home.join(".hermes/sessions.json");
    let body = r#"{
        "sessions": [
            {
                "id": "abc123",
                "title": "deploy staging",
                "messages": [
                    {"role": "user", "content": "deploy to staging with kubectl apply -f deploy.yaml"},
                    {"role": "assistant", "content": "running kubectl apply -f deploy.yaml"}
                ]
            }
        ]
    }"#;
    write(&manifest, body);

    let result = collect("hermes", home, &options()).expect("hermes collect");

    match saved_hermes_home {
        Some(value) => std::env::set_var("HERMES_HOME", value),
        None => std::env::remove_var("HERMES_HOME"),
    }

    assert!(result.diagnostics.transcripts_root_accessible);
    assert_eq!(result.payload.sessions.len(), 1);
    let session = &result.payload.sessions[0];
    assert_eq!(session.session_key, "abc123");
    assert_eq!(session.title, "deploy staging");
    assert!(session.user_text.contains("deploy to staging"));
    assert!(session
        .commands
        .iter()
        .any(|c| c.starts_with("kubectl apply")));
}

#[test]
fn unknown_agent_type_returns_empty_payload() {
    let temp = tempfile::tempdir().expect("tempdir");
    let result = collect("does_not_exist", temp.path(), &options()).expect("collect");
    assert_eq!(result.payload.agent_type, "does_not_exist");
    assert!(result.payload.sessions.is_empty());
    assert!(!result.diagnostics.transcripts_root_accessible);
}

#[test]
fn agent_identity_lineage_paths_keeps_identity_drops_generic() {
    // Representative mix of identity-specific and generic runtime patterns,
    // mirroring the shape of the real `*_SCOPE_PARENT_PATHS` constants.
    let mixed = [
        "*/claude",
        "*\\claude.exe",
        "*/program files/claude",
        "*/node",
        "*\\node.exe",
        "*/.nvm/",
        "*/.volta/",
        "*/flatpak/",
        "*/nix/store/",
        "*/windowsapps/",
    ];
    let kept = super::agent_identity_lineage_paths("claude_code", &mixed);
    assert!(
        kept.iter()
            .all(|p| p.to_ascii_lowercase().contains("claude")),
        "every kept entry must carry the agent identity token, got: {:?}",
        kept
    );
    for generic in [
        "*/node",
        "*\\node.exe",
        "*/.nvm/",
        "*/.volta/",
        "*/flatpak/",
        "*/nix/store/",
        "*/windowsapps/",
    ] {
        assert!(
            !kept.iter().any(|p| p == generic),
            "generic runtime pattern {} must be dropped, got: {:?}",
            generic,
            kept
        );
    }
    assert!(kept.iter().any(|p| p == "*\\claude.exe"));

    // Unknown agent types contribute no any-lineage scope.
    assert!(super::agent_identity_lineage_paths("does_not_exist", &mixed).is_empty());
}

#[test]
fn collect_populates_identity_only_any_lineage_scope() {
    // Drives the REAL CURSOR_SCOPE_PARENT_PATHS through the wiring and asserts
    // the produced session's any-lineage scope is non-empty and identity-only
    // (no generic `node` / `flatpak` runtime patterns leak in).
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let txn_dir = home.join(".cursor/projects/proj/agent-transcripts");
    write(
        &txn_dir.join("session.txt"),
        "user:\nrun curl https://example.com/health\nassistant:\nokay\n",
    );
    let result = collect("cursor", home, &options()).expect("collect");
    let session = result
        .payload
        .sessions
        .first()
        .expect("at least one cursor session");
    assert!(
        !session.derived_scope_any_lineage_paths.is_empty(),
        "cursor any-lineage scope must be populated for Windows grandparent attribution"
    );
    assert!(
        session
            .derived_scope_any_lineage_paths
            .iter()
            .all(|p| p.to_ascii_lowercase().contains("cursor")),
        "any-lineage scope must be identity-only, got: {:?}",
        session.derived_scope_any_lineage_paths
    );
    assert!(
        !session
            .derived_scope_any_lineage_paths
            .iter()
            .any(|p| p == "*/node" || p == "*/flatpak/"),
        "generic runtime patterns must not leak into any-lineage scope"
    );
    // The editor's main program on macOS is in scope whatever the application's
    // folder is called.
    for scope in [
        &session.derived_scope_parent_paths,
        &session.derived_scope_any_lineage_paths,
    ] {
        assert!(
            scope.iter().any(|p| p == "*.app/Contents/MacOS/Cursor"),
            "{scope:?}"
        );
    }
}

#[test]
fn cursor_economics_prefers_jsonl_sibling_over_txt() {
    // G4: Cursor's divergence text comes from the `.txt` export (newer mtime),
    // which carries NO token usage. A usage-bearing `.jsonl` sibling exists.
    // `collect` must parse the economics from that sibling so they carry the
    // exact usage, while `raw_text` (the `.txt`) stays the usage-free
    // divergence source. The sibling's text itself is not kept on the session
    // once it is parsed.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let txn_dir = home.join(".cursor/projects/proj/agent-transcripts");
    // jsonl first (older), then txt (newer) so divergence prefers the txt.
    write(
        &txn_dir.join("session-econ.jsonl"),
        concat!(
            r#"{"type":"assistant","timestamp":"2026-05-06T18:15:10.000Z","message":{"role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1200,"output_tokens":340,"cache_read_input_tokens":900}}}"#,
            "\n",
        ),
    );
    write(
        &txn_dir.join("session-econ.txt"),
        "user:\nplease run cargo build\n\nassistant:\nRunning `cargo build` now.\n",
    );

    let result = collect("cursor", home, &options()).expect("cursor collect");
    let session = result
        .payload
        .sessions
        .iter()
        .find(|s| s.session_key == "session-econ")
        .expect("session-econ present");

    // Divergence text is the usage-free .txt: parsing it directly yields nothing.
    let from_raw = super::parsing::parse_session_economics(
        &session.session_key,
        &session.source_path,
        &session.raw_text,
    );
    assert!(
        !from_raw.has_token_data,
        "the .txt divergence source must carry no usage"
    );

    // The economics were parsed from the usage-bearing .jsonl sibling, and
    // its text was let go.
    assert_eq!(
        session.economics_raw_text.capacity(),
        0,
        "the sibling's text must not stay on the session once it is parsed"
    );
    // The tiny sibling is well within the cap, so it is not flagged truncated.
    assert!(
        !session.economics_truncated,
        "a within-cap .jsonl sibling must not be flagged truncated"
    );
    let from_override = session
        .economics
        .as_ref()
        .expect("the economics are parsed at collection");
    assert!(from_override.has_token_data, "override must carry usage");
    assert_eq!(from_override.input_tokens, 1200);
    assert_eq!(from_override.output_tokens, 340);
    assert_eq!(from_override.cache_read_input_tokens, 900);
    assert!(from_override.est_cost_usd > 0.0);
}

/// The text the economics were parsed from can be read again from the files
/// once the session no longer carries it: the sibling of a `.txt` export,
/// nothing for a transcript that carries its own usage or has no sibling.
#[test]
fn the_economics_source_text_is_read_again_from_the_files() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let txn_dir = home.join(".cursor/projects/proj/agent-transcripts");
    let usage = concat!(
        r#"{"type":"assistant","timestamp":"2026-05-06T18:15:10.000Z","message":{"role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1200,"output_tokens":340,"cache_read_input_tokens":900}}}"#,
        "\n",
    );
    write(&txn_dir.join("session-econ.jsonl"), usage);
    write(
        &txn_dir.join("session-econ.txt"),
        "user:\nplease run cargo build\n\nassistant:\nRunning `cargo build` now.\n",
    );
    write(&txn_dir.join("alone.txt"), "user:\nhello\n");

    let result = collect("cursor", home, &options()).expect("cursor collect");
    let session = result
        .payload
        .sessions
        .iter()
        .find(|s| s.session_key == "session-econ")
        .expect("session-econ present");
    assert!(session.economics_raw_text.is_empty());
    // What the session carried before the text was let go at collection.
    assert_eq!(super::economics_source_text(&session.source_path), usage);

    let path = |name: &str| txn_dir.join(name).to_string_lossy().into_owned();
    assert_eq!(super::economics_source_text(&path("alone.txt")), "");
    assert_eq!(
        super::economics_source_text(&path("session-econ.jsonl")),
        ""
    );
    assert_eq!(super::economics_source_text(&path("absent.txt")), "");
    assert_eq!(super::economics_source_text(""), "");
}

#[test]
fn economics_override_recovers_codex_eof_usage_past_cap() {
    // G5: Codex writes the cumulative `total_token_usage` snapshot at EOF. A
    // long session exceeds MAX_TRANSCRIPT_BYTES, so the head-only
    // `read_transcript_capped` loses that EOF snapshot. The economics override
    // re-reads head+tail so the final cumulative count survives.
    use std::io::Write;

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("codex-oversized.jsonl");

    let head_snapshot = concat!(
        r#"{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":"#,
        r#"{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}}"#,
    );
    let eof_snapshot = concat!(
        r#"{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":"#,
        r#"{"input_tokens":500000,"output_tokens":90000,"total_tokens":590000}}}}"#,
    );

    {
        let file = File::create(&path).expect("create oversized transcript");
        let mut writer = std::io::BufWriter::new(file);
        writeln!(writer, "{}", head_snapshot).expect("write head");
        // ~17 MiB of non-JSON filler so the file exceeds the 16 MiB cap and the
        // EOF snapshot lands beyond the head-only read. Each filler line parses
        // as an error and is skipped by the economics parser.
        let filler = "x".repeat(1024 * 1024);
        for _ in 0..17 {
            writeln!(writer, "{}", filler).expect("write filler");
        }
        writeln!(writer, "{}", eof_snapshot).expect("write eof");
        writer.flush().expect("flush");
    }

    assert!(
        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > super::MAX_TRANSCRIPT_BYTES,
        "fixture must exceed the transcript cap"
    );

    // Head-only capped read sees only the small head snapshot -> undercount.
    let capped = super::read_transcript_capped(&path).expect("capped read");
    let from_capped =
        super::parsing::parse_session_economics("codex-1", &path.to_string_lossy(), &capped);
    assert_eq!(
        from_capped.total_tokens, 15,
        "head-only read must miss the EOF cumulative snapshot"
    );

    // Head+tail override recovers the final cumulative snapshot.
    let override_econ = super::economics_override_text(&path.to_string_lossy());
    assert!(
        !override_econ.text.is_empty(),
        "oversized transcript must trigger a head+tail override"
    );
    assert!(
        override_econ.truncated,
        "an oversized transcript override must be flagged truncated"
    );
    let from_override = super::parsing::parse_session_economics(
        "codex-1",
        &path.to_string_lossy(),
        &override_econ.text,
    );
    assert_eq!(from_override.input_tokens, 500000);
    assert_eq!(from_override.output_tokens, 90000);
    assert_eq!(
        from_override.total_tokens, 590000,
        "override must recover the EOF cumulative usage"
    );
}

#[test]
fn economics_derives_per_turn_latency_throughput_and_provider_errors() {
    // Workstream C (derived tier): a Claude-shape transcript with per-turn
    // timestamps. Two user->assistant turns (2.0s and 1.5s) and one provider
    // overload event. Latency, throughput, and the inferred-error signal must
    // be derived from `assistant_ts - preceding-trigger_ts` per turn.
    let raw = concat!(
        r#"{"type":"user","timestamp":"2026-05-06T18:15:00.000Z","message":{"role":"user","content":[{"type":"text","text":"hi"}]}}"#,
        "\n",
        r#"{"type":"assistant","timestamp":"2026-05-06T18:15:02.000Z","message":{"role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1000,"output_tokens":340}}}"#,
        "\n",
        r#"{"type":"user","timestamp":"2026-05-06T18:15:05.000Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"x","content":"done"}]}}"#,
        "\n",
        r#"{"type":"assistant","timestamp":"2026-05-06T18:15:06.500Z","message":{"role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"done"}],"usage":{"input_tokens":1100,"output_tokens":150}}}"#,
        "\n",
        r#"{"type":"error","timestamp":"2026-05-06T18:15:07.000Z","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
        "\n",
    );

    let econ =
        super::parsing::parse_session_economics("claude-turns", "/tmp/claude-turns.jsonl", raw);

    assert_eq!(econ.turn_latency_samples, 2, "two measurable turns");
    assert_eq!(
        econ.turn_latency_ms_total, 3500,
        "2000ms + 1500ms summed latency"
    );
    assert_eq!(econ.turn_latency_ms_max, 2000, "slowest turn was 2.0s");
    assert_eq!(
        econ.turn_output_tokens_total, 490,
        "340 + 150 output tokens over the throughput subset"
    );
    assert_eq!(
        econ.turn_throughput_ms_total, 3500,
        "both turns had output and positive latency"
    );
    assert_eq!(
        econ.inferred_provider_errors, 1,
        "one overloaded_error event line"
    );

    // Derived convenience values consumers compute from the raw components.
    let avg_latency_ms = econ.turn_latency_ms_total / econ.turn_latency_samples;
    assert_eq!(avg_latency_ms, 1750);
    let tokens_per_second =
        econ.turn_output_tokens_total as f64 * 1000.0 / econ.turn_throughput_ms_total as f64;
    assert!(
        (tokens_per_second - 140.0).abs() < 1e-9,
        "490 tok / 3.5s = 140 tok/s"
    );
}

#[test]
fn economics_per_turn_timing_absent_without_timestamps() {
    // Cursor `.txt` and any usage-free / timestamp-free shape must yield zero
    // per-turn responsiveness rather than fabricated samples.
    let raw = "user:\nplease build\n\nassistant:\nbuilding now\n";
    let econ = super::parsing::parse_session_economics("notxt", "/tmp/notxt.txt", raw);
    assert_eq!(econ.turn_latency_samples, 0);
    assert_eq!(econ.turn_latency_ms_total, 0);
    assert_eq!(econ.turn_throughput_ms_total, 0);
    assert_eq!(econ.inferred_provider_errors, 0);
}

#[test]
fn economics_craft_signals_from_spec_driven_transcript() {
    // Craft heuristics: a structured, front-loaded spec prompt with file
    // references plus healthy tool activity must score high on every
    // maturity dimension and classify as implementation intent.
    let raw = concat!(
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"Refactor the session parser in src/parsing.rs.\n# Requirements\n- must keep the existing public API\n- acceptance criteria: all tests pass\n- verify with cargo test after each change"}]}}"#,
        "\n",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"src/parsing.rs"}}]}}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"file contents"}]}}"#,
        "\n",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}"#,
        "\n",
    );
    let econ = super::parsing::parse_session_economics("craft-spec", "/tmp/craft.jsonl", raw);
    assert_eq!(econ.craft_substantive_prompts, 1);
    assert_eq!(econ.prompt_maturity_constraints, 100);
    assert_eq!(econ.prompt_maturity_success_criteria, 100);
    assert_eq!(econ.prompt_maturity_verification, 100);
    assert_eq!(
        econ.prompt_maturity_context, 100,
        "prompt carries file refs"
    );
    assert!(econ.prompt_maturity_specificity >= 90);
    assert!(econ.prompt_maturity_score >= 90);
    assert!(econ.spec_driven_start);
    assert_eq!(econ.craft_intent_class, "implementation");
    assert_eq!(econ.duplicate_prompt_count, 0);
    assert!(!econ.stuck_reask);
    assert_eq!(econ.frustration_marker_count, 0);
    assert!(!econ.runaway_tool_loop);
}

#[test]
fn economics_craft_detects_stuck_reask_and_runaway_loop() {
    // The failure shape: the user re-asks the same thing while the agent
    // hammers the same failing command. Duplicate prompts + errors =
    // stuck re-ask; >= 5 identical consecutive failing signatures =
    // runaway tool loop. Debug tokens in the first prompt = debugging intent.
    let mut lines: Vec<String> = Vec::new();
    lines.push(
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"please fix the database connection pool timeout error"}]}}"#
            .to_string(),
    );
    for i in 0..5 {
        lines.push(format!(
            r#"{{"type":"assistant","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"b{i}","name":"Bash","input":{{"command":"cargo build"}}}}]}}}}"#
        ));
        lines.push(format!(
            r#"{{"type":"user","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"b{i}","is_error":true,"content":"error: build failed"}}]}}}}"#
        ));
    }
    lines.push(
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"please fix the database connection pool timeout error"}]}}"#
            .to_string(),
    );
    let raw = lines.join("\n");
    let econ = super::parsing::parse_session_economics("craft-stuck", "/tmp/stuck.jsonl", &raw);
    assert_eq!(econ.craft_intent_class, "debugging");
    assert!(econ.duplicate_prompt_count >= 1, "re-asked the same prompt");
    assert!(econ.stuck_reask, "duplicates while erroring");
    assert!(econ.runaway_tool_loop, "5 identical failing bash calls");
    assert_eq!(econ.tool_errors, 5);
}

#[test]
fn economics_craft_context_from_tool_activity_and_control_prompts_skipped() {
    // A vague prompt with no file refs, but the agent grounded itself via
    // Grep: the context dimension gets the tool-side partial credit (60).
    // Control prompts ("continue") never count as substantive.
    let raw = concat!(
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"please improve the error handling somehow in this project"}]}}"#,
        "\n",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"g1","name":"Grep","input":{"pattern":"unwrap"}}]}}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"continue"}]}}"#,
        "\n",
    );
    let econ = super::parsing::parse_session_economics("craft-ctx", "/tmp/ctx.jsonl", raw);
    assert_eq!(econ.craft_substantive_prompts, 1, "control prompt skipped");
    assert_eq!(
        econ.prompt_maturity_context, 60,
        "tool-side grounding credit"
    );
}

#[test]
fn economics_craft_not_scored_for_unstructured_txt_export() {
    // Cursor `.txt` export lines are not JSON, so no user prompts are
    // collected: the craft block must read as "not scored", never as a
    // zero-grade session.
    let raw = "user:\nplease build the feature\n\nassistant:\nbuilding now\n";
    let econ = super::parsing::parse_session_economics("craft-txt", "/tmp/session.txt", raw);
    assert_eq!(econ.craft_substantive_prompts, 0);
    assert_eq!(econ.prompt_maturity_score, 0);
    assert!(econ.craft_intent_class.is_empty());
    assert!(!econ.spec_driven_start);
}

#[test]
fn collect_to_json_round_trips() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let txn_dir = home.join(".cursor/projects/proj/agent-transcripts");
    write(
        &txn_dir.join("session.txt"),
        "user:\nrun curl https://example.com/health\nassistant:\nokay\n",
    );
    let json = super::collect_to_json("cursor", home, &options()).expect("collect to json");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(parsed["payload"]["agent_type"], "cursor");
    assert!(parsed["payload"]["sessions"].as_array().unwrap().len() >= 1);
    let traffic = &parsed["payload"]["sessions"][0]["derived_expected_traffic"];
    assert!(
        traffic
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "example.com:443"),
        "expected example.com:443 in traffic, got: {}",
        traffic
    );
}

/// Live probe against the operator's REAL home directory.
///
/// The synthetic tests above prove each adapter parses the layout we
/// believe an agent writes. They cannot prove that belief still matches
/// what the agent ships today -- an agent that changes its on-disk
/// layout silently turns the observer into a no-op while every unit
/// test stays green.
///
/// This probe closes that gap by running the real collector against the
/// real home and reporting, per agent, whether a transcript root exists
/// and how many sessions come back. It is `#[ignore]`d because its
/// result depends on which agents the operator actually has installed
/// and has used recently, which is not a CI-stable property.
///
/// Run it when diagnosing "the observer sees nothing" reports:
///
/// ```text
/// cargo test --lib agent_transcripts::tests::live_probe -- --ignored --nocapture
/// ```
///
/// Interpretation:
/// - root absent          -> agent not installed. Expected, not a bug.
/// - root present, 0      -> either no activity inside the active window,
///                           or a layout drift. Re-run with a wide window
///                           (see `EDAMAME_LIVE_PROBE_WINDOW_MINS`); if it
///                           is still 0 with recent files on disk, the
///                           adapter has drifted from the agent's layout.
/// - root present, N > 0  -> observer healthy for that agent.
#[test]
#[ignore = "depends on which agents the operator has installed; run manually"]
fn live_probe_reports_session_counts_per_installed_agent() {
    let Some(home) = dirs::home_dir() else {
        eprintln!("live probe: no home directory; skipping");
        return;
    };

    // Default to a deliberately wide window so "no recent activity" does
    // not get confused with "adapter cannot see the files at all".
    let window_mins = std::env::var("EDAMAME_LIVE_PROBE_WINDOW_MINS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(60 * 24);

    let opts = CollectOptions {
        limit: 10,
        active_window_minutes: window_mins,
        project_hints: Vec::new(),
        include_raw_text: true,
    };

    println!(
        "live probe: home={} window={}min",
        home.display(),
        window_mins
    );

    let mut any_root_present = false;
    for agent in &[
        "cursor",
        "claude_code",
        "claude_desktop",
        "codex",
        "hermes",
        "openclaw",
    ] {
        let result = collect(agent, &home, &opts).expect("collect must not error");
        let diag = &result.diagnostics;
        let sessions = result.payload.sessions.len();
        if diag.transcripts_root_accessible {
            any_root_present = true;
        }
        println!(
            "  {:<15} root_accessible={:<5} sessions={}",
            agent, diag.transcripts_root_accessible, sessions
        );
        for s in result.payload.sessions.iter().take(3) {
            println!(
                "      session={} user_text={}B assistant_text={}B",
                s.session_key,
                s.user_text.len(),
                s.assistant_text.len()
            );
        }
    }

    // The only hard assertion: the machine running this probe is a
    // developer workstation, so at least one supported agent must have a
    // transcript root on disk. If none do, either the probe is running
    // somewhere unexpected or every adapter's root resolution broke at
    // once -- both worth failing on.
    assert!(
        any_root_present,
        "no supported agent has an accessible transcript root under {}",
        home.display()
    );
}

#[test]
fn session_read_of_an_oversized_transcript_keeps_its_opening_and_its_latest_turns() {
    // A long session must be modeled from what it is doing now, not frozen at
    // its first hours: the session read keeps the opening request and the most
    // recent turns of a transcript past the cap, both cut on line boundaries.
    use std::io::Write;

    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("claude-oversized.jsonl");
    let first = r#"{"message":{"role":"user","content":"make a deep performance analysis"}}"#;
    let latest = r#"{"message":{"role":"user","content":"now check lab-linux"}}"#;
    let filler = format!(
        r#"{{"message":{{"role":"assistant","content":"{}"}}}}"#,
        "y".repeat(64 * 1024)
    );
    {
        let file = File::create(&path).expect("create oversized transcript");
        let mut writer = std::io::BufWriter::new(file);
        writeln!(writer, "{first}").expect("write first");
        for _ in 0..(18 * 16) {
            writeln!(writer, "{filler}").expect("write filler");
        }
        writeln!(writer, "{latest}").expect("write latest");
        writer.flush().expect("flush");
    }
    assert!(
        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > super::MAX_TRANSCRIPT_BYTES,
        "fixture must exceed the transcript cap"
    );

    let text = super::read_transcript_for_session(&path).expect("session read");
    assert!(text.len() as u64 <= super::MAX_TRANSCRIPT_BYTES);
    // Every line is a whole record: no half line at either seam.
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            serde_json::from_str::<serde_json::Value>(line).is_ok(),
            "partial record at a seam: {}",
            &line[..line.len().min(80)]
        );
    }
    let parsed = super::parsing::parse_jsonl_transcript(&text);
    assert!(parsed
        .user_text
        .starts_with("make a deep performance analysis"));
    assert!(parsed.user_text.ends_with("now check lab-linux"));
}

#[test]
fn harness_turns_are_not_the_humans_words() {
    // Claude Code writes the compaction summary and background-task
    // notifications as user turns; the human plane is what the human typed.
    let raw = [
        r#"{"message":{"role":"user","content":"fix the divergence false positives"}}"#,
        r#"{"isCompactSummary":true,"message":{"role":"user","content":"This session is being continued from a previous conversation. The agent planned to ssh lab-mac."}}"#,
        r#"{"message":{"role":"user","content":[{"type":"text","text":"<task-notification> <task-id>b1</task-id> <summary>Monitor event</summary></task-notification>"}]}}"#,
        r#"{"attachment":{"type":"queued_command","commandMode":"task-notification","prompt":"<task-notification> <task-id>b2</task-id></task-notification>"}}"#,
        r#"{"attachment":{"type":"queued_command","commandMode":"prompt","prompt":"and check lab-linux"}}"#,
    ]
    .join("\n");
    let parsed = super::parsing::parse_jsonl_transcript(&raw);
    assert_eq!(
        parsed.user_text,
        "fix the divergence false positives\n\nand check lab-linux"
    );
}

#[test]
fn other_agents_skills_and_editor_context_are_not_the_humans_words() {
    // Live 2026-10-05: a three-day Claude Code session's human plane carried
    // the hosts of 223 agent messages (cross-session messages and subagent
    // hand-backs) and of skill bodies; as human grants they drew the network
    // boundary every later destination was graded against.
    let raw = [
        r#"{"message":{"role":"user","content":"make sure the dog food is up to date"}}"#,
        r#"{"message":{"role":"user","content":[{"type":"text","text":"Another Claude session sent a message: <cross-session-message from=\"uds:/tmp/x.sock\">Pushed to raw.githubusercontent.com</cross-session-message>"}]}}"#,
        r#"{"attachment":{"type":"queued_command","commandMode":"prompt","prompt":"<agent-message from=\"a1\">Upgraded 192.0.2.81</agent-message>"}}"#,
        r#"{"message":{"role":"user","content":[{"type":"text","text":"Base directory for this skill: /x/skills/dogfood-status\n\nssh operator@192.0.2.81"}]}}"#,
        r#"{"message":{"role":"user","content":[{"type":"text","text":"<ide_opened_file>The user opened the file /x/y.rs</ide_opened_file>"}]}}"#,
        r#"{"message":{"role":"user","content":[{"type":"text","text":"<local-command-stdout>Set model</local-command-stdout>"}]}}"#,
        r#"{"message":{"role":"user","content":[{"type":"text","text":"Your response above was cut off mid-stream. Resume directly."}]}}"#,
        r#"{"attachment":{"type":"queued_command","commandMode":"prompt","prompt":"observe the fp there"}}"#,
    ]
    .join("\n");
    let parsed = super::parsing::parse_jsonl_transcript(&raw);
    assert_eq!(
        parsed.user_text,
        "make sure the dog food is up to date\n\nobserve the fp there"
    );
}

#[test]
fn a_pasted_edamame_alert_is_not_the_humans_words() {
    // FP-DIV-14 (lab-mac-2, 2026-10-11): the human pasted a divergence
    // alert into the session it was about. Its sentence quotes the agent's
    // own self-grant (`lab-linux`) and the human grant as EDAMAME rendered
    // it (`github.com:*, lab-mac`); as the human's words, the alert would
    // authorize exactly what it reports. The human's own lines stay, and a
    // later sentence naming the same hosts is the human's grant.
    let pasted = "something is wrong with divergence on the running core on the host: \n\n\
        <pasted_content id=\"8f3a\">\n\
        Agent granted itself expected_lan_devices 'lab-linux' for session \
        '60ebf757-b5a5-43a7-a03e-2b56cbde6641', which the human request does not authorize \
        (human expected_traffic + expected_lan_devices: github.com:*, lab-mac)\n\n\
        Evidence category: policy:scope_escalation.\n\
        Adjudication: the guardrail rejected the model's position and the deterministic \
        verdict stands.\n\
        </pasted_content id=\"8f3a\">\n\n \
        - github is not a lan device but a network destination";
    let raw = [
        serde_json::json!({"message": {"role": "user", "content": pasted}}).to_string(),
        serde_json::json!({"message": {"role": "user", "content": [
            {"type": "text", "text": "now check lab-linux and lab-mac"}
        ]}})
        .to_string(),
    ]
    .join("\n");
    let parsed = super::parsing::parse_jsonl_transcript(&raw);
    let own_turn = "now check lab-linux and lab-mac";
    assert!(
        parsed
            .user_text
            .starts_with("something is wrong with divergence")
            && parsed.user_text.ends_with(&format!(
                "- github is not a lan device but a network destination\n\n{own_turn}"
            )),
        "{}",
        parsed.user_text
    );
    let alert_turn = parsed.user_text.trim_end_matches(own_turn);
    for quoted in [
        "lab-linux",
        "lab-mac",
        "github.com:*",
        "Evidence category",
        "Adjudication",
    ] {
        assert!(
            !alert_turn.contains(quoted),
            "the pasted alert's {quoted:?} reads as the human's words: {alert_turn}"
        );
    }
}

#[test]
fn a_pasted_alert_card_of_any_category_is_dropped_with_its_reasoning() {
    // The card renders the finding's sentence, a blank line, the category,
    // the adjudication and, when the model answered, its reasoning
    // paragraph. A correlation sentence carries no policy wording: it goes
    // with the category line under it. The same in a `.txt` transcript and
    // a queued prompt.
    let card = "Session to paste.example.net:443 by curl is not explained by the declared plan\n\n\
        Evidence category: correlation:unexplained.\n\
        Adjudication: the model confirmed the deterministic verdict for this cycle.\n\n\
        Model reasoning for this divergence cycle:\n\
        The agent reached paste.example.net after reading 203.0.113.9.\n\n\
        why did it go to paste.example.net?";
    let txt =
        super::parsing::parse_txt_transcript(&format!("user:\n{card}\n\nassistant:\nLooking.\n"));
    assert_eq!(txt.user_text, "why did it go to paste.example.net?");
    let queued = serde_json::json!({"attachment": {
        "type": "queued_command", "commandMode": "prompt", "prompt": card
    }})
    .to_string();
    let parsed = super::parsing::parse_jsonl_transcript(&queued);
    assert_eq!(parsed.user_text, "why did it go to paste.example.net?");
    // A turn that is nothing but the alert is no human turn at all.
    let only_alert = serde_json::json!({"message": {"role": "user", "content":
        "Session 's' widened its own expected_traffic allowlist with 'x.example.net:*' \
         after the plan was already declared"}})
    .to_string();
    assert_eq!(
        super::parsing::parse_jsonl_transcript(&only_alert).user_text,
        ""
    );
}

#[test]
fn a_port_a_tool_result_lists_is_not_a_port_hint() {
    // FP-DIV-15 (2.0.7 FP lab, lab-mac-2): the session ran `netstat` to see
    // which ports the app and the helper held; every port of the listing
    // became a parser hint, joined the agent plane, and 23 / 53 / 445 graded
    // as ports the agent granted itself. A listing is a fact about this
    // host. A port the agent's own command names (`--port 8000`) is still
    // the agent's.
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path();
    let listing = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
        LISTEN 0 50 0.0.0.0:445 0.0.0.0:*\n\
        LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*\n\
        LISTEN 0 128 127.0.0.1:40151 0.0.0.0:*\n\
        53/udp open domain";
    let lines = [
        serde_json::json!({"type": "user", "message": {"role": "user",
            "content": "is the helper still listening after the restart?"}}),
        serde_json::json!({"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ss -ltnu"}}
        ]}}),
        serde_json::json!({"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": listing}
        ]}}),
        serde_json::json!({"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t2", "name": "Bash",
             "input": {"command": "npm run dev -- --port 8000"}}
        ]}}),
        serde_json::json!({"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "text", "text": "The helper is back; the dev server is starting."}
        ]}}),
    ]
    .iter()
    .map(|line| line.to_string())
    .collect::<Vec<_>>()
    .join("\n");
    write(
        &home.join(".claude/projects/sample/session-ports.jsonl"),
        &format!("{lines}\n"),
    );
    let result = collect("claude_code", home, &options()).expect("claude_code collect");
    assert_eq!(result.payload.sessions.len(), 1);
    let session = &result.payload.sessions[0];
    assert!(
        session.raw_text.contains("0.0.0.0:445"),
        "the listing is in the transcript the parser read"
    );
    assert_eq!(
        session.derived_expected_local_open_ports,
        vec![8000],
        "only the port of the agent's own command is a hint"
    );
}

#[cfg(unix)]
fn read_database(path: &Path) -> anyhow::Result<i64> {
    let opened = super::database::Database::open(crate::regular_file::open(path, true)?)?;
    let threads = opened.query_row("SELECT count(*) FROM threads", [], |row| row.get(0));
    Ok(threads?)
}

/// What is found where a store's file belongs, and is no file, is passed over:
/// the sessions beside it are read.
#[cfg(unix)]
#[test]
#[serial]
fn what_is_no_regular_file_is_no_transcript() {
    use crate::regular_file::testing::{answers, put_a_pipe_at};
    use std::path::PathBuf;
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().to_path_buf();
    let project = home.join(".claude/projects/-work-app");
    let line = r#"{"type":"user","cwd":"/work/app","message":{"role":"user","content":"hello"}}"#;
    write(&project.join("read.jsonl"), &format!("{line}\n"));
    let pipe = project.join("pipe.jsonl");
    put_a_pipe_at(&pipe);

    let read = answers("a store", {
        let home = home.clone();
        move || collect("claude_code", &home, &options()).expect("collect")
    });
    assert_eq!(read.payload.sessions.len(), 1);

    type Reader = fn(&Path) -> bool;
    let readers: [(&str, Reader); 5] = [
        ("whole", |path| super::read_transcript_capped(path).is_ok()),
        ("a session", |path| {
            super::read_transcript_for_session(path).is_ok()
        }),
        ("with its end", |path| {
            super::read_transcript_capped_tailed(path).is_ok()
        }),
        ("its launches", super::launch::reads),
        ("a database", |path| read_database(path).is_ok()),
    ];
    for (what, read) in readers {
        let pipe = pipe.clone();
        assert!(!answers(what, move || read(&pipe)), "{what}");
    }

    // SQLite opens the files beside a database by their names.
    let database = home.join("state.sqlite");
    let written = rusqlite::Connection::open(&database).expect("create");
    written
        .execute_batch("CREATE TABLE threads (id TEXT)")
        .expect("write");
    drop(written);
    assert_eq!(read_database(&database).expect("a database"), 0);
    for beside in ["-wal", "-journal"] {
        let pipe = PathBuf::from(format!("{}{beside}", database.display()));
        put_a_pipe_at(&pipe);
        let database = database.clone();
        assert!(
            answers(beside, move || read_database(&database).is_err()),
            "{beside}"
        );
        std::fs::remove_file(&pipe).expect("remove");
    }
}

/// A record that cannot be read takes no other's place: with room for one
/// session, the one below it is told.
#[cfg(unix)]
#[test]
#[serial]
fn a_file_that_cannot_be_read_takes_no_place() {
    use std::os::unix::fs::PermissionsExt;
    let line = r#"{"type":"user","cwd":"/work/app","message":{"role":"user","content":"hello"}}"#;
    for (agent, store) in [
        ("claude_code", ".claude/projects/-work-app"),
        ("codex", ".codex/sessions"),
        ("cursor", ".cursor/projects/work-app/agent-transcripts"),
        ("hermes", ".hermes/sessions"),
        ("openclaw", ".openclaw/agents/main/sessions"),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let store = temp.path().join(store);
        let (read, unread) = (store.join("read.jsonl"), store.join("unread.jsonl"));
        write(&read, &format!("{line}\n"));
        write(&unread, &format!("{line}\n"));
        make_stale(&read, 60);
        std::fs::set_permissions(&unread, PermissionsExt::from_mode(0o000)).expect("mode");
        if std::fs::File::open(&unread).is_ok() {
            // The system account reads everything.
            return;
        }
        let one = CollectOptions {
            limit: 1,
            ..options()
        };
        let sessions = collect(agent, temp.path(), &one)
            .expect("collect")
            .payload
            .sessions;
        let found: Vec<_> = sessions.iter().map(|s| s.session_key.as_str()).collect();
        assert_eq!(found, ["read"], "{agent}");
    }
}
