//! Paseo discovery.
//!
//! Paseo is an orchestrator: its daemon starts Claude Code, Codex, Pi,
//! OpenCode, Copilot and others, and each of them writes its own transcript
//! in its own store. The Claude Code, Codex and Pi sessions it runs are read
//! there, by those agents' adapters, as sessions of those agents; reading
//! them again here would count them twice.
//!
//! What Paseo keeps of its own is a record per agent it started
//! (`$PASEO_HOME/agents/<directory>/<id>.json`: provider, working directory,
//! the provider's session id) and a copy of the timelines in SQLite
//! (`paseo.db`). Foundation links no SQLite driver, and the records hold no
//! conversation: this adapter reports that Paseo is there and returns no
//! session. What an agent without an adapter (OpenCode, Copilot) did under
//! Paseo is therefore not read, as when it runs without it.
//!
//! The files beside the store that hold credentials (`daemon-keypair.json`,
//! `client-keypair.json`, `local-credential`, `hub-credentials.json`) are
//! never opened.

use std::path::{Path, PathBuf};

use super::{empty_payload, hostname_string, CollectDiagnostics, CollectOptions, CollectResult};
use crate::supported_agents::agent_home_env;

pub fn collect(home: &Path, _options: &CollectOptions) -> anyhow::Result<CollectResult> {
    let paseo_home = paseo_home(home);
    Ok(CollectResult {
        payload: empty_payload("paseo", home),
        diagnostics: CollectDiagnostics {
            transcripts_root_accessible: install_markers(home).iter().any(|path| path.exists()),
            transcripts_roots: vec![paseo_home.to_string_lossy().to_string()],
            hostname: hostname_string(),
        },
    })
}

/// `~/.paseo`, or the directory `PASEO_HOME` names.
pub(crate) fn paseo_home(home: &Path) -> PathBuf {
    agent_home_env("PASEO_HOME").unwrap_or_else(|| home.join(".paseo"))
}

/// What the daemon writes in a home it ran in: its store, its settings and
/// its identity.
pub(crate) fn install_markers(home: &Path) -> Vec<PathBuf> {
    let paseo_home = paseo_home(home);
    ["agents", "paseo.db", "config.json", "server-id"]
        .iter()
        .map(|name| paseo_home.join(name))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(name: &str) -> PathBuf {
        let home =
            std::env::temp_dir().join(format!("edamame_paseo_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    #[test]
    #[serial_test::serial]
    fn the_environment_moves_the_home() {
        let home = home("moved");
        std::fs::create_dir_all(home.join("elsewhere/agents")).unwrap();
        let discovered = || {
            let result = collect(&home, &CollectOptions::default()).unwrap();
            result.diagnostics.transcripts_root_accessible
        };
        let prior = std::env::var_os("PASEO_HOME");
        std::env::set_var("PASEO_HOME", home.join("elsewhere"));
        let moved = discovered();
        std::env::set_var("PASEO_HOME", " ");
        let blank = discovered();
        match prior {
            Some(value) => std::env::set_var("PASEO_HOME", value),
            None => std::env::remove_var("PASEO_HOME"),
        }
        assert!(moved);
        assert!(!blank);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    #[serial_test::serial]
    fn a_home_the_daemon_used_is_discovered_and_no_session_is_claimed() {
        let home = home("used");
        let record_dir = home.join(".paseo/agents/home-dev-project");
        std::fs::create_dir_all(&record_dir).unwrap();
        // A record of a Claude Code session: that session is Claude Code's.
        std::fs::write(
            record_dir.join("a1.json"),
            r#"{"id":"a1","provider":"claude","cwd":"/home/dev/project",
               "persistence":{"provider":"claude","sessionId":"5f0c"}}"#,
        )
        .unwrap();
        let result = collect(&home, &CollectOptions::default()).unwrap();
        assert!(result.diagnostics.transcripts_root_accessible);
        assert!(result.payload.sessions.is_empty());
        assert_eq!(result.payload.agent_type, "paseo");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    #[serial_test::serial]
    fn each_file_of_the_daemon_is_a_sign_and_an_empty_directory_is_none() {
        let home = home("markers");
        let paseo = home.join(".paseo");
        std::fs::create_dir_all(paseo.join("logs")).unwrap();
        let present = || {
            let result = collect(&home, &CollectOptions::default()).unwrap();
            result.diagnostics.transcripts_root_accessible
        };
        assert!(!present());
        for name in ["paseo.db", "config.json", "server-id"] {
            std::fs::write(paseo.join(name), "").unwrap();
            assert!(present(), "{name}");
            std::fs::remove_file(paseo.join(name)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&home);
    }
}
