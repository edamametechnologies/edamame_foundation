//! The editors an agent runs inside of, as a probe names them. What is read
//! here is only shown: nothing in this file stops a process, and the stop
//! reads none of it.

use super::engine::{image_tool_name, normalize_path, Host, Table, MAX_AGENTS};
use super::{AgentProcessOutcome, OUTCOME_LEFT_OPEN, ROLE_EMBEDDED};
use crate::agent_visibility_params::AgentEmbeddedHostJSON;
use std::collections::{BTreeMap, HashSet};

/// The detail of an editor an agent runs inside of.
const IN_AN_EDITOR: &str =
    "the agent's extension is installed in this editor, which is never closed";
/// What a report says when an editor could not be told.
pub(super) const UNTOLD: &str =
    "whether an agent runs inside an editor could not be told for every editor";
/// The most processes of one editor a probe looks at.
const MAX_PROCESSES: usize = 64;

/// The editors of one platform the agents asked for can run inside of.
#[derive(Default)]
pub(super) struct Editors(Vec<(String, AgentEmbeddedHostJSON)>);

/// The name of the application whose main program is the image at `path`
/// (`<name>.app/Contents/MacOS/<file>`). On macOS an application is known by
/// that name, and its file can have another: an editor made with Electron can
/// leave it the name `Electron`.
fn application_name(path: &str) -> Option<String> {
    let path = normalize_path(path);
    let (application, file) = path.rsplit_once("/contents/macos/")?;
    let name = application.rsplit('/').next()?.strip_suffix(".app")?;
    (!file.contains('/') && !name.is_empty()).then(|| name.to_string())
}

impl Editors {
    /// Those of `agents` and `platform` among `editors`, which are by agent.
    pub(super) fn of(
        agents: &[String],
        editors: &BTreeMap<String, Vec<AgentEmbeddedHostJSON>>,
        platform: &str,
    ) -> Self {
        let asked: HashSet<String> = agents
            .iter()
            .take(MAX_AGENTS)
            .map(|agent| agent.trim().to_ascii_lowercase())
            .collect();
        Self(
            editors
                .iter()
                .filter(|(agent, _)| asked.contains(*agent))
                .flat_map(|(agent, editors)| editors.iter().map(move |editor| (agent, editor)))
                .filter(|(_, editor)| editor.platforms.iter().any(|name| name == platform))
                .map(|(agent, editor)| (agent.clone(), editor.clone()))
                .collect(),
        )
    }

    /// The published ones.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    pub(super) fn published(agents: &[String], platform: &str) -> Self {
        let editors = crate::agent_visibility_params::agent_embedded_hosts();
        Self::of(agents, &editors, platform)
    }

    /// One row for the top process of each editor that holds an agent's
    /// extension, and whether one could not be told.
    pub(super) fn rows(&self, host: &dyn Host, table: &Table) -> (Vec<AgentProcessOutcome>, bool) {
        let mut rows = Vec::new();
        let mut untold = false;
        for (agent, editor) in &self.0 {
            let is_one = |pid: &u32| {
                let Some(image) = table.rows[pid].image.as_deref() else {
                    return false;
                };
                [image_tool_name(image), application_name(image)]
                    .into_iter()
                    .flatten()
                    .any(|name| editor.names.contains(&name))
            };
            let mut pids: Vec<u32> = table
                .rows
                .keys()
                .copied()
                .filter(|pid| is_one(pid) && !table.ancestors(*pid).iter().any(is_one))
                .collect();
            pids.sort_unstable();
            untold |= pids.len() > MAX_PROCESSES;
            pids.truncate(MAX_PROCESSES);
            let found = host.homes_hold(&pids, &editor.folders);
            for pid in pids {
                let Some((start_ms, holds)) = found.get(&pid).copied() else {
                    untold |= host.alive(pid);
                    continue;
                };
                untold |= holds.is_none();
                if holds == Some(true) {
                    rows.push(AgentProcessOutcome {
                        agent: agent.clone(),
                        pid,
                        start_ms,
                        image: table.rows[&pid].image.clone().unwrap_or_default(),
                        role: ROLE_EMBEDDED.to_string(),
                        outcome: OUTCOME_LEFT_OPEN.to_string(),
                        detail: IN_AN_EDITOR.to_string(),
                    });
                }
            }
        }
        (rows, untold)
    }
}
