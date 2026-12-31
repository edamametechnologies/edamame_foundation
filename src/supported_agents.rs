use arc_swap::ArcSwapOption;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::warn;

const CACHE_TTL: Duration = Duration::from_secs(60);
const EXPECTED_SCHEMA_VERSION: u32 = 1;
/// Largest registry file read.
const MAX_REGISTRY_FILE_BYTES: u64 = 16 * 1024 * 1024;
// This crate owns the canonical registry; agent_security is frozen and no
// longer receives registry updates.
const DEFAULT_REGISTRY_URL: &str =
    "https://raw.githubusercontent.com/edamametechnologies/edamame_foundation/main/supported_agents/index.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportedAgentsIndex {
    pub schema_version: u32,
    pub default_agent_type: String,
    pub agents: Vec<SupportedAgentDefinition>,
    /// Agents added since 2.4.0. A client takes those it has a transcript
    /// adapter for and skips the others. Clients up to 2.3.5 do not read this
    /// list: they take every entry of `agents`, adapter or not, and would
    /// show an agent that is installed as not detected.
    pub agents_since_2_4_0: Vec<SupportedAgentDefinition>,
}

impl SupportedAgentsIndex {
    /// The agents this build supports, as one list in display order.
    fn for_this_build(mut self) -> Self {
        for agent in std::mem::take(&mut self.agents_since_2_4_0) {
            let known = self
                .agents
                .iter()
                .any(|listed| listed.agent_type == agent.agent_type);
            if !known && crate::agent_transcripts::has_adapter(&agent.agent_type) {
                self.agents.push(agent);
            }
        }
        self.agents.sort_by_key(|agent| agent.sort_order);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportedAgentDefinition {
    pub agent_type: String,
    pub display_name: String,
    pub description: String,
    pub repo_name: String,
    pub strategy_kind: String,
    pub sort_order: u32,
    pub requires_workspace_arg: bool,
    #[serde(default)]
    pub repo_scripts: AgentRepoScripts,
    pub install_layout: AgentInstallLayout,
    pub mcp: Option<AgentMcpConfig>,
    pub e2e: Option<AgentE2eConfig>,
    pub registry_icon_relpath: Option<String>,
}

impl SupportedAgentDefinition {
    /// An agent that is looked for on disk and nothing more: no plugin, no
    /// MCP configuration, no icon of its own.
    pub(crate) fn observed_only(
        agent_type: &str,
        display_name: &str,
        description: &str,
        sort_order: u32,
    ) -> Self {
        Self {
            agent_type: agent_type.to_string(),
            display_name: display_name.to_string(),
            description: description.to_string(),
            repo_name: String::new(),
            strategy_kind: "observer_only".to_string(),
            sort_order,
            requires_workspace_arg: false,
            repo_scripts: AgentRepoScripts::default(),
            install_layout: AgentInstallLayout::none(),
            mcp: None,
            e2e: None,
            registry_icon_relpath: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentRepoScripts {
    pub install_unix: Option<String>,
    pub install_windows: Option<String>,
    pub uninstall_unix: Option<String>,
    pub uninstall_windows: Option<String>,
    #[serde(default)]
    pub healthcheck_relpath: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInstallLayout {
    pub install_base: String,
    pub install_relative_path: String,
    pub config_kind: String,
    pub config_slug: Option<String>,
    pub state_kind: String,
    pub state_slug: Option<String>,
    pub bundle_icon_relpath: Option<String>,
}

impl AgentInstallLayout {
    /// The layout of an agent EDAMAME ships no plugin for: nothing is
    /// installed, so no path resolves.
    fn none() -> Self {
        Self {
            install_base: "none".to_string(),
            install_relative_path: String::new(),
            config_kind: "none".to_string(),
            config_slug: None,
            state_kind: "none".to_string(),
            state_slug: None,
            bundle_icon_relpath: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMcpConfig {
    pub server_key: String,
    pub config_targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentE2eConfig {
    pub repo_env_var: Option<String>,
    pub intent_script: Option<String>,
    pub intent_timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct LoadedSupportedAgents {
    pub index: SupportedAgentsIndex,
    pub registry_dir: Option<PathBuf>,
    pub source: String,
}

#[derive(Debug, Clone)]
struct CachedRegistry {
    loaded_at: Instant,
    registry: LoadedSupportedAgents,
}

/// The last loaded registry, replaced whole on reload: readers take a
/// lock-free snapshot (no lock is held while a reload reads disk or the
/// network, as before).
static REGISTRY_CACHE: Lazy<ArcSwapOption<CachedRegistry>> = Lazy::new(ArcSwapOption::empty);

/// An agent home override (`CODEX_HOME`, `HERMES_HOME`), or `None` when it
/// is unset, empty or blank: `CODEX_HOME=""` must fall back to `~/.codex`,
/// not resolve to an empty root that covers every path (the divergence
/// policy exempts an agent's own instruction root).
pub(crate) fn agent_home_env(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
}

impl SupportedAgentDefinition {
    pub fn install_script_relpath(&self) -> Option<&str> {
        #[cfg(target_os = "windows")]
        {
            self.repo_scripts.install_windows.as_deref()
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.repo_scripts.install_unix.as_deref()
        }
    }

    pub fn uninstall_script_relpath(&self) -> Option<&str> {
        #[cfg(target_os = "windows")]
        {
            self.repo_scripts.uninstall_windows.as_deref()
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.repo_scripts.uninstall_unix.as_deref()
        }
    }

    pub fn healthcheck_relpath(&self) -> &str {
        if self.repo_scripts.healthcheck_relpath.is_empty() {
            "service/healthcheck_cli.mjs"
        } else {
            &self.repo_scripts.healthcheck_relpath
        }
    }

    pub fn resolve_install_path_with_home(&self, home: &Path, data_dir: &Path) -> Option<PathBuf> {
        match self.install_layout.install_base.as_str() {
            "data_dir" => Some(data_dir.join(&self.install_layout.install_relative_path)),
            "home" => Some(home.join(&self.install_layout.install_relative_path)),
            _ => None,
        }
    }

    pub fn resolve_config_dir_with_home(&self, home: &Path) -> Option<PathBuf> {
        match self.install_layout.config_kind.as_str() {
            "none" => None,
            "platform_config_slug" => self
                .install_layout
                .config_slug
                .as_deref()
                .map(|slug| platform_config_dir_for_slug(home, slug)),
            _ => None,
        }
    }

    /// Resolve the agent product's own on-host configuration / instruction
    /// root -- the directory the *agent* reads its skills, rules, commands,
    /// subagents, and other instruction artifacts from (`~/.cursor`,
    /// `~/.claude`, `~/.codex`, `~/.hermes`, `~/.openclaw`, ...).
    ///
    /// This is deliberately DISTINCT from [`resolve_config_dir_with_home`],
    /// which returns the EDAMAME *plugin*'s own data directory
    /// (`<agent>-edamame`, e.g. `~/Library/Application Support/cursor-edamame`)
    /// used for plugin provisioning. Component / instruction discovery must walk the
    /// agent's real tree; using the plugin config dir finds nothing (or the
    /// plugin's own bundle) and mis-associates skills across the fleet.
    ///
    /// Keyed on `agent_type` and mirrors the per-agent real-path knowledge in
    /// [`resolve_global_mcp_configs`]. Honors `CODEX_HOME` / `HERMES_HOME`
    /// overrides for parity with the MCP-config resolver, `CLINE_DIR` and
    /// `PI_CODING_AGENT_DIR` with their transcript adapters. Returns `None`
    /// for agents with no stable instruction dot-dir (Paseo: `~/.paseo` holds
    /// its daemon's state and keys, no instruction of its own).
    pub fn resolve_instruction_root_with_home(&self, home: &Path) -> Option<PathBuf> {
        match self.agent_type.as_str() {
            "cursor" => Some(home.join(".cursor")),
            "claude_code" => Some(home.join(".claude")),
            "codex" => Some(agent_home_env("CODEX_HOME").unwrap_or_else(|| home.join(".codex"))),
            "hermes" => Some(agent_home_env("HERMES_HOME").unwrap_or_else(|| home.join(".hermes"))),
            "openclaw" => Some(home.join(".openclaw")),
            "cline" => Some(crate::agent_transcripts::cline::cline_dir(home)),
            "pi" => Some(crate::agent_transcripts::pi::agent_dir(home)),
            // Claude Desktop is a GUI app whose instruction surface (when
            // present) lives under its platform app-support dir, not a dot-dir
            // shared with Claude Code -- keeping it distinct avoids falsely
            // attributing Claude Code's `~/.claude` skills to Claude Desktop.
            // Derived from `home` so discovery stays hermetic under tests.
            "claude_desktop" => {
                #[cfg(target_os = "macos")]
                {
                    Some(home.join("Library/Application Support/Claude"))
                }
                #[cfg(target_os = "windows")]
                {
                    Some(home.join("AppData/Roaming/Claude"))
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                {
                    Some(home.join(".config/Claude"))
                }
            }
            _ => None,
        }
    }

    /// True when the agent PRODUCT itself has a footprint under `home`.
    ///
    /// This is a third, independent signal alongside the two the agent
    /// inventory already carries:
    /// - `installed`  -- the EDAMAME plugin is registered in the agent's MCP config
    /// - `discovered` -- the agent has written session transcripts we can read
    ///
    /// An agent can be installed and in daily use while both of those are
    /// false. Claude Code only creates `~/.claude/projects` once it has
    /// recorded a project session, and Claude Desktop only creates its
    /// local-agent-mode session store for certain session types. Without this
    /// signal such an agent is reported as absent, or dropped from the
    /// inventory entirely by the presence gate.
    pub fn detect_host_install_with_home(&self, home: &Path) -> bool {
        self.host_install_markers(home)
            .iter()
            .any(|marker| marker_has_content(marker))
    }

    /// On-disk markers consulted by [`detect_host_install_with_home`]: the
    /// agent's own instruction / config root, then its global MCP config files.
    /// Home-relative only, so discovery stays hermetic under tests.
    ///
    /// Cline, Pi and Paseo name the files the product itself writes instead:
    /// installers of skills fill `~/.cline/skills` and `~/.pi/agent/skills`
    /// for whichever agent may come, so the root alone is no sign of either.
    ///
    /// The markers of an agent this build has no code for are the published
    /// ones ([`crate::published_agents`]).
    pub fn host_install_markers(&self, home: &Path) -> Vec<PathBuf> {
        let published = crate::published_agents::install_markers(&self.agent_type, home);
        if !published.is_empty() {
            return published;
        }
        match self.agent_type.as_str() {
            "cline" => return crate::agent_transcripts::cline::install_markers(home),
            "paseo" => return crate::agent_transcripts::paseo::install_markers(home),
            "pi" => return crate::agent_transcripts::pi::install_markers(home),
            _ => {}
        }
        let mut markers = Vec::new();
        if let Some(root) = self.resolve_instruction_root_with_home(home) {
            markers.push(root);
        }
        markers.extend(self.resolve_global_mcp_configs(home));
        markers
    }

    /// True when this agent's instruction root is itself the single fleet-wide
    /// workspace on the Augmentation / Enlightenment strip (idle seed target
    /// and session-collapse home). Multi-project config dirs such as
    /// `~/.cursor` / `~/.claude` return false -- they parent many workspaces.
    pub fn instruction_root_is_fleet_workspace(&self) -> bool {
        instruction_root_is_fleet_workspace(&self.agent_type)
    }

    pub fn resolve_state_dir_with_home(&self, home: &Path) -> Option<PathBuf> {
        match self.install_layout.state_kind.as_str() {
            "none" => None,
            "platform_state_slug" => self
                .install_layout
                .state_slug
                .as_deref()
                .map(|slug| platform_state_dir_for_slug(home, slug)),
            _ => None,
        }
    }

    pub fn resolve_global_mcp_configs(&self, home: &Path) -> Vec<PathBuf> {
        let Some(mcp) = &self.mcp else {
            return Vec::new();
        };

        let mut paths = Vec::new();
        for target in &mcp.config_targets {
            match target.as_str() {
                "cursor_user_mcp" => paths.push(home.join(".cursor/mcp.json")),
                "claude_cli_config" => paths.push(home.join(".claude.json")),
                "codex_cli_config" => {
                    let codex_home =
                        agent_home_env("CODEX_HOME").unwrap_or_else(|| home.join(".codex"));
                    paths.push(codex_home.join("config.toml"));
                }
                "claude_desktop_app_config" => {
                    #[cfg(target_os = "macos")]
                    {
                        let desktop = home
                            .join("Library/Application Support/Claude/claude_desktop_config.json");
                        if desktop.parent().map_or(false, |p| p.exists()) {
                            paths.push(desktop);
                        }
                    }
                    #[cfg(target_os = "windows")]
                    {
                        if let Ok(appdata) = std::env::var("APPDATA") {
                            let desktop =
                                PathBuf::from(appdata).join("Claude/claude_desktop_config.json");
                            if desktop.parent().map_or(false, |p| p.exists()) {
                                paths.push(desktop);
                            }
                        }
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let config_home = std::env::var("XDG_CONFIG_HOME")
                            .map(PathBuf::from)
                            .unwrap_or_else(|_| home.join(".config"));
                        let desktop = config_home.join("Claude/claude_desktop_config.json");
                        if desktop.parent().map_or(false, |p| p.exists()) {
                            paths.push(desktop);
                        }
                    }
                }
                "hermes_config_yaml" => {
                    // Hermes declares MCP servers under `mcp_servers:` in config.yaml.
                    // HERMES_HOME overrides the default ~/.hermes location.
                    let hermes_home =
                        agent_home_env("HERMES_HOME").unwrap_or_else(|| home.join(".hermes"));
                    paths.push(hermes_home.join("config.yaml"));

                    // Windows installs may instead live under %LOCALAPPDATA%\hermes.
                    #[cfg(target_os = "windows")]
                    {
                        if let Ok(localappdata) = std::env::var("LOCALAPPDATA") {
                            let alt = PathBuf::from(localappdata).join("hermes/config.yaml");
                            if alt.parent().map_or(false, |p| p.exists()) {
                                paths.push(alt);
                            }
                        }
                    }
                }
                "cline_mcp_settings" => {
                    paths.extend(crate::agent_transcripts::cline::mcp_settings_files(home));
                }
                "pi_mcp_json" => {
                    paths.push(crate::agent_transcripts::pi::agent_dir(home).join("mcp.json"));
                }
                _ => {}
            }
        }
        paths
    }

    pub fn mcp_server_key(&self) -> Option<&str> {
        self.mcp.as_ref().map(|mcp| mcp.server_key.as_str())
    }

    pub fn bundle_icon_path(&self, install_path: &Path) -> Option<PathBuf> {
        self.install_layout
            .bundle_icon_relpath
            .as_deref()
            .map(|relpath| install_path.join(relpath))
    }

    pub fn registry_icon_path(&self, registry_dir: &Path) -> Option<PathBuf> {
        self.registry_icon_relpath
            .as_deref()
            .map(|relpath| registry_dir.join(relpath))
    }
}

pub fn load_supported_agents() -> LoadedSupportedAgents {
    if let Some(cached) = REGISTRY_CACHE.load_full() {
        if cached.loaded_at.elapsed() < CACHE_TTL {
            return cached.registry.clone();
        }
    }

    let loaded = try_load_local_registry()
        .or_else(|| try_load_remote_registry())
        .unwrap_or_else(builtin_supported_agents);

    REGISTRY_CACHE.store(Some(std::sync::Arc::new(CachedRegistry {
        loaded_at: Instant::now(),
        registry: loaded.clone(),
    })));

    loaded
}

pub fn supported_agent_types() -> Vec<String> {
    ordered_supported_agents()
        .iter()
        .map(|agent| agent.agent_type.clone())
        .collect()
}

/// `agents` of the registry and those the published files name, each once:
/// the registry file may list one this build has no code for.
fn with_published(
    mut agents: Vec<SupportedAgentDefinition>,
    published: Vec<SupportedAgentDefinition>,
) -> Vec<SupportedAgentDefinition> {
    for agent in published {
        if !agents
            .iter()
            .any(|listed| listed.agent_type == agent.agent_type)
        {
            agents.push(agent);
        }
    }
    agents
}

/// The agents of the registry, then those the published files name
/// ([`crate::published_agents`]).
pub fn ordered_supported_agents() -> Vec<SupportedAgentDefinition> {
    let mut agents = with_published(
        load_supported_agents().index.agents,
        crate::published_agents::definitions(),
    );
    agents.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    agents
}

pub fn supported_agent_types_display() -> String {
    supported_agent_types().join(", ")
}

pub fn default_agent_type() -> String {
    load_supported_agents().index.default_agent_type
}

pub fn find_supported_agent(agent_type: &str) -> Option<SupportedAgentDefinition> {
    ordered_supported_agents()
        .into_iter()
        .find(|agent| agent.agent_type == agent_type)
}

/// See [`SupportedAgentDefinition::detect_host_install_with_home`].
pub fn detect_host_install(agent_type: &str, home: &Path) -> bool {
    find_supported_agent(agent_type)
        .map(|agent| agent.detect_host_install_with_home(home))
        .unwrap_or(false)
}

/// A marker counts only when it carries content: a non-empty file, or a
/// directory with at least one entry. An empty leftover directory is not
/// evidence that the agent product is installed.
pub(crate) fn marker_has_content(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::read_dir(path)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false),
        Ok(meta) => meta.len() > 0,
        Err(_) => false,
    }
}

/// See [`SupportedAgentDefinition::instruction_root_is_fleet_workspace`].
pub fn instruction_root_is_fleet_workspace(agent_type: &str) -> bool {
    // Hermes belongs here for the same reason OpenClaw does: its transcripts
    // live under `~/.hermes/sessions/` with no `projects/<slug>` segment, so
    // without a fleet-workspace root its entire instruction surface (317 skills
    // under `~/.hermes/skills` on a live host) is inventoried but never joins
    // the Augmentation / Enlightenment strip.
    matches!(
        agent_type,
        "openclaw" | "codex" | "claude_desktop" | "hermes"
    )
}

/// Short product label for a fleet-workspace agent (`"Codex"`, `"OpenClaw"`,
/// `"Claude Desktop"`). Distinct from registry `display_name` (plugin marketing
/// strings such as `"EDAMAME for Codex CLI"`).
pub fn fleet_workspace_display_name(agent_type: &str) -> Option<&'static str> {
    match agent_type {
        "openclaw" => Some("OpenClaw"),
        "codex" => Some("Codex"),
        "claude_desktop" => Some("Claude Desktop"),
        "hermes" => Some("Hermes"),
        _ => None,
    }
}

/// Instruction roots to inject into the Path inventory pass so single-workspace
/// agents stay on the strip when the report window has no sessions. Callers
/// dedupe against live session workspace hints.
pub fn fleet_workspace_seed_roots(home: &Path) -> Vec<(String, PathBuf)> {
    ordered_supported_agents()
        .into_iter()
        .filter(|a| a.instruction_root_is_fleet_workspace())
        .filter_map(|a| {
            a.resolve_instruction_root_with_home(home)
                .map(|root| (a.agent_type, root))
        })
        .collect()
}

/// Encode an idle fleet-workspace seed for
/// [`crate::agent_visibility::collect_workspace_inventories`]: empty source
/// path + tab + instruction-root hint.
pub fn fleet_workspace_seed_source_entry(root: &Path) -> String {
    format!("\t{}", root.to_string_lossy())
}

pub fn registry_dir() -> Option<PathBuf> {
    load_supported_agents().registry_dir
}

fn try_load_local_registry() -> Option<LoadedSupportedAgents> {
    for candidate in local_registry_candidates() {
        if !candidate.exists() {
            continue;
        }
        match read_registry_from_path(&candidate) {
            Ok(loaded) => return Some(loaded),
            Err(error) => warn!(
                "Failed to parse supported-agent registry at {}: {}",
                candidate.display(),
                error
            ),
        }
    }
    None
}

fn try_load_remote_registry() -> Option<LoadedSupportedAgents> {
    let url = std::env::var("EDAMAME_SUPPORTED_AGENTS_URL")
        .unwrap_or_else(|_| DEFAULT_REGISTRY_URL.to_string());

    // reqwest::blocking spawns its own tokio runtime internally. When called
    // from within an existing tokio async context (e.g. helper gRPC handler),
    // the nested runtime panics on drop with "Cannot drop a runtime in a
    // context where blocking is not allowed". Run the blocking HTTP fetch on a
    // dedicated OS thread to avoid the conflict.
    let url_clone = url.clone();
    let result = std::thread::spawn(move || fetch_remote_registry(&url_clone))
        .join()
        .unwrap_or_else(|_| {
            warn!("Supported-agent registry fetch thread panicked");
            None
        });

    result
}

fn fetch_remote_registry(url: &str) -> Option<LoadedSupportedAgents> {
    let client = match threatmodels_rs::tls::blocking_client_builder()
        .user_agent("edamame-foundation-supported-agents/1.0")
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            warn!(
                "Failed to build supported-agent registry HTTP client: {}",
                error
            );
            return None;
        }
    };

    let response = match client.get(url).send() {
        Ok(response) => response,
        Err(error) => {
            warn!(
                "Failed to fetch supported-agent registry from {}: {}",
                url, error
            );
            return None;
        }
    };

    if !response.status().is_success() {
        warn!(
            "Supported-agent registry fetch from {} returned {}",
            url,
            response.status()
        );
        return None;
    }

    let body = match response.text() {
        Ok(body) => body,
        Err(error) => {
            warn!(
                "Failed to read supported-agent registry response body from {}: {}",
                url, error
            );
            return None;
        }
    };

    match serde_json::from_str::<SupportedAgentsIndex>(&body) {
        Ok(index) => {
            if index.schema_version != EXPECTED_SCHEMA_VERSION {
                warn!(
                    "Supported-agent registry from {} has schema_version {} (expected {}); fields may be misinterpreted",
                    url, index.schema_version, EXPECTED_SCHEMA_VERSION
                );
            }
            Some(LoadedSupportedAgents {
                index: index.for_this_build(),
                registry_dir: None,
                source: url.to_string(),
            })
        }
        Err(error) => {
            warn!(
                "Failed to deserialize supported-agent registry from {}: {}",
                url, error
            );
            None
        }
    }
}

fn read_registry_from_path(path: &Path) -> anyhow::Result<LoadedSupportedAgents> {
    let content = crate::regular_file::read_to_string(path, MAX_REGISTRY_FILE_BYTES)?;
    let index: SupportedAgentsIndex = serde_json::from_str(&content)?;
    if index.schema_version != EXPECTED_SCHEMA_VERSION {
        warn!(
            "Supported-agent registry from {} has schema_version {} (expected {}); fields may be misinterpreted",
            path.display(), index.schema_version, EXPECTED_SCHEMA_VERSION
        );
    }
    Ok(LoadedSupportedAgents {
        index: index.for_this_build(),
        registry_dir: path.parent().map(Path::to_path_buf),
        source: path.display().to_string(),
    })
}

fn local_registry_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    if let Ok(index_path) = std::env::var("EDAMAME_SUPPORTED_AGENTS_INDEX") {
        candidates.push(PathBuf::from(index_path));
    }

    if let Ok(dir_path) = std::env::var("EDAMAME_SUPPORTED_AGENTS_DIR") {
        candidates.push(PathBuf::from(dir_path).join("index.json"));
    }

    if let Ok(current_dir) = std::env::current_dir() {
        for ancestor in current_dir.ancestors() {
            candidates.push(ancestor.join("supported_agents/index.json"));
            // This crate now owns the canonical registry. The agent_security
            // probe stays for the deprecation window: released daemons still
            // resolve from there.
            candidates.push(ancestor.join("edamame_foundation/supported_agents/index.json"));
            candidates.push(ancestor.join("agent_security/supported_agents/index.json"));
        }
    }

    dedupe_paths(candidates)
}

fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut unique = Vec::new();
    for path in paths {
        if !unique.iter().any(|existing| existing == &path) {
            unique.push(path);
        }
    }
    unique
}

fn builtin_supported_agents() -> LoadedSupportedAgents {
    LoadedSupportedAgents {
        index: builtin_index().for_this_build(),
        registry_dir: None,
        source: "builtin".to_string(),
    }
}

/// The registry as published, built into this client.
fn builtin_index() -> SupportedAgentsIndex {
    SupportedAgentsIndex {
        schema_version: 1,
        default_agent_type: "openclaw".to_string(),
        agents: vec![
            SupportedAgentDefinition {
                agent_type: "cursor".to_string(),
                display_name: "EDAMAME for Cursor".to_string(),
                description: "Cursor workstation integration with transcript ingest, pairing, verdicts, and health checks.".to_string(),
                repo_name: "edamame_cursor".to_string(),
                strategy_kind: "workstation_stdio_mcp".to_string(),
                sort_order: 10,
                requires_workspace_arg: true,
                repo_scripts: AgentRepoScripts {
                    install_unix: Some("setup/install.sh".to_string()),
                    install_windows: Some("setup/install.ps1".to_string()),
                    uninstall_unix: Some("setup/uninstall.sh".to_string()),
                    uninstall_windows: Some("setup/uninstall.ps1".to_string()),
                    healthcheck_relpath: "service/healthcheck_cli.mjs".to_string(),
                },
                install_layout: AgentInstallLayout {
                    install_base: "data_dir".to_string(),
                    install_relative_path: "cursor-edamame/current".to_string(),
                    config_kind: "platform_config_slug".to_string(),
                    config_slug: Some("cursor-edamame".to_string()),
                    state_kind: "platform_state_slug".to_string(),
                    state_slug: Some("cursor-edamame".to_string()),
                    bundle_icon_relpath: Some("assets/plugin_cursor.png".to_string()),
                },
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame".to_string(),
                    config_targets: vec!["cursor_user_mcp".to_string()],
                }),
                e2e: Some(AgentE2eConfig {
                    repo_env_var: Some("CURSOR_REPO".to_string()),
                    intent_script: Some("tests/e2e_inject_intent.sh".to_string()),
                    intent_timeout_seconds: Some(900),
                }),
                registry_icon_relpath: Some("cursor/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "claude_code".to_string(),
                display_name: "EDAMAME for Claude Code".to_string(),
                description: "Claude Code workstation integration with transcript ingest, pairing, verdicts, and health checks.".to_string(),
                repo_name: "edamame_claude_code".to_string(),
                strategy_kind: "workstation_stdio_mcp".to_string(),
                sort_order: 20,
                requires_workspace_arg: true,
                repo_scripts: AgentRepoScripts {
                    install_unix: Some("setup/install.sh".to_string()),
                    install_windows: Some("setup/install.ps1".to_string()),
                    uninstall_unix: Some("setup/uninstall.sh".to_string()),
                    uninstall_windows: Some("setup/uninstall.ps1".to_string()),
                    healthcheck_relpath: "service/healthcheck_cli.mjs".to_string(),
                },
                install_layout: AgentInstallLayout {
                    install_base: "data_dir".to_string(),
                    install_relative_path: "claude-code-edamame/current".to_string(),
                    config_kind: "platform_config_slug".to_string(),
                    config_slug: Some("claude-code-edamame".to_string()),
                    state_kind: "platform_state_slug".to_string(),
                    state_slug: Some("claude-code-edamame".to_string()),
                    bundle_icon_relpath: Some("assets/plugin_claude_code.png".to_string()),
                },
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame-code".to_string(),
                    config_targets: vec!["claude_cli_config".to_string()],
                }),
                e2e: Some(AgentE2eConfig {
                    repo_env_var: Some("CLAUDE_REPO".to_string()),
                    intent_script: Some("tests/e2e_inject_intent.sh".to_string()),
                    intent_timeout_seconds: Some(900),
                }),
                registry_icon_relpath: Some("claude_code/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "claude_desktop".to_string(),
                display_name: "EDAMAME for Claude Desktop".to_string(),
                description: "Claude Desktop workstation integration with transcript ingest, pairing, verdicts, and desktop-specific MCP registration.".to_string(),
                repo_name: "edamame_claude_desktop".to_string(),
                strategy_kind: "claude_desktop_dual_mcp".to_string(),
                sort_order: 30,
                requires_workspace_arg: true,
                repo_scripts: AgentRepoScripts {
                    install_unix: Some("setup/install.sh".to_string()),
                    install_windows: Some("setup/install.ps1".to_string()),
                    uninstall_unix: Some("setup/uninstall.sh".to_string()),
                    uninstall_windows: Some("setup/uninstall.ps1".to_string()),
                    healthcheck_relpath: "service/healthcheck_cli.mjs".to_string(),
                },
                install_layout: AgentInstallLayout {
                    install_base: "data_dir".to_string(),
                    install_relative_path: "claude-desktop-edamame/current".to_string(),
                    config_kind: "platform_config_slug".to_string(),
                    config_slug: Some("claude-desktop-edamame".to_string()),
                    state_kind: "platform_state_slug".to_string(),
                    state_slug: Some("claude-desktop-edamame".to_string()),
                    bundle_icon_relpath: Some("assets/plugin_claude_desktop.png".to_string()),
                },
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame".to_string(),
                    config_targets: vec![
                        "claude_cli_config".to_string(),
                        "claude_desktop_app_config".to_string(),
                    ],
                }),
                e2e: Some(AgentE2eConfig {
                    repo_env_var: Some("CLAUDE_DESKTOP_REPO".to_string()),
                    intent_script: Some("tests/e2e_inject_intent.sh".to_string()),
                    intent_timeout_seconds: Some(900),
                }),
                registry_icon_relpath: Some("claude_desktop/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "codex".to_string(),
                display_name: "EDAMAME for Codex CLI".to_string(),
                description: "OpenAI Codex CLI workstation integration with transcript ingest, pairing, verdicts, and health checks.".to_string(),
                repo_name: "edamame_codex".to_string(),
                strategy_kind: "workstation_stdio_mcp".to_string(),
                sort_order: 35,
                requires_workspace_arg: true,
                repo_scripts: AgentRepoScripts {
                    install_unix: Some("setup/install.sh".to_string()),
                    install_windows: Some("setup/install.ps1".to_string()),
                    uninstall_unix: Some("setup/uninstall.sh".to_string()),
                    uninstall_windows: Some("setup/uninstall.ps1".to_string()),
                    healthcheck_relpath: "service/healthcheck_cli.mjs".to_string(),
                },
                install_layout: AgentInstallLayout {
                    install_base: "data_dir".to_string(),
                    install_relative_path: "codex-edamame/current".to_string(),
                    config_kind: "platform_config_slug".to_string(),
                    config_slug: Some("codex-edamame".to_string()),
                    state_kind: "platform_state_slug".to_string(),
                    state_slug: Some("codex-edamame".to_string()),
                    bundle_icon_relpath: Some("assets/plugin_codex.png".to_string()),
                },
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame-codex".to_string(),
                    config_targets: vec!["codex_cli_config".to_string()],
                }),
                e2e: Some(AgentE2eConfig {
                    repo_env_var: Some("CODEX_REPO".to_string()),
                    intent_script: Some("tests/e2e_inject_intent.sh".to_string()),
                    intent_timeout_seconds: Some(900),
                }),
                registry_icon_relpath: Some("codex/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "hermes".to_string(),
                display_name: "EDAMAME for Hermes".to_string(),
                description: "Hermes Agent workstation integration with transcript ingest, pairing, verdicts, and health checks.".to_string(),
                repo_name: "edamame_hermes".to_string(),
                strategy_kind: "workstation_stdio_mcp".to_string(),
                sort_order: 37,
                requires_workspace_arg: false,
                repo_scripts: AgentRepoScripts {
                    install_unix: Some("setup/install.sh".to_string()),
                    install_windows: Some("setup/install.ps1".to_string()),
                    uninstall_unix: Some("setup/uninstall.sh".to_string()),
                    uninstall_windows: Some("setup/uninstall.ps1".to_string()),
                    healthcheck_relpath: "service/healthcheck_cli.mjs".to_string(),
                },
                install_layout: AgentInstallLayout {
                    install_base: "data_dir".to_string(),
                    install_relative_path: "hermes-edamame/current".to_string(),
                    config_kind: "platform_config_slug".to_string(),
                    config_slug: Some("hermes-edamame".to_string()),
                    state_kind: "platform_state_slug".to_string(),
                    state_slug: Some("hermes-edamame".to_string()),
                    bundle_icon_relpath: Some("assets/plugin_hermes.png".to_string()),
                },
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame".to_string(),
                    config_targets: vec!["hermes_config_yaml".to_string()],
                }),
                e2e: Some(AgentE2eConfig {
                    repo_env_var: Some("HERMES_REPO".to_string()),
                    intent_script: Some("tests/e2e_inject_intent.sh".to_string()),
                    intent_timeout_seconds: Some(900),
                }),
                registry_icon_relpath: Some("hermes/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "openclaw".to_string(),
                display_name: "EDAMAME for OpenClaw".to_string(),
                description: "OpenClaw plugin bundle with skills, health checks, and local plugin enablement.".to_string(),
                repo_name: "edamame_openclaw".to_string(),
                strategy_kind: "openclaw_plugin_bundle".to_string(),
                sort_order: 40,
                requires_workspace_arg: false,
                repo_scripts: AgentRepoScripts {
                    install_unix: Some("setup/install.sh".to_string()),
                    install_windows: Some("setup/install.ps1".to_string()),
                    uninstall_unix: Some("setup/uninstall.sh".to_string()),
                    uninstall_windows: Some("setup/uninstall.ps1".to_string()),
                    healthcheck_relpath: "service/healthcheck_cli.mjs".to_string(),
                },
                install_layout: AgentInstallLayout {
                    install_base: "home".to_string(),
                    install_relative_path: ".openclaw/edamame-openclaw".to_string(),
                    config_kind: "none".to_string(),
                    config_slug: None,
                    state_kind: "none".to_string(),
                    state_slug: None,
                    bundle_icon_relpath: Some("assets/plugin_openclaw.png".to_string()),
                },
                mcp: None,
                // No intent-injection E2E: the OpenClaw plugin pushes no behavioral
                // model (host-side transcript observer only).
                e2e: None,
                registry_icon_relpath: Some("openclaw/icon.svg".to_string()),
            },
        ],
        agents_since_2_4_0: vec![
            SupportedAgentDefinition {
                agent_type: "cline".to_string(),
                display_name: "Cline".to_string(),
                description: "Cline (CLI and VS Code extension), read by the host-side transcript observer. No plugin.".to_string(),
                repo_name: String::new(),
                strategy_kind: "observer_only".to_string(),
                sort_order: 50,
                requires_workspace_arg: false,
                repo_scripts: AgentRepoScripts::default(),
                install_layout: AgentInstallLayout::none(),
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame".to_string(),
                    config_targets: vec!["cline_mcp_settings".to_string()],
                }),
                e2e: None,
                registry_icon_relpath: Some("cline/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "paseo".to_string(),
                display_name: "Paseo".to_string(),
                description: "Paseo, an orchestrator of coding agents, detected on disk. The sessions it runs are read in the store of the agent that ran them. No plugin.".to_string(),
                repo_name: String::new(),
                strategy_kind: "observer_only".to_string(),
                sort_order: 60,
                requires_workspace_arg: false,
                repo_scripts: AgentRepoScripts::default(),
                install_layout: AgentInstallLayout::none(),
                mcp: None,
                e2e: None,
                registry_icon_relpath: Some("paseo/icon.svg".to_string()),
            },
            SupportedAgentDefinition {
                agent_type: "pi".to_string(),
                display_name: "Pi".to_string(),
                description: "Pi coding agent, read by the host-side transcript observer. No plugin.".to_string(),
                repo_name: String::new(),
                strategy_kind: "observer_only".to_string(),
                sort_order: 70,
                requires_workspace_arg: false,
                repo_scripts: AgentRepoScripts::default(),
                install_layout: AgentInstallLayout::none(),
                mcp: Some(AgentMcpConfig {
                    server_key: "edamame".to_string(),
                    config_targets: vec!["pi_mcp_json".to_string()],
                }),
                e2e: None,
                registry_icon_relpath: Some("pi/icon.svg".to_string()),
            },
        ],
    }
}

fn platform_config_dir_for_slug(home: &Path, slug: &str) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support").join(slug)
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA")
            .ok()
            .map(|appdata| PathBuf::from(appdata).join(slug))
            .or_else(|| dirs::config_dir().map(|config_dir| config_dir.join(slug)))
            .unwrap_or_else(|| home.join("AppData/Roaming").join(slug))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(".config").join(slug)
    }
}

fn platform_state_dir_for_slug(home: &Path, slug: &str) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support")
            .join(slug)
            .join("state")
    }
    #[cfg(target_os = "windows")]
    {
        dirs::data_local_dir()
            .map(|data_local| data_local.join(slug).join("state"))
            .unwrap_or_else(|| home.join("AppData/Local").join(slug).join("state"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::env::var("XDG_STATE_HOME")
            .ok()
            .map(|state_home| PathBuf::from(state_home).join(slug))
            .unwrap_or_else(|| home.join(".local/state").join(slug))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent the registry file lists and this build has no code for, that
    /// the published files name too, is one agent: the registry's.
    #[test]
    fn a_published_agent_the_registry_lists_is_listed_once() {
        let agent = |agent_type: &str, name: &str| {
            SupportedAgentDefinition::observed_only(agent_type, name, "", 900)
        };
        let listed: Vec<(String, String)> = with_published(
            vec![agent("example", "Of the registry")],
            vec![agent("example", "Published"), agent("other", "Other")],
        )
        .into_iter()
        .map(|agent| (agent.agent_type, agent.display_name))
        .collect();
        assert_eq!(
            listed,
            [("example", "Of the registry"), ("other", "Other")]
                .map(|(agent_type, name)| (agent_type.to_string(), name.to_string()))
        );
    }

    /// `CODEX_HOME=""` (or blank) is unset: the root falls back to
    /// `~/.codex` instead of an empty root that covers every path.
    #[test]
    #[serial_test::serial]
    fn an_empty_agent_home_variable_is_unset() {
        let saved = std::env::var("CODEX_HOME").ok();
        let home = Path::new("/home/me");
        let codex = find_supported_agent("codex").expect("codex is a supported agent");
        for blank in ["", "   "] {
            std::env::set_var("CODEX_HOME", blank);
            assert_eq!(
                codex.resolve_instruction_root_with_home(home),
                Some(home.join(".codex"))
            );
        }
        std::env::set_var("CODEX_HOME", "/opt/codex");
        assert_eq!(
            codex.resolve_instruction_root_with_home(home),
            Some(PathBuf::from("/opt/codex"))
        );
        match saved {
            Some(value) => std::env::set_var("CODEX_HOME", value),
            None => std::env::remove_var("CODEX_HOME"),
        }
    }

    #[test]
    fn fleet_workspace_seed_roots_covers_single_workspace_agents_only() {
        let home = Path::new("/Users/me");
        let roots = fleet_workspace_seed_roots(home);
        let types: Vec<&str> = roots.iter().map(|(t, _)| t.as_str()).collect();
        assert!(types.contains(&"openclaw"));
        assert!(types.contains(&"codex"));
        assert!(types.contains(&"claude_desktop"));
        // Hermes is a single-workspace agent too: its transcripts live under
        // `~/.hermes/sessions/` with no `projects/<slug>` segment, so without a
        // seed root its whole skill library is inventoried but never joins the
        // workspace strip.
        assert!(types.contains(&"hermes"));
        assert!(!types.contains(&"cursor"));
        assert!(!types.contains(&"claude_code"));

        let codex = roots.iter().find(|(t, _)| t == "codex").unwrap();
        let expected_codex_home = home.join(".codex");
        assert_eq!(codex.1, expected_codex_home);
        // Path display is host-separator-aware (`\` on Windows CI).
        assert_eq!(
            fleet_workspace_seed_source_entry(&codex.1),
            format!("\t{}", expected_codex_home.to_string_lossy())
        );
        assert_eq!(fleet_workspace_display_name("codex"), Some("Codex"));
        assert!(instruction_root_is_fleet_workspace("codex"));
        assert!(instruction_root_is_fleet_workspace("hermes"));
        assert_eq!(fleet_workspace_display_name("hermes"), Some("Hermes"));
        assert!(!instruction_root_is_fleet_workspace("cursor"));
    }

    /// The file every client downloads and the copy built into this one are
    /// the same registry, but for the plugin scripts of the first six: the
    /// file has carried none since plugins are no longer installed from the
    /// app.
    #[test]
    fn the_index_file_and_the_built_in_copy_are_the_same() {
        let file: SupportedAgentsIndex =
            serde_json::from_str(include_str!("../supported_agents/index.json")).unwrap();
        let [file, built_in] = [file, builtin_index()].map(|index| {
            let mut index = serde_json::to_value(index).unwrap();
            for agent in index["agents"].as_array_mut().unwrap() {
                agent.as_object_mut().unwrap().remove("repo_scripts");
            }
            index
        });
        assert_eq!(file, built_in);
    }

    /// What released clients read is the list of six they were built with:
    /// they have no adapter for the others, and would show an installed Cline
    /// as not detected.
    #[test]
    fn released_clients_read_the_agents_they_know() {
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../supported_agents/index.json")).unwrap();
        let types = |list: &str| -> Vec<String> {
            file[list]
                .as_array()
                .unwrap()
                .iter()
                .map(|agent| agent["agent_type"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            types("agents"),
            [
                "cursor",
                "claude_code",
                "claude_desktop",
                "codex",
                "hermes",
                "openclaw"
            ]
        );
        assert_eq!(types("agents_since_2_4_0"), ["cline", "paseo", "pi"]);
    }

    /// This client takes the newer agents it has an adapter for, and skips
    /// one that a later version adds.
    #[test]
    fn a_newer_agent_is_taken_when_this_build_reads_its_store() {
        let mut index = builtin_index();
        let mut unknown = index.agents_since_2_4_0[0].clone();
        unknown.agent_type = "an_agent_of_the_future".to_string();
        index.agents_since_2_4_0.push(unknown);
        // An entry of both lists is one agent.
        let listed_twice = index.agents_since_2_4_0[0].clone();
        index.agents.push(listed_twice);
        let types: Vec<String> = index
            .for_this_build()
            .agents
            .into_iter()
            .map(|agent| agent.agent_type)
            .collect();
        assert_eq!(
            types,
            [
                "cursor",
                "claude_code",
                "claude_desktop",
                "codex",
                "hermes",
                "openclaw",
                "cline",
                "paseo",
                "pi"
            ]
        );
    }

    /// An agent without a plugin says so: no repository, no script to run, no
    /// path anything would be installed at.
    #[test]
    fn an_agent_without_a_plugin_offers_none() {
        let home = Path::new("/home/me");
        for agent_type in ["cline", "paseo", "pi"] {
            let agent = find_supported_agent(agent_type).expect(agent_type);
            assert_eq!(agent.strategy_kind, "observer_only", "{agent_type}");
            assert!(agent.repo_name.is_empty(), "{agent_type}");
            assert_eq!(agent.install_script_relpath(), None, "{agent_type}");
            assert_eq!(agent.uninstall_script_relpath(), None, "{agent_type}");
            assert_eq!(
                fleet_workspace_display_name(agent_type),
                None,
                "{agent_type}"
            );
            assert!(agent.e2e.is_none(), "{agent_type}");
            // Its instructions and MCP servers are still looked for.
            let root = agent.resolve_instruction_root_with_home(home);
            assert_eq!(root.is_none(), agent_type == "paseo");
            assert_eq!(
                agent.resolve_global_mcp_configs(home).is_empty(),
                agent_type == "paseo"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn installs_are_told_by_what_the_product_writes() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let installed = |agent_type: &str| {
            find_supported_agent(agent_type)
                .unwrap()
                .host_install_markers(home)
                .iter()
                .any(|marker| marker.exists())
        };
        // What an installer of skills leaves for any agent.
        for dir in [".cline/skills/x", ".pi/agent/skills/x", ".paseo"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        for agent_type in ["cline", "paseo", "pi"] {
            assert!(!installed(agent_type), "{agent_type}");
        }
        for (agent_type, dir) in [
            ("cline", ".cline/data/sessions"),
            ("pi", ".pi/agent/sessions"),
            ("paseo", ".paseo/agents"),
        ] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
            assert!(installed(agent_type), "{agent_type}");
        }
    }

    /// Each supported agent has its check in the three desktop models, in
    /// both languages, graded like the others.
    #[test]
    fn every_agent_has_its_unsecured_check_in_the_desktop_models() {
        for (os, model) in [
            (
                "macOS",
                crate::threat_metrics_macos::THREAT_METRICS_MACOS.as_str(),
            ),
            (
                "Windows",
                crate::threat_metrics_windows::THREAT_METRICS_WINDOWS.as_str(),
            ),
            (
                "Linux",
                crate::threat_metrics_linux::THREAT_METRICS_LINUX.as_str(),
            ),
        ] {
            let model: serde_json::Value = serde_json::from_str(model).expect("a threat model");
            let checks: std::collections::BTreeMap<&str, &serde_json::Value> = model["metrics"]
                .as_array()
                .expect("metrics")
                .iter()
                .map(|metric| (metric["name"].as_str().unwrap_or(""), metric))
                .collect();
            let sibling = checks["unsecured_cursor"];
            for agent in builtin_supported_agents().index.agents {
                let name = format!("unsecured_{}", agent.agent_type);
                let check = checks
                    .get(name.as_str())
                    .unwrap_or_else(|| panic!("{os} has no {name}"));
                assert_eq!(check["severity"], sibling["severity"], "{os} {name}");
                assert_eq!(check["tags"], sibling["tags"], "{os} {name}");
                assert_eq!(check["implementation"]["target"], name.as_str(), "{os}");
                let locales: Vec<&str> = check["description"]
                    .as_array()
                    .expect("texts")
                    .iter()
                    .filter_map(|text| text["locale"].as_str())
                    .collect();
                assert_eq!(locales, ["EN", "FR"], "{os} {name}");
            }
            let checked = checks
                .keys()
                .filter(|name| name.starts_with("unsecured_"))
                .count();
            assert_eq!(
                checked,
                builtin_supported_agents().index.agents.len(),
                "{os}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn what_is_no_regular_file_is_no_registry() {
        use crate::regular_file::testing::{answers, put_a_pipe_at};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("index.json");
        put_a_pipe_at(&path);
        assert!(answers("a registry", move || {
            read_registry_from_path(&path).is_err()
        }));
    }
}
