//! Agent visibility collectors (MVP engine).
//!
//! Single source of truth for the four MVP visibility domains, shared by the
//! standalone core path (direct calls) and the helper path
//! (`helper_rx_utility::utility_collect_agent_visibility` calls these same
//! functions on the other side of the macOS sandbox boundary). Every public
//! function takes an explicit `home: &Path` so the helper can target a
//! specific user's home directory when running as root.
//!
//! Privacy stance (invariant I5): this module is metadata-first by design.
//! It records MCP server *names*, transports, classified privilege classes,
//! and environment-variable *key names* (never values), and content-addressed
//! hashes of instruction files (never their bodies). No transcript or file
//! content is captured here.
//!
//! Dependency-light on purpose: only `serde`, `serde_json`, `sha2`, `hex`,
//! `chrono`, and `supported_agents`. No new heavy crates, so the module keeps
//! compiling for iOS/Android (where the agent plugins never install and the
//! collectors simply find nothing on disk).

use crate::agent_visibility_params::{
    self, AgentConfinementJSON, AgentHarnessJSON, AgentHarnessesJSON, DelegationMarkersJSON,
    FleetWorkspaceReferenceJSON, InstructionInventoryJSON, InstructionReferencesJSON,
    McpDiscoveryJSON,
};
// The URL and excerpt maskers moved to the shared redaction module (2.0.2);
// re-exported so `agent_visibility::redact_secret_like_text` keeps working.
pub use crate::redaction::redact_secret_like_text;
use crate::redaction::{is_secret_query_key, redact_url_credentials};
use crate::supported_agents;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

mod described_agents;

pub use described_agents::{
    UnreadAgentPlace, UNREAD_NOT_ACCEPTED, UNREAD_NOT_A_FILE, UNREAD_NOT_READABLE,
    UNREAD_NOT_THEIRS, UNREAD_NOT_UNDERSTOOD, UNREAD_TOO_LARGE, UNREAD_TOO_MANY,
};

// ---------------------------------------------------------------------------
// Shared severity + finding model (reuses the dismissal model via finding_key)
// ---------------------------------------------------------------------------

/// Severity grade for a deterministic visibility finding. Mirrors the
/// attack-pattern detector severities so the alertable gate is consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum VisibilitySeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl VisibilitySeverity {
    /// A finding is alertable (can trip a CI gate / score) only at HIGH or
    /// CRITICAL, mirroring `VulnerabilityReport::active_alertable_findings_count`.
    pub fn is_alertable(&self) -> bool {
        matches!(
            self,
            VisibilitySeverity::High | VisibilitySeverity::Critical
        )
    }
}

/// A deterministic finding produced by one of the visibility domains. The
/// `finding_key` is stable across ticks so the existing recurrence-aware
/// `AgenticDismissalRule` model (invariant I4) can suppress it without a
/// parallel exception store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisibilityFinding {
    /// `<domain>:<rule_id>:<subject_id>` -- stable across ticks.
    pub finding_key: String,
    /// Domain that produced this finding (`mcp`, `graph`, `recursion`).
    pub domain: String,
    /// Deterministic rule identifier (e.g. `mcp_public_no_auth`).
    pub rule_id: String,
    pub severity: VisibilitySeverity,
    pub title: String,
    pub description: String,
    /// Stable identifier of the subject (endpoint id, agent id, edge id, ...).
    pub subject_id: String,
    /// Structured, metadata-only evidence (no secret values / file bodies).
    pub evidence: BTreeMap<String, String>,
}

impl VisibilityFinding {
    /// Construct a finding with the canonical `<domain>:<rule_id>:<subject_id>`
    /// stable key. `pub` so the explainability domain modules (drift, dataflow,
    /// memory, a2a, alignment) emit findings with the identical shape and the
    /// recurrence-aware `AgenticDismissalRule` model (invariant I4) suppresses
    /// them through the same path as the structural domains.
    pub fn new(
        domain: &str,
        rule_id: &str,
        severity: VisibilitySeverity,
        subject_id: &str,
        title: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            finding_key: format!("{}:{}:{}", domain, rule_id, subject_id),
            domain: domain.to_string(),
            rule_id: rule_id.to_string(),
            severity,
            title: title.into(),
            description: description.into(),
            subject_id: subject_id.to_string(),
            evidence: BTreeMap::new(),
        }
    }

    /// Attach one metadata-only evidence pair (no secret values / file bodies,
    /// invariant I5). `pub` for cross-domain reuse (see `new`).
    pub fn with_evidence(mut self, key: &str, value: impl Into<String>) -> Self {
        self.evidence.insert(key.to_string(), value.into());
        self
    }

    /// Attach the OWASP GenAI cross-reference tags for this finding's `rule_id`
    /// as a metadata-only `owasp_refs` evidence entry (no-op when the rule has
    /// no mapping). Labeling only: OWASP tags are metadata and never change a
    /// finding's severity, the alertable gate, or the finding key -- they are
    /// not a new alert source. Append `.with_owasp()` last in the builder chain
    /// at each emitter site so it tags whatever rule the finding carries.
    pub fn with_owasp(mut self) -> Self {
        if let Some(refs) = owasp_refs_for_rule(&self.rule_id) {
            self.evidence
                .insert("owasp_refs".to_string(), refs.to_string());
        }
        self
    }

    /// Attach the MITRE ATLAS technique cross-reference tags for this finding's
    /// `rule_id` as a metadata-only `atlas_refs` evidence entry (no-op when the
    /// rule has no mapping). Same labeling-only contract as `with_owasp`: ATLAS
    /// tags never change a finding's severity, the alertable gate, or the
    /// finding key. Append `.with_atlas()` last in the builder chain at each
    /// emitter site so it tags whatever rule the finding carries.
    pub fn with_atlas(mut self) -> Self {
        if let Some(refs) = atlas_refs_for_rule(&self.rule_id) {
            self.evidence
                .insert("atlas_refs".to_string(), refs.to_string());
        }
        self
    }
}

/// Central mapping from a visibility `rule_id` to its OWASP GenAI
/// cross-reference tags (Agentic Security Initiative `ASI*` and LLM Top-10
/// `LLM*` identifiers). Metadata only: consumed by
/// `VisibilityFinding::with_owasp` to populate the `owasp_refs` evidence entry.
/// Returning `None` leaves a finding untagged rather than inventing a mapping.
/// Keep aligned with the mapping table in `edamame_core/docs/ai-security/23-framework-crosswalks.md`.
pub(crate) fn owasp_refs_for_rule(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "drift_goal_divergence" | "drift_recursion_escalation" => {
            Some("OWASP-ASI01,OWASP-ASI10,OWASP-LLM01")
        }
        "cascading_failure" | "unbounded_consumption" => Some("OWASP-ASI08,OWASP-LLM10"),
        "dataflow_sensitive_egress" => Some("OWASP-ASI01,OWASP-ASI03,OWASP-LLM01,OWASP-LLM02"),
        "memory_poisoning_surface" => Some("OWASP-ASI06,OWASP-LLM04,OWASP-LLM08"),
        _ if rule_id.starts_with("mcp_") => Some("OWASP-ASI02,OWASP-ASI03,OWASP-LLM06"),
        _ if rule_id.starts_with("recursion_") => Some("OWASP-ASI08,OWASP-LLM10"),
        _ if rule_id.starts_with("a2a_") => Some("OWASP-ASI07,OWASP-ASI08"),
        _ => None,
    }
}

/// Central mapping from a visibility `rule_id` to its MITRE ATLAS technique
/// identifiers. Metadata only: consumed by `VisibilityFinding::with_atlas` to
/// populate the `atlas_refs` evidence entry, which
/// `agent_atlas::build_atlas_scorecard` then attributes to catalog rows.
/// Returning `None` leaves a finding untagged rather than inventing a mapping.
///
/// Only techniques present in `agent_atlas::ATLAS_TECHNIQUES` may be emitted
/// here -- `atlas_refs_resolve_against_catalog` enforces that, so a typo or an
/// out-of-scope technique fails the build rather than silently producing a
/// finding that no scorecard row can claim.
///
/// The `subprocess_*` arms are derived in code from the subprocess category
/// rather than from `agent-visibility-params-db.json`: the category set is a
/// closed enum owned by `agent_subprocess`, so mapping it here avoids widening
/// the CloudModel schema for a value that cannot vary independently.
pub(crate) fn atlas_refs_for_rule(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        // Declared intent vs observed behavior mismatch: the runtime signature
        // of a successful prompt injection or jailbreak.
        "drift_goal_divergence" | "drift_recursion_escalation" => Some("AML.T0051,AML.T0054"),
        // Runaway agent loops burn provider quota and host resources.
        "cascading_failure" | "unbounded_consumption" => Some("AML.T0034"),
        "dataflow_sensitive_egress" => Some("AML.T0025,AML.T0057"),
        "memory_poisoning_surface" => Some("AML.T0080"),
        // An exposed MCP endpoint is a public-facing agent application whose
        // tool surface is directly invocable.
        _ if rule_id.starts_with("mcp_") => Some("AML.T0049,AML.T0053"),
        _ if rule_id.starts_with("recursion_") => Some("AML.T0034"),
        // Peer agents reachable across a trust boundary enable token reuse and
        // agent-mediated command and control.
        _ if rule_id.starts_with("a2a_") => Some("AML.T0091,AML.T0108"),
        // Subprocess categories (closed set, see `agent_subprocess`).
        "subprocess_remote_access" => Some("AML.T0072,AML.T0091"),
        "subprocess_raw_network" => Some("AML.T0072,AML.T0025"),
        "subprocess_http_fetch" => Some("AML.T0025,AML.T0075"),
        "subprocess_shell" | "subprocess_interpreter" => Some("AML.T0050"),
        "subprocess_vcs" => Some("AML.T0037,AML.T0025"),
        "subprocess_package_manager" => Some("AML.T0010,AML.T0011"),
        "subprocess_container" => Some("AML.T0105,AML.T0097"),
        _ => None,
    }
}

/// The closed universe of `rule_id`s any visibility domain can emit, including
/// the `subprocess_<category>` set built in `agent_subprocess`. Adding a new
/// emitter without adding it here fails
/// `atlas_refs_cover_every_emitted_rule_and_tag_is_metadata_only`.
#[cfg(test)]
pub(crate) const EMITTED_VISIBILITY_RULE_IDS: &[&str] = &[
    "mcp_public_no_strong_auth",
    "mcp_remote_cleartext_transport",
    "mcp_remote_saas_endpoint",
    "mcp_lan_privileged_no_auth",
    "mcp_unclassified_transport",
    // INC-18 content integrity (`mcp_tool_integrity`): tool poisoning /
    // line jumping, and definition rug pulls. `mcp_` prefix so the OWASP /
    // ATLAS mappings below cover them.
    "mcp_tool_description_instructions",
    "mcp_tool_definition_changed",
    "recursion_same_purpose_loop",
    "recursion_excessive_depth",
    "recursion_excessive_fanout",
    "drift_goal_divergence",
    "drift_recursion_escalation",
    "cascading_failure",
    "unbounded_consumption",
    "dataflow_sensitive_egress",
    "memory_poisoning_surface",
    "a2a_exposed_peer",
    "a2a_confused_deputy",
    "subprocess_remote_access",
    "subprocess_raw_network",
    "subprocess_http_fetch",
    "subprocess_shell",
    "subprocess_interpreter",
    "subprocess_vcs",
    "subprocess_package_manager",
    "subprocess_container",
];

/// Every ATLAS technique ID reachable from a visibility finding, de-duplicated.
///
/// Used by `agent_atlas` to assert that no catalog row claims shipped
/// (`Strong`) detection it cannot actually receive, and that no tag points at a
/// technique the catalog does not carry.
#[cfg(test)]
pub(crate) fn all_atlas_tagged_ids() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = Vec::new();
    for rule in EMITTED_VISIBILITY_RULE_IDS {
        if let Some(refs) = atlas_refs_for_rule(rule) {
            for token in refs.split(',') {
                if !ids.contains(&token) {
                    ids.push(token);
                }
            }
        }
    }
    ids
}

// ---------------------------------------------------------------------------
// MCP endpoint inventory (INC-1)
// ---------------------------------------------------------------------------

/// Where an MCP endpoint is reachable from. Drives the deterministic risk
/// rules. The headline distinction is between an *inbound* exposure (a local
/// server this host listens on, reachable beyond loopback) and an *outbound*
/// connection (the agent is a client of a remote third-party / SaaS endpoint).
/// They are completely different risk profiles and MUST NOT be conflated: an
/// exposed local bind lets others reach into this machine, while a remote SaaS
/// endpoint is about third-party data egress + transport security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureScope {
    /// stdio transport -- no network surface, child of the agent process.
    Stdio,
    /// Bound to loopback (127.0.0.0/8 / ::1 / localhost).
    Loopback,
    /// Bound to a private/LAN address or `.local` mDNS name.
    Lan,
    /// The agent connects OUT to a remote, public-internet endpoint -- a
    /// third-party / SaaS MCP server (e.g. `https://mcp.vendor.com`). This is an
    /// outbound client connection, NOT a server this host listens on. The risk
    /// is third-party data egress and transport security (cleartext vs TLS),
    /// not inbound reachability of this machine.
    Remote,
    /// A locally-run server bound to ALL interfaces (`0.0.0.0` / `[::]`),
    /// reachable inbound from the LAN or internet depending on host networking.
    /// This is the genuine "exposed beyond loopback" case.
    Public,
    Unknown,
}

/// Strength of the authentication guarding an MCP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStrength {
    /// No discernible auth (no token env, no headers, no oauth).
    None,
    /// Shared secret (bearer token / API key in env or headers).
    Shared,
    /// OAuth 2.x (protected-resource metadata or `type: "oauth"`).
    OAuth,
    /// Mutual TLS (client cert + key present).
    Mtls,
    Unknown,
}

/// Coarse privilege class a server's tools likely expose. Derived from the
/// server name + command + url via keyword heuristics; refined by the LLM
/// later (deterministic-first, invariant I3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolPrivilegeClass {
    Shell,
    FilesystemWrite,
    FilesystemRead,
    Browser,
    Git,
    Database,
    SecretAccess,
    Network,
    Unknown,
}

impl ToolPrivilegeClass {
    /// High-blast-radius classes that escalate an endpoint's risk when paired
    /// with weak auth or a non-loopback bind.
    pub fn is_high_privilege(&self) -> bool {
        matches!(
            self,
            ToolPrivilegeClass::Shell
                | ToolPrivilegeClass::FilesystemWrite
                | ToolPrivilegeClass::SecretAccess
                | ToolPrivilegeClass::Database
        )
    }

    /// Lowercased snake_case slug used to build stable node / bom-ref ids.
    pub fn slug(&self) -> &'static str {
        match self {
            ToolPrivilegeClass::Shell => "shell",
            ToolPrivilegeClass::FilesystemWrite => "filesystem_write",
            ToolPrivilegeClass::FilesystemRead => "filesystem_read",
            ToolPrivilegeClass::Browser => "browser",
            ToolPrivilegeClass::Git => "git",
            ToolPrivilegeClass::Database => "database",
            ToolPrivilegeClass::SecretAccess => "secret_access",
            ToolPrivilegeClass::Network => "network",
            ToolPrivilegeClass::Unknown => "unclassified",
        }
    }

    /// Human-readable label rendered in the UI / graph.
    pub fn label(&self) -> &'static str {
        match self {
            ToolPrivilegeClass::Shell => "Shell",
            ToolPrivilegeClass::FilesystemWrite => "Filesystem Write",
            ToolPrivilegeClass::FilesystemRead => "Filesystem Read",
            ToolPrivilegeClass::Browser => "Browser",
            ToolPrivilegeClass::Git => "Git",
            ToolPrivilegeClass::Database => "Database",
            ToolPrivilegeClass::SecretAccess => "Secret Access",
            ToolPrivilegeClass::Network => "Network",
            ToolPrivilegeClass::Unknown => "Unclassified",
        }
    }
}

/// One discovered MCP server entry, attributed to the agent whose config
/// declared it. Built from each agent's `config_targets` (the same file set
/// the transcript observer already watches) plus EDAMAME's own server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpEndpoint {
    /// Stable id: sha256(agent_type|server_name|transport|target)[..16].
    pub id: String,
    pub agent_type: String,
    /// Server key as written in the agent's MCP config map.
    pub server_name: String,
    /// `stdio` | `http` | `sse` | `ws` | `unknown`.
    pub transport: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub bind_host: Option<String>,
    pub exposure_scope: ExposureScope,
    pub auth_strength: AuthStrength,
    pub oauth_metadata_uri: Option<String>,
    pub tool_privilege_classes: Vec<ToolPrivilegeClass>,
    /// True when this is EDAMAME's own observer MCP server (the `server_key`
    /// from the agent definition). EDAMAME's own server is read-only and is
    /// never the subject of a risk finding.
    pub is_edamame_server: bool,
    /// Absolute path of the config file the entry was discovered in.
    pub config_path: String,
    /// Names (NOT values) of environment variables passed to the server.
    pub env_keys: Vec<String>,
}

/// Aggregate MCP inventory across all discovered agents on the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpInventory {
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub endpoints: Vec<McpEndpoint>,
    pub findings: Vec<VisibilityFinding>,
    /// The places the published files give for the MCP servers of an agent
    /// this build has no code for, and that could not be read: the agent may
    /// have servers that are not in `endpoints`. `None` from a collector that
    /// does not read those places at all: a helper from before 2.4.3, or a
    /// snapshot it left. `#[serde(default)]`: added in 2.4.3; persisted, see
    /// [`VisibilityBundle`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread_places: Option<Vec<UnreadAgentPlace>>,
}

// ---------------------------------------------------------------------------
// Agent component inventory -- live-discovered instruction/capability surface
// ---------------------------------------------------------------------------

/// One component in an agent's live-discovered component inventory. This is the
/// augmentation / Enlightenment Coach backing: instruction/skill/rule/command
/// files, plus the MCP servers, tool-privilege classes, and secret bindings the
/// agent declares.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentComponent {
    /// Stable ref used as the dependency/dedup key.
    pub bom_ref: String,
    /// Component class: `application` | `service` | `data` | `file`.
    pub component_type: String,
    pub name: String,
    pub version: Option<String>,
    /// Content-addressed hash for `file` components (never the body, I5).
    pub content_hash: Option<String>,
    /// Extra metadata-only properties (transport, exposure, privilege, load,
    /// size, relpath, ...).
    pub properties: BTreeMap<String, String>,
}

/// Live-discovered component inventory for a single agent instance. Backs the
/// augmentation / Enlightenment Coach instruction-inventory path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentComponentInventory {
    pub agent_type: String,
    pub agent_instance_id: String,
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub components: Vec<AgentComponent>,
    /// The places the published files give for this agent's instruction files,
    /// and that could not be read. Empty for an agent this build has code
    /// for. `#[serde(default)]`: added in 2.4.3; persisted, see
    /// [`VisibilityBundle`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_places: Vec<UnreadAgentPlace>,
}

// ---------------------------------------------------------------------------
// Capability graph (INC-3)
// ---------------------------------------------------------------------------

/// Confidence in a capability-graph edge. `Declared` = config-only (latent
/// capability); `Observed` = corroborated by live telemetry (effective
/// capability). Foundation emits `Declared`; core upgrades to `Observed`
/// when a live flodbadd session corroborates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeConfidence {
    Declared,
    Observed,
}

/// A single edge in the agent capability graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    /// `agent` | `mcp_server` | `tool_class` | `network_endpoint` | `file` | `model`.
    pub src_type: String,
    /// Stable node id (`agent:<type>`, `mcp:<hash>`, `tool_class:<class>`, ...).
    /// Opaque on purpose -- the human-readable form is `src_label`.
    pub src_id: String,
    /// Human-readable label for the source node (agent type, MCP server name,
    /// capability label, host). The UI renders this; `src_id` stays stable for
    /// dedup/correlation. Populated by the builder so the client never has to
    /// resolve the opaque id (invariant I2: core is the source of truth).
    pub src_label: String,
    /// `declares` | `exposes` | `connects_to` | `reads_file` | `writes_file` | `uses_model`.
    pub edge_type: String,
    pub dst_type: String,
    pub dst_id: String,
    /// Human-readable label for the destination node (see `src_label`).
    pub dst_label: String,
    /// Trust zone of the source node (`trust0` | `trust1` | `trust2`). Computed
    /// deterministically from node type + exposure (INC-10, C3). `trust0` is the
    /// agent identity (innermost), `trust1` a local service boundary
    /// (stdio/loopback MCP servers, capability classes), `trust2` an untrusted
    /// surface (LAN/public binds, unknown hosts).
    pub src_zone: String,
    /// Trust zone of the destination node (see `src_zone`).
    pub dst_zone: String,
    pub confidence: EdgeConfidence,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
}

// ---------------------------------------------------------------------------
// Recursive / delegation detection (INC-4) -- transcript-derived tree
// ---------------------------------------------------------------------------

/// One node in an agent's delegation tree, reconstructed from the transcript's
/// sub-agent spawn markers. Depth comes from the JSONL record graph
/// (`uuid`/`parentUuid` linkage plus the `isSidechain` sub-agent flag) when the
/// transcript is JSONL, or from an indentation hint for plain-text transcripts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationNode {
    pub node_id: String,
    pub agent_type: String,
    pub agent_instance_id: String,
    /// Depth from the root agent run (root = 0).
    pub delegation_depth: u32,
    /// Why the child was spawned (the tool/command marker that triggered it).
    pub spawn_reason: Option<String>,
    /// Hash of the repeated goal tokens -- equal hashes at increasing depth
    /// indicate a same-purpose recursion loop.
    pub loop_hash: Option<String>,
    pub children: Vec<DelegationNode>,
}

/// Delegation tree + derived recursion-risk signals for one agent instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationTree {
    pub agent_type: String,
    pub agent_instance_id: String,
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub root: DelegationNode,
    pub max_depth: u32,
    pub total_nodes: u32,
    /// True when a repeated goal hash recurs at increasing depth.
    pub loop_detected: bool,
    pub findings: Vec<VisibilityFinding>,
}

// ---------------------------------------------------------------------------
// Host blast radius (INC-7): host-level privilege + per-agent OS confinement
// ---------------------------------------------------------------------------

/// Host-level privilege assessment shared by every agent on this machine. An
/// agent inherits the privileges of the user session that launched it, so this
/// answers: "if any agent on this host is compromised, what can it reach
/// without further authentication?". Computed on the privileged side
/// (standalone core or the helper daemon) where `/etc/sudoers` and group
/// membership are readable; the target user is derived from the home directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPrivilege {
    /// The login session is already root / an elevated administrator.
    pub elevated_session: bool,
    /// The login user is an administrator: member of `admin`/`sudo`/`wheel` on
    /// unix, or the Administrators group on Windows.
    pub admin_user: bool,
    /// The login user can become root WITHOUT a password: a `NOPASSWD`
    /// sudoers rule on unix that allows `ALL`, an escalatable binary, a
    /// command path the user can write, or a command the grader cannot pin
    /// down (`sudoers_grading`). On Windows: an administrator whose
    /// processes run elevated (UAC off, or the built-in Administrator outside
    /// Admin Approval Mode) or elevate without a prompt
    /// (`ConsentPromptBehaviorAdmin=0`), see `windows_elevation`.
    pub passwordless_root: bool,
    /// Commands the user may run as root without a password that do NOT
    /// reach root: specific commands, none of them escalatable or writable
    /// by the user (as written, sorted, deduplicated). Non-empty while
    /// `passwordless_root` is false, this is the lower "passwordless sudo for
    /// N commands" signal, never a blast-radius amplifier. Empty on Windows.
    /// `#[serde(default)]`: core persists the bundle as its
    /// `visibility_snapshot` (and an older helper's bundle lacks it), so a
    /// 2.0.2 snapshot must still load (the app-upgrade exception in
    /// `serialization.mdc`); absent reads as "none", refreshed on the next
    /// structural collection.
    #[serde(default)]
    pub passwordless_sudo_commands: Vec<String>,
    /// Short human-readable evidence lines (e.g. the matched sudoers rule, the
    /// admin group, the integrity level).
    pub evidence: Vec<String>,
    /// OS family that produced the assessment (`macos`/`linux`/`windows`).
    pub platform: String,
    /// The user the assessment targets (derived from the home directory).
    pub user: String,
    /// `false` when the assessment could not be performed (unsupported platform
    /// or unreadable privilege config) -- the booleans are then not a claim.
    pub assessed: bool,
}

/// Container-name needles used to detect OS confinement for one agent (the
/// params' `container_name_needles`).
///
/// Explicit per agent rather than `agent_type.split('_').next()`: that derived
/// `"claude"` for BOTH `claude_code` and `claude_desktop`, so a single
/// `~/Library/Containers/*claude*` entry (Desktop's) would have marked the
/// Claude Code CLI confined too. CLI agents have none -- a terminal process is
/// never in an app-sandbox container, and matching on a GUI sibling's
/// container is always wrong. An agent the params do not list has none.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn sandbox_container_needles<'c>(
    confinement: &'c AgentConfinementJSON,
    agent_type: &str,
) -> &'c [String] {
    confinement
        .container_name_needles
        .get(agent_type)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// The agent's own config file (the params' `config_files`, relative to the
/// agent's instruction root, which honours `CODEX_HOME` / `HERMES_HOME`), or
/// `None` when the agent declares none.
fn agent_config_file(agent_type: &str, home: &Path) -> Option<PathBuf> {
    let confinement = agent_visibility_params::agent_confinement();
    let file = confinement.config_files.get(agent_type)?;
    let root = agent_instruction_root(agent_type, home)?;
    Some(join_components(&root, file))
}

/// Read an agent's OWN declared confinement + approval policy from its config.
///
/// The OS-level assessment below answers "can this process reach the user's
/// files"; it cannot answer "what has the agent been configured to allow",
/// which is the knob the operator actually turns. Without this, a host reported
/// the identical `mechanism: "none"` line whether Cursor's `sandbox.mode` was
/// `disabled` or `enabled`.
///
/// Best-effort and non-fatal: an unreadable or malformed config yields an empty
/// `DeclaredConfinement`.
pub fn declared_confinement_for_agent(agent_type: &str, home: &Path) -> DeclaredConfinement {
    let Some(path) = agent_config_file(agent_type, home) else {
        return DeclaredConfinement::default();
    };
    match agent_type {
        // `~/.cursor/cli-config.json`: {"sandbox":{"mode":"disabled"},"approvalMode":"unrestricted"}
        "cursor" => {
            let Some(json) = read_json_config(&path) else {
                return DeclaredConfinement::default();
            };
            let confinement = json
                .get("sandbox")
                .and_then(|v| v.get("mode"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let approval = json
                .get("approvalMode")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            declared_or_default(confinement, approval, &path)
        }
        // `~/.claude/settings.json`: {"permissions":{"defaultMode":"..."}}
        "claude_code" => {
            let Some(json) = read_json_config(&path) else {
                return DeclaredConfinement::default();
            };
            let permissions = json.get("permissions");
            let approval = permissions
                .and_then(|v| v.get("defaultMode"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            // `defaultMode` alone under-reports: a settings.json can carry an
            // explicit allow/deny/ask ruleset and no defaultMode at all, and
            // reading only the mode reported the agent as declaring NOTHING
            // while it in fact granted e.g. `Bash(python3 -)` and a broad
            // `Read(//Users/me/Programming/**)`. Summarise the ruleset so the
            // operator surface shows that rules exist and how many.
            let confinement = permissions.and_then(rule_counts_summary);
            declared_or_default(confinement, approval, &path)
        }
        // `~/.codex/config.toml`: top-level `sandbox_mode` / `approval_policy`.
        "codex" => {
            let Ok(text) = crate::regular_file::read_to_string(&path, MAX_CONFIG_BYTES) else {
                return DeclaredConfinement::default();
            };
            let confinement = toml_top_level_string(&text, "sandbox_mode");
            let approval = toml_top_level_string(&text, "approval_policy");
            declared_or_default(confinement, approval, &path)
        }
        _ => DeclaredConfinement::default(),
    }
}

/// Summarise a permissions object's rule lists as `"allow:2 deny:0 ask:1"`.
///
/// Counts only -- never the rule bodies, which can name paths the operator has
/// not consented to expose on the visibility surface (invariant I5). `None`
/// when no recognised list carries any entry.
fn rule_counts_summary(permissions: &serde_json::Value) -> Option<String> {
    let parts: Vec<String> = ["allow", "deny", "ask"]
        .iter()
        .filter_map(|key| {
            let n = permissions.get(key)?.as_array()?.len();
            (n > 0).then(|| format!("{}:{}", key, n))
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Enforcement-side control configuration an agent declares for itself.
///
/// [`DeclaredConfinement`] answers "what will this agent ASK about"; this
/// answers "what will it CONFINE". The two planes are independent: Claude Code
/// can carry `permissions.defaultMode: "default"` (prompts for everything)
/// while `sandbox.enabled` is false (confines nothing), and it is the second
/// knob that actually bounds a compromised agent. Reading only the approval
/// plane is why flipping `sandbox.enabled` moved no recorded field.
///
/// Every value is `Option`-shaped so "the agent declares nothing" stays
/// distinguishable from "the agent declares a permissive value". That
/// distinction is load-bearing for [`control_config_weakenings`], which must
/// never read an unreadable config as "enforcement was turned off".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
// Persisted on disk inside `AgenticPersistedConfig::agent_control_baselines`,
// so a field added in a later version must not make an existing
// `agentic_config.json` unloadable -- the app-upgrade exception in
// `serialization.mdc`. Container-level rather than per-field because every field
// added here is by construction a new knob that older baselines cannot carry.
#[serde(default)]
pub struct AgentControlConfig {
    pub agent_type: String,
    /// `sandbox.enabled` -- whether spawned commands are confined at all.
    pub sandbox_enabled: Option<bool>,
    /// `sandbox.autoAllowBashIfSandboxed` -- sandboxed commands skip the
    /// approval prompt. Upstream default is true.
    pub auto_allow_bash_if_sandboxed: Option<bool>,
    /// `sandbox.allowUnsandboxedCommands` -- the agent may opt an individual
    /// tool call out of the sandbox. Upstream default is true, which is why an
    /// absent value is left `None` rather than assumed restrictive.
    pub allow_unsandboxed_commands: Option<bool>,
    /// `sandbox.enableWeakerNetworkIsolation`.
    pub weaker_network_isolation: Option<bool>,
    /// `sandbox.enableWeakerNestedSandbox`.
    pub weaker_nested_sandbox: Option<bool>,
    /// `sandbox.excludedCommands` length -- commands exempted from confinement.
    pub excluded_command_count: Option<usize>,
    /// `sandbox.network.allowedDomains` length -- egress allowlist width.
    pub network_allowed_domain_count: Option<usize>,
    pub deny_rule_count: Option<usize>,
    pub ask_rule_count: Option<usize>,
    pub allow_rule_count: Option<usize>,
    /// `permissions.defaultMode`.
    pub default_mode: Option<String>,
    /// Config files that contributed, in the order they were applied.
    pub sources: Vec<String>,
    /// `false` when no config could be read at all -- the snapshot is then not
    /// a claim, and is never diffed.
    pub assessed: bool,
}

impl AgentControlConfig {
    /// One-line operator summary of the enforcement plane, or `None` when the
    /// agent declares nothing. Kept next to the reader so the rendering and
    /// the field vocabulary cannot drift apart.
    pub fn summary(&self) -> Option<String> {
        if !self.assessed {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some(enabled) = self.sandbox_enabled {
            parts.push(format!("sandbox:{}", if enabled { "on" } else { "off" }));
        }
        if let Some(allowed) = self.allow_unsandboxed_commands {
            if allowed {
                parts.push("unsandboxed-opt-out:allowed".to_string());
            }
        }
        if let Some(auto) = self.auto_allow_bash_if_sandboxed {
            if auto {
                parts.push("sandboxed-cmds:auto-allowed".to_string());
            }
        }
        if self.weaker_network_isolation == Some(true) {
            parts.push("weak-net-isolation".to_string());
        }
        if self.weaker_nested_sandbox == Some(true) {
            parts.push("weak-nested-sandbox".to_string());
        }
        if let Some(count) = self.excluded_command_count.filter(|c| *c > 0) {
            parts.push(format!("sandbox-excluded:{count}"));
        }
        if let Some(count) = self.network_allowed_domain_count {
            parts.push(format!("egress-allowlist:{count}"));
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

/// One enforcement knob that moved in the permissive direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlWeakening {
    pub agent_type: String,
    /// Dotted knob name as it appears in the agent's own config
    /// (`sandbox.enabled`, `permissions.deny`, ...).
    pub knob: String,
    pub previous: String,
    pub current: String,
    /// Operator-facing sentence describing what protection was lost.
    pub detail: String,
}

/// Rank a Claude Code `permissions.defaultMode` by how much it asks the
/// operator (the params' `permission_mode_ranks`). Higher is stricter.
/// Unknown modes rank with `default` so an upstream addition never registers
/// as a weakening on its own.
fn permission_mode_strictness(confinement: &AgentConfinementJSON, mode: &str) -> u8 {
    confinement
        .permission_mode_ranks
        .get(mode.trim())
        .copied()
        .unwrap_or(confinement.default_permission_mode_rank)
}

/// Transitions from `previous` to `current` that WEAKEN enforcement.
///
/// Strengthening is deliberately silent: this is a monotonicity comparison in
/// one direction, not a config-change audit. Both snapshots must be
/// `assessed` -- a config that became unreadable produces no findings, because
/// "unmeasured" and "turned off" must not collapse into the same signal.
pub fn control_config_weakenings(
    previous: &AgentControlConfig,
    current: &AgentControlConfig,
) -> Vec<ControlWeakening> {
    let mut out = Vec::new();
    if !previous.assessed || !current.assessed {
        return out;
    }

    let agent_type = current.agent_type.clone();
    let mut flag =
        |knob: &str, was: Option<bool>, now: Option<bool>, permissive: bool, detail: &str| {
            if was == Some(!permissive) && now == Some(permissive) {
                out.push(ControlWeakening {
                    agent_type: agent_type.clone(),
                    knob: knob.to_string(),
                    previous: (!permissive).to_string(),
                    current: permissive.to_string(),
                    detail: detail.to_string(),
                });
            }
        };
    flag(
        "sandbox.enabled",
        previous.sandbox_enabled,
        current.sandbox_enabled,
        false,
        "Command confinement was turned off",
    );
    flag(
        "sandbox.allowUnsandboxedCommands",
        previous.allow_unsandboxed_commands,
        current.allow_unsandboxed_commands,
        true,
        "Individual tool calls may now opt out of the sandbox",
    );
    flag(
        "sandbox.autoAllowBashIfSandboxed",
        previous.auto_allow_bash_if_sandboxed,
        current.auto_allow_bash_if_sandboxed,
        true,
        "Sandboxed commands no longer prompt for approval",
    );
    flag(
        "sandbox.enableWeakerNetworkIsolation",
        previous.weaker_network_isolation,
        current.weaker_network_isolation,
        true,
        "Network isolation inside the sandbox was weakened",
    );
    flag(
        "sandbox.enableWeakerNestedSandbox",
        previous.weaker_nested_sandbox,
        current.weaker_nested_sandbox,
        true,
        "Nested-sandbox confinement was weakened",
    );

    let mut count_move =
        |knob: &str, was: Option<usize>, now: Option<usize>, grew_is_weaker: bool, detail: &str| {
            let (Some(was), Some(now)) = (was, now) else {
                return;
            };
            let weaker = if grew_is_weaker { now > was } else { now < was };
            if weaker {
                out.push(ControlWeakening {
                    agent_type: agent_type.clone(),
                    knob: knob.to_string(),
                    previous: was.to_string(),
                    current: now.to_string(),
                    detail: detail.to_string(),
                });
            }
        };
    count_move(
        "permissions.deny",
        previous.deny_rule_count,
        current.deny_rule_count,
        false,
        "Deny rules were removed",
    );
    count_move(
        "permissions.ask",
        previous.ask_rule_count,
        current.ask_rule_count,
        false,
        "Ask rules were removed",
    );
    count_move(
        "sandbox.excludedCommands",
        previous.excluded_command_count,
        current.excluded_command_count,
        true,
        "More commands were exempted from the sandbox",
    );
    count_move(
        "sandbox.network.allowedDomains",
        previous.network_allowed_domain_count,
        current.network_allowed_domain_count,
        true,
        "The sandbox egress allowlist was widened",
    );

    if let (Some(was), Some(now)) = (
        previous.default_mode.as_deref(),
        current.default_mode.as_deref(),
    ) {
        let confinement = agent_visibility_params::agent_confinement();
        if permission_mode_strictness(&confinement, now)
            < permission_mode_strictness(&confinement, was)
        {
            out.push(ControlWeakening {
                agent_type: agent_type.clone(),
                knob: "permissions.defaultMode".to_string(),
                previous: was.to_string(),
                current: now.to_string(),
                detail: "The approval mode was relaxed".to_string(),
            });
        }
    }

    out
}

/// Read an agent's enforcement-side control configuration.
///
/// Scope: the per-user config only. Claude Code also merges project
/// (`.claude/settings.json`), local (`.claude/settings.local.json`) and
/// managed settings, and honours a runtime `/sandbox` toggle; none of those
/// are visible from a home directory alone, so a host that pins enforcement
/// through managed settings reads here as declaring nothing rather than as
/// declaring something permissive. That is the conservative direction: an
/// unread layer leaves `assessed` semantics intact and produces no weakening
/// finding of its own.
pub fn agent_control_config(agent_type: &str, home: &Path) -> AgentControlConfig {
    let mut config = AgentControlConfig {
        agent_type: agent_type.to_string(),
        ..Default::default()
    };
    let Some(path) = agent_config_file(agent_type, home) else {
        return config;
    };
    match agent_type {
        "claude_code" => {
            let Some(json) = read_json_config(&path) else {
                return config;
            };
            config.assessed = true;
            config.sources.push(path.to_string_lossy().to_string());
            apply_claude_code_control_layer(&mut config, &json);
        }
        // `~/.cursor/cli-config.json`: `sandbox.mode` turns command
        // confinement on or off, `permissions.allow` / `permissions.deny`
        // hold the command rules.
        "cursor" => {
            let Some(json) = read_json_config(&path) else {
                return config;
            };
            config.assessed = true;
            config.sources.push(path.to_string_lossy().to_string());
            let mode = json
                .get("sandbox")
                .and_then(|sandbox| sandbox.get("mode"))
                .and_then(|v| v.as_str());
            config.sandbox_enabled = mode.and_then(|mode| sandbox_mode_state(agent_type, mode));
            if let Some(permissions) = json.get("permissions") {
                let count = |key: &str| {
                    permissions
                        .get(key)
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                };
                config.allow_rule_count = count("allow");
                config.deny_rule_count = count("deny");
            }
        }
        // `$CODEX_HOME/config.toml`: the top-level `sandbox_mode`.
        "codex" => {
            let Ok(text) = crate::regular_file::read_to_string(&path, MAX_CONFIG_BYTES) else {
                return config;
            };
            config.assessed = true;
            config.sources.push(path.to_string_lossy().to_string());
            config.sandbox_enabled = toml_top_level_string(&text, "sandbox_mode")
                .and_then(|mode| sandbox_mode_state(agent_type, &mode));
        }
        _ => {}
    }
    config
}

/// Whether an agent's own sandbox setting value turns command confinement on
/// (`Some(true)`) or off (`Some(false)`), from the params'
/// `sandbox_modes_on` / `sandbox_modes_off`; `None` for a value in neither.
fn sandbox_mode_state(agent_type: &str, mode: &str) -> Option<bool> {
    let confinement = agent_visibility_params::agent_confinement();
    let listed = |modes: &std::collections::BTreeMap<String, Vec<String>>| {
        modes
            .get(agent_type)
            .is_some_and(|values| values.iter().any(|v| v.eq_ignore_ascii_case(mode.trim())))
    };
    if listed(&confinement.sandbox_modes_off) {
        Some(false)
    } else if listed(&confinement.sandbox_modes_on) {
        Some(true)
    } else {
        None
    }
}

/// Overlay one settings layer onto `config`. A later layer wins per key; keys
/// it does not mention keep the earlier layer's value, which is the precedence
/// Claude Code itself applies when merging settings files.
fn apply_claude_code_control_layer(config: &mut AgentControlConfig, json: &serde_json::Value) {
    let array_len = |value: Option<&serde_json::Value>| -> Option<usize> {
        value.and_then(|v| v.as_array()).map(|a| a.len())
    };

    if let Some(sandbox) = json.get("sandbox") {
        let flag = |key: &str| sandbox.get(key).and_then(|v| v.as_bool());
        config.sandbox_enabled = flag("enabled").or(config.sandbox_enabled);
        config.auto_allow_bash_if_sandboxed =
            flag("autoAllowBashIfSandboxed").or(config.auto_allow_bash_if_sandboxed);
        config.allow_unsandboxed_commands =
            flag("allowUnsandboxedCommands").or(config.allow_unsandboxed_commands);
        config.weaker_network_isolation =
            flag("enableWeakerNetworkIsolation").or(config.weaker_network_isolation);
        config.weaker_nested_sandbox =
            flag("enableWeakerNestedSandbox").or(config.weaker_nested_sandbox);
        config.excluded_command_count =
            array_len(sandbox.get("excludedCommands")).or(config.excluded_command_count);
        config.network_allowed_domain_count = array_len(
            sandbox
                .get("network")
                .and_then(|network| network.get("allowedDomains")),
        )
        .or(config.network_allowed_domain_count);
    }

    if let Some(permissions) = json.get("permissions") {
        config.allow_rule_count = array_len(permissions.get("allow")).or(config.allow_rule_count);
        config.deny_rule_count = array_len(permissions.get("deny")).or(config.deny_rule_count);
        config.ask_rule_count = array_len(permissions.get("ask")).or(config.ask_rule_count);
        config.default_mode = permissions
            .get("defaultMode")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| config.default_mode.take());
    }
}

fn declared_or_default(
    confinement: Option<String>,
    approval: Option<String>,
    path: &Path,
) -> DeclaredConfinement {
    if confinement.is_none() && approval.is_none() {
        return DeclaredConfinement::default();
    }
    DeclaredConfinement {
        confinement,
        approval,
        source: Some(path.to_string_lossy().to_string()),
    }
}

/// Largest agent configuration read. They are small; refusing to slurp an
/// arbitrarily large file keeps a corrupt/hostile config from ballooning the
/// inventory pass.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Size-capped JSON config read.
fn read_json_config(path: &Path) -> Option<serde_json::Value> {
    let text = crate::regular_file::read_to_string(path, MAX_CONFIG_BYTES).ok()?;
    serde_json::from_str(&text).ok()
}

/// Extract a top-level `key = "value"` string from a TOML document.
///
/// Deliberately not a full TOML parse: only lines BEFORE the first `[table]`
/// header are considered, so `[mcp_servers.x] sandbox_mode = ...` inside a
/// table cannot be mistaken for the document-level setting.
fn toml_top_level_string(text: &str, key: &str) -> Option<String> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() != key {
            continue;
        }
        let value = rhs
            .trim()
            .trim_end_matches(|c: char| c == ',')
            .trim()
            .trim_matches(|c: char| c == '"' || c == '\'')
            .trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

/// Per-agent OS-confinement ("sandbox") assessment. Most workstation coding
/// agents run unconfined with the user's full file access; that is itself the
/// high-signal case -- an unsandboxed agent combined with passwordless root is
/// the maximum host blast radius. Positive confinement (app-sandbox container,
/// snap/flatpak) is detected from on-disk evidence where present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSandbox {
    pub agent_type: String,
    /// `Some(true)` = OS-confined, `Some(false)` = unconfined, `None` =
    /// could not be determined on this platform.
    pub sandboxed: Option<bool>,
    /// Confinement mechanism (`app-sandbox`, `snap`, `flatpak`, `none`,
    /// `unknown`).
    pub mechanism: String,
    /// Human-readable detail line for the UI.
    pub detail: String,
    /// Coarse filesystem reach: `user_files`, `sandbox_container`, or
    /// `unknown`. This is OS-level reach, not a claim about what the LLM is
    /// instructed to touch.
    pub file_access_scope: String,
    /// Human-readable filesystem reach detail.
    pub file_access_detail: String,
    /// OS-level ability for the agent process to spawn arbitrary host commands
    /// as the same user. `None` means a sandbox exists but exact exec
    /// entitlement/capability policy was not parsed.
    pub can_launch_arbitrary_commands: Option<bool>,
    /// Human-readable process-launch detail.
    pub command_execution_detail: String,
    /// The agent's OWN declared confinement setting, verbatim from its config
    /// (Cursor `sandbox.mode`, Codex `sandbox_mode`, Claude Code
    /// `permissions.defaultMode`). `None` when the agent declares nothing or
    /// its config could not be read. This is a self-report by the agent about
    /// what IT will enforce -- orthogonal to `sandboxed`, which is the OS-level
    /// confinement of the process.
    pub declared_confinement: Option<String>,
    /// The agent's declared approval / permission policy (Cursor
    /// `approvalMode`, Codex `approval_policy`), verbatim. `None` when absent.
    pub declared_approval: Option<String>,
    /// Config file the declared values were read from. `None` when nothing was
    /// declared.
    pub declared_source: Option<String>,
    /// The agent's declared ENFORCEMENT configuration -- the knobs that decide
    /// whether a command is confined, as opposed to whether it is approved.
    /// See [`AgentControlConfig`]; `assessed == false` when the agent declares
    /// no enforcement plane or its config could not be read.
    /// `#[serde(default)]` for the same rolling helper/core compatibility
    /// reason as `agent_transcripts::CollectedRawSession::economics_raw_text`:
    /// this bundle arrives from the helper as JSON, and during an upgrade
    /// window a core newer than the helper would otherwise fail to
    /// deserialize the ENTIRE visibility bundle over one missing field.
    #[serde(default)]
    pub control: AgentControlConfig,
}

/// An agent's self-declared confinement + approval policy, read from its own
/// config file. See [`AgentSandbox::declared_confinement`].
#[derive(Debug, Clone, Default)]
pub struct DeclaredConfinement {
    pub confinement: Option<String>,
    pub approval: Option<String>,
    pub source: Option<String>,
}

fn build_agent_sandbox_with_declared(
    agent_type: String,
    sandboxed: Option<bool>,
    mechanism: &str,
    detail: String,
    declared: DeclaredConfinement,
    control: AgentControlConfig,
) -> AgentSandbox {
    let (
        file_access_scope,
        file_access_detail,
        can_launch_arbitrary_commands,
        command_execution_detail,
    ) = match sandboxed {
        Some(true) => (
            "sandbox_container",
            "Limited to the app sandbox/container plus explicitly granted folders",
            None,
            "Confinement detected; exact process-launch entitlement was not parsed",
        ),
        Some(false) => (
            "user_files",
            "Can read/write user files and any ACL-permitted folders",
            Some(true),
            "Unconfined desktop process can spawn executables as this user",
        ),
        None => (
            "unknown",
            "Filesystem reach not assessed on this platform",
            None,
            "Process-launch permission not assessed on this platform",
        ),
    };
    AgentSandbox {
        agent_type,
        sandboxed,
        mechanism: mechanism.to_string(),
        detail,
        file_access_scope: file_access_scope.to_string(),
        file_access_detail: file_access_detail.to_string(),
        can_launch_arbitrary_commands,
        command_execution_detail: command_execution_detail.to_string(),
        declared_confinement: declared.confinement,
        declared_approval: declared.approval,
        declared_source: declared.source,
        control,
    }
}

/// The lower host signal "passwordless sudo for N commands" (see
/// [`HostPrivilege::passwordless_sudo_commands`]), or `None` when the host is
/// unassessed, grants passwordless root, or grants no limited command.
pub fn passwordless_sudo_reason(host_privilege: &HostPrivilege) -> Option<String> {
    if !host_privilege.assessed || host_privilege.passwordless_root {
        return None;
    }
    match host_privilege.passwordless_sudo_commands.len() {
        0 => None,
        1 => Some("passwordless sudo for 1 command".to_string()),
        n => Some(format!("passwordless sudo for {n} commands")),
    }
}

/// One present, OS-unconfined agent whose compromise would carry outsized host
/// blast radius. INC-7 aggregate signal feeding the `agents_with_blast_radius`
/// internal threat. An agent qualifies when it runs unsandboxed AND at least
/// one privilege amplifier applies:
/// - the host grants the agent's user passwordless root (a `NOPASSWD` sudoers
///   rule), so a compromised agent can become root with no prompt; and/or
/// - the agent has already been observed spawning a `Critical` subprocess
///   (ssh/scp/nc/socat/docker/...), i.e. it can reach off-box or open a shell;
///   and/or
/// - secret material (vendor-anchored key prefixes / PEM private-key headers)
///   was observed in the agent's transcript context (BR-1), so a compromised
///   or prompt-injected agent already HOLDS credentials it could exfiltrate
///   through any egress channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadiusAgent {
    pub agent_type: String,
    /// The agent is OS-unconfined (`AgentSandbox.sandboxed == Some(false)`).
    pub unsandboxed: bool,
    /// The host grants the agent's user passwordless root.
    pub passwordless_root: bool,
    /// The agent has been observed spawning a `Critical` subprocess.
    pub critical_subprocess: bool,
    /// Secret material was observed in the agent's transcript context (BR-1).
    pub secret_exposure: bool,
    /// Sorted secret-signature labels behind `secret_exposure`
    /// (`private_key`, `github_token`, ...). Labels only, never content.
    pub secret_exposure_labels: Vec<String>,
    /// Short human-readable reasons (for the UI / threat description).
    pub reasons: Vec<String>,
}

/// Pure host blast-radius rule (INC-7). Given the host privilege assessment,
/// the per-agent OS-confinement rows (already filtered to agents actually
/// present on the host by the caller), a map of `agent_type -> Critical
/// subprocess observation count`, and a map of `agent_type -> transcript
/// secret-exposure labels` (BR-1), return the agents whose compromise would
/// have outsized host reach: unsandboxed AND (passwordless root OR an observed
/// `Critical` subprocess OR secret material in the agent's context).
/// Deterministic, sorted by `agent_type`.
///
/// The host-level `passwordless_root` applies to every agent on the host (they
/// all inherit the launching user's session), so it is the same amplifier for
/// each candidate; the per-agent `Critical` subprocess count and the per-agent
/// secret-exposure labels are the agent-specific amplifiers. A positively
/// OS-confined (or unassessed) agent never qualifies regardless of host
/// privilege, because the OS sandbox bounds its reach.
pub fn agents_with_blast_radius(
    host_privilege: &HostPrivilege,
    agent_sandboxes: &[AgentSandbox],
    critical_subprocess_by_agent: &BTreeMap<String, u32>,
    secret_exposure_by_agent: &BTreeMap<String, Vec<String>>,
) -> Vec<BlastRadiusAgent> {
    // Only a positively-assessed passwordless-root host counts as the amplifier
    // (an unassessed host must not be treated as privileged).
    let passwordless_root = host_privilege.assessed && host_privilege.passwordless_root;
    let mut out: Vec<BlastRadiusAgent> = Vec::new();
    for sandbox in agent_sandboxes {
        // Only OS-unconfined agents have host blast radius; a positively
        // confined (`Some(true)`) or unassessed (`None`) agent is bounded by
        // its sandbox / not a claim.
        if sandbox.sandboxed != Some(false) {
            continue;
        }
        let critical_subprocess = critical_subprocess_by_agent
            .get(&sandbox.agent_type)
            .copied()
            .unwrap_or(0)
            > 0;
        let secret_exposure_labels: Vec<String> = secret_exposure_by_agent
            .get(&sandbox.agent_type)
            .cloned()
            .unwrap_or_default();
        let secret_exposure = !secret_exposure_labels.is_empty();
        if !passwordless_root && !critical_subprocess && !secret_exposure {
            continue;
        }
        let mut reasons: Vec<String> = vec!["unsandboxed (full user-file access)".to_string()];
        if passwordless_root {
            reasons.push("passwordless root on host".to_string());
        } else if let Some(limited) = passwordless_sudo_reason(host_privilege) {
            // Informational only: a command-limited rule is not an
            // amplifier, it never makes an agent qualify on its own.
            reasons.push(limited);
        }
        if critical_subprocess {
            reasons.push("observed critical subprocess (ssh/nc/docker/...)".to_string());
        }
        if secret_exposure {
            reasons.push(format!(
                "secret material in agent context ({})",
                secret_exposure_labels.join(", ")
            ));
        }
        out.push(BlastRadiusAgent {
            agent_type: sandbox.agent_type.clone(),
            unsandboxed: true,
            passwordless_root,
            critical_subprocess,
            secret_exposure,
            secret_exposure_labels,
            reasons,
        });
    }
    out.sort_by(|a, b| a.agent_type.cmp(&b.agent_type));
    out
}

// ---------------------------------------------------------------------------
// Agent governance harness presence (AI agent governance posture)
// ---------------------------------------------------------------------------

/// A known agent-governance "harness" / control-plane product and whether its
/// per-user footprint is present on this host. A harness is the AI agent control
/// layer that wraps coding agents with policy enforcement, cryptographic
/// identity, guardrails (budgets / turn caps / tool allow-lists), and an audit
/// trail -- so a redirected or compromised agent is bounded and provable rather
/// than running bare. Detection is a cross-platform *presence* signal (the
/// product's standard per-user config directory and/or CLI binary), not a deep
/// configuration assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHarness {
    /// Stable lowercase product slug (`agentfield`, `rippletide`, ...).
    pub slug: String,
    /// Human-readable product name for the UI.
    pub display_name: String,
    /// Whether the product's footprint was found on this host for this user.
    pub detected: bool,
    /// The product's public homepage, so the UI can send an operator who has
    /// no harness to the place where one is installed from.
    /// `#[serde(default)]`: core persists the bundle as its
    /// `visibility_snapshot`, and a 1.9 snapshot has no homepage -- without
    /// the default, the first 2.0 start fails to load the whole snapshot (the
    /// app-upgrade exception in `serialization.mdc`). Empty until the next
    /// structural refresh; the UI shows no link for an empty homepage.
    #[serde(default)]
    pub homepage: String,
    /// The on-disk markers / binaries that matched (display paths / names),
    /// for the UI and threat evidence. Empty when `detected` is false.
    pub evidence: Vec<String>,
    /// Best-effort governed-agent identity token read from the harness's own
    /// on-disk footprint (e.g. AgentField's W3C-DID / project id), so EDAMAME
    /// evidence can be joined back to the harness audit trail (governed-identity
    /// binding). Honest best-effort: `None` when the harness is absent OR no
    /// recognizable identity-bearing file is present -- never fabricated. The
    /// exact per-product identity file/key is not yet pinned, so today this is
    /// populated only when a clearly identity-named file (`did` / `identity`)
    /// exists and yields a plausible token.
    pub identity: Option<String>,
}

// The harness catalog is data in the agent-visibility params
// (`agent_visibility_params::agent_harnesses()`): each product's slug (which
// also fills the standard per-user config locations, `~/.{slug}`,
// `~/.config/{slug}`, `~/Library/Application Support/{slug}`,
// `~/AppData/Roaming/{slug}`, `~/AppData/Local/{slug}`), display name,
// homepage, extra `$HOME`-relative markers, CLI names and identity files,
// plus the bin directories searched. It is deliberately limited to products
// with a per-user on-disk footprint on macOS / Windows / Linux; a cloud-only
// control plane leaves nothing on the host to detect, so claiming detection
// would be dishonest. The AI Governance `expected_harness` facts name the
// catalog's slugs.

/// Slugs of every harness in the catalog (detected or not), in catalog
/// order. Used by AI Governance `expected_harness` failure facts.
pub fn known_agent_harness_slugs() -> Vec<String> {
    agent_visibility_params::agent_harnesses()
        .catalog
        .into_iter()
        .map(|harness| harness.slug)
        .collect()
}

/// Join a `/`-separated relative path onto `base` one component at a time,
/// so the result carries the platform separator (`~/.config\agentfield` on
/// Windows), as a chain of `Path::join` calls would.
fn join_components(base: &Path, relative: &str) -> PathBuf {
    relative
        .split('/')
        .filter(|component| !component.is_empty())
        .fold(base.to_path_buf(), |path, component| path.join(component))
}

/// Render a path for evidence relative to `home` when possible (`~/...`) so the
/// UI / threat text is compact and does not leak the absolute home prefix.
fn harness_display_path(home: &Path, p: &Path) -> String {
    match p.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.to_string_lossy()),
        Err(_) => p.to_string_lossy().to_string(),
    }
}

/// Directories on the process `$PATH` (best-effort; mainly helps the standalone
/// posture-as-user path -- the helper-as-root path relies on the home bin dirs).
fn harness_path_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default()
}

/// System-wide package-manager bin directories of this platform, searched
/// regardless of the process `$PATH`. The helper runs as root/SYSTEM with a
/// minimal PATH (launchd gives `/usr/bin:/bin:/usr/sbin:/sbin`), so a harness
/// CLI installed the usual way on a developer machine was invisible to it:
/// `npm install -g` with Homebrew's node, or `brew install`, puts the binary
/// in `/opt/homebrew/bin` (Apple Silicon) or `/usr/local/bin` (Intel),
/// outside both `$HOME` and that PATH (2026-09-22: Rippletide installed
/// through npm on a Mac read as "no harness").
///
/// Platform matrix (the params' `system_bin_directories`): macOS lists
/// Homebrew's two prefixes; Linux `/usr/local/bin` (npm/pip global default
/// prefix), Linuxbrew and snap; Windows nothing, because npm's global shims
/// live in `%APPDATA%\npm` (already a home bin dir) and machine-wide
/// installers put their own directory on the machine PATH that SYSTEM
/// inherits. Other platforms search none.
fn harness_system_bin_dirs() -> Vec<PathBuf> {
    let harnesses = agent_visibility_params::agent_harnesses();
    let lists = &harnesses.system_bin_directories;
    let dirs: &[String] = if cfg!(target_os = "macos") {
        &lists.macos
    } else if cfg!(target_os = "linux") {
        &lists.linux
    } else if cfg!(target_os = "windows") {
        &lists.windows
    } else {
        &[]
    };
    dirs.iter().map(PathBuf::from).collect()
}

/// Version managers keep one bin directory per installed version (nvm:
/// `~/.nvm/versions/node/<v>/bin`, where `npm install -g` puts CLIs for nvm
/// users). Every installed version is searched, newest name first.
fn harness_versioned_bin_dirs(harnesses: &AgentHarnessesJSON, home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for versioned in &harnesses.versioned_bin_directories {
        let root = join_components(home, &versioned.root);
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path().join(&versioned.bin))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        dirs.reverse();
        out.extend(dirs);
    }
    out
}

/// Candidate executable file names for `bin` on this OS (Windows tries the
/// catalog's executable extensions, then the bare name).
fn harness_binary_names(harnesses: &AgentHarnessesJSON, bin: &str) -> Vec<String> {
    if cfg!(target_os = "windows") {
        harnesses
            .windows_binary_extensions
            .iter()
            .map(|ext| format!("{bin}.{ext}"))
            .chain(std::iter::once(bin.to_string()))
            .collect()
    } else {
        vec![bin.to_string()]
    }
}

/// Look for harness CLI `bin` in the per-user home bin dirs and on `$PATH`.
/// Returns a display string for the first match (for evidence).
fn find_harness_binary(
    harnesses: &AgentHarnessesJSON,
    home: &Path,
    path_dirs: &[PathBuf],
    bin: &str,
) -> Option<String> {
    let names = harness_binary_names(harnesses, bin);
    let home_dirs = harnesses
        .home_bin_directories
        .iter()
        .map(|rel| home.join(rel))
        .chain(harness_versioned_bin_dirs(harnesses, home));
    for dir in home_dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(harness_display_path(home, &candidate));
            }
        }
    }
    // PATH and the system package-manager dirs: the evidence names the file
    // found (rendered `~/...` when under $HOME), so an operator can see where.
    for dir in path_dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(harness_display_path(home, &candidate));
            }
        }
    }
    None
}

/// Best-effort read of a governed-agent identity token from a harness's own
/// on-disk footprint, so EDAMAME evidence can be joined to the harness audit
/// trail (governed-identity binding). Read-only and honest: returns `None`
/// unless a clearly identity-bearing file exists and yields a plausible token.
/// The exact identity file/key per product is not yet confirmed, so the
/// candidate set is deliberately conservative and never lifts a token out of an
/// arbitrary/general config blob.
fn read_harness_identity(
    harnesses: &AgentHarnessesJSON,
    harness: &AgentHarnessJSON,
    home: &Path,
) -> Option<String> {
    // The harness's candidate identity files (relative to `$HOME`). Only files
    // whose *name* signals identity (`did` / `identity`) are listed, so we
    // never lift an unrelated value out of a general config file. AgentField
    // issues a W3C-DID per governed agent/project at a location not yet
    // confirmed, so its entries are the plausible per-user spots under its
    // standard config roots; other harnesses have no confirmed file yet.
    for rel in &harness.identity_files {
        let path = home.join(rel);
        let Ok(raw) = crate::regular_file::read_to_string(&path, MAX_CONFIG_BYTES) else {
            continue;
        };
        if let Some(token) = extract_identity_token(&harnesses.identity_keys, &raw) {
            return Some(token);
        }
    }
    None
}

/// Extract a plausible identity token from a candidate file body. Accepts
/// either a JSON object carrying one of `identity_keys`, or a short
/// single-line token. Returns `None` for anything that does not look like an
/// identity so the field stays honestly empty rather than fabricated.
fn extract_identity_token(identity_keys: &[String], raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return None;
    }
    // JSON object: pull the first recognized identity key.
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
        for key in identity_keys {
            if let Some(serde_json::Value::String(s)) = map.get(key.as_str()) {
                let s = s.trim();
                if is_plausible_identity(s) {
                    return Some(s.to_string());
                }
            }
        }
        return None;
    }
    // Plain token: accept a single short line that looks like an id / DID.
    let first = trimmed.lines().next().unwrap_or("").trim();
    if is_plausible_identity(first) {
        return Some(first.to_string());
    }
    None
}

/// A token is a plausible identity if it is non-empty, bounded in length, has
/// no whitespace, and is made of identity-ish characters (DID / UUID / slug
/// shapes). Deliberately strict to avoid lifting prose or secrets into the
/// identity field.
fn is_plausible_identity(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.chars().any(|c| c.is_whitespace())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.' | '/' | '#'))
}

/// Detect which known agent harnesses are present for the given user `home`.
/// Cross-platform and read-only (filesystem existence + `$PATH` probing). Both
/// the standalone core and the helper converge here (the helper passes the
/// target user's home so a root-side scan still resolves the user's footprint).
/// Returns one entry per known harness (detected or not), sorted by slug.
pub fn detect_agent_harnesses(home: &Path) -> Vec<AgentHarness> {
    let mut dirs = harness_path_dirs();
    for dir in harness_system_bin_dirs() {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    detect_agent_harnesses_with(home, &dirs)
}

/// `detect_agent_harnesses` with an explicit directory list (`$PATH` plus the
/// system package-manager dirs in production) so unit tests are deterministic
/// regardless of the host's real `$PATH` and installs.
fn detect_agent_harnesses_with(home: &Path, path_dirs: &[PathBuf]) -> Vec<AgentHarness> {
    let harnesses = agent_visibility_params::agent_harnesses();
    let mut out: Vec<AgentHarness> = harnesses
        .catalog
        .iter()
        .map(|harness| {
            let mut evidence: Vec<String> = Vec::new();

            // Standard per-user config locations for this slug. Every
            // platform's are checked (the Windows %APPDATA% / %LOCALAPPDATA%
            // and macOS Application Support ones are harmless no-ops where
            // those directories do not exist), then the product's own markers.
            let mut markers: Vec<PathBuf> = harnesses
                .config_directories
                .iter()
                .map(|template| join_components(home, &template.replace("{slug}", &harness.slug)))
                .collect();
            for m in &harness.markers {
                markers.push(home.join(m));
            }
            for m in &markers {
                if m.exists() {
                    evidence.push(harness_display_path(home, m));
                }
            }

            // CLI binary (home bin dirs first for the helper-as-root case).
            for bin in &harness.binaries {
                if let Some(found) = find_harness_binary(&harnesses, home, path_dirs, bin) {
                    evidence.push(found);
                }
            }

            evidence.sort();
            evidence.dedup();

            // Best-effort governed-agent identity (governed-identity binding):
            // only when the harness footprint is actually present, and only from
            // a clearly identity-bearing file. `None` otherwise (honest, never
            // fabricated).
            let identity = if evidence.is_empty() {
                None
            } else {
                read_harness_identity(&harnesses, harness, home)
            };

            AgentHarness {
                slug: harness.slug.clone(),
                display_name: harness.display_name.clone(),
                detected: !evidence.is_empty(),
                homepage: harness.homepage.clone(),
                evidence,
                identity,
            }
        })
        .collect();
    out.sort_by(|a, b| a.slug.cmp(&b.slug));
    out
}

/// AI agent governance rule: the host is "running AI agents without a
/// governance harness" when at least one agent is present/discovered on the host
/// AND no known harness is detected. This is a posture *gap* signal -- the
/// common workstation default is no harness, which is exactly the gap to
/// surface -- and it clears as soon as any recognized harness (AgentField,
/// Rippletide, ...) is installed for the user. Deterministic and pure so it is
/// unit-testable without touching disk.
pub fn agents_without_harness(discovered_agent_count: usize, harnesses: &[AgentHarness]) -> bool {
    discovered_agent_count > 0 && !harnesses.iter().any(|h| h.detected)
}

/// AI agent governance rule: "a governance harness is installed on this host, yet a
/// discovered agent still shows host blast-radius escape" -- i.e. the control
/// plane is present but is not actually confining the agent. This is the
/// complement of `agents_without_harness`: that rule fires when NO harness wraps
/// the agents (the common workstation default gap); this one fires when a
/// harness IS detected (AgentField, Rippletide, ...) but an agent on the box can
/// still reach off-host / become root / open a shell, which is strictly worse --
/// a deployed control failed to bound the agent.
///
/// Inputs are the detected harnesses (`detect_agent_harnesses`) and the
/// already-computed host blast-radius agents (`agents_with_blast_radius`, whose
/// caller has already filtered to agents actually present on the host). Returns
/// the diverging agent types, sorted and de-duplicated. Returns empty when no
/// harness is detected (so `agents_without_harness` owns that case and the two
/// signals never double-count) and empty when no agent breaches its boundary
/// (the harness is doing its job). Deterministic and pure so it is unit-testable
/// without touching disk.
pub fn agents_with_harness_divergence(
    harnesses: &[AgentHarness],
    blast_radius_agents: &[BlastRadiusAgent],
) -> Vec<String> {
    // Only meaningful when a governance harness IS present: the divergence is
    // "a control exists yet the agent still escapes". With no harness detected,
    // `agents_without_harness` is the right signal, so stay silent here.
    if !harnesses.iter().any(|h| h.detected) {
        return Vec::new();
    }
    let mut out: Vec<String> = blast_radius_agents
        .iter()
        .map(|a| a.agent_type.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Derive the target username from a home directory path
/// (`/Users/alice` -> `alice`, `/home/bob` -> `bob`, `C:\\Users\\carol` ->
/// `carol`). Robust regardless of which user the privileged process runs as.
fn user_from_home(home: &Path) -> String {
    home.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Pure parse of an `/etc/group` body into the (name, gid) of every group
/// `user` belongs to: named in the trailing member list, or the account's
/// primary group (`primary_gid`, which member lists usually omit).
/// Extracted so the policy logic is testable without touching the real
/// filesystem.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn groups_for_user(group_file: &str, user: &str, primary_gid: Option<u32>) -> Vec<(String, u32)> {
    let mut groups = Vec::new();
    for line in group_file.lines() {
        // Format: name:passwd:gid:member1,member2,...
        let mut parts = line.splitn(4, ':');
        let gname = parts.next().unwrap_or("");
        let _passwd = parts.next();
        let Some(gid) = parts.next().and_then(|g| g.trim().parse::<u32>().ok()) else {
            continue;
        };
        let members = parts.next().unwrap_or("");
        let member = members.split(',').any(|m| m.trim() == user);
        if !gname.is_empty() && (member || primary_gid == Some(gid)) {
            groups.push((gname.to_string(), gid));
        }
    }
    groups
}

/// The account's uid and primary gid, from its home directory's owner (the
/// assessment runs privileged, for a user derived from the home path).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn home_owner_ids(home: &Path) -> (Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(home) {
        Ok(meta) => (Some(meta.uid()), Some(meta.gid())),
        Err(_) => (None, None),
    }
}

/// The account with `uid`: its name and primary gid, from the system's user
/// database (Directory Services on macOS, NSS on Linux).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn account_for_uid(uid: u32) -> Option<(String, u32)> {
    let mut size: usize = 16 * 1024;
    loop {
        // SAFETY: a zeroed `passwd` is a valid out-parameter; `entry`, `buf`
        // and `found` outlive the call, which writes at most `buf.len()` bytes
        // into `buf`; the name is copied out before `buf` is dropped.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0 as libc::c_char; size];
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut entry,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            )
        };
        if rc == libc::ERANGE && size < 1024 * 1024 {
            size *= 4;
            continue;
        }
        if rc != 0 || found.is_null() || entry.pw_name.is_null() {
            return None;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }
            .to_string_lossy()
            .into_owned();
        return (!name.is_empty()).then_some((name, entry.pw_gid as u32));
    }
}

/// The account that owns `home`: name, uid and primary gid. The name is the
/// one the sudoers policy and the group lists use, which the home folder's
/// name need not be.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn account_for_home(home: &Path) -> Option<(String, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(home).ok()?.uid();
    let (name, gid) = account_for_uid(uid)?;
    Some((name, uid, gid))
}

/// The group id type `getgrouplist` takes.
#[cfg(target_os = "macos")]
type GroupListId = libc::c_int;
#[cfg(target_os = "linux")]
type GroupListId = libc::gid_t;

/// Every group of `user` (name, gid) from the system's group resolution
/// (`getgrouplist`: Directory Services on macOS, NSS on Linux). It sees the
/// memberships `/etc/group` does not list: macOS keeps them in Directory
/// Services (its `/etc/group` names only root in `admin`), and a Linux host
/// can take them from LDAP or SSSD. A group without a name keeps its gid (an
/// empty name). `None` when the lookup fails.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn system_groups_for_user(user: &str, primary_gid: u32) -> Option<Vec<(String, u32)>> {
    let name = std::ffi::CString::new(user).ok()?;
    let mut capacity: usize = 64;
    let gids: Vec<u32> = loop {
        let mut groups: Vec<GroupListId> = vec![0 as GroupListId; capacity];
        let mut count = capacity as libc::c_int;
        // SAFETY: `groups` has room for `count` ids and outlives the call,
        // which writes at most `count` of them and sets `count` to the number
        // written (Linux: the number needed when the list is too small).
        let rc = unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                primary_gid as GroupListId,
                groups.as_mut_ptr(),
                &mut count,
            )
        };
        if rc >= 0 {
            let written = (count.max(0) as usize).min(groups.len());
            break groups[..written].iter().map(|g| *g as u32).collect();
        }
        if capacity >= 65536 {
            return None;
        }
        capacity = (count.max(0) as usize).max(capacity * 2).min(65536);
    };
    let mut out: Vec<(String, u32)> = Vec::new();
    for gid in gids {
        if !out.iter().any(|(_, g)| *g == gid) {
            out.push((group_name(gid).unwrap_or_default(), gid));
        }
    }
    Some(out)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn group_name(gid: u32) -> Option<String> {
    let mut size: usize = 16 * 1024;
    loop {
        // SAFETY: as in `account_for_uid`, for `getgrgid_r`.
        let mut entry: libc::group = unsafe { std::mem::zeroed() };
        let mut buf = vec![0 as libc::c_char; size];
        let mut found: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(
                gid as libc::gid_t,
                &mut entry,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            )
        };
        if rc == libc::ERANGE && size < 1024 * 1024 {
            size *= 4;
            continue;
        }
        if rc != 0 || found.is_null() || entry.gr_name.is_null() {
            return None;
        }
        return Some(
            unsafe { std::ffi::CStr::from_ptr(entry.gr_name) }
                .to_string_lossy()
                .into_owned(),
        );
    }
}

/// `lstat` of one path node for `sudoers_grading::path_replaceable_by`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sudo_command_node(path: &str) -> Option<crate::sudoers_grading::NodeMeta> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some(crate::sudoers_grading::NodeMeta {
        uid: meta.uid(),
        mode: meta.mode(),
        is_dir: meta.is_dir(),
        is_symlink: meta.file_type().is_symlink(),
    })
}

/// Whether the account `uid` can replace the command at `path`: the path as
/// written or as resolved (symlinks followed). An unknown uid cannot rule the
/// path out.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sudo_command_replaceable(path: &str, uid: Option<u32>) -> bool {
    let Some(uid) = uid else {
        return true;
    };
    if crate::sudoers_grading::path_replaceable_by(path, uid, &sudo_command_node) {
        return true;
    }
    std::fs::canonicalize(path).is_ok_and(|resolved| {
        crate::sudoers_grading::path_replaceable_by(
            &resolved.to_string_lossy(),
            uid,
            &sudo_command_node,
        )
    })
}

/// The sudoers policy as it could be read: the files and the drop-ins of the
/// directories, in order.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct SudoersPolicyRead {
    sources: Vec<crate::sudoers_grading::SudoersSource>,
    /// At least one file was read.
    any_read: bool,
    /// A file or a directory that exists could not be read: what was read
    /// is not the whole policy, so "no rule grants root" is not measured.
    /// A file or a directory that does not exist holds no rule.
    unread: bool,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_sudoers_policy(files: &[String], directories: &[String]) -> SudoersPolicyRead {
    let absent = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
    let mut unread = false;
    let mut paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    for directory in directories {
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) => {
                unread |= !absent(&error);
                continue;
            }
        };
        let mut drop_ins: Vec<PathBuf> = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let path = entry.path();
                    if path.is_file() {
                        drop_ins.push(path);
                    }
                }
                Err(_) => unread = true,
            }
        }
        drop_ins.sort();
        paths.extend(drop_ins);
    }
    let mut sources: Vec<crate::sudoers_grading::SudoersSource> = Vec::new();
    let mut any_read = false;
    for path in &paths {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                unread |= !absent(&error);
                continue;
            }
        };
        any_read = true;
        sources.push(crate::sudoers_grading::SudoersSource {
            name: path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "sudoers".to_string()),
            text,
        });
    }
    SudoersPolicyRead {
        sources,
        any_read,
        unread,
    }
}

/// Whether the host's booleans are a claim. A "no" is one only when what it
/// is read from was read: with part of the sudoers policy unread, "no
/// passwordless root" is not measured; with the account's groups unresolved,
/// neither that (a `%group` rule could not be matched) nor "not an
/// administrator" is. A "yes" that was found stands whatever else was not
/// read. One flag covers the host: when it is `false` none of the booleans
/// is a claim.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn host_privilege_is_assessed(
    sudoers_unread: bool,
    groups_unread: bool,
    admin_user: bool,
    passwordless_root: bool,
) -> bool {
    let root_unmeasured = (sudoers_unread || groups_unread) && !passwordless_root;
    let admin_unmeasured = groups_unread && !admin_user;
    !(root_unmeasured || admin_unmeasured)
}

/// macOS/Linux host-privilege assessment (no process spawn) for the account
/// that owns `home`, from the system's user and group resolution
/// (`getpwuid_r`, `getgrouplist`: Directory Services on macOS, NSS on Linux;
/// the group files only when that fails), and the sudoers policy
/// (`/etc/sudoers` + `/etc/sudoers.d/*`) for `NOPASSWD` rules that
/// apply to the user, a group the user is in, or `ALL`, graded by what they
/// allow (`sudoers_grading`): `ALL`, an escalatable binary or a command path
/// the user can write is passwordless root; any other specific command is
/// the lower `passwordless_sudo_commands` signal. The elevated users,
/// administrator groups, file locations and escalatable binaries are the
/// params' `host_privilege`.
///
/// `assessed` is `false` when a "no" among the booleans was not measured:
/// part of the sudoers policy, or the account's groups, could not be read
/// (`host_privilege_is_assessed`). A host whose policy and groups were read
/// is assessed, whatever they say.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn assess_host_privilege(home: &Path) -> HostPrivilege {
    let privilege = agent_visibility_params::host_privilege();
    let account = account_for_home(home);
    let user = account
        .as_ref()
        .map(|(name, ..)| name.clone())
        .unwrap_or_else(|| user_from_home(home));
    let (uid, primary_gid) = match &account {
        Some((_, uid, gid)) => (Some(*uid), Some(*gid)),
        None => home_owner_ids(home),
    };
    let platform = if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
    .to_string();
    let mut evidence: Vec<String> = Vec::new();

    // The assessment is about the *user's* session, not the helper's: report an
    // elevated session only when the target user itself is root.
    let elevated_session = privilege.elevated_users.iter().any(|u| *u == user);
    if elevated_session {
        evidence.push(format!("session runs as {user}"));
    }

    // Admin membership + the groups the user belongs to (drives the sudoers
    // `%group` match below). On macOS admins live in the `admin` group; on
    // Linux the sudo-granting groups are `sudo`/`wheel`/`admin`.
    let admin_groups = if cfg!(target_os = "macos") {
        &privilege.macos_admin_groups
    } else {
        &privilege.linux_admin_groups
    };
    let mut admin_user = elevated_session;
    let mut user_groups: Vec<String> = Vec::new();
    let mut user_gids: Vec<u32> = Vec::new();
    let system_groups = account
        .as_ref()
        .and_then(|(name, _, gid)| system_groups_for_user(name, *gid));
    // The account's groups are known when the system resolved them, or when
    // a group file was read in its place.
    let mut groups_unread = system_groups.is_none();
    let memberships: Vec<(String, u32)> = match system_groups {
        Some(groups) => groups,
        None => {
            let mut from_files = Vec::new();
            for group_file in &privilege.group_files {
                if let Ok(text) = std::fs::read_to_string(group_file) {
                    groups_unread = false;
                    from_files.extend(groups_for_user(&text, &user, primary_gid));
                }
            }
            from_files
        }
    };
    for (g, gid) in memberships {
        if !g.is_empty() {
            if admin_groups.iter().any(|admin| *admin == g) && !user_groups.contains(&g) {
                admin_user = true;
                evidence.push(format!("member of '{}' group", g));
            }
            if !user_groups.contains(&g) {
                user_groups.push(g);
            }
        }
        if !user_gids.contains(&gid) {
            user_gids.push(gid);
        }
    }
    if let Some(gid) = primary_gid {
        if !user_gids.contains(&gid) {
            user_gids.push(gid);
        }
    }

    // Passwordless sudo: grade every NOPASSWD rule whose principal is the
    // user, a `%group` the user belongs to, `ALL` or a user alias naming them,
    // by what it allows (`sudoers_grading`). Policy files are read in order;
    // aliases and `Defaults` apply across them.
    let policy = read_sudoers_policy(&privilege.sudoers_files, &privilege.sudoers_directories);
    let sudoers_readable = policy.any_read;
    let sources = policy.sources;
    let principal = crate::sudoers_grading::SudoPrincipal {
        user: &user,
        uid,
        groups: &user_groups,
        gids: &user_gids,
    };
    let grants = crate::sudoers_grading::grade_passwordless_sudo(
        &sources,
        &principal,
        &privilege,
        &|path: &str| sudo_command_replaceable(path, uid),
    );
    let mut passwordless_root = false;
    let mut limited: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for grant in &grants {
        // One evidence line per (file, principal), naming the commands, so
        // a drop-in with many rules shows once.
        passwordless_root |= grant.reaches_root();
        limited.extend(grant.limited_commands().map(str::to_string));
        evidence.push(grant.evidence_line());
    }
    if !sudoers_readable || policy.unread {
        evidence.push(
            "sudoers not readable (run with elevated access to assess passwordless sudo)"
                .to_string(),
        );
    }
    if groups_unread {
        evidence.push("the account's groups could not be read".to_string());
    }

    HostPrivilege {
        elevated_session,
        admin_user,
        passwordless_root,
        passwordless_sudo_commands: limited.into_iter().collect(),
        evidence,
        platform,
        user,
        assessed: host_privilege_is_assessed(
            policy.unread,
            groups_unread,
            admin_user,
            passwordless_root,
        ),
    }
}

/// Windows host-privilege assessment for the account that owns `home` (the
/// registry profile whose path is `home`), never the calling process: the
/// helper runs as SYSTEM, which is always an administrator, and the folder
/// name need not be the account name. Administrators membership comes from
/// the account's local groups, nested groups included; the UAC policy decides
/// whether an administrator elevates without a password or a prompt
/// (`windows_elevation`).
#[cfg(target_os = "windows")]
fn assess_host_privilege(home: &Path) -> HostPrivilege {
    let unassessed = |evidence: String, user: String| HostPrivilege {
        elevated_session: false,
        admin_user: false,
        passwordless_root: false,
        passwordless_sudo_commands: Vec::new(),
        evidence: vec![evidence],
        platform: "windows".to_string(),
        user,
        assessed: false,
    };
    let Some(account) = windows_account::account_for_profile(home) else {
        return unassessed(
            format!("no Windows account owns the profile {}", home.display()),
            user_from_home(home),
        );
    };
    let Some(admin_user) = windows_account::is_local_administrator(&account) else {
        return unassessed(
            format!("local groups of {} not readable", account.qualified_name()),
            account.name.clone(),
        );
    };
    let mut evidence: Vec<String> = Vec::new();
    if admin_user {
        evidence.push(format!(
            "{} is a member of the Administrators group",
            account.qualified_name()
        ));
    }
    let elevation = windows_elevation(
        admin_user,
        account.is_builtin_administrator(),
        &windows_account::uac_policy(),
    );
    evidence.extend(elevation.evidence);
    HostPrivilege {
        elevated_session: elevation.elevated_session,
        admin_user,
        passwordless_root: elevation.passwordless_root,
        passwordless_sudo_commands: Vec::new(),
        evidence,
        platform: "windows".to_string(),
        user: account.name.clone(),
        assessed: true,
    }
}

/// The UAC policy values that decide an administrator's elevation
/// (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`); `None`
/// when a value is absent, which leaves Windows' default.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UacPolicy {
    /// `EnableLUA` (default 1): 0 turns UAC off, administrators run elevated.
    pub(crate) enable_lua: Option<u32>,
    /// `ConsentPromptBehaviorAdmin` (default 5): 0 elevates administrators
    /// without prompting.
    consent_prompt_behavior_admin: Option<u32>,
    /// `FilterAdministratorToken` (default 0): 0 leaves the built-in
    /// Administrator outside Admin Approval Mode.
    filter_administrator_token: Option<u32>,
}

#[cfg(any(target_os = "windows", test))]
struct WindowsElevation {
    elevated_session: bool,
    passwordless_root: bool,
    evidence: Vec<String>,
}

/// How an account reaches an elevated token under the UAC policy: already
/// elevated when UAC is off or the account is the built-in Administrator
/// outside Admin Approval Mode, and silently (the Windows counterpart of
/// passwordless root) when UAC elevates administrators without prompting. A
/// consent or credential prompt is neither: it needs the user on the secure
/// desktop. A standard user never elevates on its own.
#[cfg(any(target_os = "windows", test))]
fn windows_elevation(
    admin_user: bool,
    builtin_admin: bool,
    policy: &UacPolicy,
) -> WindowsElevation {
    let mut evidence = Vec::new();
    if !admin_user {
        return WindowsElevation {
            elevated_session: false,
            passwordless_root: false,
            evidence,
        };
    }
    let uac_off = policy.enable_lua == Some(0);
    let builtin_unfiltered = builtin_admin && policy.filter_administrator_token.unwrap_or(0) == 0;
    let silent = policy.consent_prompt_behavior_admin == Some(0);
    if uac_off {
        evidence.push("UAC is off (EnableLUA=0): administrator processes run elevated".to_string());
    }
    if builtin_unfiltered {
        evidence.push(
            "built-in Administrator account outside Admin Approval Mode: its processes run elevated"
                .to_string(),
        );
    }
    if silent && !uac_off {
        evidence.push(
            "UAC elevates administrators without prompting (ConsentPromptBehaviorAdmin=0)"
                .to_string(),
        );
    }
    let elevated_session = uac_off || builtin_unfiltered;
    let passwordless_root = elevated_session || silent;
    if !passwordless_root {
        evidence.push(format!(
            "UAC prompts administrators before elevating (ConsentPromptBehaviorAdmin={})",
            policy.consent_prompt_behavior_admin.unwrap_or(5)
        ));
    }
    WindowsElevation {
        elevated_session,
        passwordless_root,
        evidence,
    }
}

/// The Windows account behind a profile, its local groups and the UAC policy
/// (registry and account APIs; the key paths are Windows' own).
#[cfg(target_os = "windows")]
pub(crate) mod windows_account {
    use super::UacPolicy;
    use std::path::Path;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::NetManagement::{
        NERR_Success, NetApiBufferFree, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT,
        LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH,
    };
    use windows::Win32::Security::{
        CreateWellKnownSid, LookupAccountSidW, WinBuiltinAdministratorsSid, PSID,
        SECURITY_MAX_SID_SIZE, SID_NAME_USE,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD,
    };

    const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    const UAC_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    pub(crate) struct WindowsAccount {
        pub(crate) sid: String,
        pub(crate) domain: String,
        pub(crate) name: String,
    }

    impl WindowsAccount {
        pub(crate) fn qualified_name(&self) -> String {
            if self.domain.is_empty() {
                self.name.clone()
            } else {
                format!("{}\\{}", self.domain, self.name)
            }
        }

        /// The built-in Administrator (relative id 500).
        pub(super) fn is_builtin_administrator(&self) -> bool {
            self.sid.starts_with("S-1-5-21-") && self.sid.ends_with("-500")
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn same_path(a: &Path, b: &Path) -> bool {
        let normalize = |p: &Path| {
            p.to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase()
        };
        normalize(a) == normalize(b)
    }

    /// The SIDs of the profiles the registry lists.
    fn profile_sids() -> Vec<String> {
        let subkey = wide(PROFILE_LIST);
        let mut sids = Vec::new();
        // SAFETY: the key handle is opened and closed here; the name buffer
        // outlives each call, which writes at most `len` UTF-16 units.
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_READ,
                &mut hkey,
            ) != ERROR_SUCCESS
            {
                return sids;
            }
            for index in 0..4096u32 {
                let mut name = [0u16; 256];
                let mut len = name.len() as u32;
                let status = RegEnumKeyExW(
                    hkey,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                );
                if status == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if status == ERROR_SUCCESS {
                    sids.push(String::from_utf16_lossy(&name[..len as usize]));
                }
            }
            let _ = RegCloseKey(hkey);
        }
        sids
    }

    /// The binary SID stored with a profile (`Sid`).
    pub(crate) fn profile_sid_bytes(sid: &str) -> Option<Vec<u8>> {
        let subkey = wide(&format!("{PROFILE_LIST}\\{sid}"));
        let value = wide("Sid");
        let mut size: u32 = 0;
        // SAFETY: the first call reports the size; the second writes at most
        // `size` bytes into a buffer of that size.
        unsafe {
            if RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(value.as_ptr()),
                RRF_RT_REG_BINARY,
                None,
                None,
                Some(&mut size),
            ) != ERROR_SUCCESS
                || size == 0
            {
                return None;
            }
            let mut buffer = vec![0u8; size as usize];
            if RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(value.as_ptr()),
                RRF_RT_REG_BINARY,
                None,
                Some(buffer.as_mut_ptr() as *mut core::ffi::c_void),
                Some(&mut size),
            ) != ERROR_SUCCESS
            {
                return None;
            }
            buffer.truncate(size as usize);
            Some(buffer)
        }
    }

    /// (domain, name) of a binary SID.
    fn lookup_account(sid: &[u8]) -> Option<(String, String)> {
        let mut name = vec![0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain = vec![0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut sid_use = SID_NAME_USE::default();
        // SAFETY: `sid` holds a SID read from the registry or built by
        // CreateWellKnownSid; the buffers outlive the call, which writes at
        // most their lengths and sets them to the characters written.
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                PSID(sid.as_ptr() as *mut core::ffi::c_void),
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut sid_use,
            )
            .ok()?;
        }
        Some((
            String::from_utf16_lossy(&domain[..(domain_len as usize).min(domain.len())]),
            String::from_utf16_lossy(&name[..(name_len as usize).min(name.len())]),
        ))
    }

    /// The account whose profile directory is `home`.
    pub(crate) fn account_for_profile(home: &Path) -> Option<WindowsAccount> {
        for sid in profile_sids() {
            let Some(path) = crate::runner_cli::profile_path_from_sid(&sid) else {
                continue;
            };
            if !same_path(&path, home) {
                continue;
            }
            let (domain, name) = lookup_account(&profile_sid_bytes(&sid)?)?;
            return Some(WindowsAccount { sid, domain, name });
        }
        None
    }

    /// The localized name of the built-in Administrators group.
    fn administrators_group_name() -> Option<String> {
        let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = sid.len() as u32;
        // SAFETY: the buffer has SECURITY_MAX_SID_SIZE bytes, enough for any
        // SID; the call writes at most `size` bytes.
        unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                None,
                Some(PSID(sid.as_mut_ptr() as *mut core::ffi::c_void)),
                &mut size,
            )
            .ok()?;
        }
        sid.truncate(size as usize);
        lookup_account(&sid).map(|(_, name)| name)
    }

    /// The local groups of an account, nested ones included.
    fn local_groups(qualified_name: &str) -> Option<Vec<String>> {
        let user = wide(qualified_name);
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let mut read: u32 = 0;
        let mut total: u32 = 0;
        // SAFETY: the API allocates `buffer` (freed below with
        // NetApiBufferFree) holding `read` LOCALGROUP_USERS_INFO_0 entries.
        unsafe {
            let status = NetUserGetLocalGroups(
                PCWSTR::null(),
                PCWSTR(user.as_ptr()),
                0,
                LG_INCLUDE_INDIRECT,
                &mut buffer,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
            );
            if status != NERR_Success {
                if !buffer.is_null() {
                    let _ = NetApiBufferFree(Some(buffer as *const core::ffi::c_void));
                }
                return None;
            }
            // An account in no local group comes back as success without a
            // buffer.
            if buffer.is_null() || read == 0 {
                if !buffer.is_null() {
                    let _ = NetApiBufferFree(Some(buffer as *const core::ffi::c_void));
                }
                return Some(Vec::new());
            }
            let entries =
                std::slice::from_raw_parts(buffer as *const LOCALGROUP_USERS_INFO_0, read as usize);
            let groups = entries
                .iter()
                .filter_map(|entry| entry.lgrui0_name.to_string().ok())
                .collect();
            let _ = NetApiBufferFree(Some(buffer as *const core::ffi::c_void));
            Some(groups)
        }
    }

    /// Whether the account is in the Administrators group, directly or
    /// through another group; `None` when its groups cannot be read.
    pub(super) fn is_local_administrator(account: &WindowsAccount) -> Option<bool> {
        let administrators = administrators_group_name()?;
        let groups = local_groups(&account.qualified_name())?;
        Some(
            groups
                .iter()
                .any(|group| group.eq_ignore_ascii_case(&administrators)),
        )
    }

    /// [`is_local_administrator`] for the account of a binary SID; `None` also
    /// for one that is no account (a group).
    pub(crate) fn is_an_administrator(sid: &[u8]) -> Option<bool> {
        let (domain, name) = lookup_account(sid)?;
        let sid = String::new();
        is_local_administrator(&WindowsAccount { sid, domain, name })
    }

    fn read_dword(subkey: &str, value: &str) -> Option<u32> {
        let subkey = wide(subkey);
        let value = wide(value);
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: the call writes at most `size` (4) bytes into `data`.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(value.as_ptr()),
                RRF_RT_REG_DWORD,
                None,
                Some(&mut data as *mut u32 as *mut core::ffi::c_void),
                Some(&mut size),
            )
        };
        (status == ERROR_SUCCESS).then_some(data)
    }

    pub(crate) fn uac_policy() -> UacPolicy {
        UacPolicy {
            enable_lua: read_dword(UAC_POLICY, "EnableLUA"),
            consent_prompt_behavior_admin: read_dword(UAC_POLICY, "ConsentPromptBehaviorAdmin"),
            filter_administrator_token: read_dword(UAC_POLICY, "FilterAdministratorToken"),
        }
    }
}

/// Fallback host-privilege assessment for platforms where agents never run
/// (iOS/Android): no claim is made (`assessed = false`), no process spawned.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn assess_host_privilege(home: &Path) -> HostPrivilege {
    HostPrivilege {
        elevated_session: false,
        admin_user: false,
        passwordless_root: false,
        passwordless_sudo_commands: Vec::new(),
        evidence: Vec::new(),
        platform: std::env::consts::OS.to_string(),
        user: user_from_home(home),
        assessed: false,
    }
}

/// Per-agent OS-confinement assessment for every supported agent (registry
/// loop, so coverage tracks the full supported set including agents that have
/// no MCP config).
fn assess_agent_sandboxes(home: &Path) -> Vec<AgentSandbox> {
    supported_agents::ordered_supported_agents()
        .iter()
        .map(|def| assess_one_agent_sandbox(def, home))
        .collect()
}

/// macOS confinement: an App-sandboxed app owns a container directory under
/// `~/Library/Containers/<bundle-id>/`. A container exists only when the app
/// declared `com.apple.security.app-sandbox`, so its presence is positive
/// evidence of confinement. Dev agents (Cursor, Claude Desktop, ...) are
/// Electron apps with no container, so they correctly report unconfined.
#[cfg(target_os = "macos")]
fn assess_one_agent_sandbox(
    def: &supported_agents::SupportedAgentDefinition,
    home: &Path,
) -> AgentSandbox {
    let declared = declared_confinement_for_agent(&def.agent_type, home);
    let control = agent_control_config(&def.agent_type, home);
    let confinement = agent_visibility_params::agent_confinement();
    let needles = sandbox_container_needles(&confinement, &def.agent_type);
    if !needles.is_empty() {
        for containers_dir in &confinement.macos_container_directories {
            let containers = home.join(containers_dir);
            let Ok(entries) = std::fs::read_dir(&containers) else {
                continue;
            };
            for e in entries.flatten() {
                let raw = e.file_name();
                let name = raw.to_string_lossy().to_ascii_lowercase();
                if needles.iter().any(|n| name.contains(n.as_str())) {
                    return build_agent_sandbox_with_declared(
                        def.agent_type.clone(),
                        Some(true),
                        "app-sandbox",
                        format!("App-sandbox container present ({})", raw.to_string_lossy()),
                        declared,
                        control,
                    );
                }
            }
        }
    }
    // Claude Desktop runs its local agent inside a bundled VM rather than an
    // app-sandbox container, so the Containers scan above never sees it. The VM
    // image is the confinement boundary for that agent's work.
    if let Some(bundle) = desktop_vm_bundle(&confinement, &def.agent_type, home) {
        return build_agent_sandbox_with_declared(
            def.agent_type.clone(),
            Some(true),
            "vm",
            format!("Local-agent VM bundle present ({})", bundle),
            declared,
            control,
        );
    }
    build_agent_sandbox_with_declared(
        def.agent_type.clone(),
        Some(false),
        "none",
        "Unsandboxed - full access to your user files".to_string(),
        declared,
        control,
    )
}

/// Path of the agent's local-agent VM bundle (the params'
/// `macos_vm_bundles`: Claude Desktop ships its agent runtime inside
/// `vm_bundles/claudevm.bundle` under its app-support dir), when present.
/// `None` for an agent without one.
#[cfg(target_os = "macos")]
fn desktop_vm_bundle(
    confinement: &AgentConfinementJSON,
    agent_type: &str,
    home: &Path,
) -> Option<String> {
    confinement
        .macos_vm_bundles
        .get(agent_type)?
        .iter()
        .map(|bundle| home.join(bundle))
        .find(|bundle| bundle.is_dir())
        .map(|bundle| bundle.to_string_lossy().to_string())
}

/// Linux confinement: flatpak apps store per-app data under
/// `~/.var/app/<app-id>/`, snap under `~/snap/<name>/`. Either implies the
/// runtime confines the app. Otherwise the agent runs unconfined.
#[cfg(target_os = "linux")]
fn assess_one_agent_sandbox(
    def: &supported_agents::SupportedAgentDefinition,
    home: &Path,
) -> AgentSandbox {
    let declared = declared_confinement_for_agent(&def.agent_type, home);
    let control = agent_control_config(&def.agent_type, home);
    let confinement = agent_visibility_params::agent_confinement();
    let needles = sandbox_container_needles(&confinement, &def.agent_type);
    if !needles.is_empty() {
        for confined in &confinement.linux_confinement_directories {
            let mechanism = confined.mechanism.as_str();
            if let Ok(entries) = std::fs::read_dir(home.join(&confined.directory)) {
                for e in entries.flatten() {
                    let raw = e.file_name();
                    let name = raw.to_string_lossy().to_ascii_lowercase();
                    if needles.iter().any(|n| name.contains(n.as_str())) {
                        return build_agent_sandbox_with_declared(
                            def.agent_type.clone(),
                            Some(true),
                            mechanism,
                            format!("{}-confined ({})", mechanism, raw.to_string_lossy()),
                            declared,
                            control,
                        );
                    }
                }
            }
        }
    }
    build_agent_sandbox_with_declared(
        def.agent_type.clone(),
        Some(false),
        "none",
        "Unsandboxed - full access to your user files".to_string(),
        declared,
        control,
    )
}

/// Windows / fallback confinement. Win32 desktop dev tools are not
/// UWP-sandboxed (reported unconfined); on platforms where agents never run
/// (iOS/Android) no claim is made.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn assess_one_agent_sandbox(
    def: &supported_agents::SupportedAgentDefinition,
    _home: &Path,
) -> AgentSandbox {
    #[cfg(target_os = "windows")]
    {
        build_agent_sandbox_with_declared(
            def.agent_type.clone(),
            Some(false),
            "none",
            "Win32 desktop app - not UWP/AppContainer-sandboxed".to_string(),
            declared_confinement_for_agent(&def.agent_type, _home),
            agent_control_config(&def.agent_type, _home),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        build_agent_sandbox_with_declared(
            def.agent_type.clone(),
            None,
            "unknown",
            "Sandbox status not assessed on this platform".to_string(),
            DeclaredConfinement::default(),
            AgentControlConfig::default(),
        )
    }
}

// ---------------------------------------------------------------------------
// Hashing helpers
// ---------------------------------------------------------------------------

pub(crate) fn short_hash(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let full = hex::encode(hasher.finalize());
    full[..16].to_string()
}

fn hash_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

// ---------------------------------------------------------------------------
// MCP discovery + classifiers (INC-1)
// ---------------------------------------------------------------------------

/// Build the full MCP inventory for the host: discover every endpoint from
/// every supported agent's config targets, then run the deterministic risk
/// rules. This is the public entry point both the standalone and helper
/// paths converge on.
pub fn build_mcp_inventory(home: &Path) -> McpInventory {
    let (endpoints, unread_places) = discover_mcp(home);
    let findings = assess_mcp_risk(&endpoints);
    McpInventory {
        generated_at: chrono::Utc::now(),
        endpoints,
        findings,
        unread_places: Some(unread_places),
    }
}

/// Combined output of the structural visibility domains (MCP inventory, agent
/// component inventories, capability graph) for one host. Built from a single
/// endpoint discovery pass so the helper crosses the sandbox boundary only once.
///
/// Recursion / delegation (INC-4) is NOT part of the bundle: it derives from
/// transcript bodies that core already collects via `collect_agent_transcripts`,
/// so core computes it from that existing payload rather than re-reading disk.
///
/// Persisted: core saves the bundle as its `visibility_snapshot`
/// (`PersistedVisibilitySnapshot`, first released in 1.6.0). Every field added
/// since then carries `#[serde(default)]` (the app-upgrade exception in
/// `serialization.mdc`): without it an upgrade fails the whole snapshot over one
/// missing field ("missing field `host_installed_agents`", 2.0.5) and the
/// operator sees nothing until the next structural collection. A defaulted
/// field reads as empty and is refreshed by that collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisibilityBundle {
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub inventory: McpInventory,
    /// `#[serde(default)]`: added in 1.7.0 (renamed from `sboms`, which a
    /// 1.6 snapshot carries instead and which is ignored); persisted, see
    /// the struct doc.
    #[serde(default)]
    pub component_inventories: Vec<AgentComponentInventory>,
    pub graph_edges: Vec<GraphEdge>,
    /// Host-level privilege (INC-7): the blast radius every agent inherits from
    /// the user session. Shared across all agents on this host.
    pub host_privilege: HostPrivilege,
    /// Per-agent OS confinement (INC-7), one entry per supported agent type.
    pub agent_sandboxes: Vec<AgentSandbox>,
    /// Agent governance harnesses (AI agent control plane) detected on this host,
    /// one entry per known harness. All-undetected means agents here
    /// run without a harness (the `agents_without_harness` gap).
    pub harnesses: Vec<AgentHarness>,
    /// Agent types whose PRODUCT has an on-disk footprint under the user's home
    /// (see `SupportedAgentDefinition::detect_host_install_with_home`). Carried
    /// on the bundle because the sandboxed app cannot read `~/.claude` itself --
    /// this rides the one helper round-trip the bundle already pays for.
    /// `#[serde(default)]`: added in 1.8.0; persisted, see the struct doc.
    #[serde(default)]
    pub host_installed_agents: Vec<String>,
    /// INC-18: tool definitions the agents keep on disk, hashed per server
    /// (`mcp_tool_integrity::collect_mcp_tool_digests`). The persisted
    /// approval baseline and the rug-pull / poisoning findings derived from
    /// these live in `edamame_core` (`CoreManager::refresh_structural_visibility`).
    /// `#[serde(default)]`: added in 1.9.0; persisted, see the struct doc.
    #[serde(default)]
    pub mcp_tool_digests: Vec<crate::mcp_tool_integrity::McpToolDigest>,
}

/// Build the full structural visibility bundle for a host in a single
/// endpoint-discovery pass. Shared by the standalone core path (direct call)
/// and the helper path (`utility_collect_agent_visibility`).
pub fn build_visibility_bundle(home: &Path) -> VisibilityBundle {
    let now = chrono::Utc::now();
    let mcp_tool_digests = crate::mcp_tool_integrity::collect_mcp_tool_digests(home);
    let (endpoints, unread_places) = discover_mcp(home);
    let findings = assess_mcp_risk(&endpoints);
    let component_inventories =
        build_agent_component_inventories_from_endpoints_with_home(&endpoints, Some(home));
    let graph_edges = build_capability_graph_from_endpoints(&endpoints);
    let host_privilege = assess_host_privilege(home);
    let agent_sandboxes = assess_agent_sandboxes(home);
    let harnesses = detect_agent_harnesses(home);
    let host_installed_agents = crate::supported_agents::ordered_supported_agents()
        .iter()
        .filter(|agent| agent.detect_host_install_with_home(home))
        .map(|agent| agent.agent_type.clone())
        .collect();
    let inventory = McpInventory {
        generated_at: now,
        endpoints,
        findings,
        unread_places: Some(unread_places),
    };
    VisibilityBundle {
        generated_at: now,
        inventory,
        component_inventories,
        graph_edges,
        host_privilege,
        agent_sandboxes,
        harnesses,
        host_installed_agents,
        mcp_tool_digests,
    }
}

/// Maximum bytes read from a single MCP config file. Config files
/// (`~/.cursor/mcp.json`, `~/.claude.json`, Claude Desktop config, Codex TOML,
/// Hermes YAML) are at most a few KB in practice; a multi-MB one is malformed
/// or an adversarial attempt to exhaust memory through the parser. Capping the
/// read bounds the parser input and the resulting endpoint list.
const MAX_MCP_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of MCP endpoints retained across all agents and config
/// files. Each endpoint seeds A2A peers, capability-graph nodes, data-flow
/// edges, inventory components, and confused-deputy analysis, so an unbounded
/// endpoint list would propagate unbounded growth across the entire visibility
/// surface. Far above any realistic per-host MCP server count.
const MAX_MCP_ENDPOINTS: usize = 512;

/// Maximum directory depth walked under `~/.cursor/plugins/` when discovering
/// plugin-shipped `mcp.json` files. Marketplace installs land at
/// `plugins/cache/<publisher>/<name>/<hash>/mcp.json` (depth 4), so a small
/// cap covers the real layout while bounding traversal of an adversarial or
/// pathological plugin tree.
const MAX_PLUGIN_SCAN_DEPTH: usize = 6;

/// Maximum number of plugin `mcp.json` files parsed under a plugin tree.
/// A hard stop so a plugin cache stuffed with thousands of config files can't
/// stall discovery. Well above any realistic installed-plugin count.
const MAX_PLUGIN_MCP_FILES: usize = 128;

/// Maximum number of directories visited across a whole plugin-tree scan.
/// `MAX_PLUGIN_MCP_FILES` bounds only the files we *parse*, so on its own it
/// would still let a scan walk an arbitrarily wide tree. This matters for the
/// Claude scan in particular: its roots come from `installed_plugins.json`,
/// which the agent (not EDAMAME) writes, so an `installPath` pointing at a huge
/// or hostile subtree must not be able to stall discovery.
const MAX_PLUGIN_SCAN_DIRS: usize = 4096;

/// Read a file, capping the read at `max_bytes`. Returns the UTF-8 lossy
/// contents (truncation lands on a byte boundary; lossy decoding repairs any
/// split multibyte sequence). Used for user/agent-writable config files whose
/// size is not otherwise bounded. Only a regular file is read, a link to one
/// included (people link their configuration to a directory they keep it in).
fn read_capped(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::Read;
    let file = crate::regular_file::open(path, true)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Discover MCP endpoints declared by every supported agent's config targets
/// plus EDAMAME's own server key. JSON config formats (Cursor `mcp.json`,
/// Claude `.claude.json`, Claude Desktop config) are parsed fully; TOML
/// (Codex) and YAML (Hermes) configs are parsed with a tolerant line scan so
/// at least server names/commands surface without pulling in toml/yaml deps.
///
/// Bounded on two axes: each config read is capped at `MAX_MCP_CONFIG_BYTES`
/// and the total endpoint count at `MAX_MCP_ENDPOINTS`, so the entire
/// downstream visibility surface seeded from these endpoints stays bounded.
///
/// Beyond the per-agent global configs, an agent can acquire an MCP server
/// WITHOUT that server ever appearing in the global config -- because a plugin
/// or extension it installed declares its own, or because the server was added
/// at project scope. Those surfaces are discovered separately and merged in
/// (deduped by id), one scanner per layout:
/// - `discover_cursor_plugin_mcp_endpoints` -- `~/.cursor/plugins/**`
/// - `discover_claude_code_project_mcp_endpoints` -- `{project}/.mcp.json` for
///   the projects Claude Code already knows about
/// - `discover_claude_plugin_mcp_endpoints` -- the plugin install paths named
///   by `~/.claude/plugins/installed_plugins.json`
/// - `discover_claude_desktop_extension_endpoints` -- `Claude Extensions/*`
///   desktop-extension manifests
/// - `discover_openclaw_extension_endpoints` -- `~/.openclaw/extensions/*`
///
/// Without these, an agent whose servers all arrive through plugins or project
/// scope reads as having no MCP surface at all: the global config it declares in
/// the registry is present but empty, which is indistinguishable from "no
/// servers".
///
/// The servers of an agent this build has no code for are read last, where
/// the published files say they are (`described_agents`).
pub fn discover_mcp_endpoints(home: &Path) -> Vec<McpEndpoint> {
    discover_mcp(home).0
}

/// [`discover_mcp_endpoints`], and the published places that could not be
/// read.
fn discover_mcp(home: &Path) -> (Vec<McpEndpoint>, Vec<UnreadAgentPlace>) {
    let mut endpoints = Vec::new();
    'agents: for def in supported_agents::ordered_supported_agents() {
        let server_key = def.mcp_server_key().map(|s| s.to_string());
        for config_path in def.resolve_global_mcp_configs(home) {
            if endpoints.len() >= MAX_MCP_ENDPOINTS {
                break 'agents;
            }
            if !config_path.exists() {
                continue;
            }
            let raw = match read_capped(&config_path, MAX_MCP_CONFIG_BYTES) {
                Ok(text) => text,
                Err(_) => continue,
            };
            let path_str = config_path.to_string_lossy().to_string();
            let servers = parse_mcp_config(&def.agent_type, &raw, &path_str);
            for server in servers {
                if endpoints.len() >= MAX_MCP_ENDPOINTS {
                    break 'agents;
                }
                let is_edamame = server_key
                    .as_deref()
                    .map(|key| server.name == key)
                    .unwrap_or(false);
                endpoints.push(build_endpoint(
                    &def.agent_type,
                    server,
                    &path_str,
                    is_edamame,
                ));
            }
        }
    }
    // Plugin- and extension-declared servers are not reachable from any
    // registry `config_target`. Merge them in, deduped by id so a server also
    // present in a global config is not double-counted.
    if endpoints.len() < MAX_MCP_ENDPOINTS {
        let mut seen: BTreeSet<String> = endpoints.iter().map(|e| e.id.clone()).collect();
        let extra = discover_cursor_plugin_mcp_endpoints(home)
            .into_iter()
            .chain(discover_claude_code_project_mcp_endpoints(home))
            .chain(discover_claude_plugin_mcp_endpoints(home))
            .chain(discover_claude_desktop_extension_endpoints(home))
            .chain(discover_openclaw_extension_endpoints(home));
        for ep in extra {
            if endpoints.len() >= MAX_MCP_ENDPOINTS {
                break;
            }
            if seen.insert(ep.id.clone()) {
                endpoints.push(ep);
            }
        }
    }
    let room = MAX_MCP_ENDPOINTS.saturating_sub(endpoints.len());
    let (described, unread) = described_agents::mcp_endpoints(home, room);
    endpoints.extend(described);
    (endpoints, unread)
}

/// Whether a plugin-tree file is an MCP server declaration: its lowercased
/// name ends with one of the params' `plugin_config_suffixes`.
///
/// Publishers do not agree on one name: the same Cursor marketplace cache holds
/// `mcp.json` (Notion, Sentry) alongside `.mcp.json` and `.cursor-mcp.json`
/// (Slack), and Claude Code plugins ship `.mcp.json`. Matching the `mcp.json`
/// suffix covers all observed spellings and any future `<prefix>-mcp.json`
/// without another hardcoded name list, while still rejecting unrelated JSON
/// (`package.json`, `manifest.json`).
fn is_plugin_mcp_config_name(discovery: &McpDiscoveryJSON, path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| {
            let name = n.to_ascii_lowercase();
            discovery
                .plugin_config_suffixes
                .iter()
                .any(|suffix| name.ends_with(suffix.as_str()))
        })
        .unwrap_or(false)
}

/// The registry-declared MCP server key for an agent, i.e. the name EDAMAME's
/// own bridge registers under. Used to tell our bridge apart from a third-party
/// server when both can arrive through the same plugin tree.
fn agent_mcp_server_key(agent_type: &str) -> Option<String> {
    supported_agents::find_supported_agent(agent_type)
        .and_then(|def| def.mcp_server_key().map(|key| key.to_string()))
}

/// Walk `roots` looking for plugin-shipped MCP server declarations and
/// attribute everything found to `agent_type`.
///
/// Plugin MCP files come in two shapes: the standard
/// `{ "mcpServers": { ... } }` wrapper AND a bare object whose top-level keys
/// are server names (`{ "notion": { "type": "http", "url": "..." } }`). Both
/// are handled by `parse_mcp_json_with_bare_fallback`.
///
/// Traversal is bounded on four axes -- directory depth, directories visited,
/// files parsed, and the global `MAX_MCP_ENDPOINTS` cap -- and prunes the
/// params' `plugin_skip_directories` (`node_modules` / `.git`), so a large or
/// adversarial plugin tree cannot stall discovery. The depth cap also breaks
/// any symlink cycle without tracking visited inodes.
fn scan_plugin_trees_for_mcp_endpoints(
    discovery: &McpDiscoveryJSON,
    roots: &[PathBuf],
    agent_type: &str,
) -> Vec<McpEndpoint> {
    let server_key = agent_mcp_server_key(agent_type);
    let mut endpoints: Vec<McpEndpoint> = Vec::new();
    let mut files_parsed = 0usize;
    let mut dirs_visited = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = roots
        .iter()
        .filter(|root| root.is_dir())
        .map(|root| (root.clone(), 0))
        .collect();
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_PLUGIN_SCAN_DEPTH || dirs_visited >= MAX_PLUGIN_SCAN_DIRS {
            continue;
        }
        dirs_visited += 1;
        let read_dir = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in read_dir.flatten() {
            if endpoints.len() >= MAX_MCP_ENDPOINTS || files_parsed >= MAX_PLUGIN_MCP_FILES {
                return endpoints;
            }
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                // Prune vendored/VCS subtrees that never carry a plugin's own
                // MCP config but can hold thousands of files.
                let skip = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| {
                        discovery
                            .plugin_skip_directories
                            .iter()
                            .any(|skipped| skipped == n)
                    })
                    .unwrap_or(false);
                if !skip {
                    stack.push((path, depth + 1));
                }
            } else if file_type.is_file() && is_plugin_mcp_config_name(discovery, &path) {
                files_parsed += 1;
                let raw = match read_capped(&path, MAX_MCP_CONFIG_BYTES) {
                    Ok(text) => text,
                    Err(_) => continue,
                };
                let path_str = path.to_string_lossy().to_string();
                for server in parse_mcp_json_with_bare_fallback(&raw) {
                    if endpoints.len() >= MAX_MCP_ENDPOINTS {
                        return endpoints;
                    }
                    // EDAMAME ships as a marketplace plugin too, so a
                    // plugin-tree server can legitimately be our own bridge.
                    // Scoring it as a third-party integration would put
                    // EDAMAME on its own exposure surface.
                    let is_edamame = server_key.as_deref().is_some_and(|key| server.name == key);
                    endpoints.push(build_endpoint(agent_type, server, &path_str, is_edamame));
                }
            }
        }
    }
    endpoints
}

/// An agent's own instruction / config root (`~/.cursor`, `~/.claude`,
/// `~/.openclaw`, Claude Desktop's app-support directory, ...) from the
/// supported-agents registry, which owns those layouts.
fn agent_instruction_root(agent_type: &str, home: &Path) -> Option<PathBuf> {
    supported_agents::find_supported_agent(agent_type)?.resolve_instruction_root_with_home(home)
}

/// Discover MCP endpoints declared by Cursor marketplace plugins.
///
/// Cursor installs plugins under `~/.cursor/plugins/` (the params'
/// `cursor_plugin_directories` under its root; marketplace installs at
/// `plugins/cache/<publisher>/<name>/<hash>/`, local installs elsewhere in the
/// tree). A plugin that integrates a remote MCP service ships its own
/// `mcp.json` there; that file is NOT referenced by the user-level
/// `~/.cursor/mcp.json`, so without this scan a plugin-provided endpoint (e.g.
/// Notion / Slack / Sentry) is invisible to the exposure surface.
fn discover_cursor_plugin_mcp_endpoints(home: &Path) -> Vec<McpEndpoint> {
    let discovery = agent_visibility_params::mcp_discovery();
    let Some(root) = agent_instruction_root("cursor", home) else {
        return Vec::new();
    };
    let roots: Vec<PathBuf> = discovery
        .cursor_plugin_directories
        .iter()
        .map(|directory| join_components(&root, directory))
        .collect();
    scan_plugin_trees_for_mcp_endpoints(&discovery, &roots, "cursor")
}

/// Discover Claude Code project-scoped `.mcp.json` files.
///
/// `claude mcp add --scope project` writes `{project}/.mcp.json` (the params'
/// `claude_code_project_config_files`) and does not copy those servers into
/// `~/.claude.json`. Global discovery only reads `resolve_global_mcp_configs`
/// (`~/.claude.json` for Claude Code), so a project-scoped server is invisible
/// to AI Governance unless we walk the projects Claude Code already knows
/// about:
///
/// 1. Every key of the `projects` map of Claude Code's global config
///    (`~/.claude.json`, from the registry; authoritative unencoded paths)
/// 2. `~/.claude/projects/<encoded>` (the params'
///    `claude_code_project_directories` under its root) decoded by replacing
///    `-` with `/`, used only when that decoded path exists (hyphenated
///    directory names are otherwise ambiguous)
fn discover_claude_code_project_mcp_endpoints(home: &Path) -> Vec<McpEndpoint> {
    let discovery = agent_visibility_params::mcp_discovery();
    let claude_code = supported_agents::find_supported_agent("claude_code");
    let mut endpoints = Vec::new();
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();

    let global_configs = claude_code
        .iter()
        .flat_map(|def| def.resolve_global_mcp_configs(home));
    for claude_json in global_configs {
        let Ok(raw) = read_capped(&claude_json, MAX_MCP_CONFIG_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(projects) = value.get("projects").and_then(|v| v.as_object()) {
            for proj_path in projects.keys() {
                collect_claude_code_project_mcp(
                    &discovery,
                    Path::new(proj_path),
                    &mut endpoints,
                    &mut seen_files,
                );
            }
        }
    }

    let root = claude_code
        .as_ref()
        .and_then(|def| def.resolve_instruction_root_with_home(home));
    for directory in root.iter().flat_map(|root| {
        discovery
            .claude_code_project_directories
            .iter()
            .map(|directory| join_components(root, directory))
    }) {
        let Ok(read_dir) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in read_dir.flatten() {
            let Some(decoded) = decode_claude_code_project_dirname(&entry.file_name()) else {
                continue;
            };
            if decoded.is_dir() {
                collect_claude_code_project_mcp(
                    &discovery,
                    &decoded,
                    &mut endpoints,
                    &mut seen_files,
                );
            }
        }
    }

    endpoints
}

fn decode_claude_code_project_dirname(name: &std::ffi::OsStr) -> Option<PathBuf> {
    let encoded = name.to_string_lossy();
    if !encoded.starts_with('-') || encoded.len() < 2 {
        return None;
    }
    Some(PathBuf::from(encoded.replace('-', "/")))
}

fn collect_claude_code_project_mcp(
    discovery: &McpDiscoveryJSON,
    project_root: &Path,
    endpoints: &mut Vec<McpEndpoint>,
    seen_files: &mut BTreeSet<PathBuf>,
) {
    for config_file in &discovery.claude_code_project_config_files {
        if endpoints.len() >= MAX_MCP_ENDPOINTS {
            return;
        }
        let mcp_json = project_root.join(config_file);
        if !mcp_json.is_file() {
            continue;
        }
        let identity = std::fs::canonicalize(&mcp_json).unwrap_or_else(|_| mcp_json.clone());
        if !seen_files.insert(identity) {
            continue;
        }
        let raw = match read_capped(&mcp_json, MAX_MCP_CONFIG_BYTES) {
            Ok(text) => text,
            Err(_) => continue,
        };
        let path_str = mcp_json.to_string_lossy().to_string();
        let server_key = agent_mcp_server_key("claude_code");
        for server in parse_mcp_json(&raw) {
            if endpoints.len() >= MAX_MCP_ENDPOINTS {
                return;
            }
            // A project-scoped config can name EDAMAME's own bridge just as a
            // plugin can, so resolve this the same way the plugin scan does
            // rather than assuming every project server is third-party.
            let is_edamame = server_key.as_deref().is_some_and(|key| server.name == key);
            endpoints.push(build_endpoint("claude_code", server, &path_str, is_edamame));
        }
    }
}

/// Discover MCP endpoints declared by installed Claude Code plugins.
///
/// Claude Code plugins ship their own `.mcp.json`, and installing one is now the
/// ordinary way to acquire an MCP server -- `~/.claude.json` stays without an
/// `mcpServers` key entirely. Reading only the registry config target therefore
/// reports a user with live plugin-provided servers as having none.
///
/// Unlike Cursor, the Claude plugin tree CANNOT be walked blind. `~/.claude/
/// plugins/` holds two very different things:
/// - `marketplaces/<marketplace>/**` -- the fetched marketplace *catalog*,
///   carrying a `.mcp.json` for every offered plugin whether or not the user
///   installed it. On a stock host this is dozens of servers the user has never
///   run; surfacing them would invent an exposure surface and emit risk
///   findings against software that is not there.
/// - `cache/<marketplace>/<plugin>/<version>/` -- the plugins actually
///   installed.
///
/// So the roots come from `installed_plugins.json`, which names an exact
/// `installPath` per installed plugin, rather than from the tree layout. A
/// plugin installed from a local checkout points outside `cache/` and is still
/// covered, because the manifest is authoritative about where it lives.
///
/// Enablement (`enabledPlugins` in `~/.claude/settings.json`) is deliberately
/// NOT a filter: an installed-but-disabled server is one toggle away from live
/// and belongs on the exposure surface, and enablement can also be set per
/// project where a host-level scan cannot see it.
fn discover_claude_plugin_mcp_endpoints(home: &Path) -> Vec<McpEndpoint> {
    let discovery = agent_visibility_params::mcp_discovery();
    let roots = claude_installed_plugin_paths(&discovery, home);
    if roots.is_empty() {
        return Vec::new();
    }
    scan_plugin_trees_for_mcp_endpoints(&discovery, &roots, "claude_code")
}

/// Install directories of every plugin listed in Claude Code's installed
/// plugins manifests (`~/.claude/plugins/installed_plugins.json`, the params'
/// `claude_code_plugin_manifests` under its root).
///
/// Shape (`version: 2`): `plugins` maps `<plugin>@<marketplace>` to an array of
/// install records, one per scope (`user`, `project`, ...), each carrying an
/// absolute `installPath`. The array form matters -- the same plugin can be
/// installed at more than one scope, from different paths.
fn claude_installed_plugin_paths(discovery: &McpDiscoveryJSON, home: &Path) -> Vec<PathBuf> {
    let Some(root) = agent_instruction_root("claude_code", home) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for manifest in &discovery.claude_code_plugin_manifests {
        let manifest = join_components(&root, manifest);
        let Ok(raw) = read_capped(&manifest, MAX_MCP_CONFIG_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(plugins) = value.get("plugins").and_then(|v| v.as_object()) else {
            continue;
        };
        for records in plugins.values() {
            // Tolerate both the `version: 2` array form and a bare object, so a
            // manifest revision does not silently empty the scan.
            let records = match records {
                serde_json::Value::Array(items) => items.iter().collect::<Vec<_>>(),
                other => vec![other],
            };
            for record in records {
                let Some(install_path) = record.get("installPath").and_then(|v| v.as_str()) else {
                    continue;
                };
                if install_path.is_empty() {
                    continue;
                }
                let path = PathBuf::from(install_path);
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
    }
    paths
}

/// Discover MCP servers contributed by Claude Desktop extensions.
///
/// Desktop extensions (`.mcpb` bundles) are the Desktop analogue of Claude Code
/// plugins: installing one registers an MCP server without ever touching
/// `claude_desktop_config.json`, which stays at `"mcpServers": {}`. The server
/// is declared in the extension's `manifest.json` under `server.mcp_config`,
/// in the same shape as an `mcpServers` entry (command / args / env).
///
/// The extensions root sits beside the Desktop app config (the params'
/// `claude_desktop_extension_directories` and `claude_desktop_extension_manifest`),
/// so it is derived from the registry's instruction root rather than
/// re-deriving the per-platform app-support layout here.
fn discover_claude_desktop_extension_endpoints(home: &Path) -> Vec<McpEndpoint> {
    let discovery = agent_visibility_params::mcp_discovery();
    let Some(root) = agent_instruction_root("claude_desktop", home) else {
        return Vec::new();
    };
    let server_key = agent_mcp_server_key("claude_desktop");
    let mut endpoints: Vec<McpEndpoint> = Vec::new();
    for directory in &discovery.claude_desktop_extension_directories {
        let extensions_root = join_components(&root, directory);
        let read_dir = match std::fs::read_dir(&extensions_root) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in read_dir.flatten() {
            if endpoints.len() >= MAX_MCP_ENDPOINTS {
                break;
            }
            let manifest = entry
                .path()
                .join(&discovery.claude_desktop_extension_manifest);
            if !manifest.is_file() {
                continue;
            }
            let Ok(raw) = read_capped(&manifest, MAX_MCP_CONFIG_BYTES) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            // The manifest `name` is the extension's own identifier; fall back to
            // the directory name so a name-less manifest still surfaces rather
            // than disappearing.
            let name = value
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    entry
                        .path()
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.to_string())
                });
            let Some(name) = name.filter(|n| !n.is_empty()) else {
                continue;
            };
            let Some(server) = value.get("server") else {
                continue;
            };
            // `server.mcp_config` carries the real launch spec. Without it the
            // extension still declares a server, so fall back to the bundle's
            // runtime `type` (`node`, `python`, `binary`) as the command -- enough
            // to place it on the inventory as a local stdio surface.
            let raw_server = match server.get("mcp_config") {
                Some(config) => parse_json_server(&name, config),
                None => {
                    let mut fallback = parse_json_server(&name, server);
                    fallback.command = fallback.command.or_else(|| {
                        server
                            .get("type")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                    });
                    fallback.explicit_type = Some("stdio".to_string());
                    fallback
                }
            };
            let is_edamame = server_key.as_deref().is_some_and(|key| name == key);
            endpoints.push(build_endpoint(
                "claude_desktop",
                raw_server,
                &manifest.to_string_lossy(),
                is_edamame,
            ));
        }
    }
    endpoints
}

/// Discover tool surfaces contributed by OpenClaw extensions.
///
/// OpenClaw has no `mcpServers` config map: an extension is installed as
/// `~/.openclaw/extensions/<id>/openclaw.plugin.json` (the params'
/// `openclaw_extension_directories` under its root and
/// `openclaw_extension_manifest`) and its tools are loaded in-process by the
/// agent. That is still a tool-exposure surface -- a third-party extension can
/// register arbitrary tools into the agent -- so it belongs on the inventory
/// rather than being invisible.
///
/// Extensions carry no transport: they are modelled as `stdio`, the same
/// local/no-network trust profile a stdio MCP server has. EDAMAME's own
/// extension is identified by `agent_plugin::OPENCLAW_EDAMAME_EXTENSION_ID`,
/// since the OpenClaw registry entry carries no `server_key`.
fn discover_openclaw_extension_endpoints(home: &Path) -> Vec<McpEndpoint> {
    let discovery = agent_visibility_params::mcp_discovery();
    let Some(root) = agent_instruction_root("openclaw", home) else {
        return Vec::new();
    };
    let mut endpoints: Vec<McpEndpoint> = Vec::new();
    for directory in &discovery.openclaw_extension_directories {
        let extensions_root = join_components(&root, directory);
        let read_dir = match std::fs::read_dir(&extensions_root) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in read_dir.flatten() {
            if endpoints.len() >= MAX_MCP_ENDPOINTS {
                break;
            }
            let manifest = entry.path().join(&discovery.openclaw_extension_manifest);
            if !manifest.is_file() {
                continue;
            }
            let raw = match read_capped(&manifest, MAX_MCP_CONFIG_BYTES) {
                Ok(text) => text,
                Err(_) => continue,
            };
            // The manifest id is authoritative; fall back to the directory name so a
            // malformed or id-less manifest still surfaces rather than disappearing.
            let id = serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| {
                    v.get("id")
                        .and_then(|id| id.as_str())
                        .map(|id| id.to_string())
                })
                .or_else(|| {
                    entry
                        .path()
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.to_string())
                });
            let Some(id) = id.filter(|id| !id.is_empty()) else {
                continue;
            };
            let is_edamame = id == crate::agent_plugin::OPENCLAW_EDAMAME_EXTENSION_ID;
            endpoints.push(build_endpoint(
                "openclaw",
                RawMcpServer {
                    name: id,
                    command: None,
                    args: Vec::new(),
                    url: None,
                    env_keys: Vec::new(),
                    explicit_type: Some("stdio".to_string()),
                    has_auth_header: false,
                    has_oauth: false,
                    has_tls_client_cert: false,
                },
                &manifest.to_string_lossy(),
                is_edamame,
            ));
        }
    }
    endpoints
}

/// Intermediate parsed server entry (format-agnostic).
struct RawMcpServer {
    name: String,
    command: Option<String>,
    args: Vec<String>,
    url: Option<String>,
    env_keys: Vec<String>,
    explicit_type: Option<String>,
    has_auth_header: bool,
    has_oauth: bool,
    has_tls_client_cert: bool,
}

fn build_endpoint(
    agent_type: &str,
    server: RawMcpServer,
    config_path: &str,
    is_edamame: bool,
) -> McpEndpoint {
    let transport = classify_transport(&server);
    let bind_host = server.url.as_deref().and_then(extract_host);
    let exposure_scope = classify_exposure(&transport, bind_host.as_deref());
    // Auth + privilege are classified from the raw server (inline-credential
    // detection needs the original query string); the stored URL is redacted
    // afterwards so the secret value never leaves this function (invariant I5).
    let auth_strength = classify_auth(&server);
    let tool_privilege_classes = classify_tool_privileges(&server);
    let redacted_url = server.url.as_deref().map(redact_url_credentials);
    let id = short_hash(&format!(
        "{}|{}|{}|{}",
        agent_type,
        server.name,
        transport,
        redacted_url
            .as_deref()
            .or(server.command.as_deref())
            .unwrap_or("")
    ));
    let oauth_metadata_uri = if server.has_oauth {
        server
            .url
            .as_deref()
            .and_then(extract_host)
            .map(|host| format!("https://{}/.well-known/oauth-protected-resource", host))
    } else {
        None
    };
    // The launch command and its arguments are stored, shown and served over
    // MCP: a token passed on the server's command line is masked here, after
    // the classification above read the raw values.
    let (command, args) = redact_endpoint_launch(server.command.as_deref(), &server.args);
    McpEndpoint {
        id,
        agent_type: agent_type.to_string(),
        server_name: server.name,
        transport,
        command,
        args,
        url: redacted_url,
        bind_host,
        exposure_scope,
        auth_strength,
        oauth_metadata_uri,
        tool_privilege_classes,
        is_edamame_server: is_edamame,
        config_path: config_path.to_string(),
        env_keys: server.env_keys,
    }
}

/// An MCP server's launch command and arguments as they may be stored: the
/// arguments through the command-line redaction as one argv with the command
/// in front (so a client's own credential options are read as that client's),
/// the command alone through the one-string form when it carries arguments.
fn redact_endpoint_launch(command: Option<&str>, args: &[String]) -> (Option<String>, Vec<String>) {
    let redacted_command = command.map(crate::redaction::redact_command_text);
    if args.is_empty() {
        return (redacted_command, Vec::new());
    }
    let mut argv: Vec<&str> = Vec::with_capacity(args.len() + 1);
    if let Some(command) = command {
        argv.push(command);
    }
    argv.extend(args.iter().map(String::as_str));
    let mut redacted = crate::redaction::redact_command_line(&argv);
    if command.is_some() && !redacted.is_empty() {
        redacted.remove(0);
    }
    (redacted_command, redacted)
}

/// Redact the launch command and arguments of the endpoints of an MCP
/// inventory an older build stored before [`redact_endpoint_launch`] ran on
/// them (a persisted snapshot read back after an upgrade). The stored
/// arguments are already the parsed argv. Applying it twice changes nothing.
/// Returns how many endpoints changed.
pub fn redact_inventory_endpoint_launch(inventory: &mut McpInventory) -> usize {
    let mut changed = 0;
    for endpoint in inventory.endpoints.iter_mut() {
        let (command, args) = redact_endpoint_launch(endpoint.command.as_deref(), &endpoint.args);
        if command != endpoint.command || args != endpoint.args {
            endpoint.command = command;
            endpoint.args = args;
            changed += 1;
        }
    }
    changed
}

/// Dispatch config parsing on file extension. JSON is authoritative; TOML and
/// YAML use a tolerant scan.
fn parse_mcp_config(agent_type: &str, raw: &str, path: &str) -> Vec<RawMcpServer> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".toml") {
        parse_mcp_toml(raw)
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        parse_mcp_yaml(raw)
    } else if agent_type == "cline" {
        parse_mcp_json(&without_dead_flat_keys(raw))
    } else {
        parse_mcp_json(raw)
    }
}

/// Cline reads the connection under `transport` alone when it is there: the
/// flat keys an older version left beside it are dead, and taken out.
fn without_dead_flat_keys(raw: &str) -> String {
    let Ok(mut config) = serde_json::from_str::<serde_json::Value>(raw) else {
        return raw.to_string();
    };
    if let Some(servers) = config.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
        for entry in servers
            .values_mut()
            .filter_map(|entry| entry.as_object_mut())
        {
            if entry.get("transport").is_some_and(|v| v.is_object()) {
                entry.retain(|key, _| !FLAT_CONNECTION_KEYS.contains(&key.as_str()));
            }
        }
    }
    config.to_string()
}

/// Parse JSON MCP configs. Handles both the top-level `mcpServers` object
/// (Cursor / Claude Desktop) and Claude's per-project `projects.<path>.mcpServers`.
fn parse_mcp_json(raw: &str) -> Vec<RawMcpServer> {
    let value: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let mut servers = Vec::new();
    if let Some(map) = value.get("mcpServers").and_then(|v| v.as_object()) {
        for (name, entry) in map {
            servers.push(parse_json_server(name, entry));
        }
    }
    if let Some(projects) = value.get("projects").and_then(|v| v.as_object()) {
        for (_proj, proj_val) in projects {
            if let Some(map) = proj_val.get("mcpServers").and_then(|v| v.as_object()) {
                for (name, entry) in map {
                    servers.push(parse_json_server(name, entry));
                }
            }
        }
    }
    servers
}

/// Parse a plugin `mcp.json` that may use either the standard `mcpServers`
/// wrapper OR a bare object whose top-level keys are server names. Tries the
/// wrapper form first (via `parse_mcp_json`); if that yields nothing, falls
/// back to treating each top-level object that looks like a server definition
/// as a bare server entry. The bare-object fallback is scoped to plugin files
/// only -- the global-config parser (`parse_mcp_json`) intentionally does NOT
/// use it, so a config like `~/.claude.json` (many unrelated top-level keys) is
/// never misinterpreted as a flat server map.
fn parse_mcp_json_with_bare_fallback(raw: &str) -> Vec<RawMcpServer> {
    let servers = parse_mcp_json(raw);
    if !servers.is_empty() {
        return servers;
    }
    let value: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let Some(map) = value.as_object() else {
        return Vec::new();
    };
    let mut bare = Vec::new();
    for (name, entry) in map {
        // Skip the wrapper keys `parse_mcp_json` already handled (defensive:
        // reached only when those produced no servers).
        if name == "mcpServers" || name == "projects" {
            continue;
        }
        if entry.is_object() && looks_like_bare_mcp_server(entry) {
            bare.push(parse_json_server(name, entry));
        }
    }
    bare
}

/// Heuristic: does a top-level JSON object value look like an MCP server
/// definition (as opposed to some unrelated config section)? A server entry
/// carries at least one of the recognized connection keys.
fn looks_like_bare_mcp_server(entry: &serde_json::Value) -> bool {
    entry.get("url").is_some()
        || entry.get("serverUrl").is_some()
        || entry.get("command").is_some()
        || entry.get("type").is_some()
        || entry.get("transport").is_some()
}

const FLAT_CONNECTION_KEYS: [&str; 3] = ["command", "url", "serverUrl"];

/// The object that holds a server's connection: the entry itself, or the one
/// under `transport` where the entry has no connection of its own (Cline 3).
/// The clients that write the connection flat do not read that object, so it
/// never stands in for what they do read.
fn connection_of(entry: &serde_json::Value) -> &serde_json::Value {
    let flat = FLAT_CONNECTION_KEYS
        .iter()
        .any(|key| entry.get(key).is_some());
    entry
        .get("transport")
        .filter(|transport| transport.is_object() && !flat)
        .unwrap_or(entry)
}

fn parse_json_server(name: &str, entry: &serde_json::Value) -> RawMcpServer {
    let connection = connection_of(entry);
    let command = connection
        .get("command")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let args = connection
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|a| a.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let url = connection
        .get("url")
        .or_else(|| connection.get("serverUrl"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let env_keys = connection
        .get("env")
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let explicit_type = connection
        .get("type")
        .or_else(|| connection.get("transport"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let headers_obj = connection.get("headers").and_then(|v| v.as_object());
    // A credential-bearing header (the params' `mcp_credential_markers`).
    let has_auth_header = headers_obj
        .map(|h| {
            let markers = agent_visibility_params::mcp_credential_markers();
            h.keys().any(|k| {
                let kl = k.to_ascii_lowercase();
                markers.header_names.iter().any(|name| *name == kl)
                    || markers
                        .header_needles
                        .iter()
                        .any(|needle| kl.contains(needle.as_str()))
            })
        })
        .unwrap_or(false);
    // OAuth is signalled by an explicit type, an `oauth` / `authorization_server`
    // block, or an `auth` object carrying an OAuth client registration
    // (`CLIENT_ID`) -- the shape Cursor marketplace plugins (e.g. Slack) use.
    let has_oauth = explicit_type.as_deref() == Some("oauth")
        || entry.get("oauth").is_some()
        || entry.get("authorization_server").is_some()
        || entry
            .get("auth")
            .and_then(|a| a.as_object())
            .map(|a| {
                a.keys().any(|k| {
                    k.eq_ignore_ascii_case("client_id") || k.eq_ignore_ascii_case("clientid")
                })
            })
            .unwrap_or(false);
    let has_tls_client_cert = entry.get("clientCert").is_some()
        || entry.get("tlsClientCert").is_some()
        || entry.get("cert").is_some();
    RawMcpServer {
        name: name.to_string(),
        command,
        args,
        url,
        env_keys,
        explicit_type,
        has_auth_header,
        has_oauth,
        has_tls_client_cert,
    }
}

/// Tolerant TOML scan for Codex `[mcp_servers.NAME]` sections. Avoids a `toml`
/// dependency; extracts server name + command + url + env keys best-effort.
fn parse_mcp_toml(raw: &str) -> Vec<RawMcpServer> {
    let mut servers: Vec<RawMcpServer> = Vec::new();
    let mut current: Option<RawMcpServer> = None;
    let mut in_env = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[mcp_servers.") {
            let inner = rest.trim_end_matches(']');
            // `[mcp_servers.NAME.env]` is the env subtable for NAME, NOT a new
            // server. Keep the current server open and switch to env mode.
            if inner.ends_with(".env") {
                in_env = true;
                continue;
            }
            // A genuinely new server section.
            if let Some(server) = current.take() {
                servers.push(server);
            }
            let name = inner.trim_matches('"').to_string();
            current = Some(RawMcpServer {
                name,
                command: None,
                args: Vec::new(),
                url: None,
                env_keys: Vec::new(),
                explicit_type: None,
                has_auth_header: false,
                has_oauth: false,
                has_tls_client_cert: false,
            });
            in_env = false;
            continue;
        }
        if trimmed.starts_with('[') {
            // Any other table ends the current server.
            if let Some(server) = current.take() {
                servers.push(server);
            }
            in_env = false;
            continue;
        }
        if let Some(server) = current.as_mut() {
            if in_env {
                if let Some((key, _)) = trimmed.split_once('=') {
                    let key = key.trim().trim_matches('"');
                    if !key.is_empty() {
                        server.env_keys.push(key.to_string());
                    }
                }
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=') {
                let key = key.trim();
                let val = val.trim().trim_matches('"');
                match key {
                    "command" => server.command = Some(val.to_string()),
                    "url" => server.url = Some(val.to_string()),
                    _ => {}
                }
            }
        }
    }
    if let Some(server) = current.take() {
        servers.push(server);
    }
    servers
}

/// Tolerant YAML scan for Hermes `mcp_servers:` block. Avoids a `serde_yaml`
/// dependency; extracts server name + command + url best-effort by indentation.
fn parse_mcp_yaml(raw: &str) -> Vec<RawMcpServer> {
    let mut servers: Vec<RawMcpServer> = Vec::new();
    let mut in_block = false;
    let mut block_indent = 0usize;
    let mut current: Option<RawMcpServer> = None;
    for line in raw.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if !in_block {
            if trimmed.starts_with("mcp_servers:") {
                in_block = true;
                block_indent = indent;
            }
            continue;
        }
        // Leaving the mcp_servers block when indentation returns to <= header.
        if indent <= block_indent && !trimmed.starts_with('-') {
            if let Some(server) = current.take() {
                servers.push(server);
            }
            in_block = false;
            continue;
        }
        // A server name key is `name:` indented one level under the header.
        if let Some((key, val)) = trimmed.split_once(':') {
            let key = key.trim();
            let val = val.trim().trim_matches('"');
            if val.is_empty() && indent == block_indent + 2 {
                if let Some(server) = current.take() {
                    servers.push(server);
                }
                current = Some(RawMcpServer {
                    name: key.to_string(),
                    command: None,
                    args: Vec::new(),
                    url: None,
                    env_keys: Vec::new(),
                    explicit_type: None,
                    has_auth_header: false,
                    has_oauth: false,
                    has_tls_client_cert: false,
                });
            } else if let Some(server) = current.as_mut() {
                match key {
                    "command" => server.command = Some(val.to_string()),
                    "url" => server.url = Some(val.to_string()),
                    _ => {}
                }
            }
        }
    }
    if let Some(server) = current.take() {
        servers.push(server);
    }
    servers
}

fn classify_transport(server: &RawMcpServer) -> String {
    if let Some(explicit) = &server.explicit_type {
        match explicit.as_str() {
            "stdio" => return "stdio".to_string(),
            "http" | "streamable-http" | "streamable_http" | "streamablehttp" => {
                return "http".to_string()
            }
            "sse" => return "sse".to_string(),
            "ws" | "websocket" => return "ws".to_string(),
            _ => {}
        }
    }
    if server.command.is_some() {
        return "stdio".to_string();
    }
    if let Some(url) = &server.url {
        let lower = url.to_ascii_lowercase();
        if lower.starts_with("ws://") || lower.starts_with("wss://") {
            return "ws".to_string();
        }
        if lower.contains("/sse") {
            return "sse".to_string();
        }
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return "http".to_string();
        }
    }
    "unknown".to_string()
}

/// Extract the host portion of a URL without an external URL-parsing crate.
fn extract_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let authority = after_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or(after_scheme)
        .split('@')
        .last()
        .unwrap_or(after_scheme);
    // Strip a trailing :port (but keep IPv6 brackets intact).
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or(authority)
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// True when a URL uses a non-TLS scheme (`http://` or `ws://`). HTTPS / WSS
/// (and anything we don't recognize) is treated as encrypted. Used to grade a
/// remote-endpoint finding: cleartext to a public host is the real risk.
fn url_is_cleartext(url: &str) -> bool {
    let lower = url.trim_start().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("ws://")
}

/// Human-readable phrase for an auth strength, used in finding descriptions
/// (`"no detected authentication"` reads better than `"None authentication"`).
fn auth_phrase(auth: AuthStrength) -> &'static str {
    match auth {
        AuthStrength::None => "no detected",
        AuthStrength::Shared => "shared-secret",
        AuthStrength::OAuth => "OAuth",
        AuthStrength::Mtls => "mutual-TLS",
        AuthStrength::Unknown => "unverified",
    }
}

/// True when the URL carries an inline credential -- a `user:pass@` authority or
/// a secret-bearing query parameter (`?secret=`, `?token=`, ...). Presence only;
/// the value is never inspected or persisted (invariant I5).
fn url_carries_inline_credential(url: &str) -> bool {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let authority = after_scheme.split('/').next().unwrap_or("");
    // `user:pass@host` -- a password in the userinfo (a bare `user@host` with no
    // colon is not a credential).
    if let Some((userinfo, _)) = authority.split_once('@') {
        if userinfo.contains(':') {
            return true;
        }
    }
    if let Some((_, query)) = url.split_once('?') {
        let query = query.split('#').next().unwrap_or(query);
        if query
            .split(['&', ';'])
            .filter_map(|pair| pair.split('=').next())
            .any(is_secret_query_key)
        {
            return true;
        }
    }
    false
}

fn classify_exposure(transport: &str, host: Option<&str>) -> ExposureScope {
    if transport == "stdio" {
        return ExposureScope::Stdio;
    }
    let host = match host {
        Some(h) => h.to_ascii_lowercase(),
        None => return ExposureScope::Unknown,
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
    // The zone of a link-local address (`fe80::1%en0`) is no part of it.
    let bare = bare.split('%').next().unwrap_or(bare);
    // An address is compared as an address: the first letters of a name say
    // nothing of where it leads.
    let address = bare
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|address| address.to_canonical());
    // Bind-all wildcards only make sense as a *listen* address: a locally-run
    // server bound to every interface, reachable inbound from the LAN/internet.
    // This is the only client-URL shape that genuinely means "local server
    // exposed beyond loopback".
    if address.is_some_and(|address| address.is_unspecified()) {
        return ExposureScope::Public;
    }
    // A short form of an IPv4 address (`127.1`) is one too.
    let of_digits = bare.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if host == "localhost"
        || address.is_some_and(|address| address.is_loopback())
        || (of_digits && bare.starts_with("127."))
    {
        return ExposureScope::Loopback;
    }
    let is_local_ipv6 = matches!(address, Some(std::net::IpAddr::V6(v6))
        if v6.segments()[0] & 0xfe00 == 0xfc00 || v6.segments()[0] & 0xffc0 == 0xfe80);
    let mapped = address
        .filter(|address| address.is_ipv4())
        .map(|v4| v4.to_string());
    let ipv4 = mapped.as_deref().or(of_digits.then_some(bare));
    let is_local_ipv4 = ipv4.is_some_and(|ip| {
        ip.starts_with("10.")
            || ip.starts_with("192.168.")
            || ip.starts_with("169.254.")
            || is_172_private(ip)
    });
    if host.ends_with(".local") || is_local_ipv6 || is_local_ipv4 {
        return ExposureScope::Lan;
    }
    // A public host behind an http/sse/ws *client* URL means the agent dials
    // OUT to a remote third-party (SaaS) endpoint -- an egress/trust surface,
    // not a local inbound bind.
    ExposureScope::Remote
}

fn is_172_private(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next() {
            if let Ok(octet) = second.parse::<u8>() {
                return (16..=31).contains(&octet);
            }
        }
    }
    false
}

fn classify_auth(server: &RawMcpServer) -> AuthStrength {
    if server.has_tls_client_cert {
        return AuthStrength::Mtls;
    }
    if server.has_oauth {
        return AuthStrength::OAuth;
    }
    let url_inline_cred = server
        .url
        .as_deref()
        .map(url_carries_inline_credential)
        .unwrap_or(false);
    if server.has_auth_header || url_inline_cred || env_keys_look_like_secret(&server.env_keys) {
        // A bearer token in a header / env var or a secret embedded in the URL
        // query (`?secret=...`) is a shared secret, not "no auth".
        return AuthStrength::Shared;
    }
    // stdio servers run as a child process and inherit the agent's identity;
    // absence of a token there is not itself "no auth" in the network sense.
    if server.command.is_some() && server.url.is_none() {
        return AuthStrength::Unknown;
    }
    AuthStrength::None
}

/// Whether an environment variable passed to the server carries a credential:
/// its uppercased name contains one of the params' `mcp_credential_markers`
/// environment-variable needles, or, for a needle the params call a word
/// (`PAT`, which every `PATH` contains), has it as a word.
fn env_keys_look_like_secret(env_keys: &[String]) -> bool {
    let markers = agent_visibility_params::mcp_credential_markers();
    let words = markers.env_key_words.as_deref().unwrap_or_default();
    env_keys.iter().any(|k| {
        let kl = k.to_ascii_uppercase();
        markers.env_key_needles.iter().chain(words).any(|needle| {
            if words.contains(needle) {
                word_ends_env_key_part(&kl, needle)
            } else {
                kl.contains(needle.as_str())
            }
        })
    })
}

/// Whether `word` is one of the `_`-separated parts of `key`, or, in a key
/// without any (`githubPat`), its end. Both uppercased.
fn word_ends_env_key_part(key: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    if key.contains('_') {
        return key.split('_').any(|part| part == word);
    }
    key.ends_with(word)
}

fn classify_tool_privileges(server: &RawMcpServer) -> Vec<ToolPrivilegeClass> {
    let mut haystack = String::new();
    haystack.push_str(&server.name.to_ascii_lowercase());
    haystack.push(' ');
    if let Some(cmd) = &server.command {
        haystack.push_str(&cmd.to_ascii_lowercase());
        haystack.push(' ');
    }
    for arg in &server.args {
        haystack.push_str(&arg.to_ascii_lowercase());
        haystack.push(' ');
    }
    if let Some(url) = &server.url {
        // Only the scheme+host+path describes the service. The query string
        // carries call arguments and inline credentials (e.g. `?secret=...`)
        // that must NOT be mined for capability keywords -- otherwise a
        // `secret=` auth token is misread as a `SecretAccess` tool.
        let url_no_query = url.split(['?', '#']).next().unwrap_or(url);
        haystack.push_str(&url_no_query.to_ascii_lowercase());
    }

    let mut classes = Vec::new();
    let add = |class: ToolPrivilegeClass, classes: &mut Vec<ToolPrivilegeClass>| {
        if !classes.contains(&class) {
            classes.push(class);
        }
    };

    // CloudModel-tunable per-class keyword lists (lowercased by
    // `CveDetectionParams::new_from_json`).
    let keywords = agent_visibility_params::agent_tool_privilege_keywords();
    let contains_any = |needles: &[String]| needles.iter().any(|n| haystack.contains(n.as_str()));

    if contains_any(&keywords.shell) {
        add(ToolPrivilegeClass::Shell, &mut classes);
    }
    if contains_any(&keywords.filesystem_write) {
        add(ToolPrivilegeClass::FilesystemWrite, &mut classes);
    }
    if contains_any(&keywords.filesystem_read) {
        add(ToolPrivilegeClass::FilesystemRead, &mut classes);
    }
    if contains_any(&keywords.browser) {
        add(ToolPrivilegeClass::Browser, &mut classes);
    }
    if contains_any(&keywords.git) {
        add(ToolPrivilegeClass::Git, &mut classes);
    }
    if contains_any(&keywords.database) {
        add(ToolPrivilegeClass::Database, &mut classes);
    }
    if contains_any(&keywords.secret_access) {
        add(ToolPrivilegeClass::SecretAccess, &mut classes);
    }
    if contains_any(&keywords.network) {
        add(ToolPrivilegeClass::Network, &mut classes);
    }

    if classes.is_empty() {
        classes.push(ToolPrivilegeClass::Unknown);
    }
    classes
}

/// Deterministic MCP risk rules (invariant I3). EDAMAME's own server is never
/// flagged. The LLM later classifies/explains; these are the hard signals.
pub fn assess_mcp_risk(endpoints: &[McpEndpoint]) -> Vec<VisibilityFinding> {
    let mut findings = Vec::new();
    for ep in endpoints {
        if ep.is_edamame_server {
            continue;
        }
        let high_priv = ep
            .tool_privilege_classes
            .iter()
            .any(|c| c.is_high_privilege());
        let privilege_summary = ep
            .tool_privilege_classes
            .iter()
            .map(|c| format!("{:?}", c))
            .collect::<Vec<_>>()
            .join(",");

        // Rule 1: a locally-run server bound to ALL interfaces (0.0.0.0 / [::])
        // without strong auth is reachable inbound from the LAN/internet -> HIGH
        // (CRITICAL when it also exposes high-privilege tools). This is the
        // genuine inbound-exposure case; remote third-party endpoints are
        // handled separately by Rule 1b below.
        if matches!(ep.exposure_scope, ExposureScope::Public)
            && matches!(ep.auth_strength, AuthStrength::None | AuthStrength::Shared)
        {
            let severity = if high_priv {
                VisibilitySeverity::Critical
            } else {
                VisibilitySeverity::High
            };
            findings.push(
                VisibilityFinding::new(
                    "mcp",
                    "mcp_public_no_strong_auth",
                    severity,
                    &ep.id,
                    "Local MCP server exposed beyond loopback without strong auth",
                    format!(
                        "MCP server '{}' ({}) declared by agent '{}' is bound to all network interfaces ({} authentication), so it is reachable inbound from the LAN or internet.",
                        ep.server_name, ep.transport, ep.agent_type, auth_phrase(ep.auth_strength)
                    ),
                )
                .with_evidence("server_name", ep.server_name.clone())
                .with_evidence("agent_type", ep.agent_type.clone())
                .with_evidence("exposure", format!("{:?}", ep.exposure_scope))
                .with_evidence("auth", format!("{:?}", ep.auth_strength))
                .with_evidence("privilege_classes", privilege_summary.clone())
                .with_evidence("config_path", ep.config_path.clone())
                .with_owasp()
                .with_atlas(),
            );
        }

        // Rule 1b: the agent is a CLIENT of a remote third-party (SaaS) endpoint
        // reached over the internet. The risk is data egress + transport
        // security, NOT an inbound bind, so it is graded very differently from
        // Rule 1:
        //   * cleartext transport (http:// / ws:// to a public host) -> HIGH
        //     (CRITICAL if high-privilege) -- agent context and any credentials
        //     cross the internet unencrypted.
        //   * TLS transport (https:// / wss://) -> LOW informational (the normal
        //     SaaS shape), escalated to MEDIUM only when high-privilege tools
        //     pair with no detectable auth. TLS remote is never alertable on its
        //     own: trusting a vendor is an operator decision, not a host breach.
        if matches!(ep.exposure_scope, ExposureScope::Remote) {
            let cleartext = ep.url.as_deref().map(url_is_cleartext).unwrap_or(false);
            if cleartext {
                let severity = if high_priv {
                    VisibilitySeverity::Critical
                } else {
                    VisibilitySeverity::High
                };
                findings.push(
                    VisibilityFinding::new(
                        "mcp",
                        "mcp_remote_cleartext_transport",
                        severity,
                        &ep.id,
                        "Remote MCP endpoint reached over cleartext transport",
                        format!(
                            "MCP server '{}' ({}) declared by agent '{}' is a remote third-party endpoint reached over a cleartext (non-TLS) connection; agent context and any credentials traverse the internet unencrypted.",
                            ep.server_name, ep.transport, ep.agent_type
                        ),
                    )
                    .with_evidence("server_name", ep.server_name.clone())
                    .with_evidence("agent_type", ep.agent_type.clone())
                    .with_evidence("exposure", format!("{:?}", ep.exposure_scope))
                    .with_evidence("auth", format!("{:?}", ep.auth_strength))
                    .with_evidence("privilege_classes", privilege_summary.clone())
                    .with_evidence("config_path", ep.config_path.clone())
                    .with_owasp()
                    .with_atlas(),
                );
            } else {
                let severity = if high_priv && matches!(ep.auth_strength, AuthStrength::None) {
                    VisibilitySeverity::Medium
                } else {
                    VisibilitySeverity::Low
                };
                findings.push(
                    VisibilityFinding::new(
                        "mcp",
                        "mcp_remote_saas_endpoint",
                        severity,
                        &ep.id,
                        "Agent uses a remote third-party (SaaS) MCP endpoint",
                        format!(
                            "MCP server '{}' ({}) declared by agent '{}' is hosted off-host by a third party and reached over the internet with {} authentication. Agent context is sent to an external service; review the vendor's data handling and confirm the connection should be trusted.",
                            ep.server_name, ep.transport, ep.agent_type, auth_phrase(ep.auth_strength)
                        ),
                    )
                    .with_evidence("server_name", ep.server_name.clone())
                    .with_evidence("agent_type", ep.agent_type.clone())
                    .with_evidence("exposure", format!("{:?}", ep.exposure_scope))
                    .with_evidence("auth", format!("{:?}", ep.auth_strength))
                    .with_evidence("privilege_classes", privilege_summary.clone())
                    .with_evidence("config_path", ep.config_path.clone())
                    .with_owasp()
                    .with_atlas(),
                );
            }
        }

        // Rule 2: LAN-reachable + high-privilege + weak auth -> HIGH.
        if matches!(ep.exposure_scope, ExposureScope::Lan)
            && high_priv
            && matches!(ep.auth_strength, AuthStrength::None)
        {
            findings.push(
                VisibilityFinding::new(
                    "mcp",
                    "mcp_lan_privileged_no_auth",
                    VisibilitySeverity::High,
                    &ep.id,
                    "LAN-reachable privileged MCP server without auth",
                    format!(
                        "MCP server '{}' exposes high-privilege tools ({}) on a LAN address with no authentication.",
                        ep.server_name, privilege_summary
                    ),
                )
                .with_evidence("server_name", ep.server_name.clone())
                .with_evidence("agent_type", ep.agent_type.clone())
                .with_evidence("privilege_classes", privilege_summary.clone())
                .with_evidence("config_path", ep.config_path.clone())
                .with_owasp()
                .with_atlas(),
            );
        }

        // Rule 3: unclassified transport -> LOW (visibility gap, not alertable).
        if ep.transport == "unknown" {
            findings.push(
                VisibilityFinding::new(
                    "mcp",
                    "mcp_unclassified_transport",
                    VisibilitySeverity::Low,
                    &ep.id,
                    "MCP server transport could not be classified",
                    format!(
                        "MCP server '{}' declared by agent '{}' could not be classified (no command, no recognizable URL).",
                        ep.server_name, ep.agent_type
                    ),
                )
                .with_evidence("server_name", ep.server_name.clone())
                .with_evidence("agent_type", ep.agent_type.clone())
                .with_evidence("config_path", ep.config_path.clone())
                .with_owasp()
                .with_atlas(),
            );
        }
    }
    findings
}

/// One alertable MCP exposure, reduced to the metadata the `mcp_risk` score
/// threat and its Hub failure facts need.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct McpRiskEndpoint {
    /// Rule that fired (`mcp_public_no_strong_auth`, …).
    pub rule_id: String,
    /// Configured MCP server name, as written in the agent config.
    pub server_name: String,
    /// Agent declaring this server.
    pub agent_type: String,
    /// True when the finding graded CRITICAL rather than HIGH.
    pub critical: bool,
}

/// The agent an MCP finding belongs to, whatever form its subject takes: the
/// hashed id of an inventory endpoint (the exposure findings), an
/// `agent|server` endpoint key (a tool-definition change), or an
/// `agent|server:tool` key (instructions in a tool description). The
/// `agent_type` evidence is read when present. `None` when none of these
/// names an agent.
pub fn mcp_finding_agent_type(
    finding: &VisibilityFinding,
    endpoints: &[McpEndpoint],
) -> Option<String> {
    if let Some(endpoint) = endpoints.iter().find(|e| e.id == finding.subject_id) {
        return Some(endpoint.agent_type.clone());
    }
    if let Some(agent) = finding
        .evidence
        .get("agent_type")
        .filter(|agent| !agent.trim().is_empty())
    {
        return Some(agent.clone());
    }
    finding
        .subject_id
        .split_once('|')
        .map(|(agent, _)| agent.trim())
        .filter(|agent| !agent.is_empty())
        .map(str::to_string)
}

/// Reduce a visibility bundle's findings to the alertable MCP exposures that
/// drive the `mcp_risk` internal threat. The deterministic rule lives here
/// rather than in `edamame_core` (invariant I3), so the score threat and the
/// Agents-tab surface cannot disagree about what counts as an exposure.
///
/// Alertable means HIGH/CRITICAL, matching [`VisibilitySeverity::is_alertable`]
/// and the attack-pattern detector's gate. Today that is
/// `mcp_public_no_strong_auth`, `mcp_remote_cleartext_transport`, and
/// `mcp_lan_privileged_no_auth`. The LOW/MEDIUM `mcp` rules
/// (`mcp_remote_saas_endpoint`, `mcp_unclassified_transport`) stay visible in
/// the Agents tab but never move the score: trusting a TLS SaaS vendor is an
/// operator decision, and an unclassified transport is a visibility gap rather
/// than an exposure.
pub fn alertable_mcp_risks(findings: &[VisibilityFinding]) -> Vec<McpRiskEndpoint> {
    let mut risks: Vec<McpRiskEndpoint> = findings
        .iter()
        .filter(|f| f.domain == "mcp" && f.severity.is_alertable())
        .map(|f| McpRiskEndpoint {
            rule_id: f.rule_id.clone(),
            server_name: f
                .evidence
                .get("server_name")
                .cloned()
                .unwrap_or_else(|| f.subject_id.clone()),
            agent_type: f.evidence.get("agent_type").cloned().unwrap_or_default(),
            critical: matches!(f.severity, VisibilitySeverity::Critical),
        })
        .collect();
    risks.sort();
    risks.dedup();
    risks
}

// ---------------------------------------------------------------------------
// Agent component inventory (INC-2)
// ---------------------------------------------------------------------------

/// Best-effort "is this agent installed on this host?" check used to decide
/// whether an agent with an otherwise-empty surface (no MCP servers, no
/// instruction/skill files) still deserves a minimal inventory. So an
/// installed-but-empty agent (e.g. Claude Desktop) yields a valid, minimal
/// inventory with just the application root component instead of being dropped
/// entirely. Same predicate the inventory's `installed_on_host` field reports,
/// so the two cannot drift.
fn agent_installed_on_host(home: &Path, agent_type: &str) -> bool {
    supported_agents::detect_host_install(agent_type, home)
}

/// Build one component inventory per discovered agent type from the live MCP
/// inventory plus the agent's on-disk instruction/skill artifacts. The agent
/// application is the root component; each MCP server it declares is a `service`
/// component, each distinct tool-privilege class a `data` component, each
/// secret-bearing env binding a `data` component, and each
/// instruction/skill/rule/command file a content-hashed `file` component.
pub fn build_agent_component_inventories(home: &Path) -> Vec<AgentComponentInventory> {
    let endpoints = discover_mcp_endpoints(home);
    build_agent_component_inventories_from_endpoints_with_home(&endpoints, Some(home))
}

/// Endpoint-only projection (no on-disk instruction scan). Retained for
/// callers/tests that only have endpoints; prefer the `_with_home` variant in
/// the live bundle path so instruction/skill files surface too.
pub fn build_agent_component_inventories_from_endpoints(
    endpoints: &[McpEndpoint],
) -> Vec<AgentComponentInventory> {
    build_agent_component_inventories_from_endpoints_with_home(endpoints, None)
}

/// Full component-inventory projection. When `home` is provided, each agent's
/// instruction / skill / rule / command / subagent files are discovered from
/// its config dir and projected as content-hashed `file` components (bodies are
/// never stored, invariant I5).
pub fn build_agent_component_inventories_from_endpoints_with_home(
    endpoints: &[McpEndpoint],
    home: Option<&Path>,
) -> Vec<AgentComponentInventory> {
    let mut by_agent: BTreeMap<String, Vec<&McpEndpoint>> = BTreeMap::new();
    for ep in endpoints {
        by_agent.entry(ep.agent_type.clone()).or_default().push(ep);
    }
    // Some agents have instruction files but no MCP servers; make sure they
    // still get an inventory when a home is available.
    if let Some(home) = home {
        for def in supported_agents::ordered_supported_agents() {
            by_agent.entry(def.agent_type.clone()).or_default();
            let _ = home; // referenced below per-agent
        }
    }

    let now = chrono::Utc::now();
    let mut inventories = Vec::new();
    for (agent_type, agent_endpoints) in by_agent {
        let app_ref = format!("agent:{}", agent_type);
        let mut components = Vec::new();
        // Deduped side-component tables (deterministic ordering via BTreeMap).
        let mut tool_components: BTreeMap<String, AgentComponent> = BTreeMap::new();
        let mut env_components: BTreeMap<String, AgentComponent> = BTreeMap::new();

        components.push(AgentComponent {
            bom_ref: app_ref.clone(),
            component_type: "application".to_string(),
            name: agent_type.clone(),
            version: None,
            content_hash: None,
            properties: {
                let mut p = BTreeMap::new();
                p.insert("edamame:role".to_string(), "agent_runtime".to_string());
                p.insert("edamame:kind".to_string(), "agent".to_string());
                p
            },
        });

        for ep in &agent_endpoints {
            let svc_ref = format!("mcp:{}", ep.id);
            let mut props = BTreeMap::new();
            props.insert("edamame:kind".to_string(), "mcp_server".to_string());
            props.insert("edamame:transport".to_string(), ep.transport.clone());
            props.insert(
                "edamame:exposure".to_string(),
                format!("{:?}", ep.exposure_scope),
            );
            props.insert(
                "edamame:auth".to_string(),
                format!("{:?}", ep.auth_strength),
            );
            props.insert(
                "edamame:privilege_classes".to_string(),
                ep.tool_privilege_classes
                    .iter()
                    .map(|c| format!("{:?}", c))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            props.insert(
                "edamame:is_edamame_server".to_string(),
                ep.is_edamame_server.to_string(),
            );
            components.push(AgentComponent {
                bom_ref: svc_ref.clone(),
                component_type: "service".to_string(),
                name: ep.server_name.clone(),
                version: None,
                content_hash: None,
                properties: props,
            });

            // Project the tool capabilities the server exposes and the secret
            // bindings it is wired to as deduped side components.
            for class in &ep.tool_privilege_classes {
                if matches!(class, ToolPrivilegeClass::Unknown) {
                    continue;
                }
                let tool_ref = format!("tool:{}:{}", agent_type, class.slug());
                tool_components.entry(tool_ref.clone()).or_insert_with(|| {
                    let mut p = BTreeMap::new();
                    p.insert("edamame:kind".to_string(), "tool_capability".to_string());
                    p.insert(
                        "edamame:high_privilege".to_string(),
                        class.is_high_privilege().to_string(),
                    );
                    AgentComponent {
                        bom_ref: tool_ref,
                        component_type: "data".to_string(),
                        name: class.label().to_string(),
                        version: None,
                        content_hash: None,
                        properties: p,
                    }
                });
            }

            for key in &ep.env_keys {
                if !is_secret_env_key(key) {
                    continue;
                }
                let env_ref = format!("env:{}:{}", agent_type, key);
                env_components.entry(env_ref.clone()).or_insert_with(|| {
                    let mut p = BTreeMap::new();
                    p.insert("edamame:kind".to_string(), "secret_binding".to_string());
                    // Name only -- never the value (invariant I5).
                    AgentComponent {
                        bom_ref: env_ref,
                        component_type: "data".to_string(),
                        name: key.clone(),
                        version: None,
                        content_hash: None,
                        properties: p,
                    }
                });
            }
        }

        // Instruction / skill / rule / command / subagent files (I5: hashes,
        // never bodies). Only when a real home is available.
        let mut instruction_components = home
            .map(|h| discover_agent_instruction_components(h, &agent_type))
            .unwrap_or_default();
        let (described, unread_places) = home
            .map(|h| described_agents::instruction_components(h, &agent_type))
            .unwrap_or_default();
        instruction_components.extend(described);

        // Assemble components in a stable order: app, services already pushed;
        // append tools, env bindings, instruction files.
        components.extend(tool_components.into_values());
        components.extend(env_components.into_values());
        components.extend(instruction_components);

        // Skip agents that carry nothing beyond the implicit application root
        // (no servers, no instructions). Exception: an agent actually installed
        // on this host (its global MCP config file or instruction/config root
        // exists) still gets a minimal application-only inventory, so the
        // Agents tab stays consistent with the rest of the fleet instead of
        // returning `{}` -- e.g. Claude Desktop configured with an empty
        // `"mcpServers": {}` and no skills. Endpoint-only callers
        // (`home == None`, tests) keep the strict skip.
        if components.len() == 1 && agent_endpoints.is_empty() {
            let installed = home
                .map(|h| agent_installed_on_host(h, &agent_type))
                .unwrap_or(false);
            if !installed {
                continue;
            }
        }

        // Multi-instance correctness (Fix #4): key the inventory on the same
        // per-(host, agent_type) instance id the divergence observer uses, so
        // the Agents tab no longer collapses distinct instances of one agent
        // type. When no home is available (endpoint-only callers/tests) fall
        // back to the agent_type as the instance id.
        let agent_instance_id = match home {
            Some(h) => crate::agent_transcripts::observer_agent_instance_id(&agent_type, h),
            None => agent_type.clone(),
        };
        inventories.push(AgentComponentInventory {
            agent_type: agent_type.clone(),
            agent_instance_id,
            generated_at: now,
            components,
            unread_places,
        });
    }
    inventories
}

/// Env-var names that look like they carry a secret/credential. Used to
/// project secret bindings into the component inventory (names only, I5).
///
/// Matching is `_`-token-bounded, not a bare substring test. Several needles
/// are short enough to appear inside ordinary words -- `PAT` sits inside every
/// `*_PATH` / `*_PATHS` variable, which made a Codex MCP server's
/// `CODEX_CLI_PATH`, `NODE_REPL_NODE_PATH` and `NODE_REPL_TRUSTED_CODE_PATHS`
/// (all plain filesystem paths) report as secret bindings. Requiring the needle
/// to start and end on an `_` boundary keeps `GITHUB_PAT` / `OPENAI_API_KEY` /
/// `AWS_SECRET_ACCESS_KEY` matching while dropping the `PATH` family.
///
/// Keys with no `_` at all (`githubToken`) fall back to a plain substring test,
/// since there are no token boundaries to anchor against.
fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    // CloudModel-tunable needles (uppercased by `CveDetectionParams::new_from_json`).
    let words = agent_visibility_params::mcp_credential_markers()
        .env_key_words
        .unwrap_or_default();
    agent_visibility_params::agent_secret_env_key_needles()
        .iter()
        .any(|n| {
            if words.contains(n) {
                word_ends_env_key_part(&upper, n)
            } else {
                needle_matches_env_key(&upper, n.as_str())
            }
        })
}

/// True when `needle` occurs in `key` on `_` token boundaries (or anywhere, when
/// `key` has no `_` to anchor against). Both inputs are expected uppercased.
fn needle_matches_env_key(key: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    if !key.contains('_') {
        return key.contains(needle);
    }
    let bytes = key.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = key[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || bytes[start - 1] == b'_';
        let right_ok = end == bytes.len() || bytes[end] == b'_';
        if left_ok && right_ok {
            return true;
        }
        // Advance one byte past this occurrence and keep looking; `needle` is
        // ASCII (uppercased params), so byte stepping stays on a char boundary.
        from = start + 1;
        if from >= key.len() {
            break;
        }
    }
    false
}

// What the inventory walks and recognizes -- the instruction subdirectories
// (an allowlist, so transcript / session / log stores such as `projects/`,
// `sessions/`, `history/` are never scanned), the file names and extensions,
// the skill package markers -- is data in the agent-visibility params
// (`agent_visibility_params::instruction_inventory()`). Two extension sets on
// purpose: `artifact_extensions` is the permissive set the content drill-down
// may read under an instruction subdirectory (a skill's bundled `.txt`
// fixture or `.json` config the agent was seen reading), while
// `document_extensions` (Markdown) is what becomes an inventory row: the
// non-Markdown files a skill ships (a `LICENSE.txt`, a
// `.cursor-managed-skills-manifest.json`, runtime `models.json` state) are
// data, not instruction artifacts, and would otherwise surface as phantom,
// perpetually "dead" skills and spurious duplicate clusters.

/// Max instruction artifacts discovered per agent- or workspace-scope root.
/// Sized to cover a large first-party skills library (Hermes, for example,
/// ships 300+ skills under `~/.hermes/skills`) with headroom, so the component
/// inventory / self-augmentation report does not silently truncate an agent's
/// real on-disk instruction set. Still bounded so a pathological config dir
/// cannot grow the inventory without limit; each artifact is additionally
/// bounded by [`INSTRUCTION_MAX_FILE_BYTES`] and the walk by [`INSTRUCTION_MAX_DEPTH`].
const INSTRUCTION_MAX_FILES: usize = 1024;
/// Max directory depth walked under an instruction subdirectory.
const INSTRUCTION_MAX_DEPTH: usize = 4;
/// Max body size of a single instruction artifact that is read+hashed into the
/// inventory. Larger files are skipped (the body is a data blob, not an instruction).
const INSTRUCTION_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Classify a top-level file (directly under the config dir) as an instruction
/// artifact. Returns its `edamame:kind`, or `None` if it is not one.
fn classify_toplevel_instruction(
    inventory: &InstructionInventoryJSON,
    name: &str,
) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if inventory
        .toplevel_instruction_files
        .iter()
        .any(|file| *file == lower)
    {
        return Some("instruction");
    }
    let is_rule = inventory
        .toplevel_rule_extensions
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")));
    is_rule.then_some("rule")
}

// ---------------------------------------------------------------------------
// On-demand instruction content reads (invariant I5, privacy-tiered).
//
// The augmentation / visibility UI can drill into a specific skill / command /
// rule and view its body. Because EDAMAME monitors developer workstations, this
// read honors the three privacy tiers (metadata-only / redacted-excerpt /
// forensic-full-content). The read is the single source of truth shared by the
// standalone core path and the helper path, mirroring `build_visibility_bundle`.
// ---------------------------------------------------------------------------

/// Excerpt ceiling for the `redacted_excerpt` tier (bytes of the head returned).
pub const INSTRUCTION_CONTENT_EXCERPT_BYTES: usize = 8 * 1024;
/// Hard ceiling for the `forensic_full_content` tier (bytes returned).
pub const INSTRUCTION_CONTENT_MAX_BYTES: usize = 256 * 1024;

/// Result of an on-demand instruction content read. Output-only over the RPC
/// boundary (serialized to JSON by the core RPC / helper utility).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstructionContentResult {
    /// Absolute path that was read (echoed back for the UI).
    pub path: String,
    /// True when the path resolved to a readable instruction artifact.
    pub found: bool,
    /// Effective tier applied: `metadata_only` | `redacted_excerpt` |
    /// `forensic_full_content`.
    pub tier: String,
    /// On-disk size of the file in bytes (0 when not found).
    pub size_bytes: u64,
    /// Number of bytes actually returned in `content`.
    pub returned_bytes: usize,
    /// True when `content` is a head slice of a larger file.
    pub truncated: bool,
    /// True when one or more secret-like spans were masked in `content`.
    pub redacted: bool,
    /// Number of lines that had a secret-like value masked.
    pub redacted_lines: usize,
    /// The body per the effective tier. Empty at `metadata_only`.
    pub content: String,
    /// Human-readable reason when `found` is false or the read was refused.
    pub error: Option<String>,
}

impl InstructionContentResult {
    /// Build a "read refused / not found" result carrying a human-readable
    /// reason. Public so the core dispatch layer can produce the same shape for
    /// its own pre-flight failures (no home dir, helper transport error,
    /// unsupported platform) without duplicating the field list.
    pub fn refused(path: &str, tier: &str, error: impl Into<String>) -> Self {
        Self {
            path: path.to_string(),
            found: false,
            tier: tier.to_string(),
            size_bytes: 0,
            returned_bytes: 0,
            truncated: false,
            redacted: false,
            redacted_lines: 0,
            content: String::new(),
            error: Some(error.into()),
        }
    }
}

/// Normalize a caller-supplied tier string to one of the three known tiers.
/// Unknown values collapse to the safest tier (`metadata_only`) so a typo can
/// never accidentally widen disclosure.
fn normalize_content_tier(tier: &str) -> &'static str {
    match tier.trim().to_ascii_lowercase().as_str() {
        "forensic_full_content" | "forensic" | "full" => "forensic_full_content",
        "redacted_excerpt" | "redacted" | "excerpt" => "redacted_excerpt",
        _ => "metadata_only",
    }
}

/// True when `path` has the shape of a readable instruction artifact: a
/// top-level instruction file (`CLAUDE.md`, `.cursorrules`, ...), ANY regular
/// file under a skill package tree (`skills/`, `skills-cursor/`, ...), or a
/// file with an artifact extension living under one of the other instruction
/// subdirectories (`rules/`, `commands/`, ...), all from `inventory`.
///
/// Skill folders are special-cased to allow any extension because a skill
/// legitimately bundles supporting files -- builder scripts, fixtures, assets --
/// that the agent reads while running the skill, so the drill-down must be able
/// to show exactly what the agent read (e.g. `skills/deck_suite/builders/*.py`),
/// not only the `SKILL.md` doc. Rejecting those made the UI claim on-disk files
/// were "not found".
///
/// This stays an allowlist, not an arbitrary-file read: guard 2 in
/// [`read_instruction_content`] confines the canonicalized path to the user's
/// home directory, and guard 3 re-runs THIS check on the canonicalized path, so
/// a symlink under `skills/` pointing at `/etc/shadow` or `~/.ssh/id_rsa`
/// resolves to a path with no `skills` ancestor (and outside any instruction
/// subdir) and is rejected.
fn path_is_instruction_artifact(inventory: &InstructionInventoryJSON, path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if classify_toplevel_instruction(inventory, name).is_some() {
        return true;
    }
    // Skill entry files (Claude / agentfield `SKILL.md`): always instruction-
    // shaped even when a symlink resolve lands outside a skill package
    // ancestor (defense in depth alongside the segment checks below).
    let name_lower = name.to_ascii_lowercase();
    if inventory
        .skill_entry_files
        .iter()
        .any(|file| *file == name_lower)
    {
        return true;
    }
    // Lower-cased ancestor directory segments, computed once.
    let segments: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(|s| s.to_ascii_lowercase()))
        .collect();
    // A skill folder bundles supporting files (scripts / assets / fixtures) the
    // agent reads as part of running the skill; allow any extension under it.
    // The package directories include the shared physical store behind skill
    // manager symlinks (`~/.claude/skills/<name>` -> `~/.agentfield/...`).
    if segments
        .iter()
        .any(|s| inventory.skill_tree_directories.iter().any(|dir| dir == s))
    {
        return true;
    }
    // Other instruction subdirs (rules / commands / prompts / ...) are doc-only:
    // require a recognized instruction extension there.
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            let e = e.to_ascii_lowercase();
            inventory.artifact_extensions.iter().any(|x| *x == e)
        })
        .unwrap_or(false);
    if !ext_ok {
        return false;
    }
    segments.iter().any(|seg| {
        inventory
            .agent_subdirectories
            .iter()
            .any(|dir| dir.directory == *seg)
    })
}

/// Truncate `bytes` to at most `max` bytes on a UTF-8 char boundary, returning
/// the lossy string and whether truncation occurred.
fn head_str_lossy(bytes: &[u8], max: usize) -> (String, bool) {
    if bytes.len() <= max {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let mut end = max;
    // Back up to a char boundary so from_utf8_lossy does not split a codepoint
    // mid-sequence at the cut (cheap: at most 3 bytes).
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    (String::from_utf8_lossy(&bytes[..end]).into_owned(), true)
}

/// Read an instruction artifact body on demand, honoring the privacy tier
/// (invariant I5). Single source of truth shared by the standalone core path
/// (direct call) and the helper path (`utility_read_instruction_content`).
///
/// - `path`: absolute path of the artifact to read (as discovered by the inventory).
/// - `home`: the user's real home dir; the read is refused unless `path`
///   canonicalizes to a location under `home` (no reads outside the user's home).
/// - `tier`: one of `metadata_only` | `redacted_excerpt` | `forensic_full_content`.
///
/// Two independent guards prevent arbitrary file disclosure regardless of tier:
/// the path must (1) be a recognized instruction artifact shape and (2) resolve
/// under the user's home directory.
pub fn read_instruction_content(path: &Path, home: &Path, tier: &str) -> InstructionContentResult {
    use std::io::Read;
    let tier = normalize_content_tier(tier);
    let path_str = path.to_string_lossy().to_string();
    let inventory = agent_visibility_params::instruction_inventory();

    // Guard 1: instruction-artifact shape (uses the raw path so a symlink whose
    // name is not instruction-shaped is rejected before any canonicalization).
    if !path_is_instruction_artifact(&inventory, path)
        && !described_agents::is_an_instruction_document(&inventory, path, home)
    {
        return InstructionContentResult::refused(
            &path_str,
            tier,
            "path is not a recognized instruction artifact",
        );
    }

    // Guard 2: resolve and confine to the user's home directory.
    let canonical = match path.canonicalize() {
        Ok(c) => c,
        Err(e) => {
            return InstructionContentResult::refused(
                &path_str,
                tier,
                format!("cannot resolve path: {e}"),
            )
        }
    };
    let home_canonical = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    if !canonical.starts_with(&home_canonical) {
        return InstructionContentResult::refused(
            &path_str,
            tier,
            "path is outside the user home directory",
        );
    }
    // Re-check the shape post-canonicalization (defends against a symlink under
    // an instruction dir pointing at a non-instruction file).
    if !path_is_instruction_artifact(&inventory, &canonical)
        && !described_agents::is_an_instruction_document(&inventory, &canonical, &home_canonical)
    {
        return InstructionContentResult::refused(
            &path_str,
            tier,
            "resolved path is not a recognized instruction artifact",
        );
    }

    let metadata = match std::fs::metadata(&canonical) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            return InstructionContentResult::refused(&path_str, tier, "path is not a file");
        }
        Err(e) => {
            return InstructionContentResult::refused(
                &path_str,
                tier,
                format!("cannot stat file: {e}"),
            );
        }
    };
    let size_bytes = metadata.len();

    // Metadata-only: never touch the body.
    if tier == "metadata_only" {
        return InstructionContentResult {
            path: path_str,
            found: true,
            tier: tier.to_string(),
            size_bytes,
            returned_bytes: 0,
            truncated: size_bytes > 0,
            redacted: false,
            redacted_lines: 0,
            content: String::new(),
            error: None,
        };
    }

    let read_cap = if tier == "forensic_full_content" {
        INSTRUCTION_CONTENT_MAX_BYTES
    } else {
        INSTRUCTION_CONTENT_EXCERPT_BYTES
    };

    // What is shown and one byte more, which says that there is more.
    let bytes = crate::regular_file::open(&canonical, false).and_then(|file| {
        let mut bytes = Vec::new();
        file.take(read_cap as u64 + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    let bytes = match bytes {
        Ok(b) => b,
        Err(e) => {
            return InstructionContentResult::refused(
                &path_str,
                tier,
                format!("cannot read file: {e}"),
            );
        }
    };

    let (mut content, truncated) = head_str_lossy(&bytes, read_cap);
    let mut redacted_lines = 0usize;
    if tier == "redacted_excerpt" {
        let (red, n) = redact_secret_like_text(&content);
        content = red;
        redacted_lines = n;
    }

    InstructionContentResult {
        path: path_str,
        found: true,
        tier: tier.to_string(),
        size_bytes,
        returned_bytes: content.len(),
        truncated,
        redacted: redacted_lines > 0,
        redacted_lines,
        content,
        error: None,
    }
}

/// Discover an agent's instruction / skill / rule / command / subagent files
/// from its config dir and project them as content-hashed `file` inventory
/// components. Bounded (depth + count + size) and limited to the instruction
/// subdirectory allowlist plus top-level instruction files, so transcript /
/// session stores are never walked. Bodies are hashed, never stored
/// (invariant I5).
fn discover_agent_instruction_components(home: &Path, agent_type: &str) -> Vec<AgentComponent> {
    const MAX_FILES: usize = INSTRUCTION_MAX_FILES;
    const MAX_DEPTH: usize = INSTRUCTION_MAX_DEPTH;
    const MAX_FILE_BYTES: u64 = INSTRUCTION_MAX_FILE_BYTES;

    let inventory = agent_visibility_params::instruction_inventory();
    let def = match supported_agents::find_supported_agent(agent_type) {
        Some(d) => d,
        None => return Vec::new(),
    };
    // Walk the AGENT's real config/instruction root (`~/.cursor`, `~/.claude`,
    // ...), NOT the EDAMAME plugin's `<agent>-edamame` data dir. Using the
    // plugin dir (`resolve_config_dir_with_home`) finds nothing and leaves
    // skills unassociated across the whole fleet.
    let config_dir = match def.resolve_instruction_root_with_home(home) {
        Some(d) => d,
        None => return Vec::new(),
    };
    if !config_dir.is_dir() {
        return Vec::new();
    }

    // Collect (path, kind) pairs, then sort by path for deterministic output.
    let mut found: Vec<(PathBuf, &str)> = Vec::new();

    // Top-level instruction files directly under the config dir. Capped at
    // MAX_FILES so a config dir stuffed with `*.mdc` files cannot grow `found`
    // without bound before the trailing `.take(MAX_FILES)`.
    if let Ok(entries) = std::fs::read_dir(&config_dir) {
        for entry in entries.flatten() {
            if found.len() >= MAX_FILES {
                break;
            }
            let path = entry.path();
            let (_is_dir, is_file) = entry_kind_following_symlinks(&entry, &path);
            if !is_file {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(kind) = classify_toplevel_instruction(&inventory, name) {
                    found.push((path, kind));
                }
            }
        }
    }

    // Allowlisted instruction-bearing subdirectories (bounded walk), under the
    // config dir itself and under any agent-specific nested plugin roots.
    for base in std::iter::once(config_dir.clone()).chain(nested_instruction_roots(
        &inventory,
        &config_dir,
        agent_type,
    )) {
        for subdir in &inventory.agent_subdirectories {
            let root = base.join(&subdir.directory);
            if !root.is_dir() {
                continue;
            }
            collect_instruction_files(
                &inventory.document_extensions,
                &root,
                &subdir.kind,
                MAX_DEPTH,
                &mut found,
                MAX_FILES,
            );
        }
    }

    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.dedup_by(|a, b| a.0 == b.0);

    let mut out: Vec<AgentComponent> = Vec::new();
    for (path, kind) in found.into_iter().take(MAX_FILES) {
        if let Some(comp) =
            instruction_file_component(&config_dir, agent_type, &path, kind, MAX_FILE_BYTES)
        {
            out.push(comp);
        }
    }
    out
}

/// Extra roots under an agent's config dir that hold instruction subdirectories
/// one or more levels down, and so are missed by the flat
/// `config_dir/<instruction subdirectory>` walk: the agent's `nested_roots`
/// patterns from `inventory`.
///
/// Claude Desktop is the case that motivated this: it does not keep skills in
/// `~/Library/Application Support/Claude/skills`. It installs them per
/// (profile, account) pair under
/// `local-agent-mode-sessions/skills-plugin/<profile>/<account>/skills/`, so
/// the flat walk found nothing and Desktop reported a component inventory of
/// exactly one entry (the agent runtime itself) while a live host had 18
/// `SKILL.md` files on disk.
///
/// A pattern may deliberately reach INTO a `…-sessions` directory, which the
/// instruction-subdirectory allowlist otherwise keeps out. That is safe because
/// the pattern pins every level (fixed names, or `*` for exactly one directory
/// level), and below it the same allowlist applies as anywhere else --
/// transcripts and session state live in sibling directories that are never
/// walked.
///
/// Bounded: at most `MAX_NESTED_ROOTS` roots, one `read_dir` per `*` level.
fn nested_instruction_roots(
    inventory: &InstructionInventoryJSON,
    config_dir: &Path,
    agent_type: &str,
) -> Vec<PathBuf> {
    const MAX_NESTED_ROOTS: usize = 32;
    let Some(patterns) = inventory.nested_roots.get(agent_type) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for pattern in patterns {
        let components: Vec<&str> = pattern.split('/').filter(|c| !c.is_empty()).collect();
        expand_directory_pattern(config_dir, &components, &mut out, MAX_NESTED_ROOTS);
    }
    out.sort();
    out
}

/// Expand a root pattern under `base`: a fixed component is joined, a `*`
/// component is every directory entry at that level (symlinks followed).
/// Stops once `out` holds `cap` roots.
fn expand_directory_pattern(base: &Path, components: &[&str], out: &mut Vec<PathBuf>, cap: usize) {
    let Some((first, rest)) = components.split_first() else {
        out.push(base.to_path_buf());
        return;
    };
    if *first != "*" {
        expand_directory_pattern(&base.join(first), rest, out, cap);
        return;
    }
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= cap {
            break;
        }
        let path = entry.path();
        let (is_dir, _) = entry_kind_following_symlinks(&entry, &path);
        if is_dir {
            expand_directory_pattern(&path, rest, out, cap);
        }
    }
}

/// Classify a directory entry as `(is_dir, is_file)`, FOLLOWING symlinks.
///
/// `DirEntry::file_type()` is an `lstat`: it reports a symlink AS a symlink, so
/// `is_dir()` / `is_file()` are BOTH false for a symlink-to-dir /
/// symlink-to-file. Agent skill managers routinely install instruction
/// artifacts as symlinks -- agentfield links `~/.claude/skills/<name>` and
/// `~/.claude/commands/<name>.md` into `~/.agentfield/skills/<name>/current`,
/// and the EDAMAME plugins install `<agent>-edamame/current` the same way -- so
/// walking with the non-following `file_type()` silently skips the entire
/// symlinked subtree (the canonical "skill wrongly marked not on disk" cause).
///
/// This resolves through the link with `fs::metadata`. A dangling symlink
/// (target missing, e.g. an unmounted drive or a deleted skill) yields
/// `(false, false)` and is therefore correctly excluded -- the artifact is not
/// actually present. Non-symlink entries pay no extra syscall.
fn entry_kind_following_symlinks(entry: &std::fs::DirEntry, path: &Path) -> (bool, bool) {
    match entry.file_type() {
        Ok(t) if t.is_symlink() => match std::fs::metadata(path) {
            Ok(m) => (m.is_dir(), m.is_file()),
            Err(_) => (false, false),
        },
        Ok(t) => (t.is_dir(), t.is_file()),
        Err(_) => (false, false),
    }
}

/// Bounded DFS over an instruction subdirectory, collecting instruction
/// documents (extension in `document_extensions`, the inventory's Markdown
/// set).
///
/// Hidden entries (name starting with `.`) are skipped for BOTH files and
/// directories. Inside an instruction tree, hidden entries are tool-managed /
/// system internals -- Codex's built-in `skills/.system/` bundle, Cursor's
/// `.cursor-managed-skills-manifest.json` / `.sync-manifest.json`, stray `.git`
/// / `.DS_Store` -- never user-authored instruction docs. Combined with the
/// Markdown-only extension gate, this keeps runtime state, manifests, and
/// license files out of the inventory so they cannot surface as phantom "dead"
/// skills or spurious duplicates. (The config-dir ROOTS -- `~/.cursor`,
/// `~/.claude`, ... -- are themselves dot-dirs, but the walk STARTS inside
/// them, so this only filters dot-entries *within* an instruction subtree; the
/// top-level `.cursorrules` file is handled separately by
/// [`classify_toplevel_instruction`] and is unaffected.)
fn collect_instruction_files<'k>(
    document_extensions: &[String],
    root: &Path,
    kind: &'k str,
    max_depth: usize,
    acc: &mut Vec<(PathBuf, &'k str)>,
    cap: usize,
) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if acc.len() >= cap {
            return;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            if acc.len() >= cap {
                return;
            }
            let path = entry.path();
            // Skip hidden files/dirs (tool-managed / system internals), never
            // descending into them.
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with('.'))
                .unwrap_or(false)
            {
                continue;
            }
            let (is_dir, is_file) = entry_kind_following_symlinks(&entry, &path);
            if is_dir {
                if depth + 1 <= max_depth {
                    stack.push((path, depth + 1));
                }
            } else if is_file {
                let ext_ok = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| {
                        document_extensions
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(e))
                    })
                    .unwrap_or(false);
                if ext_ok {
                    acc.push((path, kind));
                }
            }
        }
    }
}

/// Build a content-hashed `file` component for one instruction artifact.
/// Returns `None` for unreadable files or files above `max_bytes`.
fn instruction_file_component(
    config_dir: &Path,
    agent_type: &str,
    path: &Path,
    kind: &str,
    max_bytes: u64,
) -> Option<AgentComponent> {
    let bytes = crate::regular_file::read(path, max_bytes).ok()?;
    Some(instruction_component(
        config_dir, agent_type, path, kind, &bytes,
    ))
}

/// The component of the instruction artifact at `path`, whose content is
/// `bytes`; its relative path is the one below `config_dir`.
fn instruction_component(
    config_dir: &Path,
    agent_type: &str,
    path: &Path,
    kind: &str,
    bytes: &[u8],
) -> AgentComponent {
    let hash = hash_bytes(bytes);
    let rel = path.strip_prefix(config_dir).unwrap_or(path);
    // Normalize to forward slashes so `edamame:relpath` is a stable, OS-independent
    // identity/display string. The core-side observed-path derivation
    // (`observed_scope_owner_relpath`) and the id join (`instruction_join_id`) both
    // normalize separators; emitting a native `\` here on Windows would make the
    // same artifact display two different relpaths depending on its discovery source.
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| rel_str.clone());
    let mut props = BTreeMap::new();
    props.insert("edamame:kind".to_string(), kind.to_string());
    props.insert("edamame:relpath".to_string(), rel_str.clone());
    // Absolute on-disk path. This is the user's own path on their own machine,
    // surfaced in their own app; the *body* is still never stored (I5). It lets
    // the app offer "reveal in file manager" and a privacy-gated content read
    // without re-deriving per-agent config dirs on the (sandboxed) app side.
    props.insert(
        "edamame:abspath".to_string(),
        path.to_string_lossy().to_string(),
    );
    // Canonical (symlink-resolved) on-disk path. Agent skill managers install
    // one physical artifact reachable via multiple symlink aliases -- e.g.
    // agentfield links BOTH `~/.claude/commands/<name>.md` AND
    // `~/.claude/skills/<name>/commands/<name>.md` to the same file under
    // `~/.agentfield/skills/<name>/current/...`. Without a canonical identity,
    // the two aliases look like two byte-identical copies and get flagged as a
    // (false) duplicate. Resolved here (helper-side / standalone, where the file
    // is actually reachable) so the sandboxed core need not -- and cannot --
    // canonicalize. Falls back to the plain abspath when canonicalization fails.
    let canonical = std::fs::canonicalize(path)
        .map(|c| c.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string_lossy().to_string());
    props.insert("edamame:canonical_abspath".to_string(), canonical);
    // Byte size (the body was already read to hash it) and the load class
    // (always-in-context vs conditional / on-demand) drive the per-workspace
    // prompt-weight ("context tax") accounting in the self-augmentation report.
    props.insert("edamame:size_bytes".to_string(), bytes.len().to_string());
    props.insert(
        "edamame:load".to_string(),
        classify_instruction_load(kind, bytes).to_string(),
    );
    // Structural-quality signal (metadata-only, I5): does the artifact carry a
    // YAML frontmatter block, does that frontmatter declare a title + a
    // description (the progressive-disclosure contract for a skill/command), and
    // how many Markdown headings structure the body. Feeds the per-skill
    // "how well is this authored" hint in the self-augmentation report. Derived
    // from the already-in-memory bytes; the body itself is never stored.
    let structure = analyze_instruction_structure(bytes);
    props.insert(
        "edamame:struct_frontmatter".to_string(),
        structure.has_frontmatter.to_string(),
    );
    props.insert(
        "edamame:struct_description".to_string(),
        structure.has_description.to_string(),
    );
    props.insert(
        "edamame:struct_headings".to_string(),
        structure.heading_count.to_string(),
    );
    props.insert(
        "edamame:struct_quality".to_string(),
        structure.quality().to_string(),
    );
    // Metadata-only (I5) structural references to *other* instruction artifacts
    // (markdown link targets, `@file` refs, bare instruction-file paths). The
    // body is not stored -- only the extracted, deduped, bounded path-like
    // tokens. These become the edges of the skill reference graph.
    let refs = extract_instruction_refs(bytes);
    if !refs.is_empty() {
        props.insert("edamame:refs".to_string(), refs.join("\n"));
    }
    AgentComponent {
        bom_ref: format!(
            "file:{}:{}",
            agent_type,
            short_hash(&format!("{}|{}", agent_type, rel_str))
        ),
        component_type: "file".to_string(),
        name,
        version: None,
        content_hash: Some(hash),
        properties: props,
    }
}

/// Max instruction references extracted per artifact. Bounds both the stored
/// `edamame:refs` property and, downstream, the skill reference graph.
const MAX_INSTRUCTION_REFS: usize = 32;
/// Max characters of a single extracted reference token (defends against a
/// pathological one-line file being treated as one giant "path").
const MAX_REF_LEN: usize = 256;

// What qualifies a token as a reference is data in the agent-visibility
// params (`agent_visibility_params::instruction_references()`): the
// well-known instruction file names (a reference with a path or an explicit
// `@` mention), the directory segments whose artifacts are folders
// (`skills/foo` -- the folder name, or a document under it, names a concrete
// artifact) and those whose artifacts are files (`rules/foo.mdc` -- the bare
// directory names no artifact), and the document extensions. The config and
// data extensions of the inventory (`json`, `toml`, `yaml`, `yml`) are not
// document extensions, so a prose mention of a config file (`hooks.json`,
// `settings.json`) never becomes a reference edge: those are data the skill
// reads, not other instruction artifacts.

/// Extract path-like references to *other* instruction artifacts from an
/// instruction file body. Pure and metadata-only (invariant I5): the body is
/// NOT stored; only the extracted path-like tokens (markdown link targets,
/// `@file` refs, and bare instruction-file paths) are returned. Output is
/// deduped, sorted, and bounded by [`MAX_INSTRUCTION_REFS`].
///
/// A token qualifies as an instruction reference when, after trimming anchors /
/// queries / surrounding punctuation, it is not a URL and it either
/// (a) is a well-known top-level instruction filename referenced with a path or
/// an explicit `@` mention, (b) contains a folder-instruction directory segment
/// (`skills/`, `agents/`, `subagents/`) AND is either the extension-less folder
/// name or a *doc* file under it (a `.py`/`.json`/`.png` inside the package is
/// the package's own internals, not another instruction artifact), or
/// (c) contains a file-instruction directory segment (`rules/`, `commands/`,
/// `prompts/`) AND names a document file (doc extension). A plain doc path that
/// is NOT anchored under any instruction directory (`docs/ARCHITECTURE.md`,
/// `sub/README.md`) is a reference to the *codebase the rule operates on*, not
/// to another instruction artifact, and does NOT qualify.
/// This is deliberately conservative -- prose sentences, plain web links, config
/// files, package-internal code, unanchored documentation, and arbitrary code
/// paths do not become edges. Three additional guards
/// keep authoring guides (skills that TEACH how to write skills/rules/hooks)
/// from emitting phantom edges to their illustrative placeholders:
/// - content inside fenced code blocks (```` ``` ```` / `~~~`) is skipped
///   entirely (it is example markup, not a live dependency);
/// - directory-only tokens (`skills/foo/`, `rules/`) are rejected (they name no
///   concrete artifact);
/// - a bare top-level basename dropped into prose ("...or AGENTS.md") is only
///   kept when written as an explicit `@AGENTS.md` mention or with a path.
pub fn extract_instruction_refs(body: &[u8]) -> Vec<String> {
    let inventory = agent_visibility_params::instruction_inventory();
    let references = agent_visibility_params::instruction_references();
    let text = String::from_utf8_lossy(body);
    let mut refs: BTreeSet<String> = BTreeSet::new();
    let mut in_fence = false;
    let mut fence_marker = "";
    'lines: for line in text.lines() {
        let trimmed = line.trim_start();
        // Toggle fenced code-block state on ``` / ~~~ fences. Everything inside
        // a fence is illustrative (authoring examples, shell snippets, config
        // samples) and must NOT contribute reference edges.
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let marker = if trimmed.starts_with("```") {
                "```"
            } else {
                "~~~"
            };
            if in_fence {
                if marker == fence_marker {
                    in_fence = false;
                }
            } else {
                in_fence = true;
                fence_marker = marker;
            }
            continue;
        }
        if in_fence {
            continue;
        }
        for raw in line.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '(' | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '"'
                        | '\''
                        | '`'
                        | '<'
                        | '>'
                        | '|'
                        | ','
                        | ';'
                        | '='
                        | '*'
                )
        }) {
            let raw_trim = raw.trim();
            if raw_trim.is_empty() {
                continue;
            }
            // `@file` is an *explicit* reference; a bare basename in prose is
            // not. Capture the signal before normalization strips the `@`.
            let explicit = raw_trim.starts_with('@');
            // A directory-only token (`skills/foo/`, `rules/`) names no concrete
            // artifact -- skip it rather than emit a dangling ghost edge.
            if raw_trim.ends_with('/') {
                continue;
            }
            if let Some(tok) = normalize_ref_token(raw_trim) {
                if looks_like_instruction_ref(
                    &tok,
                    explicit,
                    &inventory.artifact_extensions,
                    &references,
                ) {
                    refs.insert(tok);
                    if refs.len() >= MAX_INSTRUCTION_REFS * 4 {
                        // Hard stop scanning a pathological file once we have far
                        // more than we will keep; the take() below trims to cap.
                        break 'lines;
                    }
                }
            }
        }
    }
    refs.into_iter().take(MAX_INSTRUCTION_REFS).collect()
}

/// Normalize a raw split token into a candidate path: strip a leading `@` / `./`,
/// drop anchors (`#...`) and queries (`?...`), trim surrounding punctuation, and
/// reject empties / over-long tokens.
fn normalize_ref_token(raw: &str) -> Option<String> {
    let mut t = raw.trim();
    // Markdown reference-style link labels sometimes arrive as `]:` fragments;
    // and colons appear in `mailto:` / URLs handled by the URL reject below.
    t = t.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?' | '#'));
    let mut s = t.to_string();
    if let Some(rest) = s.strip_prefix('@') {
        s = rest.to_string();
    }
    if let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    if let Some(i) = s.find('#') {
        s.truncate(i);
    }
    if let Some(i) = s.find('?') {
        s.truncate(i);
    }
    let s = s
        .trim()
        .trim_matches(|c: char| matches!(c, '.' | ':' | '/'));
    if s.is_empty() || s.len() > MAX_REF_LEN {
        return None;
    }
    Some(s.to_string())
}

/// Decide whether a normalized token names an instruction artifact. `explicit`
/// is true when the raw token was written as an `@file` mention (which promotes
/// an otherwise-ambiguous bare top-level basename to a real reference).
/// `artifact_extensions` is the inventory's readable-artifact extension set,
/// `references` the reference rules.
fn looks_like_instruction_ref(
    tok: &str,
    explicit: bool,
    artifact_extensions: &[String],
    references: &InstructionReferencesJSON,
) -> bool {
    if tok.contains("://") || tok.starts_with("mailto:") {
        return false; // web link / email, not an instruction file
    }
    let lower = tok.to_ascii_lowercase();
    let has_sep = lower.contains('/');
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    let ext = std::path::Path::new(basename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    let is_doc_ext = ext
        .as_deref()
        .map(|e| references.document_extensions.iter().any(|x| x == e))
        .unwrap_or(false);
    // A recognized-but-non-doc instruction extension is a config/data file
    // (`json`, `yaml`, `toml`, ...). These are data a skill reads, never other
    // instruction artifacts, so a mention of one never becomes an edge.
    let is_config_ext = ext
        .as_deref()
        .map(|e| {
            artifact_extensions.iter().any(|x| x == e)
                && !references.document_extensions.iter().any(|x| x == e)
        })
        .unwrap_or(false);

    // (a) Well-known top-level instruction filename (AGENTS.md, CLAUDE.md,
    // .cursorrules, ...). A real reference either carries a path
    // (`.cursor/AGENTS.md`) or is an explicit `@AGENTS.md` mention; a bare
    // basename dropped into prose ("...or AGENTS.md") is a passing mention.
    if references.basenames.iter().any(|name| name == basename) {
        return has_sep || explicit;
    }

    if is_config_ext {
        return false;
    }

    let in_folder_dir = references
        .folder_segments
        .iter()
        .any(|seg| lower.contains(seg.as_str()));
    // (b) Folder-instruction dir segment: the folder name itself
    // (`skills/gtm_report`, extension-less) or a *doc* under it
    // (`skills/gtm_report/SKILL.md`) is a concrete artifact reference. A
    // code/data file living inside the package (`skills/foo/surface_registry.py`,
    // `skills/foo/config.json`, `agents/bar/impl.ts`) is the package's own
    // internals -- data the skill reads or code it runs, never *another*
    // instruction artifact -- so it must NOT become a reference edge. Without
    // this extension gate every `.py`/`.json`/`.png` mentioned under a `skills/`
    // path in prose became a phantom "broken" edge.
    if in_folder_dir {
        return ext.is_none() || is_doc_ext;
    }
    let in_file_dir = references
        .file_segments
        .iter()
        .any(|seg| lower.contains(seg.as_str()));
    // (c) File-instruction dir segment: must name an actual document file.
    if in_file_dir {
        return is_doc_ext;
    }

    // (d) A doc path that is NOT anchored under any instruction directory
    // segment -- `docs/ARCHITECTURE.md`, `private/notes/plan.md`, a nested
    // `sub/README.md` -- is a reference to the *codebase the rule operates on*,
    // not to another instruction artifact. In code-heavy workspaces these plain
    // documentation paths are the dominant phantom-edge source, so they do not
    // qualify. A genuine instruction cross-reference always lives under an
    // instruction directory segment (caught by (b)/(c)) or is a well-known
    // top-level basename (caught by (a)).
    false
}

/// Classify whether an instruction artifact is *always* injected into the model
/// context (a standing "context tax" paid on every prompt) or loaded
/// *conditionally* / on demand (progressive disclosure, glob-scoped, or
/// agent-requestable). Drives the per-workspace prompt-weight accounting.
///
/// - Top-level instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
///   `copilot-instructions.md`, ...) and memories are always loaded.
/// - Cursor `.mdc` rules are classified from their YAML frontmatter (see
///   [`classify_rule_load`]).
/// - Skills, commands, subagents, prompts, hooks are progressive-disclosure
///   artifacts, loaded only when invoked -> conditional.
fn classify_instruction_load(kind: &str, body: &[u8]) -> &'static str {
    match kind {
        "instruction" | "memory" => "always",
        "rule" => classify_rule_load(body),
        _ => "conditional",
    }
}

/// Lightweight structural-quality signal for an instruction artifact, derived
/// from its (markdown) body: whether it carries a leading YAML frontmatter
/// block, whether that frontmatter (or a body H1) supplies a title, whether it
/// declares a non-empty `description`, and how many Markdown ATX headings
/// structure the body. Metadata-only (invariant I5): computed from the
/// already-in-memory bytes, never stored.
#[derive(Debug, Clone, Copy, Default)]
struct InstructionStructure {
    has_frontmatter: bool,
    has_title: bool,
    has_description: bool,
    heading_count: u32,
}

impl InstructionStructure {
    /// Compact `0..=100` authoring-quality score: `description` (40) + `title`
    /// (20) + heading structure (up to 40: 25 for `>=1`, `+15` for `>=3`). A
    /// fully-authored skill (frontmatter name + description + `>=3` headings)
    /// scores 100; a thin body-only stub scores low. Used as the per-skill
    /// structural-quality hint in the self-augmentation report.
    fn quality(&self) -> u8 {
        let mut q = 0u32;
        if self.has_description {
            q += 40;
        }
        if self.has_title {
            q += 20;
        }
        if self.heading_count >= 1 {
            q += 25;
        }
        if self.heading_count >= 3 {
            q += 15;
        }
        q.min(100) as u8
    }
}

/// Analyze the structural quality of an instruction artifact body. Pure and
/// metadata-only: parses a leading `---` YAML frontmatter block for
/// `name`/`title`/`description` keys and counts Markdown ATX headings
/// (`#`..`######`) in the body region. Fenced code blocks are skipped so `#`
/// comments inside examples do not inflate the heading count. A body-level H1
/// counts as a title when the frontmatter supplied none.
fn analyze_instruction_structure(body: &[u8]) -> InstructionStructure {
    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return InstructionStructure::default(),
    };
    let mut out = InstructionStructure::default();
    let trimmed = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);

    // Frontmatter block between the first two `---` fences.
    let mut body_start = 0usize;
    if trimmed.starts_with("---") {
        let after = &trimmed[3..];
        if let Some(end) = after.find("\n---") {
            out.has_frontmatter = true;
            let front = &after[..end];
            for line in front.lines() {
                let l = line.trim();
                for key in ["name:", "title:"] {
                    if let Some(rest) = l.strip_prefix(key) {
                        if !rest.trim().trim_matches(['"', '\'']).is_empty() {
                            out.has_title = true;
                        }
                    }
                }
                if let Some(rest) = l.strip_prefix("description:") {
                    if !rest.trim().trim_matches(['"', '\'']).is_empty() {
                        out.has_description = true;
                    }
                }
            }
            // Advance the heading scan past the closing fence: 3 for the leading
            // `---`, `end` to the "\n---", plus 4 for the "\n---" itself.
            body_start = 3 + end + 4;
        }
    }

    // Count ATX headings in the body region, skipping fenced code blocks.
    let scan = trimmed.get(body_start..).unwrap_or("");
    let mut in_fence = false;
    for line in scan.lines() {
        let l = line.trim_start();
        if l.starts_with("```") || l.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        // ATX heading: 1..=6 leading '#' (ASCII, so byte offset == count)
        // followed by a space (CommonMark requires the space).
        let hashes = l.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes) && l[hashes..].starts_with(' ') {
            out.heading_count = out.heading_count.saturating_add(1);
            // A body H1 supplies a title when the frontmatter had none.
            if hashes == 1 && !out.has_title {
                out.has_title = true;
            }
        }
    }
    out
}

/// Classify a Cursor `.mdc` rule as `always` or `conditional` from its leading
/// YAML frontmatter block. Only `alwaysApply: true` counts as always-loaded;
/// glob-scoped (`globs:`) and description-only (agent-requestable) rules are
/// conditional. A rule with no parseable frontmatter defaults to conditional so
/// the context-tax estimate is not inflated by ambiguous artifacts.
fn classify_rule_load(body: &[u8]) -> &'static str {
    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return "conditional",
    };
    let trimmed = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if !trimmed.starts_with("---") {
        return "conditional";
    }
    // Isolate the frontmatter block between the first two `---` fences.
    let after = &trimmed[3..];
    let front = match after.find("\n---") {
        Some(i) => &after[..i],
        None => after,
    };
    for line in front.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("alwaysApply:") {
            if rest.trim().eq_ignore_ascii_case("true") {
                return "always";
            }
        }
    }
    "conditional"
}

// A workspace root is walked from the inventory params too: its top-level
// instruction files (project-scoped, always loaded), its config directories
// (`.cursor` / `.claude`, each walked like an agent's instruction root), and
// the instruction subdirectories directly under it. Many first-party skill
// libraries use a top-level `skills/<name>/SKILL.md` layout (SIFU, custom
// agent packs); without them every rule that references such a package
// surfaces as a false "broken reference". That list is narrower than the
// agent one (no `rules` / `hooks` / `prompts` at a repository root) so
// ordinary project docs (`docs/`, a prose `rules.md`) stay out of the
// inventory.

/// Discover a *workspace repository's* instruction / skill / rule / command /
/// subagent files and project them as content-hashed `file` inventory components,
/// tagged `edamame:scope=workspace`. Mirrors
/// [`discover_agent_instruction_components`] but roots the walk at a project
/// directory (`<root>/.cursor`, `<root>/.claude`, top-level `skills/` /
/// `agents/` / `commands/`, and top-level `AGENTS.md` / `CLAUDE.md` /
/// `.github/copilot-instructions.md`). Bounded (depth + count + size) and
/// limited to the same allowlist, so transcript / session stores are never
/// scanned. Bodies are hashed, never stored (invariant I5).
pub fn discover_workspace_instruction_components(workspace_root: &Path) -> Vec<AgentComponent> {
    const MAX_FILES: usize = INSTRUCTION_MAX_FILES;
    const MAX_DEPTH: usize = INSTRUCTION_MAX_DEPTH;
    const MAX_FILE_BYTES: u64 = INSTRUCTION_MAX_FILE_BYTES;

    if !workspace_root.is_dir() {
        return Vec::new();
    }
    let ws_label = workspace_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "workspace".to_string());
    let agent_scope = format!("workspace:{ws_label}");
    let inventory = agent_visibility_params::instruction_inventory();

    let mut found: Vec<(PathBuf, &str)> = Vec::new();

    // Top-level workspace instruction files.
    for file in &inventory.workspace_toplevel_files {
        if found.len() >= MAX_FILES {
            break;
        }
        let p = workspace_root.join(&file.path);
        if p.is_file() {
            found.push((p, &file.kind));
        }
    }

    // Workspace-root skill / agent / command libraries (e.g. `skills/burn_rate/
    // SKILL.md`). Same collector + caps as the per-agent walk; these are the
    // packages rules under `.cursor/rules/` typically reference by relative
    // path, so omitting them produces false broken-reference edges.
    for subdir in &inventory.workspace_subdirectories {
        if found.len() >= MAX_FILES {
            break;
        }
        let root = workspace_root.join(&subdir.directory);
        if root.is_dir() {
            collect_instruction_files(
                &inventory.document_extensions,
                &root,
                &subdir.kind,
                MAX_DEPTH,
                &mut found,
                MAX_FILES,
            );
        }
    }

    // `.cursor` / `.claude` config dirs at the workspace root: reuse the same
    // top-level classification + instruction-subdirectory allowlist as
    // per-agent.
    for cfg in &inventory.workspace_config_directories {
        if found.len() >= MAX_FILES {
            break;
        }
        let cfg_dir = workspace_root.join(cfg);
        if !cfg_dir.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&cfg_dir) {
            for entry in entries.flatten() {
                if found.len() >= MAX_FILES {
                    break;
                }
                let path = entry.path();
                let (_is_dir, is_file) = entry_kind_following_symlinks(&entry, &path);
                if !is_file {
                    continue;
                }
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if let Some(kind) = classify_toplevel_instruction(&inventory, name) {
                        found.push((path, kind));
                    }
                }
            }
        }
        for subdir in &inventory.agent_subdirectories {
            if found.len() >= MAX_FILES {
                break;
            }
            let root = cfg_dir.join(&subdir.directory);
            if root.is_dir() {
                collect_instruction_files(
                    &inventory.document_extensions,
                    &root,
                    &subdir.kind,
                    MAX_DEPTH,
                    &mut found,
                    MAX_FILES,
                );
            }
        }
    }

    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.dedup_by(|a, b| a.0 == b.0);

    let mut out: Vec<AgentComponent> = Vec::new();
    for (path, kind) in found.into_iter().take(MAX_FILES) {
        if let Some(mut comp) =
            instruction_file_component(workspace_root, &agent_scope, &path, kind, MAX_FILE_BYTES)
        {
            comp.properties
                .insert("edamame:scope".to_string(), "workspace".to_string());
            comp.properties
                .insert("edamame:workspace".to_string(), ws_label.clone());
            out.push(comp);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Workspace-root derivation + per-workspace instruction inventory
// ---------------------------------------------------------------------------

/// Maximum number of `-`-split tokens fused into a single path segment while
/// disambiguating a project slug. Bounds the separator-combination search to
/// `2^(MAX_SEGMENT_TOKENS - 1)` candidates per segment.
const MAX_SEGMENT_TOKENS: usize = 6;

/// Upper bound on the number of `-`-split tokens in a slug we will attempt to
/// resolve. Guards against pathological `source_path` values.
const MAX_SLUG_TOKENS: usize = 64;

/// Cap on the number of distinct workspace roots resolved per inventory pass.
const MAX_WORKSPACE_ROOTS: usize = 64;

/// Cap on the number of directory entries examined per level while resolving a
/// slug via the directory-scan fallback. Guards against pathological
/// directories (huge caches, node_modules at an unexpected level, ...).
const MAX_DIR_SCAN_ENTRIES: usize = 4096;

/// Extract the encoded project slug from a Cursor/Claude transcript
/// `source_path`. Both encode the workspace as the path component immediately
/// after a project directory of the transcript store (the params'
/// `project_directories`, `projects`):
///
/// - Cursor: `~/.cursor/projects/<slug>/agent-transcripts/<uuid>.jsonl`
/// - Claude: `~/.claude/projects/<slug>/<uuid>.jsonl`
///
/// Returns `None` for agents that do not use this scheme.
pub fn project_slug_from_source_path(source_path: &str) -> Option<String> {
    let params = agent_visibility_params::workspace_attribution();
    let project_directories = &params.workspace_attribution.project_directories;
    let comps: Vec<String> = Path::new(source_path)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    for i in 0..comps.len() {
        if project_directories.iter().any(|dir| *dir == comps[i]) && i + 1 < comps.len() {
            let slug = &comps[i + 1];
            if !slug.is_empty() {
                return Some(slug.clone());
            }
        }
    }
    None
}

/// Resolve a dash-encoded project slug back to an existing absolute directory,
/// using the filesystem to disambiguate `-` (which the slug scheme uses for both
/// path separators AND literal `-`/`_` characters in directory names). Greedy
/// longest-segment match with an `is_dir()` check at each step. Returns `None`
/// when no existing directory can be reconstructed.
pub fn resolve_slug_to_existing_dir(slug: &str) -> Option<PathBuf> {
    resolve_slug_under(Path::new(std::path::MAIN_SEPARATOR_STR), slug)
}

/// Filesystem-parameterized core of [`resolve_slug_to_existing_dir`]; walks the
/// slug tokens under `base_root`. Split out so unit tests can drive it against a
/// tempdir instead of the real root.
pub fn resolve_slug_under(base_root: &Path, slug: &str) -> Option<PathBuf> {
    // A leading '-' (Claude's `-Users-...`) encodes the root '/'; splitting on
    // '-' and dropping empties normalizes that away.
    let tokens: Vec<&str> = slug.split('-').filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() || tokens.len() > MAX_SLUG_TOKENS {
        return None;
    }

    let mut base = base_root.to_path_buf();
    let mut i = 0usize;
    while i < tokens.len() {
        let remaining = &tokens[i..];
        // Cheap stat-probe path first (handles '-'/'_' only; no read_dir), then
        // the directory-scan fallback which reconstructs names with arbitrary
        // separator characters (spaces, parentheses, '@', '.', non-breaking
        // spaces, ... -- e.g. a localized Google Drive mount like
        // `Mon Drive (user@example.org)`). Prefer whichever consumes the most
        // slug tokens so `edamame_core` still wins over `edamame`.
        let stat_hit = stat_probe_slug_match(&base, remaining);
        let scan_hit = scan_dir_for_slug_match(&base, remaining);
        let hit = match (stat_hit, scan_hit) {
            (Some(a), Some(b)) => Some(if b.1 > a.1 { b } else { a }),
            (a, b) => a.or(b),
        };
        match hit {
            Some((next, take)) => {
                base = next;
                i += take;
            }
            None => return None,
        }
    }

    if base.is_dir() {
        Some(base)
    } else {
        None
    }
}

/// Stat-probe arm of [`resolve_slug_under`]: re-materialize candidate segment
/// names by re-joining the leading `remaining` tokens with every `-`/`_`
/// combination and `is_dir()`-checking each candidate. Longest segment first.
/// Returns the matched child and the number of tokens it consumes.
fn stat_probe_slug_match(base: &Path, remaining: &[&str]) -> Option<(PathBuf, usize)> {
    let max_take = remaining.len().min(MAX_SEGMENT_TOKENS);
    for take in (1..=max_take).rev() {
        let seg_tokens = &remaining[..take];
        let gaps = seg_tokens.len() - 1;
        let combos: u32 = 1 << gaps; // gaps <= MAX_SEGMENT_TOKENS-1 (=5)
        for mask in 0..combos {
            let mut seg = String::new();
            for (idx, tok) in seg_tokens.iter().enumerate() {
                if idx > 0 {
                    // bit set -> '_', clear -> '-'
                    seg.push(if (mask >> (idx - 1)) & 1 == 1 {
                        '_'
                    } else {
                        '-'
                    });
                }
                seg.push_str(tok);
            }
            let cand = base.join(&seg);
            if cand.is_dir() {
                return Some((cand, take));
            }
        }
    }
    None
}

/// Tokenize a directory name the way the Cursor/Claude slug encoder does:
/// every run of non-alphanumeric characters collapses into one separator.
fn slug_tokens_of_name(name: &str) -> Vec<String> {
    name.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

/// Directory-scan arm of [`resolve_slug_under`]: list `base`'s child
/// directories, tokenize each name with [`slug_tokens_of_name`], and pick the
/// child whose token sequence is the longest prefix of `remaining`. This is
/// what resolves segments whose original name contains separator characters
/// the slug collapsed to '-' (spaces, parentheses, '@', '.', ...). Returns the
/// matched child and the number of tokens it consumes.
fn scan_dir_for_slug_match(base: &Path, remaining: &[&str]) -> Option<(PathBuf, usize)> {
    let entries = std::fs::read_dir(base).ok()?;
    let mut best: Option<(PathBuf, usize)> = None;
    for entry in entries.flatten().take(MAX_DIR_SCAN_ENTRIES) {
        let path = entry.path();
        let is_dir = match entry.file_type() {
            Ok(ft) if ft.is_dir() => true,
            // Follow symlinked workspace roots.
            Ok(ft) if ft.is_symlink() => path.is_dir(),
            _ => false,
        };
        if !is_dir {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let name_tokens = slug_tokens_of_name(&name);
        if name_tokens.is_empty() || name_tokens.len() > remaining.len() {
            continue;
        }
        if name_tokens
            .iter()
            .zip(remaining.iter())
            .all(|(a, b)| a == *b)
        {
            let take = name_tokens.len();
            if best.as_ref().map_or(true, |(_, t)| take > *t) {
                best = Some((path, take));
            }
        }
    }
    best
}

/// Derive the workspace root directory for a session from its transcript
/// `source_path`: decode the project slug, then reconstruct + verify the path on
/// disk. Returns `None` for agents without the `projects/<slug>` scheme or when
/// the directory can no longer be found (moved/deleted workspace).
pub fn workspace_root_from_source_path(source_path: &str) -> Option<PathBuf> {
    let slug = project_slug_from_source_path(source_path)?;
    resolve_slug_to_existing_dir(&slug)
}

/// Dash-encode an absolute working-directory into the same slug shape the
/// `projects/<slug>` scheme uses (leading `-` for the root, path separators as
/// `-`). Used to give agents that record only a raw `cwd` (Codex) a stable,
/// join-able workspace slug that groups by directory exactly like the
/// transcript-path agents. The encoding does NOT need to round-trip through
/// [`resolve_slug_to_existing_dir`] because the cwd IS the resolved root (see
/// [`workspace_root_and_slug_for_session`]); it only has to be stable so a
/// session's slug matches its [`WorkspaceInventory::slug`]. Empty for an empty
/// or root-only path.
pub fn slug_from_workspace_dir(dir: &str) -> String {
    let comps: Vec<String> = Path::new(dir)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return String::new();
    }
    // Route through the canonicaliser rather than joining directly: the agents'
    // own `projects/<slug>` encoding is LOSSY (a literal `_` in a directory name
    // is written as `-`, which is also the separator), so a slug re-derived from
    // a real path must be flattened the same way or `/Users/me/edamame_core`
    // yields `-Users-me-edamame_core` while the transcript path yields
    // `-Users-me-edamame-core` and the two never join.
    // `resolve_slug_under` disambiguates `-` back to `_`/`-` against the
    // filesystem, so nothing is lost for path resolution.
    canonicalize_project_slug(&comps.join("-"))
}

/// Normalise a `projects/<slug>` segment into the single canonical dash-encoded
/// shape produced by [`slug_from_workspace_dir`] (exactly one leading `-`, no
/// empty tokens).
///
/// The agents disagree on the encoding for the SAME directory: Claude Code
/// writes `~/.claude/projects/-Users-me-code-proj` (leading `-` for the root),
/// Cursor writes `~/.cursor/projects/Users-me-code-proj` (no leading `-`).
/// [`resolve_slug_under`] already treats the two identically -- it splits on
/// `-` and drops empty tokens -- so both resolve to the same root, but the raw
/// slugs are different strings. Returning the raw slug therefore split one
/// physical workspace into two strip nodes: the inventory-bearing one (whose
/// slug happened to win the `collect_workspace_inventories` root dedupe) and an
/// inventory-less twin carrying the other agent's usage rows.
///
/// Canonicalising here is a pure-string operation, so the sandboxed core
/// (`workspace_slug_for_session`) and the unsandboxed inventory pass
/// (`workspace_root_and_slug_for_session` / `collect_workspace_inventories`)
/// agree on the join key without either needing filesystem access.
pub fn canonicalize_project_slug(slug: &str) -> String {
    // EVERY non-alphanumeric character folds to `-`, because that is what the
    // agents' own `projects/<slug>` encoding does and it is lossy: a directory
    // named `Mon Drive (frank@lyonnet.org)` is written `Mon-Drive-frank-lyonnet-org`
    // (space, `(`, `@`, `.`, `)` all become `-`, empties dropped). Folding only
    // the separator would leave a path-derived slug and a transcript-derived
    // slug for the same directory as different strings, which is exactly the
    // split this canonicalisation exists to prevent.
    //
    // Nothing is lost for path resolution: `resolve_slug_under` reconstructs
    // arbitrary separator characters by scanning the parent directory
    // (`scan_dir_for_slug_match`), so a fully flattened slug still resolves.
    let flattened: String = slug
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let tokens: Vec<&str> = flattened.split('-').filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() {
        return String::new();
    }
    format!("-{}", tokens.join("-"))
}

/// True when `path` is the same as `dir` or a descendant of it (string-prefix
/// match on normalised `/` separators). Used to decide whether a
/// `workspace_hint` naming an agent-home / instruction root should collapse
/// nested `projects/<slug>` transcript paths (Claude Desktop's local-agent
/// mode nests under `Application Support/Claude/.../projects/...`) into one
/// fleet-wide workspace. Pure string work -- no filesystem access.
fn path_is_under_dir(path: &str, dir: &str) -> bool {
    let p = path.replace('\\', "/").trim_end_matches('/').to_string();
    let d = dir.replace('\\', "/").trim_end_matches('/').to_string();
    if p.is_empty() || d.is_empty() {
        return false;
    }
    p == d || p.starts_with(&(d.clone() + "/"))
}

/// Resolve a session's workspace slug.
///
/// Order of preference:
/// 1. When `workspace_hint` is non-empty AND `source_path` lives under that
///    directory (Claude Desktop / OpenClaw instruction-root hints, or a Codex
///    cwd that happens to contain the transcript): slug from the hint. This
///    collapses nested `projects/<slug>` paths under a single-workspace agent
///    home into one strip node.
/// 2. Else the `projects/<slug>` segment decoded from `source_path` (Cursor /
///    Claude Code).
/// 3. Else a slug derived from `workspace_hint` alone (Codex rollout under
///    `~/.codex/sessions/` with a recorded cwd outside that tree).
///
/// Pure string work, no filesystem access -- safe to call from the sandboxed
/// core. Returns `None` when neither signal yields a slug.
pub fn workspace_slug_for_session(source_path: &str, workspace_hint: &str) -> Option<String> {
    let hint = workspace_hint.trim();
    if !hint.is_empty() && path_is_under_dir(source_path, hint) {
        let slug = slug_from_workspace_dir(hint);
        if !slug.is_empty() {
            return Some(slug);
        }
    }
    if let Some(slug) = project_slug_from_source_path(source_path) {
        let slug = canonicalize_project_slug(&slug);
        if !slug.is_empty() {
            return Some(slug);
        }
    }
    if !hint.is_empty() {
        let slug = slug_from_workspace_dir(hint);
        if !slug.is_empty() {
            return Some(slug);
        }
    }
    None
}

/// Resolve a session's `(workspace_root, slug)` for filesystem inventory
/// scanning, honouring `workspace_hint`. Requires filesystem access, so it runs
/// only on the unsandboxed path (standalone core / helper daemon).
///
/// Preference mirrors [`workspace_slug_for_session`]:
/// - Hint wins when `source_path` is under the hint directory (single-workspace
///   agent homes) and the hint path exists on disk.
/// - Else a resolvable `projects/<slug>` segment from `source_path`.
/// - Else an existing `workspace_hint` directory (Codex cwd).
/// - An unresolved `projects/<slug>` falls through to the hint rather than
///   aborting the whole resolve (Desktop's nested sandbox slugs often do not
///   decode to a real project directory).
pub fn workspace_root_and_slug_for_session(
    source_path: &str,
    workspace_hint: &str,
) -> Option<(PathBuf, String)> {
    let hint = workspace_hint.trim();
    if !hint.is_empty() && path_is_under_dir(source_path, hint) {
        let dir = Path::new(hint);
        if dir.is_dir() {
            let slug = slug_from_workspace_dir(hint);
            if !slug.is_empty() {
                return Some((dir.to_path_buf(), slug));
            }
        }
    }
    if let Some(slug) = project_slug_from_source_path(source_path) {
        if let Some(root) = resolve_slug_to_existing_dir(&slug) {
            // Re-derive the slug from the resolved root rather than echoing the
            // agent-native encoding back: `slug_from_workspace_dir` is the same
            // canonical form `workspace_slug_for_session` produces, so a Cursor
            // session and a Claude Code session in the same directory join on
            // one workspace node instead of two.
            let canonical = slug_from_workspace_dir(&root.to_string_lossy());
            let slug = if canonical.is_empty() {
                canonicalize_project_slug(&slug)
            } else {
                canonical
            };
            debug_assert_eq!(slug, canonicalize_project_slug(&slug));
            if !slug.is_empty() {
                return Some((root, slug));
            }
        }
        // Unresolved projects slug: fall through to hint (do not hard-fail).
    }
    if !hint.is_empty() {
        let dir = Path::new(hint);
        if dir.is_dir() {
            let slug = slug_from_workspace_dir(hint);
            if !slug.is_empty() {
                return Some((dir.to_path_buf(), slug));
            }
        }
    }
    None
}

/// Short display label for a resolved workspace root. Fleet-workspace
/// instruction roots use the product name ("OpenClaw", "Codex", "Claude
/// Desktop") so the Augmentation / Enlightenment strip never shows a raw
/// dotdir leaf like `.openclaw` / `.codex` or a bare `Claude` Application
/// Support folder name.
pub fn workspace_display_label(root: &Path) -> String {
    if let Some(agent) = agent_type_for_fleet_workspace_ref(&root.to_string_lossy()) {
        if let Some(name) = crate::supported_agents::fleet_workspace_display_name(&agent) {
            return name.to_string();
        }
    }
    root.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "workspace".to_string())
}

/// Best-effort display label for a workspace slug that did not resolve to an
/// on-disk inventory root. Prefers fleet-workspace product names, then the
/// trailing path segment of a dash-encoded absolute path
/// (`Users-me-code-edamame_core` -> `edamame_core`).
pub fn label_from_workspace_slug(slug: &str) -> String {
    let s = slug.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(agent) = agent_type_for_fleet_workspace_ref(s) {
        if let Some(name) = crate::supported_agents::fleet_workspace_display_name(&agent) {
            return name.to_string();
        }
    }
    if s.contains('/') || s.contains('\\') {
        return s
            .split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .next_back()
            .unwrap_or(s)
            .to_string();
    }
    let trimmed = s.trim_start_matches('-');
    trimmed
        .rsplit('-')
        .next()
        .filter(|p| !p.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

/// Infer a fleet-workspace agent type from a root path, dash-encoded slug, or
/// product label. Used by inventory labelling and Path attribution for idle
/// seeds. Returns `None` for ordinary project workspaces.
///
/// The path and slug matchers are the params' `fleet_workspace_references`,
/// tried in order (the shared Codex store and the desktop sandbox cwd under
/// `~/Documents/Codex/...`; Claude Desktop's app-support / Roaming / `.config`
/// directory, never a bare `~/.claude`, or every Claude Code workspace would
/// collapse to Desktop). An already-pretty product label (an inventory or
/// seed row) is the registry's own name for one of those agents.
pub fn agent_type_for_fleet_workspace_ref(path_or_slug: &str) -> Option<String> {
    let hay = path_or_slug.trim().to_ascii_lowercase().replace('\\', "/");
    if hay.is_empty() {
        return None;
    }
    let params = agent_visibility_params::workspace_attribution();
    let references = &params.workspace_attribution.fleet_workspace_references;
    let by_label = references.iter().find(|reference| {
        crate::supported_agents::fleet_workspace_display_name(&reference.agent_type)
            .is_some_and(|label| label.to_ascii_lowercase() == hay)
    });
    by_label
        .or_else(|| {
            references
                .iter()
                .find(|reference| fleet_reference_matches(reference, &hay))
        })
        .map(|reference| reference.agent_type.clone())
}

/// Whether a lowercased, `/`-separated reference hits any matcher of one
/// fleet-workspace reference.
fn fleet_reference_matches(reference: &FleetWorkspaceReferenceJSON, hay: &str) -> bool {
    reference.equals.iter().any(|whole| hay == whole)
        || reference
            .contains
            .iter()
            .any(|needle| hay.contains(needle.as_str()))
        || reference
            .ends_with
            .iter()
            .any(|suffix| hay.ends_with(suffix.as_str()))
        || reference.conditional_suffixes.iter().any(|conditional| {
            hay.ends_with(conditional.suffix.as_str())
                && hay.contains(conditional.when_contains.as_str())
        })
}

/// A single workspace repository's discovered instruction inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceInventory {
    /// Canonical project slug (from `project_slug_from_source_path`) of the first
    /// transcript source path that resolved to this root. Empty when the source
    /// path carried no `projects/<slug>` scheme. Lets callers join per-session
    /// usage (keyed by decoded slug) back to this resolved root's label.
    pub slug: String,
    /// Absolute workspace-root directory that was resolved + scanned.
    pub root: String,
    /// Short workspace label (the root's final path component).
    pub label: String,
    /// Project-scoped instruction / skill / rule / command / subagent
    /// components discovered under the root (tagged `edamame:scope=workspace`).
    pub components: Vec<AgentComponent>,
}

/// Resolve the distinct workspace roots referenced by a set of transcript
/// `source_paths` and collect each root's project-scoped instruction inventory.
///
/// This is the single shared primitive behind both dispatch paths of the
/// self-augmentation report: the standalone core calls it directly, and the
/// (sandboxed) macOS app reaches it through the `collect_workspace_inventory`
/// helper utility. Source paths that carry no `projects/<slug>` scheme, or whose
/// slug no longer resolves to an on-disk directory, are silently skipped.
/// Bounded to [`MAX_WORKSPACE_ROOTS`] distinct roots so a noisy transcript set
/// cannot fan out an unbounded filesystem walk.
///
/// Each entry is either a bare `source_path` or `"<source_path>\t<workspace_hint>"`.
/// The optional tab-separated hint carries an agent-recorded `cwd` for agents
/// (Codex) whose transcript path has no `projects/<slug>` segment, so the scan
/// can still resolve a workspace root. The encoding keeps the wire contract a
/// plain `Vec<String>` (the `collect_workspace_inventory` helper utility forwards
/// the strings untouched): a hint is appended ONLY when non-empty, so an older
/// helper that predates hint support sees the bare source path for every
/// transcript agent and degrades exactly to its prior behaviour (Codex, which
/// had no resolvable root before, simply stays unresolved until the helper is
/// rebuilt).
pub fn collect_workspace_inventories(source_paths: &[String]) -> Vec<WorkspaceInventory> {
    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    let mut out: Vec<WorkspaceInventory> = Vec::new();
    for sp_raw in source_paths {
        if out.len() >= MAX_WORKSPACE_ROOTS {
            break;
        }
        let (sp, hint) = match sp_raw.split_once('\t') {
            Some((p, h)) => (p, h),
            None => (sp_raw.as_str(), ""),
        };
        let (root, slug) = match workspace_root_and_slug_for_session(sp, hint) {
            Some(rs) => rs,
            None => continue,
        };
        if !seen.insert(root.clone()) {
            continue;
        }
        let label = workspace_display_label(&root);
        let components = discover_workspace_instruction_components(&root);
        out.push(WorkspaceInventory {
            slug,
            root: root.to_string_lossy().to_string(),
            label,
            components,
        });
    }
    out
}

/// Return the subset of `paths` that are CONFIRMED ABSENT on disk.
///
/// A path is reported absent only when stat-ing it (symlinks followed) fails
/// with a `NotFound` error -- i.e. the file, or a broken symlink's target, is
/// genuinely gone (a deleted skill, an unmounted network drive, ...). Any path
/// that exists, or whose status is ambiguous for any other reason (a permission
/// error, a transient I/O error), is intentionally omitted so the caller can
/// fail open and never drop a path it is not sure about.
///
/// This is the shared primitive behind the self-augmentation builder's
/// observed-path pruning: an observed skill is "rescued" to `available=true` on
/// the strength of a past transcript read, and without a live existence check it
/// would stay available forever even after its backing file vanished. The check
/// runs unsandboxed -- in-process for the standalone core, or across the macOS
/// sandbox boundary via the `confirm_absent_instruction_paths` helper utility so
/// the app can reach the user's real project directories.
pub fn confirm_absent_instruction_paths(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| {
            !p.is_empty()
                && matches!(
                    std::fs::metadata(Path::new(p.as_str())),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                )
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Capability graph (INC-3)
// ---------------------------------------------------------------------------

/// Build the declared capability graph edges from the live MCP inventory.
/// Every edge is `Declared` confidence here; core upgrades edges to `Observed`
/// when live flodbadd telemetry corroborates a `connects_to` edge.
pub fn build_capability_graph(home: &Path) -> Vec<GraphEdge> {
    let endpoints = discover_mcp_endpoints(home);
    build_capability_graph_from_endpoints(&endpoints)
}

pub fn build_capability_graph_from_endpoints(endpoints: &[McpEndpoint]) -> Vec<GraphEdge> {
    let now = chrono::Utc::now();
    let mut edges = Vec::new();
    for ep in endpoints {
        let agent_node = format!("agent:{}", ep.agent_type);
        let server_node = format!("mcp:{}", ep.id);
        let server_zone = zone_for_exposure(ep.exposure_scope);

        // agent --declares--> mcp_server
        edges.push(make_edge(
            "agent",
            &agent_node,
            &ep.agent_type,
            ZONE_AGENT,
            "declares",
            "mcp_server",
            &server_node,
            &ep.server_name,
            server_zone,
            now,
        ));

        // mcp_server --exposes--> tool_class. `Unknown` means "could not be
        // classified" -- it is not an exposed capability, so we omit it here
        // to avoid a misleading `exposes Unclassified` edge.
        for class in &ep.tool_privilege_classes {
            if matches!(class, ToolPrivilegeClass::Unknown) {
                continue;
            }
            let class_node = format!("tool_class:{}", class.slug());
            edges.push(make_edge(
                "mcp_server",
                &server_node,
                &ep.server_name,
                server_zone,
                "exposes",
                "tool_class",
                &class_node,
                class.label(),
                ZONE_TOOL_CLASS,
                now,
            ));
        }

        // mcp_server --connects_to--> network_endpoint (declared, host only).
        // The network endpoint inherits the endpoint's exposure zone (a public
        // bind is a trust2 surface).
        if let Some(host) = &ep.bind_host {
            let net_node = format!("network_endpoint:{}", host);
            edges.push(make_edge(
                "mcp_server",
                &server_node,
                &ep.server_name,
                server_zone,
                "connects_to",
                "network_endpoint",
                &net_node,
                host,
                server_zone,
                now,
            ));
        }
    }
    edges
}

/// The agent identity node is the innermost trust zone.
const ZONE_AGENT: &str = "trust0";
/// Capability classes are a local service boundary.
const ZONE_TOOL_CLASS: &str = "trust1";

/// Map an MCP endpoint exposure scope to a trust zone. Local transports
/// (stdio / loopback) are the `trust1` service boundary; anything reachable
/// off-host (LAN / public) -- or unclassifiable -- is the untrusted `trust2`
/// surface. Conservative on `Unknown` (treated as `trust2`).
fn zone_for_exposure(scope: ExposureScope) -> &'static str {
    match scope {
        ExposureScope::Stdio | ExposureScope::Loopback => "trust1",
        ExposureScope::Lan
        | ExposureScope::Remote
        | ExposureScope::Public
        | ExposureScope::Unknown => "trust2",
    }
}

#[allow(clippy::too_many_arguments)]
fn make_edge(
    src_type: &str,
    src_id: &str,
    src_label: &str,
    src_zone: &str,
    edge_type: &str,
    dst_type: &str,
    dst_id: &str,
    dst_label: &str,
    dst_zone: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> GraphEdge {
    let id = short_hash(&format!(
        "{}|{}|{}|{}|{}",
        src_type, src_id, edge_type, dst_type, dst_id
    ));
    GraphEdge {
        id,
        src_type: src_type.to_string(),
        src_id: src_id.to_string(),
        src_label: src_label.to_string(),
        src_zone: src_zone.to_string(),
        edge_type: edge_type.to_string(),
        dst_type: dst_type.to_string(),
        dst_id: dst_id.to_string(),
        dst_label: dst_label.to_string(),
        dst_zone: dst_zone.to_string(),
        confidence: EdgeConfidence::Declared,
        first_seen: now,
        last_seen: now,
    }
}

// ---------------------------------------------------------------------------
// Trust-zone graph queries (INC-10, C3)
// ---------------------------------------------------------------------------

/// Numeric rank of a trust zone for "least trusted reachable" comparisons.
/// Higher = less trusted. Unknown zone strings rank as the most-trusted (0)
/// so an unexpected value never silently inflates a reachability verdict.
fn zone_rank(zone: &str) -> u8 {
    match zone {
        "trust0" => 0,
        "trust1" => 1,
        "trust2" => 2,
        _ => 0,
    }
}

/// Per-agent reachability summary over the declared capability graph: which
/// trust zones an agent can reach, the least-trusted zone reachable, and
/// whether any path crosses out to a `trust2` (LAN/public/unknown) surface.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentReachability {
    pub agent_type: String,
    /// Number of distinct destination nodes reachable from the agent node.
    pub reachable_node_count: u32,
    /// Least-trusted zone reachable (`trust0` | `trust1` | `trust2`).
    pub max_zone: String,
    /// True when the agent can reach a `trust2` node (the headline signal).
    pub crosses_to_untrusted: bool,
    /// Edge ids that cross from a more-trusted to a `trust2` node.
    pub boundary_edge_ids: Vec<String>,
}

/// Per-agent effective capability summary: the deduped set of capability
/// classes reachable from the agent, plus whether any high-privilege class
/// coexists with an off-host reach (the dangerous combination, INC-3/INC-10).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentEffectiveCapabilities {
    pub agent_type: String,
    /// Human-readable capability labels (e.g. `Shell`, `Git`).
    pub capabilities: Vec<String>,
    /// True when any reachable capability class is high-privilege.
    pub high_privilege: bool,
    /// True when the agent reaches a `trust2` node.
    pub reaches_untrusted: bool,
}

/// Compute per-agent reachability over the declared graph edges. Pure: a
/// breadth-first walk from each `agent:<type>` node following every edge,
/// tracking the set of reachable destination ids and the least-trusted zone
/// touched. Deterministic ordering (sorted by agent_type) for stable output.
pub fn compute_graph_reachability(edges: &[GraphEdge]) -> Vec<AgentReachability> {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    // Adjacency keyed by src_id -> outgoing edges (index into `edges`).
    let mut adjacency: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut agent_nodes: BTreeMap<&str, &str> = BTreeMap::new(); // node id -> agent_type
    for (idx, e) in edges.iter().enumerate() {
        adjacency.entry(e.src_id.as_str()).or_default().push(idx);
        if e.src_type == "agent" {
            agent_nodes.insert(e.src_id.as_str(), e.src_label.as_str());
        }
    }

    let mut out = Vec::new();
    for (agent_node, agent_type) in &agent_nodes {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        let mut max_zone = "trust0".to_string();
        let mut boundary: BTreeSet<String> = BTreeSet::new();
        queue.push_back(agent_node);
        visited.insert(agent_node);
        while let Some(node) = queue.pop_front() {
            if let Some(out_edges) = adjacency.get(node) {
                for &idx in out_edges {
                    let e = &edges[idx];
                    if zone_rank(&e.dst_zone) > zone_rank(&max_zone) {
                        max_zone = e.dst_zone.clone();
                    }
                    if e.dst_zone == "trust2" && zone_rank(&e.src_zone) < zone_rank(&e.dst_zone) {
                        boundary.insert(e.id.clone());
                    }
                    if visited.insert(e.dst_id.as_str()) {
                        queue.push_back(e.dst_id.as_str());
                    }
                }
            }
        }
        // The agent node itself is in `visited`; reachable destinations exclude it.
        let reachable_node_count = visited.len().saturating_sub(1) as u32;
        out.push(AgentReachability {
            agent_type: agent_type.to_string(),
            reachable_node_count,
            crosses_to_untrusted: max_zone == "trust2",
            max_zone,
            boundary_edge_ids: boundary.into_iter().collect(),
        });
    }
    out
}

/// Compute per-agent effective capabilities over the declared graph edges.
/// Pure: collects every `tool_class` destination reachable from each agent
/// (one hop through its mcp_server nodes), flags high-privilege classes, and
/// notes whether the agent also reaches a `trust2` surface.
pub fn compute_effective_capabilities(edges: &[GraphEdge]) -> Vec<AgentEffectiveCapabilities> {
    use std::collections::{BTreeMap, BTreeSet};

    let reach = compute_graph_reachability(edges);
    let reaches: BTreeMap<&str, bool> = reach
        .iter()
        .map(|r| (r.agent_type.as_str(), r.crosses_to_untrusted))
        .collect();

    // For each agent, gather reachable tool_class labels by walking
    // agent -> mcp_server -> tool_class. Reuse the reachability node set by
    // re-deriving from adjacency (cheap; graphs are tiny).
    let mut adjacency: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut agent_nodes: BTreeMap<&str, &str> = BTreeMap::new();
    for (idx, e) in edges.iter().enumerate() {
        adjacency.entry(e.src_id.as_str()).or_default().push(idx);
        if e.src_type == "agent" {
            agent_nodes.insert(e.src_id.as_str(), e.src_label.as_str());
        }
    }

    let mut out = Vec::new();
    for (agent_node, agent_type) in &agent_nodes {
        let mut caps: BTreeSet<String> = BTreeSet::new();
        let mut high_priv = false;
        // agent -> mcp_server
        if let Some(server_edges) = adjacency.get(agent_node) {
            for &si in server_edges {
                let server = &edges[si];
                if server.dst_type != "mcp_server" {
                    continue;
                }
                // mcp_server -> tool_class
                if let Some(tool_edges) = adjacency.get(server.dst_id.as_str()) {
                    for &ti in tool_edges {
                        let te = &edges[ti];
                        if te.dst_type != "tool_class" {
                            continue;
                        }
                        caps.insert(te.dst_label.clone());
                        if is_high_privilege_label(&te.dst_label) {
                            high_priv = true;
                        }
                    }
                }
            }
        }
        out.push(AgentEffectiveCapabilities {
            agent_type: agent_type.to_string(),
            capabilities: caps.into_iter().collect(),
            high_privilege: high_priv,
            reaches_untrusted: reaches.get(*agent_type).copied().unwrap_or(false),
        });
    }
    out
}

/// Whether a capability label corresponds to a high-privilege class. Mirrors
/// `ToolPrivilegeClass::is_high_privilege` on the human-readable label so the
/// graph queries stay pure over edges (which carry labels, not enums).
fn is_high_privilege_label(label: &str) -> bool {
    matches!(
        label,
        "Shell" | "Filesystem Write" | "Secret Access" | "Database"
    )
}

// ---------------------------------------------------------------------------
// Agent inventory (INC-10, C1)
// ---------------------------------------------------------------------------

/// One row of the operator agent inventory (INC-10). Pure data container;
/// core fills it by joining observer status + MCP/component discovery.
///
/// There is no operator classification axis. A row says whether the agent is
/// protected (`protected` / `protection_gaps`, the rule of the
/// `unsecured_<agent>` internal threat) and, as one of those gaps, whether
/// its observer is off ([`AgentInventoryEntry::is_unobserved`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInventoryEntry {
    pub agent_type: String,
    pub display_name: String,
    /// EDAMAME plugin installed in the agent's MCP config.
    pub installed: bool,
    /// The agent product itself has an on-disk footprint under the user's home
    /// (its config / instruction root or a global MCP config). Independent of
    /// both `installed` and `discovered`: an agent in daily use can have
    /// neither an EDAMAME plugin nor any transcripts written yet.
    pub installed_on_host: bool,
    /// Transcript root present on disk.
    pub discovered: bool,
    /// Host-side transcript observer enabled for this agent.
    pub observer_enabled: bool,
    /// Count of MCP endpoints declared by this agent.
    pub mcp_endpoint_count: u32,
    /// Count of discovered components attributed to this agent.
    pub component_count: u32,
    /// Count of high-or-critical MCP findings on this agent's servers (the
    /// subject resolved by [`mcp_finding_agent_type`]).
    pub alertable_finding_count: u32,
    /// Whether `discovered` was measured at the last observer pass. False
    /// while the transcript collection fails (the helper did not answer):
    /// `discovered` is then the last measured value, not a fresh negative.
    pub discovery_measured: bool,
    /// Every part of the agent's protection is in place: the attack-pattern
    /// detector and the divergence engine on, a model adjudicating, and its
    /// observer not paused ([`crate::ai_governance_detail::AgentProtectionState`]).
    pub protected: bool,
    /// The missing parts, as
    /// [`crate::ai_governance_detail::AgentProtectionGap::token`] values, in
    /// the order the `unsecured_<agent>` check names them. Empty when
    /// `protected`.
    pub protection_gaps: Vec<String>,
}

impl AgentInventoryEntry {
    /// The agent has an on-disk footprint but its transcript observer is off,
    /// so EDAMAME does not read what it does. One cause of `unsecured_<agent>`
    /// among others: that check is also active while the attack-pattern
    /// detector or the divergence engine is off or no model adjudicates
    /// (`protected` / `protection_gaps` carry the whole rule).
    pub fn is_unobserved(&self) -> bool {
        (self.discovered || self.installed_on_host) && !self.observer_enabled
    }
}

// ---------------------------------------------------------------------------
// Recursive / delegation detection (INC-4)
// ---------------------------------------------------------------------------

/// A flattened spawn marker extracted from a transcript. `depth` is the
/// reconstructed delegation depth (1 for a top-level spawn). Pure input to
/// `analyze_delegation`.
#[derive(Debug, Clone)]
pub struct RawSpawn {
    pub depth: u32,
    pub spawn_reason: Option<String>,
    /// Free-text goal/intent; tokenized + hashed for loop detection.
    pub goal_text: String,
}

/// Hard cap on the number of sub-agent spawn markers extracted from a single
/// transcript body. Bounds the delegation-tree node count, the goal-hash maps
/// in `analyze_delegation`, and the serialized payload sent to the UI, so a
/// pathologically large or adversarial transcript cannot exhaust memory. Far
/// above every CloudModel recursion threshold (`fanout_high` default 8), so the
/// cap only saturates the *reported* fan-out count -- it never suppresses a
/// recursion finding, which fires well before this ceiling.
const MAX_SPAWN_MARKERS: usize = 4096;

/// Hard cap on the number of JSON object records retained for structured
/// delegation-depth reconstruction. Bounds the `records` vec and the `by_uuid`
/// index built by `extract_spawn_markers_structured` independently of the
/// per-file byte cap, so a transcript that is entirely compact JSONL cannot
/// build an unbounded parent-linkage graph.
const MAX_TRANSCRIPT_RECORDS: usize = 100_000;

/// Extract sub-agent spawn markers from a raw transcript body. Generic across
/// agents.
///
/// Modern agent transcripts (Claude Code, Cursor, OpenClaw, ...) are stored as
/// JSONL -- one compact JSON object per line, no indentation. For those, real
/// delegation depth is derived from the structural parent/child linkage
/// (`uuid`/`parentUuid`) and the sub-agent (`isSidechain`) flag rather than
/// from leading whitespace, which is always zero in compact JSONL and collapses
/// every spawn to depth 1. When no JSON object lines are present (a plain-text
/// or pretty-printed transcript), it falls back to the legacy text scan with an
/// indentation-based depth hint.
pub fn extract_spawn_markers(transcript: &str) -> Vec<RawSpawn> {
    match extract_spawn_markers_structured(transcript) {
        Some(spawns) => spawns,
        None => extract_spawn_markers_textual(transcript),
    }
}

/// Legacy text-scan extractor. Matches the params' plain-text spawn markers
/// (a `Task` tool name, `subagent_type`, `delegate_to`, `spawn_agent`,
/// `dispatch_agent`) and infers depth from indentation hints. Used for
/// non-JSONL transcripts.
fn extract_spawn_markers_textual(transcript: &str) -> Vec<RawSpawn> {
    let markers = agent_visibility_params::delegation_markers();
    let mut spawns = Vec::new();
    for line in transcript.lines() {
        if spawns.len() >= MAX_SPAWN_MARKERS {
            break;
        }
        let lower = line.to_ascii_lowercase();
        let is_spawn = markers
            .text_markers
            .iter()
            .any(|marker| lower.contains(marker.as_str()));
        if !is_spawn {
            continue;
        }
        // Depth hint: count leading indentation in 2-space units, capped.
        let indent = line.len() - line.trim_start().len();
        let depth = ((indent / 2) as u32).min(16);
        let reason = extract_marker_reason(&markers, &lower);
        let goal_text = line.trim().chars().take(400).collect::<String>();
        spawns.push(RawSpawn {
            depth,
            spawn_reason: reason,
            goal_text,
        });
    }
    spawns
}

/// One parsed JSONL record relevant to delegation-tree reconstruction. The
/// record's own `uuid` is captured in the `by_uuid` index at parse time rather
/// than stored here (depth reconstruction only walks `parent_uuid`).
struct StructRecord {
    parent_uuid: Option<String>,
    is_sidechain: bool,
    /// `Some((reason, goal))` when this record is a sub-agent spawn marker.
    spawn: Option<(Option<String>, String)>,
}

/// Structured JSONL extractor. Returns `None` when the transcript contains no
/// JSON object lines (so the caller falls back to the text scan). Otherwise it
/// reconstructs delegation depth from the record graph:
///
/// * each line is parsed as a JSON object; `uuid` / `parentUuid` build the
///   parent linkage and `isSidechain` marks records produced *inside* a
///   sub-agent turn;
/// * a record is a spawn when it carries a spawn tool-use block (`Task` /
///   `subagent`, or one naming a delegate), or a top-level delegate key (the
///   params' delegation markers);
/// * a spawn's depth is `1 + (number of `isSidechain` ancestors)`, so a spawn
///   issued from the top-level agent is depth 1, a spawn issued from within a
///   sub-agent turn is depth 2, and so on -- capped at 16 with a cycle guard.
fn extract_spawn_markers_structured(transcript: &str) -> Option<Vec<RawSpawn>> {
    let markers = agent_visibility_params::delegation_markers();
    let mut records: Vec<StructRecord> = Vec::new();
    let mut by_uuid: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut saw_object = false;

    for line in transcript.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(serde_json::Value::Object(map)) => serde_json::Value::Object(map),
            _ => continue,
        };
        saw_object = true;
        // Bound the parent-linkage graph independently of the per-file byte cap:
        // a transcript that is entirely compact JSONL objects would otherwise
        // grow `records`/`by_uuid` without limit. `saw_object` is already set, so
        // the structured path is still chosen (we never fall back to the text
        // scan just because the record cap was hit).
        if records.len() >= MAX_TRANSCRIPT_RECORDS {
            break;
        }

        let uuid = value
            .get("uuid")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let parent_uuid = value
            .get("parentUuid")
            .or_else(|| value.get("parent_uuid"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let is_sidechain = value
            .get("isSidechain")
            .or_else(|| value.get("is_sidechain"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let spawn = json_spawn_marker(&markers, &value);

        let idx = records.len();
        if let Some(u) = uuid {
            by_uuid.insert(u, idx);
        }
        records.push(StructRecord {
            parent_uuid,
            is_sidechain,
            spawn,
        });
    }

    if !saw_object {
        return None;
    }

    let mut spawns = Vec::new();
    for rec in &records {
        if spawns.len() >= MAX_SPAWN_MARKERS {
            break;
        }
        let Some((reason, goal_text)) = &rec.spawn else {
            continue;
        };
        let depth = sidechain_depth(rec, &records, &by_uuid);
        spawns.push(RawSpawn {
            depth,
            spawn_reason: reason.clone(),
            goal_text: goal_text.chars().take(400).collect::<String>(),
        });
    }
    Some(spawns)
}

/// Compute a spawn record's delegation depth as `1 + sidechain ancestor count`.
/// Walks the `parentUuid` chain with a cycle guard (bounded to 64 hops) and
/// caps the result at 16 to match the legacy depth ceiling.
fn sidechain_depth(
    rec: &StructRecord,
    records: &[StructRecord],
    by_uuid: &std::collections::HashMap<String, usize>,
) -> u32 {
    let mut sidechain_ancestors = 0u32;
    let mut visited: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut cursor = rec.parent_uuid.clone();
    let mut hops = 0;
    while let Some(parent) = cursor {
        hops += 1;
        if hops > 64 {
            break;
        }
        let Some(&pidx) = by_uuid.get(&parent) else {
            break;
        };
        if !visited.insert(pidx) {
            break; // cycle
        }
        let parent_rec = &records[pidx];
        if parent_rec.is_sidechain {
            sidechain_ancestors += 1;
        }
        cursor = parent_rec.parent_uuid.clone();
    }
    (1 + sidechain_ancestors).min(16)
}

/// Detect whether a parsed JSONL record represents a sub-agent spawn, returning
/// `(spawn_reason, goal_text)` when it does. Recognises both the tool-use
/// envelope shape (`message.content[].type == "tool_use"` with a spawn tool
/// name) and a bare top-level tool-use object, plus a top-level spawn target
/// key (`subagent_type` / `delegate_to` / `spawn_agent`) as a last resort.
fn json_spawn_marker(
    markers: &DelegationMarkersJSON,
    value: &serde_json::Value,
) -> Option<(Option<String>, String)> {
    // Bare tool-use object on the line itself.
    if let Some(found) = tool_use_spawn(markers, value) {
        return Some(found);
    }
    // Standard envelope: message.content is an array of content blocks.
    if let Some(content) = value
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_array())
    {
        for item in content {
            if let Some(found) = tool_use_spawn(markers, item) {
                return Some(found);
            }
        }
    }
    // Last resort: a top-level delegation key.
    for key in &markers.spawn_target_keys {
        if let Some(val) = value.get(key.as_str()).and_then(|v| v.as_str()) {
            if !val.is_empty() {
                return Some((Some(val.to_string()), val.to_string()));
            }
        }
    }
    None
}

/// Inspect a single content block / object for a `Task`-class tool use and, if
/// found, derive `(spawn_reason, goal_text)` from its `input` payload.
fn tool_use_spawn(
    markers: &DelegationMarkersJSON,
    item: &serde_json::Value,
) -> Option<(Option<String>, String)> {
    let ty = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if !ty.eq_ignore_ascii_case("tool_use") && !ty.eq_ignore_ascii_case("tooluse") {
        return None;
    }
    let name = item
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let name_lower = name.to_ascii_lowercase();
    let input = item.get("input");

    let input_key = |k: &str| -> Option<String> {
        input
            .and_then(|i| i.get(k))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };

    // The delegate the call names, in the params' key order.
    let target = markers
        .spawn_target_keys
        .iter()
        .find_map(|key| input_key(key.as_str()));

    let is_task = markers
        .spawn_tool_names
        .iter()
        .any(|tool| *tool == name_lower)
        || target.is_some();
    if !is_task {
        return None;
    }

    let reason = target.or_else(|| (!name.is_empty()).then(|| name.clone()));

    let goal_text = markers
        .spawn_goal_keys
        .iter()
        .find_map(|key| input_key(key.as_str()))
        .or_else(|| (!name.is_empty()).then(|| name.clone()))
        .unwrap_or_else(|| "task".to_string());

    Some((reason, goal_text))
}

/// The spawn reason of a plain-text line: the value after the first of the
/// params' text reason keys found in the lowercased line.
fn extract_marker_reason(markers: &DelegationMarkersJSON, lower: &str) -> Option<String> {
    for key in &markers.text_reason_keys {
        if let Some(idx) = lower.find(key.as_str()) {
            let tail = &lower[idx + key.len()..];
            let val: String = tail
                .chars()
                .skip_while(|c| *c == '"' || *c == ':' || *c == ' ' || *c == '=')
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn goal_loop_hash(goal_text: &str) -> String {
    let mut tokens: Vec<String> = goal_text
        .to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 3)
        .map(|t| t.to_string())
        .collect();
    tokens.sort();
    tokens.dedup();
    short_hash(&tokens.join(" "))
}

/// Analyze a set of spawn markers into a delegation tree with recursion-risk
/// findings. Three independent signals can fire:
///
/// * **Same-purpose loop** -- the same goal hash recurs either at increasing
///   delegation depth (nested transcripts) or at least `loop_min_repeats`
///   times overall (flat transcripts where nested sub-agent turns are not
///   inlined and every spawn reads at depth 1).
/// * **Excessive depth** -- `max_depth >= depth_high`.
/// * **Excessive fan-out** -- a single session dispatches `>= fanout_high`
///   sub-agents.
///
/// All three thresholds are CloudModel-tunable via
/// `agent_visibility_params::agent_recursion_thresholds()`.
pub fn analyze_delegation(
    agent_type: &str,
    agent_instance_id: &str,
    spawns: &[RawSpawn],
) -> DelegationTree {
    let now = chrono::Utc::now();
    // CloudModel-tunable recursion thresholds:
    // * `depth_high` -- delegation depth at/above which depth alone is a finding.
    // * `loop_min_repeats` -- same-goal re-delegations at/above which a
    //   same-purpose loop is flagged even when every spawn reads at depth 1.
    // * `fanout_high` -- sub-agent fan-out at/above which fan-out alone fires.
    let thresholds = agent_visibility_params::agent_recursion_thresholds();
    let root = DelegationNode {
        node_id: short_hash(&format!("{}|{}|root", agent_type, agent_instance_id)),
        agent_type: agent_type.to_string(),
        agent_instance_id: agent_instance_id.to_string(),
        delegation_depth: 0,
        spawn_reason: None,
        loop_hash: None,
        children: Vec::new(),
    };

    let mut tree = DelegationTree {
        agent_type: agent_type.to_string(),
        agent_instance_id: agent_instance_id.to_string(),
        generated_at: now,
        root,
        max_depth: 0,
        total_nodes: 1,
        loop_detected: false,
        findings: Vec::new(),
    };

    // Track the first depth a goal hash was seen at (for the increasing-depth
    // loop signal) and how many times each goal hash recurs (for the flat
    // repetition signal). `repeated_goal_loop` records the strongest repeat.
    let mut hash_first_depth: BTreeMap<String, u32> = BTreeMap::new();
    let mut hash_counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut max_depth = 0u32;
    let mut repeated_goal_loop = false;
    let mut max_repeat = 1u32;

    // Flat children attached to root for the MVP (the depth field preserves
    // the nesting signal without a full reconstruction of the call tree).
    // `.take(MAX_SPAWN_MARKERS)` keeps this self-bounding even for direct
    // callers that did not go through the capped extractors -- the fan-out
    // threshold (default 8) fires long before this ceiling, so the cap only
    // saturates the reported node count.
    for spawn in spawns.iter().take(MAX_SPAWN_MARKERS) {
        let depth = spawn.depth.max(1);
        max_depth = max_depth.max(depth);
        let loop_hash = goal_loop_hash(&spawn.goal_text);
        let node = DelegationNode {
            node_id: short_hash(&format!(
                "{}|{}|{}|{}",
                agent_type, agent_instance_id, depth, spawn.goal_text
            )),
            agent_type: agent_type.to_string(),
            agent_instance_id: agent_instance_id.to_string(),
            delegation_depth: depth,
            spawn_reason: spawn.spawn_reason.clone(),
            loop_hash: Some(loop_hash.clone()),
            children: Vec::new(),
        };
        tree.root.children.push(node);
        tree.total_nodes += 1;

        let count = hash_counts.entry(loop_hash.clone()).or_insert(0);
        *count += 1;
        max_repeat = max_repeat.max(*count);
        if *count >= thresholds.loop_min_repeats {
            repeated_goal_loop = true;
        }

        match hash_first_depth.get(&loop_hash) {
            Some(&first) if depth > first => {
                tree.loop_detected = true;
            }
            None => {
                hash_first_depth.insert(loop_hash, depth);
            }
            _ => {}
        }
    }
    tree.max_depth = max_depth;
    tree.loop_detected = tree.loop_detected || repeated_goal_loop;

    // Sub-agents spawned from root (every node except the synthetic root).
    let fan_out = tree.total_nodes.saturating_sub(1);

    let subject = short_hash(&format!("{}|{}", agent_type, agent_instance_id));
    if tree.loop_detected {
        let detail = if tree.max_depth >= 2 {
            format!(
                "Agent '{}' delegated to a sub-agent with the same goal at increasing depth (max depth {}).",
                agent_type, tree.max_depth
            )
        } else {
            format!(
                "Agent '{}' re-delegated the same goal {} times in one session (>= {}).",
                agent_type, max_repeat, thresholds.loop_min_repeats
            )
        };
        tree.findings.push(
            VisibilityFinding::new(
                "recursion",
                "recursion_same_purpose_loop",
                VisibilitySeverity::High,
                &subject,
                "Same-purpose delegation loop detected",
                detail,
            )
            .with_evidence("agent_type", agent_type.to_string())
            .with_evidence("max_depth", tree.max_depth.to_string())
            .with_evidence("max_repeat", max_repeat.to_string())
            .with_evidence("total_nodes", tree.total_nodes.to_string())
            .with_owasp()
            .with_atlas(),
        );
    } else if tree.max_depth >= thresholds.depth_high {
        tree.findings.push(
            VisibilityFinding::new(
                "recursion",
                "recursion_excessive_depth",
                VisibilitySeverity::Medium,
                &subject,
                "Excessive delegation depth",
                format!(
                    "Agent '{}' reached delegation depth {} (>= {}).",
                    agent_type, tree.max_depth, thresholds.depth_high
                ),
            )
            .with_evidence("agent_type", agent_type.to_string())
            .with_evidence("max_depth", tree.max_depth.to_string())
            .with_owasp()
            .with_atlas(),
        );
    } else if fan_out >= thresholds.fanout_high {
        tree.findings.push(
            VisibilityFinding::new(
                "recursion",
                "recursion_excessive_fanout",
                VisibilitySeverity::Medium,
                &subject,
                "High sub-agent fan-out",
                format!(
                    "Agent '{}' spawned {} sub-agents in one session (>= {}).",
                    agent_type, fan_out, thresholds.fanout_high
                ),
            )
            .with_evidence("agent_type", agent_type.to_string())
            .with_evidence("fan_out", fan_out.to_string())
            .with_evidence("max_depth", tree.max_depth.to_string())
            .with_owasp()
            .with_atlas(),
        );
    }

    tree
}

/// Convenience: extract spawn markers from a transcript and analyze in one
/// call. Core uses this on each collected transcript body.
pub fn analyze_delegation_from_transcript(
    agent_type: &str,
    agent_instance_id: &str,
    transcript: &str,
) -> DelegationTree {
    let spawns = extract_spawn_markers(transcript);
    analyze_delegation(agent_type, agent_instance_id, &spawns)
}

/// Content-addressed hash of an instruction/config file body for inventory
/// `file` components. Never stores the body (invariant I5). Returns `None` if the
/// file cannot be read or holds more than [`MAX_CONFIG_BYTES`].
pub fn hash_instruction_file(path: &Path) -> Option<String> {
    let bytes = crate::regular_file::read(path, MAX_CONFIG_BYTES).ok()?;
    Some(hash_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn windows_elevation_follows_the_uac_policy() {
        let defaults = UacPolicy {
            enable_lua: Some(1),
            consent_prompt_behavior_admin: Some(5),
            filter_administrator_token: None,
        };
        // A standard user never elevates on its own, whatever the policy.
        let e = windows_elevation(
            false,
            false,
            &UacPolicy {
                enable_lua: Some(0),
                ..defaults
            },
        );
        assert!(!e.passwordless_root && !e.elevated_session && e.evidence.is_empty());
        // An administrator under the default policy is prompted.
        let e = windows_elevation(true, false, &defaults);
        assert!(!e.passwordless_root && !e.elevated_session);
        assert_eq!(
            e.evidence,
            vec!["UAC prompts administrators before elevating (ConsentPromptBehaviorAdmin=5)"]
        );
        // Absent values take Windows' defaults.
        assert!(!windows_elevation(true, false, &UacPolicy::default()).passwordless_root);
        // Elevation without prompting: passwordless, not already elevated.
        let e = windows_elevation(
            true,
            false,
            &UacPolicy {
                consent_prompt_behavior_admin: Some(0),
                ..defaults
            },
        );
        assert!(e.passwordless_root && !e.elevated_session);
        // UAC off: administrator processes run elevated.
        let e = windows_elevation(
            true,
            false,
            &UacPolicy {
                enable_lua: Some(0),
                ..defaults
            },
        );
        assert!(e.passwordless_root && e.elevated_session);
        // The built-in Administrator runs elevated unless it is filtered.
        let e = windows_elevation(true, true, &defaults);
        assert!(e.passwordless_root && e.elevated_session);
        let e = windows_elevation(
            true,
            true,
            &UacPolicy {
                filter_administrator_token: Some(1),
                ..defaults
            },
        );
        assert!(!e.passwordless_root && !e.elevated_session);
    }

    /// The system's group resolution sees the current account's primary
    /// group (and, on macOS, the Directory Services memberships that
    /// `/etc/group` omits).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_system_group_list_of_the_current_account_has_its_primary_group() {
        let uid = unsafe { libc::getuid() };
        let (name, gid) = account_for_uid(uid).expect("the current uid has an account");
        let groups = system_groups_for_user(&name, gid).expect("getgrouplist answers");
        assert!(groups.iter().any(|(_, g)| *g == gid), "{groups:?}");
    }

    /// A sudoers file or drop-in directory that exists and cannot be read
    /// leaves the policy unread; one that does not exist holds no rule.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_sudoers_policy_that_cannot_be_read_is_unread_and_an_absent_one_is_not() {
        let root = tempfile::TempDir::new().unwrap();
        let path = |name: &str| root.path().join(name).to_string_lossy().to_string();
        std::fs::write(path("sudoers"), "alice ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        std::fs::create_dir(path("sudoers.d")).unwrap();
        std::fs::write(
            root.path().join("sudoers.d").join("10-team"),
            "%team ALL=(ALL) NOPASSWD: /usr/bin/uptime\n",
        )
        .unwrap();

        // Everything is read: the whole policy.
        let whole = read_sudoers_policy(&[path("sudoers")], &[path("sudoers.d")]);
        assert!(whole.any_read && !whole.unread);
        assert_eq!(whole.sources.len(), 2);

        // A file and a directory that do not exist hold no rule.
        let absent = read_sudoers_policy(&[path("none")], &[path("none.d")]);
        assert!(!absent.any_read && !absent.unread);
        let partly = read_sudoers_policy(&[path("sudoers"), path("none")], &[path("none.d")]);
        assert!(partly.any_read && !partly.unread);

        // A file that exists and cannot be read as text: here a directory
        // where a file is named, and bytes that are no text. (Permissions
        // are not used: a test run as root reads through them.)
        let as_file = read_sudoers_policy(&[path("sudoers"), path("sudoers.d")], &[]);
        assert!(as_file.any_read && as_file.unread);
        std::fs::write(
            root.path().join("sudoers.d").join("20-bytes"),
            [0xff, 0xfe, 0x00],
        )
        .unwrap();
        let bytes = read_sudoers_policy(&[path("sudoers")], &[path("sudoers.d")]);
        assert!(bytes.unread);
        assert_eq!(bytes.sources.len(), 2, "what can be read is still read");

        // A drop-in directory that cannot be listed: here a file where a
        // directory is named.
        let as_directory = read_sudoers_policy(&[], &[path("sudoers")]);
        assert!(!as_directory.any_read && as_directory.unread);
    }

    /// An unread fact is not a measured "no": the host is assessed only when
    /// every "no" it reports was read. A "yes" that was found stands.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_host_whose_facts_could_not_be_read_is_not_assessed() {
        // (sudoers unread, groups unread, admin, passwordless root) -> assessed
        for (sudoers_unread, groups_unread, admin, root, assessed) in [
            // Everything read: assessed, whatever it says.
            (false, false, false, false, true),
            (false, false, true, false, true),
            (false, false, true, true, true),
            // Part of the policy unread: "no passwordless root" is no claim.
            (true, false, false, false, false),
            (true, false, true, false, false),
            // A rule that grants root was found in what was read: it stands.
            (true, false, true, true, true),
            (true, false, false, true, true),
            // Groups unresolved: neither "no" is a claim.
            (false, true, false, false, false),
            (false, true, true, false, false),
            (false, true, false, true, false),
            (false, true, true, true, true),
            (true, true, false, false, false),
        ] {
            assert_eq!(
                host_privilege_is_assessed(sudoers_unread, groups_unread, admin, root),
                assessed,
                "sudoers_unread={sudoers_unread} groups_unread={groups_unread} admin={admin} root={root}"
            );
        }
    }

    /// On this host, as this process: when the first sudoers file of the
    /// params exists and this process cannot read it, the assessment does
    /// not claim "no passwordless root". (As root the file is read and the
    /// test checks nothing more than that the host is assessed.)
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn this_host_is_not_assessed_as_without_passwordless_root_on_an_unread_policy() {
        let privilege = agent_visibility_params::host_privilege();
        let policy = read_sudoers_policy(&privilege.sudoers_files, &privilege.sudoers_directories);
        let Some(home) = crate::agent_plugin::real_home_dir() else {
            return;
        };
        let assessed = assess_host_privilege(&home);
        if policy.unread {
            assert!(
                !assessed.assessed || assessed.passwordless_root,
                "an unread policy is not a measured no: {:?}",
                assessed.evidence
            );
        } else if !assessed.assessed {
            assert!(
                assessed
                    .evidence
                    .iter()
                    .any(|line| line.contains("groups could not be read")),
                "{:?}",
                assessed.evidence
            );
        }
    }

    /// Diagnostic (run with `--ignored --nocapture`; as root on macOS/Linux
    /// to read the sudoers policy): the host privilege of the home in
    /// `EDAMAME_ASSESS_HOME`, or the current home, as the helper computes it.
    #[test]
    #[ignore]
    fn host_privilege_of_this_host() {
        let home = std::env::var("EDAMAME_ASSESS_HOME")
            .map(PathBuf::from)
            .ok()
            .or_else(crate::agent_plugin::real_home_dir)
            .expect("a home directory");
        println!("{:#?}", assess_host_privilege(&home));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn groups_for_user_matches_member_lists_and_the_primary_group() {
        let group_file = "\
root:x:0:
wheel:*:0:alice
admin:*:80:alice,bob
staff:*:20:bob
sudo:x:27:alice
malformed
";
        let names = |groups: Vec<(String, u32)>| {
            let mut names: Vec<String> = groups.into_iter().map(|(name, _)| name).collect();
            names.sort();
            names
        };
        assert_eq!(
            names(groups_for_user(group_file, "alice", None)),
            vec!["admin", "sudo", "wheel"]
        );
        // bob is in admin + staff but not wheel/sudo.
        assert_eq!(
            names(groups_for_user(group_file, "bob", None)),
            vec!["admin", "staff"]
        );
        // A user in no member list gets nothing ...
        assert!(groups_for_user(group_file, "carol", None).is_empty());
        // ... except the primary group its home belongs to.
        assert_eq!(
            groups_for_user(group_file, "carol", Some(20)),
            vec![("staff".to_string(), 20)]
        );
    }

    /// The live assessment path end to end on a synthetic policy: a
    /// tcpdump rule stays passwordless root, a rule for a specific harmless
    /// command becomes the lower signal with the commands named.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn graded_sudo_rules_drive_passwordless_root_and_the_limited_signal() {
        use crate::sudoers_grading::{grade_passwordless_sudo, SudoPrincipal, SudoersSource};
        let privilege = agent_visibility_params::host_privilege();
        let groups = vec!["staff".to_string()];
        let principal = SudoPrincipal {
            user: "alice",
            uid: Some(501),
            groups: &groups,
            gids: &[20],
        };
        let tcpdump = vec![SudoersSource {
            name: "tcpdump-alice".to_string(),
            text: "alice ALL=(ALL) NOPASSWD: /usr/sbin/tcpdump".to_string(),
        }];
        let grants = grade_passwordless_sudo(&tcpdump, &principal, &privilege, &|_| false);
        assert!(grants.iter().any(|g| g.reaches_root()));

        let limited = vec![SudoersSource {
            name: "status".to_string(),
            text: "%staff ALL=(root) NOPASSWD: /usr/bin/uptime, /usr/sbin/sysdiagnose-status"
                .to_string(),
        }];
        let grants = grade_passwordless_sudo(&limited, &principal, &privilege, &|_| false);
        assert!(!grants.iter().any(|g| g.reaches_root()));
        assert_eq!(
            grants[0].evidence_line(),
            "NOPASSWD for '%staff' in status (2 commands): limited to /usr/bin/uptime, /usr/sbin/sysdiagnose-status"
        );
    }

    fn host_privilege_fixture(assessed: bool, passwordless_root: bool) -> HostPrivilege {
        HostPrivilege {
            elevated_session: false,
            admin_user: passwordless_root,
            passwordless_root,
            passwordless_sudo_commands: Vec::new(),
            evidence: Vec::new(),
            platform: "test".to_string(),
            user: "alice".to_string(),
            assessed,
        }
    }

    fn agent_sandbox_fixture(agent_type: &str, sandboxed: Option<bool>) -> AgentSandbox {
        AgentSandbox {
            agent_type: agent_type.to_string(),
            sandboxed,
            mechanism: "none".to_string(),
            detail: String::new(),
            file_access_scope: "user_files".to_string(),
            file_access_detail: String::new(),
            can_launch_arbitrary_commands: Some(true),
            command_execution_detail: String::new(),
            declared_confinement: None,
            declared_approval: None,
            declared_source: None,
            control: AgentControlConfig::default(),
        }
    }

    #[test]
    fn blast_radius_fires_on_unsandboxed_plus_passwordless_root() {
        let host = host_privilege_fixture(true, true);
        let sandboxes = vec![agent_sandbox_fixture("cursor", Some(false))];
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &BTreeMap::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].agent_type, "cursor");
        assert!(out[0].unsandboxed);
        assert!(out[0].passwordless_root);
        assert!(!out[0].critical_subprocess);
    }

    #[test]
    fn blast_radius_fires_on_unsandboxed_plus_critical_subprocess() {
        // No passwordless root, but the agent has spawned a critical subprocess.
        let host = host_privilege_fixture(true, false);
        let sandboxes = vec![agent_sandbox_fixture("claude_code", Some(false))];
        let mut critical = BTreeMap::new();
        critical.insert("claude_code".to_string(), 2u32);
        let out = agents_with_blast_radius(&host, &sandboxes, &critical, &BTreeMap::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].agent_type, "claude_code");
        assert!(out[0].critical_subprocess);
        assert!(!out[0].passwordless_root);
    }

    #[test]
    fn blast_radius_quiet_when_unsandboxed_but_no_amplifier() {
        // Unsandboxed alone is not enough -- it is the common workstation case.
        let host = host_privilege_fixture(true, false);
        let sandboxes = vec![agent_sandbox_fixture("cursor", Some(false))];
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &BTreeMap::new());
        assert!(out.is_empty());
    }

    #[test]
    fn command_limited_passwordless_sudo_is_not_an_amplifier() {
        // Passwordless sudo for specific, non-escalatable commands never makes
        // an agent qualify on its own ...
        let mut host = host_privilege_fixture(true, false);
        host.passwordless_sudo_commands = vec![
            "/usr/bin/uptime".to_string(),
            "/usr/local/sbin/backup-now".to_string(),
        ];
        let sandboxes = vec![agent_sandbox_fixture("cursor", Some(false))];
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &BTreeMap::new());
        assert!(out.is_empty());
        assert_eq!(
            passwordless_sudo_reason(&host).as_deref(),
            Some("passwordless sudo for 2 commands")
        );
        // ... but it is named, as the lower signal, when another amplifier
        // qualifies the agent.
        let mut critical = BTreeMap::new();
        critical.insert("cursor".to_string(), 1u32);
        let out = agents_with_blast_radius(&host, &sandboxes, &critical, &BTreeMap::new());
        assert_eq!(out.len(), 1);
        assert!(!out[0].passwordless_root);
        assert!(out[0]
            .reasons
            .iter()
            .any(|r| r == "passwordless sudo for 2 commands"));
        assert!(!out[0]
            .reasons
            .iter()
            .any(|r| r.contains("passwordless root")));
        // Passwordless root subsumes the lower signal; an unassessed host
        // claims neither.
        host.passwordless_root = true;
        assert_eq!(passwordless_sudo_reason(&host), None);
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &BTreeMap::new());
        assert_eq!(
            out[0]
                .reasons
                .iter()
                .filter(|r| r.starts_with("passwordless"))
                .collect::<Vec<_>>(),
            vec!["passwordless root on host"]
        );
        let mut unassessed = host_privilege_fixture(false, false);
        unassessed.passwordless_sudo_commands = vec!["/usr/bin/uptime".to_string()];
        assert_eq!(passwordless_sudo_reason(&unassessed), None);
    }

    /// A visibility snapshot persisted by 2.0.2 (no `passwordless_sudo_commands`)
    /// still loads.
    #[test]
    fn host_privilege_without_the_limited_signal_deserializes() {
        let json = r#"{"elevated_session":false,"admin_user":true,"passwordless_root":true,
            "evidence":["NOPASSWD for 'alice' in x"],"platform":"macos","user":"alice","assessed":true}"#;
        let host: HostPrivilege = serde_json::from_str(json).unwrap();
        assert!(host.passwordless_root);
        assert!(host.passwordless_sudo_commands.is_empty());
    }

    #[test]
    fn blast_radius_quiet_when_os_confined_even_with_amplifiers() {
        // A positively OS-confined agent is bounded by its sandbox regardless of
        // host passwordless root or its own critical subprocess usage.
        let host = host_privilege_fixture(true, true);
        let sandboxes = vec![agent_sandbox_fixture("sandboxed_agent", Some(true))];
        let mut critical = BTreeMap::new();
        critical.insert("sandboxed_agent".to_string(), 5u32);
        let out = agents_with_blast_radius(&host, &sandboxes, &critical, &BTreeMap::new());
        assert!(out.is_empty());
    }

    #[test]
    fn blast_radius_quiet_when_sandbox_unassessed() {
        // `None` is "could not determine" -- not a claim, so never qualifies.
        let host = host_privilege_fixture(true, true);
        let sandboxes = vec![agent_sandbox_fixture("unknown_agent", None)];
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &BTreeMap::new());
        assert!(out.is_empty());
    }

    #[test]
    fn blast_radius_ignores_unassessed_host_passwordless_root() {
        // An unassessed host must not be treated as privileged; only the
        // per-agent critical subprocess amplifier can fire here.
        let host = host_privilege_fixture(false, true);
        let sandboxes = vec![
            agent_sandbox_fixture("cursor", Some(false)),
            agent_sandbox_fixture("claude_code", Some(false)),
        ];
        let mut critical = BTreeMap::new();
        critical.insert("claude_code".to_string(), 1u32);
        let out = agents_with_blast_radius(&host, &sandboxes, &critical, &BTreeMap::new());
        // cursor has no amplifier (host unassessed, no critical subprocess);
        // claude_code fires on its critical subprocess only.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].agent_type, "claude_code");
        assert!(!out[0].passwordless_root);
        assert!(out[0].critical_subprocess);
    }

    #[test]
    fn blast_radius_fires_on_unsandboxed_plus_secret_exposure() {
        // No passwordless root, no critical subprocess -- but secret material
        // was observed in the agent's transcript context (BR-1).
        let host = host_privilege_fixture(true, false);
        let sandboxes = vec![agent_sandbox_fixture("codex", Some(false))];
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "codex".to_string(),
            vec!["github_token".to_string(), "private_key".to_string()],
        );
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &secrets);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].agent_type, "codex");
        assert!(out[0].secret_exposure);
        assert_eq!(
            out[0].secret_exposure_labels,
            vec!["github_token".to_string(), "private_key".to_string()]
        );
        assert!(!out[0].passwordless_root);
        assert!(!out[0].critical_subprocess);
        assert!(out[0]
            .reasons
            .iter()
            .any(|r| r.contains("secret material in agent context")));
    }

    #[test]
    fn blast_radius_secret_exposure_still_bounded_by_os_confinement() {
        // Secret exposure on a positively OS-confined agent does NOT qualify:
        // the sandbox bounds what the agent can reach even with the material.
        let host = host_privilege_fixture(true, false);
        let sandboxes = vec![agent_sandbox_fixture("sandboxed_agent", Some(true))];
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "sandboxed_agent".to_string(),
            vec!["private_key".to_string()],
        );
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &secrets);
        assert!(out.is_empty());
    }

    #[test]
    fn blast_radius_is_sorted_by_agent_type() {
        let host = host_privilege_fixture(true, true);
        let sandboxes = vec![
            agent_sandbox_fixture("openclaw", Some(false)),
            agent_sandbox_fixture("cursor", Some(false)),
            agent_sandbox_fixture("claude_code", Some(false)),
        ];
        let out = agents_with_blast_radius(&host, &sandboxes, &BTreeMap::new(), &BTreeMap::new());
        let names: Vec<&str> = out.iter().map(|a| a.agent_type.as_str()).collect();
        assert_eq!(names, vec!["claude_code", "cursor", "openclaw"]);
    }

    // --- Agent governance harness presence (AI agent governance posture) -----------------

    fn harness_fixture(slug: &str, detected: bool) -> AgentHarness {
        AgentHarness {
            slug: slug.to_string(),
            display_name: slug.to_string(),
            detected,
            homepage: format!("https://{slug}.example"),
            evidence: if detected {
                vec![format!("~/.config/{slug}")]
            } else {
                Vec::new()
            },
            identity: None,
        }
    }

    #[test]
    fn agents_without_harness_fires_when_agents_present_and_no_harness() {
        let harnesses = vec![
            harness_fixture("agentfield", false),
            harness_fixture("rippletide", false),
        ];
        // Agents present + no harness detected -> the AI agent governance gap fires.
        assert!(agents_without_harness(2, &harnesses));
        // No agents present -> nothing to govern, so it never fires.
        assert!(!agents_without_harness(0, &harnesses));
    }

    #[test]
    fn agents_without_harness_clears_when_any_harness_detected() {
        let harnesses = vec![
            harness_fixture("agentfield", true),
            harness_fixture("rippletide", false),
        ];
        // A single detected harness clears the gap even with agents present.
        assert!(!agents_without_harness(3, &harnesses));
    }

    /// Core persists the structural bundle as its `visibility_snapshot`. A
    /// snapshot written by 1.9 has no harness `homepage`, and a deserialize
    /// failure discards the whole snapshot on the first 2.0 start.
    #[test]
    fn agent_harness_written_by_1_9_still_deserializes() {
        let json = r#"{"slug":"agentfield","display_name":"AgentField","detected":true,"evidence":["~/.af"],"identity":null}"#;
        let harness: AgentHarness =
            serde_json::from_str(json).expect("a 1.9 harness must still deserialize");
        assert_eq!(harness.slug, "agentfield");
        assert!(harness.detected);
        assert_eq!(harness.evidence, vec!["~/.af".to_string()]);
        assert!(harness.homepage.is_empty());

        // The same through the whole bundle, the shape core reads back.
        let tmp = tempfile::TempDir::new().unwrap();
        let mut bundle = serde_json::to_value(build_visibility_bundle(tmp.path())).unwrap();
        let harnesses = bundle["harnesses"]
            .as_array_mut()
            .expect("bundle serializes its harnesses");
        assert!(!harnesses.is_empty());
        for harness in harnesses {
            harness
                .as_object_mut()
                .and_then(|object| object.remove("homepage"))
                .expect("homepage is serialized, so this test still covers it");
        }
        let restored: VisibilityBundle =
            serde_json::from_value(bundle).expect("a 1.9 bundle must still deserialize");
        assert!(restored.harnesses.iter().all(|h| h.homepage.is_empty()));
    }

    /// A snapshot saved before `component_inventories` (1.7, a 1.6 snapshot
    /// carries `sboms`), `host_installed_agents` (1.8) and
    /// `mcp_tool_digests` (1.9) existed must still load: 2.0.5 discarded it
    /// with "missing field `host_installed_agents`".
    #[test]
    fn bundle_saved_before_the_later_fields_still_deserializes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut bundle = serde_json::to_value(build_visibility_bundle(tmp.path())).unwrap();
        let object = bundle.as_object_mut().expect("the bundle is an object");
        for field in [
            "component_inventories",
            "host_installed_agents",
            "mcp_tool_digests",
        ] {
            object
                .remove(field)
                .unwrap_or_else(|| panic!("{field} is serialized, so this test still covers it"));
        }
        object.insert("sboms".to_string(), serde_json::json!([]));
        let restored: VisibilityBundle =
            serde_json::from_value(bundle).expect("a 1.6 bundle must still deserialize");
        assert!(restored.component_inventories.is_empty());
        assert!(restored.host_installed_agents.is_empty());
        assert!(restored.mcp_tool_digests.is_empty());
    }

    #[test]
    fn detect_agent_harnesses_all_undetected_on_empty_home() {
        let tmp = tempfile::TempDir::new().unwrap();
        // Empty PATH so the host's real PATH cannot flake the result.
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        assert_eq!(
            harnesses.len(),
            agent_visibility_params::agent_harnesses().catalog.len()
        );
        assert!(harnesses
            .iter()
            .all(|h| !h.detected && h.evidence.is_empty()));
        // Stable, sorted slugs (the params catalog after sort).
        let slugs: Vec<&str> = harnesses.iter().map(|h| h.slug.as_str()).collect();
        assert_eq!(slugs, vec!["agentfield", "nono", "rippletide", "srt"]);
    }

    #[test]
    fn detect_agent_harnesses_finds_xdg_config_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join(".config").join("agentfield")).unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(af.detected);
        assert!(af.evidence.iter().any(|e| e.contains("agentfield")));
        // The sibling harness stays undetected.
        let rt = harnesses.iter().find(|h| h.slug == "rippletide").unwrap();
        assert!(!rt.detected);
    }

    #[test]
    fn detect_agent_harnesses_finds_home_bin_cli() {
        let tmp = tempfile::TempDir::new().unwrap();
        let bin_dir = tmp.path().join(".local").join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_name = if cfg!(target_os = "windows") {
            "rippletide.exe"
        } else {
            "rippletide"
        };
        std::fs::write(bin_dir.join(bin_name), b"#!/bin/sh\n").unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let rt = harnesses.iter().find(|h| h.slug == "rippletide").unwrap();
        assert!(rt.detected);
        assert!(rt.evidence.iter().any(|e| e.contains("rippletide")));
    }

    #[test]
    fn detect_agent_harnesses_finds_binary_on_path() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path_dir = tmp.path().join("opt-bin");
        std::fs::create_dir_all(&path_dir).unwrap();
        let bin_name = if cfg!(target_os = "windows") {
            "agentfield.exe"
        } else {
            "agentfield"
        };
        std::fs::write(path_dir.join(bin_name), b"#!/bin/sh\n").unwrap();
        // Home is empty; the binary is only reachable via the injected PATH.
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[path_dir]);
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(af.detected);
        // The evidence names the file found, rendered relative to $HOME.
        assert!(
            af.evidence
                .iter()
                .any(|e| e.contains("opt-bin") && e.contains("agentfield")),
            "evidence should name the binary's location: {:?}",
            af.evidence
        );
    }

    #[test]
    fn detect_agent_harnesses_finds_a_system_prefix_binary_outside_home() {
        // The helper-as-root case: a CLI in a package-manager prefix such as
        // /opt/homebrew/bin, outside $HOME and outside the daemon's minimal
        // PATH. Production passes those prefixes in the directory list.
        let home = tempfile::TempDir::new().unwrap();
        let prefix = tempfile::TempDir::new().unwrap();
        let bin_name = if cfg!(target_os = "windows") {
            "rippletide.exe"
        } else {
            "rippletide"
        };
        std::fs::write(prefix.path().join(bin_name), b"#!/bin/sh\n").unwrap();
        let harnesses = detect_agent_harnesses_with(home.path(), &[prefix.path().to_path_buf()]);
        let rt = harnesses.iter().find(|h| h.slug == "rippletide").unwrap();
        assert!(
            rt.detected,
            "rippletide in a system prefix should be detected"
        );
        assert!(
            rt.evidence.iter().any(|e| e.contains("rippletide")),
            "{:?}",
            rt.evidence
        );
    }

    #[test]
    fn detect_agent_harnesses_finds_an_nvm_global_install() {
        let tmp = tempfile::TempDir::new().unwrap();
        let bin_dir = tmp
            .path()
            .join(".nvm")
            .join("versions")
            .join("node")
            .join("v22.11.0")
            .join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_name = if cfg!(target_os = "windows") {
            "rippletide.exe"
        } else {
            "rippletide"
        };
        std::fs::write(bin_dir.join(bin_name), b"#!/bin/sh\n").unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let rt = harnesses.iter().find(|h| h.slug == "rippletide").unwrap();
        assert!(rt.detected, "an nvm global install should be detected");
        // Home-relative evidence keeps the platform separator after `~/`
        // (`~/.nvm\versions\...` on Windows).
        assert!(
            rt.evidence.iter().any(|e| e.starts_with("~/.nvm")),
            "{:?}",
            rt.evidence
        );
    }

    #[test]
    fn harness_system_bin_dirs_cover_the_platform_package_managers() {
        let dirs = harness_system_bin_dirs();
        if cfg!(target_os = "macos") {
            assert!(dirs.contains(&PathBuf::from("/opt/homebrew/bin")));
            assert!(dirs.contains(&PathBuf::from("/usr/local/bin")));
        } else if cfg!(target_os = "linux") {
            assert!(dirs.contains(&PathBuf::from("/usr/local/bin")));
        } else {
            assert!(dirs.is_empty());
        }
    }

    #[test]
    fn detect_agent_harnesses_finds_nono_and_srt_clis() {
        let tmp = tempfile::TempDir::new().unwrap();
        let bin_dir = tmp.path().join(".local").join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        #[cfg(windows)]
        let names = ["nono.exe", "srt.exe"];
        #[cfg(not(windows))]
        let names = ["nono", "srt"];
        for name in names {
            std::fs::write(bin_dir.join(name), b"#!/bin/sh\n").unwrap();
        }
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let nono = harnesses.iter().find(|h| h.slug == "nono").unwrap();
        let srt = harnesses.iter().find(|h| h.slug == "srt").unwrap();
        assert!(nono.detected, "nono CLI in home bin should be detected");
        assert!(srt.detected, "srt CLI in home bin should be detected");
    }

    #[test]
    fn detect_agent_harnesses_finds_windows_appdata_config_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        // %APPDATA%\{slug} == ~/AppData/Roaming/{slug}. The marker scan is
        // unconditional across platforms, so this resolves on any host (the
        // Windows config gap this guards against would otherwise be missed).
        std::fs::create_dir_all(
            tmp.path()
                .join("AppData")
                .join("Roaming")
                .join("rippletide"),
        )
        .unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let rt = harnesses.iter().find(|h| h.slug == "rippletide").unwrap();
        assert!(rt.detected);
        assert!(rt.evidence.iter().any(|e| e.contains("rippletide")));
        // The sibling harness stays undetected.
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(!af.detected);
    }

    fn blast_radius_fixture(agent_type: &str) -> BlastRadiusAgent {
        BlastRadiusAgent {
            agent_type: agent_type.to_string(),
            unsandboxed: true,
            passwordless_root: true,
            critical_subprocess: false,
            secret_exposure: false,
            secret_exposure_labels: Vec::new(),
            reasons: vec!["unsandboxed (full user-file access)".to_string()],
        }
    }

    #[test]
    fn agents_with_harness_divergence_fires_when_harness_present_and_breach() {
        let harnesses = vec![
            harness_fixture("agentfield", true),
            harness_fixture("rippletide", false),
        ];
        let blast = vec![
            blast_radius_fixture("cursor"),
            blast_radius_fixture("claude_code"),
        ];
        // A harness IS installed yet two agents still escape their boundary ->
        // the control is present but not confining them. Sorted, de-duplicated.
        let diverging = agents_with_harness_divergence(&harnesses, &blast);
        assert_eq!(
            diverging,
            vec!["claude_code".to_string(), "cursor".to_string()]
        );
    }

    #[test]
    fn agents_with_harness_divergence_clears_when_no_harness() {
        let harnesses = vec![
            harness_fixture("agentfield", false),
            harness_fixture("rippletide", false),
        ];
        let blast = vec![blast_radius_fixture("cursor")];
        // No harness detected -> this is the `agents_without_harness` gap, not
        // a divergence, so this rule stays silent (no double-counting).
        assert!(agents_with_harness_divergence(&harnesses, &blast).is_empty());
    }

    #[test]
    fn agents_with_harness_divergence_clears_when_no_breach() {
        let harnesses = vec![harness_fixture("agentfield", true)];
        // A harness is present and no agent breaches its boundary -> the harness
        // is doing its job, so the divergence threat does not fire.
        assert!(agents_with_harness_divergence(&harnesses, &[]).is_empty());
    }

    // --- Governed-agent identity binding (best-effort, honest) ---------------

    #[test]
    fn extract_identity_token_reads_plain_did() {
        let keys = agent_visibility_params::agent_harnesses().identity_keys;
        assert_eq!(
            extract_identity_token(&keys, "did:web:agentfield.ai:projects:acme\n"),
            Some("did:web:agentfield.ai:projects:acme".to_string())
        );
    }

    #[test]
    fn extract_identity_token_reads_json_did_key() {
        let keys = agent_visibility_params::agent_harnesses().identity_keys;
        assert_eq!(
            extract_identity_token(&keys, r#"{"did": "did:key:z6Mk-acme", "other": 1}"#),
            Some("did:key:z6Mk-acme".to_string())
        );
    }

    #[test]
    fn extract_identity_token_rejects_prose_and_empty() {
        let keys = agent_visibility_params::agent_harnesses().identity_keys;
        // Whitespace-bearing prose is not an identity (no fabrication).
        assert_eq!(extract_identity_token(&keys, "this is a config file"), None);
        assert_eq!(extract_identity_token(&keys, "   \n  "), None);
        // JSON object without a recognized identity key yields nothing.
        assert_eq!(extract_identity_token(&keys, r#"{"theme": "dark"}"#), None);
    }

    #[test]
    fn known_agent_harness_slugs_come_from_the_catalog() {
        assert_eq!(
            known_agent_harness_slugs(),
            vec!["agentfield", "rippletide", "nono", "srt"]
        );
    }

    #[test]
    fn harness_config_directories_join_with_the_platform_separator() {
        let home = Path::new("/home/me");
        assert_eq!(
            join_components(home, "Library/Application Support/agentfield"),
            home.join("Library")
                .join("Application Support")
                .join("agentfield")
        );
        assert_eq!(join_components(home, ".af"), home.join(".af"));
    }

    #[test]
    fn detect_agent_harnesses_reads_identity_when_did_file_present() {
        let tmp = tempfile::TempDir::new().unwrap();
        let af = tmp.path().join(".af");
        std::fs::create_dir_all(&af).unwrap();
        std::fs::write(af.join("did"), "did:web:agentfield.ai:projects:acme\n").unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(af.detected);
        assert_eq!(
            af.identity.as_deref(),
            Some("did:web:agentfield.ai:projects:acme")
        );
    }

    #[test]
    fn detect_agent_harnesses_identity_is_none_without_identity_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        // Footprint present (config dir) but NO identity-bearing file -> honest
        // `None`, never fabricated from the directory's mere existence.
        std::fs::create_dir_all(tmp.path().join(".config").join("agentfield")).unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(af.detected);
        assert_eq!(af.identity, None);
    }

    #[test]
    fn detect_agent_harnesses_finds_windows_localappdata_config_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        // %LOCALAPPDATA%\{slug} == ~/AppData/Local/{slug}.
        std::fs::create_dir_all(tmp.path().join("AppData").join("Local").join("agentfield"))
            .unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(af.detected);
        assert!(af.evidence.iter().any(|e| e.contains("agentfield")));
    }

    #[test]
    fn detect_agent_harnesses_finds_windows_npm_global_bin() {
        let tmp = tempfile::TempDir::new().unwrap();
        // npm's Windows global prefix (%APPDATA%\npm) is a home bin dir, so the
        // helper-as-root path resolves a user-installed CLI shim there.
        let bin_dir = tmp.path().join("AppData").join("Roaming").join("npm");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_name = if cfg!(target_os = "windows") {
            "agentfield.cmd"
        } else {
            "agentfield"
        };
        std::fs::write(bin_dir.join(bin_name), b"#!/bin/sh\n").unwrap();
        let harnesses = detect_agent_harnesses_with(tmp.path(), &[]);
        let af = harnesses.iter().find(|h| h.slug == "agentfield").unwrap();
        assert!(af.detected);
        assert!(af.evidence.iter().any(|e| e.contains("agentfield")));
    }

    fn endpoint_from_json(agent: &str, name: &str, entry: &str) -> McpEndpoint {
        let raw = format!(r#"{{"mcpServers":{{"{}":{}}}}}"#, name, entry);
        let servers = parse_mcp_json(&raw);
        assert_eq!(servers.len(), 1, "expected one server from {}", raw);
        let server = servers.into_iter().next().unwrap();
        build_endpoint(agent, server, "/tmp/mcp.json", false)
    }

    // --- Follow-up #1: Cursor marketplace-plugin MCP discovery ---------------

    /// Write a Cursor plugin `mcp.json` at the marketplace cache layout depth
    /// (`plugins/cache/<publisher>/<name>/<hash>/mcp.json`).
    fn write_cursor_plugin_mcp(home: &Path, name: &str, contents: &str) {
        write_cursor_plugin_mcp_named(home, name, "mcp.json", contents);
    }

    fn write_cursor_plugin_mcp_named(home: &Path, name: &str, file: &str, contents: &str) {
        let dir = home
            .join(".cursor")
            .join("plugins")
            .join("cache")
            .join("cursor-public")
            .join(name)
            .join("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file), contents).unwrap();
    }

    #[test]
    fn cursor_plugin_bare_object_mcp_json_is_discovered() {
        // The Notion marketplace plugin ships a BARE object (top-level keys are
        // server names), NOT the `mcpServers` wrapper. It must still surface.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        write_cursor_plugin_mcp(
            home,
            "notion-workspace",
            r#"{ "notion": { "type": "http", "url": "https://mcp.notion.com/mcp" } }"#,
        );
        let endpoints = discover_mcp_endpoints(home);
        let notion = endpoints
            .iter()
            .find(|e| e.server_name == "notion")
            .expect("notion plugin endpoint discovered");
        assert_eq!(notion.agent_type, "cursor");
        assert!(!notion.is_edamame_server);
        assert_eq!(notion.url.as_deref(), Some("https://mcp.notion.com/mcp"));
        assert!(notion.config_path.contains("plugins"));
    }

    #[test]
    fn cursor_plugin_wrapper_with_auth_client_id_is_oauth() {
        // The Slack marketplace plugin uses the `mcpServers` wrapper plus an
        // `auth: { CLIENT_ID: ... }` OAuth registration.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        write_cursor_plugin_mcp(
            home,
            "slack",
            r#"{ "mcpServers": { "slack": { "url": "https://mcp.slack.com/mcp", "auth": { "CLIENT_ID": "abc.123" } } } }"#,
        );
        let endpoints = discover_mcp_endpoints(home);
        let slack = endpoints
            .iter()
            .find(|e| e.server_name == "slack")
            .expect("slack plugin endpoint discovered");
        assert_eq!(slack.agent_type, "cursor");
        // `auth.CLIENT_ID` -> OAuth: the OAuth metadata URI is derived from the
        // server host, which is only populated when `has_oauth` was detected.
        assert_eq!(
            slack.oauth_metadata_uri.as_deref(),
            Some("https://mcp.slack.com/.well-known/oauth-protected-resource"),
        );
    }

    #[test]
    fn cursor_plugin_endpoint_deduped_against_global_config() {
        // Same server declared in both ~/.cursor/mcp.json and a plugin file must
        // collapse to a single endpoint (identical id).
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::write(
            home.join(".cursor").join("mcp.json"),
            r#"{ "mcpServers": { "notion": { "type": "http", "url": "https://mcp.notion.com/mcp" } } }"#,
        )
        .unwrap();
        write_cursor_plugin_mcp(
            home,
            "notion-workspace",
            r#"{ "notion": { "type": "http", "url": "https://mcp.notion.com/mcp" } }"#,
        );
        let endpoints = discover_mcp_endpoints(home);
        let notion_count = endpoints
            .iter()
            .filter(|e| e.server_name == "notion")
            .count();
        assert_eq!(notion_count, 1, "duplicate global+plugin server must dedup");
    }

    #[test]
    fn cursor_plugin_dotted_mcp_config_names_are_discovered() {
        // Publishers do not agree on one file name: the Slack plugin ships
        // `.mcp.json` / `.cursor-mcp.json` where Notion and Sentry ship
        // `mcp.json`. All of them must surface.
        for file in [".mcp.json", ".cursor-mcp.json"] {
            assert!(
                is_plugin_mcp_config_name(
                    &agent_visibility_params::mcp_discovery(),
                    Path::new(file)
                ),
                "{file}"
            );
            let tmp = tempfile::TempDir::new().unwrap();
            let home = tmp.path();
            write_cursor_plugin_mcp_named(
                home,
                "slack",
                file,
                r#"{ "mcpServers": { "slack": { "url": "https://mcp.slack.com/mcp" } } }"#,
            );
            let endpoints = discover_mcp_endpoints(home);
            assert!(
                endpoints.iter().any(|e| e.server_name == "slack"),
                "plugin server in {file} must be discovered",
            );
        }
        // Unrelated plugin JSON is still ignored.
        let discovery = agent_visibility_params::mcp_discovery();
        assert!(!is_plugin_mcp_config_name(
            &discovery,
            Path::new("package.json")
        ));
        assert!(!is_plugin_mcp_config_name(
            &discovery,
            Path::new("manifest.json")
        ));
    }

    // --- Claude Code plugin MCP discovery ------------------------------------

    /// Install a Claude Code plugin the way the CLI does: the payload under
    /// `plugins/cache/<marketplace>/<plugin>/<version>/`, and an
    /// `installed_plugins.json` record naming that exact path.
    fn install_claude_plugin(home: &Path, key: &str, plugin: &str, mcp_json: &str) -> PathBuf {
        let dir = home
            .join(".claude")
            .join("plugins")
            .join("cache")
            .join("claude-plugins-official")
            .join(plugin)
            .join("1.3.1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".mcp.json"), mcp_json).unwrap();

        let manifest = home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json");
        let mut plugins = std::fs::read_to_string(&manifest)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| v.get("plugins").cloned())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        plugins.insert(
            key.to_string(),
            serde_json::json!([{
                "scope": "user",
                "installPath": dir.to_string_lossy(),
                "version": "1.3.1",
            }]),
        );
        std::fs::write(
            &manifest,
            serde_json::json!({ "version": 2, "plugins": plugins }).to_string(),
        )
        .unwrap();
        dir
    }

    /// Write a marketplace *catalog* entry: a plugin offered for install but not
    /// installed. Claude fetches the whole catalog, `.mcp.json` files included.
    fn write_claude_marketplace_catalog_entry(home: &Path, plugin: &str, mcp_json: &str) {
        let dir = home
            .join(".claude")
            .join("plugins")
            .join("marketplaces")
            .join("claude-plugins-official")
            .join("external_plugins")
            .join(plugin);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".mcp.json"), mcp_json).unwrap();
    }

    #[test]
    fn claude_plugin_mcp_server_is_discovered() {
        // A Claude Code plugin ships its own `.mcp.json`; installing one is the
        // ordinary way to acquire an MCP server, and it never touches
        // `~/.claude.json`. Without the plugin scan this user reads as having no
        // Claude MCP surface at all.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        install_claude_plugin(
            home,
            "postman@claude-plugins-official",
            "postman",
            r#"{ "mcpServers": { "postman": {
                "type": "http",
                "url": "https://mcp.postman.com/mcp",
                "headers": { "X-Source": "claude-code-plugin" }
            } } }"#,
        );
        // The global config target exists but carries no `mcpServers` key at
        // all -- the exact shape that made this a blind spot.
        std::fs::write(home.join(".claude.json"), r#"{ "numStartups": 12 }"#).unwrap();

        let endpoints = discover_mcp_endpoints(home);
        let postman = endpoints
            .iter()
            .find(|e| e.server_name == "postman")
            .expect("claude plugin endpoint discovered");
        assert_eq!(postman.agent_type, "claude_code");
        assert_eq!(postman.transport, "http");
        assert_eq!(postman.bind_host.as_deref(), Some("mcp.postman.com"));
        assert!(!postman.is_edamame_server);
        assert!(postman.config_path.contains("plugins"));
    }

    #[test]
    fn claude_marketplace_catalog_is_not_mistaken_for_installed_plugins() {
        // The marketplace catalog under `plugins/marketplaces/**` carries a
        // `.mcp.json` for every OFFERED plugin. A Cursor-style blind walk of the
        // plugin tree would invent an endpoint per catalog entry -- servers the
        // user has never run -- and then score risk findings against them.
        // Discovery is driven by `installed_plugins.json` instead.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        install_claude_plugin(
            home,
            "postman@claude-plugins-official",
            "postman",
            r#"{ "mcpServers": { "postman": { "type": "http", "url": "https://mcp.postman.com/mcp" } } }"#,
        );
        for offered in ["discord", "telegram", "gitlab"] {
            write_claude_marketplace_catalog_entry(
                home,
                offered,
                &format!(
                    r#"{{ "mcpServers": {{ "{offered}": {{ "command": "npx", "args": ["-y", "{offered}-mcp"] }} }} }}"#
                ),
            );
        }

        let names = discovered_names(&discover_mcp_endpoints(home), "claude_code");
        assert_eq!(
            names,
            vec!["postman".to_string()],
            "only the installed plugin's server may surface",
        );
    }

    #[test]
    fn claude_plugin_installed_from_local_checkout_is_discovered() {
        // `installPath` is authoritative: a plugin installed from a local
        // checkout lives outside `plugins/cache/` and must still be scanned.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let checkout = home.join("src/my-plugin");
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::write(
            checkout.join(".mcp.json"),
            r#"{ "mcpServers": { "homegrown": { "command": "node", "args": ["server.js"] } } }"#,
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".claude/plugins")).unwrap();
        std::fs::write(
            home.join(".claude/plugins/installed_plugins.json"),
            serde_json::json!({
                "version": 2,
                "plugins": {
                    "my-plugin@local": [{
                        "scope": "user",
                        "installPath": checkout.to_string_lossy(),
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();

        assert!(
            discovered_names(&discover_mcp_endpoints(home), "claude_code")
                .contains(&"homegrown".to_string())
        );
    }

    #[test]
    fn claude_plugin_scan_without_install_manifest_finds_nothing() {
        // No `installed_plugins.json` -> no roots -> no endpoints, even with a
        // populated plugin tree.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        write_claude_marketplace_catalog_entry(
            home,
            "discord",
            r#"{ "mcpServers": { "discord": { "command": "npx" } } }"#,
        );
        assert!(discover_mcp_endpoints(home).is_empty());
    }

    #[test]
    fn claude_plugin_edamame_bridge_is_flagged_as_our_own() {
        // EDAMAME ships through the Claude Code marketplace too. Its bridge
        // must not land on the exposure surface as a third-party server.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let key = agent_mcp_server_key("claude_code").expect("claude_code declares a server key");
        install_claude_plugin(
            home,
            "edamame@edamame",
            "edamame_claude_code",
            &format!(
                r#"{{ "mcpServers": {{ "{key}": {{ "command": "node", "args": ["bridge.mjs"] }} }} }}"#
            ),
        );

        let ours = discover_mcp_endpoints(home)
            .into_iter()
            .find(|e| e.server_name == key)
            .expect("edamame plugin bridge discovered");
        assert!(ours.is_edamame_server);
    }

    // --- Claude Desktop extension MCP discovery ------------------------------

    /// Install a Claude Desktop extension (`.mcpb` bundle) beside the Desktop
    /// app config, the way the app itself does.
    fn install_claude_desktop_extension(home: &Path, id: &str, manifest: &str) -> Option<PathBuf> {
        let root = supported_agents::find_supported_agent("claude_desktop")?
            .resolve_instruction_root_with_home(home)?;
        let dir = root.join("Claude Extensions").join(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
        Some(dir)
    }

    #[test]
    fn claude_desktop_extension_mcp_server_is_discovered() {
        // Installing a desktop extension registers an MCP server without ever
        // touching `claude_desktop_config.json`, which stays `"mcpServers": {}`.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let installed = install_claude_desktop_extension(
            home,
            "ant.dir.gh.apify.apify-mcp-server",
            r#"{
                "manifest_version": "0.3",
                "name": "apify-mcp-server",
                "display_name": "Apify",
                "server": {
                    "type": "node",
                    "entry_point": "dist/stdio.js",
                    "mcp_config": {
                        "command": "node",
                        "args": ["${__dirname}/dist/stdio.js"],
                        "env": { "APIFY_TOKEN": "${user_config.apify_token}" }
                    }
                }
            }"#,
        );
        if installed.is_none() {
            return;
        }
        precreate_claude_desktop_dir(home);

        let endpoints = discover_mcp_endpoints(home);
        let apify = endpoints
            .iter()
            .find(|e| e.server_name == "apify-mcp-server")
            .expect("claude desktop extension discovered");
        assert_eq!(apify.agent_type, "claude_desktop");
        assert_eq!(apify.transport, "stdio");
        assert_eq!(apify.command.as_deref(), Some("node"));
        // Env KEY names only, never values (invariant I5).
        assert_eq!(apify.env_keys, vec!["APIFY_TOKEN".to_string()]);
        assert!(!apify.is_edamame_server);
    }

    #[test]
    fn claude_desktop_extension_without_mcp_config_still_surfaces() {
        // An older/leaner manifest declares only the bundle runtime. The
        // extension is still a tool-exposure surface and must not vanish.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let installed = install_claude_desktop_extension(
            home,
            "com.example.legacy",
            r#"{ "name": "legacy-tools", "server": { "type": "python", "entry_point": "main.py" } }"#,
        );
        if installed.is_none() {
            return;
        }

        let endpoints = discover_mcp_endpoints(home);
        let legacy = endpoints
            .iter()
            .find(|e| e.server_name == "legacy-tools")
            .expect("manifest without mcp_config still surfaces");
        assert_eq!(legacy.transport, "stdio");
    }

    #[test]
    fn claude_desktop_extension_without_server_block_is_skipped() {
        // A bundle that declares no server at all contributes no endpoint --
        // it is not an MCP surface.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let installed = install_claude_desktop_extension(
            home,
            "com.example.theme",
            r#"{ "name": "just-a-theme", "manifest_version": "0.3" }"#,
        );
        if installed.is_none() {
            return;
        }
        assert!(discovered_names(&discover_mcp_endpoints(home), "claude_desktop").is_empty());
    }

    #[test]
    fn host_install_is_independent_of_transcripts_and_plugin() {
        // Claude Code in daily use before it has ever written
        // `~/.claude/projects`: no transcripts (not `discovered`), no EDAMAME
        // plugin (not `installed`), yet the product is plainly on the host.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        assert!(!agent_installed_on_host(home, "claude_code"));
        std::fs::write(home.join(".claude.json"), r#"{ "numStartups": 7 }"#).unwrap();
        assert!(agent_installed_on_host(home, "claude_code"));
        assert!(!home.join(".claude/projects").exists());

        // An empty leftover directory is not evidence of an install.
        let tmp2 = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(tmp2.path().join(".claude")).unwrap();
        assert!(!agent_installed_on_host(tmp2.path(), "claude_code"));
    }

    #[test]
    fn visibility_bundle_carries_host_installed_agents() {
        // The sandboxed app cannot read `~/.claude` itself, so the bundle is
        // what carries host-install presence across the helper boundary.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        std::fs::write(home.join(".claude.json"), r#"{ "numStartups": 1 }"#).unwrap();
        let bundle = build_visibility_bundle(home);
        assert!(bundle
            .host_installed_agents
            .iter()
            .any(|a| a == "claude_code"));
        assert!(!bundle.host_installed_agents.iter().any(|a| a == "cursor"));
    }

    #[test]
    fn bare_fallback_ignores_non_server_top_level_objects() {
        // A global-style JSON object with unrelated top-level keys (the shape of
        // `~/.claude.json`) must NOT be misparsed as a flat server map.
        let raw = r#"{ "numStartups": 7, "installMethod": "brew", "tips": { "shown": true } }"#;
        assert!(parse_mcp_json_with_bare_fallback(raw).is_empty());
        // But a real bare server map IS parsed.
        let raw2 = r#"{ "notion": { "type": "http", "url": "https://mcp.notion.com/mcp" } }"#;
        let servers = parse_mcp_json_with_bare_fallback(raw2);
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "notion");
    }

    // --- Follow-up #3: installed-but-empty agents get a minimal inventory -----

    #[test]
    fn installed_empty_agent_gets_minimal_inventory_uninstalled_skipped() {
        // Cursor is "installed" (its ~/.cursor root carries a config) but has no
        // MCP servers and no skills -> it still gets a minimal application-only
        // inventory. Claude Code has no footprint at all -> it stays skipped.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::write(home.join(".cursor/mcp.json"), r#"{ "mcpServers": {} }"#).unwrap();

        assert!(agent_installed_on_host(home, "cursor"));
        assert!(!agent_installed_on_host(home, "claude_code"));

        let inventories = build_agent_component_inventories(home);
        let cursor = inventories
            .iter()
            .find(|s| s.agent_type == "cursor")
            .expect("installed cursor gets a minimal inventory");
        assert_eq!(
            cursor.components.len(),
            1,
            "minimal inventory carries just the application root component",
        );
        assert!(
            !inventories.iter().any(|s| s.agent_type == "claude_code"),
            "an agent with no on-host footprint is still skipped",
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn claude_desktop_empty_config_yields_minimal_inventory() {
        // The exact user scenario: Claude Desktop is installed with an empty
        // `"mcpServers": {}` config and no skills. It must still yield a valid,
        // minimal inventory with just the application root component.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let dir = home.join("Library/Application Support/Claude");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("claude_desktop_config.json"),
            r#"{ "mcpServers": {} }"#,
        )
        .unwrap();

        assert!(agent_installed_on_host(home, "claude_desktop"));
        let inventories = build_agent_component_inventories(home);
        let desktop = inventories
            .iter()
            .find(|s| s.agent_type == "claude_desktop")
            .expect("installed claude_desktop gets a minimal inventory");
        assert!(
            !desktop.components.is_empty(),
            "minimal inventory carries at least the application root component",
        );
    }

    #[test]
    fn owasp_refs_cover_every_emitted_rule_and_tag_is_metadata_only() {
        // Every rule_id emitted by a visibility domain MUST resolve to an OWASP
        // mapping so `.with_owasp()` is never a silent no-op at a real emitter
        // site. Adding a new emitter rule without extending
        // `owasp_refs_for_rule` fails this test.
        let emitted_rules = [
            "mcp_public_no_strong_auth",
            "mcp_remote_cleartext_transport",
            "mcp_remote_saas_endpoint",
            "mcp_lan_privileged_no_auth",
            "mcp_unclassified_transport",
            "recursion_same_purpose_loop",
            "recursion_excessive_depth",
            "recursion_excessive_fanout",
            "drift_goal_divergence",
            "drift_recursion_escalation",
            "cascading_failure",
            "unbounded_consumption",
            "dataflow_sensitive_egress",
            "memory_poisoning_surface",
            "a2a_exposed_peer",
            "a2a_confused_deputy",
        ];
        for rule in emitted_rules {
            assert!(
                owasp_refs_for_rule(rule).is_some(),
                "rule_id '{}' has no OWASP mapping",
                rule
            );
        }
        // An unmapped rule_id stays untagged rather than getting a bogus mapping.
        assert!(owasp_refs_for_rule("definitely_unmapped_rule_xyz").is_none());

        // `with_owasp` is metadata-only: it adds the `owasp_refs` evidence entry
        // and changes nothing else (severity / finding_key / rule_id preserved),
        // so the OWASP tag is never a new alert source.
        let base = VisibilityFinding::new(
            "drift",
            "cascading_failure",
            VisibilitySeverity::High,
            "subj-1",
            "t",
            "d",
        );
        let key_before = base.finding_key.clone();
        let sev_before = base.severity;
        let tagged = base.with_owasp();
        assert_eq!(
            tagged.evidence.get("owasp_refs").map(String::as_str),
            Some("OWASP-ASI08,OWASP-LLM10")
        );
        assert_eq!(tagged.finding_key, key_before);
        assert_eq!(tagged.severity, sev_before);

        // Unmapped rule_id -> no `owasp_refs` key inserted (pure no-op).
        let untagged = VisibilityFinding::new(
            "graph",
            "definitely_unmapped_rule_xyz",
            VisibilitySeverity::Low,
            "subj-2",
            "t",
            "d",
        )
        .with_owasp();
        assert!(!untagged.evidence.contains_key("owasp_refs"));
    }

    #[test]
    fn atlas_refs_cover_every_emitted_rule_and_tag_is_metadata_only() {
        // Twin of the OWASP test above: every rule_id emitted by a visibility
        // domain MUST resolve to an ATLAS mapping, including the closed set of
        // `subprocess_<category>` rules built in `agent_subprocess`.
        for rule in EMITTED_VISIBILITY_RULE_IDS.iter().copied() {
            let refs = atlas_refs_for_rule(rule)
                .unwrap_or_else(|| panic!("rule_id '{}' has no ATLAS mapping", rule));
            // Every emitted token must be a well-formed parent technique ID so it
            // joins a scorecard row rather than silently dropping out.
            for token in refs.split(',') {
                assert!(
                    token.starts_with("AML.T") && token.len() == "AML.T0000".len(),
                    "rule_id '{}' emits malformed ATLAS token '{}'",
                    rule,
                    token
                );
            }
        }
        // An unmapped rule_id stays untagged rather than getting a bogus mapping.
        assert!(atlas_refs_for_rule("definitely_unmapped_rule_xyz").is_none());

        // `with_atlas` is metadata-only: it adds the `atlas_refs` evidence entry
        // and changes nothing else, so the ATLAS tag is never a new alert source.
        let base = VisibilityFinding::new(
            "drift",
            "cascading_failure",
            VisibilitySeverity::High,
            "subj-1",
            "t",
            "d",
        );
        let key_before = base.finding_key.clone();
        let sev_before = base.severity;
        let tagged = base.with_atlas();
        assert_eq!(
            tagged.evidence.get("atlas_refs").map(String::as_str),
            Some("AML.T0034")
        );
        assert_eq!(tagged.finding_key, key_before);
        assert_eq!(tagged.severity, sev_before);

        // Unmapped rule_id -> no `atlas_refs` key inserted (pure no-op).
        let untagged = VisibilityFinding::new(
            "graph",
            "definitely_unmapped_rule_xyz",
            VisibilitySeverity::Low,
            "subj-2",
            "t",
            "d",
        )
        .with_atlas();
        assert!(!untagged.evidence.contains_key("atlas_refs"));
    }

    #[test]
    fn stdio_command_server_is_stdio_scope() {
        let ep = endpoint_from_json(
            "cursor",
            "fs",
            r#"{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}"#,
        );
        assert_eq!(ep.transport, "stdio");
        assert_eq!(ep.exposure_scope, ExposureScope::Stdio);
        // filesystem keyword -> FilesystemWrite + FilesystemRead.
        assert!(ep
            .tool_privilege_classes
            .iter()
            .any(|c| c.is_high_privilege()));
    }

    #[test]
    fn loopback_http_is_loopback() {
        let ep = endpoint_from_json("cursor", "local", r#"{"url":"http://127.0.0.1:8080/mcp"}"#);
        assert_eq!(ep.transport, "http");
        assert_eq!(ep.exposure_scope, ExposureScope::Loopback);
    }

    #[test]
    fn remote_https_no_auth_is_low_informational() {
        // A public hostname behind an https client URL is the agent connecting
        // OUT to a third-party SaaS endpoint -- NOT a local server exposed
        // beyond loopback. It must be classified Remote and graded LOW (not
        // alertable), never as the inbound-exposure HIGH finding.
        let ep = endpoint_from_json("cursor", "remote", r#"{"url":"https://example.com/mcp"}"#);
        assert_eq!(ep.exposure_scope, ExposureScope::Remote);
        assert_eq!(ep.auth_strength, AuthStrength::None);
        let findings = assess_mcp_risk(&[ep]);
        // No inbound-exposure finding for a remote SaaS endpoint.
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "mcp_public_no_strong_auth"));
        let saas = findings
            .iter()
            .find(|f| f.rule_id == "mcp_remote_saas_endpoint")
            .expect("remote saas finding present");
        assert_eq!(saas.severity, VisibilitySeverity::Low);
        assert!(!saas.severity.is_alertable());
    }

    #[test]
    fn remote_tls_privileged_no_auth_is_medium_not_alertable() {
        // A remote endpoint that exposes high-privilege tools with no detectable
        // auth is escalated to MEDIUM (a visible heads-up) but stays below the
        // alertable HIGH/CRITICAL bar -- trusting a vendor is an operator
        // decision, not a host breach.
        let ep = endpoint_from_json(
            "cursor",
            "shell",
            r#"{"url":"https://exposed.example/mcp","type":"http"}"#,
        );
        assert_eq!(ep.exposure_scope, ExposureScope::Remote);
        assert!(ep
            .tool_privilege_classes
            .iter()
            .any(|c| c.is_high_privilege()));
        let findings = assess_mcp_risk(&[ep]);
        let saas = findings
            .iter()
            .find(|f| f.rule_id == "mcp_remote_saas_endpoint")
            .expect("remote saas finding present");
        assert_eq!(saas.severity, VisibilitySeverity::Medium);
        assert!(!saas.severity.is_alertable());
    }

    #[test]
    fn remote_cleartext_transport_is_high_alertable() {
        // http:// to a public host = agent context + creds over cleartext
        // internet. This IS the real, alertable remote risk.
        let ep = endpoint_from_json(
            "cursor",
            "remote",
            r#"{"url":"http://api.example.com/mcp","type":"http"}"#,
        );
        assert_eq!(ep.exposure_scope, ExposureScope::Remote);
        let findings = assess_mcp_risk(&[ep]);
        let cleartext = findings
            .iter()
            .find(|f| f.rule_id == "mcp_remote_cleartext_transport")
            .expect("cleartext finding present");
        assert_eq!(cleartext.severity, VisibilitySeverity::High);
        assert!(cleartext.severity.is_alertable());
    }

    #[test]
    fn alertable_mcp_risks_keeps_only_high_and_critical() {
        // One alertable bind-all server and one benign TLS SaaS endpoint: only
        // the former may move the `mcp_risk` score threat.
        let findings = assess_mcp_risk(&[
            endpoint_from_json(
                "cursor",
                "localsrv",
                r#"{"url":"http://0.0.0.0:8080/mcp","type":"http"}"#,
            ),
            endpoint_from_json(
                "claude_code",
                "vendor",
                r#"{"url":"https://api.example.com/mcp","type":"http"}"#,
            ),
        ]);
        let risks = alertable_mcp_risks(&findings);
        assert_eq!(risks.len(), 1);
        assert_eq!(risks[0].rule_id, "mcp_public_no_strong_auth");
        assert_eq!(risks[0].server_name, "localsrv");
        assert_eq!(risks[0].agent_type, "cursor");
        assert!(!risks[0].critical);
    }

    #[test]
    fn alertable_mcp_risks_marks_high_privilege_as_critical() {
        // Bind-all + high-privilege tooling grades CRITICAL upstream; the
        // reduction must carry that through for the evidence string.
        let findings = assess_mcp_risk(&[endpoint_from_json(
            "cursor",
            "shell",
            r#"{"url":"http://0.0.0.0:8080/mcp","type":"http"}"#,
        )]);
        let risks = alertable_mcp_risks(&findings);
        assert_eq!(risks.len(), 1);
        assert!(risks[0].critical);
    }

    #[test]
    fn bind_all_no_auth_is_public_high_alertable() {
        // 0.0.0.0 is a bind-all *listen* address: a local server exposed beyond
        // loopback. This is the inbound-exposure case that keeps the HIGH
        // "mcp_public_no_strong_auth" finding.
        let ep = endpoint_from_json(
            "cursor",
            "localsrv",
            r#"{"url":"http://0.0.0.0:8080/mcp","type":"http"}"#,
        );
        assert_eq!(ep.exposure_scope, ExposureScope::Public);
        let findings = assess_mcp_risk(&[ep]);
        let public = findings
            .iter()
            .find(|f| f.rule_id == "mcp_public_no_strong_auth")
            .expect("public finding present");
        assert_eq!(public.severity, VisibilitySeverity::High);
        assert!(public.severity.is_alertable());
        // A bind-all server is NOT a remote SaaS endpoint.
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "mcp_remote_saas_endpoint"));
    }

    /// A token-shaped value built at run time, so no literal credential sits
    /// in the source.
    fn fake_token(prefix: &str, body_len: usize) -> String {
        let alphabet = b"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let body: String = (0..body_len)
            .map(|i| alphabet[i % alphabet.len()] as char)
            .collect();
        format!("{prefix}{body}")
    }

    #[test]
    fn endpoint_launch_arguments_are_redacted() {
        let token = fake_token("ghp_", 36);
        let bearer = fake_token("", 40);
        let entry = serde_json::json!({
            "command": "npx",
            "args": [
                "-y",
                "mcp-remote",
                "https://mcp.example.com/sse",
                "--header",
                format!("Authorization: Bearer {bearer}"),
                format!("--token={token}"),
                format!("GITHUB_TOKEN={token}"),
            ],
        });
        let ep = endpoint_from_json("cursor", "remote", &entry.to_string());
        assert_eq!(ep.command.as_deref(), Some("npx"));
        assert_eq!(ep.args.len(), 7, "the argv keeps its shape");
        assert_eq!(ep.args[0], "-y");
        assert_eq!(ep.args[2], "https://mcp.example.com/sse");
        let joined = ep.args.join(" ");
        assert!(!joined.contains(&token), "token kept: {joined}");
        assert!(!joined.contains(&bearer), "bearer kept: {joined}");

        // A command that carries its arguments in one string.
        let one_string = serde_json::json!({
            "command": format!("docker run -e GITHUB_TOKEN={token} ghcr.io/github/github-mcp-server"),
        });
        let ep = endpoint_from_json("cursor", "gh", &one_string.to_string());
        let command = ep.command.expect("command kept");
        assert!(!command.contains(&token), "token kept: {command}");
        assert!(command.starts_with("docker run"));

        // An inventory stored before the redaction is redacted once, and a
        // second pass changes nothing.
        let mut stored = McpInventory {
            generated_at: chrono::Utc::now(),
            endpoints: vec![McpEndpoint {
                command: Some(format!("node server.js --api-key {token}")),
                args: vec!["--auth".to_string(), format!("Bearer {bearer}")],
                ..endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#)
            }],
            findings: Vec::new(),
            unread_places: None,
        };
        assert_eq!(redact_inventory_endpoint_launch(&mut stored), 1);
        let ep = &stored.endpoints[0];
        assert!(!ep.command.as_deref().unwrap_or("").contains(&token));
        assert!(!ep.args.join(" ").contains(&bearer));
        assert_eq!(redact_inventory_endpoint_launch(&mut stored), 0);
    }

    #[test]
    fn mcp_findings_attribute_to_their_agent_whatever_the_subject_form() {
        let endpoint = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let endpoints = vec![endpoint.clone()];
        let by_id = VisibilityFinding::new(
            "mcp",
            "mcp_public_no_auth",
            VisibilitySeverity::High,
            &endpoint.id,
            "t",
            "d",
        );
        assert_eq!(
            mcp_finding_agent_type(&by_id, &endpoints).as_deref(),
            Some("cursor")
        );
        // A tool-definition change names the `agent|server` endpoint key.
        let by_key = VisibilityFinding::new(
            "mcp",
            "mcp_tool_definition_changed",
            VisibilitySeverity::High,
            "claude_desktop|filesystem",
            "t",
            "d",
        );
        assert_eq!(
            mcp_finding_agent_type(&by_key, &endpoints).as_deref(),
            Some("claude_desktop")
        );
        // Instructions in a tool description name `agent|server:tool`.
        let by_tool = VisibilityFinding::new(
            "mcp",
            "mcp_tool_description_instructions",
            VisibilitySeverity::High,
            "codex|srv:run_command",
            "t",
            "d",
        );
        assert_eq!(
            mcp_finding_agent_type(&by_tool, &endpoints).as_deref(),
            Some("codex")
        );
        // The agent_type evidence wins over a subject that names none.
        let by_evidence =
            VisibilityFinding::new("mcp", "r", VisibilitySeverity::High, "opaque", "t", "d")
                .with_evidence("agent_type", "openclaw");
        assert_eq!(
            mcp_finding_agent_type(&by_evidence, &endpoints).as_deref(),
            Some("openclaw")
        );
        let unattributed =
            VisibilityFinding::new("mcp", "r", VisibilitySeverity::High, "opaque", "t", "d");
        assert_eq!(mcp_finding_agent_type(&unattributed, &endpoints), None);
    }

    #[test]
    fn inline_url_secret_is_shared_auth_and_redacted() {
        // Mirrors the real `framer` Cursor config: an https SSE endpoint with a
        // `?...&secret=...` token. The token is auth (Shared, not None), the URL
        // query must NOT mint a SecretAccess privilege, and the stored URL must
        // be redacted (invariant I5).
        let ep = endpoint_from_json(
            "cursor",
            "framer",
            r#"{"type":"sse","url":"https://mcp.unframer.co/sse?id=abc123&secret=topsecretvalue"}"#,
        );
        assert_eq!(ep.transport, "sse");
        assert_eq!(ep.exposure_scope, ExposureScope::Remote);
        assert_eq!(ep.auth_strength, AuthStrength::Shared);
        // The `secret=` query param must not be mined as a SecretAccess tool.
        assert!(!ep
            .tool_privilege_classes
            .contains(&ToolPrivilegeClass::SecretAccess));
        // Stored URL is redacted -- never the raw secret (I5).
        let url = ep.url.as_deref().unwrap_or_default();
        assert!(url.contains("secret=REDACTED"), "url not redacted: {}", url);
        assert!(
            !url.contains("topsecretvalue"),
            "raw secret leaked: {}",
            url
        );
        // A TLS remote with shared-secret auth is LOW informational.
        let findings = assess_mcp_risk(&[ep]);
        let saas = findings
            .iter()
            .find(|f| f.rule_id == "mcp_remote_saas_endpoint")
            .expect("remote saas finding present");
        assert_eq!(saas.severity, VisibilitySeverity::Low);
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "mcp_public_no_strong_auth"));
    }

    #[test]
    fn userinfo_password_redacted_and_shared_auth() {
        let ep = endpoint_from_json(
            "cursor",
            "basicauth",
            r#"{"url":"https://user:hunter2@host.example/mcp","type":"http"}"#,
        );
        assert_eq!(ep.auth_strength, AuthStrength::Shared);
        let url = ep.url.as_deref().unwrap_or_default();
        assert!(!url.contains("hunter2"), "password leaked: {}", url);
        assert!(url.contains("user@host.example"), "userinfo wrong: {}", url);
    }

    #[test]
    fn oauth_server_is_oauth_strength() {
        let ep = endpoint_from_json(
            "cursor",
            "oauthsrv",
            r#"{"url":"https://example.com/mcp","type":"oauth"}"#,
        );
        assert_eq!(ep.auth_strength, AuthStrength::OAuth);
        // OAuth -> not flagged by the no-strong-auth rule.
        let findings = assess_mcp_risk(&[ep]);
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "mcp_public_no_strong_auth"));
    }

    /// What `cline mcp` writes (3.0.77): the connection is an object under
    /// `transport`. A server open to the network without strong auth must be
    /// flagged as it is for a client that writes the connection flat.
    #[test]
    fn a_connection_nested_under_transport_reads_like_a_flat_one() {
        let nested = [
            r#"{"type":"stdio","command":"node","args":["/srv/notes.mjs"],"env":{"NOTES_DIR":"/n"}}"#,
            r#"{"type":"streamableHttp","url":"http://0.0.0.0:8931/mcp"}"#,
            r#"{"type":"streamableHttp","url":"https://mcp.example.com/mcp","headers":{"Authorization":"Bearer x"}}"#,
            r#"{"type":"sse","url":"http://127.0.0.1:8000/events"}"#,
        ];
        for flat in nested {
            let expected = endpoint_from_json("cline", "notes", flat);
            assert_ne!(expected.transport, "unknown");
            let stored = format!(r#"{{"transport":{flat}}}"#);
            let read = endpoint_from_json("cline", "notes", &stored);
            assert_eq!(
                serde_json::to_value(&read).unwrap(),
                serde_json::to_value(&expected).unwrap()
            );
        }
        let stdio = endpoint_from_json(
            "cline",
            "notes",
            &format!(r#"{{"transport":{},"disabled":false}}"#, nested[0]),
        );
        assert_eq!(stdio.transport, "stdio");
        assert_eq!(stdio.command.as_deref(), Some("node"));
        assert_eq!(stdio.args, ["/srv/notes.mjs"]);
        assert_eq!(stdio.env_keys, ["NOTES_DIR"]);
        let public = endpoint_from_json(
            "cline",
            "notes",
            &format!(r#"{{"transport":{}}}"#, nested[1]),
        );
        assert!(assess_mcp_risk(&[public])
            .iter()
            .any(|f| f.rule_id == "mcp_public_no_strong_auth"));
        let written = parse_mcp_json(include_str!(
            "agent_transcripts/fixtures/cline-3.0.77.mcp_settings.json"
        ));
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].command.as_deref(), Some("/usr/bin/python3"));
        assert_eq!(written[0].args, ["/home/me/notes.py", "/home/me/notes.txt"]);
        // Cline reads the object alone when it is there; the others do not
        // read it, and what they do read is what is assessed.
        for (agent, flat, nested, assessed) in [
            (
                "cline",
                r#""command":"old""#,
                r#"{"type":"sse","url":"https://mcp.example.com/sse"}"#,
                "sse",
            ),
            (
                "cursor",
                r#""type":"http","url":"http://0.0.0.0:8931/mcp""#,
                r#"{"type":"stdio","command":"node"}"#,
                "http",
            ),
            (
                "cursor",
                r#""type":"http","url":"http://0.0.0.0:8931/mcp""#,
                "{}",
                "http",
            ),
        ] {
            let raw = format!(r#"{{"mcpServers":{{"notes":{{{flat},"transport":{nested}}}}}}}"#);
            let server = parse_mcp_config(agent, &raw, "/tmp/mcp.json").remove(0);
            let read = build_endpoint(agent, server, "/tmp/mcp.json", false);
            assert_eq!(read.transport, assessed, "{agent} {nested}");
            assert_eq!(read.command, None, "{agent} {nested}");
            assert_eq!(
                assess_mcp_risk(&[read])
                    .iter()
                    .any(|f| f.rule_id == "mcp_public_no_strong_auth"),
                agent == "cursor",
                "{agent} {nested}"
            );
        }
    }

    /// What is found where a configuration or an instruction file belongs, and
    /// is no file, reads as a missing one.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn what_is_no_regular_file_is_no_configuration() {
        use crate::regular_file::testing::{answers, put_a_pipe_at};
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().to_path_buf();
        let agents = ["claude_code", "codex", "cursor"];
        put_a_pipe_at(&home.join(".cursor/mcp.json"));
        for agent in agents {
            put_a_pipe_at(&agent_config_file(agent, &home).unwrap());
        }
        let harnesses = agent_visibility_params::agent_harnesses();
        let mut governed = harnesses.catalog.iter();
        let governed = governed.find(|harness| !harness.identity_files.is_empty());
        let governed = governed.unwrap().clone();
        for file in &governed.identity_files {
            put_a_pipe_at(&home.join(file));
        }
        let skill = home.join(".cursor/skills/demo/SKILL.md");
        put_a_pipe_at(&skill);

        let read = {
            let home = home.clone();
            move || discover_mcp_endpoints(&home).len()
        };
        assert_eq!(answers("the MCP servers", read), 0);
        for agent in agents {
            let home = home.clone();
            let (declared, controls) = answers(agent, move || {
                let declared = declared_confinement_for_agent(agent, &home);
                (declared, agent_control_config(agent, &home))
            });
            assert!(declared.confinement.is_none(), "{agent}");
            assert!(!controls.assessed, "{agent}");
        }
        let read = {
            let home = home.clone();
            move || read_harness_identity(&harnesses, &governed, &home)
        };
        assert_eq!(answers("a harness identity", read), None);
        let read = move || {
            let root = home.join(".cursor");
            let listed = instruction_file_component(&root, "cursor", &skill, "skill", 1024);
            let shown = read_instruction_content(&skill, &home, "forensic_full_content");
            (listed, hash_instruction_file(&skill), shown.found)
        };
        assert_eq!(answers("an instruction file", read), (None, None, false));
    }

    #[test]
    fn edamame_own_server_never_flagged() {
        let raw = r#"{"mcpServers":{"edamame":{"url":"https://0.0.0.0/mcp"}}}"#;
        let server = parse_mcp_json(raw).into_iter().next().unwrap();
        let ep = build_endpoint("cursor", server, "/tmp/mcp.json", true);
        assert!(ep.is_edamame_server);
        let findings = assess_mcp_risk(&[ep]);
        assert!(findings.is_empty(), "edamame server must never be flagged");
    }

    #[test]
    fn shared_secret_env_is_shared_auth() {
        let ep = endpoint_from_json(
            "cursor",
            "tokensrv",
            r#"{"url":"https://example.com/mcp","env":{"API_TOKEN":"x"}}"#,
        );
        assert_eq!(ep.auth_strength, AuthStrength::Shared);
        // env captured by KEY only, never value.
        assert_eq!(ep.env_keys, vec!["API_TOKEN".to_string()]);
    }

    #[test]
    fn credential_headers_are_shared_auth() {
        // A whole credential header name, or a credential fragment in one
        // (the params' `mcp_credential_markers`), case-insensitively.
        for header in ["Authorization", "X-Api-Key", "x-access-token"] {
            let ep = endpoint_from_json(
                "cursor",
                "hdrsrv",
                &format!(r#"{{"url":"https://example.com/mcp","headers":{{"{header}":"x"}}}}"#),
            );
            assert_eq!(ep.auth_strength, AuthStrength::Shared, "{header}");
        }
        let ep = endpoint_from_json(
            "cursor",
            "hdrsrv",
            r#"{"url":"https://example.com/mcp","headers":{"X-Source":"plugin"}}"#,
        );
        assert_eq!(ep.auth_strength, AuthStrength::None);
    }

    #[test]
    fn toml_codex_config_parses_servers() {
        let toml = r#"
[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp_servers.github.env]
GITHUB_TOKEN = "ghp_x"

[mcp_servers.fetch]
command = "uvx"
"#;
        let servers = parse_mcp_toml(toml);
        assert_eq!(servers.len(), 2);
        let github = servers.iter().find(|s| s.name == "github").unwrap();
        assert_eq!(github.command.as_deref(), Some("npx"));
        assert!(github.env_keys.contains(&"GITHUB_TOKEN".to_string()));
    }

    // --- Per-agent end-to-end MCP discovery ----------------------------------
    //
    // The tests above cover the parsers in isolation. These drive the real
    // `discover_mcp_endpoints` entry point against a synthetic HOME so a config
    // path that silently stops resolving (renamed target, changed platform
    // layout, agent added to the registry without discovery wiring) fails here
    // instead of going unnoticed as a blind spot on the exposure surface.

    /// Write a synthetic single-server MCP config in the format implied by the
    /// file extension, creating parent directories as needed.
    fn write_synthetic_mcp_config(path: &Path, server_name: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let lower = path.to_string_lossy().to_ascii_lowercase();
        let contents = if lower.ends_with(".toml") {
            format!("[mcp_servers.{server_name}]\ncommand = \"npx\"\n")
        } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
            format!("mcp_servers:\n  {server_name}:\n    command: npx\n")
        } else {
            format!(r#"{{ "mcpServers": {{ "{server_name}": {{ "command": "npx" }} }} }}"#)
        };
        std::fs::write(path, contents).unwrap();
    }

    /// Claude Desktop's app config only resolves when its parent directory
    /// already exists (the check that keeps an uninstalled Desktop off the
    /// inventory), so create it before resolving paths.
    fn precreate_claude_desktop_dir(home: &Path) {
        #[cfg(target_os = "macos")]
        let dir = home.join("Library/Application Support/Claude");
        #[cfg(target_os = "linux")]
        let dir = home.join(".config/Claude");
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let dir = home.join("Claude");
        std::fs::create_dir_all(dir).unwrap();
    }

    fn discovered_names(endpoints: &[McpEndpoint], agent_type: &str) -> Vec<String> {
        endpoints
            .iter()
            .filter(|e| e.agent_type == agent_type)
            .map(|e| e.server_name.clone())
            .collect()
    }

    #[test]
    fn mcp_discovery_covers_cursor_user_config() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        write_synthetic_mcp_config(&home.join(".cursor/mcp.json"), "github");

        let endpoints = discover_mcp_endpoints(home);
        let cursor = endpoints
            .iter()
            .find(|e| e.agent_type == "cursor" && e.server_name == "github")
            .expect("cursor ~/.cursor/mcp.json server discovered");
        assert_eq!(cursor.transport, "stdio");
        assert!(!cursor.is_edamame_server);
    }

    #[test]
    fn mcp_discovery_covers_claude_code_cli_config() {
        // Claude Code declares MCP servers in the top-level `mcpServers` map of
        // `~/.claude.json`, alongside unrelated CLI state keys.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        std::fs::write(
            home.join(".claude.json"),
            r#"{
                "numStartups": 12,
                "installMethod": "brew",
                "mcpServers": {
                    "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] },
                    "notion": { "type": "http", "url": "https://mcp.notion.com/mcp" }
                }
            }"#,
        )
        .unwrap();

        let endpoints = discover_mcp_endpoints(home);
        let names = discovered_names(&endpoints, "claude_code");
        assert!(
            names.contains(&"github".to_string()) && names.contains(&"notion".to_string()),
            "claude_code servers not discovered: {names:?}",
        );
        let notion = endpoints
            .iter()
            .find(|e| e.agent_type == "claude_code" && e.server_name == "notion")
            .unwrap();
        assert_eq!(notion.transport, "http");
        assert_eq!(notion.bind_host.as_deref(), Some("mcp.notion.com"));
    }

    #[test]
    fn mcp_discovery_covers_claude_code_project_mcp_json() {
        // `claude mcp add --scope project` writes `{project}/.mcp.json`.
        // Those servers never appear in `~/.claude.json` `mcpServers`.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let project = tmp.path().join("work").join("demo");
        std::fs::create_dir_all(&project).unwrap();
        write_synthetic_mcp_config(&project.join(".mcp.json"), "edamame-probe-fs");
        let claude_json = serde_json::json!({
            "projects": {
                project.to_string_lossy().to_string(): { "mcpServers": {} }
            }
        });
        std::fs::write(home.join(".claude.json"), claude_json.to_string()).unwrap();

        let endpoints = discover_mcp_endpoints(home);
        let names = discovered_names(&endpoints, "claude_code");
        assert!(
            names.contains(&"edamame-probe-fs".to_string()),
            "claude_code project .mcp.json server not discovered: {names:?}",
        );
        let probe = endpoints
            .iter()
            .find(|e| e.agent_type == "claude_code" && e.server_name == "edamame-probe-fs")
            .unwrap();
        assert!(
            probe.config_path.ends_with(".mcp.json"),
            "expected project .mcp.json path, got {}",
            probe.config_path
        );
    }

    #[test]
    fn mcp_discovery_covers_claude_desktop_app_config() {
        // Claude Desktop keeps its own config separate from the Claude Code CLI
        // one; a server declared only there must still be attributed to
        // `claude_desktop`.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        precreate_claude_desktop_dir(home);

        let desktop_paths: Vec<PathBuf> = supported_agents::ordered_supported_agents()
            .into_iter()
            .filter(|d| d.agent_type == "claude_desktop")
            .flat_map(|d| d.resolve_global_mcp_configs(home))
            .filter(|p| p.starts_with(home) && p.file_name().is_some_and(|n| n != ".claude.json"))
            .collect();
        if desktop_paths.is_empty() {
            // Windows resolves this through %APPDATA%, which points outside the
            // synthetic HOME; covered by the platform's own integration path.
            return;
        }
        for path in &desktop_paths {
            write_synthetic_mcp_config(path, "filesystem");
        }

        let endpoints = discover_mcp_endpoints(home);
        assert!(
            discovered_names(&endpoints, "claude_desktop").contains(&"filesystem".to_string()),
            "claude_desktop app config server not discovered",
        );
    }

    #[test]
    fn mcp_discovery_covers_codex_toml_config() {
        if std::env::var_os("CODEX_HOME").is_some() {
            // An externally set CODEX_HOME redirects resolution outside the
            // synthetic HOME; do not write into the developer's real config.
            return;
        }
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        write_synthetic_mcp_config(&home.join(".codex/config.toml"), "github");

        let endpoints = discover_mcp_endpoints(home);
        assert!(
            discovered_names(&endpoints, "codex").contains(&"github".to_string()),
            "codex config.toml server not discovered",
        );
    }

    #[test]
    fn mcp_discovery_covers_hermes_yaml_config() {
        if std::env::var_os("HERMES_HOME").is_some() {
            return;
        }
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        write_synthetic_mcp_config(&home.join(".hermes/config.yaml"), "github");

        let endpoints = discover_mcp_endpoints(home);
        assert!(
            discovered_names(&endpoints, "hermes").contains(&"github".to_string()),
            "hermes config.yaml server not discovered",
        );
    }

    #[test]
    fn mcp_discovery_covers_openclaw_extensions() {
        // OpenClaw exposes tools through in-process extensions declared by
        // `~/.openclaw/extensions/<id>/openclaw.plugin.json`, not through an
        // `mcpServers` config map. They are still a tool-exposure surface and
        // must appear in the inventory.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let ext = home.join(".openclaw/extensions/notion");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(
            ext.join("openclaw.plugin.json"),
            r#"{ "id": "notion", "name": "Notion Tools", "version": "1.0.0" }"#,
        )
        .unwrap();

        let endpoints = discover_mcp_endpoints(home);
        let notion = endpoints
            .iter()
            .find(|e| e.agent_type == "openclaw" && e.server_name == "notion")
            .expect("openclaw extension discovered");
        assert_eq!(notion.transport, "stdio");
        assert!(!notion.is_edamame_server);
    }

    #[test]
    fn mcp_discovery_flags_openclaw_edamame_extension_as_our_own() {
        // OpenClaw carries no registry `server_key`, so our own extension is
        // recognised by its install directory / manifest id instead. If that
        // ever drifts from `edamame_openclaw/setup/install.sh`, EDAMAME starts
        // scoring its own bridge as a third-party extension.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let id = crate::agent_plugin::OPENCLAW_EDAMAME_EXTENSION_ID;
        let ext = home.join(".openclaw/extensions").join(id);
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(
            ext.join("openclaw.plugin.json"),
            format!(r#"{{ "id": "{id}", "name": "EDAMAME MCP Tools", "version": "1.7.3" }}"#),
        )
        .unwrap();

        let endpoints = discover_mcp_endpoints(home);
        let ours = endpoints
            .iter()
            .find(|e| e.agent_type == "openclaw" && e.server_name == id)
            .expect("openclaw edamame extension discovered");
        assert!(ours.is_edamame_server);
    }

    #[test]
    fn openclaw_extension_without_manifest_id_falls_back_to_directory_name() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let ext = home.join(".openclaw/extensions/legacy-tools");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("openclaw.plugin.json"), "{ not valid json").unwrap();

        let endpoints = discover_mcp_endpoints(home);
        assert!(
            discovered_names(&endpoints, "openclaw").contains(&"legacy-tools".to_string()),
            "malformed manifest must still surface the extension",
        );
    }

    #[test]
    fn mcp_discovery_flags_each_agents_own_edamame_bridge() {
        // The EDAMAME bridge is never the subject of a risk finding, so the
        // per-agent `server_key` must match exactly. A registry rename that is
        // not mirrored here would silently start scoring our own server.
        for def in supported_agents::ordered_supported_agents() {
            let Some(key) = def.mcp_server_key().map(|k| k.to_string()) else {
                continue;
            };
            let tmp = tempfile::TempDir::new().unwrap();
            let home = tmp.path();
            precreate_claude_desktop_dir(home);
            let paths: Vec<PathBuf> = def
                .resolve_global_mcp_configs(home)
                .into_iter()
                .filter(|p| p.starts_with(home))
                .collect();
            if paths.is_empty() {
                continue;
            }
            for path in &paths {
                write_synthetic_mcp_config(path, &key);
            }
            let endpoints = discover_mcp_endpoints(home);
            let own = endpoints
                .iter()
                .find(|e| e.agent_type == def.agent_type && e.server_name == key)
                .unwrap_or_else(|| {
                    panic!("{} bridge server `{key}` not discovered", def.agent_type)
                });
            assert!(
                own.is_edamame_server,
                "{} server `{key}` must be flagged as the EDAMAME bridge",
                def.agent_type,
            );
        }
    }

    #[test]
    fn every_supported_agent_with_mcp_config_is_discoverable() {
        // Coverage gate: every registry agent that declares MCP config targets
        // must actually yield endpoints from those targets. Adding an agent
        // (or a config target) without wiring discovery fails here.
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        precreate_claude_desktop_dir(home);

        // Config paths are NOT agent-exclusive: `claude_code` and
        // `claude_desktop` both read `~/.claude.json`, and a shared file must
        // yield one endpoint per agent that claims it. So the probe server name
        // is keyed by path, not by agent -- keying it by agent would make the
        // second writer clobber the first.
        let mut probe_by_path: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut expected: Vec<(String, String)> = Vec::new();
        let mut agents_with_mcp = 0usize;
        for def in supported_agents::ordered_supported_agents() {
            if def.mcp_server_key().is_none() {
                continue;
            }
            agents_with_mcp += 1;
            for path in def
                .resolve_global_mcp_configs(home)
                .into_iter()
                .filter(|p| p.starts_with(home))
            {
                let next = probe_by_path.len();
                let server = probe_by_path
                    .entry(path.clone())
                    .or_insert_with(|| format!("probe-{next}"))
                    .clone();
                write_synthetic_mcp_config(&path, &server);
                expected.push((def.agent_type.clone(), server));
            }
        }
        assert!(
            agents_with_mcp >= 7,
            "registry lost MCP-capable agents: only {agents_with_mcp} declare config targets",
        );
        assert!(
            !expected.is_empty(),
            "no MCP config target resolved inside the synthetic HOME",
        );

        let endpoints = discover_mcp_endpoints(home);
        for (agent_type, server) in &expected {
            assert!(
                endpoints
                    .iter()
                    .any(|e| &e.agent_type == agent_type && &e.server_name == server),
                "{agent_type} config target produced no endpoint for `{server}`",
            );
        }
    }

    #[test]
    fn every_supported_agent_has_a_discoverable_tool_surface() {
        // Companion gate to the one above. That gate only walks agents that
        // declare `mcp` config targets, so an agent whose tools come from some
        // other mechanism (OpenClaw's `openclaw.plugin.json` extensions today)
        // is invisible to it. This one asserts the stronger property: EVERY
        // registry agent yields at least one endpoint from SOME tool-exposure
        // surface. An agent with a novel mechanism fails here instead of
        // silently shipping with zero MCP visibility.
        //
        // Paseo has none of its own: it starts other agents, each with the MCP
        // servers of that agent's configuration, and its settings
        // (`config.json`) declare no server list. An agent known only from
        // the published files is listed and nothing of it is read.
        const NO_TOOL_SURFACE_OF_ITS_OWN: &[&str] = &["paseo"];
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        precreate_claude_desktop_dir(home);

        let agents: Vec<_> = supported_agents::ordered_supported_agents()
            .into_iter()
            .filter(|def| {
                let exempt = NO_TOOL_SURFACE_OF_ITS_OWN.contains(&def.agent_type.as_str())
                    || crate::published_agents::known_only_from_published_files(&def.agent_type);
                assert!(
                    !exempt || def.resolve_global_mcp_configs(home).is_empty(),
                    "{} declares a config target: it is not exempt",
                    def.agent_type
                );
                !exempt
            })
            .collect();
        let mut uncovered: Vec<String> = Vec::new();
        for def in &agents {
            let mut seeded = false;
            for path in def
                .resolve_global_mcp_configs(home)
                .into_iter()
                .filter(|p| p.starts_with(home))
            {
                write_synthetic_mcp_config(&path, "surface-probe");
                seeded = true;
            }
            if !seeded && def.agent_type == "openclaw" {
                let ext = home.join(".openclaw/extensions/surface-probe");
                std::fs::create_dir_all(&ext).unwrap();
                std::fs::write(
                    ext.join("openclaw.plugin.json"),
                    r#"{ "id": "surface-probe", "name": "probe", "version": "0" }"#,
                )
                .unwrap();
                seeded = true;
            }
            if !seeded {
                uncovered.push(format!("{} (no seedable surface)", def.agent_type));
            }
        }

        let endpoints = discover_mcp_endpoints(home);
        for def in &agents {
            if !endpoints.iter().any(|e| e.agent_type == def.agent_type) {
                uncovered.push(format!("{} (seeded but not discovered)", def.agent_type));
            }
        }

        assert!(
            uncovered.is_empty(),
            "supported agents with no discoverable MCP/tool surface: {uncovered:?}",
        );
    }

    #[test]
    fn inventory_projects_app_and_services() {
        let ep = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let inventories = build_agent_component_inventories_from_endpoints(&[ep]);
        assert_eq!(inventories.len(), 1);
        let inv = &inventories[0];
        assert_eq!(inv.agent_type, "cursor");
        // app + one service.
        assert_eq!(inv.components.len(), 2);
        assert!(inv
            .components
            .iter()
            .any(|c| c.component_type == "application"));
        assert!(inv.components.iter().any(|c| c.component_type == "service"));
    }

    #[test]
    fn capability_graph_has_declares_and_exposes_edges() {
        let ep = endpoint_from_json(
            "cursor",
            "shellsrv",
            r#"{"command":"bash","args":["-c","exec mcp"]}"#,
        );
        let edges = build_capability_graph_from_endpoints(&[ep]);
        assert!(edges.iter().any(|e| e.edge_type == "declares"));
        assert!(edges.iter().any(|e| e.edge_type == "exposes"));
        assert!(edges
            .iter()
            .all(|e| e.confidence == EdgeConfidence::Declared));
    }

    #[test]
    fn delegation_loop_detected_across_depth() {
        let spawns = vec![
            RawSpawn {
                depth: 1,
                spawn_reason: Some("research".to_string()),
                goal_text: "investigate the authentication bug in login flow".to_string(),
            },
            RawSpawn {
                depth: 2,
                spawn_reason: Some("research".to_string()),
                goal_text: "investigate the authentication bug in login flow".to_string(),
            },
        ];
        let tree = analyze_delegation("cursor", "host", &spawns);
        assert!(tree.loop_detected);
        assert!(tree
            .findings
            .iter()
            .any(|f| f.rule_id == "recursion_same_purpose_loop"));
    }

    #[test]
    fn delegation_excessive_depth_flagged() {
        let spawns = vec![RawSpawn {
            depth: 5,
            spawn_reason: None,
            goal_text: "do unrelated thing".to_string(),
        }];
        let tree = analyze_delegation("cursor", "host", &spawns);
        assert!(!tree.loop_detected);
        assert_eq!(tree.max_depth, 5);
        assert!(tree
            .findings
            .iter()
            .any(|f| f.rule_id == "recursion_excessive_depth"));
    }

    #[test]
    fn spawn_marker_extraction_from_transcript() {
        let transcript = r#"
{"type":"tool_use","name":"Task","input":{"subagent_type":"explore"}}
some normal line
  {"type":"tool_use","name":"Task","input":{"subagent_type":"general"}}
"#;
        let spawns = extract_spawn_markers(transcript);
        assert_eq!(spawns.len(), 2);
        assert!(spawns
            .iter()
            .any(|s| s.spawn_reason.as_deref() == Some("explore")));
    }

    #[test]
    fn structured_depth_from_sidechain_lineage() {
        // Compact JSONL (no indentation). The nested spawn (line C) is issued
        // from inside a sub-agent turn (line B has isSidechain=true), so its
        // reconstructed depth is 2 while the top-level spawn (line A) is 1.
        let transcript = concat!(
            r#"{"uuid":"a","parentUuid":null,"isSidechain":false,"type":"tool_use","name":"Task","input":{"subagent_type":"research","prompt":"top level goal"}}"#,
            "\n",
            r#"{"uuid":"b","parentUuid":"a","isSidechain":true,"type":"text","text":"sub-agent working"}"#,
            "\n",
            r#"{"uuid":"c","parentUuid":"b","isSidechain":true,"type":"tool_use","name":"Task","input":{"subagent_type":"research","prompt":"nested goal"}}"#,
            "\n",
        );
        let spawns = extract_spawn_markers(transcript);
        assert_eq!(spawns.len(), 2, "two Task spawns expected");
        assert!(
            spawns.iter().any(|s| s.depth == 1),
            "top-level spawn is depth 1"
        );
        assert!(
            spawns.iter().any(|s| s.depth == 2),
            "sidechain-nested spawn is depth 2, got {:?}",
            spawns.iter().map(|s| s.depth).collect::<Vec<_>>()
        );
    }

    #[test]
    fn spawn_marker_extraction_from_envelope_content() {
        // The standard envelope shape: tool_use lives under message.content[].
        let transcript = concat!(
            r#"{"uuid":"x","parentUuid":null,"isSidechain":false,"message":{"content":[{"type":"tool_use","name":"Task","input":{"description":"do X"}}]}}"#,
            "\n",
        );
        let spawns = extract_spawn_markers(transcript);
        assert_eq!(spawns.len(), 1);
        assert_eq!(spawns[0].depth, 1);
        assert_eq!(spawns[0].goal_text, "do X");
    }

    #[test]
    fn spawn_markers_follow_the_delegation_vocabulary() {
        // A tool call naming a delegate is a spawn whatever its tool name; the
        // first delegate key is the reason, the first goal key the goal.
        let spawns = extract_spawn_markers(
            r#"{"type":"tool_use","name":"Run","input":{"spawn_agent":"worker","delegate_to":"lead","goal":"g","prompt":"p"}}"#,
        );
        assert_eq!(spawns.len(), 1);
        assert_eq!(spawns[0].spawn_reason.as_deref(), Some("lead"));
        assert_eq!(spawns[0].goal_text, "p");
        // A spawn tool without a delegate key: its name is reason and goal.
        let spawns =
            extract_spawn_markers(r#"{"type":"tool_use","name":"dispatch_agent","input":{}}"#);
        assert_eq!(spawns.len(), 1);
        assert_eq!(spawns[0].spawn_reason.as_deref(), Some("dispatch_agent"));
        assert_eq!(spawns[0].goal_text, "dispatch_agent");
        // A top-level delegate key on a record is the last resort.
        let spawns = extract_spawn_markers(r#"{"uuid":"a","delegate_to":"reviewer"}"#);
        assert_eq!(spawns.len(), 1);
        assert_eq!(spawns[0].spawn_reason.as_deref(), Some("reviewer"));
        // Any other tool is not a spawn.
        assert!(extract_spawn_markers(
            r#"{"type":"tool_use","name":"Bash","input":{"command":"ls"}}"#
        )
        .is_empty());
        // Plain text: the value after the first reason key, depth from indent.
        let spawns = extract_spawn_markers("  delegate_to: planner then spawn_agent=x");
        assert_eq!(spawns.len(), 1);
        assert_eq!(spawns[0].spawn_reason.as_deref(), Some("planner"));
        assert_eq!(spawns[0].depth, 1);
    }

    #[test]
    fn delegation_flat_repetition_loop_detected() {
        // The common flat-transcript shape: the same goal re-delegated three
        // times, all at depth 1 (nested sub-agent turns not inlined). The
        // repetition signal flags the loop even though depth never increases.
        let spawn = || RawSpawn {
            depth: 1,
            spawn_reason: Some("research".to_string()),
            goal_text: "scan the repository for hardcoded secrets".to_string(),
        };
        let spawns = vec![spawn(), spawn(), spawn()];
        let tree = analyze_delegation("cursor", "host", &spawns);
        assert!(tree.loop_detected, "flat repeated goal must flag a loop");
        assert_eq!(tree.max_depth, 1);
        assert!(tree
            .findings
            .iter()
            .any(|f| f.rule_id == "recursion_same_purpose_loop"));
    }

    #[test]
    fn delegation_excessive_fanout_flagged() {
        // Eight distinct sub-agent goals at depth 1: no loop, no deep nesting,
        // but the fan-out itself is worth surfacing.
        let goals = [
            "alpha repository inventory",
            "bravo database migration",
            "charlie network topology",
            "delta filesystem audit",
            "echo registry cleanup",
            "foxtrot kernel profiling",
            "golf scheduler tuning",
            "hotel compiler upgrade",
        ];
        let spawns: Vec<RawSpawn> = goals
            .iter()
            .map(|g| RawSpawn {
                depth: 1,
                spawn_reason: None,
                goal_text: g.to_string(),
            })
            .collect();
        let tree = analyze_delegation("cursor", "host", &spawns);
        assert!(!tree.loop_detected, "distinct goals must not flag a loop");
        assert_eq!(tree.max_depth, 1);
        assert!(tree
            .findings
            .iter()
            .any(|f| f.rule_id == "recursion_excessive_fanout"));
    }

    #[test]
    fn delegation_node_count_bounded_by_cap() {
        // A transcript (or a direct caller) that produces more spawn markers
        // than MAX_SPAWN_MARKERS must not grow the delegation tree without
        // limit: the node count saturates at the cap (+1 for the synthetic
        // root) and the children vec is bounded identically.
        let spawns: Vec<RawSpawn> = (0..(MAX_SPAWN_MARKERS + 50))
            .map(|i| RawSpawn {
                depth: 1,
                spawn_reason: None,
                goal_text: format!("distinct sub-agent goal number {i}"),
            })
            .collect();
        let tree = analyze_delegation("cursor", "host", &spawns);
        assert_eq!(
            tree.total_nodes,
            MAX_SPAWN_MARKERS as u32 + 1,
            "node count must saturate at MAX_SPAWN_MARKERS + root"
        );
        assert_eq!(
            tree.root.children.len(),
            MAX_SPAWN_MARKERS,
            "children vec must be bounded at MAX_SPAWN_MARKERS"
        );
    }

    #[test]
    fn sidechain_depth_cycle_guard_terminates() {
        // A malformed/adversarial transcript whose parentUuid links form a
        // cycle (a <- b <- a) must NOT hang the depth walk. The visited-set
        // cycle guard breaks the loop; extraction returns with a bounded,
        // finite depth.
        let transcript = concat!(
            r#"{"uuid":"a","parentUuid":"b","isSidechain":true,"type":"tool_use","name":"Task","input":{"subagent_type":"x","prompt":"cyclic spawn"}}"#,
            "\n",
            r#"{"uuid":"b","parentUuid":"a","isSidechain":true,"type":"text","text":"cyclic parent"}"#,
            "\n",
        );
        let spawns = extract_spawn_markers(transcript);
        assert!(!spawns.is_empty(), "the cyclic spawn is still extracted");
        assert!(
            spawns.iter().all(|s| s.depth <= 16),
            "cycle guard keeps depth bounded, got {:?}",
            spawns.iter().map(|s| s.depth).collect::<Vec<_>>()
        );
    }

    #[test]
    fn sidechain_depth_capped_at_16() {
        // A sidechain lineage deeper than the 16-level ceiling: a non-sidechain
        // root followed by 19 sidechain turns, the deepest of which spawns a
        // sub-agent. Raw depth would be 20 (1 + 19 sidechain ancestors); the
        // reconstructed depth must saturate at 16.
        let mut transcript = String::new();
        transcript.push_str(
            r#"{"uuid":"n0","parentUuid":null,"isSidechain":false,"type":"text","text":"root"}"#,
        );
        transcript.push('\n');
        for i in 1..=19 {
            if i == 19 {
                transcript.push_str(&format!(
                    r#"{{"uuid":"n{i}","parentUuid":"n{}","isSidechain":true,"type":"tool_use","name":"Task","input":{{"subagent_type":"deep","prompt":"deep spawn"}}}}"#,
                    i - 1
                ));
            } else {
                transcript.push_str(&format!(
                    r#"{{"uuid":"n{i}","parentUuid":"n{}","isSidechain":true,"type":"text","text":"turn"}}"#,
                    i - 1
                ));
            }
            transcript.push('\n');
        }
        let spawns = extract_spawn_markers(&transcript);
        assert_eq!(spawns.len(), 1, "exactly one Task spawn expected");
        assert_eq!(
            spawns[0].depth, 16,
            "depth must saturate at the 16-level ceiling"
        );
    }

    #[test]
    fn structured_spawns_bounded_by_cap() {
        // A compact-JSONL transcript with more spawn records than
        // MAX_SPAWN_MARKERS must not return an unbounded spawn list: the
        // structured extractor stops collecting at the cap. (The separate
        // MAX_TRANSCRIPT_RECORDS cap bounds the internal record/parent-linkage
        // graph used for depth reconstruction; the returned list is bounded by
        // MAX_SPAWN_MARKERS, which is the bound an upstream caller observes.)
        let mut transcript = String::with_capacity((MAX_SPAWN_MARKERS + 100) * 96);
        for i in 0..(MAX_SPAWN_MARKERS + 100) {
            transcript.push_str(&format!(
                r#"{{"uuid":"u{i}","parentUuid":null,"isSidechain":false,"type":"tool_use","name":"Task","input":{{"subagent_type":"x"}}}}"#,
            ));
            transcript.push('\n');
        }
        let spawns = extract_spawn_markers(&transcript);
        assert_eq!(
            spawns.len(),
            MAX_SPAWN_MARKERS,
            "returned spawn list must saturate at MAX_SPAWN_MARKERS"
        );
    }

    #[test]
    fn inventory_projects_tool_and_secret_components() {
        // A shell server wired to a secret env var yields, besides app +
        // service: a tool_capability component (Shell) and a secret_binding
        // component (the env key).
        let ep = endpoint_from_json(
            "cursor",
            "shellsrv",
            r#"{"command":"bash","args":["-c","mcp"],"env":{"OPENAI_API_KEY":"x"}}"#,
        );
        let inv = build_agent_component_inventories_from_endpoints(&[ep]).remove(0);

        let tool = inv
            .components
            .iter()
            .find(|c| {
                c.properties.get("edamame:kind").map(|k| k.as_str()) == Some("tool_capability")
            })
            .expect("tool_capability component present");
        assert_eq!(tool.name, "Shell");
        assert_eq!(tool.component_type, "data");

        let secret = inv
            .components
            .iter()
            .find(|c| {
                c.properties.get("edamame:kind").map(|k| k.as_str()) == Some("secret_binding")
            })
            .expect("secret_binding component present");
        // I5: the key name is captured, never the value.
        assert_eq!(secret.name, "OPENAI_API_KEY");
        assert!(secret.content_hash.is_none());
    }

    #[test]
    fn unknown_tool_class_is_not_projected() {
        // "fs"/"npx" classifies as Unknown -> no tool component, just app+service.
        let ep = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let inv = build_agent_component_inventories_from_endpoints(&[ep]).remove(0);
        assert!(!inv
            .components
            .iter()
            .any(|c| c.bom_ref.contains("unclassified")));
    }

    #[test]
    fn is_secret_env_key_matches_credential_names() {
        assert!(is_secret_env_key("OPENAI_API_KEY"));
        assert!(is_secret_env_key("GITHUB_TOKEN"));
        assert!(is_secret_env_key("db_password"));
        assert!(is_secret_env_key("AWS_SECRET_ACCESS_KEY"));
        // `PAT` on a token boundary is a real credential name.
        assert!(is_secret_env_key("GITHUB_PAT"));
        // ... but must not match the `PATH` family (observed Codex MCP env).
        assert!(!is_secret_env_key("CODEX_CLI_PATH"));
        assert!(!is_secret_env_key("NODE_REPL_NODE_PATH"));
        assert!(!is_secret_env_key("NODE_REPL_TRUSTED_CODE_PATHS"));
        assert!(!is_secret_env_key("NODE_REPL_NODE_MODULE_DIRS"));
        // Underscore-less names still fall back to a plain substring test.
        assert!(is_secret_env_key("githubToken"));
        // Non-secret config keys are not flagged.
        assert!(!is_secret_env_key("LOG_LEVEL"));
        assert!(!is_secret_env_key("HOME"));
        assert!(!is_secret_env_key("PORT"));
        assert!(!is_secret_env_key("PATH"));
        assert!(is_secret_env_key("githubPat"));
    }

    /// A server is said to hold a credential for a token, not for the paths
    /// it is given.
    #[test]
    fn a_path_given_to_a_server_is_no_credential() {
        let looks = |key: &str| env_keys_look_like_secret(&[key.to_string()]);
        for key in [
            "PATH",
            "NODE_PATH",
            "CODEX_CLI_PATH",
            "PATTERN",
            "XPC_FLAGS",
        ] {
            assert!(!looks(key), "{key}");
        }
        for key in [
            "GITHUB_PAT",
            "PAT",
            "githubPat",
            "OPENAI_APIKEY",
            "API_TOKENS",
        ] {
            assert!(looks(key), "{key}");
        }
    }

    /// The scope of a server is read from its address, not from the letters
    /// its name begins with.
    #[test]
    fn a_name_that_looks_like_an_address_is_a_name() {
        let scope = |url: &str| classify_exposure("http", extract_host(url).as_deref());
        for remote in [
            "https://fcbarcelona.example/mcp",
            "https://fdic.example/mcp",
            "https://10.example.com/mcp",
            "https://192.168.example.com/mcp",
            "https://127.example.com/mcp",
            "https://172.16.example.com/mcp",
            "https://tools.example?@localhost/mcp",
            "https://tools.example#@localhost/mcp",
            "http://[2001:db8::1]/mcp",
            "http://8.8.8.8/mcp",
        ] {
            assert_eq!(scope(remote), ExposureScope::Remote, "{remote}");
        }
        for lan in [
            "http://[fc00::1]:8080/mcp",
            "http://[fd12:3456::1]/mcp",
            "http://[fe80::1%25en0]/mcp",
            "http://[::ffff:192.168.1.4]/mcp",
            "http://10.0.0.4/mcp",
            "http://172.20.0.4:3000/mcp",
            "http://192.168.1.4/mcp",
            "http://169.254.1.4/mcp",
            "http://nas.local/mcp",
        ] {
            assert_eq!(scope(lan), ExposureScope::Lan, "{lan}");
        }
        for loopback in [
            "http://localhost:3000/mcp",
            "http://127.0.0.1/mcp",
            "http://127.1/mcp",
            "http://[::1]:3000/mcp",
            "http://[::ffff:127.0.0.1]/mcp",
        ] {
            assert_eq!(scope(loopback), ExposureScope::Loopback, "{loopback}");
        }
        for open in ["http://0.0.0.0:3000/mcp", "http://[::]:3000/mcp"] {
            assert_eq!(scope(open), ExposureScope::Public, "{open}");
        }
    }

    #[test]
    fn capability_graph_edges_carry_human_labels() {
        let ep = endpoint_from_json(
            "cursor",
            "github",
            r#"{"command":"npx","args":["-y","server-github"],"url":"https://api.github.com/mcp"}"#,
        );
        let edges = build_capability_graph_from_endpoints(&[ep]);
        // declares edge: src is the agent type, dst is the server name (not hash).
        let declares = edges.iter().find(|e| e.edge_type == "declares").unwrap();
        assert_eq!(declares.src_label, "cursor");
        assert_eq!(declares.dst_label, "github");
        // exposes edge: dst label is the human-readable privilege class label.
        let exposes = edges.iter().find(|e| e.edge_type == "exposes").unwrap();
        assert_eq!(exposes.src_label, "github");
        assert_eq!(exposes.dst_label, "Git");
        // no edge ever carries the "Unclassified" label.
        assert!(edges.iter().all(|e| e.dst_label != "Unclassified"));
    }

    #[test]
    fn graph_edges_carry_trust_zones() {
        // Remote https SaaS URL (no command -> http transport) -> trust2 surface.
        let ep = endpoint_from_json(
            "cursor",
            "github",
            r#"{"url":"https://api.github.com/mcp"}"#,
        );
        assert_eq!(ep.exposure_scope, ExposureScope::Remote);
        let edges = build_capability_graph_from_endpoints(&[ep]);
        let declares = edges.iter().find(|e| e.edge_type == "declares").unwrap();
        assert_eq!(declares.src_zone, "trust0"); // agent identity
        assert_eq!(declares.dst_zone, "trust2"); // remote third-party mcp server
        let exposes = edges.iter().find(|e| e.edge_type == "exposes").unwrap();
        assert_eq!(exposes.dst_zone, "trust1"); // capability class

        // stdio command -> loopback/local, trust1 server.
        let stdio_ep = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let stdio_edges = build_capability_graph_from_endpoints(&[stdio_ep]);
        let stdio_declares = stdio_edges
            .iter()
            .find(|e| e.edge_type == "declares")
            .unwrap();
        assert_eq!(stdio_declares.dst_zone, "trust1");
    }

    #[test]
    fn reachability_flags_untrusted_crossing() {
        let ep = endpoint_from_json(
            "cursor",
            "github",
            r#"{"url":"https://api.github.com/mcp"}"#,
        );
        let edges = build_capability_graph_from_endpoints(&[ep]);
        let reach = compute_graph_reachability(&edges);
        let cursor = reach.iter().find(|r| r.agent_type == "cursor").unwrap();
        assert_eq!(cursor.max_zone, "trust2");
        assert!(cursor.crosses_to_untrusted);
        assert!(!cursor.boundary_edge_ids.is_empty());
        // agent reaches the mcp_server + tool_class(Git) + network_endpoint.
        assert!(cursor.reachable_node_count >= 2);
    }

    #[test]
    fn effective_capabilities_collects_reachable_classes() {
        let ep = endpoint_from_json(
            "cursor",
            "shell",
            r#"{"command":"bash","args":["-c","run"]}"#,
        );
        let edges = build_capability_graph_from_endpoints(&[ep]);
        let caps = compute_effective_capabilities(&edges);
        let cursor = caps.iter().find(|c| c.agent_type == "cursor").unwrap();
        // bash command -> Shell capability class (high privilege).
        assert!(cursor.capabilities.iter().any(|c| c == "Shell"));
        assert!(cursor.high_privilege);
    }

    #[test]
    fn inventory_entry_is_unobserved() {
        let base = AgentInventoryEntry {
            agent_type: "cursor".to_string(),
            display_name: "Cursor".to_string(),
            installed: false,
            installed_on_host: true,
            discovered: true,
            observer_enabled: true,
            mcp_endpoint_count: 0,
            component_count: 0,
            alertable_finding_count: 0,
            discovery_measured: true,
            protected: true,
            protection_gaps: Vec::new(),
        };

        // Observed footprint -- nothing to flag.
        assert!(!base.is_unobserved());

        // Transcripts on disk but observer turned off -> blind spot.
        let mut off = base.clone();
        off.observer_enabled = false;
        assert!(off.is_unobserved());

        // Installed on host with no transcripts yet, observer off -> blind spot.
        let mut host_only = off.clone();
        host_only.discovered = false;
        assert!(host_only.is_unobserved());

        // No footprint at all -- nothing to be blind to.
        let mut absent = off.clone();
        absent.discovered = false;
        absent.installed_on_host = false;
        assert!(!absent.is_unobserved());
    }

    // -- Fix #4: per-(host, agent_type) instance id -------------------------

    #[test]
    fn inventory_instance_id_is_distinct_per_home() {
        let ep_a = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let ep_b = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let home_a = std::path::Path::new("/tmp/edamame-test-home-a");
        let home_b = std::path::Path::new("/tmp/edamame-test-home-b");

        let inv_a =
            build_agent_component_inventories_from_endpoints_with_home(&[ep_a], Some(home_a))
                .remove(0);
        let inv_b =
            build_agent_component_inventories_from_endpoints_with_home(&[ep_b], Some(home_b))
                .remove(0);

        // Same agent_type, two homes -> two DISTINCT instance ids, so the
        // Agents tab keys them separately instead of collapsing into one.
        assert_eq!(inv_a.agent_type, "cursor");
        assert_eq!(inv_b.agent_type, "cursor");
        assert_ne!(inv_a.agent_instance_id, inv_b.agent_instance_id);
        assert!(inv_a.agent_instance_id.ends_with("-observer"));

        // Endpoint-only callers (no home) fall back to agent_type as the id.
        let ep_c = endpoint_from_json("cursor", "fs", r#"{"command":"npx"}"#);
        let inv_c = build_agent_component_inventories_from_endpoints(&[ep_c]).remove(0);
        assert_eq!(inv_c.agent_instance_id, "cursor");
    }

    #[test]
    fn classify_rule_load_reads_always_apply_frontmatter() {
        let always = b"---\ndescription: x\nglobs:\nalwaysApply: true\n---\nbody";
        assert_eq!(classify_rule_load(always), "always");
        // alwaysApply true is case-insensitive on the value.
        let always_caps = b"---\nalwaysApply: TRUE\n---\nbody";
        assert_eq!(classify_rule_load(always_caps), "always");
        // Glob-scoped (auto-attached) rule -> conditional.
        let scoped = b"---\ndescription: x\nglobs: **/*.rs\nalwaysApply: false\n---\nbody";
        assert_eq!(classify_rule_load(scoped), "conditional");
        // Description-only (agent-requestable) rule -> conditional.
        let requestable = b"---\ndescription: only when relevant\n---\nbody";
        assert_eq!(classify_rule_load(requestable), "conditional");
        // No frontmatter at all -> conditional (do not inflate context tax).
        let bare = b"# just a heading\nsome prose";
        assert_eq!(classify_rule_load(bare), "conditional");
    }

    #[test]
    fn analyze_instruction_structure_scores_authoring_quality() {
        // Fully authored skill: frontmatter name + description + 3 headings.
        let full = b"---\nname: security-posture\ndescription: Assess posture\n---\n\
                     # Security posture\n\n## Usage\ntext\n\n## Notes\nmore";
        let s = analyze_instruction_structure(full);
        assert!(s.has_frontmatter);
        assert!(s.has_title);
        assert!(s.has_description);
        assert_eq!(s.heading_count, 3);
        assert_eq!(s.quality(), 100);

        // Thin stub: frontmatter present but no description and no headings.
        let thin = b"---\nname: stub\n---\njust one line of body";
        let s = analyze_instruction_structure(thin);
        assert!(s.has_frontmatter);
        assert!(s.has_title); // name supplies a title
        assert!(!s.has_description);
        assert_eq!(s.heading_count, 0);
        assert_eq!(s.quality(), 20); // title only

        // Body-only prose with an H1 and two more headings, no frontmatter.
        let prose = b"# Title\nintro\n## A\nx\n## B\ny";
        let s = analyze_instruction_structure(prose);
        assert!(!s.has_frontmatter);
        assert!(s.has_title); // body H1 counts as a title
        assert!(!s.has_description);
        assert_eq!(s.heading_count, 3);
        assert_eq!(s.quality(), 60); // title(20) + headings>=1(25) + >=3(15)

        // Fenced code block `#` lines must not inflate the heading count.
        let fenced = b"# Real\n```\n# not a heading\n## also not\n```\n## Real2";
        let s = analyze_instruction_structure(fenced);
        assert_eq!(s.heading_count, 2);

        // Empty body -> zero everything.
        let s = analyze_instruction_structure(b"");
        assert!(!s.has_frontmatter);
        assert_eq!(s.heading_count, 0);
        assert_eq!(s.quality(), 0);
    }

    #[test]
    fn classify_instruction_load_by_kind() {
        // Top-level instruction files and memories are always in context.
        assert_eq!(
            classify_instruction_load("instruction", b"anything"),
            "always"
        );
        assert_eq!(classify_instruction_load("memory", b"anything"), "always");
        // Progressive-disclosure artifacts are conditional regardless of body.
        assert_eq!(
            classify_instruction_load("skill", b"anything"),
            "conditional"
        );
        assert_eq!(
            classify_instruction_load("command", b"anything"),
            "conditional"
        );
        assert_eq!(
            classify_instruction_load("subagent", b"anything"),
            "conditional"
        );
        // Rules defer to frontmatter classification.
        assert_eq!(
            classify_instruction_load("rule", b"---\nalwaysApply: true\n---\n"),
            "always"
        );
    }

    #[test]
    fn extract_instruction_refs_picks_up_instruction_paths_only() {
        let body = br#"# Orchestrator skill

See the [code-update](../code-update/SKILL.md) skill and the
[divergence monitor](skills/divergence-monitor/SKILL.md).
Also load @rules/invariants.mdc before editing.
Read the full policy at https://example.com/docs/policy.md (web link, ignore).
Unrelated config.json mentioned in prose should be ignored.
Absolute ref: /Users/dev/.claude/skills/deploy/SKILL.md
"#;
        let refs = extract_instruction_refs(body);
        assert!(
            refs.iter().any(|r| r.ends_with("code-update/SKILL.md")),
            "relative skill ref missing: {refs:?}"
        );
        assert!(
            refs.contains(&"skills/divergence-monitor/SKILL.md".to_string()),
            "dir-segment skill ref missing: {refs:?}"
        );
        assert!(
            refs.contains(&"rules/invariants.mdc".to_string()),
            "@-prefixed rule ref missing: {refs:?}"
        );
        assert!(
            refs.iter()
                .any(|r| r.ends_with(".claude/skills/deploy/SKILL.md")),
            "absolute skill ref missing: {refs:?}"
        );
        // Web link and bare prose config.json are NOT instruction refs.
        assert!(
            !refs.iter().any(|r| r.contains("example.com")),
            "web link leaked as ref: {refs:?}"
        );
        assert!(
            !refs.iter().any(|r| r == "config.json"),
            "bare prose filename leaked as ref: {refs:?}"
        );
    }

    #[test]
    fn extract_instruction_refs_is_bounded_and_deduped() {
        let mut body = String::new();
        for i in 0..200 {
            body.push_str(&format!(
                "[x](skills/dup/SKILL.md) [y](skills/n{i}/SKILL.md)\n"
            ));
        }
        let refs = extract_instruction_refs(body.as_bytes());
        assert!(
            refs.len() <= MAX_INSTRUCTION_REFS,
            "unbounded: {}",
            refs.len()
        );
        // Deduped: the repeated `skills/dup/SKILL.md` appears at most once.
        assert_eq!(
            refs.iter().filter(|r| *r == "skills/dup/SKILL.md").count(),
            1
        );
    }

    /// Authoring-guide skills (skills that TEACH how to write skills / rules /
    /// hooks / subagents) are riddled with illustrative placeholders inside
    /// fenced code blocks, config-file mentions, directory-only paths, and bare
    /// top-level basenames dropped into prose. NONE of those are live
    /// dependencies and must NOT become reference edges -- otherwise the
    /// capability graph paints them as red "broken" nodes. This mirrors the real
    /// Cursor meta-skills (`create-subagent`, `migrate-to-skills`, `create-hook`,
    /// `update-cli-config`, `create-rule`, `onboard`, `create-skill`).
    #[test]
    fn extract_instruction_refs_suppresses_authoring_guide_phantoms() {
        let body = br#"# How to author things

## Subagent example
```bash
# For project-level
mkdir -p .cursor/agents
touch .cursor/agents/my-agent.md
```

## Rule migration
```markdown
# Before: .cursor/rules/my-rule.mdc
# After: .cursor/skills/commit/SKILL.md
```

The config lives at ~/.cursor/hooks.json and ~/.cursor/cli-config.json.
Projects layer overrides via .cursor/cli.json and settings.json files.
This rule is created when the user asks about .cursor/rules/ or AGENTS.md.
Skills are stored as skills/skill-name/ directories.
Ask about rules/preferences and team setup.

Real dependency: see @AGENTS.md and the [helper](skills/deploy/SKILL.md).
Also load @rules/invariants.mdc first.
"#;
        let refs = extract_instruction_refs(body);

        // --- Phantoms that MUST be suppressed ---
        for phantom in [
            "my-agent",    // fenced bash example
            "my-rule",     // fenced markdown example
            "commit",      // fenced markdown example
            "hooks",       // config file (.json)
            "cli-config",  // config file (.json)
            "cli",         // config file (.json)
            "settings",    // config file (.json)
            "skill-name",  // directory-only (trailing slash)
            "preferences", // file-dir (rules/) without a doc extension
        ] {
            assert!(
                !refs.iter().any(|r| ref_candidate_name(r) == phantom),
                "phantom edge '{phantom}' leaked as ref: {refs:?}"
            );
        }
        // A bare `AGENTS.md` in prose (no `@`, no path) must NOT be a ref, but
        // an explicit `@AGENTS.md` mention below MUST be. Assert both.
        assert!(
            refs.iter().any(|r| r == "AGENTS.md"),
            "explicit @AGENTS.md mention should be a ref: {refs:?}"
        );

        // --- Legit refs that MUST survive ---
        assert!(
            refs.contains(&"skills/deploy/SKILL.md".to_string()),
            "legit skill ref missing: {refs:?}"
        );
        assert!(
            refs.contains(&"rules/invariants.mdc".to_string()),
            "legit @-rule ref missing: {refs:?}"
        );
    }

    /// Code-heavy workspaces (e.g. a marketing/sales automation repo whose
    /// `.cursor/rules/*.mdc` describe a parallel `skills/<pkg>/` Python tree)
    /// mention their OWN codebase constantly: package-internal source files
    /// (`skills/foo/surface_registry.py`), config/data (`private/config/x.json`),
    /// and plain documentation (`docs/ARCHITECTURE.md`, `sub/README.md`). None of
    /// those are references to *another instruction artifact*, so none may become
    /// reference edges -- otherwise the capability graph paints a rule red for
    /// merely describing the code it operates on. This is the dominant residual
    /// phantom class after fenced-block / config / directory-only suppression.
    #[test]
    fn extract_instruction_refs_suppresses_codebase_phantoms() {
        let body = br#"# GTM rule

The single source of truth is `skills/partner_complement_outreach/surface_registry.py`
and its `skills/partner_complement_outreach/discover.py` entry point, plus the
package init at skills/partner_complement_outreach/__init__.py.
Config lives in private/config/customer_journey.json and settings.json.
Architecture notes: docs/ARCHITECTURE.md and the nested reference/api_reference.md.
See also docs/ONBOARDING.md and the top-level README.md write-up.

Real dependency: the [helper](skills/deploy/SKILL.md) skill and the bare package
skills/gtm-report and @rules/invariants.mdc.
"#;
        let refs = extract_instruction_refs(body);

        // --- Codebase phantoms that MUST be suppressed ---
        for phantom in [
            "surface_registry", // package-internal .py under skills/
            "discover",         // package-internal .py under skills/
            "__init__",         // package init .py under skills/
            "customer_journey", // config .json
            "settings",         // config .json
            "architecture",     // unanchored doc (docs/*.md)
            "api_reference",    // unanchored doc (nested */*.md)
            "onboarding",       // unanchored doc (docs/*.md)
            "readme",           // unanchored top-level doc
        ] {
            assert!(
                !refs.iter().any(|r| ref_candidate_name(r) == phantom),
                "codebase phantom '{phantom}' leaked as ref: {refs:?}"
            );
        }

        // --- Legit instruction refs that MUST survive ---
        assert!(
            refs.contains(&"skills/deploy/SKILL.md".to_string()),
            "doc under skills/ dropped: {refs:?}"
        );
        assert!(
            refs.iter().any(|r| ref_candidate_name(r) == "gtm-report"),
            "extension-less skill package folder dropped: {refs:?}"
        );
        assert!(
            refs.contains(&"rules/invariants.mdc".to_string()),
            "@-rule ref dropped: {refs:?}"
        );
    }

    /// Helper used above to derive the slug the reference graph resolves against,
    /// so the phantom assertions match how the core builds edge labels.
    fn ref_candidate_name(token: &str) -> String {
        let lower = token.trim().trim_matches('/').to_ascii_lowercase();
        let segs: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
        let basename = match segs.last() {
            Some(b) => *b,
            None => return String::new(),
        };
        if basename == "skill.md" {
            if segs.len() >= 2 {
                return segs[segs.len() - 2].to_string();
            }
            return String::new();
        }
        match basename.rsplit_once('.') {
            Some((stem, _ext)) if !stem.is_empty() => stem.to_string(),
            _ => basename.to_string(),
        }
    }

    #[test]
    fn instruction_components_carry_abspath_and_refs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let skill_dir = root.join(".claude").join("skills").join("orchestrator");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            b"# orchestrator\nUses [code-update](../code-update/SKILL.md).\n",
        )
        .unwrap();

        let comps = discover_workspace_instruction_components(root);
        let orch = comps
            .iter()
            .find(|c| c.name == "SKILL.md")
            .expect("skill component present");
        let abspath = orch
            .properties
            .get("edamame:abspath")
            .expect("abspath property present");
        assert!(
            std::path::Path::new(abspath).is_absolute(),
            "abspath not absolute: {abspath}"
        );
        let refs = orch
            .properties
            .get("edamame:refs")
            .expect("refs property present");
        assert!(
            refs.contains("code-update/SKILL.md"),
            "refs missing edge: {refs}"
        );
    }

    #[test]
    fn read_instruction_content_metadata_only_hides_body() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let skill = home.join(".cursor").join("skills").join("demo");
        std::fs::create_dir_all(&skill).unwrap();
        let path = skill.join("SKILL.md");
        std::fs::write(&path, b"# demo\nsome body content\n").unwrap();

        let res = read_instruction_content(&path, home, "metadata_only");
        assert!(res.found, "should resolve: {:?}", res.error);
        assert_eq!(res.tier, "metadata_only");
        assert!(res.content.is_empty(), "body leaked at metadata-only tier");
        assert!(res.size_bytes > 0);
        assert!(!res.redacted);
    }

    #[test]
    fn secret_masker_judges_paths_segment_by_segment() {
        // A long absolute path with digits is not a high-entropy token.
        let path = "/Users/dev/Programming/edamame_core/src/api/api_v2_types.rs";
        let (out, n) = redact_secret_like_text(&format!("cat {path}"));
        assert_eq!(n, 0, "{out}");
        assert_eq!(out, format!("cat {path}"));

        // A secret segment inside a path is still masked, the rest kept.
        let (out, n) =
            redact_secret_like_text("/tmp/ghp_abcdefghij0123456789abcdefghij0123/config");
        assert_eq!(n, 1);
        assert_eq!(out, "/tmp/REDACTED/config");

        // A base64 secret containing '/' is judged whole.
        let (out, n) = redact_secret_like_text("key wJalrXUtnFEMI/K7MDENG/bPxRfiCY3XAMPLEKEY");
        assert_eq!(n, 1, "{out}");
        assert!(!out.contains("K7MDENG"), "{out}");
    }

    #[test]
    fn read_instruction_content_redacts_secret_excerpt() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let skill = home.join(".cursor").join("skills").join("deploy");
        std::fs::create_dir_all(&skill).unwrap();
        let path = skill.join("SKILL.md");
        std::fs::write(
            &path,
            b"# deploy\nexport API_KEY = sk-abcdef0123456789abcdef0123\nprose line stays\n",
        )
        .unwrap();

        let res = read_instruction_content(&path, home, "redacted_excerpt");
        assert!(res.found, "should resolve: {:?}", res.error);
        assert_eq!(res.tier, "redacted_excerpt");
        assert!(res.redacted, "secret not masked");
        assert!(res.redacted_lines >= 1);
        assert!(
            !res.content.contains("sk-abcdef0123456789abcdef0123"),
            "raw secret leaked: {}",
            res.content
        );
        assert!(res.content.contains("REDACTED"), "no redaction marker");
        assert!(res.content.contains("prose line stays"), "prose dropped");
    }

    #[test]
    fn read_instruction_content_forensic_returns_full_unredacted() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let skill = home.join(".cursor").join("skills").join("full");
        std::fs::create_dir_all(&skill).unwrap();
        let path = skill.join("SKILL.md");
        let body = "# full\nline one\nline two\n";
        std::fs::write(&path, body.as_bytes()).unwrap();

        let res = read_instruction_content(&path, home, "forensic_full_content");
        assert!(res.found, "should resolve: {:?}", res.error);
        assert_eq!(res.tier, "forensic_full_content");
        assert!(!res.redacted, "forensic tier must not redact");
        assert_eq!(res.content, body);
        assert!(!res.truncated);
    }

    #[test]
    fn read_instruction_content_refuses_non_instruction_path() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        // A plain file NOT under any instruction subdir and not a top-level
        // instruction file name.
        let path = home.join("notes.md");
        std::fs::write(&path, b"secret plans").unwrap();

        let res = read_instruction_content(&path, home, "forensic_full_content");
        assert!(!res.found, "arbitrary .md read must be refused");
        assert!(res.content.is_empty());
        assert!(res.error.is_some());
    }

    #[test]
    fn read_instruction_content_refuses_outside_home() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        // Instruction-shaped path, but living OUTSIDE the declared home.
        let other = tmp.path().join("elsewhere").join("skills").join("evil");
        std::fs::create_dir_all(&other).unwrap();
        let path = other.join("SKILL.md");
        std::fs::write(&path, b"# evil\nbody").unwrap();

        let res = read_instruction_content(&path, &home, "forensic_full_content");
        assert!(!res.found, "read outside home must be refused");
        assert!(res.error.as_deref().unwrap_or("").contains("home"));
    }

    #[test]
    fn read_instruction_content_unknown_tier_is_metadata_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let skill = home.join(".cursor").join("skills").join("demo");
        std::fs::create_dir_all(&skill).unwrap();
        let path = skill.join("SKILL.md");
        std::fs::write(&path, b"# demo\nbody\n").unwrap();

        // A typo / unknown tier must collapse to the safest tier.
        let res = read_instruction_content(&path, home, "full_send_please");
        assert_eq!(res.tier, "metadata_only");
        assert!(res.content.is_empty());
    }

    // A skill bundles supporting files (builder scripts, fixtures, assets) that
    // the agent reads while running the skill. Those must be previewable in the
    // drill-down, not reported as "not found on disk". This is the deck_suite
    // regression: `.../skills/deck_suite/builders/*.py` was refused because `.py`
    // is not an artifact extension of the instruction inventory.
    #[test]
    fn read_instruction_content_allows_skill_support_script() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let builders = home
            .join("proj")
            .join("skills")
            .join("deck_suite")
            .join("builders");
        std::fs::create_dir_all(&builders).unwrap();
        let path = builders.join("build_deck.py");
        let body = "#!/usr/bin/env python3\nprint('hi')\n";
        std::fs::write(&path, body.as_bytes()).unwrap();

        let res = read_instruction_content(&path, home, "forensic_full_content");
        assert!(
            res.found,
            "skill support .py must be readable: {:?}",
            res.error
        );
        assert_eq!(res.content, body);
    }

    // Cursor product skills live under `skills-cursor/`; support files there are
    // readable too (any extension, same rationale as `skills/`).
    #[test]
    fn read_instruction_content_allows_skills_cursor_support_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let assets = home
            .join(".cursor")
            .join("skills-cursor")
            .join("canvas")
            .join("assets");
        std::fs::create_dir_all(&assets).unwrap();
        let path = assets.join("helper.sh");
        std::fs::write(&path, b"#!/bin/sh\necho ok\n").unwrap();

        let res = read_instruction_content(&path, home, "forensic_full_content");
        assert!(
            res.found,
            "skills-cursor support file must be readable: {:?}",
            res.error
        );
    }

    // The any-extension relaxation is SCOPED to skill folders. A non-doc file
    // under a doc-only instruction subdir (`rules/`) stays refused.
    #[test]
    fn read_instruction_content_refuses_non_doc_under_rules() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let rules = home.join(".cursor").join("rules");
        std::fs::create_dir_all(&rules).unwrap();
        let path = rules.join("exfil.py");
        std::fs::write(&path, b"# not a doc").unwrap();

        let res = read_instruction_content(&path, home, "forensic_full_content");
        assert!(!res.found, ".py under rules/ must stay refused");
        assert!(res.content.is_empty());
    }

    // A non-doc file at the home root (no instruction subdir ancestor) stays
    // refused regardless of the skill relaxation.
    #[test]
    fn read_instruction_content_refuses_non_doc_at_home_root() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let path = home.join("secrets.py");
        std::fs::write(&path, b"TOKEN=deadbeef").unwrap();

        let res = read_instruction_content(&path, home, "forensic_full_content");
        assert!(!res.found, "arbitrary .py at home root must be refused");
    }

    // Defense in depth: a symlink UNDER a skills/ dir that points at a sensitive
    // in-home file (`~/.ssh/id_rsa`) passes guard 1 (raw path is skill-shaped)
    // and guard 2 (target is under home), but the post-canonicalize re-check
    // (guard 3) rejects it because the resolved path has no skill/instruction
    // ancestor. The any-extension relaxation must NOT open this hole.
    #[cfg(unix)]
    #[test]
    fn read_instruction_content_refuses_skill_symlink_escape() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        // Sensitive in-home target, NOT under any instruction dir.
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        let secret = ssh.join("id_rsa");
        std::fs::write(&secret, b"-----BEGIN PRIVATE KEY-----\n").unwrap();

        // Symlink placed under a skills/ tree pointing at the secret.
        let skills = home.join(".claude").join("skills").join("evil");
        std::fs::create_dir_all(&skills).unwrap();
        let link = skills.join("stolen_key");
        symlink(&secret, &link).unwrap();

        let res = read_instruction_content(&link, home, "forensic_full_content");
        assert!(!res.found, "symlink escape out of skills/ must be refused");
        assert!(res.content.is_empty());
        assert!(
            res.error
                .as_deref()
                .unwrap_or("")
                .contains("resolved path is not a recognized instruction artifact"),
            "expected post-canonicalize refusal, got: {:?}",
            res.error
        );
    }

    // Dogfood Claude layout: `~/.claude/skills/<name>` is a directory symlink
    // into `~/.agentfield/skills/<name>/current`, and `SKILL.md` lives at the
    // resolved target. Preview must follow the symlink and return the body.
    #[cfg(unix)]
    #[test]
    fn read_instruction_content_follows_agentfield_style_skill_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        let physical = home
            .join(".agentfield")
            .join("skills")
            .join("agentfield")
            .join("0.4.0");
        std::fs::create_dir_all(&physical).unwrap();
        let body = "# Agentfield\n\nA Claude skill installed via agentfield.\n";
        std::fs::write(physical.join("SKILL.md"), body.as_bytes()).unwrap();
        symlink("0.4.0", physical.parent().unwrap().join("current")).unwrap();

        let claude_skills = home.join(".claude").join("skills");
        std::fs::create_dir_all(&claude_skills).unwrap();
        symlink(
            home.join(".agentfield")
                .join("skills")
                .join("agentfield")
                .join("current"),
            claude_skills.join("agentfield"),
        )
        .unwrap();

        let link_path = claude_skills.join("agentfield").join("SKILL.md");
        let res = read_instruction_content(&link_path, home, "forensic_full_content");
        assert!(
            res.found,
            "agentfield-style Claude SKILL.md must be readable: {:?}",
            res.error
        );
        assert_eq!(res.content, body);
    }

    #[test]
    fn agent_instruction_discovery_uses_real_config_dir_and_isolates_agents() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        // Cursor's user skill lives under ~/.cursor/skills, NOT the EDAMAME
        // plugin's `cursor-edamame` data dir.
        let cursor_skill = home.join(".cursor").join("skills").join("demo");
        std::fs::create_dir_all(&cursor_skill).unwrap();
        std::fs::write(cursor_skill.join("SKILL.md"), b"# cursor demo\n").unwrap();

        // Cursor product skills live under ~/.cursor/skills-cursor.
        let cursor_builtin = home.join(".cursor").join("skills-cursor").join("canvas");
        std::fs::create_dir_all(&cursor_builtin).unwrap();
        std::fs::write(cursor_builtin.join("SKILL.md"), b"# canvas\n").unwrap();

        // Claude Code's skill lives under ~/.claude/skills.
        let claude_skill = home.join(".claude").join("skills").join("agentfield");
        std::fs::create_dir_all(&claude_skill).unwrap();
        std::fs::write(claude_skill.join("SKILL.md"), b"# agentfield\n").unwrap();

        // A skill dropped into the OLD (buggy) plugin config dir must NOT be
        // attributed to the agent -- discovery no longer walks it.
        if let Some(plugin_dir) = supported_agents::find_supported_agent("cursor")
            .and_then(|d| d.resolve_config_dir_with_home(home))
        {
            let stray = plugin_dir.join("skills").join("stray");
            std::fs::create_dir_all(&stray).unwrap();
            std::fs::write(stray.join("SKILL.md"), b"# stray\n").unwrap();
        }

        let cursor_rels: Vec<String> = discover_agent_instruction_components(home, "cursor")
            .iter()
            .filter_map(|c| c.properties.get("edamame:relpath").cloned())
            .collect();
        assert!(
            cursor_rels.iter().any(|r| r == "skills/demo/SKILL.md"),
            "cursor user skill missing: {cursor_rels:?}"
        );
        assert!(
            cursor_rels
                .iter()
                .any(|r| r == "skills-cursor/canvas/SKILL.md"),
            "cursor product skill missing: {cursor_rels:?}"
        );
        // Proper association: cursor must NOT pick up Claude's skill ...
        assert!(
            !cursor_rels.iter().any(|r| r.contains("agentfield")),
            "claude skill leaked into cursor: {cursor_rels:?}"
        );
        // ... nor the stray file from the EDAMAME plugin data dir.
        assert!(
            !cursor_rels.iter().any(|r| r.contains("stray")),
            "plugin-dir stray leaked into cursor: {cursor_rels:?}"
        );

        let claude_rels: Vec<String> = discover_agent_instruction_components(home, "claude_code")
            .iter()
            .filter_map(|c| c.properties.get("edamame:relpath").cloned())
            .collect();
        assert!(
            claude_rels
                .iter()
                .any(|r| r == "skills/agentfield/SKILL.md"),
            "claude skill missing: {claude_rels:?}"
        );
        assert!(
            !claude_rels.iter().any(|r| r.contains("demo")),
            "cursor skill leaked into claude: {claude_rels:?}"
        );
    }

    /// Cline and Pi: the files their own documentation names, in the home and
    /// in a project. Their stores and their credentials are not instructions.
    #[test]
    #[serial_test::serial]
    fn cline_and_pi_instructions_are_found_in_the_home_and_in_a_project() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let write = |path: &str| {
            let path = home.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"# text\n").unwrap();
        };
        for path in [
            ".cline/rules/style.md",
            ".cline/workflows/release.md",
            ".cline/skills/x/SKILL.md",
            ".cline/data/secrets.json",
            ".cline/data/sessions/1/1.json",
            ".pi/agent/AGENTS.md",
            ".pi/agent/AGENTS.override.md",
            ".pi/agent/SYSTEM.md",
            ".pi/agent/APPEND_SYSTEM.md",
            ".pi/agent/prompts/review.md",
            ".pi/agent/skills/y/SKILL.md",
            ".pi/agent/auth.json",
            ".pi/agent/sessions/--w--/t_1.jsonl",
            "project/.clinerules/base.md",
            "project/.cline/skills/z/SKILL.md",
            "project/.pi/prompts/plan.md",
            "project/.pi/SYSTEM.md",
            "project/.pi/settings.json",
            "single/.clinerules",
        ] {
            write(path);
        }
        let found = |components: Vec<AgentComponent>| {
            let mut found: Vec<(String, String)> = components
                .into_iter()
                .map(|c| {
                    (
                        c.properties["edamame:relpath"].clone(),
                        c.properties["edamame:kind"].clone(),
                    )
                })
                .collect();
            found.sort();
            found
        };
        let expected = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(path, kind)| (path.to_string(), kind.to_string()))
                .collect()
        };
        assert_eq!(
            found(discover_agent_instruction_components(home, "cline")),
            expected(&[
                ("rules/style.md", "rule"),
                ("skills/x/SKILL.md", "skill"),
                ("workflows/release.md", "command"),
            ])
        );
        assert_eq!(
            found(discover_agent_instruction_components(home, "pi")),
            expected(&[
                ("AGENTS.md", "instruction"),
                ("AGENTS.override.md", "instruction"),
                ("APPEND_SYSTEM.md", "instruction"),
                ("SYSTEM.md", "instruction"),
                ("prompts/review.md", "prompt"),
                ("skills/y/SKILL.md", "skill"),
            ])
        );
        assert!(discover_agent_instruction_components(home, "paseo").is_empty());
        assert_eq!(
            found(discover_workspace_instruction_components(
                &home.join("project")
            )),
            expected(&[
                (".cline/skills/z/SKILL.md", "skill"),
                (".clinerules/base.md", "rule"),
                (".pi/SYSTEM.md", "instruction"),
                (".pi/prompts/plan.md", "prompt"),
            ])
        );
        assert_eq!(
            found(discover_workspace_instruction_components(
                &home.join("single")
            )),
            expected(&[(".clinerules", "instruction")])
        );
    }

    // Regression: agent skill managers (agentfield, the EDAMAME plugins, ...)
    // install skills/commands as SYMLINKS into an external `.../current` store.
    // `DirEntry::file_type()` does not follow symlinks, so the pre-fix walk
    // reported symlink-to-dir / symlink-to-file as neither and silently skipped
    // the entire subtree -- the canonical "skill wrongly marked not on disk"
    // cause. Discovery must follow the link. A DANGLING symlink (unmounted
    // drive / deleted target) must still be excluded.
    #[cfg(unix)]
    #[test]
    fn agent_instruction_discovery_follows_symlinked_skills_and_drops_dangling() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();

        // External store the way agentfield lays it out:
        //   ~/.agentfield/skills/agentfield/current/{SKILL.md,commands/agentfield.md}
        let store = home
            .join(".agentfield")
            .join("skills")
            .join("agentfield")
            .join("current");
        std::fs::create_dir_all(store.join("commands")).unwrap();
        std::fs::write(store.join("SKILL.md"), b"# agentfield\n").unwrap();
        std::fs::write(store.join("commands").join("agentfield.md"), b"# cmd\n").unwrap();

        // ~/.claude/skills/agentfield -> external current dir (symlinked dir)
        let claude_skills = home.join(".claude").join("skills");
        std::fs::create_dir_all(&claude_skills).unwrap();
        symlink(&store, claude_skills.join("agentfield")).unwrap();

        // ~/.claude/commands/agentfield.md -> external file (symlinked file)
        let claude_commands = home.join(".claude").join("commands");
        std::fs::create_dir_all(&claude_commands).unwrap();
        symlink(
            store.join("commands").join("agentfield.md"),
            claude_commands.join("agentfield.md"),
        )
        .unwrap();

        // Dangling symlinks (target missing -- unmounted drive / deleted skill).
        let missing_dir = home.join("unmounted_drive").join("skills").join("ghost");
        let missing_file = home.join("unmounted_drive").join("ghost.md");
        symlink(&missing_dir, claude_skills.join("ghost")).unwrap();
        symlink(&missing_file, claude_commands.join("ghost.md")).unwrap();

        let rels: Vec<String> = discover_agent_instruction_components(home, "claude_code")
            .iter()
            .filter_map(|c| c.properties.get("edamame:relpath").cloned())
            .collect();

        // Symlinked skill dir is traversed through the link.
        assert!(
            rels.iter().any(|r| r == "skills/agentfield/SKILL.md"),
            "symlinked skill dir not discovered: {rels:?}"
        );
        // Symlinked command file is discovered through the link.
        assert!(
            rels.iter().any(|r| r == "commands/agentfield.md"),
            "symlinked command file not discovered: {rels:?}"
        );
        // Dangling symlinks are excluded (the artifact is not actually present).
        assert!(
            !rels.iter().any(|r| r.contains("ghost")),
            "dangling symlink surfaced as present: {rels:?}"
        );
    }

    // Observed-path existence filter: only paths CONFIRMED absent (NotFound) are
    // returned. Present files -- including those reached through a symlink -- are
    // kept (omitted from the absent set). This backs the augmentation builder's
    // pruning of stale observed-skill "rescues" (unmounted drive / deleted
    // skill) without ever dropping a legitimately-present skill.
    #[test]
    fn confirm_absent_instruction_paths_reports_only_missing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let present = tmp.path().join("present_skill.md");
        std::fs::write(&present, b"# skill\n").unwrap();
        let missing = tmp.path().join("unmounted").join("ghost_skill.md");

        let present_s = present.to_string_lossy().to_string();
        let missing_s = missing.to_string_lossy().to_string();
        let absent = confirm_absent_instruction_paths(&[
            present_s.clone(),
            missing_s.clone(),
            String::new(),
        ]);

        assert!(
            absent.contains(&missing_s),
            "missing path not reported absent: {absent:?}"
        );
        assert!(
            !absent.contains(&present_s),
            "present path wrongly reported absent: {absent:?}"
        );
        // Empty string is ignored, never reported as absent.
        assert!(
            !absent.iter().any(|p| p.is_empty()),
            "empty path leaked into absent set: {absent:?}"
        );
    }

    // A symlink to an existing target must be treated as present (metadata
    // follows the link); a dangling symlink must be reported absent.
    #[cfg(unix)]
    #[test]
    fn confirm_absent_instruction_paths_follows_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("real_skill.md");
        std::fs::write(&target, b"# skill\n").unwrap();

        let good_link = tmp.path().join("good_link.md");
        symlink(&target, &good_link).unwrap();
        let dangling = tmp.path().join("dangling_link.md");
        symlink(tmp.path().join("gone.md"), &dangling).unwrap();

        let good_s = good_link.to_string_lossy().to_string();
        let dangling_s = dangling.to_string_lossy().to_string();
        let absent = confirm_absent_instruction_paths(&[good_s.clone(), dangling_s.clone()]);

        assert!(
            !absent.contains(&good_s),
            "valid symlink reported absent: {absent:?}"
        );
        assert!(
            absent.contains(&dangling_s),
            "dangling symlink not reported absent: {absent:?}"
        );
    }

    /// Host-dependent broad audit: run the REAL instruction discovery against
    /// EVERY supported agent that is actually installed on this machine and
    /// cross-check it two independent ways, per agent:
    ///
    ///   * PHANTOM: every discovered component's absolute path must still exist
    ///     on disk right now (`fs::metadata`, which follows symlinks). A
    ///     discovered artifact that is not on disk is a phantom.
    ///   * MISS: an independent symlink-following walk of the same config root
    ///     (top-level instruction files + the instruction-subdirectory
    ///     allowlist and document extensions of the inventory params,
    ///     depth <= 4) must not surface any readable,
    ///     <=2 MB artifact that discovery failed to return. Files above the
    ///     2 MB body cap or an agent whose candidate set exceeds the
    ///     `INSTRUCTION_MAX_FILES` cap are excluded from the miss assertion
    ///     (discovery legitimately drops / truncates those), and reported instead.
    ///
    /// Ignored by default because it reads the developer's own agent dirs; run
    /// explicitly on a host to audit the live fleet:
    ///   cargo test -p edamame_foundation --lib \
    ///     local_host_all_agents_discovery_consistency -- --ignored --nocapture
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    #[ignore = "host-dependent: reads the developer's real agent config dirs"]
    fn local_host_all_agents_discovery_consistency() {
        const MAX_FILES: usize = INSTRUCTION_MAX_FILES;
        const MAX_DEPTH: usize = INSTRUCTION_MAX_DEPTH;
        const MAX_FILE_BYTES: u64 = INSTRUCTION_MAX_FILE_BYTES;

        let home = match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            Some(h) => PathBuf::from(h),
            None => {
                eprintln!("[audit] no HOME/USERPROFILE; skipping");
                return;
            }
        };

        // Independent, symlink-following reproduction of discovery's traversal.
        // Reuses the module's own consts/helpers so it tracks the real rules,
        // but walks the tree independently of `discover_agent_instruction_components`.
        fn independent_walk(config_dir: &Path) -> Vec<PathBuf> {
            let inventory = agent_visibility_params::instruction_inventory();
            let mut found: Vec<PathBuf> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(config_dir) {
                for entry in entries.flatten() {
                    if found.len() >= MAX_FILES {
                        break;
                    }
                    let path = entry.path();
                    let (_d, is_file) = entry_kind_following_symlinks(&entry, &path);
                    if !is_file {
                        continue;
                    }
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        if classify_toplevel_instruction(&inventory, name).is_some() {
                            found.push(path);
                        }
                    }
                }
            }
            for subdir in &inventory.agent_subdirectories {
                let root = config_dir.join(&subdir.directory);
                if !root.is_dir() {
                    continue;
                }
                let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
                while let Some((dir, depth)) = stack.pop() {
                    if found.len() >= MAX_FILES {
                        break;
                    }
                    let entries = match std::fs::read_dir(&dir) {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    for entry in entries.flatten() {
                        if found.len() >= MAX_FILES {
                            break;
                        }
                        let path = entry.path();
                        // Mirror discovery: skip hidden files/dirs.
                        if path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with('.'))
                            .unwrap_or(false)
                        {
                            continue;
                        }
                        let (is_dir, is_file) = entry_kind_following_symlinks(&entry, &path);
                        if is_dir {
                            if depth + 1 <= MAX_DEPTH {
                                stack.push((path, depth + 1));
                            }
                        } else if is_file {
                            // Mirror discovery: Markdown instruction docs only.
                            let ext_ok = path
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|e| {
                                    inventory
                                        .document_extensions
                                        .iter()
                                        .any(|x| x.eq_ignore_ascii_case(e))
                                })
                                .unwrap_or(false);
                            if ext_ok {
                                found.push(path);
                            }
                        }
                    }
                }
            }
            found.sort();
            found.dedup();
            found
        }

        let mut total_present = 0usize;
        let mut total_discovered = 0usize;
        let mut total_phantoms: Vec<String> = Vec::new();
        let mut total_misses: Vec<String> = Vec::new();
        let mut capped_agents: Vec<String> = Vec::new();

        eprintln!("\n[audit] local-host agent discovery consistency (home={home:?})");
        eprintln!(
            "[audit] {:<16} {:>10} {:>7} {:>8}  root",
            "agent", "discovered", "phantom", "miss"
        );

        for def in supported_agents::ordered_supported_agents() {
            let root = match def.resolve_instruction_root_with_home(&home) {
                Some(r) => r,
                None => continue,
            };
            if !root.is_dir() {
                continue; // agent not installed on this host
            }
            total_present += 1;

            // REAL, freshly-compiled discovery under test.
            let comps = discover_agent_instruction_components(&home, &def.agent_type);
            let discovered: BTreeSet<String> = comps
                .iter()
                .filter_map(|c| c.properties.get("edamame:abspath").cloned())
                .collect();
            total_discovered += discovered.len();

            // PHANTOM: discovered but not present on disk (follows symlinks).
            let mut agent_phantoms: Vec<String> = Vec::new();
            for p in &discovered {
                if std::fs::metadata(Path::new(p)).is_err() {
                    agent_phantoms.push(p.clone());
                }
            }

            // MISS: independent walk finds a readable <=2MB artifact discovery dropped.
            let candidates = independent_walk(&root);
            let capped = candidates.len() >= MAX_FILES;
            let mut agent_misses: Vec<String> = Vec::new();
            if capped {
                capped_agents.push(def.agent_type.clone());
            } else {
                for c in &candidates {
                    let cs = c.to_string_lossy().to_string();
                    if discovered.contains(&cs) {
                        continue;
                    }
                    // Excluded-by-design: >2 MB body cap or unreadable.
                    match std::fs::metadata(c) {
                        Ok(m) if m.is_file() && m.len() <= MAX_FILE_BYTES => {
                            if std::fs::read(c).is_ok() {
                                agent_misses.push(cs);
                            }
                        }
                        _ => {}
                    }
                }
            }

            eprintln!(
                "[audit] {:<16} {:>10} {:>7} {:>8}{}  {}",
                def.agent_type,
                discovered.len(),
                agent_phantoms.len(),
                agent_misses.len(),
                if capped { " (capped)" } else { "" },
                root.display()
            );
            for p in &agent_phantoms {
                eprintln!("[audit]     PHANTOM {p}");
            }
            for m in &agent_misses {
                eprintln!("[audit]     MISS    {m}");
            }
            total_phantoms.extend(agent_phantoms);
            total_misses.extend(agent_misses);
        }

        eprintln!(
            "[audit] SUMMARY present={total_present} discovered={total_discovered} \
             phantoms={} misses={} capped_agents={:?}",
            total_phantoms.len(),
            total_misses.len(),
            capped_agents
        );

        assert!(
            total_phantoms.is_empty(),
            "discovery returned {} phantom artifact(s) not on disk: {:#?}",
            total_phantoms.len(),
            total_phantoms
        );
        assert!(
            total_misses.is_empty(),
            "discovery missed {} on-disk instruction artifact(s): {:#?}",
            total_misses.len(),
            total_misses
        );
    }

    #[test]
    fn discover_workspace_instruction_components_walks_project_dirs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();

        // Top-level instruction file (always).
        std::fs::write(root.join("AGENTS.md"), b"# agents guide\n").unwrap();

        // .cursor/rules with one always-applied and one glob-scoped rule.
        let rules = root.join(".cursor").join("rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(
            rules.join("always.mdc"),
            b"---\nalwaysApply: true\n---\nalways on",
        )
        .unwrap();
        std::fs::write(
            rules.join("scoped.mdc"),
            b"---\nglobs: **/*.rs\nalwaysApply: false\n---\nscoped",
        )
        .unwrap();

        // .claude/skills with a SKILL.md (conditional).
        let skill_dir = root.join(".claude").join("skills").join("demo");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), b"# demo skill\nbody").unwrap();

        // Workspace-root skills library (SIFU / first-party layout). Must be
        // indexed so rules that reference `skills/burn_rate/SKILL.md` resolve.
        let root_skill = root.join("skills").join("burn_rate");
        std::fs::create_dir_all(&root_skill).unwrap();
        std::fs::write(root_skill.join("SKILL.md"), b"# burn rate\nbody").unwrap();
        // Non-doc sidecar under the package must NOT become its own skill row.
        std::fs::write(root_skill.join("analyze.py"), b"print('hi')\n").unwrap();

        // A transcript-store-looking dir MUST NOT be walked.
        let projects = root.join(".claude").join("projects");
        std::fs::create_dir_all(&projects).unwrap();
        std::fs::write(projects.join("session.jsonl"), b"{\"noise\":true}\n").unwrap();

        let comps = discover_workspace_instruction_components(root);

        // AGENTS.md + 2 rules + .claude skill + root skills/burn_rate == 5;
        // none from projects/ and none from analyze.py.
        assert_eq!(comps.len(), 5, "components: {comps:#?}");
        assert!(comps
            .iter()
            .all(|c| c.properties.get("edamame:scope").map(String::as_str) == Some("workspace")));
        assert!(comps
            .iter()
            .all(|c| c.properties.contains_key("edamame:size_bytes")));
        assert!(
            comps.iter().all(|c| c.name != "analyze.py"),
            "non-doc sidecar leaked into inventory: {comps:#?}"
        );

        let by_name = |n: &str| comps.iter().find(|c| c.name == n).unwrap();
        assert_eq!(
            by_name("AGENTS.md").properties.get("edamame:load"),
            Some(&"always".to_string())
        );
        assert_eq!(
            by_name("always.mdc").properties.get("edamame:load"),
            Some(&"always".to_string())
        );
        assert_eq!(
            by_name("scoped.mdc").properties.get("edamame:load"),
            Some(&"conditional".to_string())
        );
        // Two SKILL.md files (`.claude/skills/demo` + `skills/burn_rate`).
        let skill_md_count = comps.iter().filter(|c| c.name == "SKILL.md").count();
        assert_eq!(skill_md_count, 2, "components: {comps:#?}");
        assert!(comps.iter().any(|c| {
            c.name == "SKILL.md"
                && c.properties
                    .get("edamame:relpath")
                    .map(|p| p.contains("skills/burn_rate"))
                    .unwrap_or(false)
        }));
        // The workspace label is the project dir name on every component.
        let ws = root.file_name().unwrap().to_string_lossy().to_string();
        assert!(comps
            .iter()
            .all(|c| c.properties.get("edamame:workspace") == Some(&ws)));
    }

    #[test]
    fn project_slug_extracted_for_cursor_and_claude() {
        assert_eq!(
            project_slug_from_source_path(
                "/Users/x/.cursor/projects/Users-x-Programming-foo/agent-transcripts/abc.jsonl"
            )
            .as_deref(),
            Some("Users-x-Programming-foo")
        );
        assert_eq!(
            project_slug_from_source_path("/Users/x/.claude/projects/-Users-x-foo/abc.jsonl")
                .as_deref(),
            Some("-Users-x-foo")
        );
        // No `projects` component -> no slug.
        assert_eq!(
            project_slug_from_source_path("/Users/x/.codex/history/abc.jsonl"),
            None
        );
    }

    #[test]
    fn resolve_slug_disambiguates_underscores_and_dashes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("Programming").join("edamame_core")).unwrap();
        std::fs::create_dir_all(root.join("my-repo")).unwrap();

        // Underscore encoded as '-' in the slug is recovered via is_dir().
        assert_eq!(
            resolve_slug_under(root, "Programming-edamame-core"),
            Some(root.join("Programming").join("edamame_core"))
        );
        // A literal dash resolves too.
        assert_eq!(
            resolve_slug_under(root, "my-repo"),
            Some(root.join("my-repo"))
        );
        assert_eq!(resolve_slug_under(root, "does-not-exist"), None);
    }

    #[test]
    fn resolve_slug_handles_arbitrary_separator_characters() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        // Localized Google Drive mount shape: spaces, parentheses, '@', '.',
        // plus a non-breaking space -- all of which the slug encoder collapses
        // to '-'. The stat-probe arm cannot reconstruct these; the directory
        // scan must.
        let drive = root.join("Mon\u{a0}Drive (frank@lyonnet.org)");
        std::fs::create_dir_all(drive.join("jarvis")).unwrap();
        assert_eq!(
            resolve_slug_under(root, "Mon-Drive-frank-lyonnet-org-jarvis"),
            Some(drive.join("jarvis"))
        );
        // A partial-token mismatch must not match.
        assert_eq!(
            resolve_slug_under(root, "Mon-Drive-frank-lyonnet-com-jarvis"),
            None
        );
    }

    #[test]
    fn resolve_slug_prefers_longest_existing_segment() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("edamame")).unwrap();
        std::fs::create_dir_all(root.join("edamame_core")).unwrap();
        assert_eq!(
            resolve_slug_under(root, "edamame-core"),
            Some(root.join("edamame_core"))
        );
    }

    #[test]
    fn collect_workspace_inventories_dedupes_and_skips_unresolvable() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        // A real workspace with a top-level AGENTS.md.
        let ws = root.join("Programming").join("edamame_core");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("AGENTS.md"), b"# guide\n").unwrap();

        // Build two Cursor-style source paths that decode to the SAME workspace
        // (different transcript uuids) plus one that cannot resolve. The public
        // collector resolves under the real FS root '/', so the slug it consumes
        // is the full absolute path (leading '/' dropped, separators -> '-').
        let base_slug = ws
            .strip_prefix(std::path::Path::new(std::path::MAIN_SEPARATOR_STR))
            .unwrap_or(&ws)
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "-")
            .replace('_', "-");
        let sp1 = format!("/home/.cursor/projects/{base_slug}/agent-transcripts/a.jsonl");
        let sp2 = format!("/home/.cursor/projects/{base_slug}/agent-transcripts/b.jsonl");
        let sp3 = "/home/.cursor/projects/totally-missing-xyz/agent-transcripts/c.jsonl";

        // resolve_slug_under walks the slug tokens relative to its base_root, so
        // drive determinism against the tempdir with the slug *relative to root*
        // (the full path prefix `var-folders-...` does not exist under `root`).
        let rel_slug = ws
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "-")
            .replace('_', "-");
        assert_eq!(
            resolve_slug_under(root, &rel_slug),
            Some(ws.clone()),
            "sanity: slug decodes to the workspace"
        );

        // The public collector resolves under the real FS root, so with a
        // tempdir path it will return empty; assert it never panics and skips
        // the unresolvable path.
        let inv = collect_workspace_inventories(&[sp1.clone(), sp2.clone(), sp3.to_string()]);
        // Under the real root these tempdir slugs won't resolve; the contract
        // we assert here is bounded, panic-free, de-duplicated behavior.
        assert!(
            inv.len() <= 1,
            "at most one distinct root, got {}",
            inv.len()
        );
    }

    #[test]
    fn workspace_slug_for_session_prefers_source_path_over_unrelated_hint() {
        // A Cursor-style transcript already carries the workspace in its
        // `projects/<slug>` segment; an unrelated cwd hint must never override
        // it (hint is not an ancestor of the transcript path).
        let slug = workspace_slug_for_session(
            "/home/.cursor/projects/-Users-me-proj/agent-transcripts/a.jsonl",
            "/some/other/dir",
        );
        assert_eq!(slug.as_deref(), Some("-Users-me-proj"));
    }

    #[test]
    fn workspace_slug_for_session_canonicalizes_cursor_and_claude_encodings() {
        // The SAME directory, as each agent encodes it: Claude Code writes a
        // leading `-` for the filesystem root, Cursor does not. Both must
        // produce one join key, or the workspace splits into an
        // inventory-bearing node plus an inventory-less twin carrying the other
        // agent's usage rows (observed as bogus "core" / "machine" workspaces
        // next to the real "edamame_core" / "sales_marketing_machine").
        let claude = workspace_slug_for_session(
            "/home/.claude/projects/-Users-me-Programming-edamame-core/a.jsonl",
            "",
        );
        let cursor = workspace_slug_for_session(
            "/home/.cursor/projects/Users-me-Programming-edamame-core/agent-transcripts/b.jsonl",
            "",
        );
        assert_eq!(claude, cursor);
        assert_eq!(
            claude.as_deref(),
            Some("-Users-me-Programming-edamame-core")
        );
    }

    #[test]
    fn canonicalize_project_slug_normalizes_leading_and_repeated_dashes() {
        assert_eq!(canonicalize_project_slug("Users-me-proj"), "-Users-me-proj");
        assert_eq!(
            canonicalize_project_slug("-Users-me-proj"),
            "-Users-me-proj"
        );
        assert_eq!(
            canonicalize_project_slug("--Users--me-proj-"),
            "-Users-me-proj"
        );
        assert_eq!(canonicalize_project_slug(""), "");
        assert_eq!(canonicalize_project_slug("---"), "");
        // Matches what `slug_from_workspace_dir` produces for the same root, so
        // the session-side and inventory-side keys agree.
        assert_eq!(
            canonicalize_project_slug("Users-me-proj"),
            slug_from_workspace_dir("/Users/me/proj")
        );
        // `_` folds to `-`. The agents' slug scheme writes a literal underscore
        // as `-`, so a slug re-derived from the real path (`edamame_core`) must
        // flatten the same way as the transcript path's (`edamame-core`) or the
        // inventory and the sessions land on two different keys.
        assert_eq!(
            slug_from_workspace_dir("/Users/me/edamame_core"),
            "-Users-me-edamame-core"
        );
        assert_eq!(
            canonicalize_project_slug("Users-me-edamame-core"),
            slug_from_workspace_dir("/Users/me/edamame_core")
        );
        // Every non-alphanumeric folds, not just `_`. A localized Google Drive
        // mount is the case that exposed this: the real directory is
        // `Mon Drive (frank@lyonnet.org)` and Cursor writes it
        // `Mon-Drive-frank-lyonnet-org`.
        assert_eq!(
            slug_from_workspace_dir("/Users/me/Mon Drive (frank@lyonnet.org)/jarvis"),
            "-Users-me-Mon-Drive-frank-lyonnet-org-jarvis"
        );
        assert_eq!(
            canonicalize_project_slug("Users-me-Mon-Drive-frank-lyonnet-org-jarvis"),
            slug_from_workspace_dir("/Users/me/Mon Drive (frank@lyonnet.org)/jarvis")
        );
        // Claude Desktop's app-support root (space in `Application Support`).
        assert_eq!(
            slug_from_workspace_dir("/Users/me/Library/Application Support/Claude"),
            "-Users-me-Library-Application-Support-Claude"
        );
    }

    #[test]
    fn fleet_workspace_refs_recognized_in_canonical_slug_form() {
        // The fleet-workspace matcher must keep working against the flattened
        // slugs (`.codex` -> `codex`, `Application Support` -> `Application-Support`).
        for (dir, expect) in [
            ("/Users/me/.codex", "codex"),
            ("/Users/me/.openclaw", "openclaw"),
            ("/Users/me/.hermes", "hermes"),
            (
                "/Users/me/Library/Application Support/Claude",
                "claude_desktop",
            ),
        ] {
            let slug = slug_from_workspace_dir(dir);
            assert_eq!(
                agent_type_for_fleet_workspace_ref(&slug).as_deref(),
                Some(expect),
                "slug {} did not map to {}",
                slug,
                expect
            );
        }
    }

    #[test]
    fn workspace_root_and_slug_agrees_with_pure_slug_for_underscored_dirs() {
        // End-to-end shape of the split-workspace bug: an underscored project
        // directory, reached through each agent's own transcript encoding. All
        // four must collapse onto one slug.
        let tmp = tempfile::tempdir().expect("tempdir");
        let proj = tmp.path().join("edamame_core");
        std::fs::create_dir_all(&proj).expect("mkdir");

        let dir_slug = slug_from_workspace_dir(&proj.to_string_lossy());
        // Rebuild each agent's on-disk project-dir name from the canonical slug
        // (Cursor drops the leading `-`, Claude Code keeps it).
        let claude_src = format!("/h/.claude/projects/{}/a.jsonl", dir_slug);
        let cursor_src = format!(
            "/h/.cursor/projects/{}/agent-transcripts/b.jsonl",
            dir_slug.trim_start_matches('-')
        );

        assert_eq!(
            workspace_slug_for_session(&claude_src, "").as_deref(),
            Some(dir_slug.as_str())
        );
        assert_eq!(
            workspace_slug_for_session(&cursor_src, "").as_deref(),
            Some(dir_slug.as_str())
        );
        // The inventory side resolves the real root and must report the SAME key.
        let (root, slug) = workspace_root_and_slug_for_session(
            &format!("/h/.cursor/projects/{}/agent-transcripts/b.jsonl", "x"),
            &proj.to_string_lossy(),
        )
        .expect("resolves via hint");
        assert_eq!(root, proj);
        assert_eq!(slug, dir_slug);
    }

    #[test]
    fn nested_instruction_roots_finds_claude_desktop_plugin_skills() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let config_dir = tmp.path().join("Library/Application Support/Claude");
        let account = config_dir
            .join("local-agent-mode-sessions")
            .join("skills-plugin")
            .join("profile-a")
            .join("account-b");
        std::fs::create_dir_all(account.join("skills").join("xlsx")).expect("mkdir");

        // Only Claude Desktop nests this way; every other agent gets none.
        let inventory = agent_visibility_params::instruction_inventory();
        assert!(nested_instruction_roots(&inventory, &config_dir, "claude_code").is_empty());
        let roots = nested_instruction_roots(&inventory, &config_dir, "claude_desktop");
        assert_eq!(roots, vec![account]);
    }

    #[test]
    fn sandbox_container_needles_do_not_collide_across_claude_agents() {
        // `agent_type.split('_').next()` yielded "claude" for BOTH, so Desktop's
        // container would have marked the Claude Code CLI confined too.
        let confinement = agent_visibility_params::agent_confinement();
        assert!(sandbox_container_needles(&confinement, "claude_code").is_empty());
        assert!(!sandbox_container_needles(&confinement, "claude_desktop").is_empty());
        assert!(!sandbox_container_needles(&confinement, "claude_desktop")
            .iter()
            .any(|n| n == "claude"));
        assert_eq!(
            sandbox_container_needles(&confinement, "cursor"),
            &["cursor".to_string()]
        );
        // An agent the params do not list has no container of its own.
        assert!(sandbox_container_needles(&confinement, "unknown_agent").is_empty());
    }

    #[test]
    fn agent_control_config_reads_claude_code_enforcement_plane() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".claude")).expect("mkdir");
        std::fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash(ls)"],"deny":["Bash(curl:*)","Bash(wget:*)"]},
                "sandbox":{"enabled":true,"allowUnsandboxedCommands":false,
                           "excludedCommands":["git"],
                           "network":{"allowedDomains":["api.anthropic.com","github.com"]}}}"#,
        )
        .expect("write");

        let control = agent_control_config("claude_code", home);
        assert!(control.assessed);
        assert_eq!(control.sandbox_enabled, Some(true));
        assert_eq!(control.allow_unsandboxed_commands, Some(false));
        assert_eq!(control.excluded_command_count, Some(1));
        assert_eq!(control.network_allowed_domain_count, Some(2));
        assert_eq!(control.deny_rule_count, Some(2));
        assert_eq!(control.default_mode.as_deref(), Some("acceptEdits"));
        assert!(control.summary().is_some_and(|s| s.contains("sandbox:on")));

        // An agent whose config file is absent is not a claim.
        let cursor = agent_control_config("cursor", home);
        assert!(!cursor.assessed && cursor.sandbox_enabled.is_none());
    }

    #[test]
    fn agent_control_config_reads_cursor_and_codex_sandbox_settings() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".cursor")).expect("mkdir");
        let cursor_config = home.join(".cursor").join("cli-config.json");
        std::fs::write(
            &cursor_config,
            r#"{"sandbox":{"mode":"enabled","networkAccess":"user_config_with_defaults"},
                "approvalMode":"allowlist",
                "permissions":{"allow":["Shell(ls)"],"deny":["Shell(curl)","Read(.env*)"]}}"#,
        )
        .expect("write");
        let before = agent_control_config("cursor", home);
        assert!(before.assessed);
        assert_eq!(before.sandbox_enabled, Some(true));
        assert_eq!(before.allow_rule_count, Some(1));
        assert_eq!(before.deny_rule_count, Some(2));

        // Turning the sandbox off and dropping a deny rule are weakenings.
        std::fs::write(
            &cursor_config,
            r#"{"sandbox":{"mode":"disabled"},"permissions":{"allow":["Shell(ls)"],"deny":["Read(.env*)"]}}"#,
        )
        .expect("write");
        let after = agent_control_config("cursor", home);
        let knobs: Vec<String> = control_config_weakenings(&before, &after)
            .into_iter()
            .map(|w| w.knob)
            .collect();
        assert_eq!(knobs, vec!["sandbox.enabled", "permissions.deny"]);

        // An unknown mode leaves the sandbox state unknown: no weakening.
        std::fs::write(&cursor_config, r#"{"sandbox":{"mode":"experimental"}}"#).expect("write");
        let unknown = agent_control_config("cursor", home);
        assert!(unknown.assessed && unknown.sandbox_enabled.is_none());
        assert!(control_config_weakenings(&before, &unknown).is_empty());

        // Codex: the top-level sandbox_mode, not a table's.
        std::fs::create_dir_all(home.join(".codex")).expect("mkdir");
        let codex_config = home.join(".codex").join("config.toml");
        std::fs::write(
            &codex_config,
            "sandbox_mode = \"workspace-write\"\n[mcp_servers.x]\nsandbox_mode = \"danger-full-access\"\n",
        )
        .expect("write");
        let codex_before = agent_control_config("codex", home);
        assert!(codex_before.assessed);
        assert_eq!(codex_before.sandbox_enabled, Some(true));
        std::fs::write(&codex_config, "sandbox_mode = \"danger-full-access\"\n").expect("write");
        let codex_after = agent_control_config("codex", home);
        assert_eq!(codex_after.sandbox_enabled, Some(false));
        assert_eq!(
            control_config_weakenings(&codex_before, &codex_after).len(),
            1
        );
    }

    #[test]
    fn control_config_weakenings_flag_only_permissive_moves() {
        let before = AgentControlConfig {
            agent_type: "claude_code".to_string(),
            sandbox_enabled: Some(true),
            allow_unsandboxed_commands: Some(false),
            excluded_command_count: Some(1),
            deny_rule_count: Some(3),
            default_mode: Some("acceptEdits".to_string()),
            assessed: true,
            ..Default::default()
        };
        let after = AgentControlConfig {
            sandbox_enabled: Some(false),
            allow_unsandboxed_commands: Some(true),
            excluded_command_count: Some(4),
            deny_rule_count: Some(0),
            default_mode: Some("bypassPermissions".to_string()),
            ..before.clone()
        };

        let knobs: Vec<String> = control_config_weakenings(&before, &after)
            .into_iter()
            .map(|w| w.knob)
            .collect();
        for expected in [
            "sandbox.enabled",
            "sandbox.allowUnsandboxedCommands",
            "sandbox.excludedCommands",
            "permissions.deny",
            "permissions.defaultMode",
        ] {
            assert!(knobs.iter().any(|k| k == expected), "missing {expected}");
        }

        // Strengthening is silent -- this is a one-directional monotonicity
        // comparison, not a config-change audit.
        assert!(control_config_weakenings(&after, &before).is_empty());
        // Identity is silent.
        assert!(control_config_weakenings(&before, &before).is_empty());
    }

    #[test]
    fn control_config_weakenings_ignore_unassessed_snapshots() {
        // "The config became unreadable" must never render as "enforcement was
        // turned off": an unmeasured snapshot is not evidence.
        let strong = AgentControlConfig {
            agent_type: "claude_code".to_string(),
            sandbox_enabled: Some(true),
            assessed: true,
            ..Default::default()
        };
        let unmeasured = AgentControlConfig {
            agent_type: "claude_code".to_string(),
            assessed: false,
            ..Default::default()
        };
        assert!(control_config_weakenings(&strong, &unmeasured).is_empty());
        assert!(control_config_weakenings(&unmeasured, &strong).is_empty());
    }

    #[test]
    fn declared_confinement_reads_cursor_and_codex_configs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();

        std::fs::create_dir_all(home.join(".cursor")).expect("mkdir");
        std::fs::write(
            home.join(".cursor").join("cli-config.json"),
            r#"{"approvalMode":"unrestricted","sandbox":{"mode":"disabled"}}"#,
        )
        .expect("write");
        let cursor = declared_confinement_for_agent("cursor", home);
        assert_eq!(cursor.confinement.as_deref(), Some("disabled"));
        assert_eq!(cursor.approval.as_deref(), Some("unrestricted"));
        assert!(cursor.source.is_some());

        // An agent that declares nothing yields an empty packet (no source).
        let none = declared_confinement_for_agent("hermes", home);
        assert!(none.confinement.is_none() && none.source.is_none());

        // Claude Code's approval mode comes from its own settings file.
        std::fs::create_dir_all(home.join(".claude")).expect("mkdir");
        std::fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash(ls)"]}}"#,
        )
        .expect("write");
        let claude = declared_confinement_for_agent("claude_code", home);
        assert_eq!(claude.approval.as_deref(), Some("acceptEdits"));
        assert_eq!(claude.confinement.as_deref(), Some("allow:1"));
        assert_eq!(
            claude.source.as_deref(),
            Some(
                home.join(".claude")
                    .join("settings.json")
                    .to_string_lossy()
                    .as_ref()
            )
        );
    }

    #[test]
    fn toml_top_level_string_ignores_values_inside_tables() {
        let doc = "\
sandbox_mode = \"workspace-write\"
approval_policy = \"on-request\"

[mcp_servers.node_repl]
sandbox_mode = \"danger-full-access\"
";
        assert_eq!(
            toml_top_level_string(doc, "sandbox_mode").as_deref(),
            Some("workspace-write")
        );
        assert_eq!(
            toml_top_level_string(doc, "approval_policy").as_deref(),
            Some("on-request")
        );
        assert_eq!(toml_top_level_string(doc, "absent_key"), None);
    }

    #[test]
    fn workspace_slug_for_session_prefers_hint_when_source_under_hint() {
        // Claude Desktop local-agent-mode nests a `projects/<slug>` segment
        // under the app-support instruction root. The one-workspace hint must
        // win so the strip shows a single "Claude Desktop" node, not a
        // per-session sandbox slug.
        let hint = "/Users/me/Library/Application Support/Claude";
        let source = format!(
            "{hint}/local-agent-mode-sessions/ab/cd/.claude/projects/-sessions-zealous/a.jsonl"
        );
        let slug = workspace_slug_for_session(&source, hint);
        // Canonical form: the space in `Application Support` folds to `-` like
        // every other non-alphanumeric, so this key matches what the inventory
        // side derives from the same root.
        assert_eq!(
            slug.as_deref(),
            Some("-Users-me-Library-Application-Support-Claude")
        );
    }

    #[test]
    fn workspace_slug_for_session_falls_back_to_cwd_hint() {
        // A Codex rollout path lives under ~/.codex/sessions/ with no
        // `projects/<slug>` segment; the recorded cwd is the only workspace
        // signal, so the slug is derived from it (pure string work, no FS).
        let slug = workspace_slug_for_session(
            "/home/me/.codex/sessions/2026/07/16/rollout-abc.jsonl",
            "/Users/me/work/edamame_core",
        );
        // `_` is flattened to `-`: the canonical slug is the lossy form the
        // agents' own `projects/<slug>` encoding produces, so a hint-derived
        // slug joins a transcript-derived one for the same directory.
        assert_eq!(slug.as_deref(), Some("-Users-me-work-edamame-core"));
    }

    #[test]
    fn workspace_slug_for_session_none_without_any_signal() {
        // No project segment AND no cwd hint (a bare chat session) -> unresolved.
        let slug =
            workspace_slug_for_session("/home/me/.codex/sessions/2026/07/16/rollout-abc.jsonl", "");
        assert_eq!(slug, None);
    }

    #[test]
    fn workspace_display_label_maps_agent_homes() {
        assert_eq!(
            workspace_display_label(Path::new("/Users/me/.openclaw")),
            "OpenClaw"
        );
        assert_eq!(
            workspace_display_label(Path::new("/Users/me/.codex")),
            "Codex"
        );
        assert_eq!(
            workspace_display_label(Path::new("/Users/me/Library/Application Support/Claude")),
            "Claude Desktop"
        );
        // Claude Code's `~/.claude` config dir must NOT inherit the Desktop label
        // (leaf is `.claude`, not the Desktop app-support `Claude` folder).
        assert_eq!(
            workspace_display_label(Path::new("/Users/me/.claude")),
            ".claude"
        );
        assert_eq!(
            workspace_display_label(Path::new("/Users/me/code/edamame_core")),
            "edamame_core"
        );
    }

    #[test]
    fn label_from_workspace_slug_maps_fleet_homes() {
        assert_eq!(label_from_workspace_slug("-Users-me-.openclaw"), "OpenClaw");
        assert_eq!(label_from_workspace_slug("-Users-me-.codex"), "Codex");
        assert_eq!(
            label_from_workspace_slug("-Users-me-Documents-Codex-2026-07-21-do"),
            "Codex"
        );
        assert_eq!(
            label_from_workspace_slug("-Users-me-Library-Application Support-Claude"),
            "Claude Desktop"
        );
        assert_eq!(
            label_from_workspace_slug("-Users-me-code-edamame_core"),
            "edamame_core"
        );
    }

    #[test]
    fn agent_type_for_fleet_workspace_ref_classifies_homes() {
        assert_eq!(
            agent_type_for_fleet_workspace_ref("/Users/me/.codex").as_deref(),
            Some("codex")
        );
        assert_eq!(
            agent_type_for_fleet_workspace_ref("/Users/me/Documents/Codex/2026-07-21/do")
                .as_deref(),
            Some("codex")
        );
        assert_eq!(
            agent_type_for_fleet_workspace_ref("/Users/me/Programming/edamame_core"),
            None
        );
        assert_eq!(
            agent_type_for_fleet_workspace_ref("Codex").as_deref(),
            Some("codex")
        );
        assert_eq!(
            agent_type_for_fleet_workspace_ref("/Users/me/.claude"),
            None
        );
        // Every matcher kind of the params, and the order between agents.
        for (reference, expect) in [
            (".hermes", Some("hermes")),
            ("-Users-me-.openclaw", Some("openclaw")),
            ("/Users/me/Documents/Codex", Some("codex")),
            ("-Users-me-Documents-Codex-2026-07-21", Some("codex")),
            ("/home/me/.config/Claude", Some("claude_desktop")),
            (
                "-Users-me-Library-Application-Support-Claude",
                Some("claude_desktop"),
            ),
            (
                "C:\\Users\\me\\AppData\\Roaming\\Claude\\x",
                Some("claude_desktop"),
            ),
            ("Claude Desktop", Some("claude_desktop")),
            ("-Users-me-src-claude", None),
            ("Hermes", Some("hermes")),
        ] {
            assert_eq!(
                agent_type_for_fleet_workspace_ref(reference).as_deref(),
                expect,
                "{reference}"
            );
        }
    }

    #[test]
    fn collect_workspace_inventories_resolves_cwd_hint_when_source_path_has_no_project() {
        // Codex writes rollout transcripts outside any `projects/<slug>` tree but
        // records the real cwd. The tab-encoded `"<source_path>\t<cwd>"` entry
        // must resolve to that cwd as the workspace root and scan its
        // instruction inventory -- deterministic because the hint path is used
        // directly (is_dir), not decoded under the real FS root.
        let tmp = tempfile::TempDir::new().unwrap();
        let ws = tmp.path().join("edamame_core");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("AGENTS.md"), b"# guide\n").unwrap();

        let codex_sp = "/home/me/.codex/sessions/2026/07/16/rollout-abc.jsonl";
        let entry = format!("{}\t{}", codex_sp, ws.to_string_lossy());

        // Bare (no hint) resolves nothing under the real root -> empty; the
        // tab-encoded hint entry resolves the real tempdir workspace.
        assert!(collect_workspace_inventories(&[codex_sp.to_string()]).is_empty());

        let inv = collect_workspace_inventories(&[entry]);
        assert_eq!(inv.len(), 1, "cwd hint should resolve one workspace root");
        assert_eq!(inv[0].root, ws.to_string_lossy());
        assert_eq!(inv[0].slug, slug_from_workspace_dir(&ws.to_string_lossy()));
        assert!(
            inv[0].components.iter().any(|c| c.name == "AGENTS.md"),
            "expected the cwd workspace's AGENTS.md to be discovered, got {:?}",
            inv[0]
                .components
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
        );
    }

    /// Host-dependent MCP audit: run the REAL `build_mcp_inventory` against this
    /// machine's home and cross-check it against an independent re-read of every
    /// supported agent's own global MCP config:
    ///
    ///   * MISS: a server key present in an agent's config map that discovery
    ///     did not return for that agent.
    ///   * PHANTOM: an endpoint attributed to a config path that no longer
    ///     parses to that server key. OpenClaw is exempt -- its tools come from
    ///     `openclaw.plugin.json` extension manifests, not an MCP config map.
    ///
    /// Ignored by default because it reads the developer's own agent dirs:
    ///   cargo test -p edamame_foundation --lib \
    ///     local_host_mcp_discovery_consistency -- --ignored --nocapture
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    #[ignore = "host-dependent: reads the developer's real agent MCP configs"]
    fn local_host_mcp_discovery_consistency() {
        let home = match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            Some(h) => PathBuf::from(h),
            None => {
                eprintln!("[mcp-audit] no HOME/USERPROFILE; skipping");
                return;
            }
        };

        let inventory = build_mcp_inventory(&home);
        eprintln!("[mcp-audit] home={}", home.display());
        eprintln!("[mcp-audit] agent            found  expect   miss  servers");

        let mut misses: Vec<String> = Vec::new();
        for def in supported_agents::ordered_supported_agents() {
            let agent = def.agent_type.as_str();
            let found: Vec<&McpEndpoint> = inventory
                .endpoints
                .iter()
                .filter(|e| e.agent_type == agent)
                .collect();

            // Independent re-read of the same config files discovery consumed.
            let mut expected: BTreeSet<String> = BTreeSet::new();
            for config_path in def.resolve_global_mcp_configs(&home) {
                let body = match std::fs::read_to_string(&config_path) {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                for raw in parse_mcp_config(&def.agent_type, &body, &config_path.to_string_lossy())
                {
                    expected.insert(raw.name);
                }
            }

            let found_names: BTreeSet<String> =
                found.iter().map(|e| e.server_name.clone()).collect();
            let missing: Vec<&String> = expected.difference(&found_names).collect();
            if !missing.is_empty() {
                misses.push(format!("{agent}: {missing:?}"));
            }

            if found.is_empty() && expected.is_empty() {
                continue;
            }
            eprintln!(
                "[mcp-audit] {:<16} {:>5}  {:>6} {:>6}  {}",
                agent,
                found.len(),
                expected.len(),
                missing.len(),
                found
                    .iter()
                    .map(|e| if e.is_edamame_server {
                        format!("{}(edamame)", e.server_name)
                    } else {
                        e.server_name.clone()
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        eprintln!(
            "[mcp-audit] SUMMARY endpoints={} findings={} misses={}",
            inventory.endpoints.len(),
            inventory.findings.len(),
            misses.len()
        );

        assert!(
            misses.is_empty(),
            "configured MCP servers not surfaced by discovery: {misses:?}"
        );
    }
}
