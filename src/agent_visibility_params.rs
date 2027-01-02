//! Agent-visibility tunables (CloudModel).
//!
//! Owns the `CloudModel<AgentVisibilityParams>` backed by
//! `agent-visibility-params-db.json` in the threatmodels repo: everything the
//! Agents tab visibility surface consumes that is NOT attack-pattern
//! detection. This is a separate model from `vuln_detector_params` /
//! `cve-detection-params-db.json` so agent-visibility wording, catalogs,
//! pricing, and history-retention policy can be refreshed independently of
//! the detection tunables.
//!
//! Contents:
//! - transcript secret / prompt-injection signatures (BR-1 / BR-2)
//! - critical-subprocess catalog + tool-privilege keywords + recursion
//!   thresholds (exposure / blast radius)
//! - model-id extraction keys and the per-model price table (economics)
//! - augmentation next-step prompt templates + Enlightenment Coach templates
//! - unified history-retention policy (age + entry caps) for the agent
//!   history stores
//! - workspace attribution: the agent-CLI launch vocabulary, programmatic
//!   start markers, temporary roots, path conventions, time windows and label
//!   wording `agent_workspaces` and `agent_transcripts::launch` read, plus the
//!   transcript store's project directory and the references that name a
//!   single-workspace agent's home (`agent_visibility`)
//! - instruction inventory: the instruction directories, file names,
//!   extensions and skill package markers `agent_visibility` walks and
//!   recognizes
//! - instruction references: what makes a path in an instruction body a
//!   reference to another instruction artifact (the skill reference graph)
//! - agent-governance harness catalog: the products, their footprint markers,
//!   CLI names, identity files, and the bin and config directories searched
//! - agent confinement: the container, VM-bundle and confined-app directories
//!   and name needles of OS confinement, the agents' own config files, and
//!   the approval-mode ranking of the control-config weakening check
//! - host privilege: the elevated users, administrator groups, group
//!   database and sudoers policy locations the host blast-radius assessment
//!   reads
//! - MCP discovery: where the servers an agent acquires outside its global
//!   MCP config are declared (plugin trees, project configs, installed-plugin
//!   manifests, extensions)
//! - MCP credential markers: the header and environment-variable names that
//!   make a server's authentication a shared secret
//! - delegation markers: the tool names and keys that mark a sub-agent spawn
//!   in a transcript (recursion / delegation finding)
//! - agent model traffic: per agent type, the model traffic the transcript
//!   parser declares (`agent_transcripts`) and the agent's own provider
//!   endpoints, to which a declared not-expected traffic pattern never
//!   applies (the divergence engine's correlation plane)
//! - transcript stores: per agent type, where its transcript store lives
//!   under a home, what a transcript file and a pid file look like there,
//!   and what is published about the store (`fim_support`, the store-writer
//!   record)
//! - agent configuration places: for an agent this build has no code for,
//!   where it keeps its MCP servers and its instruction files
//!   (`published_agents`, `agent_visibility`)
//! - transcript capture: the bounds of the reader that takes the shell calls
//!   of a transcript as it grows (`agent_transcripts::capture`)
//!
//! Unlike the CVE params struct, `AgentVisibilityParamsJSON` carries NO
//! `#[serde(default)]` fields: this model was born complete, the published
//! JSON always contains every field, and a missing field is a publishing bug
//! that must fail the parse (falling back to the embedded snapshot, which has
//! all fields). Four may be missing, `agent_stop_services`,
//! `agent_opened_browsers`, `agent_folders` and `agent_configuration_places`:
//! each is an `Option`, and says why. Entries of a published list are read one by one where the list opts in (`threatmodels_rs::tolerant`): an entry this build cannot
//! read is skipped and counted (`skipped_entries`), never a reason to refuse
//! the file; a list whose entries narrow a relief stays strict.

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use threatmodels_rs::*;
use tracing::{info, warn};

use crate::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB;

const AGENT_VISIBILITY_PARAMS_NAME: &str = "agent-visibility-params-db.json";

/// One marker signature for agent transcript text: the vendor-anchored secret
/// signatures (BR-1) and the prompt-injection bait phrases (BR-2). The file
/// scan's `secret_content_signatures` (CVE params) carry a value shape on top
/// of these fields; the transcript scan qualifies its markers by their own
/// shape (a token body after a value prefix, use rather than mention of a
/// bait phrase).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TranscriptSignatureJSON {
    /// Label inserted into the exposure's `labels` set.
    pub label: String,
    /// `"any"` => match if any marker is present; `"all"` => match only when
    /// every marker is present.
    pub mode: String,
    /// Hit weight added when the signature matches. With `per_marker`, this is
    /// added once per present marker.
    pub hits: usize,
    /// When true, each present marker independently adds `hits`.
    pub per_marker: bool,
    /// Lowercased substrings searched for in the transcript text.
    pub markers: Vec<String>,
}

/// One critical-subprocess class for the agent subprocess visibility surface.
/// Maps a set of binary basenames to a category slug, inherent criticality,
/// and the OWASP GenAI crosswalk tags.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CriticalSubprocessClassJSON {
    /// Lowercased binary basenames this class matches (e.g. `ssh`, `kubectl`).
    pub names: Vec<String>,
    /// Category slug (e.g. `remote_access`, `shell`, `container`).
    pub category: String,
    /// Inherent criticality: `"routine"`, `"elevated"`, or `"critical"`.
    pub criticality: String,
    /// Comma-separated OWASP GenAI crosswalk references (metadata only).
    pub owasp_refs: String,
}

/// Per-class keyword lists used to classify MCP tool privileges from a tool's
/// name / description / URL. Each list is matched (substring) against a
/// lowercased haystack.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AgentToolPrivilegeKeywordsJSON {
    #[serde(deserialize_with = "tolerant::detection")]
    pub shell: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub filesystem_write: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub filesystem_read: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub browser: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub git: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub database: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub secret_access: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub network: Vec<String>,
}

/// Thresholds for the agent recursion / delegation visibility finding.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AgentRecursionThresholdsJSON {
    /// Delegation depth at/above which depth alone is a finding.
    pub depth_high: u32,
    /// Sub-agent fan-out at/above which fan-out alone is a finding.
    pub fanout_high: u32,
    /// Same-goal re-delegations at/above which a same-purpose loop is flagged.
    pub loop_min_repeats: u32,
}

/// One per-model price row used by the agent-transcript economics parser.
/// All four rates are USD per 1M tokens. `match_substring` is a lowercased
/// substring tested against the lowercased model id; among all matching
/// entries the one with the LONGEST `match_substring` wins (most-specific
/// match). The `default` entry's `match_substring` is structurally present
/// but ignored at runtime -- the default is the fallback applied only when
/// no entry matched.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ModelPriceEntryJSON {
    /// USD per 1M input (prompt) tokens.
    pub input: f64,
    /// USD per 1M output (completion) tokens.
    pub output: f64,
    /// USD per 1M tokens written to the prompt cache (Anthropic
    /// cache-creation). Providers without a cache-write surcharge set 0.
    pub cache_write: f64,
    /// USD per 1M tokens served from the prompt cache (cache read / hit).
    pub cache_read: f64,
    /// Lowercased substring matched against the lowercased model id.
    pub match_substring: String,
}

/// Per-model USD-per-1M-token price table. Resolution is by longest
/// matching `match_substring`; `default` is the fallback for unrecognized
/// model ids. Sourced from `agent-visibility-params-db.json` so prices can
/// be refreshed via CloudModel without a release.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ModelPricingJSON {
    pub default: ModelPriceEntryJSON,
    pub entries: Vec<ModelPriceEntryJSON>,
}

/// Resolved per-model price (USD per 1M tokens) plus provenance. Returned by
/// [`resolve_model_price`]. `is_fallback` is true when no `match_substring`
/// entry matched and the `default` rate was used -- the model family was not
/// recognized, so the derived cost is a coarse estimate (G3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedModelPrice {
    pub input: f64,
    pub output: f64,
    pub cache_write: f64,
    pub cache_read: f64,
    pub is_fallback: bool,
}

/// One next-step prompt template for the augmentation path. The deterministic
/// augmentation engine detects the issue (dead skills, context tax, recurring
/// no-skill failure clusters, ...); the template turns that finding into a
/// ready-to-paste prompt the operator hands to their own coding agent to
/// analyse and fix it. `prompt` carries `{placeholder}` tokens filled
/// client-side from the report data (counts, names, paths); the engine never
/// calls an LLM itself. CloudModel-refreshable so prompt wording can be tuned
/// without a binary release.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AugmentationPromptTemplateJSON {
    /// Stable issue-kind id the UI keys on (`skill_opportunity`,
    /// `context_tax`, `duplicate_skill`, ...).
    pub id: String,
    /// Short operator-facing action title.
    pub title: String,
    /// The prompt body with `{placeholder}` tokens.
    pub prompt: String,
}

/// One Enlightenment Coach template. Unlike
/// [`AugmentationPromptTemplateJSON`] (deterministic findings rendered into
/// copy-paste fix prompts, no LLM involved), a coach template drives one
/// guardrailed LLM call: the `focus` text is embedded in the coach system
/// prompt to steer which slice of the deterministic aggregate payload the
/// model should analyse. The LLM only ever sees the aggregate JSON -- never
/// raw transcripts -- and its output must pass strict envelope validation
/// (schema + evidence-ref allowlist) or the insight is discarded.
/// CloudModel-refreshable so coaching focus wording can be tuned without a
/// binary release; `version` participates in the insight cache key so a
/// template bump invalidates cached envelopes.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AugmentationCoachTemplateJSON {
    /// Stable coach-kind id the UI and cache key on
    /// (`prompt_maturity_review`, `security_hygiene_review`, ...).
    pub id: String,
    /// Coaching domain this template belongs to: `"security"` or
    /// `"augmentation"`. The core builds a domain-scoped coach payload from
    /// this field -- a `"security"` template gets the security-only payload
    /// (posture + exposure + security transcript signals) and an
    /// `"augmentation"` template gets the augmentation-only payload (no
    /// security sections). Keeps the Security Coach and Enlightenment Coach
    /// evidence surfaces disjoint so enlightenment coaching never bleeds
    /// security signals and vice versa.
    pub domain: String,
    /// Monotonic template version; part of the insight cache key.
    pub version: u32,
    /// Short operator-facing card title.
    pub title: String,
    /// Focus instruction embedded in the coach prompt: which aggregate
    /// sections to weigh and what kind of recommendations to produce.
    pub focus: String,
}

/// Unified history-retention policy for the agent history stores
/// (divergence verdicts / incidents, behavioral models, subprocess
/// observations, visibility operator log, coach insight cache). Every store
/// applies BOTH limits: entries older than `history_retention_days` are
/// pruned regardless of count, and each store is additionally capped at its
/// `*_max_entries` so a burst cannot balloon persisted state.
#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub struct HistoryRetentionJSON {
    /// Age cap in days applied uniformly across the agent history stores.
    pub history_retention_days: u64,
    /// Max retained divergence verdicts per agent instance.
    pub divergence_verdict_max_entries: usize,
    /// Max retained divergence incidents.
    pub divergence_incident_max_entries: usize,
    /// Max retained behavioral-model snapshots.
    pub behavioral_model_max_entries: usize,
    /// Max retained subprocess observations per agent instance.
    pub subprocess_max_observations: usize,
    /// Max retained agent-visibility operator log entries.
    pub visibility_log_max_entries: usize,
    /// Max cached Enlightenment Coach insight envelopes.
    pub coach_max_cached_insights: usize,
}

/// A program and the options of it the launch recognizer treats specially.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ProgramOptionsJSON {
    /// Lowercased program basename.
    pub program: String,
    /// Options, matched as written (POSIX options are case-sensitive;
    /// PowerShell ones are compared case-insensitively by the caller).
    pub options: Vec<String>,
}

/// A program whose subcommand starts an agent (`cursor agent`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ProgramSubcommandJSON {
    pub program: String,
    pub subcommand: String,
}

/// A suffix that names a workspace only when the reference also contains a
/// marker (`-claude` in a slug that contains `library`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ConditionalSuffixJSON {
    pub suffix: String,
    pub when_contains: String,
}

/// How a root path, dash-encoded slug or label names the home of a
/// single-workspace agent (its fleet workspace). Matched against the
/// lowercased reference with `/` separators; any matcher decides. The
/// agent's product label (`Codex`) is the supported-agents registry's
/// (`supported_agents::fleet_workspace_display_name`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct FleetWorkspaceReferenceJSON {
    pub agent_type: String,
    /// The whole reference (`.codex`).
    pub equals: Vec<String>,
    /// Anywhere in the reference (`/.codex`, `/documents/codex/`).
    pub contains: Vec<String>,
    /// At the end of the reference (`-codex`).
    pub ends_with: Vec<String>,
    /// At the end, only when the reference also contains a marker.
    pub conditional_suffixes: Vec<ConditionalSuffixJSON>,
}

/// A path prefix another spelling of the same directory uses (macOS
/// `/private/tmp` is `/tmp`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct PathAliasJSON {
    pub prefix: String,
    pub canonical: String,
}

/// Which workspace an agent session is filed under on the Agents view
/// (`agent_workspaces::attribute_session_workspaces`) and what the
/// transcript scanner (`agent_transcripts::launch`) recognizes as an agent
/// launch. Program names, extensions and markers are lowercased by
/// [`AgentVisibilityParams::new_from_json`]; keys, options, roots and
/// labels are kept as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct WorkspaceAttributionJSON {
    /// Agent CLIs whose invocation starts a session EDAMAME observes.
    pub agent_cli_programs: Vec<String>,
    /// `program subcommand` pairs that start an agent (`cursor agent`).
    pub agent_cli_subcommands: Vec<ProgramSubcommandJSON>,
    /// Package names / paths that start an agent through a package runner.
    pub agent_cli_package_markers: Vec<String>,
    /// Programs that run a package or script named by their first argument.
    pub package_runner_programs: Vec<String>,
    /// Package managers that run a package through a subcommand.
    pub package_exec_programs: Vec<String>,
    /// Those subcommands (`dlx`, `exec`).
    pub package_exec_subcommands: Vec<String>,
    /// Shells (`bash -c '<script>'` runs `<script>`).
    pub shell_programs: Vec<String>,
    /// The PowerShell shells among them.
    pub powershell_programs: Vec<String>,
    /// PowerShell options whose value is a script (`-Command`).
    pub powershell_script_options: Vec<String>,
    /// Interpreter names by prefix (`python` covers `python3.12`).
    pub interpreter_program_prefixes: Vec<String>,
    /// Programs that run a script in the current shell (`source`, `.`).
    pub source_programs: Vec<String>,
    /// Programs that run the command that follows them (`env`, `nohup`,
    /// `timeout`, `sudo`, ...), and shell keywords that precede a command.
    pub wrapper_programs: Vec<String>,
    /// Wrapper options that take a value as the next word.
    pub wrapper_value_options: Vec<ProgramOptionsJSON>,
    /// Wrappers whose options start with `/` (`cmd /c`).
    pub wrapper_slash_option_programs: Vec<String>,
    /// Wrappers followed by a duration before the command (`timeout 900`).
    pub wrapper_duration_programs: Vec<String>,
    /// Wrappers followed by a window title before the command (`start ""`).
    pub wrapper_title_programs: Vec<String>,
    /// Wrapper options whose value is the command (`Start-Process
    /// -FilePath`).
    pub wrapper_program_options: Vec<ProgramOptionsJSON>,
    /// Options that make a wrapper a lookup, not a run (`command -v`).
    pub lookup_options: Vec<ProgramOptionsJSON>,
    /// Programs that detach what they run from the calling shell.
    pub detaching_programs: Vec<String>,
    /// Programs that change the shell's working directory.
    pub change_directory_programs: Vec<String>,
    /// Extensions a Windows launcher adds to a program name (without dot).
    pub executable_extensions: Vec<String>,
    /// Extensions of files a command can run as a program (without dot).
    pub script_extensions: Vec<String>,
    /// Tool-call argument keys carrying the shell command.
    pub command_keys: Vec<String>,
    /// Tool-call argument keys carrying the command's working directory.
    pub working_directory_keys: Vec<String>,
    /// Tool-call argument keys carrying the path a file write targets.
    pub write_path_keys: Vec<String>,
    /// Tool-call argument keys carrying the written text.
    pub write_content_keys: Vec<String>,
    /// Tool-call argument keys carrying a list of edits (each `new_string`).
    pub write_edit_list_keys: Vec<String>,
    /// Tool-call argument keys whose `true` runs the command in the
    /// background.
    pub background_flag_keys: Vec<String>,
    /// Tool-call argument keys whose `0` returns before the command ends.
    pub background_wait_keys: Vec<String>,
    /// Patch lines naming a file the patch writes.
    pub patch_file_headers: Vec<String>,
    /// Spellings of the home directory in a command (`$HOME`,
    /// `%USERPROFILE%`), matched case-insensitively as a prefix.
    pub home_variables: Vec<String>,
    /// Spellings of the per-user temporary directory (`$TMPDIR`, `%TEMP%`).
    pub temp_variables: Vec<String>,
    /// Claude Code `entrypoint` prefixes of a programmatic start
    /// (`sdk-cli`, `sdk-ts`).
    pub headless_entrypoint_prefixes: Vec<String>,
    /// Codex `session_meta.originator` values of a programmatic start.
    pub headless_originators: Vec<String>,
    /// Codex `session_meta.source` values of a programmatic start.
    pub headless_sources: Vec<String>,
    /// Directory next to a session transcript holding its Task subagents'.
    pub subagent_directory: String,
    /// Temporary roots, `/`-separated: `*` is one path component, `?:` any
    /// drive (`?:/Users/*/AppData/Local/Temp`).
    pub temp_roots: Vec<String>,
    /// Prefixes another spelling of the same directory uses.
    pub path_aliases: Vec<PathAliasJSON>,
    /// Directories whose children are users' homes (`/Users`, `/home`).
    pub home_parent_directories: Vec<String>,
    /// Clock slack around a launch window, in seconds.
    pub launch_clock_slack_secs: u64,
    /// How long after a background launch (or one whose result was never
    /// seen) a child may start and still be attributed to it, in seconds.
    pub background_launch_window_secs: u64,
    /// Subagent transcripts older than the collection window by more than
    /// this are not scanned, in seconds.
    pub subagent_lookback_margin_secs: u64,
    /// Longest launch chain followed (child, parent, grandparent, ...).
    pub max_launch_chain: u64,
    /// Label of the temporary-sessions workspace.
    pub temporary_workspace_label: String,
    /// Short agent names, for labels that name an agent.
    pub agent_labels: std::collections::BTreeMap<String, String>,
    /// Transcript store directories whose child names a project's workspace
    /// slug (`~/.claude/projects/<slug>/...`), matched exactly against path
    /// components.
    pub project_directories: Vec<String>,
    /// References to single-workspace agents' homes, in match order (the
    /// first agent whose matchers hit wins).
    pub fleet_workspace_references: Vec<FleetWorkspaceReferenceJSON>,
}

/// An instruction directory and the component kind its artifacts project to.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InstructionDirectoryJSON {
    /// One lowercase path component (`skills`), joined as written and
    /// compared with lowercased path components.
    pub directory: String,
    /// Component kind: `rule`, `skill`, `command`, `subagent`, `memory`,
    /// `prompt`, `instruction` or `hook`.
    pub kind: String,
}

/// A workspace-relative instruction file and its component kind.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InstructionFileJSON {
    /// Path relative to the workspace root (`.github/copilot-instructions.md`).
    pub path: String,
    pub kind: String,
}

/// What the instruction inventory (`agent_visibility`) walks and recognizes:
/// the directories under an agent's own instruction root and under a
/// workspace root, the file names and extensions of instruction artifacts,
/// and the skill package markers. The walk itself (depth, count and size
/// bounds, hidden-entry skipping, symlink handling) stays in code. Extensions
/// and compared file names are lowercased by
/// [`AgentVisibilityParams::new_from_json`]; directories and paths joined
/// onto a root are kept as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InstructionInventoryJSON {
    /// Subdirectories of an agent's instruction root (`~/.cursor`,
    /// `~/.claude`, ...) that hold instruction artifacts. An allowlist: only
    /// these are walked, so transcript and session stores never are.
    #[serde(deserialize_with = "tolerant::detection")]
    pub agent_subdirectories: Vec<InstructionDirectoryJSON>,
    /// Extensions (without the dot) of files the content drill-down may read
    /// under an instruction subdirectory: documents plus the config files a
    /// skill ships.
    #[serde(deserialize_with = "tolerant::detection")]
    pub artifact_extensions: Vec<String>,
    /// Extensions of the instruction documents enumerated into the inventory
    /// (a skill's bundled data, license and state files are not artifacts).
    #[serde(deserialize_with = "tolerant::detection")]
    pub document_extensions: Vec<String>,
    /// File names of top-level instruction files (`claude.md`,
    /// `.cursorrules`), compared lowercased; always loaded.
    #[serde(deserialize_with = "tolerant::detection")]
    pub toplevel_instruction_files: Vec<String>,
    /// Extensions of top-level rule files (`mdc`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub toplevel_rule_extensions: Vec<String>,
    /// Skill entry file names (`skill.md`), instruction-shaped wherever they
    /// resolve.
    #[serde(deserialize_with = "tolerant::detection")]
    pub skill_entry_files: Vec<String>,
    /// Directories whose whole tree is a skill package: any file under them
    /// is readable (a skill bundles scripts and fixtures the agent reads).
    #[serde(deserialize_with = "tolerant::detection")]
    pub skill_tree_directories: Vec<String>,
    /// Instruction roots nested under an agent's instruction root, per agent
    /// type, `/`-separated with `*` for one directory level
    /// (`local-agent-mode-sessions/skills-plugin/*/*`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub nested_roots: std::collections::BTreeMap<String, Vec<String>>,
    /// Instruction files at a workspace root.
    #[serde(deserialize_with = "tolerant::detection")]
    pub workspace_toplevel_files: Vec<InstructionFileJSON>,
    /// Config directories at a workspace root walked like an agent's
    /// instruction root (`.cursor`, `.claude`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub workspace_config_directories: Vec<String>,
    /// Instruction subdirectories directly under a workspace root (narrower
    /// than [`Self::agent_subdirectories`], so ordinary project docs stay
    /// out).
    #[serde(deserialize_with = "tolerant::detection")]
    pub workspace_subdirectories: Vec<InstructionDirectoryJSON>,
}

/// What makes a path-like token in an instruction body a reference to
/// another instruction artifact (`agent_visibility::extract_instruction_refs`,
/// the edges of the skill reference graph). The tokenizer, fenced-block
/// skipping and URL rejection stay in code. All values are lowercased by
/// [`AgentVisibilityParams::new_from_json`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InstructionReferencesJSON {
    /// Well-known instruction file names that are a reference when written
    /// with a path or as an explicit `@` mention (`agents.md`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub basenames: Vec<String>,
    /// Directory segments whose artifacts are folders (`skills/`): the folder
    /// name, or a document under it, is a reference.
    #[serde(deserialize_with = "tolerant::detection")]
    pub folder_segments: Vec<String>,
    /// Directory segments whose artifacts are files (`rules/`): only a
    /// document file under them is a reference.
    #[serde(deserialize_with = "tolerant::detection")]
    pub file_segments: Vec<String>,
    /// Extensions (without the dot) of documents a reference can name. An
    /// artifact extension outside this set is a config file a skill reads,
    /// never a reference.
    #[serde(deserialize_with = "tolerant::detection")]
    pub document_extensions: Vec<String>,
}

/// One agent-governance harness product detected from its per-user footprint
/// (`agent_visibility::detect_agent_harnesses`). Cloud-only control planes
/// with no local footprint are out of scope: there is nothing on the host to
/// detect.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct AgentHarnessJSON {
    /// Stable lowercase product slug; also fills `{slug}` in
    /// [`AgentHarnessesJSON::config_directories`].
    pub slug: String,
    pub display_name: String,
    /// Public homepage, where an operator without a harness installs one.
    pub homepage: String,
    /// Extra `$HOME`-relative files or directories of the product's footprint.
    pub markers: Vec<String>,
    /// CLI names looked up in the per-user and system bin directories and on
    /// `$PATH`.
    pub binaries: Vec<String>,
    /// `$HOME`-relative files whose name signals a governed-agent identity
    /// (a W3C DID, a project id), read only when the footprint is present.
    pub identity_files: Vec<String>,
}

/// A directory holding one directory per installed tool version, each with
/// its own bin directory (nvm: `~/.nvm/versions/node/<v>/bin`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct VersionedBinDirectoryJSON {
    /// `$HOME`-relative, `/`-separated.
    pub root: String,
    /// The bin directory inside each version directory.
    pub bin: String,
}

/// One list per desktop platform.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct PlatformListsJSON {
    #[serde(deserialize_with = "tolerant::detection")]
    pub macos: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub linux: Vec<String>,
    #[serde(deserialize_with = "tolerant::detection")]
    pub windows: Vec<String>,
}

/// The agent-governance harness catalog and where their footprints live.
/// Kept as written: slugs, paths, names and keys are matched or joined
/// exactly.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct AgentHarnessesJSON {
    #[serde(deserialize_with = "tolerant::detection")]
    pub catalog: Vec<AgentHarnessJSON>,
    /// Standard per-user config locations of every harness, `$HOME`-relative
    /// and `/`-separated, with `{slug}` for the product slug
    /// (`.config/{slug}`, `AppData/Roaming/{slug}`). Checked on every
    /// platform: another platform's directory simply does not exist.
    #[serde(deserialize_with = "tolerant::detection")]
    pub config_directories: Vec<String>,
    /// Per-user bin directories (`$HOME`-relative) where a harness CLI may
    /// live without being on the privileged helper's `$PATH`.
    #[serde(deserialize_with = "tolerant::detection")]
    pub home_bin_directories: Vec<String>,
    /// Version managers' per-version bin directories, newest version name
    /// first.
    #[serde(deserialize_with = "tolerant::detection")]
    pub versioned_bin_directories: Vec<VersionedBinDirectoryJSON>,
    /// System package-manager bin directories searched regardless of
    /// `$PATH` (the helper runs with a minimal one), per platform.
    pub system_bin_directories: PlatformListsJSON,
    /// Extensions (without the dot) a Windows CLI name may carry, tried in
    /// order before the bare name.
    #[serde(deserialize_with = "tolerant::detection")]
    pub windows_binary_extensions: Vec<String>,
    /// JSON keys of an identity file that carry the identity, in order.
    #[serde(deserialize_with = "tolerant::detection")]
    pub identity_keys: Vec<String>,
}

/// A `$HOME`-relative directory whose children are confined apps' data, and
/// the confinement mechanism it implies (`flatpak`, `snap`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ConfinementDirectoryJSON {
    pub directory: String,
    pub mechanism: String,
}

/// Where the OS confinement of an agent shows on disk
/// (`agent_visibility::assess_agent_sandboxes`), where each agent declares
/// its own confinement and enforcement plane, and how Claude Code's approval
/// modes rank. Needles are lowercased by
/// [`AgentVisibilityParams::new_from_json`]; paths, modes and file names are
/// kept as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct AgentConfinementJSON {
    /// Needles matched against lowercased container / confined-app directory
    /// names, per agent type. Explicit per agent, never derived from the
    /// agent type (`claude` would match Claude Desktop's container for the
    /// Claude Code CLI); a CLI agent has none, a terminal process is never in
    /// an app-sandbox container.
    pub container_name_needles: std::collections::BTreeMap<String, Vec<String>>,
    /// macOS: `$HOME`-relative directories of app-sandbox containers (a
    /// container exists only for an app declaring
    /// `com.apple.security.app-sandbox`).
    pub macos_container_directories: Vec<String>,
    /// macOS: `$HOME`-relative VM bundles that confine an agent's runtime,
    /// per agent type.
    pub macos_vm_bundles: std::collections::BTreeMap<String, Vec<String>>,
    /// Linux: `$HOME`-relative directories of confined apps' data.
    pub linux_confinement_directories: Vec<ConfinementDirectoryJSON>,
    /// The agent's own config file declaring its confinement, approval policy
    /// and enforcement plane, relative to its instruction root
    /// (`SupportedAgentDefinition::resolve_instruction_root_with_home`), per
    /// agent type. The format of each is code.
    pub config_files: std::collections::BTreeMap<String, String>,
    /// Claude Code `permissions.defaultMode` values ranked by how much they
    /// ask the operator (higher is stricter).
    pub permission_mode_ranks: std::collections::BTreeMap<String, u8>,
    /// Rank of a mode missing from `permission_mode_ranks` (an upstream
    /// addition ranks with the default mode, so it never reads as a
    /// weakening on its own).
    pub default_permission_mode_rank: u8,
    /// Per agent type, the values of the agent's own sandbox setting (Cursor
    /// `sandbox.mode`, Codex `sandbox_mode`) that turn command confinement on
    /// ...
    pub sandbox_modes_on: std::collections::BTreeMap<String, Vec<String>>,
    /// ... and off. A value in neither list leaves the sandbox state
    /// unknown, so it never reads as a weakening on its own.
    pub sandbox_modes_off: std::collections::BTreeMap<String, Vec<String>>,
}

/// What the macOS / Linux host-privilege assessment
/// (`agent_visibility::assess_host_privilege`) reads and matches: who is
/// already elevated, which groups make a user an administrator, where the
/// group database and the sudoers policy live, and which commands a
/// passwordless sudo rule may allow before it counts as root
/// (`sudoers_grading`). The sudoers grammar (`NOPASSWD`, tags, aliases,
/// `%group`, `ALL`, `Defaults`) and the Windows well-known SIDs stay in code.
/// Binary names and environment-variable names are lowercased / uppercased
/// by [`AgentVisibilityParams::new_from_json`], the rest kept as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct HostPrivilegeJSON {
    /// Users whose session is already elevated (`root`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub elevated_users: Vec<String>,
    /// macOS groups whose members are administrators (`admin`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub macos_admin_groups: Vec<String>,
    /// Linux groups whose members may use sudo (`sudo`, `wheel`, `admin`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub linux_admin_groups: Vec<String>,
    /// Group databases (`name:passwd:gid:members`) read for memberships.
    #[serde(deserialize_with = "tolerant::detection")]
    pub group_files: Vec<String>,
    /// sudoers policy files scanned for a `NOPASSWD` rule.
    #[serde(deserialize_with = "tolerant::detection")]
    pub sudoers_files: Vec<String>,
    /// Directories whose files are sudoers drop-ins scanned the same way.
    #[serde(deserialize_with = "tolerant::detection")]
    pub sudoers_directories: Vec<String>,
    /// Basenames of binaries that reach root when sudo runs them without a
    /// password, whatever arguments the rule names: they open a shell, run a
    /// command, load code, or write / replace / re-permission any file as root
    /// (the GTFOBins sudo set, restricted to those; pure file readers are not
    /// listed). A passwordless rule for one of them grades as passwordless
    /// root; a rule for any other specific command is the lower "passwordless
    /// sudo for N commands" signal. Compared with the lowercased basename.
    #[serde(deserialize_with = "tolerant::detection")]
    pub escalatable_binaries: Vec<String>,
    /// Interpreter and toolchain families that are escalatable under a
    /// version suffix too: `python` covers `python3`, `python3.12` and
    /// `python-3.12` (digits and dots after the name, optionally after a
    /// dash). Compared with the lowercased basename.
    #[serde(deserialize_with = "tolerant::detection")]
    pub escalatable_binary_families: Vec<String>,
    /// Environment variables that let the caller run code inside any command
    /// (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, ...). A sudoers
    /// `Defaults env_keep` that keeps one of them makes every passwordless
    /// command root-equivalent. Compared uppercased.
    #[serde(deserialize_with = "tolerant::detection")]
    pub escalatable_environment_variables: Vec<String>,
}

/// Where the MCP servers an agent acquires outside its global MCP config are
/// declared (`agent_visibility::discover_mcp_endpoints`): plugin trees,
/// project-scoped configs, installed-plugin manifests and extensions. Paths
/// are `/`-separated and relative to the named agent's instruction root (the
/// supported-agents registry's `resolve_instruction_root_with_home`, which
/// owns the roots and the global MCP configs); the config formats stay in
/// code. Suffixes are lowercased by [`AgentVisibilityParams::new_from_json`],
/// the rest kept as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct McpDiscoveryJSON {
    /// Suffixes of plugin-tree files that declare MCP servers (`mcp.json`
    /// covers `.mcp.json` and `.cursor-mcp.json`), compared with the
    /// lowercased file name.
    #[serde(deserialize_with = "tolerant::detection")]
    pub plugin_config_suffixes: Vec<String>,
    /// Directory names pruned from a plugin-tree walk (vendored and VCS
    /// trees that never carry a plugin's own MCP config).
    pub plugin_skip_directories: Vec<String>,
    /// Cursor plugin trees, walked for MCP configs.
    #[serde(deserialize_with = "tolerant::detection")]
    pub cursor_plugin_directories: Vec<String>,
    /// Claude Code installed-plugins manifests naming each installed plugin's
    /// path (its marketplace catalog is never walked blind).
    #[serde(deserialize_with = "tolerant::detection")]
    pub claude_code_plugin_manifests: Vec<String>,
    /// Claude Code project directories whose dash-encoded children name
    /// project roots.
    #[serde(deserialize_with = "tolerant::detection")]
    pub claude_code_project_directories: Vec<String>,
    /// Project-scoped MCP config files, relative to a project root.
    #[serde(deserialize_with = "tolerant::detection")]
    pub claude_code_project_config_files: Vec<String>,
    /// Claude Desktop extension directories.
    #[serde(deserialize_with = "tolerant::detection")]
    pub claude_desktop_extension_directories: Vec<String>,
    /// The manifest inside each Claude Desktop extension.
    pub claude_desktop_extension_manifest: String,
    /// OpenClaw extension directories.
    #[serde(deserialize_with = "tolerant::detection")]
    pub openclaw_extension_directories: Vec<String>,
    /// The manifest inside each OpenClaw extension.
    pub openclaw_extension_manifest: String,
}

/// The header and environment-variable names that mark an MCP server entry
/// as carrying a credential, so its authentication is a shared secret
/// (`agent_visibility::classify_auth`). Header markers are lowercased and
/// environment-variable needles uppercased by
/// [`AgentVisibilityParams::new_from_json`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct McpCredentialMarkersJSON {
    /// Header names that carry a credential (`authorization`), compared whole
    /// with the lowercased header name.
    #[serde(deserialize_with = "tolerant::detection")]
    pub header_names: Vec<String>,
    /// Substrings of a header name that carries a credential (`api-key`,
    /// `token`).
    #[serde(deserialize_with = "tolerant::detection")]
    pub header_needles: Vec<String>,
    /// Substrings of an environment-variable name passed to the server that
    /// make it a credential (`TOKEN`, `SECRET`). A plain substring test, unlike
    /// the `_`-bounded [`AgentVisibilityParamsJSON::agent_secret_env_key_needles`]
    /// of the component inventory.
    #[serde(deserialize_with = "tolerant::detection")]
    pub env_key_needles: Vec<String>,
    /// Names that make an environment variable a credential as a whole word
    /// only (`PAT`: in `GITHUB_PAT`, not in `PATH`). One that is also among
    /// the needles is a word and no needle. A file without the list has none.
    pub env_key_words: Option<Vec<String>>,
}

/// The agent vocabulary that marks a sub-agent spawn in a transcript, for the
/// recursion / delegation visibility finding
/// (`agent_visibility::extract_spawn_markers`). The transcript line structure
/// (`uuid` / `parentUuid` linkage, the `isSidechain` flag, `tool_use` content
/// blocks, `name` / `input`) stays in code. Tool names and text markers are
/// lowercased by [`AgentVisibilityParams::new_from_json`]; keys are matched
/// as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct DelegationMarkersJSON {
    /// Tool names whose call spawns a sub-agent (`task`), compared with the
    /// lowercased tool name.
    #[serde(deserialize_with = "tolerant::detection")]
    pub spawn_tool_names: Vec<String>,
    /// Tool-call input keys (and top-level record keys) naming the sub-agent
    /// or delegate (`subagent_type`); their presence marks a spawn, and the
    /// first present one is the spawn reason.
    #[serde(deserialize_with = "tolerant::detection")]
    pub spawn_target_keys: Vec<String>,
    /// Tool-call input keys carrying the delegated goal, in order.
    #[serde(deserialize_with = "tolerant::detection")]
    pub spawn_goal_keys: Vec<String>,
    /// Markers of a spawn in a plain-text transcript line, compared with the
    /// lowercased line.
    #[serde(deserialize_with = "tolerant::detection")]
    pub text_markers: Vec<String>,
    /// Keys whose value follows them in a plain-text line and names the
    /// spawn reason, in order.
    #[serde(deserialize_with = "tolerant::detection")]
    pub text_reason_keys: Vec<String>,
}

/// How a file an agent read, known by its path alone, is placed in the
/// instruction inventory (2.4.3).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ObservedInstructionPathsJSON {
    /// An agent's configuration folder by name (`.cursor`), and the agent
    /// type it belongs to. Lower-cased.
    pub config_directories: std::collections::BTreeMap<String, String>,
    /// Instruction folders at the root of a workspace (`skills`), for a path
    /// with no configuration folder. Lower-cased.
    pub instruction_subdirectories: Vec<String>,
}

/// One agent type's own model traffic.
///
/// `llm_hosts` is what the transcript parser declares as the agent's model
/// traffic on every session it collects (`agent_transcripts::parsing::
/// extract_traffic`): `host:port` (a bare host means `:443`), shared cloud
/// suffixes the provider is reached through, and `asn:OWNER` entries, kept
/// as written. `provider_endpoints` are the dedicated model-API endpoints
/// among them (`host:port`, lowercased by
/// [`AgentVisibilityParams::new_from_json`]): the divergence engine never
/// applies a declared not-expected traffic pattern to the agent's session
/// to one of them or to a subdomain of one, because a human's "do not access
/// the network" governs the agent's task, not the harness talking to its own
/// model provider. Shared cloud suffixes and ASN owners stay out of
/// `provider_endpoints`, so a prohibition still covers the agent's tool
/// traffic to them.
///
/// Claude Code's `llm_hosts` cover Bedrock (`amazonaws.com`, and
/// `asn:AMAZON` for sessions that resolve only to an address without
/// reverse DNS) and Vertex AI (`googleapis.com`, `asn:GOOGLE`); Cursor's
/// mirror `cursorLlmHosts` in `edamame_cursor/service/config.mjs`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct AgentLlmTrafficJSON {
    pub llm_hosts: Vec<String>,
    pub provider_endpoints: Vec<String>,
}

/// What on an agent harness's command line says it was started in print
/// (non-interactive) mode, its prompt given at its start: an option
/// (`flags`: Claude Code's `-p`, `--print`) or a subcommand (`subcommands`:
/// Codex's `exec`, its alias `e`, and `review`). Read by
/// `harness_launch::argv_has_print_marker`, which keeps a yes or no and
/// nothing of the command line. Compared as written (case matters for an
/// option); a one-letter option also counts inside a cluster of one-letter
/// options (`-cp`), a long one with an attached value (`--print=...`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct PrintModeMarkersJSON {
    pub flags: Vec<String>,
    pub subcommands: Vec<String>,
}

/// One needle of [`AgentIdentityPathsJSON::lineage_needles`].
///
/// Most are looked for inside the lineage's text. Three forms are compared
/// whole with what one process of the lineage is, for a product whose
/// processes carry no path of theirs:
/// - `title:<text>`: a runtime of `title_runtimes` whose command line is only
///   this text, the title the program gave itself (`process.title` in Node
///   replaces the command line, and with it the path of the script);
/// - `script:<directory>/<name>`: a runtime of `title_runtimes` running the
///   script of this name in a directory of this name (`bin/pi`, npm's link to
///   the program), as its command line shows until the program names itself;
/// - `image:<name>`: the program's own file name, without its `.exe`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentityNeedleJSON {
    pub needle: String,
    pub agent_type: String,
    /// The needle counts only on a host that has the agent's own store. A
    /// title or a file name alone is anyone's: a program called `pi` is Pi's
    /// where Pi keeps its sessions, and nobody's elsewhere.
    pub with_store: bool,
}

/// The names and paths that tell which agent a process belongs to, on the
/// visibility and intent planes.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentityPathsJSON {
    /// Searched in order (the first found names the agent) in the lowercased
    /// paths, names and command line of a subprocess and its ancestors
    /// (`agent_subprocess`). A needle is long enough to appear in no
    /// unrelated name: Pi is recognized by its package and its store, never
    /// by a name that holds `pi`.
    pub lineage_needles: Vec<AgentIdentityNeedleJSON>,
    /// The runtimes whose programs name themselves by replacing their command
    /// line, as normalized file names. Only their processes have a `title:`
    /// or a `script:`.
    pub title_runtimes: Vec<String>,
    /// Per agent type, the parent images its tool processes have: the
    /// `scope_parent_paths` of the behavioral model of its sessions. An
    /// entry with `*` is a glob, one without a substring. Published for the
    /// agents whose adapter reads it (Cline, Pi); the adapters of the others
    /// carry their own list.
    pub scope_parent_paths: std::collections::BTreeMap<String, Vec<String>>,
    /// Those of `scope_parent_paths` that name the agent itself, matched at
    /// any depth of the ancestry. An interpreter (`*/node`) is not one: it
    /// would own the traffic of every program that runs on it.
    pub scope_lineage_paths: std::collections::BTreeMap<String, Vec<String>>,
}

/// One way a program of an agent is recognised among the running processes:
/// an entry of an [`AgentStopPlanJSON`].
///
/// A process is the entry's when the entry is published for this platform,
/// the tool its image names is one of `names` (the image's file name without
/// `.exe`, or, for a release installed under its version number, the
/// directory that names the tool), its image path holds none of
/// `path_excludes`, and, when the entry lists any evidence (`path_needles`,
/// `script_needles`, `titles`), one piece of it holds. Everything is lower
/// case; a needle is written with `/` and looked for in the lowercased path
/// with `\` read as `/`. An entry that names a script runtime always lists
/// evidence: the runtime's name alone is every program that runs on it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentStopEntryJSON {
    /// Where the entry applies: `macos`, `linux`, `windows`.
    pub platforms: Vec<String>,
    /// The tools the image may name.
    pub names: Vec<String>,
    /// Evidence: one of these is in the image path.
    pub path_needles: Vec<String>,
    /// None of these is in the image path (another product whose program has
    /// the same name).
    pub path_excludes: Vec<String>,
    /// Evidence, for a runtime: one of these is in the path of the script it
    /// runs, its first argument that is not an option.
    pub script_needles: Vec<String>,
    /// Evidence, for a runtime of `title_runtimes`: the title the program
    /// gave itself in place of its command line is one of these, whole.
    pub titles: Vec<String>,
}

impl AgentStopEntryJSON {
    /// Whether the entry is published for `platform`.
    pub fn applies_to(&self, platform: DesktopPlatform) -> bool {
        self.platforms.iter().any(|name| name == platform.as_str())
    }

    /// Whether the entry asks for more than the name of the image.
    pub fn lists_evidence(&self) -> bool {
        !self.path_needles.is_empty() || !self.script_needles.is_empty() || !self.titles.is_empty()
    }
}

/// How the running processes of one agent are found when they are to be
/// stopped (`process_control::stop_agent_processes`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentStopPlanJSON {
    /// The agent's own programs: stopped without closing the program that
    /// hosts them.
    pub separable: Vec<AgentStopEntryJSON>,
    /// The program the agent cannot be separated from (an editor, a desktop
    /// application): closed only when no separable process is running.
    pub host: Vec<AgentStopEntryJSON>,
    /// The agent's code signers, where a platform measures them (those of
    /// the detection params' `agent_code_signers`). Published for a later
    /// check of the signature; no process is picked by them.
    pub signers: Vec<crate::vuln_detector_params::CodeSignerJSON>,
    /// Whether a process of the agent that runs as the system account is
    /// stopped whatever recognised it. Where this is false, such a process is
    /// stopped only when the plans know it by more than the name of its
    /// program (see `process_control::agent_stop`).
    pub include_privileged: bool,
    /// The platforms the plan was measured on with the real product. A
    /// platform that is not listed is still to validate.
    pub validated_platforms: Vec<String>,
    /// What is still to measure on real machines, in words.
    pub to_measure: Vec<String>,
}

impl AgentStopPlanJSON {
    /// Whether the plan was measured on `platform` with the real product.
    pub fn is_validated_on(&self, platform: DesktopPlatform) -> bool {
        self.validated_platforms
            .iter()
            .any(|name| name == platform.as_str())
    }
}

/// An editor an agent can run inside of as an extension: an entry of
/// `agent_embedded_hosts`.
///
/// Inside an editor an agent has no process of its own, so nothing is
/// stopped for it there: a stop plan never names an editor. What can be told
/// is that the editor runs and holds the agent's extension: a program of one
/// of `names` runs, and one of `folders` is under the home of the account it
/// runs as. The folder says the extension is installed, not that it is at
/// work.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentEmbeddedHostJSON {
    /// Where the entry applies: `macos`, `linux`, `windows`.
    pub platforms: Vec<String>,
    /// Tool names of the editor's own program, as an image path names them:
    /// lower case, without `.exe`.
    pub names: Vec<String>,
    /// Folders the extension is installed in, under the home (`~/...`).
    pub folders: Vec<String>,
}

/// A service of the system an agent's application brings: an entry of
/// `agent_stop_services`.
///
/// It runs without the application and as the system account, so no stop
/// plan finds it. It is ended with the agent and started again when the agent
/// is allowed again, and it is the agent's only when both hold: the service
/// has one of `names`, and one of `image_needles` is in the real path of the
/// program the system runs for it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentStopServiceJSON {
    /// Where the entry applies: `windows`, the one platform with services a
    /// client acts on.
    pub platforms: Vec<String>,
    /// Service names (not display names), as the system writes them.
    pub names: Vec<String>,
    /// Pieces of the path of the service's program, lower case with `/`.
    pub image_needles: Vec<String>,
}

/// The browsers an agent can open for its user (`agent_opened_browsers`): one
/// that was given a page and nothing else is no process of the agent, and a
/// stop leaves it alone (`process_control::agent_stop`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentOpenedBrowsersJSON {
    pub browsers: Vec<AgentOpenedBrowserJSON>,
    /// What a browser can be given beside web addresses and still be one that
    /// was opened on a page, as the system writes it. An argument that makes
    /// a browser one a program drives is never one.
    pub arguments: Vec<String>,
}

/// One browser of [`AgentOpenedBrowsersJSON`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentOpenedBrowserJSON {
    /// Where the entry applies: `linux`, `windows`. On macOS the system
    /// starts what a program opens, and it is not below the program.
    pub platforms: Vec<String>,
    /// Tool names of its program, lower case without `.exe`.
    pub names: Vec<String>,
    /// The folders it is installed in, from the root of its disk: lower case
    /// with `/`, at both ends too. Only folders it takes an administrator to
    /// write to.
    pub folders: Vec<String>,
}

/// Where launch programs of an agent are on disk: an entry of an
/// [`AgentQuarantinePlanJSON`].
///
/// A file is the entry's when the entry is published for this platform, the
/// file is at one of `paths` or is what one of `commands` names in one of the
/// user's usual program folders (`agent_quarantine_command_folders`), and its
/// real path (every link resolved) holds one of `needles`. A path is written
/// with `/`; a leading `~` is the home of the user account. Paths and
/// commands are kept as written (a file system may tell cases apart);
/// platforms and needles are lower case, and a needle is looked for in the
/// lowercased real path with `\` read as `/`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentQuarantineEntryJSON {
    /// Where the entry applies: `macos`, `linux`, `windows`.
    pub platforms: Vec<String>,
    /// Places of a launch program: absolute, or under the home (`~/...`).
    pub paths: Vec<String>,
    /// Names of a launch program, looked up in the user's usual program
    /// folders.
    pub commands: Vec<String>,
    /// Evidence: the real path of the file holds one of these. Never empty:
    /// without evidence nothing is the agent's.
    pub needles: Vec<String>,
}

impl AgentQuarantineEntryJSON {
    /// Whether the entry is published for `platform`.
    pub fn applies_to(&self, platform: DesktopPlatform) -> bool {
        self.platforms.iter().any(|name| name == platform.as_str())
    }
}

/// Which files are the launch programs of one agent, made non-runnable while
/// the agent is quarantined (`process_control::quarantine_agent_programs`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentQuarantinePlanJSON {
    pub entries: Vec<AgentQuarantineEntryJSON>,
    /// Whether the image of a process of the agent that was stopped is
    /// locked too, when its real path holds a needle of the plan.
    pub lock_images: bool,
    /// The platforms the plan was measured on with the real product. A
    /// quarantine locks nothing on a platform that is not listed.
    pub validated_platforms: Vec<String>,
    /// What is still to measure on real machines, in words.
    pub to_measure: Vec<String>,
}

impl AgentQuarantinePlanJSON {
    /// Whether the plan was measured on `platform` with the real product.
    pub fn is_validated_on(&self, platform: DesktopPlatform) -> bool {
        self.validated_platforms
            .iter()
            .any(|name| name == platform.as_str())
    }

    /// Whether the plan has an entry for `platform`.
    pub fn applies_to(&self, platform: DesktopPlatform) -> bool {
        self.entries.iter().any(|entry| entry.applies_to(platform))
    }

    /// The needles of the entries published for `platform`.
    pub fn needles_on(&self, platform: DesktopPlatform) -> Vec<String> {
        let mut needles: Vec<String> = Vec::new();
        for entry in self.entries.iter().filter(|e| e.applies_to(platform)) {
            for needle in &entry.needles {
                if !needles.contains(needle) {
                    needles.push(needle.clone());
                }
            }
        }
        needles
    }
}

/// The folders a user account usually starts programs from, per desktop
/// platform: where the `commands` of a quarantine plan are looked up. A
/// folder is absolute or under the home (`~/...`), written with `/`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentQuarantineCommandFoldersJSON {
    pub macos: Vec<String>,
    pub linux: Vec<String>,
    pub windows: Vec<String>,
}

impl AgentQuarantineCommandFoldersJSON {
    /// The folders of `platform`.
    pub fn for_platform(&self, platform: DesktopPlatform) -> &[String] {
        match platform {
            DesktopPlatform::Macos => &self.macos,
            DesktopPlatform::Linux => &self.linux,
            DesktopPlatform::Windows => &self.windows,
        }
    }
}

/// Where one agent this build has no code for leaves its files, below the
/// home of a user account and `/`-separated: on every desktop platform
/// (`common`) and per platform. One of them with content says the agent is
/// installed (`published_agents`); none is ever opened. The same key for an
/// agent the code knows is not read.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentInstallMarkersJSON {
    pub common: Vec<String>,
    pub macos: Vec<String>,
    pub linux: Vec<String>,
    pub windows: Vec<String>,
}

impl AgentInstallMarkersJSON {
    /// The markers of `platform`, `common` first.
    pub fn for_platform(&self, platform: DesktopPlatform) -> Vec<String> {
        let listed = match platform {
            DesktopPlatform::Macos => &self.macos,
            DesktopPlatform::Linux => &self.linux,
            DesktopPlatform::Windows => &self.windows,
        };
        self.common.iter().chain(listed).cloned().collect()
    }

    /// The markers of the platform this build runs on. Empty off the
    /// desktop, where no agent runs.
    pub fn for_this_platform(&self) -> Vec<String> {
        DesktopPlatform::current()
            .map(|platform| self.for_platform(platform))
            .unwrap_or_default()
    }
}

/// How the settings file that lists an agent's MCP servers is written.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AgentSettingsFormat {
    Json,
    Toml,
    Yaml,
}

/// What the documents of an instruction place are, by the names the
/// instruction inventory uses.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AgentInstructionKind {
    Rule,
    Skill,
    Command,
    Subagent,
    Memory,
    Prompt,
    Instruction,
    Hook,
}

impl AgentInstructionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Skill => "skill",
            Self::Command => "command",
            Self::Subagent => "subagent",
            Self::Memory => "memory",
            Self::Prompt => "prompt",
            Self::Instruction => "instruction",
            Self::Hook => "hook",
        }
    }
}

/// The settings files that list an agent's MCP servers by name, under `key`:
/// the names that lead to the list from the top of the file (one for YAML).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentMcpServersJSON {
    pub files: PlatformFoldersJSON,
    pub format: AgentSettingsFormat,
    pub key: Vec<String>,
}

/// Documents of one kind: each place is one document, or a folder of them.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentInstructionFilesJSON {
    pub places: PlatformFoldersJSON,
    pub kind: AgentInstructionKind,
}

/// Where one agent this build has no code for keeps its MCP servers and its
/// instruction files. Every place is below the home of a user account,
/// written with `/`, where `*` is any one folder; which places are read is
/// decided in code (`published_agents`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentConfigurationJSON {
    pub mcp_servers: Vec<AgentMcpServersJSON>,
    /// Folders laid out as the known agents lay out theirs: instruction files
    /// by their usual names, and the usual folders (`instruction_inventory`).
    pub instruction_roots: PlatformFoldersJSON,
    /// What the product keeps under names of its own.
    pub instruction_files: Vec<AgentInstructionFilesJSON>,
}

/// See [`AgentConfigurationJSON`].
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentConfigurationPlacesJSON {
    /// Per agent type. An entry this build cannot read (a format or a kind it
    /// does not know) is skipped: nothing of that agent is read.
    #[serde(deserialize_with = "tolerant::detection")]
    pub agents: std::collections::BTreeMap<String, AgentConfigurationJSON>,
}

/// What the transcript parser does not take as the agent's own actions when
/// it derives the expected traffic, ports and acted-on paths of a session.
///
/// `content_input_keys`: tool-call input keys whose values are content the
/// agent wrote or briefed (a `Write` body, an `Edit` string, a sub-agent
/// `prompt`, a Bash `description`, a search `query`) rather than the command,
/// URL or path it acted on. A host written into a file is not traffic the
/// session makes. Compared with the lowercased key (lowercased by
/// [`AgentVisibilityParams::new_from_json`]).
///
/// `remote_shell_programs`: remote shells (`ssh`) and the options of each
/// that take a value: in `ssh [options] host 'command'`, the command runs on
/// the host, so the paths it names are not this host's files. Programs are
/// lowercased basenames; options are matched as written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct TranscriptHintsJSON {
    pub content_input_keys: Vec<String>,
    pub remote_shell_programs: Vec<ProgramOptionsJSON>,
}

/// The directories of one agent's transcript store, relative to a home and
/// `/`-separated: on every platform (`common`) and per desktop platform.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct TranscriptStoreRootsJSON {
    pub common: Vec<String>,
    pub macos: Vec<String>,
    pub linux: Vec<String>,
    pub windows: Vec<String>,
}

/// A desktop platform, as the params publish per-platform lists for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DesktopPlatform {
    Macos,
    Linux,
    Windows,
}

impl DesktopPlatform {
    pub const ALL: [DesktopPlatform; 3] = [Self::Macos, Self::Linux, Self::Windows];

    /// The platform this build runs on; `None` off the desktop (iOS,
    /// Android), where no agent harness runs and no list applies.
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "macos") {
            Some(Self::Macos)
        } else if cfg!(target_os = "linux") {
            Some(Self::Linux)
        } else if cfg!(target_os = "windows") {
            Some(Self::Windows)
        } else {
            None
        }
    }

    /// The platform's key in the params (`macos`, `linux`, `windows`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

impl TranscriptStoreRootsJSON {
    /// The roots of `platform`, `common` first.
    pub fn for_platform(&self, platform: DesktopPlatform) -> Vec<String> {
        let listed = match platform {
            DesktopPlatform::Macos => &self.macos,
            DesktopPlatform::Linux => &self.linux,
            DesktopPlatform::Windows => &self.windows,
        };
        let mut roots = self.common.clone();
        for root in listed {
            if !roots.contains(root) {
                roots.push(root.clone());
            }
        }
        roots
    }

    /// The roots of the platform this build runs on, `common` first. Empty
    /// on a platform that runs no agent harness.
    pub fn for_this_platform(&self) -> Vec<String> {
        DesktopPlatform::current()
            .map(|platform| self.for_platform(platform))
            .unwrap_or_default()
    }
}

/// The agent types of `stores` whose transcript store has a root on
/// `platform`: the only stores a file monitor there publishes, records the
/// writers of and reads (`fim_support::store_specs_for_home`). The write
/// provenance and the session binding by tool-call time run only for these,
/// so a store published with roots for one platform alone confines both to
/// that platform. Empty off the desktop (`None`).
pub fn agents_with_a_store_on(
    stores: &std::collections::BTreeMap<String, TranscriptStoreJSON>,
    platform: Option<DesktopPlatform>,
) -> std::collections::BTreeSet<String> {
    let Some(platform) = platform else {
        return std::collections::BTreeSet::new();
    };
    stores
        .iter()
        .filter(|(_, store)| !store.roots.for_platform(platform).is_empty())
        .map(|(agent, _)| agent.clone())
        .collect()
}

/// [`agents_with_a_store_on`] for the published stores on the platform this
/// build runs on.
pub fn agents_with_a_store_here() -> std::collections::BTreeSet<String> {
    agents_with_a_store_on(
        &PARAMS_SNAPSHOT.load().transcript_stores,
        DesktopPlatform::current(),
    )
}

/// One agent type's transcript store.
///
/// - `roots`: the store's directories under a home.
/// - `path_segment`: a directory name a transcript's path carries below the
///   root (Cursor keeps transcripts in an `agent-transcripts` directory of
///   each project), or empty. Lowercased by
///   [`AgentVisibilityParams::new_from_json`].
/// - `excluded_segments`: directory names below the root whose files are not
///   transcripts, lowercased.
/// - `subagent_segment`: the directory name whose files are a subagent's
///   transcripts, the main conversation's being the directory above it, or
///   empty; lowercased.
/// - `file_suffixes`: the endings of a transcript file, lowercased.
/// - `pid_file_roots` / `pid_file_suffixes`: the directories (relative to a
///   home) and endings of the files that name a harness process; the file's
///   stem is the process id.
/// - `writer_images`: tool names of the images that write the store, besides
///   the agent's own process names; lowercased.
/// - `launcher_identities`: images that start the store's harness and are
///   not the agent ([`LauncherImageJSON`]): each a tool name or a
///   `/`-separated path pattern (`*` stands for the characters of one
///   segment, a whole segment `**` for any number of segments), matched
///   against the image path lowercased with `/` separators, and the code
///   signer the process must be measured with: a launcher is never admitted
///   by its image alone. The published store also carries
///   `launcher_images`, the launchers as patterns alone: the shape 2.3.3
///   clients parse (a file they cannot parse leaves them on their embedded
///   snapshot). This client neither declares nor reads it.
/// - `append_only`: the harness only ever appends to a transcript.
/// - `call_logged_before_spawn`: the harness writes a shell call's line
///   before it starts the command.
/// - `finding_mode`: how a write to the store by another process is reported
///   ([`TranscriptFindingMode`]).
///
/// The two booleans are measured per agent and published; a store the
/// params do not list answers `false` to each, and
/// [`TranscriptFindingMode::Off`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct TranscriptStoreJSON {
    pub roots: TranscriptStoreRootsJSON,
    pub path_segment: String,
    pub excluded_segments: Vec<String>,
    pub subagent_segment: String,
    pub file_suffixes: Vec<String>,
    pub pid_file_roots: Vec<String>,
    pub pid_file_suffixes: Vec<String>,
    pub writer_images: Vec<String>,
    pub launcher_identities: Vec<LauncherImageJSON>,
    pub append_only: bool,
    pub call_logged_before_spawn: bool,
    pub finding_mode: TranscriptFindingMode,
}

/// An image that starts a store's harness and is not the agent: its image (a
/// lowercase tool name or a `/`-separated pattern, see
/// [`TranscriptStoreJSON`]) and the code signer (macOS) it must be measured
/// with, the identifier exact or, with `signing_id_prefix`, a prefix ending
/// at a `.`.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct LauncherImageJSON {
    pub image: String,
    pub team_id: String,
    pub signing_id: String,
    pub signing_id_prefix: bool,
}

impl LauncherImageJSON {
    /// A launcher published with no signer at all: read by its image, for a
    /// process whose signer no sensor measured (Linux, Windows, a macOS row
    /// without a measurement), as every launcher was read before signers
    /// were measured. A measured process never matches it.
    pub fn is_image_only(&self) -> bool {
        self.team_id.is_empty() && self.signing_id.is_empty() && !self.signing_id_prefix
    }

    /// The launcher's signer.
    pub fn signer(&self) -> crate::vuln_detector_params::CodeSignerJSON {
        crate::vuln_detector_params::CodeSignerJSON {
            team_id: self.team_id.clone(),
            signing_id: self.signing_id.clone(),
            signing_id_prefix: self.signing_id_prefix,
        }
    }
}

/// How a write to an agent's transcript store by another process is
/// reported, as published per agent (`off`, `shadow`, `alert`). A value
/// outside the three does not parse.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptFindingMode {
    /// Counted per class only.
    Off,
    /// Reported at the lowest grade, with the grade it would have.
    Shadow,
    /// Reported at its own grade.
    Alert,
}

/// The bounds of the reader of a growing transcript
/// (`agent_transcripts::capture`): the longest line it parses, how much it
/// reads in one pass, how far behind the end of a file it may fall (bytes,
/// seconds), how far a file's own creation time may differ from the creation
/// recorded for it, how long after a line was read a report may still name
/// the process that wrote it, and how long after the first report for a file
/// the report of its creation is still taken as its creation, which the
/// store-writer record applies (`flodbadd::store_writers::StoreSpec`;
/// milliseconds, 0: never), how many transcripts the reader holds at once,
/// and how long the trust store looks up again a file whose creator the
/// process lineage did not hold yet (milliseconds).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptCaptureJSON {
    pub max_line_bytes: u64,
    pub max_pass_bytes: u64,
    pub max_backlog_bytes: u64,
    pub max_backlog_secs: u64,
    pub creation_time_slack_ms: u64,
    pub late_report_ms: u64,
    pub creation_reorder_ms: u64,
    pub max_files_held: u64,
    pub creator_retry_ms: u64,
}

/// What the argument of a file tool names ([`AgentFileCallJSON`]). A new value
/// is published under a new field name: a client that does not know it would
/// refuse the file.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentFileArgument {
    /// A file: the folder it is in is the one used.
    File,
    /// A folder: the one that is listed or searched. A search also takes one
    /// file.
    Folder,
    /// A pattern of file names (`/work/**/*.rs`): one that starts at a root
    /// names the folder before its first wildcard.
    Pattern,
    /// A patch that names its files in its `*** Update File:` lines.
    Patch,
}

/// What a file tool does with what its argument names.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentFileAct {
    Read,
    Change,
    /// The file is gone once the tool ran.
    Remove,
}

/// Tools of an agent whose arguments name files or folders.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentFileCallJSON {
    /// Names of the tools, compared without case.
    pub tools: Vec<String>,
    /// The arguments that name the file or the folder, as written: each one
    /// that is there counts.
    pub arguments: Vec<String>,
    pub names: AgentFileArgument,
    pub act: AgentFileAct,
}

/// Folders per desktop platform, written as a rule of a folder allow list
/// (`edamame_backend::ai_folder_rule`); or the places of
/// [`AgentConfigurationJSON`], written as it says.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformFoldersJSON {
    pub common: Vec<String>,
    pub macos: Vec<String>,
    pub linux: Vec<String>,
    pub windows: Vec<String>,
}

impl PlatformFoldersJSON {
    pub fn on(&self, platform: DesktopPlatform) -> impl Iterator<Item = &str> {
        let own = match platform {
            DesktopPlatform::Macos => &self.macos,
            DesktopPlatform::Linux => &self.linux,
            DesktopPlatform::Windows => &self.windows,
        };
        self.common.iter().chain(own).map(String::as_str)
    }
}

/// The folders AI agents use (`agent_folders`): how an agent's records name
/// them, and the ones that are always allowed.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentFoldersJSON {
    /// Per agent type, the tools of its records that name a file or a folder.
    /// An agent that is not here is not measured.
    pub file_calls: std::collections::BTreeMap<String, Vec<AgentFileCallJSON>>,
    /// Per agent type, where the folders of the computer are in the virtual
    /// machine some of its sessions run in: `/sessions/*/mnt` for a folder
    /// `Work` seen there as `/sessions/<name>/mnt/Work`. Everything else such
    /// a session names is inside the machine.
    pub machine_mounts: std::collections::BTreeMap<String, String>,
    /// Agent types whose processes write files for the agent alone. A program
    /// a person works in as well (an editor, a desktop application) is not
    /// here: a file it writes may be the person's.
    pub file_changes: Vec<String>,
    /// Per agent type, its settings, its state and its programs.
    pub agent_folders: std::collections::BTreeMap<String, PlatformFoldersJSON>,
    /// Folders for temporary files.
    pub temporary_folders: PlatformFoldersJSON,
    /// The programs and libraries of the system, for reads only.
    pub system_folders: PlatformFoldersJSON,
}

/// Raw JSON shape of `agent-visibility-params-db.json`. No serde defaults:
/// the published JSON always carries every field; a missing field fails the
/// parse and the embedded snapshot (which has all fields) stays in effect.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AgentVisibilityParamsJSON {
    pub date: String,
    pub signature: String,
    /// High-precision, vendor-anchored secret signatures for agent
    /// TRANSCRIPT text (BR-1). Tighter than the file-scan list: transcripts
    /// legitimately discuss keys all day, so only vendor prefixes and PEM
    /// headers qualify.
    pub transcript_secret_signatures: Vec<TranscriptSignatureJSON>,
    /// Deterministic prompt-injection bait phrase signatures for agent
    /// TRANSCRIPT text (BR-2).
    #[serde(deserialize_with = "tolerant::detection")]
    pub prompt_injection_signatures: Vec<TranscriptSignatureJSON>,
    /// Critical-subprocess classes for the agent subprocess visibility
    /// surface (blast-radius computation).
    #[serde(deserialize_with = "tolerant::detection")]
    pub agent_critical_subprocess_catalog: Vec<CriticalSubprocessClassJSON>,
    /// Needles that mark an agent environment-variable key as
    /// secret-bearing (matched uppercased).
    #[serde(deserialize_with = "tolerant::detection")]
    pub agent_secret_env_key_needles: Vec<String>,
    /// Model-id prefixes used to recognize an LLM model family (lowercased).
    #[serde(deserialize_with = "tolerant::informational")]
    pub agent_model_family_prefixes: Vec<String>,
    /// Case-sensitive JSON field keys carrying the model identifier.
    #[serde(deserialize_with = "tolerant::informational")]
    pub agent_model_field_keys: Vec<String>,
    /// Case-sensitive JSON container keys the model-id extractor descends into.
    #[serde(deserialize_with = "tolerant::informational")]
    pub agent_model_container_keys: Vec<String>,
    /// Per-class keyword lists used to classify MCP tool privileges.
    pub agent_tool_privilege_keywords: AgentToolPrivilegeKeywordsJSON,
    /// Thresholds for the recursion / delegation visibility finding.
    pub agent_recursion_thresholds: AgentRecursionThresholdsJSON,
    /// Per-model USD-per-1M-token price table (agent-transcript economics).
    pub model_pricing: ModelPricingJSON,
    /// Next-step prompt templates for the augmentation path (verbatim).
    #[serde(deserialize_with = "tolerant::informational")]
    pub augmentation_prompt_templates: Vec<AugmentationPromptTemplateJSON>,
    /// Enlightenment Coach templates (verbatim).
    #[serde(deserialize_with = "tolerant::informational")]
    pub augmentation_coach_templates: Vec<AugmentationCoachTemplateJSON>,
    /// Unified history-retention policy for the agent history stores.
    pub history_retention: HistoryRetentionJSON,
    /// Workspace attribution of agent sessions (see
    /// [`WorkspaceAttributionJSON`]).
    pub workspace_attribution: WorkspaceAttributionJSON,
    /// Instruction inventory rules (see [`InstructionInventoryJSON`]).
    pub instruction_inventory: InstructionInventoryJSON,
    /// Instruction reference rules (see [`InstructionReferencesJSON`]).
    pub instruction_references: InstructionReferencesJSON,
    /// Agent-governance harness catalog (see [`AgentHarnessesJSON`]).
    pub agent_harnesses: AgentHarnessesJSON,
    /// Agent confinement rules (see [`AgentConfinementJSON`]).
    pub agent_confinement: AgentConfinementJSON,
    /// Host-privilege assessment rules (see [`HostPrivilegeJSON`]).
    pub host_privilege: HostPrivilegeJSON,
    /// MCP discovery locations (see [`McpDiscoveryJSON`]).
    pub mcp_discovery: McpDiscoveryJSON,
    /// MCP credential markers (see [`McpCredentialMarkersJSON`]).
    pub mcp_credential_markers: McpCredentialMarkersJSON,
    /// Sub-agent spawn markers (see [`DelegationMarkersJSON`]).
    pub delegation_markers: DelegationMarkersJSON,
    /// Per agent type, the agent's own model traffic (see
    /// [`AgentLlmTrafficJSON`]).
    pub agent_llm_traffic: std::collections::BTreeMap<String, AgentLlmTrafficJSON>,
    /// Per agent type, the endpoints of its model service when the user is
    /// signed in with an account instead of an API key (Codex with a ChatGPT
    /// account: `chatgpt.com:443`), `host:port`, each also in the agent's
    /// `llm_hosts`. [`AgentVisibilityParams::new_from_json`] adds them to the
    /// agent's `provider_endpoints` (2.4.3).
    pub agent_account_model_endpoints: std::collections::BTreeMap<String, Vec<String>>,
    /// What each harness of `agent_harnesses` documents itself as confining
    /// (2.4.3): declared, not measured. A harness may be installed and not
    /// configured, which is what an in-scope finding then exposes. A slug
    /// without an entry declares nothing.
    pub agent_harness_confinement_scopes:
        std::collections::BTreeMap<String, Vec<crate::harness_efficacy::HarnessActionClass>>,
    /// See [`ObservedInstructionPathsJSON`].
    pub observed_instruction_paths: ObservedInstructionPathsJSON,
    /// What the transcript parser does not take as the agent's actions (see
    /// [`TranscriptHintsJSON`]).
    pub transcript_hints: TranscriptHintsJSON,
    /// Per agent type, its transcript store (see [`TranscriptStoreJSON`]).
    #[serde(deserialize_with = "tolerant::detection")]
    pub transcript_stores: std::collections::BTreeMap<String, TranscriptStoreJSON>,
    /// The transcript reader's bounds (see [`TranscriptCaptureJSON`]).
    pub transcript_capture: TranscriptCaptureJSON,
    /// Per agent type, what on its harness's command line says print mode
    /// (see [`PrintModeMarkersJSON`]).
    pub print_mode_markers: std::collections::BTreeMap<String, PrintModeMarkersJSON>,
    /// Which agent a process belongs to, by name and path (see
    /// [`AgentIdentityPathsJSON`]).
    pub agent_identity_paths: AgentIdentityPathsJSON,
    /// Per agent type, how its running processes are found when they are to
    /// be stopped (see [`AgentStopPlanJSON`]). Not a tolerant list: an entry
    /// this build cannot read refuses the file, and nothing is stopped on a
    /// plan read in part.
    pub agent_stop_plans: std::collections::BTreeMap<String, AgentStopPlanJSON>,
    /// Per agent type, the editors it can run inside of (see
    /// [`AgentEmbeddedHostJSON`]).
    pub agent_embedded_hosts: std::collections::BTreeMap<String, Vec<AgentEmbeddedHostJSON>>,
    /// Per agent type, the services of the system its application brings (see
    /// [`AgentStopServiceJSON`]). The one list a published file may lack: a
    /// file from before it is taken, and names no service. An `Option`, so
    /// that what is missing is read as missing and a list that is there is
    /// read strictly.
    pub agent_stop_services: Option<std::collections::BTreeMap<String, Vec<AgentStopServiceJSON>>>,
    /// The browsers an agent can open for its user (see
    /// [`AgentOpenedBrowsersJSON`]). May be missing, as `agent_folders`: a
    /// file from before it is taken, and the embedded one is in force.
    pub agent_opened_browsers: Option<AgentOpenedBrowsersJSON>,
    /// Per agent type, which files are its launch programs, made
    /// non-runnable while the agent is quarantined (see
    /// [`AgentQuarantinePlanJSON`]). Not a tolerant list, for the reason
    /// given for the stop plans: no file is changed on a plan read in part.
    pub agent_quarantine_plans: std::collections::BTreeMap<String, AgentQuarantinePlanJSON>,
    /// Where the `commands` of a quarantine plan are looked up (see
    /// [`AgentQuarantineCommandFoldersJSON`]).
    pub agent_quarantine_command_folders: AgentQuarantineCommandFoldersJSON,
    /// Per agent type this build may have no code for, the files that say it
    /// is installed (see [`AgentInstallMarkersJSON`]). Not a tolerant list,
    /// like the stop plans: an agent is not looked for by part of its entry.
    pub agent_install_markers: std::collections::BTreeMap<String, AgentInstallMarkersJSON>,
    /// The folders agents use (see [`AgentFoldersJSON`]). May be missing, as
    /// `agent_stop_services`: a file from before it is taken, and the embedded
    /// one is in force. Read strictly when it is there.
    pub agent_folders: Option<AgentFoldersJSON>,
    /// Where agents this build may have no code for keep their MCP servers
    /// and instruction files (see [`AgentConfigurationPlacesJSON`]). May be
    /// missing, as `agent_stop_services`: a file from before it is taken, and
    /// describes no agent.
    pub agent_configuration_places: Option<AgentConfigurationPlacesJSON>,
}

/// Normalized runtime snapshot of the agent-visibility params.
#[derive(Clone)]
pub struct AgentVisibilityParams {
    pub date: String,
    pub signature: String,
    pub transcript_secret_signatures: Vec<TranscriptSignatureJSON>,
    pub prompt_injection_signatures: Vec<TranscriptSignatureJSON>,
    pub agent_critical_subprocess_catalog: Vec<CriticalSubprocessClassJSON>,
    pub agent_secret_env_key_needles: Vec<String>,
    pub agent_model_family_prefixes: Vec<String>,
    pub agent_model_field_keys: Vec<String>,
    pub agent_model_container_keys: Vec<String>,
    pub agent_tool_privilege_keywords: AgentToolPrivilegeKeywordsJSON,
    pub agent_recursion_thresholds: AgentRecursionThresholdsJSON,
    /// Per-model price table with `match_substring` lowercased for matching.
    pub model_pricing: ModelPricingJSON,
    /// Next-step prompt templates for the augmentation path (verbatim).
    pub augmentation_prompt_templates: Vec<AugmentationPromptTemplateJSON>,
    /// Enlightenment Coach templates (verbatim).
    pub augmentation_coach_templates: Vec<AugmentationCoachTemplateJSON>,
    /// Unified history-retention policy for the agent history stores.
    pub history_retention: HistoryRetentionJSON,
    /// Workspace attribution, program names / extensions / markers
    /// lowercased.
    pub workspace_attribution: WorkspaceAttributionJSON,
    /// Instruction inventory rules, extensions and compared names lowercased.
    pub instruction_inventory: InstructionInventoryJSON,
    /// Instruction reference rules, lowercased.
    pub instruction_references: InstructionReferencesJSON,
    /// Agent-governance harness catalog, as written.
    pub agent_harnesses: AgentHarnessesJSON,
    /// Agent confinement rules, needles lowercased.
    pub agent_confinement: AgentConfinementJSON,
    /// Host-privilege assessment rules, binary names lowercased and
    /// environment-variable names uppercased.
    pub host_privilege: HostPrivilegeJSON,
    /// MCP discovery locations, suffixes lowercased.
    pub mcp_discovery: McpDiscoveryJSON,
    /// MCP credential markers, header markers lowercased and
    /// environment-variable needles uppercased.
    pub mcp_credential_markers: McpCredentialMarkersJSON,
    /// Sub-agent spawn markers, tool names and text markers lowercased.
    pub delegation_markers: DelegationMarkersJSON,
    /// Per agent type, its own model traffic: `llm_hosts` as written (the
    /// parser declares them verbatim), `provider_endpoints` lowercased.
    pub agent_llm_traffic: std::collections::BTreeMap<String, AgentLlmTrafficJSON>,
    pub agent_harness_confinement_scopes:
        std::collections::BTreeMap<String, Vec<crate::harness_efficacy::HarnessActionClass>>,
    pub observed_instruction_paths: ObservedInstructionPathsJSON,
    /// Content input keys and remote-shell programs lowercased.
    pub transcript_hints: TranscriptHintsJSON,
    /// Per agent type, its transcript store: the path segment, the endings
    /// and the writer images lowercased, roots as written.
    pub transcript_stores: std::collections::BTreeMap<String, TranscriptStoreJSON>,
    /// The transcript reader's bounds, as written.
    pub transcript_capture: TranscriptCaptureJSON,
    /// Per agent type (lower case), its print-mode markers, as written.
    pub print_mode_markers: std::collections::BTreeMap<String, PrintModeMarkersJSON>,
    /// Which agent a process belongs to, by name and path: needles and agent
    /// types lowercased, path patterns as written.
    pub agent_identity_paths: AgentIdentityPathsJSON,
    /// Per agent type (lower case), its stop plan: names, needles, titles
    /// and platforms lowercased, needles with `/`; an entry with an empty
    /// name, platform or needle dropped.
    pub agent_stop_plans: std::collections::BTreeMap<String, AgentStopPlanJSON>,
    /// Per agent type (lower case), the editors it can run inside of:
    /// platforms and names lowercased, folders as written; an entry with an
    /// empty list or item, or a folder that is not under the home, dropped.
    pub agent_embedded_hosts: std::collections::BTreeMap<String, Vec<AgentEmbeddedHostJSON>>,
    /// Per agent type (lower case), the services its application brings:
    /// platforms and needles lowercased, needles with `/`, names as written;
    /// an entry with an empty list or item dropped. Empty for a file without
    /// the list.
    pub agent_stop_services: std::collections::BTreeMap<String, Vec<AgentStopServiceJSON>>,
    /// The browsers an agent can open for its user: platforms, names and
    /// folders lowercased, folders with `/`; an entry with an empty list or
    /// item, or a folder that is no whole one, dropped. `None` when the file
    /// is from before they were published ([`agent_opened_browsers`] answers
    /// with the embedded ones).
    pub agent_opened_browsers: Option<AgentOpenedBrowsersJSON>,
    /// Per agent type (lower case), its quarantine plan: platforms and
    /// needles lowercased, needles with `/`, paths and commands trimmed and
    /// otherwise as written; an entry without a platform or a needle, or
    /// with an empty item, dropped.
    pub agent_quarantine_plans: std::collections::BTreeMap<String, AgentQuarantinePlanJSON>,
    /// The folders the commands of a quarantine plan are looked up in,
    /// trimmed, empty ones dropped.
    pub agent_quarantine_command_folders: AgentQuarantineCommandFoldersJSON,
    /// Per agent type, its install markers, as written; what cannot say that
    /// a product is installed (`published_agents::is_a_marker`) dropped, and
    /// so are an agent type that is no slug and one left without a marker.
    pub agent_install_markers: std::collections::BTreeMap<String, AgentInstallMarkersJSON>,
    /// The folders agents use, agent types lowercased; `None` when the file
    /// is from before they were published ([`agent_folders`] answers with the
    /// embedded ones).
    pub agent_folders: Option<AgentFoldersJSON>,
    /// Where agents known from the published files only keep their MCP
    /// servers and instruction files, as published: `published_agents`
    /// judges each place.
    pub agent_configuration_places: std::collections::BTreeMap<String, AgentConfigurationJSON>,
    /// The entries of the published lists these params were parsed from that
    /// this build could not read, and skipped ([`params_from_published_json`],
    /// `threatmodels_rs::tolerant`). Empty for the embedded snapshot (a test
    /// holds it to that) and for params built with `new_from_json`.
    pub skipped_entries: Vec<tolerant::SkippedEntry>,
}

impl CloudSignature for AgentVisibilityParams {
    fn get_signature(&self) -> String {
        self.signature.clone()
    }
    fn set_signature(&mut self, signature: String) {
        self.signature = signature;
    }
}

fn normalize_signature_list(
    signatures: &[TranscriptSignatureJSON],
) -> Vec<TranscriptSignatureJSON> {
    signatures
        .iter()
        .map(|sig| TranscriptSignatureJSON {
            label: sig.label.clone(),
            mode: sig.mode.to_ascii_lowercase(),
            hits: sig.hits,
            per_marker: sig.per_marker,
            markers: sig.markers.iter().map(|m| m.to_ascii_lowercase()).collect(),
        })
        .collect()
}

fn normalize_agent_tool_privilege_keywords(
    keywords: &AgentToolPrivilegeKeywordsJSON,
) -> AgentToolPrivilegeKeywordsJSON {
    let lower =
        |xs: &[String]| -> Vec<String> { xs.iter().map(|x| x.to_ascii_lowercase()).collect() };
    AgentToolPrivilegeKeywordsJSON {
        shell: lower(&keywords.shell),
        filesystem_write: lower(&keywords.filesystem_write),
        filesystem_read: lower(&keywords.filesystem_read),
        browser: lower(&keywords.browser),
        git: lower(&keywords.git),
        database: lower(&keywords.database),
        secret_access: lower(&keywords.secret_access),
        network: lower(&keywords.network),
    }
}

/// Lowercases every entry's `match_substring` so resolution against a
/// lowercased model id is consistent regardless of how the JSON was cased.
/// The `default` entry's `match_substring` is ignored at runtime but is
/// lowercased too for uniformity.
fn normalize_model_pricing(pricing: &ModelPricingJSON) -> ModelPricingJSON {
    let lower_entry = |e: &ModelPriceEntryJSON| ModelPriceEntryJSON {
        input: e.input,
        output: e.output,
        cache_write: e.cache_write,
        cache_read: e.cache_read,
        match_substring: e.match_substring.to_ascii_lowercase(),
    };
    ModelPricingJSON {
        default: lower_entry(&pricing.default),
        entries: pricing.entries.iter().map(lower_entry).collect(),
    }
}

/// Lowercases what the launch recognizer compares case-insensitively:
/// program names, extensions, package markers, variable spellings and the
/// start markers, and the fleet-workspace matchers (compared with a
/// lowercased reference). Keys, options, roots, project directories and
/// labels are kept as written.
fn normalize_workspace_attribution(w: &WorkspaceAttributionJSON) -> WorkspaceAttributionJSON {
    let lower =
        |xs: &[String]| -> Vec<String> { xs.iter().map(|x| x.to_ascii_lowercase()).collect() };
    let lower_programs = |xs: &[ProgramOptionsJSON]| -> Vec<ProgramOptionsJSON> {
        xs.iter()
            .map(|p| ProgramOptionsJSON {
                program: p.program.to_ascii_lowercase(),
                options: p.options.clone(),
            })
            .collect()
    };
    WorkspaceAttributionJSON {
        agent_cli_programs: lower(&w.agent_cli_programs),
        agent_cli_subcommands: w
            .agent_cli_subcommands
            .iter()
            .map(|c| ProgramSubcommandJSON {
                program: c.program.to_ascii_lowercase(),
                subcommand: c.subcommand.to_ascii_lowercase(),
            })
            .collect(),
        agent_cli_package_markers: lower(&w.agent_cli_package_markers),
        package_runner_programs: lower(&w.package_runner_programs),
        package_exec_programs: lower(&w.package_exec_programs),
        package_exec_subcommands: lower(&w.package_exec_subcommands),
        shell_programs: lower(&w.shell_programs),
        powershell_programs: lower(&w.powershell_programs),
        powershell_script_options: lower(&w.powershell_script_options),
        interpreter_program_prefixes: lower(&w.interpreter_program_prefixes),
        source_programs: lower(&w.source_programs),
        wrapper_programs: lower(&w.wrapper_programs),
        wrapper_value_options: lower_programs(&w.wrapper_value_options),
        wrapper_slash_option_programs: lower(&w.wrapper_slash_option_programs),
        wrapper_duration_programs: lower(&w.wrapper_duration_programs),
        wrapper_title_programs: lower(&w.wrapper_title_programs),
        wrapper_program_options: lower_programs(&w.wrapper_program_options),
        lookup_options: lower_programs(&w.lookup_options),
        detaching_programs: lower(&w.detaching_programs),
        change_directory_programs: lower(&w.change_directory_programs),
        executable_extensions: lower(&w.executable_extensions),
        script_extensions: lower(&w.script_extensions),
        command_keys: w.command_keys.clone(),
        working_directory_keys: w.working_directory_keys.clone(),
        write_path_keys: w.write_path_keys.clone(),
        write_content_keys: w.write_content_keys.clone(),
        write_edit_list_keys: w.write_edit_list_keys.clone(),
        background_flag_keys: w.background_flag_keys.clone(),
        background_wait_keys: w.background_wait_keys.clone(),
        patch_file_headers: w.patch_file_headers.clone(),
        home_variables: lower(&w.home_variables),
        temp_variables: lower(&w.temp_variables),
        headless_entrypoint_prefixes: lower(&w.headless_entrypoint_prefixes),
        headless_originators: lower(&w.headless_originators),
        headless_sources: lower(&w.headless_sources),
        subagent_directory: w.subagent_directory.clone(),
        temp_roots: w.temp_roots.clone(),
        path_aliases: w.path_aliases.clone(),
        home_parent_directories: w.home_parent_directories.clone(),
        launch_clock_slack_secs: w.launch_clock_slack_secs,
        background_launch_window_secs: w.background_launch_window_secs,
        subagent_lookback_margin_secs: w.subagent_lookback_margin_secs,
        max_launch_chain: w.max_launch_chain,
        temporary_workspace_label: w.temporary_workspace_label.clone(),
        agent_labels: w.agent_labels.clone(),
        project_directories: w.project_directories.clone(),
        fleet_workspace_references: w
            .fleet_workspace_references
            .iter()
            .map(|r| FleetWorkspaceReferenceJSON {
                agent_type: r.agent_type.clone(),
                equals: lower(&r.equals),
                contains: lower(&r.contains),
                ends_with: lower(&r.ends_with),
                conditional_suffixes: r
                    .conditional_suffixes
                    .iter()
                    .map(|c| ConditionalSuffixJSON {
                        suffix: c.suffix.to_ascii_lowercase(),
                        when_contains: c.when_contains.to_ascii_lowercase(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// Lowercases the extensions and the file and directory names the inventory
/// compares with lowercased names. Directories and paths joined onto a root
/// are kept as written.
fn normalize_instruction_inventory(i: &InstructionInventoryJSON) -> InstructionInventoryJSON {
    let lower =
        |xs: &[String]| -> Vec<String> { xs.iter().map(|x| x.to_ascii_lowercase()).collect() };
    InstructionInventoryJSON {
        agent_subdirectories: i.agent_subdirectories.clone(),
        artifact_extensions: lower(&i.artifact_extensions),
        document_extensions: lower(&i.document_extensions),
        toplevel_instruction_files: lower(&i.toplevel_instruction_files),
        toplevel_rule_extensions: lower(&i.toplevel_rule_extensions),
        skill_entry_files: lower(&i.skill_entry_files),
        skill_tree_directories: lower(&i.skill_tree_directories),
        nested_roots: i.nested_roots.clone(),
        workspace_toplevel_files: i.workspace_toplevel_files.clone(),
        workspace_config_directories: i.workspace_config_directories.clone(),
        workspace_subdirectories: i.workspace_subdirectories.clone(),
    }
}

/// Lowercases the container name needles (compared with lowercased directory
/// names); everything else is kept as written.
fn normalize_agent_confinement(c: &AgentConfinementJSON) -> AgentConfinementJSON {
    AgentConfinementJSON {
        container_name_needles: c
            .container_name_needles
            .iter()
            .map(|(agent, needles)| {
                (
                    agent.clone(),
                    needles.iter().map(|n| n.to_ascii_lowercase()).collect(),
                )
            })
            .collect(),
        ..c.clone()
    }
}

/// Lowercases the escalatable binary names and families (compared with a
/// lowercased basename) and uppercases the escalatable environment variables;
/// users, groups and paths are kept as written.
fn normalize_host_privilege(h: &HostPrivilegeJSON) -> HostPrivilegeJSON {
    let lower =
        |xs: &[String]| -> Vec<String> { xs.iter().map(|x| x.to_ascii_lowercase()).collect() };
    HostPrivilegeJSON {
        escalatable_binaries: lower(&h.escalatable_binaries),
        escalatable_binary_families: lower(&h.escalatable_binary_families),
        escalatable_environment_variables: h
            .escalatable_environment_variables
            .iter()
            .map(|v| v.to_ascii_uppercase())
            .collect(),
        ..h.clone()
    }
}

/// Lowercases every reference rule: tokens are compared lowercased.
fn normalize_instruction_references(r: &InstructionReferencesJSON) -> InstructionReferencesJSON {
    let lower =
        |xs: &[String]| -> Vec<String> { xs.iter().map(|x| x.to_ascii_lowercase()).collect() };
    InstructionReferencesJSON {
        basenames: lower(&r.basenames),
        folder_segments: lower(&r.folder_segments),
        file_segments: lower(&r.file_segments),
        document_extensions: lower(&r.document_extensions),
    }
}

fn normalize_agent_identity_paths(paths: &AgentIdentityPathsJSON) -> AgentIdentityPathsJSON {
    let by_agent = |lists: &std::collections::BTreeMap<String, Vec<String>>| {
        lists
            .iter()
            .map(|(agent, list)| (agent.trim().to_ascii_lowercase(), list.clone()))
            .collect()
    };
    AgentIdentityPathsJSON {
        lineage_needles: paths
            .lineage_needles
            .iter()
            // An empty needle is in every text.
            .filter(|entry| !entry.needle.trim().is_empty())
            .map(|entry| AgentIdentityNeedleJSON {
                needle: entry.needle.to_ascii_lowercase(),
                agent_type: entry.agent_type.trim().to_ascii_lowercase(),
                with_store: entry.with_store,
            })
            .collect(),
        title_runtimes: paths
            .title_runtimes
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .collect(),
        scope_parent_paths: by_agent(&paths.scope_parent_paths),
        scope_lineage_paths: by_agent(&paths.scope_lineage_paths),
    }
}

/// Lowercases the stop plans and writes their needles with `/`. An entry
/// with an empty name, platform or needle is dropped whole: an empty needle
/// is in every path, and an entry that lost its evidence would recognise
/// every program of its name.
fn normalize_agent_stop_plans(
    plans: &std::collections::BTreeMap<String, AgentStopPlanJSON>,
) -> std::collections::BTreeMap<String, AgentStopPlanJSON> {
    let text = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|item| item.trim().to_ascii_lowercase())
            .collect()
    };
    let path = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|item| item.trim().to_ascii_lowercase().replace('\\', "/"))
            .collect()
    };
    let entries = |list: &[AgentStopEntryJSON]| -> Vec<AgentStopEntryJSON> {
        list.iter()
            .map(|entry| AgentStopEntryJSON {
                platforms: text(&entry.platforms),
                names: text(&entry.names),
                path_needles: path(&entry.path_needles),
                path_excludes: path(&entry.path_excludes),
                script_needles: path(&entry.script_needles),
                titles: text(&entry.titles),
            })
            .filter(|entry| {
                !entry.names.is_empty()
                    && !entry.platforms.is_empty()
                    && [
                        &entry.platforms,
                        &entry.names,
                        &entry.path_needles,
                        &entry.path_excludes,
                        &entry.script_needles,
                        &entry.titles,
                    ]
                    .iter()
                    .all(|list| list.iter().all(|item| !item.is_empty()))
            })
            .collect()
    };
    plans
        .iter()
        .map(|(agent, plan)| {
            (
                agent.trim().to_ascii_lowercase(),
                AgentStopPlanJSON {
                    separable: entries(&plan.separable),
                    host: entries(&plan.host),
                    signers: plan.signers.clone(),
                    include_privileged: plan.include_privileged,
                    validated_platforms: text(&plan.validated_platforms),
                    to_measure: plan.to_measure.clone(),
                },
            )
        })
        .collect()
}

/// Lowercases the platforms and the needles of the quarantine plans and
/// writes the needles with `/`; paths and commands are trimmed and otherwise
/// kept as written. An entry without a platform or without a needle, or with
/// an empty item, is dropped whole: an empty needle is in every path, and an
/// entry that lost its evidence would take any file at its places for the
/// agent's.
fn normalize_agent_quarantine_plans(
    plans: &std::collections::BTreeMap<String, AgentQuarantinePlanJSON>,
) -> std::collections::BTreeMap<String, AgentQuarantinePlanJSON> {
    let text = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|item| item.trim().to_ascii_lowercase())
            .collect()
    };
    let written = |list: &[String]| -> Vec<String> {
        list.iter().map(|item| item.trim().to_string()).collect()
    };
    plans
        .iter()
        .map(|(agent, plan)| {
            (
                agent.trim().to_ascii_lowercase(),
                AgentQuarantinePlanJSON {
                    entries: plan
                        .entries
                        .iter()
                        .map(|entry| AgentQuarantineEntryJSON {
                            platforms: text(&entry.platforms),
                            paths: written(&entry.paths),
                            commands: written(&entry.commands),
                            needles: entry
                                .needles
                                .iter()
                                .map(|item| item.trim().to_ascii_lowercase().replace('\\', "/"))
                                .collect(),
                        })
                        .filter(|entry| {
                            !entry.platforms.is_empty()
                                && !entry.needles.is_empty()
                                && [
                                    &entry.platforms,
                                    &entry.paths,
                                    &entry.commands,
                                    &entry.needles,
                                ]
                                .iter()
                                .all(|list| list.iter().all(|item| !item.is_empty()))
                        })
                        .collect(),
                    lock_images: plan.lock_images,
                    validated_platforms: text(&plan.validated_platforms),
                    to_measure: plan.to_measure.clone(),
                },
            )
        })
        .collect()
}

/// The editors agents run inside of. An entry that could name every program
/// or every home is dropped whole.
fn normalize_agent_embedded_hosts(
    hosts: &std::collections::BTreeMap<String, Vec<AgentEmbeddedHostJSON>>,
) -> std::collections::BTreeMap<String, Vec<AgentEmbeddedHostJSON>> {
    let text = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|item| item.trim().to_ascii_lowercase())
            .collect()
    };
    hosts
        .iter()
        .map(|(agent, entries)| {
            let entries = entries
                .iter()
                .map(|entry| AgentEmbeddedHostJSON {
                    platforms: text(&entry.platforms),
                    names: text(&entry.names),
                    folders: entry
                        .folders
                        .iter()
                        .map(|folder| folder.trim().to_string())
                        .collect(),
                })
                .filter(|entry| {
                    [&entry.platforms, &entry.names, &entry.folders]
                        .iter()
                        .all(|list| !list.is_empty() && list.iter().all(|item| !item.is_empty()))
                        && entry.folders.iter().all(|folder| {
                            folder.strip_prefix("~/").is_some_and(|below| {
                                below
                                    .split('/')
                                    .all(|name| !matches!(name, "" | "." | ".."))
                            })
                        })
                })
                .collect();
            (agent.trim().to_ascii_lowercase(), entries)
        })
        .collect()
}

/// The services agents bring. An entry that lost a name or a piece of
/// evidence could name another product's service: it is dropped whole.
fn normalize_agent_opened_browsers(published: &AgentOpenedBrowsersJSON) -> AgentOpenedBrowsersJSON {
    let text = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|item| item.trim().to_ascii_lowercase())
            .collect()
    };
    AgentOpenedBrowsersJSON {
        browsers: published
            .browsers
            .iter()
            .map(|browser| AgentOpenedBrowserJSON {
                platforms: text(&browser.platforms),
                names: text(&browser.names),
                folders: text(&browser.folders)
                    .iter()
                    .map(|folder| folder.replace('\\', "/"))
                    .collect(),
            })
            .filter(|browser| {
                [&browser.platforms, &browser.names, &browser.folders]
                    .iter()
                    .all(|list| !list.is_empty() && list.iter().all(|item| !item.is_empty()))
                    && browser.folders.iter().all(|folder| {
                        folder.len() > 2 && folder.starts_with('/') && folder.ends_with('/')
                    })
            })
            .collect(),
        arguments: published
            .arguments
            .iter()
            .map(|argument| argument.trim().to_string())
            .filter(|argument| argument.starts_with('-') && !argument.contains('='))
            .collect(),
    }
}

fn normalize_agent_stop_services(
    services: &std::collections::BTreeMap<String, Vec<AgentStopServiceJSON>>,
) -> std::collections::BTreeMap<String, Vec<AgentStopServiceJSON>> {
    let text = |item: &String| item.trim().to_ascii_lowercase();
    services
        .iter()
        .map(|(agent, entries)| {
            let entries = entries
                .iter()
                .map(|entry| AgentStopServiceJSON {
                    platforms: entry.platforms.iter().map(text).collect(),
                    names: entry
                        .names
                        .iter()
                        .map(|name| name.trim().to_string())
                        .collect(),
                    image_needles: entry
                        .image_needles
                        .iter()
                        .map(|needle| text(needle).replace('\\', "/"))
                        .collect(),
                })
                .filter(|entry| {
                    [&entry.platforms, &entry.names, &entry.image_needles]
                        .iter()
                        .all(|list| !list.is_empty() && list.iter().all(|item| !item.is_empty()))
                })
                .collect();
            (agent.trim().to_ascii_lowercase(), entries)
        })
        .collect()
}

fn normalize_agent_quarantine_command_folders(
    folders: &AgentQuarantineCommandFoldersJSON,
) -> AgentQuarantineCommandFoldersJSON {
    let written = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    };
    AgentQuarantineCommandFoldersJSON {
        macos: written(&folders.macos),
        linux: written(&folders.linux),
        windows: written(&folders.windows),
    }
}

/// Drops the markers that cannot say that a product is installed (a shared
/// directory, a place outside the home): one of them would report the agent
/// on every device. An agent type that is no slug, or without a marker left,
/// is dropped.
fn normalize_agent_install_markers(
    published: &std::collections::BTreeMap<String, AgentInstallMarkersJSON>,
) -> std::collections::BTreeMap<String, AgentInstallMarkersJSON> {
    let usable = |list: &[String]| -> Vec<String> {
        list.iter()
            .filter(|marker| crate::published_agents::is_a_marker(marker))
            .cloned()
            .collect()
    };
    published
        .iter()
        .filter(|(agent, _)| crate::published_agents::is_a_slug(agent))
        .map(|(agent, markers)| {
            (
                agent.clone(),
                AgentInstallMarkersJSON {
                    common: usable(&markers.common),
                    macos: usable(&markers.macos),
                    linux: usable(&markers.linux),
                    windows: usable(&markers.windows),
                },
            )
        })
        .filter(|(_, markers)| {
            DesktopPlatform::ALL
                .iter()
                .any(|platform| !markers.for_platform(*platform).is_empty())
        })
        .collect()
}

/// What is published on the folders agents use, with agent types lowercased.
/// The rest is as written: tool names are compared without case, arguments
/// with it, and a folder that does not read as a rule allows nothing.
fn normalize_agent_folders(folders: &AgentFoldersJSON) -> AgentFoldersJSON {
    fn by_agent<T: Clone>(
        map: &std::collections::BTreeMap<String, T>,
    ) -> std::collections::BTreeMap<String, T> {
        map.iter()
            .map(|(agent, value)| (agent.trim().to_ascii_lowercase(), value.clone()))
            .collect()
    }
    AgentFoldersJSON {
        file_calls: by_agent(&folders.file_calls),
        machine_mounts: by_agent(&folders.machine_mounts),
        file_changes: folders
            .file_changes
            .iter()
            .map(|agent| agent.trim().to_ascii_lowercase())
            .collect(),
        agent_folders: by_agent(&folders.agent_folders),
        ..folders.clone()
    }
}

impl AgentVisibilityParams {
    pub fn new_from_json(json: &AgentVisibilityParamsJSON) -> Self {
        let lower =
            |xs: &[String]| -> Vec<String> { xs.iter().map(|x| x.to_ascii_lowercase()).collect() };
        Self {
            date: json.date.clone(),
            signature: json.signature.clone(),
            transcript_secret_signatures: normalize_signature_list(
                &json.transcript_secret_signatures,
            ),
            prompt_injection_signatures: normalize_signature_list(
                &json.prompt_injection_signatures,
            ),
            agent_critical_subprocess_catalog: json
                .agent_critical_subprocess_catalog
                .iter()
                .map(|class| CriticalSubprocessClassJSON {
                    names: class.names.iter().map(|n| n.to_ascii_lowercase()).collect(),
                    category: class.category.clone(),
                    criticality: class.criticality.to_ascii_lowercase(),
                    owasp_refs: class.owasp_refs.clone(),
                })
                .collect(),
            agent_secret_env_key_needles: json
                .agent_secret_env_key_needles
                .iter()
                .map(|n| n.to_ascii_uppercase())
                .collect(),
            agent_model_family_prefixes: json
                .agent_model_family_prefixes
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
            // Field/container keys are matched case-sensitively against raw
            // JSON keys (`modelId`), so they are NOT normalized.
            agent_model_field_keys: json.agent_model_field_keys.clone(),
            agent_model_container_keys: json.agent_model_container_keys.clone(),
            agent_tool_privilege_keywords: normalize_agent_tool_privilege_keywords(
                &json.agent_tool_privilege_keywords,
            ),
            agent_recursion_thresholds: json.agent_recursion_thresholds.clone(),
            model_pricing: normalize_model_pricing(&json.model_pricing),
            augmentation_prompt_templates: json.augmentation_prompt_templates.clone(),
            augmentation_coach_templates: json.augmentation_coach_templates.clone(),
            history_retention: json.history_retention,
            workspace_attribution: normalize_workspace_attribution(&json.workspace_attribution),
            instruction_inventory: normalize_instruction_inventory(&json.instruction_inventory),
            instruction_references: normalize_instruction_references(&json.instruction_references),
            agent_harnesses: json.agent_harnesses.clone(),
            agent_confinement: normalize_agent_confinement(&json.agent_confinement),
            host_privilege: normalize_host_privilege(&json.host_privilege),
            mcp_discovery: McpDiscoveryJSON {
                plugin_config_suffixes: json
                    .mcp_discovery
                    .plugin_config_suffixes
                    .iter()
                    .map(|suffix| suffix.to_ascii_lowercase())
                    .collect(),
                ..json.mcp_discovery.clone()
            },
            mcp_credential_markers: McpCredentialMarkersJSON {
                header_names: lower(&json.mcp_credential_markers.header_names),
                header_needles: lower(&json.mcp_credential_markers.header_needles),
                env_key_needles: json
                    .mcp_credential_markers
                    .env_key_needles
                    .iter()
                    .map(|n| n.to_ascii_uppercase())
                    .collect(),
                env_key_words: json
                    .mcp_credential_markers
                    .env_key_words
                    .as_ref()
                    .map(|words| words.iter().map(|w| w.to_ascii_uppercase()).collect()),
            },
            delegation_markers: DelegationMarkersJSON {
                spawn_tool_names: lower(&json.delegation_markers.spawn_tool_names),
                spawn_target_keys: json.delegation_markers.spawn_target_keys.clone(),
                spawn_goal_keys: json.delegation_markers.spawn_goal_keys.clone(),
                text_markers: lower(&json.delegation_markers.text_markers),
                text_reason_keys: lower(&json.delegation_markers.text_reason_keys),
            },
            agent_harness_confinement_scopes: json.agent_harness_confinement_scopes.clone(),
            observed_instruction_paths: json.observed_instruction_paths.clone(),
            agent_llm_traffic: json
                .agent_llm_traffic
                .iter()
                .map(|(agent, traffic)| {
                    (
                        agent.clone(),
                        AgentLlmTrafficJSON {
                            llm_hosts: traffic.llm_hosts.clone(),
                            provider_endpoints: {
                                let mut endpoints = lower(&traffic.provider_endpoints);
                                for endpoint in lower(
                                    json.agent_account_model_endpoints
                                        .get(agent)
                                        .map(Vec::as_slice)
                                        .unwrap_or_default(),
                                ) {
                                    if !endpoints.contains(&endpoint) {
                                        endpoints.push(endpoint);
                                    }
                                }
                                endpoints
                            },
                        },
                    )
                })
                .collect(),
            transcript_hints: TranscriptHintsJSON {
                content_input_keys: lower(&json.transcript_hints.content_input_keys),
                remote_shell_programs: json
                    .transcript_hints
                    .remote_shell_programs
                    .iter()
                    .map(|p| ProgramOptionsJSON {
                        program: p.program.to_ascii_lowercase(),
                        options: p.options.clone(),
                    })
                    .collect(),
            },
            transcript_stores: json
                .transcript_stores
                .iter()
                .map(|(agent, store)| {
                    (
                        agent.clone(),
                        TranscriptStoreJSON {
                            path_segment: store.path_segment.to_ascii_lowercase(),
                            subagent_segment: store.subagent_segment.to_ascii_lowercase(),
                            excluded_segments: store
                                .excluded_segments
                                .iter()
                                .map(|name| name.to_ascii_lowercase())
                                .collect(),
                            file_suffixes: lower(&store.file_suffixes),
                            pid_file_suffixes: lower(&store.pid_file_suffixes),
                            writer_images: lower(&store.writer_images),
                            // A launcher with part of a signer is no
                            // launcher; one with none at all is read by its
                            // image for an unmeasured process only
                            // (`LauncherImageJSON::is_image_only`).
                            launcher_identities: store
                                .launcher_identities
                                .iter()
                                .map(|launcher| LauncherImageJSON {
                                    image: launcher.image.trim().to_ascii_lowercase(),
                                    team_id: launcher.team_id.trim().to_string(),
                                    signing_id: launcher.signing_id.trim().to_string(),
                                    signing_id_prefix: launcher.signing_id_prefix,
                                })
                                .filter(|launcher| {
                                    !launcher.image.is_empty()
                                        && (launcher.is_image_only()
                                            || (!launcher.team_id.is_empty()
                                                && !launcher.signing_id.is_empty()))
                                })
                                .collect(),
                            ..store.clone()
                        },
                    )
                })
                .collect(),
            transcript_capture: json.transcript_capture,
            print_mode_markers: json
                .print_mode_markers
                .iter()
                .map(|(agent, markers)| (agent.trim().to_ascii_lowercase(), markers.clone()))
                .collect(),
            agent_identity_paths: normalize_agent_identity_paths(&json.agent_identity_paths),
            agent_stop_plans: normalize_agent_stop_plans(&json.agent_stop_plans),
            agent_embedded_hosts: normalize_agent_embedded_hosts(&json.agent_embedded_hosts),
            agent_stop_services: json
                .agent_stop_services
                .as_ref()
                .map(normalize_agent_stop_services)
                .unwrap_or_default(),
            agent_opened_browsers: json
                .agent_opened_browsers
                .as_ref()
                .map(normalize_agent_opened_browsers),
            agent_quarantine_plans: normalize_agent_quarantine_plans(&json.agent_quarantine_plans),
            agent_quarantine_command_folders: normalize_agent_quarantine_command_folders(
                &json.agent_quarantine_command_folders,
            ),
            agent_install_markers: normalize_agent_install_markers(&json.agent_install_markers),
            agent_folders: json.agent_folders.as_ref().map(normalize_agent_folders),
            agent_configuration_places: json
                .agent_configuration_places
                .clone()
                .unwrap_or_default()
                .agents,
            skipped_entries: Vec::new(),
        }
    }
}

/// Parses a published `agent-visibility-params-db.json` the way every client
/// path does (the embedded snapshot at start, a download): an entry of a
/// tolerant list this build cannot read is skipped and recorded in the params
/// (`skipped_entries`, one WARN line naming them); a missing field, or an
/// unreadable entry of a strict list, refuses the file.
pub fn params_from_published_json(data: &str) -> Result<AgentVisibilityParams> {
    let (json, skipped): (AgentVisibilityParamsJSON, _) =
        tolerant::parse_model(AGENT_VISIBILITY_PARAMS_NAME, data)?;
    let mut params = AgentVisibilityParams::new_from_json(&json);
    params.skipped_entries = skipped;
    Ok(params)
}

fn build_fallback_params() -> AgentVisibilityParams {
    params_from_published_json(&AGENT_VISIBILITY_PARAMS_DB)
        .expect("Built-in agent-visibility-params-db.json must be valid")
}

/// The parser of the published params: the embedded snapshot's, every
/// download's and a kept copy's. It is the client parse
/// ([`params_from_published_json`]): an entry of a tolerant list this build
/// cannot read is skipped and recorded.
pub(crate) fn parse_params(data: &str) -> Result<AgentVisibilityParams> {
    params_from_published_json(data)
}

lazy_static! {
    pub static ref AGENT_VISIBILITY_PARAMS: CloudModel<AgentVisibilityParams> = {
        let model = CloudModel::initialize(
            AGENT_VISIBILITY_PARAMS_NAME.to_string(),
            &AGENT_VISIBILITY_PARAMS_DB,
            parse_params,
        );
        match model {
            Ok(m) => m,
            Err(e) => {
                eprintln!(
                    "FATAL: Failed to initialize CloudModel for agent visibility params: {:?}",
                    e
                );
                panic!(
                    "Failed to initialize CloudModel for agent visibility params: {:?}",
                    e
                );
            }
        }
    };
    static ref PARAMS_SNAPSHOT: ArcSwap<AgentVisibilityParams> =
        ArcSwap::from_pointee(build_fallback_params());
}

/// Put the model's params in force: the snapshot every accessor reads. A
/// change of the published transcript stores wakes the file monitor's
/// follower (`switch_hold`).
pub(crate) async fn refresh_params_snapshot() {
    let db = AGENT_VISIBILITY_PARAMS.data.read().await;
    PARAMS_SNAPSHOT.store(Arc::new(db.clone()));
    drop(db);
    crate::switch_hold::store_inputs_changed();
}

pub async fn update(branch: &str, force: bool) -> Result<UpdateStatus> {
    info!("Starting agent visibility params update from backend");

    let result = AGENT_VISIBILITY_PARAMS
        .update(branch, force, parse_params)
        .await;
    if let Ok(UpdateStatus::Updated) = result {
        refresh_params_snapshot().await;
    }
    // The first refresh attempt ended, whatever its outcome (see
    // `vuln_detector_params::update`).
    crate::switch_hold::HOLD.note_known(
        crate::switch_hold::SwitchModel::AgentVisibilityParams,
        crate::switch_hold::Known::Refreshed,
    );
    let status = result?;

    match status {
        UpdateStatus::Updated => {
            info!("Agent visibility params were successfully updated.");
        }
        UpdateStatus::NotUpdated => info!("Agent visibility params are already up to date."),
        UpdateStatus::FormatError => {
            warn!("There was a format error in the agent visibility params data.")
        }
        UpdateStatus::SkippedCustom => {
            info!("Update skipped because custom agent visibility params are in use.")
        }
    }

    Ok(status)
}

pub fn params() -> Arc<AgentVisibilityParams> {
    PARAMS_SNAPSHOT.load().clone()
}

/// Whether the embedded copy is in force: no published file was read yet.
pub(crate) fn is_embedded_copy() -> bool {
    lazy_static! {
        static ref EMBEDDED_SIGNATURE: String = build_fallback_params().signature;
    }
    PARAMS_SNAPSHOT.load().signature == *EMBEDDED_SIGNATURE
}

/// The entries of the published lists in force that this build could not
/// read and skipped (empty while the embedded snapshot or a fully readable
/// download is in force).
pub fn skipped_entries() -> Vec<tolerant::SkippedEntry> {
    PARAMS_SNAPSHOT.load().skipped_entries.clone()
}

/// [`skipped_entries`] counted per list, under this model's file name.
pub fn skip_counts() -> Vec<tolerant::ListSkipCount> {
    tolerant::skip_counts(
        AGENT_VISIBILITY_PARAMS_NAME,
        &PARAMS_SNAPSHOT.load().skipped_entries,
    )
}

/// Installs `json` (the published `agent-visibility-params-db.json` shape)
/// as the params every accessor reads, for offline replays that grade a
/// candidate params file against the corpora (the params replay gate in
/// `edamame_core/tools/params_gate`). Not a runtime override: no RPC or MCP
/// route reaches it, the CloudModel keeps its own data, and its next update
/// replaces the snapshot. The candidate is read as a client reads a
/// published file ([`params_from_published_json`]): a missing field refuses
/// it and the params in force stay; an unreadable entry of a tolerant list is
/// skipped and named in [`skipped_entries`].
pub fn install_params_snapshot_from_json(json: &str) -> Result<()> {
    let params = params_from_published_json(json)
        .with_context(|| "Failed to parse candidate agent visibility params JSON")?;
    PARAMS_SNAPSHOT.store(Arc::new(params));
    Ok(())
}

/// High-precision, vendor-anchored secret signatures for agent TRANSCRIPT
/// text (BR-1). Markers already lowercased. Every entry is "definite" tier:
/// one hit marks the session as secret-exposed.
pub fn transcript_secret_signatures() -> Vec<TranscriptSignatureJSON> {
    PARAMS_SNAPSHOT.load().transcript_secret_signatures.clone()
}

/// Deterministic prompt-injection bait phrase signatures for agent
/// TRANSCRIPT text (BR-2). Markers already lowercased. A hit means bait
/// text entered the agent's context window (OWASP ASI01/LLM01 leading
/// indicator).
pub fn prompt_injection_signatures() -> Vec<TranscriptSignatureJSON> {
    PARAMS_SNAPSHOT.load().prompt_injection_signatures.clone()
}

/// Critical-subprocess catalog (names + criticality lowercased) for the
/// agent subprocess visibility surface (blast-radius computation).
pub fn agent_critical_subprocess_catalog() -> Vec<CriticalSubprocessClassJSON> {
    PARAMS_SNAPSHOT
        .load()
        .agent_critical_subprocess_catalog
        .clone()
}

/// Uppercased needles that mark an agent environment-variable key as
/// secret-bearing.
pub fn agent_secret_env_key_needles() -> Vec<String> {
    PARAMS_SNAPSHOT.load().agent_secret_env_key_needles.clone()
}

/// Lowercased model-id prefixes used to recognize an LLM model family.
pub fn agent_model_family_prefixes() -> Vec<String> {
    PARAMS_SNAPSHOT.load().agent_model_family_prefixes.clone()
}

/// Case-sensitive JSON field keys carrying the model identifier.
pub fn agent_model_field_keys() -> Vec<String> {
    PARAMS_SNAPSHOT.load().agent_model_field_keys.clone()
}

/// Case-sensitive JSON container keys the model-id extractor descends into.
pub fn agent_model_container_keys() -> Vec<String> {
    PARAMS_SNAPSHOT.load().agent_model_container_keys.clone()
}

/// Per-class keyword lists (lowercased) used to classify MCP tool
/// privileges from a tool's name/description/URL.
pub fn agent_tool_privilege_keywords() -> AgentToolPrivilegeKeywordsJSON {
    PARAMS_SNAPSHOT.load().agent_tool_privilege_keywords.clone()
}

/// Thresholds for the agent recursion / delegation visibility finding.
pub fn agent_recursion_thresholds() -> AgentRecursionThresholdsJSON {
    PARAMS_SNAPSHOT.load().agent_recursion_thresholds.clone()
}

/// The full per-model price table (match substrings already lowercased).
pub fn model_pricing() -> ModelPricingJSON {
    PARAMS_SNAPSHOT.load().model_pricing.clone()
}

/// Next-step prompt templates for the augmentation path: per-issue-kind
/// ready-to-paste agent prompts with `{placeholder}` tokens the caller fills
/// deterministically from report data (CloudModel-refreshable wording).
pub fn augmentation_prompt_templates() -> Vec<AugmentationPromptTemplateJSON> {
    PARAMS_SNAPSHOT.load().augmentation_prompt_templates.clone()
}

/// Enlightenment Coach templates: per-lens focus instructions for the
/// guardrailed LLM coaching layer (CloudModel-refreshable; `version` is part
/// of the insight cache key so a wording bump invalidates cached envelopes).
pub fn augmentation_coach_templates() -> Vec<AugmentationCoachTemplateJSON> {
    PARAMS_SNAPSHOT.load().augmentation_coach_templates.clone()
}

/// Unified history-retention policy (age cap in days + per-store entry caps)
/// applied by the agent history stores.
pub fn history_retention() -> HistoryRetentionJSON {
    PARAMS_SNAPSHOT.load().history_retention
}

/// Workspace attribution rules: the agent-CLI launch vocabulary, start
/// markers, temporary roots, path conventions, windows and labels (program
/// names, extensions and markers lowercased). One snapshot per call, so a
/// caller reads a consistent set while it scans.
pub fn workspace_attribution() -> Arc<AgentVisibilityParams> {
    PARAMS_SNAPSHOT.load().clone()
}

/// Instruction inventory rules: the instruction directories, file names,
/// extensions and skill package markers the Agents view's inventory walks
/// and recognizes (extensions and compared names lowercased).
pub fn instruction_inventory() -> InstructionInventoryJSON {
    PARAMS_SNAPSHOT.load().instruction_inventory.clone()
}

/// Instruction reference rules: what makes a path in an instruction body a
/// reference to another instruction artifact (lowercased).
pub fn instruction_references() -> InstructionReferencesJSON {
    PARAMS_SNAPSHOT.load().instruction_references.clone()
}

/// The agent-governance harness catalog: products, footprint markers, CLI
/// names, identity files, and the bin and config directories searched.
pub fn agent_harnesses() -> AgentHarnessesJSON {
    PARAMS_SNAPSHOT.load().agent_harnesses.clone()
}

/// The confinement scope the harness `slug` documents
/// (`agent_harness_confinement_scopes`); empty for a slug without one.
pub fn agent_harness_confinement_scope(
    slug: &str,
) -> Vec<crate::harness_efficacy::HarnessActionClass> {
    PARAMS_SNAPSHOT
        .load()
        .agent_harness_confinement_scopes
        .get(slug)
        .cloned()
        .unwrap_or_default()
}

/// The agent type whose configuration folder `directory` is
/// (`observed_instruction_paths`), any case.
pub fn observed_instruction_config_directory_agent(directory: &str) -> Option<String> {
    PARAMS_SNAPSHOT
        .load()
        .observed_instruction_paths
        .config_directories
        .get(&directory.to_ascii_lowercase())
        .cloned()
}

/// Whether `directory` is an instruction folder of a workspace's root
/// (`observed_instruction_paths`), any case.
pub fn is_observed_instruction_subdirectory(directory: &str) -> bool {
    let directory = directory.to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .observed_instruction_paths
        .instruction_subdirectories
        .contains(&directory)
}

/// Agent confinement rules: OS confinement markers, the agents' own config
/// files, and Claude Code's approval-mode ranking (needles lowercased).
pub fn agent_confinement() -> AgentConfinementJSON {
    PARAMS_SNAPSHOT.load().agent_confinement.clone()
}

/// Host-privilege assessment rules: elevated users, administrator groups, the
/// group database and sudoers policy locations, and the escalatable binaries
/// and environment variables a passwordless sudo rule is graded against.
pub fn host_privilege() -> HostPrivilegeJSON {
    PARAMS_SNAPSHOT.load().host_privilege.clone()
}

/// MCP discovery locations: plugin trees, project configs, installed-plugin
/// manifests and extensions (suffixes lowercased).
pub fn mcp_discovery() -> McpDiscoveryJSON {
    PARAMS_SNAPSHOT.load().mcp_discovery.clone()
}

/// MCP credential markers: header and environment-variable names that make a
/// server's authentication a shared secret.
pub fn mcp_credential_markers() -> McpCredentialMarkersJSON {
    PARAMS_SNAPSHOT.load().mcp_credential_markers.clone()
}

/// Sub-agent spawn markers of a transcript: spawn tool names, target and
/// goal keys, and the plain-text markers (names and markers lowercased).
pub fn delegation_markers() -> DelegationMarkersJSON {
    PARAMS_SNAPSHOT.load().delegation_markers.clone()
}

/// Tool-call input keys whose values are content, not an action target
/// (lowercased; see [`TranscriptHintsJSON`]).
pub fn transcript_content_input_keys() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .transcript_hints
        .content_input_keys
        .clone()
}

/// Remote shells and their options that take a value (programs lowercased;
/// see [`TranscriptHintsJSON`]).
pub fn transcript_remote_shell_programs() -> Vec<ProgramOptionsJSON> {
    PARAMS_SNAPSHOT
        .load()
        .transcript_hints
        .remote_shell_programs
        .clone()
}

/// The model traffic the transcript parser declares for `agent_type` (the
/// collector's agent type, `claude_code`, `codex`, ...), as written: hosts,
/// shared cloud suffixes and `asn:OWNER` entries. Empty for an agent type the
/// params do not list.
pub fn agent_llm_hosts(agent_type: &str) -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .agent_llm_traffic
        .get(agent_type)
        .map(|traffic| traffic.llm_hosts.clone())
        .unwrap_or_default()
}

/// `agent_type`'s own model-provider endpoints (lowercased `host:port`): a
/// declared not-expected traffic pattern never applies to the agent's
/// session to one of them. Empty for an agent type the params do not list.
pub fn agent_provider_endpoints(agent_type: &str) -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .agent_llm_traffic
        .get(agent_type)
        .map(|traffic| traffic.provider_endpoints.clone())
        .unwrap_or_default()
}

/// Every agent type's transcript store, by agent type.
pub fn transcript_stores() -> std::collections::BTreeMap<String, TranscriptStoreJSON> {
    PARAMS_SNAPSHOT.load().transcript_stores.clone()
}

/// `agent_type`'s print-mode markers. `None` for an agent type the params
/// do not list: its command line says nothing measurable.
pub fn print_mode_markers(agent_type: &str) -> Option<PrintModeMarkersJSON> {
    PARAMS_SNAPSHOT
        .load()
        .print_mode_markers
        .get(&agent_type.trim().to_ascii_lowercase())
        .cloned()
}

/// The needles that name an agent in a process's lineage text, in the order
/// they are searched.
pub fn agent_lineage_needles() -> Vec<AgentIdentityNeedleJSON> {
    PARAMS_SNAPSHOT
        .load()
        .agent_identity_paths
        .lineage_needles
        .clone()
}

/// The runtimes whose programs replace their command line with a title.
pub fn agent_title_runtimes() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .agent_identity_paths
        .title_runtimes
        .clone()
}

/// `agent_type`'s stop plan: how its running processes are found when they
/// are to be stopped. `None` for an agent type the params publish no plan
/// for: nothing of it is stopped.
pub fn agent_stop_plan(agent_type: &str) -> Option<AgentStopPlanJSON> {
    PARAMS_SNAPSHOT
        .load()
        .agent_stop_plans
        .get(&agent_type.trim().to_ascii_lowercase())
        .cloned()
}

/// Every published stop plan, by agent type.
pub fn agent_stop_plans() -> std::collections::BTreeMap<String, AgentStopPlanJSON> {
    PARAMS_SNAPSHOT.load().agent_stop_plans.clone()
}

/// Per agent type, the editors it can run inside of.
pub fn agent_embedded_hosts() -> std::collections::BTreeMap<String, Vec<AgentEmbeddedHostJSON>> {
    PARAMS_SNAPSHOT.load().agent_embedded_hosts.clone()
}

/// Per agent type, the services of the system its application brings.
pub fn agent_stop_services() -> std::collections::BTreeMap<String, Vec<AgentStopServiceJSON>> {
    PARAMS_SNAPSHOT.load().agent_stop_services.clone()
}

/// The browsers an agent can open for its user. A file from before they were
/// published leaves the embedded ones in force. `None` only for a build whose
/// embedded file has none.
pub fn agent_opened_browsers() -> Option<AgentOpenedBrowsersJSON> {
    lazy_static! {
        static ref EMBEDDED: Option<AgentOpenedBrowsersJSON> =
            build_fallback_params().agent_opened_browsers;
    }
    let published = PARAMS_SNAPSHOT.load().agent_opened_browsers.clone();
    published.or_else(|| EMBEDDED.clone())
}

/// `agent_type`'s quarantine plan: which files are its launch programs.
/// `None` for an agent type the params publish no plan for: no file of it is
/// locked.
pub fn agent_quarantine_plan(agent_type: &str) -> Option<AgentQuarantinePlanJSON> {
    PARAMS_SNAPSHOT
        .load()
        .agent_quarantine_plans
        .get(&agent_type.trim().to_ascii_lowercase())
        .cloned()
}

/// Every published quarantine plan, by agent type.
pub fn agent_quarantine_plans() -> std::collections::BTreeMap<String, AgentQuarantinePlanJSON> {
    PARAMS_SNAPSHOT.load().agent_quarantine_plans.clone()
}

/// The folders the `commands` of a quarantine plan are looked up in, per
/// desktop platform.
pub fn agent_quarantine_command_folders() -> AgentQuarantineCommandFoldersJSON {
    PARAMS_SNAPSHOT
        .load()
        .agent_quarantine_command_folders
        .clone()
}

/// Per agent type, the files that say it is installed, for the agents this
/// build may have no code for.
pub fn agent_install_markers() -> std::collections::BTreeMap<String, AgentInstallMarkersJSON> {
    PARAMS_SNAPSHOT.load().agent_install_markers.clone()
}

/// Where an agent this build may have no code for keeps its MCP servers and
/// its instruction files; `None` when the files do not say.
pub(crate) fn agent_configuration(agent_type: &str) -> Option<AgentConfigurationJSON> {
    PARAMS_SNAPSHOT
        .load()
        .agent_configuration_places
        .get(agent_type)
        .cloned()
}

/// The agents [`agent_configuration`] answers for.
pub(crate) fn configured_agents() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .agent_configuration_places
        .keys()
        .cloned()
        .collect()
}

/// What is published on the folders agents use. A file from before it was
/// published leaves the embedded one in force: without the always-allowed
/// folders, an agent's own settings would look like a folder no list allows.
/// `None` only for a build whose embedded file has none.
pub fn agent_folders() -> Option<AgentFoldersJSON> {
    let folders = PARAMS_SNAPSHOT.load().agent_folders.clone();
    folders.or_else(embedded_agent_folders)
}

fn embedded_agent_folders() -> Option<AgentFoldersJSON> {
    lazy_static! {
        static ref EMBEDDED: Option<AgentFoldersJSON> = build_fallback_params().agent_folders;
    }
    EMBEDDED.clone()
}

/// The parent images `agent_type`'s tool processes have, and those of them
/// that name the agent itself. Both empty for an agent type the params do
/// not list.
pub fn agent_scope_paths(agent_type: &str) -> (Vec<String>, Vec<String>) {
    let params = PARAMS_SNAPSHOT.load();
    let paths = &params.agent_identity_paths;
    let of = |lists: &std::collections::BTreeMap<String, Vec<String>>| {
        lists.get(agent_type).cloned().unwrap_or_default()
    };
    (
        of(&paths.scope_parent_paths),
        of(&paths.scope_lineage_paths),
    )
}

/// `agent_type`'s transcript store. `None` for an agent type the params do
/// not list.
pub fn transcript_store(agent_type: &str) -> Option<TranscriptStoreJSON> {
    PARAMS_SNAPSHOT
        .load()
        .transcript_stores
        .get(agent_type)
        .cloned()
}

/// Whether `agent_type`'s harness only ever appends to a transcript, as
/// published. `false` for an agent type the params do not list.
pub fn transcript_store_append_only(agent_type: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .transcript_stores
        .get(agent_type)
        .is_some_and(|store| store.append_only)
}

/// Whether `agent_type`'s harness writes a shell call's line before it
/// starts the command, as published. `false` for an agent type the params do
/// not list.
pub fn transcript_call_logged_before_spawn(agent_type: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .transcript_stores
        .get(agent_type)
        .is_some_and(|store| store.call_logged_before_spawn)
}

/// How a write to `agent_type`'s store by another process is reported, as
/// published. [`TranscriptFindingMode::Off`] for an agent type the params do
/// not list.
pub fn transcript_store_finding_mode(agent_type: &str) -> TranscriptFindingMode {
    PARAMS_SNAPSHOT
        .load()
        .transcript_stores
        .get(agent_type)
        .map_or(TranscriptFindingMode::Off, |store| store.finding_mode)
}

/// Tool names of the images that write `agent_type`'s store besides the
/// agent's own process names (lowercase). Empty for an agent type the params
/// do not list.
pub fn transcript_store_writer_images(agent_type: &str) -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .transcript_stores
        .get(agent_type)
        .map(|store| store.writer_images.clone())
        .unwrap_or_default()
}

/// The transcript reader's bounds.
pub fn transcript_capture() -> TranscriptCaptureJSON {
    PARAMS_SNAPSHOT.load().transcript_capture
}

/// The params signature of the current snapshot: a scan state computed under
/// another vocabulary is recomputed.
pub fn params_signature() -> String {
    PARAMS_SNAPSHOT.load().signature.clone()
}

/// Resolve the USD-per-1M-token price for a model id using longest /
/// most-specific `match_substring` matching against the lowercased id.
///
/// Among all entries whose lowercased `match_substring` is a substring of
/// the lowercased model id, the entry with the LONGEST `match_substring`
/// wins (so `gpt-4o` beats a hypothetical `gpt`); ties keep the
/// earlier-declared entry. When nothing matches, the `default` rate is
/// returned with `is_fallback = true` so the caller can flag the derived
/// cost as a coarse estimate for an unrecognized model (G3).
pub fn resolve_model_price(model: &str) -> ResolvedModelPrice {
    let snapshot = PARAMS_SNAPSHOT.load();
    let pricing = &snapshot.model_pricing;
    let m = model.to_ascii_lowercase();

    let mut best: Option<&ModelPriceEntryJSON> = None;
    for entry in &pricing.entries {
        if entry.match_substring.is_empty() {
            continue;
        }
        if m.contains(entry.match_substring.as_str()) {
            let longer_than_best = match best {
                Some(b) => entry.match_substring.len() > b.match_substring.len(),
                None => true,
            };
            if longer_than_best {
                best = Some(entry);
            }
        }
    }

    match best {
        Some(e) => ResolvedModelPrice {
            input: e.input,
            output: e.output,
            cache_write: e.cache_write,
            cache_read: e.cache_read,
            is_fallback: false,
        },
        None => {
            let d = &pricing.default;
            ResolvedModelPrice {
                input: d.input,
                output: d.output,
                cache_write: d.cache_write,
                cache_read: d.cache_read,
                is_fallback: true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    /// A params refresh wakes the file monitor's store follower: the stores
    /// and their roots may have changed (`switch_hold`). Serial with every
    /// test that changes the store inputs: another change would wake the
    /// receiver too.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn a_params_refresh_wakes_the_store_followers() {
        let mut inputs = crate::switch_hold::subscribe_store_inputs();
        inputs.borrow_and_update();
        refresh_params_snapshot().await;
        assert!(inputs.has_changed().unwrap());
    }

    fn model_price_entry(
        input: f64,
        output: f64,
        cache_write: f64,
        cache_read: f64,
        match_substring: &str,
    ) -> ModelPriceEntryJSON {
        ModelPriceEntryJSON {
            input,
            output,
            cache_write,
            cache_read,
            match_substring: match_substring.to_string(),
        }
    }

    /// An empty needle is in every text: it would give every process to its
    /// agent.
    #[test]
    fn an_empty_lineage_needle_is_dropped() {
        let entry = |needle: &str| AgentIdentityNeedleJSON {
            needle: needle.to_string(),
            agent_type: "Pi".to_string(),
            with_store: false,
        };
        let read = normalize_agent_identity_paths(&AgentIdentityPathsJSON {
            lineage_needles: vec![entry(""), entry(" "), entry("/.PI/agent/")],
            title_runtimes: Vec::new(),
            scope_parent_paths: Default::default(),
            scope_lineage_paths: Default::default(),
        });
        let needles: Vec<_> = read.lineage_needles.iter().map(|e| &*e.needle).collect();
        assert_eq!(needles, ["/.pi/agent/"]);
    }

    /// The embedded snapshot MUST parse and carry every top-level section:
    /// signatures, catalog, keywords, pricing, templates, retention.
    #[test]
    fn test_embedded_snapshot_is_complete() {
        let params = build_fallback_params();
        assert!(!params.transcript_secret_signatures.is_empty());
        assert!(!params.prompt_injection_signatures.is_empty());
        assert!(!params.agent_critical_subprocess_catalog.is_empty());
        assert!(!params.agent_secret_env_key_needles.is_empty());
        assert!(!params.agent_model_family_prefixes.is_empty());
        assert!(!params.agent_model_field_keys.is_empty());
        assert!(!params.agent_model_container_keys.is_empty());
        assert!(!params.agent_tool_privilege_keywords.shell.is_empty());
        assert!(params.agent_recursion_thresholds.depth_high > 0);
        assert!(!params.model_pricing.entries.is_empty());
        assert!(!params.augmentation_prompt_templates.is_empty());
        assert!(!params.augmentation_coach_templates.is_empty());
        assert!(params.history_retention.history_retention_days > 0);
        assert!(params.history_retention.divergence_verdict_max_entries > 0);
        assert!(params.history_retention.coach_max_cached_insights > 0);
        let w = &params.workspace_attribution;
        assert!(!w.agent_cli_programs.is_empty());
        assert!(!w.shell_programs.is_empty());
        assert!(!w.temp_roots.is_empty());
        assert!(!w.headless_entrypoint_prefixes.is_empty());
        assert!(!w.subagent_directory.is_empty());
        assert!(w.background_launch_window_secs > 0);
        assert!(!w.temporary_workspace_label.is_empty());
        assert!(!w.project_directories.is_empty());
        assert!(!w.fleet_workspace_references.is_empty());
        assert!(w
            .agent_cli_programs
            .iter()
            .all(|p| p == &p.to_ascii_lowercase()));
        let inv = &params.instruction_inventory;
        assert!(!inv.agent_subdirectories.is_empty());
        assert!(!inv.artifact_extensions.is_empty());
        assert!(!inv.document_extensions.is_empty());
        assert!(!inv.toplevel_instruction_files.is_empty());
        assert!(!inv.toplevel_rule_extensions.is_empty());
        assert!(!inv.skill_entry_files.is_empty());
        assert!(!inv.skill_tree_directories.is_empty());
        assert!(!inv.nested_roots.is_empty());
        assert!(!inv.workspace_toplevel_files.is_empty());
        assert!(!inv.workspace_config_directories.is_empty());
        assert!(!inv.workspace_subdirectories.is_empty());
        let delegation = &params.delegation_markers;
        assert!(!delegation.spawn_tool_names.is_empty());
        assert!(!delegation.spawn_target_keys.is_empty());
        assert!(!delegation.spawn_goal_keys.is_empty());
        assert!(!delegation.text_markers.is_empty());
        assert!(!delegation.text_reason_keys.is_empty());
        let credentials = &params.mcp_credential_markers;
        assert!(!credentials.header_names.is_empty());
        assert!(!credentials.header_needles.is_empty());
        assert!(!credentials.env_key_needles.is_empty());
        let discovery = &params.mcp_discovery;
        assert!(!discovery.plugin_config_suffixes.is_empty());
        assert!(!discovery.plugin_skip_directories.is_empty());
        assert!(!discovery.cursor_plugin_directories.is_empty());
        assert!(!discovery.claude_code_plugin_manifests.is_empty());
        assert!(!discovery.claude_code_project_directories.is_empty());
        assert!(!discovery.claude_code_project_config_files.is_empty());
        assert!(!discovery.claude_desktop_extension_directories.is_empty());
        assert!(!discovery.claude_desktop_extension_manifest.is_empty());
        assert!(!discovery.openclaw_extension_directories.is_empty());
        assert!(!discovery.openclaw_extension_manifest.is_empty());
        let privilege = &params.host_privilege;
        assert!(!privilege.elevated_users.is_empty());
        assert!(!privilege.macos_admin_groups.is_empty());
        assert!(!privilege.linux_admin_groups.is_empty());
        assert!(!privilege.group_files.is_empty());
        assert!(!privilege.sudoers_files.is_empty());
        assert!(!privilege.sudoers_directories.is_empty());
        assert!(!privilege.escalatable_binaries.is_empty());
        assert!(!privilege.escalatable_binary_families.is_empty());
        assert!(!privilege.escalatable_environment_variables.is_empty());
        assert!(privilege
            .escalatable_binaries
            .iter()
            .chain(&privilege.escalatable_binary_families)
            .all(|name| name == &name.to_ascii_lowercase() && !name.contains('/')));
        assert!(privilege
            .escalatable_environment_variables
            .iter()
            .all(|name| name == &name.to_ascii_uppercase()));
        let confinement = &params.agent_confinement;
        assert!(!confinement.container_name_needles.is_empty());
        assert!(!confinement.macos_container_directories.is_empty());
        assert!(!confinement.macos_vm_bundles.is_empty());
        assert!(!confinement.linux_confinement_directories.is_empty());
        assert!(!confinement.config_files.is_empty());
        assert!(!confinement.permission_mode_ranks.is_empty());
        let harnesses = &params.agent_harnesses;
        assert!(!harnesses.catalog.is_empty());
        assert!(harnesses.catalog.iter().all(|h| !h.slug.is_empty()));
        assert!(harnesses
            .config_directories
            .iter()
            .all(|d| d.contains("{slug}")));
        assert!(!harnesses.home_bin_directories.is_empty());
        assert!(!harnesses.versioned_bin_directories.is_empty());
        assert!(!harnesses.windows_binary_extensions.is_empty());
        assert!(!harnesses.identity_keys.is_empty());
        let refs = &params.instruction_references;
        assert!(!refs.basenames.is_empty());
        assert!(!refs.folder_segments.is_empty());
        assert!(!refs.file_segments.is_empty());
        assert!(!refs.document_extensions.is_empty());
        // Every collector agent declares its model traffic, and its provider
        // endpoints are exact host:port entries the parser also declares.
        for agent in [
            "claude_code",
            "claude_desktop",
            "codex",
            "cursor",
            "hermes",
            "openclaw",
        ] {
            let traffic = params
                .agent_llm_traffic
                .get(agent)
                .unwrap_or_else(|| panic!("agent_llm_traffic lacks {agent}"));
            assert!(!traffic.llm_hosts.is_empty(), "{agent}: llm_hosts");
            assert!(
                !traffic.provider_endpoints.is_empty(),
                "{agent}: provider_endpoints"
            );
            for endpoint in &traffic.provider_endpoints {
                assert!(
                    !endpoint.starts_with("asn:")
                        && !endpoint.contains('*')
                        && endpoint.contains(':')
                        && endpoint == &endpoint.to_ascii_lowercase(),
                    "{agent}: provider endpoint {endpoint} must be an exact host:port"
                );
                assert!(
                    traffic
                        .llm_hosts
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(endpoint)),
                    "{agent}: provider endpoint {endpoint} is not in llm_hosts"
                );
            }
        }
    }

    /// A candidate file goes through the client parse: the embedded
    /// snapshot installs, and a file without one of its fields is refused
    /// and leaves the params in force unchanged. Serial with every test that
    /// stores the snapshot (a kept copy's adoption and a params refresh store
    /// it too), or the identity this test compares moves under it.
    #[test]
    #[serial_test::serial(store_inputs)]
    fn test_install_params_snapshot_from_json_parses_like_the_model() {
        let before = params();
        let mut value: serde_json::Value =
            serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("valid JSON");
        value
            .as_object_mut()
            .expect("params object")
            .remove("model_pricing");
        let error = install_params_snapshot_from_json(&value.to_string())
            .expect_err("a file without model_pricing is refused");
        assert!(
            format!("{error:#}").contains("missing field `model_pricing`"),
            "{error:#}"
        );
        assert!(
            Arc::ptr_eq(&before, &params()),
            "a refused file installs nothing"
        );

        install_params_snapshot_from_json(&AGENT_VISIBILITY_PARAMS_DB)
            .expect("the embedded snapshot installs");
        let after = params();
        assert!(
            !Arc::ptr_eq(&before, &after),
            "an accepted file is installed"
        );
        assert_eq!(after.signature, before.signature);
        assert_eq!(after.model_pricing, before.model_pricing);
    }

    /// The content keys are lowercased and never an action key; ssh is a
    /// remote shell with its value-taking options.
    #[test]
    #[serial]
    fn test_transcript_hints_accessors() {
        let keys = transcript_content_input_keys();
        for key in ["content", "new_string", "prompt", "description", "query"] {
            assert!(keys.iter().any(|k| k == key), "{key} missing: {keys:?}");
        }
        assert!(keys.iter().all(|k| *k == k.to_ascii_lowercase()));
        for key in ["command", "cmd", "url", "file_path", "path"] {
            assert!(!keys.iter().any(|k| k == key), "{key} is an action key");
        }
        let shells = transcript_remote_shell_programs();
        let ssh = shells
            .iter()
            .find(|p| p.program == "ssh")
            .expect("ssh is a remote shell");
        for option in ["-i", "-o", "-p", "-J", "-l"] {
            assert!(ssh.options.iter().any(|o| o == option), "{option}");
        }
    }

    /// The accessors serve the snapshot by agent type, and an agent type the
    /// params do not list has no declared traffic and no exempt endpoint.
    #[test]
    #[serial]
    fn test_agent_llm_traffic_accessors() {
        let hosts = agent_llm_hosts("claude_code");
        assert!(hosts.iter().any(|h| h == "api.anthropic.com:443"));
        // ASN owners are declared as written (the parser hints keep them).
        assert!(hosts.iter().any(|h| h == "asn:ANTHROPIC"));
        let endpoints = agent_provider_endpoints("claude_code");
        assert!(endpoints.iter().any(|e| e == "api.anthropic.com:443"));
        // A shared cloud suffix is declared traffic, never an exempt endpoint.
        assert!(hosts.iter().any(|h| h == "amazonaws.com:443"));
        assert!(!endpoints.iter().any(|e| e.contains("amazonaws.com")));
        assert!(agent_provider_endpoints("cursor")
            .iter()
            .any(|e| e == "cursor.sh:443"));
        // Codex signed in with a ChatGPT account calls its model there. The
        // file names that endpoint in a field of its own; the accessor serves
        // it with the others, and to no other agent.
        assert!(agent_provider_endpoints("codex")
            .iter()
            .any(|e| e == "chatgpt.com:443"));
        assert!(!agent_provider_endpoints("pi")
            .iter()
            .any(|e| e.contains("chatgpt.com")));
        assert!(agent_llm_hosts("no_such_agent").is_empty());
        assert!(agent_provider_endpoints("no_such_agent").is_empty());
    }

    /// Catalog names and criticality are lowercased by `new_from_json` so
    /// runtime matching against lowercased basenames is exact.
    #[test]
    #[serial]
    fn test_subprocess_catalog_is_normalized() {
        let catalog = agent_critical_subprocess_catalog();
        assert!(!catalog.is_empty());
        for class in &catalog {
            for name in &class.names {
                assert_eq!(name, &name.to_ascii_lowercase());
            }
            assert!(matches!(
                class.criticality.as_str(),
                "routine" | "elevated" | "critical"
            ));
        }
    }

    // --- Model pricing (agent-transcript economics) ---------------------

    /// The embedded snapshot MUST ship a usable price table: a non-empty
    /// `entries` list and a positive default input/output rate.
    #[test]
    #[serial]
    fn test_model_pricing_table_is_populated() {
        let pricing = model_pricing();
        assert!(
            !pricing.entries.is_empty(),
            "model pricing entries must be non-empty"
        );
        assert!(pricing.default.input > 0.0 && pricing.default.output > 0.0);
        // Every entry except the (ignored) default must carry a non-empty
        // match substring, already lowercased by normalize_model_pricing.
        for e in &pricing.entries {
            assert!(!e.match_substring.is_empty());
            assert_eq!(e.match_substring, e.match_substring.to_ascii_lowercase());
            assert!(e.input >= 0.0 && e.output >= 0.0);
        }
    }

    /// Longest / most-specific match wins: `claude-opus-4` must resolve to the
    /// `opus` row (75.0 output), not the generic Sonnet-class default, and is
    /// not flagged as a fallback.
    #[test]
    #[serial]
    fn test_resolve_model_price_anthropic_specific() {
        let opus = resolve_model_price("claude-opus-4-20250514");
        assert!(!opus.is_fallback);
        assert_eq!(opus.input, 15.0);
        assert_eq!(opus.output, 75.0);
        // Anthropic four-bucket: cache_write and cache_read are distinct rates.
        assert!(opus.cache_write > 0.0);
        assert!(opus.cache_read > 0.0);

        let sonnet = resolve_model_price("claude-3-5-sonnet-20241022");
        assert!(!sonnet.is_fallback);
        assert_eq!(sonnet.output, 15.0);

        let haiku = resolve_model_price("claude-3-5-haiku-latest");
        assert!(!haiku.is_fallback);
        assert_eq!(haiku.output, 4.0);
    }

    /// OpenAI / Codex rows carry no cache-write surcharge (cache_write == 0)
    /// and resolve case-insensitively.
    #[test]
    #[serial]
    fn test_resolve_model_price_openai_no_cache_write() {
        let gpt5 = resolve_model_price("gpt-5-codex");
        assert!(!gpt5.is_fallback);
        assert_eq!(gpt5.cache_write, 0.0);
        assert!(gpt5.cache_read > 0.0);

        // Case-insensitive: uppercased id resolves identically.
        let gpt5_upper = resolve_model_price("GPT-5-CODEX");
        assert_eq!(gpt5_upper.input, gpt5.input);
        assert_eq!(gpt5_upper.output, gpt5.output);
    }

    /// Unrecognized models fall back to the default rate and are flagged so the
    /// caller can present the derived cost as a coarse estimate (G3).
    #[test]
    #[serial]
    fn test_resolve_model_price_unknown_is_fallback() {
        let unknown = resolve_model_price("some-future-model-v9");
        assert!(unknown.is_fallback);
        let d = model_pricing().default;
        assert_eq!(unknown.input, d.input);
        assert_eq!(unknown.output, d.output);

        // Empty model id also falls back rather than panicking.
        let empty = resolve_model_price("");
        assert!(empty.is_fallback);
    }

    /// `normalize_model_pricing` lowercases every match substring (including
    /// the ignored default) so resolution against a lowercased id is stable
    /// regardless of source-JSON casing.
    #[test]
    fn test_normalize_model_pricing_lowercases_substrings() {
        let raw = ModelPricingJSON {
            default: model_price_entry(3.0, 15.0, 3.75, 0.30, "DEFAULT"),
            entries: vec![
                model_price_entry(15.0, 75.0, 18.75, 1.5, "OPUS"),
                model_price_entry(1.25, 10.0, 0.0, 0.125, "GPT-5"),
            ],
        };
        let norm = normalize_model_pricing(&raw);
        assert_eq!(norm.default.match_substring, "default");
        assert_eq!(norm.entries[0].match_substring, "opus");
        assert_eq!(norm.entries[1].match_substring, "gpt-5");
    }

    /// The print-mode markers are published per agent type as the installed
    /// CLIs take them (Claude Code 2.1.251, Codex 0.137.0), each agent with
    /// at least one marker.
    #[test]
    fn test_print_mode_markers_are_published() {
        // `claude --help`: `-p, --print`, `--bg, --background`; the binary's
        // own non-interactive test: `--init-only`, `--sdk-url`. `codex
        // --help`: `exec [aliases: e]`, `review` "non-interactively",
        // `mcp-server` (stdio), `app-server`, `exec-server`.
        let params = build_fallback_params();
        let claude = &params.print_mode_markers["claude_code"];
        for flag in [
            "-p",
            "--print",
            "--sdk-url",
            "--init-only",
            "--bg",
            "--background",
        ] {
            assert!(claude.flags.iter().any(|f| f == flag), "{flag}");
        }
        assert!(claude.subcommands.is_empty());
        let codex = &params.print_mode_markers["codex"];
        assert!(codex.flags.is_empty());
        for subcommand in [
            "exec",
            "e",
            "review",
            "mcp-server",
            "app-server",
            "exec-server",
        ] {
            assert!(
                codex.subcommands.iter().any(|s| s == subcommand),
                "{subcommand}"
            );
        }
        for markers in params.print_mode_markers.values() {
            assert!(!markers.flags.is_empty() || !markers.subcommands.is_empty());
        }
        assert_eq!(
            print_mode_markers(" Claude_Code ").map(|m| m.flags.len()),
            Some(6)
        );
        assert!(print_mode_markers("hermes").is_none());
    }

    /// The embedded snapshot lists a transcript store for every agent type
    /// the collectors read, each with a root on this platform, endings that
    /// are lowercase and start with a dot, and its three published booleans
    /// as shipped in 2.3.3 (all false).
    #[test]
    fn test_transcript_stores_ship_complete_and_switched_off() {
        let params = build_fallback_params();
        for agent in [
            "claude_code",
            "claude_desktop",
            "codex",
            "cursor",
            "hermes",
            "openclaw",
        ] {
            let store = params
                .transcript_stores
                .get(agent)
                .unwrap_or_else(|| panic!("no transcript store for {agent}"));
            // A store has a root on one desktop platform at least; it may be
            // published for one platform alone, which confines the write
            // provenance and the binding by tool-call time to it.
            assert!(
                DesktopPlatform::ALL
                    .iter()
                    .any(|platform| !store.roots.for_platform(*platform).is_empty()),
                "{agent} has no root on any platform"
            );
            for root in DesktopPlatform::ALL
                .iter()
                .flat_map(|platform| store.roots.for_platform(*platform))
                .collect::<Vec<_>>()
                .iter()
                .chain(store.pid_file_roots.iter())
            {
                assert!(!root.starts_with('/') && !root.contains('\\'), "{root}");
                assert!(!root.split('/').any(|part| part == ".."), "{root}");
            }
            assert!(!store.file_suffixes.is_empty(), "{agent}");
            for suffix in store
                .file_suffixes
                .iter()
                .chain(store.pid_file_suffixes.iter())
            {
                assert!(suffix.starts_with('.') && suffix.len() > 1, "{suffix}");
                assert_eq!(suffix, &suffix.to_ascii_lowercase());
            }
            assert_eq!(
                store.pid_file_roots.is_empty(),
                store.pid_file_suffixes.is_empty(),
                "{agent}"
            );
            assert!(store.writer_images.is_empty(), "{agent}");
            assert!(!store.append_only, "{agent}");
            assert!(!store.call_logged_before_spawn, "{agent}");
            // No agent ships graded: two are reported at the lowest grade,
            // the others counted.
            let expected = match agent {
                "claude_code" | "codex" => TranscriptFindingMode::Shadow,
                _ => TranscriptFindingMode::Off,
            };
            assert_eq!(store.finding_mode, expected, "{agent}");
        }
        let claude = &params.transcript_stores["claude_code"];
        assert_eq!(claude.pid_file_suffixes, vec![".json".to_string()]);
        // Claude Code writes transcripts as JSON lines; its tool outputs
        // beside them are no transcripts.
        assert_eq!(claude.file_suffixes, vec![".jsonl".to_string()]);
        assert_eq!(claude.excluded_segments, vec!["tool-results".to_string()]);
        // Its subagents' transcripts lie in a directory of their own, below
        // the main conversation's.
        assert_eq!(claude.subagent_segment, "subagents");
        assert_eq!(params.transcript_stores["codex"].subagent_segment, "");
        // The desktop application that starts the command-line harness is
        // a launcher of its store, not the agent.
        assert!(claude.launcher_identities.contains(&LauncherImageJSON {
            image: "**/claude.app/contents/macos/claude".to_string(),
            team_id: "Q6L2SF6YDW".to_string(),
            signing_id: "com.anthropic.claudefordesktop".to_string(),
            signing_id_prefix: false,
        }));
        // Every launcher carries its whole signer, or none (read by its
        // image for an unmeasured process: the Windows desktop
        // application's images, where no signer is measured).
        for store in params.transcript_stores.values() {
            for launcher in &store.launcher_identities {
                assert!(
                    launcher.is_image_only()
                        || (!launcher.team_id.is_empty() && !launcher.signing_id.is_empty()),
                    "{launcher:?}"
                );
            }
        }
        assert!(claude
            .launcher_identities
            .iter()
            .any(|launcher| launcher.is_image_only()
                && launcher.image == "**/anthropicclaude/app-*/**/claude.exe"));
        assert!(params.transcript_stores["openclaw"]
            .launcher_identities
            .is_empty());
        assert!(params.transcript_stores["cursor"]
            .launcher_identities
            .is_empty());
        assert_eq!(
            params.transcript_stores["cursor"].file_suffixes,
            vec![".jsonl".to_string(), ".txt".to_string()]
        );
        assert_eq!(
            params.transcript_stores["cursor"].path_segment,
            "agent-transcripts"
        );
    }

    /// The stores that have a root on a platform are the ones the write
    /// provenance and the binding by tool-call time run for there. As
    /// embedded, every store has one on the three desktop platforms; with
    /// every root published under `macos` alone, only macOS has a store, and
    /// Linux and Windows none. Off the
    /// desktop no store applies.
    #[test]
    fn a_store_published_for_one_platform_alone_exists_there_only() {
        let params = build_fallback_params();
        let all: std::collections::BTreeSet<String> =
            params.transcript_stores.keys().cloned().collect();
        for platform in DesktopPlatform::ALL {
            assert_eq!(
                agents_with_a_store_on(&params.transcript_stores, Some(platform)),
                all,
                "{platform:?}"
            );
        }
        assert!(agents_with_a_store_on(&params.transcript_stores, None).is_empty());
        let mut macos_only = params.transcript_stores.clone();
        for store in macos_only.values_mut() {
            let roots = store.roots.for_platform(DesktopPlatform::Macos);
            store.roots = TranscriptStoreRootsJSON {
                common: Vec::new(),
                macos: roots,
                linux: Vec::new(),
                windows: Vec::new(),
            };
        }
        assert_eq!(
            agents_with_a_store_on(&macos_only, Some(DesktopPlatform::Macos)),
            all
        );
        for platform in [DesktopPlatform::Linux, DesktopPlatform::Windows] {
            assert!(agents_with_a_store_on(&macos_only, Some(platform)).is_empty());
        }
        // One store moved: the others stay everywhere.
        let mut one = params.transcript_stores.clone();
        one.get_mut("codex").unwrap().roots = TranscriptStoreRootsJSON {
            common: Vec::new(),
            macos: vec![".codex/sessions".to_string()],
            linux: Vec::new(),
            windows: Vec::new(),
        };
        assert!(agents_with_a_store_on(&one, Some(DesktopPlatform::Macos)).contains("codex"));
        let linux = agents_with_a_store_on(&one, Some(DesktopPlatform::Linux));
        assert!(!linux.contains("codex") && linux.contains("claude_code"));
        // The platform this build runs on.
        assert_eq!(
            agents_with_a_store_here(),
            agents_with_a_store_on(&params.transcript_stores, DesktopPlatform::current())
        );
    }

    /// A launcher with its whole signer loads as published; one with no
    /// signer at all loads as image-only; one with part of a signer is no
    /// launcher.
    #[test]
    fn test_launchers_load_whole_signed_or_image_only() {
        let mut value: serde_json::Value =
            serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded snapshot");
        value["transcript_stores"]["codex"]["launcher_identities"] = serde_json::json!([
            {"image": "**/vendor/app-*/runner.exe", "team_id": "", "signing_id": "", "signing_id_prefix": false},
            {"image": "**/half/signed", "team_id": "2DC432GLL2", "signing_id": "", "signing_id_prefix": false},
            {"image": "**/prefix/only", "team_id": "", "signing_id": "", "signing_id_prefix": true},
            {"image": "**/Codex.app/Contents/MacOS/Codex", "team_id": "2DC432GLL2", "signing_id": "com.openai.codex", "signing_id_prefix": false}
        ]);
        let parsed: AgentVisibilityParamsJSON = serde_json::from_value(value).expect("parses");
        let launchers = AgentVisibilityParams::new_from_json(&parsed).transcript_stores["codex"]
            .launcher_identities
            .clone();
        assert_eq!(launchers.len(), 2, "{launchers:?}");
        assert!(launchers[0].is_image_only());
        assert_eq!(launchers[0].image, "**/vendor/app-*/runner.exe");
        assert!(!launchers[1].is_image_only());
        assert_eq!(launchers[1].image, "**/codex.app/contents/macos/codex");
    }

    /// 2.3.3 clients parse each store's `launcher_images` as a list of
    /// patterns: the file keeps it in that shape, at its published values
    /// (a reshaped key leaves every 2.3.3 client on its embedded snapshot).
    /// This client reads `launcher_identities` alone: a store without the
    /// legacy key parses and reads the same launchers.
    #[test]
    fn test_the_released_launcher_shape_stays_published_and_unread() {
        let value: serde_json::Value =
            serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded snapshot");
        assert_eq!(
            value["transcript_stores"]["claude_code"]["launcher_images"],
            serde_json::json!([
                "*/claude.app/contents/macos/claude",
                "*/anthropicclaude/app-*/claude.exe",
                "*/windowsapps/claude*/claude.exe"
            ])
        );
        assert_eq!(
            value["transcript_stores"]["codex"]["launcher_images"],
            serde_json::json!(["*/codex.app/contents/macos/codex"])
        );
        assert_eq!(
            value["transcript_stores"]["openclaw"]["launcher_images"],
            serde_json::json!(["openclaw"])
        );
        for (agent, store) in value["transcript_stores"].as_object().expect("stores") {
            assert!(
                store["launcher_images"]
                    .as_array()
                    .expect("a list")
                    .iter()
                    .all(serde_json::Value::is_string),
                "{agent}"
            );
        }
        let as_published = AgentVisibilityParams::new_from_json(
            &serde_json::from_value::<AgentVisibilityParamsJSON>(value.clone()).expect("parses"),
        );
        let mut without_legacy = value;
        for store in without_legacy["transcript_stores"]
            .as_object_mut()
            .expect("stores")
            .values_mut()
        {
            store
                .as_object_mut()
                .expect("store object")
                .remove("launcher_images");
        }
        let read = AgentVisibilityParams::new_from_json(
            &serde_json::from_value::<AgentVisibilityParamsJSON>(without_legacy)
                .expect("parses without the legacy launchers"),
        );
        for (agent, store) in &as_published.transcript_stores {
            assert_eq!(
                read.transcript_stores[agent].launcher_identities, store.launcher_identities,
                "{agent}"
            );
        }
    }

    /// A published file without one of the store's keys, or without the
    /// reader's bounds, does not parse: the embedded snapshot stays in force.
    #[test]
    fn test_transcript_store_keys_are_required() {
        let complete: serde_json::Value =
            serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded snapshot");
        assert!(serde_json::from_value::<AgentVisibilityParamsJSON>(complete.clone()).is_ok());
        for key in [
            "roots",
            "path_segment",
            "excluded_segments",
            "subagent_segment",
            "file_suffixes",
            "pid_file_roots",
            "pid_file_suffixes",
            "writer_images",
            "launcher_identities",
            "append_only",
            "call_logged_before_spawn",
            "finding_mode",
        ] {
            let mut value = complete.clone();
            value["transcript_stores"]["codex"]
                .as_object_mut()
                .expect("store object")
                .remove(key);
            assert!(
                serde_json::from_value::<AgentVisibilityParamsJSON>(value).is_err(),
                "a store without `{key}` parsed"
            );
        }
        for key in [
            "transcript_stores",
            "transcript_capture",
            "print_mode_markers",
        ] {
            let mut value = complete.clone();
            value.as_object_mut().expect("params object").remove(key);
            assert!(
                serde_json::from_value::<AgentVisibilityParamsJSON>(value).is_err(),
                "params without `{key}` parsed"
            );
        }
        for key in [
            "max_line_bytes",
            "creation_reorder_ms",
            "max_files_held",
            "creator_retry_ms",
        ] {
            let mut value = complete.clone();
            value["transcript_capture"]
                .as_object_mut()
                .expect("capture object")
                .remove(key);
            assert!(
                serde_json::from_value::<AgentVisibilityParamsJSON>(value).is_err(),
                "bounds without `{key}` parsed"
            );
        }
        // The mode is one of three values: the retired boolean and any other
        // word do not parse.
        for mode in [
            serde_json::json!(true),
            serde_json::json!("on"),
            serde_json::json!("Alert"),
            serde_json::json!(""),
        ] {
            let mut value = complete.clone();
            value["transcript_stores"]["codex"]["finding_mode"] = mode.clone();
            assert!(
                serde_json::from_value::<AgentVisibilityParamsJSON>(value).is_err(),
                "finding_mode {mode} parsed"
            );
        }
        for (mode, expected) in [
            ("off", TranscriptFindingMode::Off),
            ("shadow", TranscriptFindingMode::Shadow),
            ("alert", TranscriptFindingMode::Alert),
        ] {
            let mut value = complete.clone();
            value["transcript_stores"]["codex"]["finding_mode"] = serde_json::json!(mode);
            let parsed = serde_json::from_value::<AgentVisibilityParamsJSON>(value)
                .expect("a published mode parses");
            assert_eq!(parsed.transcript_stores["codex"].finding_mode, expected);
        }
    }

    /// The store's compared values load lowercased; an agent type the params
    /// do not list answers `false` to each published boolean and has no
    /// writer image.
    #[test]
    #[serial]
    fn test_transcript_store_accessors() {
        let mut value: serde_json::Value =
            serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded snapshot");
        value["transcript_stores"]["codex"]["path_segment"] = serde_json::json!("Sessions");
        value["transcript_stores"]["codex"]["file_suffixes"] = serde_json::json!([".JSONL"]);
        value["transcript_stores"]["codex"]["writer_images"] = serde_json::json!(["Node"]);
        value["transcript_stores"]["codex"]["finding_mode"] = serde_json::json!("alert");
        let json: AgentVisibilityParamsJSON =
            serde_json::from_value(value).expect("edited snapshot parses");
        let params = AgentVisibilityParams::new_from_json(&json);
        let codex = &params.transcript_stores["codex"];
        assert_eq!(codex.path_segment, "sessions");
        assert_eq!(codex.file_suffixes, vec![".jsonl".to_string()]);
        assert_eq!(codex.writer_images, vec!["node".to_string()]);
        assert_eq!(codex.finding_mode, TranscriptFindingMode::Alert);

        // The shipped snapshot, through the accessors.
        assert!(transcript_store("claude_code").is_some());
        assert!(transcript_store("no_such_agent").is_none());
        assert_eq!(transcript_stores().len(), 6);
        for agent in ["claude_code", "codex", "no_such_agent"] {
            assert!(!transcript_store_append_only(agent));
            assert!(!transcript_call_logged_before_spawn(agent));
            assert!(transcript_store_writer_images(agent).is_empty());
        }
        assert_eq!(
            transcript_store_finding_mode("claude_code"),
            TranscriptFindingMode::Shadow
        );
        assert_eq!(
            transcript_store_finding_mode("codex"),
            TranscriptFindingMode::Shadow
        );
        for agent in [
            "cursor",
            "hermes",
            "openclaw",
            "claude_desktop",
            "no_such_agent",
        ] {
            assert_eq!(
                transcript_store_finding_mode(agent),
                TranscriptFindingMode::Off,
                "{agent}"
            );
        }
        let capture = transcript_capture();
        assert_eq!(capture.max_line_bytes, 4 * 1024 * 1024);
        assert_eq!(capture.max_pass_bytes, 8 * 1024 * 1024);
        assert_eq!(capture.max_backlog_bytes, 64 * 1024 * 1024);
        assert_eq!(capture.max_backlog_secs, 30);
        assert_eq!(capture.creation_time_slack_ms, 2000);
        assert_eq!(capture.late_report_ms, 15_000);
        assert_eq!(capture.creation_reorder_ms, 1_000);
        assert_eq!(capture.max_files_held, 2_048);
        assert_eq!(capture.creator_retry_ms, 60_000);
    }

    #[tokio::test]
    #[serial]
    #[ignore] // requires network access to GitHub
    async fn test_update_runs() {
        let status = update("main", false).await.expect("Update failed");
        assert!(matches!(
            status,
            UpdateStatus::Updated | UpdateStatus::NotUpdated | UpdateStatus::SkippedCustom
        ));
    }

    fn embedded_visibility_value() -> serde_json::Value {
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded snapshot is valid JSON")
    }

    /// Every agent the detection params name has a stop plan with at least
    /// one entry, entries normalized, and no plan stops what runs as the
    /// system account.
    #[test]
    fn test_stop_plans_are_published_for_every_named_agent() {
        let plans = build_fallback_params().agent_stop_plans;
        let cve: serde_json::Value =
            serde_json::from_str(&crate::cve_detection_params_db::CVE_DETECTION_PARAMS_DB)
                .expect("embedded detection params");
        let named: Vec<String> = cve["agent_process_names"]
            .as_object()
            .expect("agent_process_names")
            .keys()
            .cloned()
            .collect();
        assert!(!named.is_empty());
        assert_eq!(plans.keys().cloned().collect::<Vec<_>>(), named);
        for (agent, plan) in &plans {
            assert!(
                !plan.separable.is_empty() || !plan.host.is_empty(),
                "{agent}"
            );
            assert!(!plan.include_privileged, "{agent}");
            // Not measured on a platform it names: it says what is to measure.
            assert!(
                !plan.to_measure.is_empty()
                    || DesktopPlatform::ALL
                        .iter()
                        .all(|platform| plan.is_validated_on(*platform)),
                "{agent}"
            );
            assert_eq!(
                plan.signers,
                crate::vuln_detector_params::agent_code_signers(agent),
                "{agent}"
            );
            for entry in plan.separable.iter().chain(&plan.host) {
                assert!(
                    !entry.names.is_empty() && !entry.platforms.is_empty(),
                    "{agent}"
                );
                assert!(
                    DesktopPlatform::ALL
                        .iter()
                        .any(|platform| entry.applies_to(*platform)),
                    "{agent}"
                );
                for text in entry
                    .names
                    .iter()
                    .chain(&entry.path_needles)
                    .chain(&entry.path_excludes)
                    .chain(&entry.script_needles)
                    .chain(&entry.titles)
                {
                    assert_eq!(text, &text.trim().to_ascii_lowercase(), "{agent}");
                    assert!(!text.is_empty() && !text.contains('\\'), "{agent}: {text}");
                }
                // A platform is in one role only: with both, the host would
                // be closed on the look after the agent was stopped.
                for platform in DesktopPlatform::ALL {
                    let in_role = |entries: &[AgentStopEntryJSON]| {
                        entries.iter().any(|entry| entry.applies_to(platform))
                    };
                    assert!(
                        !(in_role(&plan.separable) && in_role(&plan.host)),
                        "{agent} on {}",
                        platform.as_str()
                    );
                }
            }
        }
        assert_eq!(
            agent_stop_plan(" Claude_Code "),
            plans.get("claude_code").cloned()
        );
        assert!(agent_stop_plan("no_such_agent").is_none());
        assert_eq!(agent_stop_plans(), plans);
    }

    /// The plans are lowercased and their needles written with `/`; an
    /// entry with an empty name, platform or needle is dropped whole, so it
    /// never recognises more than it was written for.
    #[test]
    fn test_stop_plans_are_normalized_and_a_broken_entry_is_dropped() {
        let mut value = embedded_visibility_value();
        value["agent_stop_plans"] = serde_json::json!({
            " Tool ": {
                "separable": [
                    {"platforms": ["Linux"], "names": ["Tool"], "path_needles": ["\\Vendor\\Tool\\"],
                     "path_excludes": [], "script_needles": [], "titles": [" Tool Daemon "]},
                    {"platforms": ["linux"], "names": ["node"], "path_needles": [],
                     "path_excludes": [], "script_needles": [""], "titles": []},
                    {"platforms": ["linux"], "names": ["tool"], "path_needles": [],
                     "path_excludes": [" "], "script_needles": [], "titles": []},
                    {"platforms": [], "names": ["tool"], "path_needles": [],
                     "path_excludes": [], "script_needles": [], "titles": []}
                ],
                "host": [
                    {"platforms": ["macos"], "names": [], "path_needles": [],
                     "path_excludes": [], "script_needles": [], "titles": []}
                ],
                "signers": [],
                "include_privileged": false,
                "validated_platforms": ["Linux"],
                "to_measure": ["As written."]
            }
        });
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        let plan = params.agent_stop_plans.get("tool").expect("the plan");
        assert_eq!(
            plan.separable,
            vec![AgentStopEntryJSON {
                platforms: vec!["linux".to_string()],
                names: vec!["tool".to_string()],
                path_needles: vec!["/vendor/tool/".to_string()],
                path_excludes: Vec::new(),
                script_needles: Vec::new(),
                titles: vec!["tool daemon".to_string()],
            }]
        );
        assert!(plan.host.is_empty());
        assert!(plan.is_validated_on(DesktopPlatform::Linux));
        assert!(!plan.is_validated_on(DesktopPlatform::Macos));
        assert_eq!(plan.to_measure, vec!["As written.".to_string()]);
        assert!(plan.separable[0].lists_evidence());
        assert!(plan.separable[0].applies_to(DesktopPlatform::Linux));
        assert!(!plan.separable[0].applies_to(DesktopPlatform::Windows));
    }

    /// The stop plans are not a tolerant list: a file without them, or with
    /// an entry this build cannot read, is refused, and nothing is stopped
    /// on a plan read in part.
    #[test]
    fn test_stop_plans_are_required_and_read_whole() {
        type Edit = fn(&mut serde_json::Value);
        let edits: [(&str, Edit); 4] = [
            ("no plans", |v| {
                v.as_object_mut()
                    .expect("an object")
                    .remove("agent_stop_plans");
            }),
            ("an entry without its excludes", |v| {
                v["agent_stop_plans"]["claude_code"]["separable"][0]
                    .as_object_mut()
                    .expect("an entry")
                    .remove("path_excludes");
            }),
            ("a plan without its host list", |v| {
                v["agent_stop_plans"]["cursor"]
                    .as_object_mut()
                    .expect("a plan")
                    .remove("host");
            }),
            ("a name that is not text", |v| {
                v["agent_stop_plans"]["codex"]["separable"][0]["names"][0] = serde_json::json!(7)
            }),
        ];
        for (name, edit) in edits {
            let mut value = embedded_visibility_value();
            edit(&mut value);
            assert!(
                params_from_published_json(&value.to_string()).is_err(),
                "{name}"
            );
        }
    }

    /// The editors an agent runs inside of are published for an agent that
    /// has a stop plan, and no stop plan names an editor: such a program is
    /// shown, never stopped.
    #[test]
    fn test_embedded_hosts_are_published_and_in_no_stop_plan() {
        let params = build_fallback_params();
        assert_eq!(
            params.agent_embedded_hosts.keys().collect::<Vec<_>>(),
            ["cline"]
        );
        for (agent, editors) in &params.agent_embedded_hosts {
            assert!(!editors.is_empty() && params.agent_stop_plans.contains_key(agent));
            for name in editors.iter().flat_map(|editor| &editor.names) {
                let plan = &params.agent_stop_plans[agent];
                assert!(
                    !plan
                        .separable
                        .iter()
                        .chain(&plan.host)
                        .any(|entry| entry.names.contains(name)),
                    "{agent}: {name}"
                );
            }
        }
        assert_eq!(agent_embedded_hosts(), params.agent_embedded_hosts);
    }

    /// Platforms and names are lowercased, folders stay as written. An entry
    /// with an empty list or item, or a folder that is not under the home,
    /// is dropped whole. A file without the list is refused.
    #[test]
    fn test_embedded_hosts_are_normalized_and_required() {
        let mut value = embedded_visibility_value();
        let entry = |platforms: &[&str], names: &[&str], folders: &[&str]| serde_json::json!({"platforms": platforms, "names": names, "folders": folders});
        value["agent_embedded_hosts"] = serde_json::json!({
            " Tool ": [
                entry(&["Linux"], &[" Editor "], &[" ~/.Editor/extensions/tool-* "]),
                entry(&[], &["editor"], &["~/.editor"]),
                entry(&["linux"], &[], &["~/.editor"]),
                entry(&["linux"], &["editor", " "], &["~/.editor"]),
                entry(&["linux"], &["editor"], &[]),
                entry(&["linux"], &["editor"], &["~/"]),
                entry(&["linux"], &["editor"], &["~/.editor", "/opt/editor"]),
                entry(&["linux"], &["editor"], &["~/../other/.editor"])
            ]
        });
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(
            params.agent_embedded_hosts["tool"],
            vec![AgentEmbeddedHostJSON {
                platforms: vec!["linux".to_string()],
                names: vec!["editor".to_string()],
                folders: vec!["~/.Editor/extensions/tool-*".to_string()],
            }]
        );
        value
            .as_object_mut()
            .expect("an object")
            .remove("agent_embedded_hosts");
        assert!(params_from_published_json(&value.to_string()).is_err());
    }

    /// The folders are embedded, and read as they are published.
    #[test]
    fn test_agent_folders_are_embedded() {
        let folders = agent_folders().expect("the built-in copy has them");
        assert_eq!(build_fallback_params().agent_folders, Some(folders.clone()));
        assert_eq!(folders.file_calls["paseo"], []);
        let read = &folders.file_calls["claude_code"][0];
        assert_eq!(read.arguments, ["file_path", "notebook_path"]);
        assert_eq!(
            (read.names, read.act),
            (AgentFileArgument::File, AgentFileAct::Read)
        );
        assert_eq!(folders.machine_mounts["claude_desktop"], "/sessions/*/mnt");
        let own: Vec<&str> = folders.agent_folders["hermes"]
            .on(DesktopPlatform::Windows)
            .collect();
        assert_eq!(own, ["~/.hermes", "~/AppData/Local/hermes"]);
    }

    /// A file from before the folders is taken, and leaves the embedded ones
    /// in force: without them an agent's own settings would be folders no
    /// list allows. One that is there and cannot be read refuses the file.
    #[test]
    fn test_a_file_without_the_agent_folders_is_taken() {
        let mut value = embedded_visibility_value();
        let folders = value
            .as_object_mut()
            .expect("an object")
            .remove("agent_folders")
            .expect("the built-in copy has them");
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(params.agent_folders, None);
        assert_eq!(
            params.agent_folders.or_else(embedded_agent_folders),
            agent_folders()
        );

        for (field, unreadable) in [
            (
                "file_calls",
                serde_json::json!({"codex": [{"tools": ["x"], "arguments": ["y"], "names": "url", "act": "read"}]}),
            ),
            ("temporary_folders", serde_json::json!({"common": []})),
            ("file_changes", serde_json::Value::Null),
        ] {
            let mut folders = folders.clone();
            folders[field] = unreadable;
            value["agent_folders"] = folders;
            assert!(
                params_from_published_json(&value.to_string()).is_err(),
                "{field}"
            );
        }
    }

    /// The services are published for an agent that has a stop plan for the
    /// same platform, and none of that plan's programs is one: a service is
    /// found through its own list only.
    #[test]
    fn test_stop_services_are_published_beside_a_stop_plan() {
        let params = build_fallback_params();
        assert_eq!(
            params.agent_stop_services,
            std::collections::BTreeMap::from([(
                "claude_desktop".to_string(),
                vec![AgentStopServiceJSON {
                    platforms: vec!["windows".to_string()],
                    names: vec!["CoworkVMService".to_string()],
                    image_needles: vec!["/windowsapps/claude_".to_string()],
                }]
            )])
        );
        let plan = &params.agent_stop_plans["claude_desktop"];
        assert!(plan
            .host
            .iter()
            .any(|entry| entry.applies_to(DesktopPlatform::Windows)));
        assert_eq!(agent_stop_services(), params.agent_stop_services);
    }

    /// Platforms and needles are lowercased, names stay as written. An entry
    /// with an empty list or item is dropped whole.
    #[test]
    fn test_stop_services_are_normalized() {
        let mut value = embedded_visibility_value();
        let entry = |platforms: &[&str], names: &[&str], needles: &[&str]| serde_json::json!({"platforms": platforms, "names": names, "image_needles": needles});
        value["agent_stop_services"] = serde_json::json!({
            " Tool ": [
                entry(&["Windows"], &[" ToolService "], &[" \\Program Files\\Tool\\ "]),
                entry(&[], &["ToolService"], &["/tool/"]),
                entry(&["windows"], &[], &["/tool/"]),
                entry(&["windows"], &["ToolService", " "], &["/tool/"]),
                entry(&["windows"], &["ToolService"], &[]),
                entry(&["windows"], &["ToolService"], &["/tool/", ""])
            ]
        });
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(
            params.agent_stop_services["tool"],
            vec![AgentStopServiceJSON {
                platforms: vec!["windows".to_string()],
                names: vec!["ToolService".to_string()],
                image_needles: vec!["/program files/tool/".to_string()],
            }]
        );
    }

    /// A published file from before the list is taken and names no service;
    /// everything else of it is read. A list that is there and cannot be
    /// read refuses the file, as a stop plan does.
    #[test]
    fn test_a_file_without_the_stop_services_is_taken() {
        let mut value = embedded_visibility_value();
        value
            .as_object_mut()
            .expect("an object")
            .remove("agent_stop_services")
            .expect("the built-in copy has the list");
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert!(params.agent_stop_services.is_empty());
        assert_eq!(
            params.agent_stop_plans,
            build_fallback_params().agent_stop_plans
        );
        for unreadable in [
            serde_json::json!([]),
            serde_json::json!({"tool": [{"platforms": ["windows"], "names": ["ToolService"]}]}),
        ] {
            value["agent_stop_services"] = unreadable;
            assert!(params_from_published_json(&value.to_string()).is_err());
        }
    }

    /// The browsers are published, and every folder is a whole one from the
    /// root of a disk. A file from before the list is taken and leaves the
    /// embedded one in force; one that cannot be read refuses the file.
    #[test]
    fn test_the_browsers_an_agent_opens_are_published() {
        let published = agent_opened_browsers().expect("the built-in copy has them");
        assert_eq!(
            build_fallback_params().agent_opened_browsers,
            Some(published.clone())
        );
        let mut value = embedded_visibility_value();
        let raw: AgentOpenedBrowsersJSON =
            serde_json::from_value(value["agent_opened_browsers"].clone()).expect("a list");
        assert_eq!(raw, published, "published as it is read");
        for platform in ["linux", "windows"] {
            assert!(published
                .browsers
                .iter()
                .any(|browser| browser.platforms == [platform]));
        }
        // What makes a browser one a program drives is no argument of a page.
        assert!(published.arguments.iter().all(|argument| ![
            "debug",
            "headless",
            "automation",
            "data-dir",
            "extension"
        ]
        .iter()
        .any(|word| argument.contains(word))));

        value["agent_opened_browsers"] = serde_json::json!({
            "browsers": [
                {"platforms": ["Windows"], "names": ["Edge"], "folders": ["\\Edge\\"]},
                {"platforms": ["windows"], "names": ["edge"], "folders": ["edge/"]},
                {"platforms": ["windows"], "names": ["edge"], "folders": ["/"]},
                {"platforms": ["windows"], "names": [], "folders": ["/edge/"]}
            ],
            "arguments": ["-url", "https", "--app=x", ""]
        });
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(
            params.agent_opened_browsers,
            Some(AgentOpenedBrowsersJSON {
                browsers: vec![AgentOpenedBrowserJSON {
                    platforms: vec!["windows".to_string()],
                    names: vec!["edge".to_string()],
                    folders: vec!["/edge/".to_string()],
                }],
                arguments: vec!["-url".to_string()],
            })
        );
        value["agent_opened_browsers"] = serde_json::json!({"browsers": []});
        assert!(params_from_published_json(&value.to_string()).is_err());
        value
            .as_object_mut()
            .expect("an object")
            .remove("agent_opened_browsers");
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(params.agent_opened_browsers, None);
    }

    /// Every agent that has a stop plan has a quarantine plan, normalized,
    /// whose entries name something to lock and carry evidence. The embedded
    /// snapshot marks none as measured.
    #[test]
    fn test_quarantine_plans_are_published_for_every_agent_with_a_stop_plan() {
        let params = build_fallback_params();
        let plans = &params.agent_quarantine_plans;
        assert_eq!(
            plans.keys().collect::<Vec<_>>(),
            params.agent_stop_plans.keys().collect::<Vec<_>>()
        );
        assert_eq!(plans.len(), 10);
        for (agent, plan) in plans {
            assert!(plan.lock_images && !plan.to_measure.is_empty(), "{agent}");
            assert!(plan.applies_to(DesktopPlatform::Linux), "{agent}");
            assert!(plan.applies_to(DesktopPlatform::Macos), "{agent}");
            for platform in DesktopPlatform::ALL {
                assert!(!plan.is_validated_on(platform), "{agent}");
                assert_eq!(
                    plan.applies_to(platform),
                    !plan.needles_on(platform).is_empty(),
                    "{agent}"
                );
            }
            for entry in &plan.entries {
                assert!(
                    !(entry.paths.is_empty() && entry.commands.is_empty())
                        && !entry.needles.is_empty()
                        && !entry.platforms.is_empty(),
                    "{agent}"
                );
                for needle in &entry.needles {
                    assert_eq!(needle, &needle.trim().to_ascii_lowercase(), "{agent}");
                    assert!(!needle.contains('\\'), "{agent}: {needle}");
                }
            }
        }
        let folders = &params.agent_quarantine_command_folders;
        for platform in DesktopPlatform::ALL {
            assert!(!folders.for_platform(platform).is_empty());
        }
        assert_eq!(
            agent_quarantine_plan(" Claude_Code "),
            plans.get("claude_code").cloned()
        );
        assert!(agent_quarantine_plan("no_such_agent").is_none());
        assert_eq!(&agent_quarantine_plans(), plans);
        assert_eq!(&agent_quarantine_command_folders(), folders);
    }

    /// Platforms and needles are lowercased, needles written with `/`; places
    /// and commands stay as written. An entry with an empty item is dropped
    /// whole, and so is one without evidence or without a platform.
    #[test]
    fn test_quarantine_plans_are_normalized_and_a_broken_entry_is_dropped() {
        let mut value = embedded_visibility_value();
        let entry = |platforms: &[&str], paths: &[&str], commands: &[&str], needles: &[&str]| {
            serde_json::json!({
                "platforms": platforms, "paths": paths, "commands": commands, "needles": needles
            })
        };
        value["agent_quarantine_plans"] = serde_json::json!({
            " Tool ": {
                "entries": [
                    entry(&["Linux"], &[" ~/Tool/Run "], &["Tool"], &["\\Vendor\\Tool\\"]),
                    entry(&["linux"], &["~/tool"], &["tool"], &[]),
                    entry(&["linux"], &["~/tool"], &["tool"], &["/vendor/tool/", " "]),
                    entry(&["linux"], &["~/tool", ""], &["tool"], &["/vendor/tool/"]),
                    entry(&["linux"], &["~/tool"], &[""], &["/vendor/tool/"]),
                    entry(&[], &["~/tool"], &["tool"], &["/vendor/tool/"])
                ],
                "lock_images": false,
                "validated_platforms": ["Linux"],
                "to_measure": ["As written."]
            }
        });
        value["agent_quarantine_command_folders"] =
            serde_json::json!({"macos": [" ~/Bin ", ""], "linux": [], "windows": ["C:/Tools"]});
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        let plan = params.agent_quarantine_plans.get("tool").expect("the plan");
        assert_eq!(
            plan.entries,
            vec![AgentQuarantineEntryJSON {
                platforms: vec!["linux".to_string()],
                paths: vec!["~/Tool/Run".to_string()],
                commands: vec!["Tool".to_string()],
                needles: vec!["/vendor/tool/".to_string()],
            }]
        );
        assert!(!plan.lock_images);
        assert!(plan.is_validated_on(DesktopPlatform::Linux));
        assert!(!plan.is_validated_on(DesktopPlatform::Windows));
        assert_eq!(plan.to_measure, vec!["As written.".to_string()]);
        let folders = &params.agent_quarantine_command_folders;
        assert_eq!(folders.for_platform(DesktopPlatform::Macos), ["~/Bin"]);
        assert!(folders.for_platform(DesktopPlatform::Linux).is_empty());
        assert_eq!(folders.for_platform(DesktopPlatform::Windows), ["C:/Tools"]);
    }

    /// The quarantine plans are not a tolerant list: a file without them, or
    /// with an entry this build cannot read, is refused.
    #[test]
    fn test_quarantine_plans_are_required_and_read_whole() {
        type Edit = fn(&mut serde_json::Value);
        let remove = |value: &mut serde_json::Value, key: &str| {
            value.as_object_mut().expect("an object").remove(key);
        };
        let edits: [(&str, Edit); 5] = [
            ("no plans", |v| {
                v["agent_quarantine_plans"] = serde_json::Value::Null
            }),
            ("no folders", |v| {
                v["agent_quarantine_command_folders"] = serde_json::Value::Null
            }),
            ("folders of two platforms", |v| {
                v["agent_quarantine_command_folders"] =
                    serde_json::json!({"macos": [], "linux": []})
            }),
            ("a plan without its flag", |v| {
                v["agent_quarantine_plans"]["codex"]["lock_images"] = serde_json::Value::Null
            }),
            ("a needle that is not text", |v| {
                v["agent_quarantine_plans"]["codex"]["entries"][0]["needles"][0] =
                    serde_json::json!(7)
            }),
        ];
        for (name, edit) in edits {
            let mut value = embedded_visibility_value();
            edit(&mut value);
            assert!(
                params_from_published_json(&value.to_string()).is_err(),
                "{name}"
            );
        }
        for key in ["agent_quarantine_plans", "agent_quarantine_command_folders"] {
            let mut value = embedded_visibility_value();
            remove(&mut value, key);
            assert!(
                params_from_published_json(&value.to_string()).is_err(),
                "{key}"
            );
        }
    }

    /// The embedded snapshot is the build's own file: the client parse skips
    /// none of its entries.
    #[test]
    fn test_embedded_snapshot_parses_with_no_skipped_entry() {
        let params =
            params_from_published_json(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded parses");
        assert!(
            params.skipped_entries.is_empty(),
            "{}",
            tolerant::describe(&params.skipped_entries)
        );
        assert!(build_fallback_params().skipped_entries.is_empty());
    }

    /// A transcript store published with a finding mode this build does not
    /// know (a value a later build adds) is skipped, not a reason to refuse
    /// the file: the other stores and every other list apply, and the skip
    /// is a detection entry lost (that agent's transcripts are not read).
    /// A plain parse refuses it.
    #[test]
    fn test_an_unknown_enum_value_skips_its_entry() {
        let published =
            params_from_published_json(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded parses");
        let mut value = embedded_visibility_value();
        value["transcript_stores"]["codex"]["finding_mode"] = serde_json::json!("block");
        assert!(serde_json::from_value::<AgentVisibilityParamsJSON>(value.clone()).is_err());
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert!(!params.transcript_stores.contains_key("codex"));
        assert_eq!(
            params.transcript_stores.len(),
            published.transcript_stores.len() - 1
        );
        assert_eq!(
            params.transcript_secret_signatures.len(),
            published.transcript_secret_signatures.len()
        );
        assert_eq!(
            params.skipped_entries,
            vec![tolerant::SkippedEntry {
                list: "transcript_stores".to_string(),
                entry: "codex".to_string(),
                class: tolerant::ListClass::Detection,
                reason: "unknown variant, expected one of `off`, `shadow`, `alert`".to_string(),
            }]
        );
    }

    /// A launcher identity is read with its store: one this build cannot
    /// read skips the whole store (detection: that agent's transcripts are
    /// not read), never only the launcher, which would read the store's
    /// harness started by an unmeasured image as the agent's own.
    #[test]
    fn test_an_unreadable_launcher_skips_its_store() {
        let published =
            params_from_published_json(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded parses");
        let mut value = embedded_visibility_value();
        value["transcript_stores"]["codex"]["launcher_identities"]
            .as_array_mut()
            .expect("a launcher list")
            .push(serde_json::json!({"image": "**/launcher"}));
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert!(!params.transcript_stores.contains_key("codex"));
        assert_eq!(
            params.transcript_stores.len(),
            published.transcript_stores.len() - 1
        );
        assert_eq!(params.skipped_entries.len(), 1);
        assert_eq!(params.skipped_entries[0].list, "transcript_stores");
        assert_eq!(params.skipped_entries[0].entry, "codex");
        assert_eq!(
            params.skipped_entries[0].class,
            tolerant::ListClass::Detection
        );
    }

    /// An informational list: a coach template this build cannot read is
    /// skipped and counted; the other templates apply. (No agent-visibility
    /// list is a relief: the agents' model traffic is also an evidence-floor
    /// test, and the plugin directories the discovery skips bound a walk.)
    #[test]
    fn test_an_unreadable_informational_entry_is_skipped() {
        let published =
            params_from_published_json(&AGENT_VISIBILITY_PARAMS_DB).expect("embedded parses");
        let mut value = embedded_visibility_value();
        value["augmentation_coach_templates"][0]
            .as_object_mut()
            .expect("an entry")
            .remove("focus");
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        assert_eq!(
            params.augmentation_coach_templates.len(),
            published.augmentation_coach_templates.len() - 1
        );
        assert_eq!(
            tolerant::skip_counts(AGENT_VISIBILITY_PARAMS_NAME, &params.skipped_entries),
            vec![tolerant::ListSkipCount {
                model: AGENT_VISIBILITY_PARAMS_NAME.to_string(),
                list: "augmentation_coach_templates".to_string(),
                class: tolerant::ListClass::Informational,
                skipped: 1,
            }]
        );
    }

    /// The guards (a list that narrows or vetoes a relief, holds the evidence
    /// floor, feeds a record, bounds a walk) and the unclassified lists keep
    /// the strict parse: one unreadable entry refuses the file, as a missing
    /// field does.
    #[test]
    fn test_a_strict_list_or_a_missing_field_refuses_the_file() {
        type Edit = fn(&mut serde_json::Value);
        let edits: [(&str, Edit); 9] = [
            // A host inside content is not declared traffic: a guard.
            ("transcript_hints.content_input_keys", |v| {
                v["transcript_hints"]["content_input_keys"][0] = serde_json::json!(1)
            }),
            // Not classified.
            ("workspace_attribution.shell_programs", |v| {
                v["workspace_attribution"]["shell_programs"][0] = serde_json::json!({})
            }),
            // Relief and an evidence-floor test (the courier to its own
            // provider).
            ("agent_llm_traffic", |v| {
                let agent = v["agent_llm_traffic"]
                    .as_object()
                    .and_then(|m| m.keys().next().cloned())
                    .expect("an agent");
                v["agent_llm_traffic"][&agent]
                    .as_object_mut()
                    .expect("an entry")
                    .remove("provider_endpoints");
            }),
            ("agent_harness_confinement_scopes", |v| {
                v["agent_harness_confinement_scopes"]["srt"][0] = serde_json::json!("telepathy")
            }),
            ("observed_instruction_paths", |v| {
                v["observed_instruction_paths"]["config_directories"] = serde_json::json!([])
            }),
            ("agent_account_model_endpoints", |v| {
                v["agent_account_model_endpoints"]["codex"] = serde_json::json!("chatgpt.com:443")
            }),
            // Prices feed a budget record.
            ("model_pricing.entries", |v| {
                v["model_pricing"]["entries"][0] = serde_json::json!(1)
            }),
            // Credential evidence a relief may not override.
            ("transcript_secret_signatures", |v| {
                v["transcript_secret_signatures"][0] = serde_json::json!(1)
            }),
            // A walk bound.
            ("mcp_discovery.plugin_skip_directories", |v| {
                v["mcp_discovery"]["plugin_skip_directories"][0] = serde_json::json!(2)
            }),
        ];
        let mut accepted = Vec::new();
        for (name, edit) in edits {
            let mut value = embedded_visibility_value();
            edit(&mut value);
            if params_from_published_json(&value.to_string()).is_ok() {
                accepted.push(name);
            }
        }
        assert!(
            accepted.is_empty(),
            "an unreadable entry of these must refuse the file: {accepted:?}"
        );
        for field in ["transcript_secret_signatures", "transcript_capture"] {
            let mut value = embedded_visibility_value();
            value
                .as_object_mut()
                .expect("an object")
                .remove(field)
                .expect("the field exists");
            assert!(
                params_from_published_json(&value.to_string()).is_err(),
                "{field}"
            );
        }
    }
}
