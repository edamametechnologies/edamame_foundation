//! Agent critical-subprocess usage (read-only, derived, LLM-free).
//!
//! Reveals when a discovered AI agent (cursor, claude_code, claude_desktop,
//! openclaw, codex, hermes, ...) is or has been spawning *critical
//! subprocesses* -- `ssh`, `scp`, `nc`, raw shells, interpreters, package
//! managers, container CLIs, etc. The signal is built purely from the L7
//! process-lineage already carried by captured network sessions (and,
//! optionally, FIM events): no LLM, no new privileged collection.
//!
//! Attribution is structural and best-effort: a subprocess is attributed to an
//! agent when any node of its process lineage (process / parent / grandparent
//! path, argv, or script path) matches a known agent identity needle. The raw
//! lineage is preserved in each observation so an operator can verify the
//! attribution.
//!
//! Invariants (mirror `agent_visibility.rs` / `agent_owasp.rs`):
//! - **I3 Deterministic-first**: classification and attribution are pure
//!   functions of the lineage strings. No LLM is consulted.
//! - **Reveal, not alert**: this is a visibility surface. Findings are capped at
//!   `Medium` severity so a normal developer `ssh`/`git` spawned by an agent is
//!   *visible* but never by itself trips a CI gate / score. The real
//!   attack-pattern detector (token_exfiltration / sandbox_exploitation) still
//!   owns the corroborated HIGH/CRITICAL alerting path.
//! - OWASP tags are metadata only -- attached for the crosswalk scorecard, they
//!   never change a finding's severity or the alertable gate.
//! - Pure: no I/O, no clock except `generated_at` via `chrono::Utc::now()`.

use crate::agent_visibility::{VisibilityFinding, VisibilitySeverity};
use crate::agent_visibility_params::{self, CriticalSubprocessClassJSON};
use crate::vuln_detector_params;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------
// Criticality
// ---------------------------------------------------------------------------

/// Inherent risk of a subprocess binary, independent of the (capped) finding
/// severity. Drives the badge shown on the Agents tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SubprocessCriticality {
    /// Expected dev tooling (git, npm, cargo, docker) -- informative.
    Routine,
    /// Shells, interpreters, HTTP fetchers -- broad capability.
    Elevated,
    /// Remote-access / raw-network binaries (ssh, scp, nc, socat) -- the
    /// canonical "agent reaching off-box / opening a shell" shape.
    Critical,
}

impl SubprocessCriticality {
    pub fn as_str(&self) -> &'static str {
        match self {
            SubprocessCriticality::Routine => "routine",
            SubprocessCriticality::Elevated => "elevated",
            SubprocessCriticality::Critical => "critical",
        }
    }

    /// Map a CloudModel criticality label (already lowercased by
    /// `CveDetectionParams::new_from_json`) to the enum. Unknown labels fall
    /// back to `Routine` (the least-severe, reveal-only bucket).
    pub fn from_label(label: &str) -> Self {
        match label {
            "critical" => SubprocessCriticality::Critical,
            "elevated" => SubprocessCriticality::Elevated,
            _ => SubprocessCriticality::Routine,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            SubprocessCriticality::Critical => 3,
            SubprocessCriticality::Elevated => 2,
            SubprocessCriticality::Routine => 1,
        }
    }

    /// Visibility-finding severity for this criticality. Capped at `Medium` so
    /// subprocess usage is a reveal surface, never a standalone alert source.
    fn finding_severity(&self) -> VisibilitySeverity {
        match self {
            SubprocessCriticality::Critical => VisibilitySeverity::Medium,
            SubprocessCriticality::Elevated => VisibilitySeverity::Low,
            SubprocessCriticality::Routine => VisibilitySeverity::Info,
        }
    }
}

// ---------------------------------------------------------------------------
// Static catalog of critical subprocess binaries
// ---------------------------------------------------------------------------

/// One classified subprocess class: the category slug, inherent criticality,
/// and the OWASP GenAI crosswalk tags. Built from the CloudModel-tunable
/// `agent_critical_subprocess_catalog` entry that matched the binary basename.
///
/// Owned (not `&'static`) because the catalog is loaded from the CloudModel
/// snapshot at runtime and can be refreshed without a release.
pub struct CriticalSubprocessClass {
    pub category: String,
    pub criticality: SubprocessCriticality,
    pub owasp_refs: String,
}

impl CriticalSubprocessClass {
    fn from_json(json: &CriticalSubprocessClassJSON) -> Self {
        Self {
            category: json.category.clone(),
            criticality: SubprocessCriticality::from_label(&json.criticality),
            owasp_refs: json.owasp_refs.clone(),
        }
    }
}

/// Normalize a process name to a lowercase basename with a trailing `.exe`
/// stripped (Windows). `"/usr/bin/SSH"` and `"ssh.exe"` both become `"ssh"`.
pub fn normalize_process_basename(raw: &str) -> String {
    let trimmed = raw.trim();
    // Basename across both path separators.
    let base = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .map(|s| s.to_string())
        .unwrap_or(lower)
}

/// The names a program is looked up under in the catalog: its own, then, for an
/// interpreter whose name carries its version, the name without the minor one
/// and the one without any (`python3.12` is `python3`, `perl5.34` is `perl`).
fn catalog_names(basename: &str) -> Vec<String> {
    let mut names = vec![basename.to_string()];
    let stem = vuln_detector_params::script_runtime_stem(basename);
    if stem != basename && vuln_detector_params::is_script_runtime_basename(stem) {
        let major = basename.split('.').next().unwrap_or(stem);
        names.extend([major, stem].map(str::to_string));
    }
    names
}

/// Classify a subprocess by name. Returns the matching class when the
/// (basename, case-insensitive) name is a known critical subprocess, else
/// `None`. The catalog is the CloudModel-tunable
/// `agent_critical_subprocess_catalog` (names are pre-lowercased by
/// `CveDetectionParams::new_from_json`).
pub fn classify_subprocess(process_name: &str) -> Option<CriticalSubprocessClass> {
    let base = normalize_process_basename(process_name);
    if base.is_empty() {
        return None;
    }
    class_in(
        &agent_visibility_params::agent_critical_subprocess_catalog(),
        &catalog_names(&base),
    )
    .map(|(_, class)| CriticalSubprocessClass::from_json(class))
}

/// The first of `names` that the catalog holds, and its class.
fn class_in<'a>(
    catalog: &'a [CriticalSubprocessClassJSON],
    names: &[String],
) -> Option<(String, &'a CriticalSubprocessClassJSON)> {
    names.iter().find_map(|name| {
        catalog
            .iter()
            .find(|class| class.names.contains(name))
            .map(|class| (name.clone(), class))
    })
}

// ---------------------------------------------------------------------------
// Agent attribution
// ---------------------------------------------------------------------------

/// Attribute a (pre-lowercased) lineage identity string to a known agent type
/// by the published needles (`agent_visibility_params::agent_lineage_needles`),
/// first match wins: the more specific come first, so Claude Desktop is not
/// shadowed by Claude Code's `.claude`, nor an extension by the editor whose
/// directory holds it. Returns `None` when no needle matches (the subprocess
/// is not attributable to a tracked agent and is excluded from the usage
/// surface).
pub fn agent_type_for_identity(identity_lower: &str) -> Option<String> {
    agent_type_by_needles(
        identity_lower,
        &[],
        &agent_visibility_params::agent_lineage_needles(),
        &BTreeSet::new(),
    )
}

/// `marks` are what the processes of the lineage are, one by one
/// ([`process_marks`]); a needle written as a mark is compared with them
/// whole and never looked for in `identity_lower`, which holds argv.
fn agent_type_by_needles(
    identity_lower: &str,
    marks: &[String],
    needles: &[agent_visibility_params::AgentIdentityNeedleJSON],
    agents_on_host: &BTreeSet<String>,
) -> Option<String> {
    needles
        .iter()
        .find(|entry| {
            let needle = entry.needle.as_str();
            (!entry.with_store || agents_on_host.contains(&entry.agent_type))
                && if MARKS.iter().any(|mark| needle.starts_with(mark)) {
                    marks.iter().any(|mark| mark == needle)
                } else {
                    identity_lower.contains(needle)
                }
        })
        .map(|entry| entry.agent_type.clone())
}

const TITLE_MARK: &str = "title:";
const IMAGE_MARK: &str = "image:";
const SCRIPT_MARK: &str = "script:";
const MARKS: [&str; 3] = [TITLE_MARK, IMAGE_MARK, SCRIPT_MARK];

/// What one process is, for the needles compared whole: its image's file name
/// and, for a runtime, the title its program gave itself in place of its
/// command line, or the script it runs. Both forms of one program are met: the
/// command line is read once, before or after the program named itself. Where
/// it was not read, the process's name is the title when it is not the image's
/// (Linux shows it there too).
fn process_marks(
    name: &str,
    path: &str,
    argv: &[String],
    title_runtimes: &[String],
) -> Vec<String> {
    let image = normalize_process_basename(if path.is_empty() { name } else { path });
    if image.is_empty() {
        return Vec::new();
    }
    let mut marks = vec![format!("{IMAGE_MARK}{image}")];
    let runtime = vuln_detector_params::versioned_runtime(&image).unwrap_or(&image);
    if title_runtimes.iter().any(|name| name == runtime) {
        let mut title = argv.join(" ").trim().to_ascii_lowercase();
        if title.is_empty() {
            title = name.trim().to_ascii_lowercase();
        }
        let titled = normalize_process_basename(&title);
        if titled != image && titled != runtime {
            marks.push(format!("{TITLE_MARK}{title}"));
        }
        // The link npm makes for a package's program (`<prefix>/bin/<name>`,
        // `node_modules/.bin/<name>`) names it by its directory and its name.
        let script = argv.get(1).map(|script| script.trim().to_ascii_lowercase());
        let mut parts = script.iter().flat_map(|script| script.rsplit(['/', '\\']));
        if let (Some(file), Some(directory)) = (parts.next(), parts.next()) {
            marks.push(format!("{SCRIPT_MARK}{directory}/{file}"));
        }
    }
    marks
}

// ---------------------------------------------------------------------------
// Input (one candidate subprocess observation, built by the core manager)
// ---------------------------------------------------------------------------

/// A normalized candidate built by the core manager from a session L7 record or
/// a FIM event. The builder classifies + attributes + dedups these.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubprocessInput {
    pub process_name: String,
    pub process_path: String,
    pub parent_process_name: String,
    pub parent_process_path: String,
    pub grandparent_process_name: String,
    pub grandparent_process_path: String,
    pub parent_script_path: String,
    pub grandparent_script_path: String,
    /// The ancestors' argv, read for the title a program gave itself
    /// ([`process_marks`]) and never kept in an observation.
    pub parent_command: Vec<String>,
    pub grandparent_command: Vec<String>,
    /// Full argv of the subprocess (joined + truncated for display).
    pub command: Vec<String>,
    pub pid: u32,
    pub parent_pid: u32,
    /// `"domain:port"` / `"ip:port"` for session-sourced inputs; `None` for FIM.
    pub destination: Option<String>,
    /// `"session"` or `"fim"`.
    pub source: String,
    pub session_uid: Option<String>,
    pub observed_at: chrono::DateTime<chrono::Utc>,
}

impl SubprocessInput {
    /// The names the program may stand under in the catalog, in the order they
    /// are looked up: the process name, then the executable's where the
    /// process was started under that one and shows another. On Linux the
    /// process name is that of its main thread, which a runtime may set: Node
    /// 24 calls it `MainThread`. The process name comes first because a script
    /// started by its interpreter line is called by its own name there (`pip`,
    /// run by `python3.12`). A program that gave itself a title has it in its
    /// argv too, and is not looked up as its runtime. A FIM-sourced `command`
    /// is the touched file, so there the process name stands alone.
    fn program_basenames(&self) -> Vec<String> {
        let name = normalize_process_basename(&self.process_name);
        if name.is_empty() {
            return Vec::new();
        }
        let image = normalize_process_basename(&self.process_path);
        let started_as_image = self.source != "fim"
            && self
                .command
                .first()
                .is_some_and(|argv0| normalize_process_basename(argv0) == image);
        let mut names = catalog_names(&name);
        if started_as_image && !image.is_empty() && name != image {
            names.extend(catalog_names(&image));
        }
        names
    }

    /// The agent the lineage belongs to: by its paths, names and argv, then by
    /// what the process and its parent are, and only then by the script the
    /// grandparent runs and by what the grandparent is.
    fn agent_type(
        &self,
        needles: &[agent_visibility_params::AgentIdentityNeedleJSON],
        title_runtimes: &[String],
        agents_on_host: &BTreeSet<String>,
    ) -> Option<String> {
        let [own, parent, grandparent] = self.marks(title_runtimes);
        let script = self.grandparent_script_path.to_ascii_lowercase();
        [
            (self.identity_lower(), Vec::new()),
            (String::new(), [own, parent].concat()),
            (script, grandparent),
        ]
        .iter()
        .find_map(|(text, marks)| agent_type_by_needles(text, marks, needles, agents_on_host))
    }

    /// Combined lowercase lineage identity used for agent attribution. The
    /// grandparent's script is not in it ([`Self::agent_type`]).
    fn identity_lower(&self) -> String {
        let mut s = String::new();
        for part in [
            self.process_path.as_str(),
            self.parent_process_name.as_str(),
            self.parent_process_path.as_str(),
            self.grandparent_process_name.as_str(),
            self.grandparent_process_path.as_str(),
            self.parent_script_path.as_str(),
        ] {
            if !part.is_empty() {
                s.push(' ');
                s.push_str(part);
            }
        }
        // For session-sourced inputs `command` is the subprocess argv and is
        // legitimate attribution material. For FIM-sourced inputs it carries
        // the touched file path instead -- an unrelated process writing into
        // an agent's config directory must NOT be attributed to that agent,
        // so the command is display-only there.
        if self.source != "fim" {
            for c in &self.command {
                s.push(' ');
                s.push_str(c);
            }
        }
        s.to_ascii_lowercase()
    }

    /// The marks of the process, its parent and its grandparent.
    fn marks(&self, title_runtimes: &[String]) -> [Vec<String>; 3] {
        // A FIM-sourced `command` is the touched file, not argv.
        let own: &[String] = if self.source == "fim" {
            &[]
        } else {
            &self.command
        };
        [
            (&self.process_name, &self.process_path, own),
            (
                &self.parent_process_name,
                &self.parent_process_path,
                &self.parent_command,
            ),
            (
                &self.grandparent_process_name,
                &self.grandparent_process_path,
                &self.grandparent_command,
            ),
        ]
        .map(|(name, path, argv)| process_marks(name, path, argv, title_runtimes))
    }

    /// Destination host (domain or IP, port stripped) or `"local"`.
    fn dest_host(&self) -> String {
        match &self.destination {
            Some(d) if !d.trim().is_empty() => {
                // Strip a trailing `:port` (handle bracketed IPv6 too).
                let d = d.trim();
                if let Some(rest) = d.strip_prefix('[') {
                    // [ipv6]:port
                    if let Some(end) = rest.find(']') {
                        return rest[..end].to_string();
                    }
                }
                match d.rfind(':') {
                    Some(idx) if d[idx + 1..].chars().all(|c| c.is_ascii_digit()) => {
                        d[..idx].to_string()
                    }
                    _ => d.to_string(),
                }
            }
            _ => "local".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// One deduplicated subprocess observation: an agent, a critical binary, and
/// (optionally) a destination, with an occurrence count and a time window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSubprocessObservation {
    pub agent_type: String,
    pub process_name: String,
    pub category: String,
    pub criticality: SubprocessCriticality,
    pub process_path: String,
    pub parent_process_name: String,
    pub parent_process_path: String,
    /// Joined argv, truncated.
    pub command: String,
    pub destination: Option<String>,
    pub pid: u32,
    pub parent_pid: u32,
    pub source: String,
    pub session_uid: Option<String>,
    pub count: u32,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub owasp_refs: String,
    /// Stable key matching the emitted `VisibilityFinding`.
    pub finding_key: String,
}

impl AgentSubprocessObservation {
    /// The deduplication key used to collapse repeated sightings of the same
    /// agent/binary/destination/source into a single observation. Identical to
    /// the key computed in [`build_subprocess_observations`], so a persisted
    /// history entry re-keys stably against a freshly built one (used by
    /// [`merge_and_window_subprocess_history`]).
    pub fn dedup_key(&self) -> String {
        let dest_host = self
            .destination
            .as_deref()
            .map(host_only)
            .unwrap_or_else(|| "local".to_string());
        format!(
            "{}|{}|{}|{}",
            self.agent_type, self.process_name, dest_host, self.source
        )
    }
}

/// Per-agent rollup of subprocess usage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSubprocessAgentSummary {
    pub agent_type: String,
    pub total: u32,
    pub critical: u32,
    pub elevated: u32,
    pub routine: u32,
    /// Distinct categories observed for this agent (sorted).
    pub categories: Vec<String>,
}

/// The composite agent subprocess-usage surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSubprocessUsage {
    pub generated_at: chrono::DateTime<chrono::Utc>,
    /// Rolling capture window (seconds) these observations are drawn from --
    /// the session-retention horizon supplied by the caller. `0` means the
    /// window is unknown (capture pipeline compiled out). The UI renders it as
    /// "critical commands launched in the past N minutes".
    pub window_seconds: u32,
    pub total_observations: u32,
    /// Observations whose binary is `Critical` criticality (ssh/nc/docker/...).
    pub critical_observations: u32,
    pub agents_with_usage: u32,
    pub by_agent: Vec<AgentSubprocessAgentSummary>,
    pub observations: Vec<AgentSubprocessObservation>,
    pub findings: Vec<VisibilityFinding>,
}

const MAX_COMMAND_CHARS: usize = 256;

/// Maximum number of distinct deduplicated subprocess observations retained.
///
/// The dedup key is `agent_type | process_basename | dest_host | source`. The
/// agent, process basename (catalog-bounded), and source ("session"/"fim")
/// dimensions are all bounded, but `dest_host` is attacker-influenceable -- an
/// agent can reach arbitrarily many distinct hosts -- so the distinct-key count
/// is otherwise unbounded. Capping the dedup map bounds `observations` and the
/// one-finding-per-observation `findings` vec that flow into `CoreVisibility`
/// and the serialized UI payload. Existing keys keep accumulating their counts;
/// only brand-new keys past the cap are dropped. Far above any realistic count
/// of distinct critical-subprocess destinations a host legitimately produces.
fn max_subprocess_observations() -> usize {
    agent_visibility_params::history_retention()
        .subprocess_max_observations
        .max(1)
}

/// The command an observation keeps: the argv through the command-line
/// redaction ([`crate::redaction::redact_command_line`]), joined and
/// truncated. The observation is persisted, shown and served over MCP, so
/// the credential a command line carries is masked before it is stored.
fn join_command(cmd: &[String]) -> String {
    truncate_command(crate::redaction::redact_command_line(cmd).join(" "))
}

fn truncate_command(joined: String) -> String {
    if joined.chars().count() > MAX_COMMAND_CHARS {
        let truncated: String = joined.chars().take(MAX_COMMAND_CHARS).collect();
        format!("{truncated}...")
    } else {
        joined
    }
}

/// Redact the joined command of observations an older build stored before
/// the command-line redaction ran on them (a persisted history read back
/// after an upgrade). The command is one string there, so it goes through
/// [`crate::redaction::redact_command_text`]. Applying it to an already
/// redacted command changes nothing. Returns how many observations changed.
pub fn redact_observation_commands(observations: &mut [AgentSubprocessObservation]) -> usize {
    let mut changed = 0;
    for observation in observations.iter_mut() {
        if observation.command.is_empty() {
            continue;
        }
        let redacted =
            truncate_command(crate::redaction::redact_command_text(&observation.command));
        if redacted != observation.command {
            observation.command = redacted;
            changed += 1;
        }
    }
    changed
}

// ---------------------------------------------------------------------------
// Builder (deterministic, pure)
// ---------------------------------------------------------------------------

/// Deduplicate + classify + attribute candidate inputs into observations,
/// WITHOUT the sort / rollup / finding synthesis (that is [`finalize_usage`]).
/// Pure: keeps only inputs that classify as a critical subprocess AND
/// attribute to a known agent, and collapses repeated sightings by the dedup
/// key `agent|process_basename|dest_host|source`. The returned vec is in
/// dedup-key order (not display order); pass it to [`finalize_usage`] to get a
/// sorted, rolled-up [`AgentSubprocessUsage`].
///
/// Split out from [`build_agent_subprocess_usage`] so the core manager can feed
/// the fresh observations into a persisted history merge
/// ([`merge_and_window_subprocess_history`]) before finalizing.
pub fn build_subprocess_observations(
    inputs: &[SubprocessInput],
) -> Vec<AgentSubprocessObservation> {
    build_subprocess_observations_on_host(inputs, &BTreeSet::new())
}

/// [`build_subprocess_observations`] on a host that has the own store of
/// `agents_on_host`: a needle that asks for it (a bare title or file name)
/// counts for these agents and for no other.
pub fn build_subprocess_observations_on_host(
    inputs: &[SubprocessInput],
    agents_on_host: &BTreeSet<String>,
) -> Vec<AgentSubprocessObservation> {
    use std::collections::BTreeMap;

    // dedup key -> accumulating observation
    let mut acc: BTreeMap<String, AgentSubprocessObservation> = BTreeMap::new();

    // Load the CloudModel catalog once for the whole batch (names are
    // pre-lowercased by `CveDetectionParams::new_from_json`).
    let catalog = agent_visibility_params::agent_critical_subprocess_catalog();
    let needles = agent_visibility_params::agent_lineage_needles();
    let title_runtimes = agent_visibility_params::agent_title_runtimes();

    for input in inputs {
        let Some((proc_base, class)) = class_in(&catalog, &input.program_basenames()) else {
            continue;
        };
        let criticality = SubprocessCriticality::from_label(&class.criticality);
        let Some(agent_type) = input.agent_type(&needles, &title_runtimes, agents_on_host) else {
            continue;
        };
        let dest_host = input.dest_host();
        let key = format!(
            "{}|{}|{}|{}",
            agent_type, proc_base, dest_host, input.source
        );

        let subject_id = format!("{}:{}:{}", agent_type, proc_base, dest_host);
        let finding_key = format!("subprocess:subprocess_{}:{}", class.category, subject_id);

        // Bound the dedup map on its only attacker-influenceable dimension
        // (dest_host). A brand-new key past the cap is dropped; existing keys
        // keep accumulating so occurrence counts stay accurate.
        if acc.len() >= max_subprocess_observations() && !acc.contains_key(&key) {
            continue;
        }

        let sighting = || AgentSubprocessObservation {
            agent_type: agent_type.clone(),
            process_name: proc_base.clone(),
            category: class.category.to_string(),
            criticality,
            process_path: input.process_path.clone(),
            parent_process_name: input.parent_process_name.clone(),
            parent_process_path: input.parent_process_path.clone(),
            command: join_command(&input.command),
            destination: input.destination.clone(),
            pid: input.pid,
            parent_pid: input.parent_pid,
            source: input.source.clone(),
            session_uid: input.session_uid.clone(),
            count: 1,
            first_seen: input.observed_at,
            last_seen: input.observed_at,
            owasp_refs: class.owasp_refs.to_string(),
            finding_key: finding_key.clone(),
        };
        acc.entry(key)
            .and_modify(|o| {
                // The details are the newest run's: a process number and a
                // command of an older run beside the newer one's time name a
                // process that is gone.
                if input.observed_at > o.last_seen {
                    *o = AgentSubprocessObservation {
                        count: o.count,
                        first_seen: o.first_seen,
                        ..sighting()
                    };
                }
                o.count += 1;
                o.first_seen = o.first_seen.min(input.observed_at);
            })
            .or_insert_with(sighting);
    }

    acc.into_values().collect()
}

/// Finalize a set of deduplicated observations into the wire surface: sort them
/// into display order, roll up per-agent counts, synthesize one capped
/// `VisibilityFinding` per observation, and stamp the caller-supplied
/// `window_seconds`. Shared by [`build_agent_subprocess_usage`] (live build)
/// and [`merge_and_window_subprocess_history`] (windowed history read).
pub fn finalize_usage(
    mut observations: Vec<AgentSubprocessObservation>,
    window_seconds: u32,
) -> AgentSubprocessUsage {
    use std::collections::BTreeMap;

    // Sort: criticality desc, then count desc, then agent + name for stability.
    observations.sort_by(|a, b| {
        b.criticality
            .rank()
            .cmp(&a.criticality.rank())
            .then(b.count.cmp(&a.count))
            .then(a.agent_type.cmp(&b.agent_type))
            .then(a.process_name.cmp(&b.process_name))
            .then(a.finding_key.cmp(&b.finding_key))
    });

    // Per-agent rollup.
    let mut by_agent_map: BTreeMap<String, AgentSubprocessAgentSummary> = BTreeMap::new();
    let mut critical_observations = 0u32;
    for o in &observations {
        if o.criticality == SubprocessCriticality::Critical {
            critical_observations += 1;
        }
        let entry = by_agent_map.entry(o.agent_type.clone()).or_insert_with(|| {
            AgentSubprocessAgentSummary {
                agent_type: o.agent_type.clone(),
                total: 0,
                critical: 0,
                elevated: 0,
                routine: 0,
                categories: Vec::new(),
            }
        });
        entry.total += 1;
        match o.criticality {
            SubprocessCriticality::Critical => entry.critical += 1,
            SubprocessCriticality::Elevated => entry.elevated += 1,
            SubprocessCriticality::Routine => entry.routine += 1,
        }
        if !entry.categories.contains(&o.category) {
            entry.categories.push(o.category.clone());
        }
    }
    for s in by_agent_map.values_mut() {
        s.categories.sort();
    }
    let mut by_agent: Vec<AgentSubprocessAgentSummary> = by_agent_map.into_values().collect();
    by_agent.sort_by(|a, b| {
        b.critical
            .cmp(&a.critical)
            .then(a.agent_type.cmp(&b.agent_type))
    });

    // Synthesize findings (one per deduped observation).
    let findings: Vec<VisibilityFinding> =
        observations.iter().map(finding_for_observation).collect();

    let total_observations = observations.len() as u32;
    let agents_with_usage = by_agent.len() as u32;

    AgentSubprocessUsage {
        generated_at: chrono::Utc::now(),
        window_seconds,
        total_observations,
        critical_observations,
        agents_with_usage,
        by_agent,
        observations,
        findings,
    }
}

/// Build the capped `VisibilityFinding` (Medium/Low/Info per criticality) for a
/// single observation. Reveal-only: severity never reaches the alertable gate.
fn finding_for_observation(o: &AgentSubprocessObservation) -> VisibilityFinding {
    let rule_id = format!("subprocess_{}", o.category);
    let subject_id = format!(
        "{}:{}:{}",
        o.agent_type,
        o.process_name,
        o.destination
            .as_deref()
            .map(host_only)
            .unwrap_or_else(|| "local".to_string())
    );
    let dest_str = o
        .destination
        .as_deref()
        .filter(|d| !d.trim().is_empty())
        .unwrap_or("local");
    let title = format!(
        "Agent '{}' spawned critical subprocess '{}'",
        o.agent_type, o.process_name
    );
    let description = format!(
        "The '{}' agent spawned '{}' ({}, {} criticality) -> {} (observed {}x).",
        o.agent_type,
        o.process_name,
        o.category,
        o.criticality.as_str(),
        dest_str,
        o.count
    );
    let mut f = VisibilityFinding::new(
        "subprocess",
        &rule_id,
        o.criticality.finding_severity(),
        &subject_id,
        title,
        description,
    )
    .with_evidence("agent_type", o.agent_type.as_str())
    .with_evidence("process_name", o.process_name.as_str())
    .with_evidence("category", o.category.as_str())
    .with_evidence("criticality", o.criticality.as_str())
    .with_evidence("count", o.count.to_string())
    .with_evidence("source", o.source.as_str())
    // OWASP refs come from the CloudModel category entry; ATLAS refs are derived
    // in code from the `subprocess_<category>` rule_id.
    .with_evidence("owasp_refs", o.owasp_refs.as_str())
    .with_atlas();
    if !o.process_path.is_empty() {
        f = f.with_evidence("process_path", o.process_path.as_str());
    }
    if !o.parent_process_name.is_empty() {
        f = f.with_evidence("parent_process_name", o.parent_process_name.as_str());
    }
    if !o.parent_process_path.is_empty() {
        f = f.with_evidence("parent_process_path", o.parent_process_path.as_str());
    }
    if !o.command.is_empty() {
        f = f.with_evidence("command", o.command.as_str());
    }
    if let Some(d) = &o.destination {
        f = f.with_evidence("destination", d.as_str());
    }
    f
}

/// Build the agent subprocess-usage surface from candidate inputs. Pure: keeps
/// only inputs that classify as a critical subprocess AND attribute to a known
/// agent, dedups them, rolls up per-agent counts, and synthesizes one
/// `VisibilityFinding` per deduped observation (severity capped at `Medium`).
///
/// `window_seconds` is the rolling capture-retention horizon the `inputs` were
/// drawn from (the caller's session-retention bound). It is carried through to
/// [`AgentSubprocessUsage::window_seconds`] so the UI can state the time window
/// explicitly; pass `0` when no capture window applies.
pub fn build_agent_subprocess_usage(
    inputs: &[SubprocessInput],
    window_seconds: u32,
) -> AgentSubprocessUsage {
    finalize_usage(build_subprocess_observations(inputs), window_seconds)
}

/// Merge freshly built observations into a persisted history vector, prune the
/// history to `retention_seconds`, cap it, and return the finalized surface for
/// the requested `window_seconds`.
///
/// `history` is the caller-owned persisted set of deduplicated observations
/// (the full retained horizon, mutated in place so the caller can persist it).
/// `fresh` is the current live surface's observations (from
/// [`build_subprocess_observations`]). Merge semantics per dedup key:
/// - `first_seen` = earliest ever seen, `last_seen` = latest ever seen;
/// - display fields (path/command/destination/pid/session_uid) are refreshed
///   from the freshest sighting so the row reflects the most recent activity;
/// - `count` = the PEAK single-window occurrence count (`max`, never a running
///   sum) so a long-lived session re-counted across many live reads does not
///   inflate the lifetime total without bound.
///
/// Then: entries older than `retention_seconds` (by `last_seen`) are pruned;
/// the history is capped at the unified retention policy's
/// `subprocess_max_observations`, evicting the
/// oldest `last_seen` first; and the returned surface contains only entries
/// whose `last_seen` is within `window_seconds` of `now`. `window_seconds == 0`
/// means "no window filter" (return the full retained set). Pure except for the
/// injected `now` (no clock, no IO), so it is unit-testable.
pub fn merge_and_window_subprocess_history(
    history: &mut Vec<AgentSubprocessObservation>,
    fresh: &[AgentSubprocessObservation],
    now: chrono::DateTime<chrono::Utc>,
    retention_seconds: i64,
    window_seconds: u32,
) -> AgentSubprocessUsage {
    use std::collections::HashMap;

    // Index existing history by dedup key for O(1) merge.
    let mut index: HashMap<String, usize> = HashMap::with_capacity(history.len());
    for (i, o) in history.iter().enumerate() {
        index.insert(o.dedup_key(), i);
    }

    for f in fresh {
        let key = f.dedup_key();
        if let Some(&i) = index.get(&key) {
            let o = &mut history[i];
            if f.first_seen < o.first_seen {
                o.first_seen = f.first_seen;
            }
            if f.last_seen >= o.last_seen {
                o.last_seen = f.last_seen;
                // Refresh display fields from the freshest sighting.
                o.process_path = f.process_path.clone();
                o.parent_process_name = f.parent_process_name.clone();
                o.parent_process_path = f.parent_process_path.clone();
                o.command = f.command.clone();
                o.destination = f.destination.clone();
                o.pid = f.pid;
                o.parent_pid = f.parent_pid;
                o.session_uid = f.session_uid.clone();
                o.criticality = f.criticality;
                o.category = f.category.clone();
                o.owasp_refs = f.owasp_refs.clone();
                o.finding_key = f.finding_key.clone();
            }
            // Peak single-window occurrence count (never a running sum).
            if f.count > o.count {
                o.count = f.count;
            }
        } else {
            let idx = history.len();
            history.push(f.clone());
            index.insert(key, idx);
        }
    }

    // Prune by retention horizon (by last activity).
    if retention_seconds > 0 {
        history.retain(|o| (now - o.last_seen).num_seconds() <= retention_seconds);
    }

    // Cap the retained set, evicting the oldest `last_seen` first.
    let cap = max_subprocess_observations();
    if history.len() > cap {
        history.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        history.truncate(cap);
    }

    // Windowed projection: entries active within `window_seconds` of `now`.
    let windowed: Vec<AgentSubprocessObservation> = if window_seconds == 0 {
        history.clone()
    } else {
        let cutoff = window_seconds as i64;
        history
            .iter()
            .filter(|o| (now - o.last_seen).num_seconds() <= cutoff)
            .cloned()
            .collect()
    };

    finalize_usage(windowed, window_seconds)
}

/// Host-only (port stripped) form of a `destination` string, for finding keys.
fn host_only(d: &str) -> String {
    let d = d.trim();
    if d.is_empty() {
        return "local".to_string();
    }
    if let Some(rest) = d.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    match d.rfind(':') {
        Some(idx) if d[idx + 1..].chars().all(|c| c.is_ascii_digit()) => d[..idx].to_string(),
        _ => d.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(process: &str, parent_path: &str, dest: Option<&str>) -> SubprocessInput {
        SubprocessInput {
            process_name: process.to_string(),
            process_path: format!("/usr/bin/{process}"),
            parent_process_name: "node".to_string(),
            parent_process_path: parent_path.to_string(),
            grandparent_process_name: String::new(),
            grandparent_process_path: String::new(),
            parent_script_path: String::new(),
            grandparent_script_path: String::new(),
            parent_command: Vec::new(),
            grandparent_command: Vec::new(),
            command: vec![process.to_string(), "host".to_string()],
            pid: 100,
            parent_pid: 1,
            destination: dest.map(|d| d.to_string()),
            source: "session".to_string(),
            session_uid: Some("uid-1".to_string()),
            observed_at: chrono::Utc::now(),
        }
    }

    /// The command of a file event is the file touched: a file named like an
    /// agent's title makes nobody that agent.
    #[test]
    fn a_touched_file_is_no_title() {
        let on_host = BTreeSet::from(["pi".to_string()]);
        let agent_of = |source: &str| {
            let touched = SubprocessInput {
                source: source.to_string(),
                command: vec!["pi".to_string()],
                ..input("node", "/usr/bin/bash", None)
            };
            let needles = agent_visibility_params::agent_lineage_needles();
            touched.agent_type(&needles, &["node".to_string()], &on_host)
        };
        assert_eq!(agent_of("session").as_deref(), Some("pi"));
        assert_eq!(agent_of("fim"), None);
    }

    /// A runtime whose file carries its version (Fedora's `/usr/bin/node-22`)
    /// is that runtime for the title and the script of its program.
    #[test]
    fn a_versioned_runtime_says_what_it_runs() {
        let runtimes = ["node".to_string()];
        for image in ["/usr/bin/node", "/usr/bin/node-22", "/usr/bin/node22"] {
            let marks = |argv: &[&str]| {
                let argv: Vec<String> = argv.iter().map(ToString::to_string).collect();
                process_marks("node", image, &argv, &runtimes)
            };
            assert!(marks(&["pi"]).contains(&"title:pi".to_string()), "{image}");
            let script = marks(&["node", "/home/me/.npm-global/bin/pi"]);
            assert!(script.contains(&"script:bin/pi".to_string()), "{image}");
            assert!(!marks(&["node"])
                .iter()
                .any(|mark| mark.starts_with(TITLE_MARK)));
        }
        let other = process_marks("pi", "/usr/bin/nodemon-2", &["pi".to_string()], &runtimes);
        assert_eq!(other, ["image:nodemon-2"]);
    }

    /// Two runs of a program are one row: it shows the newer run's process and
    /// command, whichever of the two is read first.
    #[test]
    fn a_row_shows_its_newest_run() {
        let now = chrono::Utc::now();
        let run = |pid: u32, option: &str, minutes_ago: i64| SubprocessInput {
            pid,
            parent_pid: pid - 1,
            command: vec!["ssh".to_string(), option.to_string()],
            session_uid: Some(format!("uid-{pid}")),
            observed_at: now - chrono::Duration::minutes(minutes_ago),
            ..input("ssh", "/home/me/.cursor/x", Some("example.com:22"))
        };
        let older = run(200, "-v", 5);
        let newer = run(300, "-q", 1);
        for inputs in [
            vec![older.clone(), newer.clone()],
            vec![newer.clone(), older.clone()],
        ] {
            let rows = build_subprocess_observations(&inputs);
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert_eq!((row.pid, row.parent_pid), (300, 299));
            assert_eq!(row.command, "ssh -q");
            assert_eq!(row.session_uid.as_deref(), Some("uid-300"));
            assert_eq!(row.count, 2);
            assert_eq!(row.first_seen, older.observed_at);
            assert_eq!(row.last_seen, newer.observed_at);
        }
    }

    #[test]
    fn classify_known_and_unknown() {
        assert_eq!(
            classify_subprocess("ssh").unwrap().category,
            "remote_access"
        );
        assert_eq!(
            classify_subprocess("/usr/bin/SSH").unwrap().category,
            "remote_access"
        );
        assert_eq!(
            classify_subprocess("ssh.exe").unwrap().category,
            "remote_access"
        );
        assert_eq!(
            classify_subprocess("curl").unwrap().criticality,
            SubprocessCriticality::Elevated
        );
        assert_eq!(
            classify_subprocess("git").unwrap().criticality,
            SubprocessCriticality::Routine
        );
        // An interpreter's file may carry its version.
        for (name, listed) in [
            ("python3.12", "python3"),
            ("Python3.14.exe", "python3"),
            ("python2.7", "python"),
            ("perl5.34", "perl"),
            ("node22", "node"),
            ("node-22", "node"),
        ] {
            let class = classify_subprocess(name).expect(name);
            assert_eq!(class.category, "interpreter", "{name}");
            let run = SubprocessInput {
                process_path: format!("/opt/tools/{name}"),
                ..input(name, "/home/me/.claude/local/claude", None)
            };
            let filed = build_subprocess_observations(&[run]);
            assert_eq!(filed[0].process_name, listed, "{name}");
        }
        for name in ["ls", "java17", "ssh2", "python-config3"] {
            assert!(classify_subprocess(name).is_none(), "{name}");
        }
        assert!(classify_subprocess("").is_none());
    }

    /// The grandparent's script and what the grandparent is count where nothing
    /// nearer names an agent.
    #[test]
    fn what_is_nearer_than_the_grandparents_script_names_the_agent() {
        let node = "/usr/local/bin/node";
        let below = |parent: &str, script: &str| SubprocessInput {
            grandparent_process_name: "node".to_string(),
            grandparent_process_path: node.to_string(),
            grandparent_command: vec![node.to_string(), script.to_string()],
            grandparent_script_path: script.to_string(),
            ..input("curl", parent, Some("example.com:443"))
        };
        let hook = "/home/me/.claude/hooks/run.js";
        let codex = "/home/me/.codex/bin/codex";
        let image = "/usr/local/bin/codex";
        for (parent, script, on_host, agent) in [
            (codex, hook, None, Some("codex")),
            (image, hook, Some("codex"), Some("codex")),
            (image, hook, None, Some("claude_code")),
            ("/bin/bash", hook, None, Some("claude_code")),
            (codex, "/usr/local/bin/pi", Some("pi"), Some("codex")),
            ("/bin/bash", "/usr/local/bin/pi", Some("pi"), Some("pi")),
            ("/bin/bash", "/usr/local/bin/pi", None, None),
        ] {
            let on_host = Vec::from_iter(on_host);
            let named = agent_on(below(parent, script), &on_host);
            assert_eq!(named.as_deref(), agent, "{parent} {script} {on_host:?}");
        }
        let below_codex = SubprocessInput {
            grandparent_process_path: image.to_string(),
            ..input("curl", "/usr/local/bin/pi", None)
        };
        let named = agent_on(below_codex, &["codex", "pi"]);
        assert_eq!(named.as_deref(), Some("pi"));
    }

    /// The process name of a Node 24 on Linux is its main thread's.
    #[test]
    fn a_runtime_that_names_its_main_thread_is_still_the_program() {
        let node = |name: &str, argv0: &str| {
            let mut i = input(
                "node",
                "/home/me/.claude/local/claude",
                Some("example.com:443"),
            );
            i.process_name = name.to_string();
            i.process_path = "/usr/local/bin/node".to_string();
            i.command = vec![argv0.to_string(), "scripts/check.cjs".to_string()];
            i
        };
        let programs = |i: SubprocessInput| -> Vec<(String, String)> {
            build_subprocess_observations(&[i])
                .into_iter()
                .map(|o| (o.agent_type, o.process_name))
                .collect()
        };
        let filed = vec![("claude_code".to_string(), "node".to_string())];
        assert_eq!(programs(node("node", "node")), filed);
        assert_eq!(programs(node("MainThread", "node")), filed);
        assert_eq!(programs(node("MainThread", "/usr/local/bin/node")), filed);
        // A title is in argv too: the program is what it calls itself.
        assert!(programs(node("some-server", "some-server")).is_empty());
        // The name a program was started under stands where the file has another.
        let mut shell = node("sh", "sh");
        shell.process_path = "/usr/bin/dash".to_string();
        assert_eq!(shell.program_basenames(), ["sh"]);
        // A file event has no argv.
        let mut written = node("MainThread", "/usr/local/bin/node");
        written.source = "fim".to_string();
        assert_eq!(written.program_basenames(), ["mainthread"]);
        // A script started by its interpreter line keeps the class of its own
        // name, whatever the interpreter's file is called.
        for (name, interpreter) in [("pip", "/usr/bin/python3.12"), ("brew", "/bin/bash")] {
            let mut script = node(name, interpreter);
            script.process_path = interpreter.to_string();
            let kept = vec![("claude_code".to_string(), name.to_string())];
            assert_eq!(programs(script), kept);
        }
    }

    #[test]
    fn attribute_known_agents() {
        let agent = |identity: &str| agent_type_for_identity(identity);
        assert_eq!(
            agent("/users/me/.cursor/extensions/foo node"),
            Some("cursor".to_string())
        );
        assert_eq!(
            agent("/users/me/.claude/projects node claude-code"),
            Some("claude_code".to_string())
        );
        assert_eq!(
            agent("/applications/claude.app/contents/macos/claude"),
            Some("claude_desktop".to_string())
        );
        // Claude Code hosted as the Cursor/VSCode extension: the extension id
        // contains `anthropic.claude` but MUST attribute to claude_code, not
        // claude_desktop (regression: gh calls from a plugin-hosted session).
        assert_eq!(
            agent(
                "/opt/homebrew/bin/gh zsh /bin/zsh /users/me/.cursor/extensions/anthropic.claude-code-2.1.251-darwin-arm64/resources/native-binary/claude"
            ),
            Some("claude_code".to_string())
        );
        // A genuine Claude Desktop marker still lands on claude_desktop.
        assert_eq!(
            agent("/library/application support/com.anthropic.claude/vm/agent"),
            Some("claude_desktop".to_string())
        );
        assert_eq!(
            agent("/home/me/.openclaw/plugins/edamame"),
            Some("openclaw".to_string())
        );
        assert_eq!(
            agent("/applications/codex.app/contents/macos/codex"),
            Some("codex".to_string())
        );
        assert_eq!(
            agent(
                "/applications/codex.app/contents/frameworks/codex (service).app/contents/macos/codex (service)"
            ),
            Some("codex".to_string())
        );
        assert_eq!(
            agent("/users/me/.local/bin/codex-cli"),
            Some("codex".to_string())
        );
        assert_eq!(
            agent("/users/me/.codex/sessions/rollout.jsonl"),
            Some("codex".to_string())
        );
        assert_eq!(agent("/usr/bin/ssh /bin/bash"), None);
    }

    /// Cline, Paseo and Pi by their package, their application or their
    /// store, wherever they are installed.
    #[test]
    fn attribute_cline_paseo_and_pi() {
        for (identity, agent) in [
            ("/usr/lib/node_modules/cline/bin/.cline", "cline"),
            ("/usr/lib/node_modules/@cline/cli-linux-x64/bin/cline", "cline"),
            ("c:\\users\\me\\appdata\\roaming\\npm\\node_modules\\cline\\bin\\cline.exe", "cline"),
            // The desktop application, whose programs have names of their own.
            ("/usr/bin/cline-cli /usr/bin/cline-app", "cline"),
            ("/bin/zsh /applications/cline.app/contents/macos/cline-cli", "cline"),
            ("c:\\users\\me\\appdata\\local\\cline\\cline-cli.exe", "cline"),
            // The extension under an editor whose own directory holds it.
            (
                "node /users/me/.cursor/extensions/saoudrizwan.claude-dev-4.1.30/dist/x.js",
                "cline",
            ),
            (
                "/bin/zsh /applications/paseo.app/contents/macos/paseo",
                "paseo",
            ),
            (
                "node /usr/lib/node_modules/@getpaseo/server/dist/scripts/supervisor.js",
                "paseo",
            ),
            (
                "node /usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/cli.js",
                "pi",
            ),
            (
                "node c:\\users\\me\\node_modules\\@mariozechner\\pi-coding-agent\\dist\\cli.js",
                "pi",
            ),
            ("/home/me/.pi/agent/bin/rg", "pi"),
            // An agent that Paseo runs is that agent.
            (
                "/home/me/.local/bin/claude claude-code /applications/paseo.app/contents/macos/paseo",
                "claude_code",
            ),
        ] {
            assert_eq!(
                agent_type_for_identity(identity).as_deref(),
                Some(agent),
                "{identity}"
            );
        }
    }

    /// `pi` is two letters: no name that merely holds them is Pi's.
    #[test]
    fn names_that_hold_pi_or_cline_are_not_the_agents() {
        for identity in [
            "/usr/bin/pip install requests",
            "/home/me/.local/bin/pipx /home/me/.local/pipx/venvs/black/bin/python",
            "/home/pi/bin/backup.sh",
            "/home/pi/raspberry-pi/tools/flash /bin/bash",
            "/opt/api/server /opt/api/bin/run",
            "/home/me/projects/pi/build.sh /home/me/projects/pi",
            "/home/me/.pip/pip.conf",
            "/home/me/.pip/agent/run",
            "/usr/bin/pi",
            "curl title:pi image:pi script:bin/pi",
            "/home/me/src/decline/run.sh",
            "/home/me/src/incline-tools/bin/tool",
            "/home/me/bin/cline-cli",
            "/applications/not cline.app/contents/macos/cline-app",
            "c:\\users\\me\\appdata\\local\\cline notes\\cline-app.exe",
            "c:\\tools\\pi.exe",
        ] {
            assert_eq!(agent_type_for_identity(identity), None, "{identity}");
        }
    }

    /// One command started by a program: `argv` as the host shows it, which
    /// for a program that named itself is only that name.
    fn started_by(name: &str, path: &str, argv: &[&str]) -> SubprocessInput {
        SubprocessInput {
            parent_process_name: name.to_string(),
            parent_process_path: path.to_string(),
            parent_command: argv.iter().map(|a| a.to_string()).collect(),
            ..input("curl", "", Some("example.com:443"))
        }
    }

    fn agent_on(input: SubprocessInput, agents_on_host: &[&str]) -> Option<String> {
        let agents_on_host = agents_on_host.iter().map(|a| a.to_string()).collect();
        build_subprocess_observations_on_host(&[input], &agents_on_host)
            .into_iter()
            .next()
            .map(|observation| observation.agent_type)
    }

    /// Pi and Paseo replace their command line with a title, and the
    /// standalone Pi is a file named `pi`: no path of theirs is left to find.
    #[test]
    fn a_titled_or_bare_named_agent_is_recognized_where_its_store_is() {
        let node = "/usr/local/bin/node";
        for (input, agent) in [
            // macOS keeps the image's name, Linux shows the title there too.
            (started_by("node", node, &["pi"]), "pi"),
            (started_by("pi", node, &["pi", "", ""]), "pi"),
            (started_by("pi", node, &[]), "pi"),
            (started_by("pi-rpc", node, &["pi-rpc"]), "pi"),
            // The same program, its command line read before it named itself.
            (
                started_by("node", node, &["node", "/usr/local/bin/pi", "-p", "x"]),
                "pi",
            ),
            (
                started_by("pi", node, &["node", "/srv/node_modules/.bin/pi"]),
                "pi",
            ),
            (started_by("pi", "/home/me/tools/pi/pi", &["pi"]), "pi"),
            (
                started_by("pi.exe", "C:\\tools\\pi\\pi.exe", &["pi.exe", "-p", "x"]),
                "pi",
            ),
            (
                started_by("codex", "/opt/homebrew/bin/codex", &["codex", "exec", "x"]),
                "codex",
            ),
            (started_by("Paseo Daemon", node, &["Paseo Daemon"]), "paseo"),
            (started_by("node", node, &["Paseo", "Supervisor"]), "paseo"),
        ] {
            assert_eq!(
                agent_on(input.clone(), &[agent]).as_deref(),
                Some(agent),
                "{input:?}"
            );
            assert_eq!(agent_on(input.clone(), &[]), None, "no store: {input:?}");
            let other = if agent == "pi" { "paseo" } else { "pi" };
            assert_eq!(agent_on(input.clone(), &[other]), None, "{input:?}");
        }
    }

    /// The store of Pi on the host makes no other program Pi's.
    #[test]
    fn other_names_stay_unattributed_where_pi_is_installed() {
        let node = "/usr/local/bin/node";
        for input in [
            started_by("pip", "/usr/bin/pip", &["pip"]),
            started_by("api", "/opt/api/api", &["api"]),
            started_by("node", node, &["node", "pi"]),
            started_by("node", node, &["node", "/home/me/src/pi/server.js"]),
            started_by("node", node, &["node", "/home/me/src/pi"]),
            started_by("node", node, &["node", "/usr/local/bin/pip"]),
            started_by("node", node, &["node", "--eval", "/usr/local/bin/pi"]),
            started_by("python3", "/usr/bin/python3", &["python3", "/usr/bin/pi"]),
            // Only a runtime's program names itself this way.
            started_by("pi", "/usr/bin/python3", &["pi"]),
            started_by("bash", "/bin/bash", &["pi"]),
            started_by("raspberry-pi", node, &["raspberry-pi"]),
            started_by("codex-reader", "/opt/books/codex-reader", &["codex-reader"]),
            started_by("node", node, &["node", "/home/me/src/openai/codex/run.js"]),
            // A command line cannot name an agent by writing a mark.
            SubprocessInput {
                command: ["curl", "title:pi", "image:pi", "script:bin/pi"]
                    .map(String::from)
                    .to_vec(),
                ..started_by("bash", "/bin/bash", &["bash"])
            },
        ] {
            assert_eq!(
                agent_on(input.clone(), &["pi", "paseo", "codex"]),
                None,
                "{input:?}"
            );
        }
    }

    /// The agent that did the work, not the one that started it.
    #[test]
    fn what_paseo_starts_is_that_agents() {
        let node = "/usr/local/bin/node";
        let under_paseo = |input: SubprocessInput| SubprocessInput {
            grandparent_process_name: "Paseo Daemon".to_string(),
            grandparent_process_path: node.to_string(),
            grandparent_command: vec!["Paseo Daemon".to_string()],
            ..input
        };
        let all = ["claude_code", "paseo", "pi"];
        assert_eq!(
            agent_on(under_paseo(started_by("pi", node, &["pi"])), &all).as_deref(),
            Some("pi")
        );
        assert_eq!(
            agent_on(
                under_paseo(started_by(
                    "claude",
                    "/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude",
                    &["claude"]
                )),
                &all
            )
            .as_deref(),
            Some("claude_code")
        );
        // Codex 0.179 as npm installs it: its command line names no store.
        for path in [
            "/usr/lib/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
            "C:\\npm\\node_modules\\@openai\\codex-win32-x64\\vendor\\x86_64-pc-windows-msvc\\bin\\codex.exe",
        ] {
            let codex = started_by("codex", path, &[path, "app-server", "-c"]);
            assert_eq!(
                agent_on(under_paseo(codex.clone()), &all).as_deref(),
                Some("codex"),
                "{path}"
            );
            assert_eq!(agent_on(codex, &[]).as_deref(), Some("codex"), "{path}");
        }
        // A shell of Paseo's own terminal.
        assert_eq!(
            agent_on(
                under_paseo(started_by("bash", "/bin/bash", &["bash"])),
                &all
            )
            .as_deref(),
            Some("paseo")
        );
    }

    /// A shell stands between the agent and the command: the script the
    /// grandparent runs names the agent as the parent's does.
    #[test]
    fn the_script_of_the_grandparent_names_the_agent() {
        let node = "C:\\Program Files\\nodejs\\node.exe";
        let script = "C:\\npm\\node_modules\\@earendil-works\\pi-coding-agent\\dist\\cli.js";
        let input = SubprocessInput {
            grandparent_process_name: "node.exe".to_string(),
            grandparent_process_path: node.to_string(),
            grandparent_command: vec![node.to_string(), script.to_string()],
            grandparent_script_path: script.to_string(),
            ..started_by(
                "bash.exe",
                "C:\\Program Files\\Git\\bin\\bash.exe",
                &["bash.exe", "-c"],
            )
        };
        assert_eq!(agent_on(input, &[]).as_deref(), Some("pi"));

        // A command typed in a terminal of Paseo 0.22.3, on Linux and Windows.
        for script in [
            "/home/me/.paseo/terminal-worker/0.22.3-a3e719d2cb2e/terminal-worker.mjs",
            "C:\\Users\\me\\.paseo\\terminal-worker\\0.22.3-a3e719d2cb2e\\terminal-worker.mjs",
        ] {
            let input = SubprocessInput {
                grandparent_process_name: "node".to_string(),
                grandparent_process_path: "/usr/local/bin/node".to_string(),
                grandparent_script_path: script.to_string(),
                ..started_by("sh", "/usr/bin/dash", &["/bin/sh"])
            };
            assert_eq!(agent_on(input, &[]).as_deref(), Some("paseo"), "{script}");
        }
    }

    #[test]
    fn dest_host_strips_port() {
        let i = input("ssh", "/home/me/.cursor/x", Some("example.com:22"));
        assert_eq!(i.dest_host(), "example.com");
        let i6 = input("ssh", "/home/me/.cursor/x", Some("[2001:db8::1]:22"));
        assert_eq!(i6.dest_host(), "2001:db8::1");
        let none = input("ssh", "/home/me/.cursor/x", None);
        assert_eq!(none.dest_host(), "local");
    }

    #[test]
    fn build_keeps_attributed_critical_only_and_dedups() {
        let inputs = vec![
            // Attributed + critical (ssh from cursor) -- kept, x2 dedup.
            input("ssh", "/home/me/.cursor/x", Some("example.com:22")),
            input("ssh", "/home/me/.cursor/x", Some("example.com:22")),
            // Attributed + elevated (curl from claude_code) -- kept.
            input(
                "curl",
                "/home/me/.claude/projects/p",
                Some("api.example.com:443"),
            ),
            // Critical but NOT attributable -- dropped.
            input("scp", "/usr/bin/sshd", Some("h:22")),
            // Attributable but NOT critical (ls) -- dropped.
            input("ls", "/home/me/.cursor/x", None),
        ];
        let usage = build_agent_subprocess_usage(&inputs, 7200);
        assert_eq!(usage.total_observations, 2);
        assert_eq!(usage.critical_observations, 1); // only ssh
        assert_eq!(usage.findings.len(), 2);
        assert_eq!(usage.agents_with_usage, 2);
        // The caller-supplied capture window is carried through verbatim.
        assert_eq!(usage.window_seconds, 7200);

        // ssh observation deduped to count 2, sorted first (Critical).
        let ssh = &usage.observations[0];
        assert_eq!(ssh.process_name, "ssh");
        assert_eq!(ssh.agent_type, "cursor");
        assert_eq!(ssh.count, 2);
        assert_eq!(ssh.criticality, SubprocessCriticality::Critical);
        assert!(ssh.owasp_refs.contains("OWASP-ASI05"));

        // findings are non-alertable (capped at Medium).
        assert!(usage.findings.iter().all(|f| !f.severity.is_alertable()));
        // owasp_refs propagated into finding evidence for the crosswalk.
        assert!(usage
            .findings
            .iter()
            .all(|f| f.evidence.contains_key("owasp_refs")));
    }

    #[test]
    fn fim_command_is_display_only_never_attribution() {
        // FIM-sourced inputs carry the touched file path in `command`. A
        // random (non-agent) process writing into an agent's config dir must
        // NOT be attributed to that agent off the file path alone.
        let mut unattributed = input("ssh", "/usr/bin/sshd", None);
        unattributed.source = "fim".to_string();
        unattributed.session_uid = None;
        unattributed.command = vec![
            "modify".to_string(),
            "/home/me/.cursor/mcp.json".to_string(),
        ];
        let usage = build_agent_subprocess_usage(&[unattributed], 0);
        assert_eq!(usage.total_observations, 0);

        // The same FIM input WITH real agent lineage is kept, sourced "fim",
        // destination-less ("local" host bucket).
        let mut attributed = input("ssh", "/home/me/.cursor/x", None);
        attributed.source = "fim".to_string();
        attributed.session_uid = None;
        attributed.command = vec!["create".to_string(), "/tmp/staging".to_string()];
        let usage = build_agent_subprocess_usage(&[attributed], 0);
        assert_eq!(usage.total_observations, 1);
        assert_eq!(usage.observations[0].source, "fim");
        assert_eq!(usage.observations[0].agent_type, "cursor");
        assert!(usage.observations[0].destination.is_none());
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
    fn observation_command_is_redacted_in_argv_form() {
        let token = fake_token("ghp_", 36);
        let bearer = fake_token("", 40);
        let mut curl = input("curl", "/home/me/.cursor/x", Some("api.example.com:443"));
        curl.command = vec![
            "curl".to_string(),
            "-H".to_string(),
            format!("Authorization: Bearer {bearer}"),
            format!("https://api.example.com/repos?access_token={token}"),
        ];
        let mut git = input("git", "/home/me/.cursor/x", Some("github.com:443"));
        git.command = vec![
            "git".to_string(),
            "push".to_string(),
            format!("https://x-access-token:{token}@github.com/o/r.git"),
        ];
        let usage = build_agent_subprocess_usage(&[curl, git], 0);
        assert_eq!(usage.total_observations, 2);
        for observation in &usage.observations {
            assert!(!observation.command.contains(&token), "token kept");
            assert!(!observation.command.contains(&bearer), "bearer kept");
            assert!(observation.command.contains(crate::redaction::REDACTED));
        }
        // The finding evidence carries the same, redacted, command.
        for finding in &usage.findings {
            let command = finding.evidence.get("command").expect("command evidence");
            assert!(!command.contains(&token) && !command.contains(&bearer));
        }
    }

    #[test]
    fn stored_one_string_command_is_redacted_once_and_idempotently() {
        let token = fake_token("ghp_", 36);
        let mut observation =
            build_agent_subprocess_usage(&[input("ssh", "/home/me/.cursor/x", Some("h:22"))], 0)
                .observations
                .remove(0);
        // What an older build stored: the raw joined command.
        observation.command =
            format!("gh api -H 'Authorization: token {token}' /user GH_TOKEN={token}");
        let mut history = vec![observation];
        assert_eq!(redact_observation_commands(&mut history), 1);
        assert!(!history[0].command.contains(&token));
        // A second pass changes nothing.
        let once = history[0].command.clone();
        assert_eq!(redact_observation_commands(&mut history), 0);
        assert_eq!(history[0].command, once);
    }

    #[test]
    fn empty_inputs_yield_empty_usage() {
        let usage = build_agent_subprocess_usage(&[], 0);
        assert_eq!(usage.total_observations, 0);
        assert_eq!(usage.critical_observations, 0);
        assert_eq!(usage.agents_with_usage, 0);
        assert!(usage.findings.is_empty());
    }

    #[test]
    fn build_bounds_observations_at_cap() {
        // Distinct destination hosts are the only attacker-influenceable
        // dimension of the dedup key, so a flood of distinct ssh destinations
        // must not grow the observation set without limit. Feed
        // cap + 50 distinct destinations, then one
        // duplicate of the FIRST (already-inserted) destination to prove that
        // existing keys keep accumulating even after the cap is reached.
        let cap = max_subprocess_observations();
        let mut inputs: Vec<SubprocessInput> = (0..(cap + 50))
            .map(|i| {
                input(
                    "ssh",
                    "/home/me/.cursor/x",
                    Some(&format!("host-{i}.example.com:22")),
                )
            })
            .collect();
        // Duplicate of the first destination (host-0) -- its key is already in
        // the map, so it must NOT be dropped by the cap; its count increments.
        inputs.push(input(
            "ssh",
            "/home/me/.cursor/x",
            Some("host-0.example.com:22"),
        ));

        let usage = build_agent_subprocess_usage(&inputs, 7200);
        assert_eq!(
            usage.total_observations, cap as u32,
            "observation set must saturate at subprocess_max_observations"
        );
        assert_eq!(
            usage.observations.len(),
            cap,
            "observations vec must be bounded at subprocess_max_observations"
        );
        // host-0 was seen twice; it sorts first (count desc) and proves
        // existing keys keep accumulating past the cap.
        assert_eq!(
            usage.observations[0].count, 2,
            "an already-tracked key keeps accumulating after the cap is hit"
        );
        assert_eq!(
            usage.observations[0].destination.as_deref(),
            Some("host-0.example.com:22")
        );
    }

    fn input_at(
        process: &str,
        parent_path: &str,
        dest: Option<&str>,
        observed_at: chrono::DateTime<chrono::Utc>,
    ) -> SubprocessInput {
        let mut i = input(process, parent_path, dest);
        i.observed_at = observed_at;
        i
    }

    #[test]
    fn merge_history_dedups_and_tracks_first_last_seen() {
        let now = chrono::Utc::now();
        let t_old = now - chrono::Duration::hours(6);
        let t_new = now - chrono::Duration::minutes(5);

        // History: one ssh sighting 6h ago.
        let mut history = build_subprocess_observations(&[input_at(
            "ssh",
            "/home/me/.cursor/x",
            Some("example.com:22"),
            t_old,
        )]);
        assert_eq!(history.len(), 1);

        // Fresh: same key, seen 5 min ago.
        let fresh = build_subprocess_observations(&[input_at(
            "ssh",
            "/home/me/.cursor/x",
            Some("example.com:22"),
            t_new,
        )]);

        // 30-day retention, no window filter.
        let usage =
            merge_and_window_subprocess_history(&mut history, &fresh, now, 30 * 24 * 3600, 0);
        // Same dedup key -> still ONE observation, not two.
        assert_eq!(history.len(), 1);
        assert_eq!(usage.total_observations, 1);
        let o = &usage.observations[0];
        assert_eq!(
            o.first_seen, t_old,
            "first_seen keeps the earliest sighting"
        );
        assert_eq!(
            o.last_seen, t_new,
            "last_seen advances to the freshest sighting"
        );
    }

    #[test]
    fn merge_history_windows_out_stale_entries() {
        let now = chrono::Utc::now();
        let t_2d = now - chrono::Duration::days(2);
        let t_now = now - chrono::Duration::minutes(1);

        // History has an ssh from 2 days ago and a curl from 1 min ago.
        let mut history = build_subprocess_observations(&[
            input_at(
                "ssh",
                "/home/me/.cursor/x",
                Some("old.example.com:22"),
                t_2d,
            ),
            input_at(
                "curl",
                "/home/me/.claude/projects/p",
                Some("api.example.com:443"),
                t_now,
            ),
        ]);
        assert_eq!(history.len(), 2);

        // 24h window: the 2-day-old ssh drops out of the projection but stays
        // in the retained history (retention is 30d).
        let usage =
            merge_and_window_subprocess_history(&mut history, &[], now, 30 * 24 * 3600, 24 * 3600);
        assert_eq!(history.len(), 2, "retention keeps both entries on disk");
        assert_eq!(
            usage.total_observations, 1,
            "24h window projects only the recent curl"
        );
        assert_eq!(usage.observations[0].process_name, "curl");

        // 7d window: both entries are within the window.
        let usage7 = merge_and_window_subprocess_history(
            &mut history,
            &[],
            now,
            30 * 24 * 3600,
            7 * 24 * 3600,
        );
        assert_eq!(usage7.total_observations, 2);
    }

    #[test]
    fn merge_history_prunes_beyond_retention() {
        let now = chrono::Utc::now();
        let t_40d = now - chrono::Duration::days(40);

        let mut history = build_subprocess_observations(&[input_at(
            "ssh",
            "/home/me/.cursor/x",
            Some("ancient.example.com:22"),
            t_40d,
        )]);
        assert_eq!(history.len(), 1);

        // 30-day retention prunes the 40-day-old entry entirely.
        let usage = merge_and_window_subprocess_history(&mut history, &[], now, 30 * 24 * 3600, 0);
        assert!(history.is_empty(), "entry older than retention is pruned");
        assert_eq!(usage.total_observations, 0);
    }

    #[test]
    fn merge_history_count_is_peak_not_sum() {
        let now = chrono::Utc::now();
        let t = now - chrono::Duration::minutes(10);

        // Fresh window A: ssh seen 3x.
        let fresh_a = build_subprocess_observations(&[
            input_at("ssh", "/home/me/.cursor/x", Some("example.com:22"), t),
            input_at("ssh", "/home/me/.cursor/x", Some("example.com:22"), t),
            input_at("ssh", "/home/me/.cursor/x", Some("example.com:22"), t),
        ]);
        assert_eq!(fresh_a[0].count, 3);

        let mut history: Vec<AgentSubprocessObservation> = Vec::new();
        merge_and_window_subprocess_history(&mut history, &fresh_a, now, 30 * 24 * 3600, 0);
        assert_eq!(history[0].count, 3);

        // Fresh window B (later read): same session re-counted at 2x. The peak
        // stays 3 -- counts do NOT accumulate into 5 across reads.
        let fresh_b = build_subprocess_observations(&[
            input_at("ssh", "/home/me/.cursor/x", Some("example.com:22"), now),
            input_at("ssh", "/home/me/.cursor/x", Some("example.com:22"), now),
        ]);
        merge_and_window_subprocess_history(&mut history, &fresh_b, now, 30 * 24 * 3600, 0);
        assert_eq!(
            history[0].count, 3,
            "count is the peak single-window occurrence, never a running sum"
        );

        // A higher peak DOES raise the stored count.
        let fresh_c = build_subprocess_observations(
            &(0..5)
                .map(|_| input_at("ssh", "/home/me/.cursor/x", Some("example.com:22"), now))
                .collect::<Vec<_>>(),
        );
        merge_and_window_subprocess_history(&mut history, &fresh_c, now, 30 * 24 * 3600, 0);
        assert_eq!(
            history[0].count, 5,
            "a higher single-window peak raises the count"
        );
    }
}
