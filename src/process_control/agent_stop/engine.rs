//! Which processes a stop request acts on, and the stop itself, over a
//! [`Host`]: the running system, or a table a test wrote.

use super::browsers::Browsers;
use super::editors::Editors;
use super::identity::{installs_the_system, is_known_beyond_its_name};
#[cfg(any(test, target_os = "windows"))]
use super::services::{Found, Round, ServiceManager, Services};
use super::{
    agent_stop_call_budget, AgentProcessOutcome, AgentStopAction, AgentStopReport,
    AgentStopRequest, ProcessRef, AGENT_STOP_MAX_GRACE_MS, FORCE_CONFIRM, OUTCOME_FAILED,
    OUTCOME_FORCED, OUTCOME_GONE, OUTCOME_REFUSED, OUTCOME_RUNNING, OUTCOME_STOPPED,
    ROLE_DESCENDANT, ROLE_HOST, ROLE_SEPARABLE,
};
use crate::agent_visibility_params::{AgentStopEntryJSON, AgentStopPlanJSON};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::published_agents::known_only_from_published_files;
use crate::published_agents::stop_entry_is_evidenced;
use crate::vuln_detector_params;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// The detail of a report whose process table could not be read.
pub(super) const TABLE_UNREADABLE: &str = "the process table could not be read";

/// The most agents one request is resolved for.
pub(super) const MAX_AGENTS: usize = 64;
/// The most processes one request acts on.
const MAX_TARGETS: usize = 1024;
/// How often a process that was signalled is looked for.
const POLL: Duration = Duration::from_millis(50);
/// How long the asking of windows to close may take, out of the grace.
#[cfg(any(test, target_os = "windows"))]
const ASKING: Duration = Duration::from_secs(2);
/// The detail of a process the system did not let this one signal.
const NOT_PERMITTED: &str = "not permitted to signal this process";
/// The longest walk from a process up to the instance it belongs to.
const MAX_LINEAGE: usize = 64;

/// The directories this product installs into, lower case with `/`: every
/// program below one is ours, whatever its name.
const OWN_INSTALL_DIRECTORIES: &[&str] = &[
    "/applications/edamame security.app/",
    "/library/application support/edamame/",
    "/usr/lib/edamame-security/",
    "/opt/edamame/",
    "/program files/edamame/",
    "/windowsapps/edamametechnologies.edamamesecurity_",
];

/// Tool names (lower case, no `.exe`) no stop plan may claim, whatever is
/// published: remote and login sessions, the programs a user works in
/// (shells, terminal multiplexers), the kernel's own task. A plan is data
/// that changes without a release; what an agent's program can never be is
/// decided here. A shell an agent started is still stopped with the agent,
/// as its descendant: this list is about what a plan may call the agent.
const NEVER_AN_AGENT: &[&str] = &[
    // Remote and login sessions, and what changes the account.
    "sshd",
    "sshd-session",
    "login",
    "sudo",
    "su",
    // Terminal multiplexers: they hold the user's sessions.
    "tmux",
    "screen",
    // Shells and command interpreters.
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "conhost",
    // macOS.
    "kernel_task",
];

/// The shortest text of a place (`path_needles`, `path_excludes`) and of a
/// script's place (`script_needles`) that can name one product only. A
/// shorter one, or one without a `/`, is in unrelated paths.
pub(super) const SHORTEST_PATH_NEEDLE: usize = 6;
const SHORTEST_SCRIPT_NEEDLE: usize = 8;

/// Whether a plan may name a program `name`: never a program of ours, a
/// system or session process, a shell or a session of the user, and never
/// a text too short or too wide to be one program's name.
pub(in crate::process_control) fn may_name(name: &str) -> bool {
    name.chars().count() >= 2
        && !name.contains(['/', '\\', ':', '*', '?'])
        && !name.ends_with(".exe")
        && !name.starts_with("edamame")
        && !NEVER_AN_AGENT.contains(&name)
        && !super::super::is_protected_basename(name)
        && !vuln_detector_params::is_desktop_session_root_role(name)
}

/// Whether `needle` is a place: written with `/`, without a wildcard, and
/// at least `shortest` long.
pub(super) fn is_a_place(needle: &str, shortest: usize) -> bool {
    needle.contains('/') && !needle.contains(['*', '?']) && needle.chars().count() >= shortest
}

/// Whether an entry can be used as published. One that cannot is left out
/// whole: an entry that lost a name or a piece of evidence would recognise
/// other programs than it was written for.
pub(super) fn entry_is_sound(entry: &AgentStopEntryJSON) -> bool {
    !entry.names.is_empty()
        && entry.names.iter().all(|name| may_name(name))
        && entry
            .path_needles
            .iter()
            .chain(&entry.path_excludes)
            .all(|needle| is_a_place(needle, SHORTEST_PATH_NEEDLE))
        && entry
            .script_needles
            .iter()
            .all(|needle| is_a_place(needle, SHORTEST_SCRIPT_NEEDLE))
        && entry.titles.iter().all(|title| {
            !title.trim().is_empty()
                && !title.contains(['/', '\\'])
                && !vuln_detector_params::is_script_runtime_basename(title)
        })
}

/// Who a process runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    /// A user account.
    User,
    /// The system account: root, or a Windows service account.
    Privileged,
    /// Not readable.
    Unknown,
}

/// One row of the process table, as read for every process.
#[derive(Debug, Clone)]
pub(super) struct Row {
    pub pid: u32,
    pub ppid: Option<u32>,
    /// The start in seconds, as the table gives it: what orders a parent and
    /// its child.
    pub started_secs: u64,
    /// The process name, lower case, without `.exe`.
    pub name: String,
    /// The image path; `None` when it could not be read.
    pub image: Option<String>,
}

/// What is read for the processes a request may act on only, bound to one
/// process: the start read before and after the rest is the same.
#[derive(Debug, Clone)]
pub(super) struct Detail {
    pub start_ms: u64,
    /// The file the process runs.
    pub image: Option<String>,
    /// The path it was started by, as far as it is known: on macOS and
    /// Windows a link is not the file it leads to.
    pub started_as: Option<String>,
    /// `None` when the command line could not be read.
    pub argv: Option<Vec<String>>,
    /// Where the script of the command line leads, when it is a link: a
    /// package's command is one, in a folder of commands.
    pub script_file: Option<String>,
    pub owner: Owner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signal {
    /// The request to quit.
    Quit,
    /// The stop a process cannot refuse.
    Force,
}

/// What became of one signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Sent {
    Delivered,
    /// The process ended, or its pid is another process's now: nothing sent.
    Gone,
    /// The system did not let this process signal that one.
    Denied,
    Failed(String),
}

/// The top process of a program that is to be stopped, bound by its start.
#[cfg(any(test, target_os = "windows"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Program {
    pub pid: u32,
    pub start_ms: u64,
    pub image: String,
}

/// The system the engine reads and signals.
pub(super) trait Host {
    fn self_pid(&self) -> u32;
    fn own_image(&self) -> Option<String>;
    /// Every running process; `None` when the table could not be read.
    fn table(&self) -> Option<Vec<Row>>;
    /// The details of those of `pids` that could be read and bound.
    fn details(&self, pids: &[u32]) -> HashMap<u32, Detail>;
    /// Whether any process holds `pid`.
    fn alive(&self, pid: u32) -> bool;
    /// Whether the process that started at `start_ms` still holds `pid`.
    fn running(&self, pid: u32, start_ms: u64) -> bool;
    /// Sends `signal` to the process that started at `start_ms` under
    /// `pid`, and to no other.
    fn signal(&self, pid: u32, start_ms: u64, signal: Signal) -> Sent;
    /// For those of `pids` that run: when each started, and whether one of
    /// `folders` (`~/...`) is under the home of the account it runs as,
    /// `None` when that is not known. Waits for no home.
    fn homes_hold(&self, pids: &[u32], folders: &[String]) -> HashMap<u32, (u64, Option<bool>)>;
    /// Why this platform has no request to quit that reaches any process;
    /// `None` when it has one.
    fn no_quit_request(&self) -> Option<&'static str>;
    /// On a platform without one: asks the programs that have a window to
    /// close it, as their user would, and gives those that were asked. Back
    /// by `until`, whatever became of the asking.
    #[cfg(any(test, target_os = "windows"))]
    fn ask_to_close(&self, programs: &[Program], until: Instant) -> HashSet<u32>;
    /// The service manager; `None` on a platform where no agent brings a
    /// service (outside the tests only Windows has any).
    #[cfg(any(test, target_os = "windows"))]
    fn services(&self) -> Option<&dyn ServiceManager>;
    fn sleep(&self, duration: Duration);
}

/// The plans a request is resolved against.
pub(super) struct Rules {
    /// The agents asked for that have a plan, in the order asked, each with
    /// the entries of this platform only.
    pub plans: Vec<(String, AgentStopPlanJSON)>,
    /// The agents asked for that have no plan, or none on this platform.
    pub without_plan: Vec<String>,
    /// The agents asked for whose plan holds an entry that cannot be used
    /// ([`entry_is_sound`]): the entry was left out.
    pub with_unsound_entry: Vec<String>,
    /// The agents this build knows from the published files only: no process
    /// of the system account is stopped for one, whatever knows it.
    pub published_only: HashSet<String>,
    /// Per agent, the evidence of its launch programs on this platform (the
    /// `needles` of its quarantine plan): what knows a program of the system
    /// account beside the evidence of the stop plan itself.
    pub places: HashMap<String, Vec<String>>,
    /// The editors the agents asked for can run inside of.
    pub editors: Editors,
    /// The services the agents asked for bring.
    #[cfg(any(test, target_os = "windows"))]
    pub services: Services,
    /// The browsers an agent can open for its user.
    pub browsers: Browsers,
    pub title_runtimes: Vec<String>,
    /// How far the start a caller gives for a root may lie from the start
    /// read now.
    pub start_tolerance_ms: u64,
}

impl Rules {
    /// Resolves `agents` with `plan_of`, keeping the entries of `platform`.
    /// The plan of an agent `published_only` answers for (this build has no
    /// code for it) counts with evidence only, and never for a process of
    /// the system account. The places are the caller's to add.
    pub(super) fn resolve(
        agents: &[String],
        plan_of: impl Fn(&str) -> Option<AgentStopPlanJSON>,
        published_only: impl Fn(&str) -> bool,
        platform: &str,
        title_runtimes: Vec<String>,
        start_tolerance_ms: u64,
    ) -> Self {
        let mut plans: Vec<(String, AgentStopPlanJSON)> = Vec::new();
        let mut without_plan = Vec::new();
        let mut with_unsound_entry = Vec::new();
        let mut of_published_files = HashSet::new();
        let mut seen = HashSet::new();
        for agent in agents.iter().take(MAX_AGENTS) {
            let agent = agent.trim().to_ascii_lowercase();
            if agent.is_empty() || !seen.insert(agent.clone()) {
                continue;
            }
            let here = |entries: &[AgentStopEntryJSON]| -> Vec<AgentStopEntryJSON> {
                entries
                    .iter()
                    .filter(|entry| entry.platforms.iter().any(|name| name == platform))
                    .cloned()
                    .collect()
            };
            match plan_of(&agent) {
                Some(plan) => {
                    let of_platform = (here(&plan.separable), here(&plan.host));
                    let guarded = published_only(&agent);
                    if guarded {
                        of_published_files.insert(agent.clone());
                    }
                    let sound = |entries: Vec<AgentStopEntryJSON>| -> Vec<AgentStopEntryJSON> {
                        entries
                            .into_iter()
                            .filter(entry_is_sound)
                            .filter(|entry| !guarded || stop_entry_is_evidenced(entry))
                            .collect()
                    };
                    let listed = of_platform.0.len() + of_platform.1.len();
                    let plan = AgentStopPlanJSON {
                        separable: sound(of_platform.0),
                        host: sound(of_platform.1),
                        include_privileged: plan.include_privileged && !guarded,
                        ..plan
                    };
                    if plan.separable.len() + plan.host.len() < listed {
                        with_unsound_entry.push(agent.clone());
                    }
                    if plan.separable.is_empty() && plan.host.is_empty() {
                        without_plan.push(agent);
                    } else {
                        plans.push((agent, plan));
                    }
                }
                None => without_plan.push(agent),
            }
        }
        Self {
            plans,
            without_plan,
            with_unsound_entry,
            published_only: of_published_files,
            places: HashMap::new(),
            editors: Editors::default(),
            #[cfg(any(test, target_os = "windows"))]
            services: Services::default(),
            browsers: Browsers::default(),
            title_runtimes,
            start_tolerance_ms,
        }
    }

    /// What a stop does with the process of `row` and `detail`, which the
    /// entries of the plan at `index` recognise, when it runs as the system
    /// account.
    fn of_system(&self, index: usize, role: Role, row: &Row, detail: &Detail) -> OfSystem {
        let (agent, plan) = &self.plans[index];
        if plan.include_privileged {
            return OfSystem::Stopped;
        }
        if self.published_only.contains(agent) {
            return OfSystem::Kept(OF_THE_SYSTEM_ACCOUNT);
        }
        let entries = match role {
            Role::Host => &plan.host,
            _ => &plan.separable,
        };
        let places = self.places.get(agent).map(Vec::as_slice);
        if is_known_beyond_its_name(entries, places.unwrap_or_default(), row, detail) {
            OfSystem::Stopped
        } else {
            OfSystem::Kept(KNOWN_BY_NAME_ONLY)
        }
    }

    /// The published plans of `agents`, on this platform.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    pub(super) fn published(agents: &[String]) -> Self {
        let platform = crate::agent_visibility_params::DesktopPlatform::current()
            .map(crate::agent_visibility_params::DesktopPlatform::as_str)
            .unwrap_or_default();
        Self::published_on(agents, platform)
    }

    /// The published plans of `agents`, on `platform`.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    pub(super) fn published_on(agents: &[String], platform: &str) -> Self {
        use crate::agent_visibility_params as params;
        let rules = Self::resolve(
            agents,
            params::agent_stop_plan,
            known_only_from_published_files,
            platform,
            params::agent_title_runtimes(),
            vuln_detector_params::session_binding_process_start_tolerance_ms(),
        );
        let places = rules
            .plans
            .iter()
            .filter_map(|(agent, _)| Some((agent, params::agent_quarantine_plan(agent)?)))
            .map(|(agent, plan)| {
                let needles = plan
                    .entries
                    .into_iter()
                    .filter(|entry| entry.platforms.iter().any(|name| name == platform))
                    .flat_map(|entry| entry.needles)
                    .filter(|needle| is_a_place(needle, SHORTEST_PATH_NEEDLE))
                    .collect();
                (agent.clone(), needles)
            })
            .collect();
        Self {
            places,
            editors: Editors::published(agents, platform),
            browsers: Browsers::of(params::agent_opened_browsers().as_ref(), platform),
            #[cfg(any(test, target_os = "windows"))]
            services: Services::published(
                rules.plans.iter().map(|(agent, _)| agent.as_str()),
                platform,
            ),
            ..rules
        }
    }
}

pub(super) fn normalize_path(path: &str) -> String {
    path.trim().to_ascii_lowercase().replace('\\', "/")
}

/// `2.1.251`, `2.1.251-beta.1`: a release number, not a tool name.
fn looks_like_version_token(token: &str) -> bool {
    token.starts_with(|c: char| c.is_ascii_digit())
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        && token
            .split('.')
            .nth(1)
            .is_some_and(|minor| minor.starts_with(|c: char| c.is_ascii_digit()))
}

/// The tool an image path names, lower case and without `.exe` (see
/// [`vuln_detector_params::without_exe`] for a program an update renamed): its file
/// name, or, for a release installed under its version number
/// (`<tool>/versions/2.1.251`), the nearest directory above it that is
/// neither a version nor a directory that only holds releases. The same
/// reading as the lineage's, so a plan names a tool as the findings do.
pub(super) fn image_tool_name(path: &str) -> Option<String> {
    let path = normalize_path(path);
    let mut segments = path.rsplit('/').filter(|segment| !segment.is_empty());
    let base = segments.next()?;
    let base = vuln_detector_params::without_exe(base);
    if base.is_empty() {
        return None;
    }
    if !looks_like_version_token(base) {
        return Some(base.to_string());
    }
    segments
        .find(|segment| {
            !looks_like_version_token(segment)
                && !vuln_detector_params::is_version_layout_directory(segment)
        })
        .map(str::to_string)
}

/// `tool-1.0.122`: the tool a file named after its release is.
fn tool_of_release(tool: &str) -> Option<&str> {
    tool.match_indices('-')
        .find(|(at, _)| looks_like_version_token(&tool[at + 1..]))
        .map(|(at, _)| &tool[..at])
}

/// Whether `entry` names `tool`, as itself or as the runtime it is a
/// release of (`python3.12` is `python`, `node-22` is `node`). An entry that
/// says where its program is also names the releases of it (`tool-1.0.122`).
fn names_tool(entry: &AgentStopEntryJSON, tool: &str) -> bool {
    let runtime = vuln_detector_params::versioned_runtime(tool);
    let release = tool_of_release(tool).filter(|_| !entry.path_needles.is_empty());
    entry
        .names
        .iter()
        .map(String::as_str)
        .any(|name| name == tool || Some(name) == runtime || Some(name) == release)
}

/// Whether `row` may be `entry`'s by its name: the processes whose details
/// are worth reading.
pub(super) fn name_hit(entry: &AgentStopEntryJSON, row: &Row) -> bool {
    match row.image.as_deref().and_then(image_tool_name) {
        Some(tool) => names_tool(entry, &tool),
        // No image to read the tool from: the process name is all there is.
        None => names_tool(entry, &row.name),
    }
}

/// Whether a process is an entry's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Yes,
    No,
    /// What it takes to tell could not be read: neither a match nor an
    /// absence.
    CannotTell(&'static str),
}

pub(super) const IMAGE_UNREADABLE: &str = "its image path could not be read";
pub(super) const ARGV_UNREADABLE: &str = "its command line could not be read";
pub(super) const PROCESS_UNREADABLE: &str = "the process could not be read";

/// The script a runtime started as `argv` runs: its first argument that is
/// not an option.
pub(super) fn script_argument(argv: &[String]) -> Option<&str> {
    argv.iter()
        .skip(1)
        .find(|argument| !argument.starts_with('-'))
        .map(String::as_str)
}

/// [`script_argument`], as a path is compared.
pub(super) fn script_of(argv: &[String]) -> Option<String> {
    script_argument(argv).map(normalize_path)
}

/// Whether the process of `row` and `detail` is `entry`'s.
pub(super) fn entry_verdict(
    entry: &AgentStopEntryJSON,
    row: &Row,
    detail: &Detail,
    title_runtimes: &[String],
) -> Verdict {
    let Some(image) = detail.image.as_deref().or(row.image.as_deref()) else {
        return if names_tool(entry, &row.name) {
            Verdict::CannotTell(IMAGE_UNREADABLE)
        } else {
            Verdict::No
        };
    };
    let Some(tool) = image_tool_name(image) else {
        return Verdict::No;
    };
    if !names_tool(entry, &tool) {
        return Verdict::No;
    }
    let path = normalize_path(image);
    if entry
        .path_excludes
        .iter()
        .any(|needle| path.contains(needle.as_str()))
    {
        return Verdict::No;
    }
    let stem = vuln_detector_params::script_runtime_stem(&tool);
    if !entry.lists_evidence() {
        // A runtime's name alone is every program that runs on it.
        return if vuln_detector_params::is_script_runtime_basename(stem) {
            Verdict::No
        } else {
            Verdict::Yes
        };
    }
    if entry
        .path_needles
        .iter()
        .any(|needle| path.contains(needle.as_str()))
    {
        return Verdict::Yes;
    }
    if entry.script_needles.is_empty() && entry.titles.is_empty() {
        return Verdict::No;
    }
    let titled = title_runtimes.iter().any(|runtime| runtime == stem);
    let Some(argv) = detail.argv.as_deref() else {
        // Where the command line was not read, the process name is the title
        // when it is not the image's (Linux shows a title there too).
        return if titled && row.name != tool && entry.titles.contains(&row.name) {
            Verdict::Yes
        } else {
            Verdict::CannotTell(ARGV_UNREADABLE)
        };
    };
    let script_file = detail.script_file.as_deref().map(normalize_path);
    if script_of(argv)
        .into_iter()
        .chain(script_file)
        .any(|script| {
            entry
                .script_needles
                .iter()
                .any(|needle| script.contains(needle.as_str()))
        })
    {
        return Verdict::Yes;
    }
    if titled {
        let title = argv.join(" ").trim().to_ascii_lowercase();
        if entry.titles.contains(&title) {
            return Verdict::Yes;
        }
    }
    Verdict::No
}

/// Whether `image` is a program of this product: by its name, by where it
/// is installed, or because it is this very program.
pub(in crate::process_control) fn is_own_program(image: &str, own_image: Option<&str>) -> bool {
    let path = normalize_path(image);
    let base = path.rsplit('/').next().unwrap_or(&path);
    base.starts_with("edamame")
        || OWN_INSTALL_DIRECTORIES
            .iter()
            .any(|directory| path.contains(directory))
        || own_image.is_some_and(|own| super::super::paths_match(own, image))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Separable,
    Host,
    Descendant,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Separable => ROLE_SEPARABLE,
            Role::Host => ROLE_HOST,
            Role::Descendant => ROLE_DESCENDANT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Progress {
    /// Running, nothing decided yet.
    Running,
    /// Never stopped: why.
    Refused(String),
    /// Ended, or its pid changed hands, before a signal reached it.
    Gone,
    /// Ended after the request to quit.
    Stopped,
    /// The forced stop was sent; not yet seen to have ended.
    Forcing,
    /// Ended after the forced stop.
    Forced,
    Failed(String),
}

#[derive(Debug, Clone)]
struct Target {
    agent: String,
    pid: u32,
    start_ms: u64,
    image: String,
    role: Role,
    /// Whether the process belongs to a host program: the program is asked
    /// at its top, and what lies below is not asked itself.
    of_host: bool,
    /// A host process with no other process of the same program above it:
    /// where the program is asked to quit.
    host_top: bool,
    /// Whether what it started as the system account is stopped with it.
    with_system: bool,
    /// The top process of its program: the highest one above it that is
    /// stopped too, or itself.
    root: u32,
    /// How many processes lie above it in the table.
    depth: usize,
    asked: bool,
    progress: Progress,
}

/// The process table, by pid, with each process's children.
pub(super) struct Table {
    pub rows: HashMap<u32, Row>,
    children: HashMap<u32, Vec<u32>>,
}

impl Table {
    fn new(rows: Vec<Row>) -> Self {
        let rows: HashMap<u32, Row> = rows.into_iter().map(|row| (row.pid, row)).collect();
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for row in rows.values() {
            if let Some(parent) = Self::parent_of(&rows, row) {
                children.entry(parent).or_default().push(row.pid);
            }
        }
        for list in children.values_mut() {
            list.sort_unstable();
        }
        Self { rows, children }
    }

    /// The parent of `row`: the process its parent pid names, when that
    /// process started no later than it. A pid handed out again after the
    /// real parent ended names a younger process, which is no parent.
    fn parent_of(rows: &HashMap<u32, Row>, row: &Row) -> Option<u32> {
        let parent = rows.get(&row.ppid.filter(|ppid| *ppid != 0 && *ppid != row.pid)?)?;
        (parent.started_secs <= row.started_secs).then_some(parent.pid)
    }

    fn parent(&self, pid: u32) -> Option<u32> {
        Self::parent_of(&self.rows, self.rows.get(&pid)?)
    }

    /// The pids above `pid`, nearest first. Every link the table names is
    /// followed, checked or not: what is above this process is protected
    /// generously.
    fn named_ancestors(&self, pid: u32) -> Vec<u32> {
        let mut above = Vec::new();
        let mut current = pid;
        while let Some(parent) = self
            .rows
            .get(&current)
            .and_then(|row| row.ppid)
            .filter(|ppid| *ppid != 0 && self.rows.contains_key(ppid))
        {
            if parent == pid || above.contains(&parent) || above.len() >= 4 * MAX_LINEAGE {
                break;
            }
            above.push(parent);
            current = parent;
        }
        above
    }

    /// The pids above `pid`, nearest first, through parent links that hold.
    pub(super) fn ancestors(&self, pid: u32) -> Vec<u32> {
        let mut above = Vec::new();
        let mut current = pid;
        while let Some(parent) = self.parent(current) {
            if parent == pid || above.contains(&parent) || above.len() >= 4 * MAX_LINEAGE {
                break;
            }
            above.push(parent);
            current = parent;
        }
        above
    }

    fn depth(&self, pid: u32) -> usize {
        let mut depth = 0;
        let mut current = pid;
        while let Some(parent) = self.parent(current) {
            depth += 1;
            if depth >= 4 * MAX_LINEAGE {
                break;
            }
            current = parent;
        }
        depth
    }

    /// The processes below `pid`, each after its parent.
    fn descendants(&self, pid: u32) -> Vec<u32> {
        let mut below = Vec::new();
        let mut seen = HashSet::from([pid]);
        let mut queue = vec![pid];
        while let Some(current) = queue.pop() {
            for child in self.children.get(&current).into_iter().flatten() {
                if seen.insert(*child) {
                    below.push(*child);
                    queue.push(*child);
                }
            }
        }
        below
    }
}

/// What a stop does with a process that runs as the system account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OfSystem {
    /// Stopped as a user's: the plans know it by more than its name, a
    /// process they know so started it, or the plan asks for it.
    Stopped,
    /// Never stopped: why.
    Kept(&'static str),
}

/// Why a process of the system account is kept: nothing says it is the
/// agent.
const OF_THE_SYSTEM_ACCOUNT: &str = "runs as the system account";
/// Why one that is named like the agent is.
pub(super) const KNOWN_BY_NAME_ONLY: &str =
    "runs as the system account, and only its name says it is this agent";
/// Why one that installs the system's software is.
pub(super) const INSTALLS_THE_SYSTEM: &str =
    "installs software of the system: it is left to finish";

/// What this process must never stop, whatever a plan says.
pub(super) struct Guard {
    self_pid: u32,
    above_self: HashSet<u32>,
    own_image: Option<String>,
}

impl Guard {
    #[cfg(test)]
    pub(super) fn of_test(self_pid: u32, own_image: Option<String>) -> Self {
        Self {
            self_pid,
            above_self: HashSet::new(),
            own_image,
        }
    }

    /// Why a program is never stopped, nor started, whoever runs it.
    pub(super) fn refusal_of_program(&self, image: &str) -> Option<String> {
        if is_own_program(image, self.own_image.as_deref()) {
            return Some("a program of EDAMAME".to_string());
        }
        let tool = image_tool_name(image)?;
        if super::super::is_protected_basename(&tool) {
            return Some(format!("{tool} is a protected process"));
        }
        vuln_detector_params::is_desktop_session_root_role(&tool)
            .then(|| format!("{tool} is a session process"))
    }

    /// Why the process is never stopped; `None` when it may be.
    pub(super) fn refusal(
        &self,
        pid: u32,
        image: Option<&str>,
        owner: Owner,
        of_system: OfSystem,
    ) -> Option<String> {
        if let Some(reason) = super::super::refusal_reason(pid, image) {
            return Some(reason);
        }
        if pid == self.self_pid {
            return Some("refusing to terminate the EDAMAME process itself".to_string());
        }
        if self.above_self.contains(&pid) {
            return Some("an ancestor of the EDAMAME process".to_string());
        }
        // Without its image, a process cannot be told from a program of ours
        // or from a session process.
        let Some(image) = image else {
            return Some(IMAGE_UNREADABLE.to_string());
        };
        if let Some(reason) = self.refusal_of_program(image) {
            return Some(reason);
        }
        match (owner, of_system) {
            (Owner::User, _) | (Owner::Privileged, OfSystem::Stopped) => None,
            (Owner::Privileged, OfSystem::Kept(reason)) => Some(reason.to_string()),
            (Owner::Unknown, _) => Some("its owner could not be read".to_string()),
        }
    }
}

/// What the plans say of the processes whose name they hold.
struct Claims {
    /// The process is this agent's (an index into the plans), in this role.
    held: HashMap<u32, (usize, Role)>,
    /// The process may be this agent's in this role: what could not be read.
    unknown: Vec<(usize, Role, u32, &'static str)>,
}

fn claims(rules: &Rules, host: &dyn Host, table: &Table, details: &HashMap<u32, Detail>) -> Claims {
    let mut held: HashMap<u32, (usize, Role)> = HashMap::new();
    let mut unknown: Vec<(usize, Role, u32, &'static str)> = Vec::new();
    let mut pids: Vec<u32> = table.rows.keys().copied().collect();
    pids.sort_unstable();
    for (index, (_, plan)) in rules.plans.iter().enumerate() {
        for (role, entries) in [(Role::Separable, &plan.separable), (Role::Host, &plan.host)] {
            for pid in &pids {
                let row = &table.rows[pid];
                if held.contains_key(pid) || !entries.iter().any(|entry| name_hit(entry, row)) {
                    continue;
                }
                let Some(detail) = details.get(pid) else {
                    // Named like the agent's and not read: gone, or not ours
                    // to read.
                    if host.alive(*pid) {
                        unknown.push((index, role, *pid, PROCESS_UNREADABLE));
                    }
                    continue;
                };
                let mut cannot_tell = None;
                let mut matched = false;
                for entry in entries.iter().filter(|entry| name_hit(entry, row)) {
                    match entry_verdict(entry, row, detail, &rules.title_runtimes) {
                        Verdict::Yes => {
                            matched = true;
                            break;
                        }
                        Verdict::CannotTell(reason) => cannot_tell = cannot_tell.or(Some(reason)),
                        Verdict::No => {}
                    }
                }
                if matched {
                    held.insert(*pid, (index, role));
                } else if let Some(reason) = cannot_tell {
                    unknown.push((index, role, *pid, reason));
                }
            }
        }
    }
    // A process one plan recognises is not another's doubt.
    unknown.retain(|(_, _, pid, _)| !held.contains_key(pid));
    let mut seen = HashSet::new();
    unknown.retain(|(_, _, pid, _)| seen.insert(*pid));
    Claims { held, unknown }
}

fn refused_row(
    agent: &str,
    pid: u32,
    start_ms: u64,
    image: &str,
    role: Role,
    reason: &str,
) -> Target {
    Target {
        agent: agent.to_string(),
        pid,
        start_ms,
        image: image.to_string(),
        role,
        of_host: role == Role::Host,
        host_top: false,
        with_system: false,
        root: pid,
        depth: 0,
        asked: false,
        progress: Progress::Refused(reason.to_string()),
    }
}

/// The instance a `root` belongs to: the processes to start from, or the
/// one row that says why nothing is stopped.
fn instance_of(
    root: &ProcessRef,
    rules: &Rules,
    host: &dyn Host,
    table: &Table,
    details: &HashMap<u32, Detail>,
    claims: &Claims,
) -> Result<Vec<(usize, Role, u32)>, Target> {
    let agent = rules
        .plans
        .first()
        .map(|(agent, _)| agent.as_str())
        .unwrap_or_default();
    let row = |reason: &str| {
        refused_row(
            agent,
            root.pid,
            root.start_ms,
            &root.image,
            Role::Separable,
            reason,
        )
    };
    let gone = || Target {
        progress: Progress::Gone,
        ..row("")
    };
    if !table.rows.contains_key(&root.pid) {
        return Err(gone());
    }
    let Some(detail) = details.get(&root.pid) else {
        return Err(if host.alive(root.pid) {
            row(PROCESS_UNREADABLE)
        } else {
            gone()
        });
    };
    if detail.start_ms.abs_diff(root.start_ms) > rules.start_tolerance_ms {
        return Err(row("the pid holds another process: its start differs"));
    }
    if root.image.trim().is_empty() {
        return Err(row(super::super::KILL_WITHOUT_IMAGE_PATH_REASON));
    }
    let Some(image) = detail.image.as_deref() else {
        return Err(row(IMAGE_UNREADABLE));
    };
    // Whoever names the root may have read the path it was started by.
    let named = |path: &str| super::super::paths_match(&root.image, path);
    if !named(image) && !detail.started_as.as_deref().is_some_and(named) {
        return Err(row("the pid runs another image"));
    }
    // The process itself, or the nearest process above it, that a plan
    // recognises.
    let mut current = root.pid;
    for _ in 0..MAX_LINEAGE {
        if let Some((index, role)) = claims.held.get(&current) {
            if *role == Role::Separable {
                return Ok(vec![(*index, Role::Separable, current)]);
            }
            // A host program, from its top process: what of it can be
            // stopped without closing it, and the program itself when nothing
            // can.
            let of_program = |pid: &u32| claims.held.get(pid) == Some(&(*index, Role::Host));
            let top = table
                .ancestors(current)
                .into_iter()
                .rfind(|pid| of_program(pid))
                .unwrap_or(current);
            let below: HashSet<u32> = table.descendants(top).into_iter().collect();
            let mut separable: Vec<(usize, Role, u32)> = claims
                .held
                .iter()
                .filter(|(pid, (agent, role))| {
                    agent == index && *role == Role::Separable && below.contains(pid)
                })
                .map(|(pid, _)| (*index, Role::Separable, *pid))
                .collect();
            separable.sort_unstable_by_key(|(_, _, pid)| *pid);
            if !separable.is_empty() {
                return Ok(separable);
            }
            let mut program: Vec<(usize, Role, u32)> = below
                .iter()
                .filter(|pid| of_program(pid))
                .map(|pid| (*index, Role::Host, *pid))
                .collect();
            program.push((*index, Role::Host, top));
            return Ok(program);
        }
        if let Some((_, _, _, reason)) =
            claims.unknown.iter().find(|(_, _, pid, _)| *pid == current)
        {
            return Err(row(reason));
        }
        match table.parent(current) {
            Some(parent) => current = parent,
            None => break,
        }
    }
    Err(row("not a process of the agents named"))
}

/// A process whose descendants are looked for: the agent it is stopped for,
/// whether it belongs to a host program, and whether what it started as the
/// system account is stopped with it.
struct Top {
    agent: String,
    of_host: bool,
    with_system: bool,
    pid: u32,
    /// See [`Target::root`].
    root: u32,
}

/// One request being carried out.
struct Run<'a> {
    rules: &'a Rules,
    host: &'a dyn Host,
    guard: Guard,
    grace: Duration,
    started: Instant,
    budget: Duration,
    notes: Vec<String>,
    /// Why the forced stop of a process (by pid) did not go through, kept
    /// until it is known whether the process ended all the same.
    unforced: HashMap<u32, String>,
    /// The programs whose window was asked to close, by their top process
    /// ([`Host::ask_to_close`]).
    closing: HashSet<u32>,
}

impl Run<'_> {
    fn too_many(&mut self) {
        let note = format!("more than {MAX_TARGETS} processes: the rest was left alone");
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// The targets below `tops`: every descendant that may be stopped, and
    /// one refused row for each that may not. Nothing below a refused
    /// process is touched.
    fn descend(
        &mut self,
        tops: &[Top],
        table: &Table,
        details: &mut HashMap<u32, Detail>,
        taken: &mut HashSet<u32>,
        room: usize,
    ) -> Vec<Target> {
        let mut wanted: Vec<u32> = tops
            .iter()
            .flat_map(|top| table.descendants(top.pid))
            .filter(|pid| !taken.contains(pid) && !details.contains_key(pid))
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        if !wanted.is_empty() {
            details.extend(self.host.details(&wanted));
        }
        let mut targets = Vec::new();
        for top in tops {
            let mut queue = vec![top.pid];
            while let Some(current) = queue.pop() {
                for child in table.children.get(&current).into_iter().flatten() {
                    if !taken.insert(*child) {
                        continue;
                    }
                    if targets.len() >= room {
                        self.too_many();
                        return targets;
                    }
                    let target = |start_ms: u64, image: &str, progress: Progress| Target {
                        agent: top.agent.clone(),
                        pid: *child,
                        start_ms,
                        image: image.to_string(),
                        role: Role::Descendant,
                        of_host: top.of_host,
                        host_top: false,
                        with_system: top.with_system,
                        root: top.root,
                        depth: table.depth(*child),
                        asked: false,
                        progress,
                    };
                    let Some(detail) = details.get(child) else {
                        // Not read: gone, or not ours to read.
                        if self.host.alive(*child) {
                            let image = table.rows[child].image.clone().unwrap_or_default();
                            targets.push(target(
                                0,
                                &image,
                                Progress::Refused(PROCESS_UNREADABLE.to_string()),
                            ));
                        }
                        continue;
                    };
                    let image = detail
                        .image
                        .as_deref()
                        .or(table.rows[child].image.as_deref());
                    if self
                        .rules
                        .browsers
                        .is_the_users(image.unwrap_or_default(), detail.argv.as_deref())
                    {
                        // Nor is what it started looked at.
                        continue;
                    }
                    let of_system = if !top.with_system {
                        OfSystem::Kept(OF_THE_SYSTEM_ACCOUNT)
                    } else if installs_the_system(&table.rows[child], image.unwrap_or_default()) {
                        OfSystem::Kept(INSTALLS_THE_SYSTEM)
                    } else {
                        OfSystem::Stopped
                    };
                    let refusal = self.guard.refusal(*child, image, detail.owner, of_system);
                    if refusal.is_none() {
                        queue.push(*child);
                    }
                    targets.push(target(
                        detail.start_ms,
                        image.unwrap_or_default(),
                        refusal.map_or(Progress::Running, Progress::Refused),
                    ));
                }
            }
        }
        targets
    }

    /// Every process the request acts on, and those it names without acting.
    fn select(&mut self, request: &AgentStopRequest, table: &Table) -> Vec<Target> {
        let rules = self.rules;
        let mut candidates: Vec<u32> = table
            .rows
            .values()
            .filter(|row| {
                rules.plans.iter().any(|(_, plan)| {
                    plan.separable
                        .iter()
                        .chain(&plan.host)
                        .any(|entry| name_hit(entry, row))
                })
            })
            .map(|row| row.pid)
            .collect();
        if let Some(root) = &request.root {
            candidates.push(root.pid);
        }
        candidates.sort_unstable();
        candidates.dedup();
        let mut details = self.host.details(&candidates);
        let claims = claims(rules, self.host, table, &details);

        let mut targets: Vec<Target> = Vec::new();
        let mut roots: Vec<(usize, Role, u32)> = Vec::new();
        match &request.root {
            Some(root) => match instance_of(root, rules, self.host, table, &details, &claims) {
                Ok(found) => roots = found,
                Err(row) => targets.push(row),
            },
            None => {
                for (index, (agent, _)) in rules.plans.iter().enumerate() {
                    let of = |role: Role| -> Vec<(usize, Role, u32)> {
                        let mut pids: Vec<u32> = claims
                            .held
                            .iter()
                            .filter(|(_, held)| **held == (index, role))
                            .map(|(pid, _)| *pid)
                            .collect();
                        pids.sort_unstable();
                        pids.into_iter().map(|pid| (index, role, pid)).collect()
                    };
                    let doubts = |role: Role| -> Vec<(u32, &'static str)> {
                        claims
                            .unknown
                            .iter()
                            .filter(|(of_agent, of_role, _, _)| {
                                *of_agent == index && *of_role == role
                            })
                            .map(|(_, _, pid, reason)| (*pid, *reason))
                            .collect()
                    };
                    let separable = of(Role::Separable);
                    // The host is closed only when no separable process
                    // runs: a process that may be one keeps it open too.
                    let role = if separable.is_empty() && doubts(Role::Separable).is_empty() {
                        Role::Host
                    } else {
                        Role::Separable
                    };
                    roots.extend(if role == Role::Host {
                        of(Role::Host)
                    } else {
                        separable
                    });
                    for (pid, reason) in doubts(role) {
                        let image = table.rows[&pid].image.clone().unwrap_or_default();
                        let start_ms = details.get(&pid).map_or(0, |detail| detail.start_ms);
                        targets.push(refused_row(agent, pid, start_ms, &image, role, reason));
                    }
                }
            }
        }

        if roots.len() > MAX_TARGETS {
            roots.truncate(MAX_TARGETS);
            self.too_many();
        }
        let mut taken: HashSet<u32> = roots.iter().map(|(_, _, pid)| *pid).collect();
        // From the top down, so that a process is decided after those above
        // it.
        roots.sort_by_key(|(_, _, pid)| (table.depth(*pid), *pid));
        // The processes of host programs that are stopped, and those that
        // never are.
        let mut hosts: HashSet<(usize, u32)> = HashSet::new();
        let mut kept: HashSet<(usize, u32)> = HashSet::new();
        let mut tops: Vec<Top> = Vec::new();
        for (index, role, pid) in &roots {
            let (agent, plan) = &rules.plans[*index];
            // A process a plan recognises had its details read.
            let Some(detail) = details.get(pid) else {
                continue;
            };
            let above = table.ancestors(*pid);
            // A process of a host program below one that is never stopped:
            // the program is left whole, like everything that process
            // started.
            if *role == Role::Host && above.iter().any(|parent| kept.contains(&(*index, *parent))) {
                kept.insert((*index, *pid));
                continue;
            }
            let image = detail.image.as_deref().or(table.rows[pid].image.as_deref());
            let of_system = rules.of_system(*index, *role, &table.rows[pid], detail);
            let refusal = self.guard.refusal(*pid, image, detail.owner, of_system);
            // What an agent of the system account started runs as that
            // account too, and is the agent's work. What a user's agent
            // started as another account is not the agent.
            let with_system = plan.include_privileged || detail.owner == Owner::Privileged;
            // The top of a host program: no process of it that is stopped
            // lies above.
            let host_top = *role == Role::Host
                && refusal.is_none()
                && !above
                    .iter()
                    .any(|parent| hosts.contains(&(*index, *parent)));
            // Those above were decided before it.
            let root = tops
                .iter()
                .find(|top| above.contains(&top.pid))
                .map_or(*pid, |top| top.root);
            if refusal.is_none() {
                tops.push(Top {
                    agent: agent.clone(),
                    of_host: *role == Role::Host,
                    with_system,
                    pid: *pid,
                    root,
                });
                if *role == Role::Host {
                    hosts.insert((*index, *pid));
                }
            } else if *role == Role::Host {
                kept.insert((*index, *pid));
            }
            targets.push(Target {
                agent: agent.clone(),
                pid: *pid,
                start_ms: detail.start_ms,
                image: image.unwrap_or_default().to_string(),
                role: *role,
                of_host: *role == Role::Host,
                host_top,
                with_system,
                root,
                depth: table.depth(*pid),
                asked: false,
                progress: refusal.map_or(Progress::Running, Progress::Refused),
            });
        }
        let room = MAX_TARGETS.saturating_sub(targets.len());
        let below = self.descend(&tops, table, &mut details, &mut taken, room);
        targets.extend(below);
        targets
    }

    fn send(&mut self, target: &mut Target, signal: Signal) {
        match self.host.signal(target.pid, target.start_ms, signal) {
            Sent::Delivered => match signal {
                Signal::Quit => target.asked = true,
                Signal::Force => target.progress = Progress::Forcing,
            },
            // It was running when it was selected. Before any signal of this
            // stop it is gone; after the request to quit went out, to it or
            // to what started it, it has stopped.
            Sent::Gone => {
                let after_quit = signal == Signal::Force
                    && (self.host.no_quit_request().is_none()
                        || self.closing.contains(&target.root));
                target.progress = if after_quit {
                    Progress::Stopped
                } else {
                    Progress::Gone
                };
            }
            // A forced stop that did not go through is no verdict yet. A
            // process ends with the one that started it, and may be ending
            // already when its own turn comes, which the system reports as
            // a refusal: whether it ended is read with the others, and the
            // reason is kept for the one that did not.
            Sent::Denied if signal == Signal::Force => {
                self.unforced.insert(target.pid, NOT_PERMITTED.to_string());
                target.progress = Progress::Forcing;
            }
            Sent::Failed(error) if signal == Signal::Force => {
                self.unforced.insert(target.pid, error);
                target.progress = Progress::Forcing;
            }
            Sent::Denied => target.progress = Progress::Failed(NOT_PERMITTED.to_string()),
            Sent::Failed(error) => target.progress = Progress::Failed(error),
        }
    }

    /// Waits until `until` for the targets in `waiting` to end, marking each
    /// `ended` as it does.
    fn wait_for(&self, targets: &mut [Target], until: Instant, waiting: Progress, ended: Progress) {
        loop {
            let mut left = 0;
            for target in targets
                .iter_mut()
                .filter(|target| target.progress == waiting)
            {
                if self.host.running(target.pid, target.start_ms) {
                    left += 1;
                } else {
                    target.progress = ended.clone();
                }
            }
            if left == 0 || Instant::now() >= until {
                return;
            }
            self.host.sleep(POLL);
        }
    }

    /// What the processes still running started since they were selected.
    fn late_descendants(&mut self, targets: &[Target]) -> Vec<Target> {
        let Some(rows) = self.host.table() else {
            self.notes.push(
                "the process table could not be read again: what the agent started meanwhile was not looked for"
                    .to_string(),
            );
            return Vec::new();
        };
        let table = Table::new(rows);
        let tops: Vec<Top> = targets
            .iter()
            .filter(|target| target.progress == Progress::Running)
            .map(|target| Top {
                agent: target.agent.clone(),
                of_host: target.of_host,
                with_system: target.with_system,
                pid: target.pid,
                root: target.root,
            })
            .collect();
        let mut taken: HashSet<u32> = targets.iter().map(|target| target.pid).collect();
        let room = MAX_TARGETS.saturating_sub(targets.len());
        self.descend(&tops, &table, &mut HashMap::new(), &mut taken, room)
    }

    /// Asks every process to quit: the agents' own processes, deepest first;
    /// then each host program, at its top process only: an application asked
    /// to quit closes what it started itself, and is not closed gracefully
    /// by ending its other processes under it.
    fn ask_to_quit(&mut self, targets: &mut [Target]) {
        let mut order = deepest_first(targets, |target| {
            target.progress == Progress::Running && !target.of_host
        });
        let mut hosts: Vec<usize> = (0..targets.len())
            .filter(|index| {
                let target = &targets[*index];
                target.progress == Progress::Running && target.host_top
            })
            .collect();
        hosts.sort_by_key(|index| (targets[*index].depth, targets[*index].pid));
        order.extend(hosts);
        for index in order {
            self.send(&mut targets[index], Signal::Quit);
        }
    }

    /// On a platform without a request to quit: asks the programs that have
    /// a window to close it, and ends at once every process of a program
    /// that was not asked, as if there had been nothing to ask. Whether one
    /// was asked.
    #[cfg(any(test, target_os = "windows"))]
    fn close_windows(&mut self, targets: &mut [Target], until: Instant) -> bool {
        let programs: Vec<Program> = top_first(targets, |target| {
            target.progress == Progress::Running && target.root == target.pid
        })
        .into_iter()
        .map(|index| Program {
            pid: targets[index].pid,
            start_ms: targets[index].start_ms,
            image: targets[index].image.clone(),
        })
        .collect();
        if self.grace.is_zero() || programs.is_empty() {
            return false;
        }
        self.closing = self
            .host
            .ask_to_close(&programs, until.min(Instant::now() + ASKING));
        for target in targets.iter_mut() {
            target.asked = self.closing.contains(&target.pid);
        }
        let closing = self.closing.clone();
        for index in top_first(targets, |target| {
            target.progress == Progress::Running && !closing.contains(&target.root)
        }) {
            self.send(&mut targets[index], Signal::Force);
        }
        !closing.is_empty()
    }

    /// Until when what is asked now is waited for: the forced stop and its
    /// confirmation still fit in the call.
    fn quit_by(&self) -> Instant {
        let latest = self.started
            + self
                .budget
                .saturating_sub(FORCE_CONFIRM + Duration::from_secs(1));
        (Instant::now() + self.grace).min(latest)
    }

    fn stop(&mut self, targets: &mut Vec<Target>) {
        let asked_until = if self.host.no_quit_request().is_none() {
            self.ask_to_quit(targets);
            Some(self.quit_by())
        } else {
            #[cfg(any(test, target_os = "windows"))]
            {
                let until = self.quit_by();
                self.close_windows(targets, until).then_some(until)
            }
            #[cfg(not(any(test, target_os = "windows")))]
            None
        };
        if let Some(until) = asked_until {
            self.wait_for(targets, until, Progress::Running, Progress::Stopped);
            if targets
                .iter()
                .any(|target| target.progress == Progress::Running)
            {
                let late = self.late_descendants(targets);
                targets.extend(late);
            }
        }
        // The forced stop goes from the top down: a process that is ended
        // first starts nothing more, while one that outlives what it started
        // could start it again, where nothing would look for it.
        for index in top_first(targets, |target| target.progress == Progress::Running) {
            self.send(&mut targets[index], Signal::Force);
        }
        let until = (Instant::now() + FORCE_CONFIRM).min(self.started + self.budget);
        self.wait_for(targets, until, Progress::Forcing, Progress::Forced);
        for target in targets.iter_mut() {
            if target.progress == Progress::Forcing {
                target.progress = Progress::Failed(
                    self.unforced
                        .remove(&target.pid)
                        .unwrap_or_else(|| "still running after the forced stop".to_string()),
                );
            }
        }
    }

    fn outcome(&self, target: &Target) -> AgentProcessOutcome {
        let grace_ms = self.grace.as_millis();
        let (outcome, detail) = match &target.progress {
            Progress::Running => (OUTCOME_RUNNING, String::new()),
            Progress::Refused(reason) => (OUTCOME_REFUSED, reason.clone()),
            Progress::Gone => (OUTCOME_GONE, String::new()),
            Progress::Stopped if target.asked => (OUTCOME_STOPPED, "quit when asked".to_string()),
            Progress::Stopped => (
                OUTCOME_STOPPED,
                "ended with the process that started it".to_string(),
            ),
            Progress::Forced | Progress::Forcing => (
                OUTCOME_FORCED,
                match self.host.no_quit_request() {
                    _ if target.asked => format!("did not quit within {grace_ms} ms"),
                    Some(reason) if !self.closing.contains(&target.root) => reason.to_string(),
                    _ => format!("still running {grace_ms} ms after the request to quit"),
                },
            ),
            Progress::Failed(error) => (OUTCOME_FAILED, error.clone()),
        };
        AgentProcessOutcome {
            agent: target.agent.clone(),
            pid: target.pid,
            start_ms: target.start_ms,
            image: target.image.clone(),
            role: target.role.as_str().to_string(),
            outcome: outcome.to_string(),
            detail,
        }
    }
}

/// Deepest first, so that a process is asked to quit before the one that
/// started it.
fn deepest_first(targets: &[Target], pick: impl Fn(&Target) -> bool) -> Vec<usize> {
    let mut order: Vec<usize> = (0..targets.len())
        .filter(|index| pick(&targets[*index]))
        .collect();
    order.sort_by_key(|index| {
        (
            std::cmp::Reverse(targets[*index].depth),
            targets[*index].pid,
        )
    });
    order
}

/// From the top down, so that a process is ended before what it started.
fn top_first(targets: &[Target], pick: impl Fn(&Target) -> bool) -> Vec<usize> {
    let mut order: Vec<usize> = (0..targets.len())
        .filter(|index| pick(&targets[*index]))
        .collect();
    order.sort_by_key(|index| (targets[*index].depth, targets[*index].pid));
    order
}

/// What the request says of the services of its agents: nothing for one
/// instance of an agent, which brings none, and for a caller that did not
/// ask.
#[cfg(any(test, target_os = "windows"))]
fn services_of(
    run: &mut Run<'_>,
    request: &AgentStopRequest,
    targets: &[Target],
) -> Vec<AgentProcessOutcome> {
    let starts = request.action == AgentStopAction::StartServices;
    let Some(manager) = run.host.services() else {
        return Vec::new();
    };
    if request.root.is_some() || !(starts || request.services == Some(true)) {
        return Vec::new();
    }
    let services = &run.rules.services;
    if !services.with_unsound_entry.is_empty() {
        run.notes.push(format!(
            "a service entry that could name another product's service was left out: {}",
            services.with_unsound_entry.join(", ")
        ));
    }
    let round = Round {
        host: run.host,
        manager,
        guard: &run.guard,
        deadline: run.started + run.budget.saturating_sub(Duration::from_secs(1)),
    };
    let rows = |found: Vec<Found>| found.iter().map(Found::row).collect();
    if starts {
        return rows(round.start(services, request.services == Some(true)));
    }
    let acted_on = targets
        .iter()
        .filter(|target| !matches!(target.progress, Progress::Refused(_)))
        .map(|target| target.pid)
        .collect();
    let mut found = round.running(services, &acted_on);
    if request.action == AgentStopAction::Stop {
        round.stop(&mut found, run.grace);
    }
    rows(found)
}

/// Probe, stop, or start the services again, over `host`, with the plans of
/// `rules`.
pub(super) fn run(request: &AgentStopRequest, rules: &Rules, host: &dyn Host) -> AgentStopReport {
    let started = Instant::now();
    let Some(rows) = host.table() else {
        return AgentStopReport::unmeasured(TABLE_UNREADABLE);
    };
    let table = Table::new(rows);
    let self_pid = host.self_pid();
    // A table without this very process was read in part.
    if !table.rows.contains_key(&self_pid) {
        return AgentStopReport::unmeasured(TABLE_UNREADABLE);
    }
    let mut run = Run {
        rules,
        host,
        guard: Guard {
            self_pid,
            above_self: table.named_ancestors(self_pid).into_iter().collect(),
            own_image: host.own_image(),
        },
        grace: Duration::from_millis(request.grace_ms.min(AGENT_STOP_MAX_GRACE_MS)),
        started,
        budget: agent_stop_call_budget(request.grace_ms),
        notes: Vec::new(),
        unforced: HashMap::new(),
        closing: HashSet::new(),
    };
    if !rules.without_plan.is_empty() {
        run.notes.push(format!(
            "no stop plan on this platform: {}",
            rules.without_plan.join(", ")
        ));
    }
    if !rules.with_unsound_entry.is_empty() {
        run.notes.push(format!(
            "a stop plan entry that could name another program was left out: {}",
            rules.with_unsound_entry.join(", ")
        ));
    }
    let mut targets = match request.action {
        AgentStopAction::Probe | AgentStopAction::Stop => run.select(request, &table),
        // It stops nothing, so it looks for nothing to stop.
        AgentStopAction::StartServices => Vec::new(),
    };
    if request.action == AgentStopAction::Stop {
        run.stop(&mut targets);
    }
    // After the application's own processes: one that runs could start its
    // service again.
    #[cfg(any(test, target_os = "windows"))]
    let services = services_of(&mut run, request, &targets);
    targets.sort_by_key(|target| (target.depth, target.pid));
    let mut processes: Vec<AgentProcessOutcome> =
        targets.iter().map(|target| run.outcome(target)).collect();
    #[cfg(any(test, target_os = "windows"))]
    processes.extend(services);
    // What a stop is asked for is what it acts on: an editor is shown to
    // whoever looks, and is in no report of a stop.
    if request.action == AgentStopAction::Probe && request.root.is_none() {
        let (rows, untold) = rules.editors.rows(host, &table);
        processes.extend(rows);
        if untold {
            run.notes.push(super::editors::UNTOLD.to_string());
        }
    }
    AgentStopReport {
        measured: true,
        detail: run.notes.join("; "),
        processes,
    }
}
