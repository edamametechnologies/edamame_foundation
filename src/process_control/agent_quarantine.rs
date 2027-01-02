//! Making the launch programs of an AI agent non-runnable, by agent slug,
//! and undoing it exactly.
//!
//! One function for both dispatch paths: a standalone core calls
//! [`quarantine_agent_programs`] directly, the sandboxed app reaches it
//! through the helper's `agent_quarantine` utility order, a thin delegate to
//! the same function. Like the stop beside it, it is not an MCP tool.
//!
//! A request names agents by slug only. Which files are an agent's launch
//! programs comes from the published quarantine plans
//! (`agent_visibility_params::agent_quarantine_plan`), read in the process
//! that changes the files: a caller never passes a path to lock, except the
//! image paths of the agent's own processes a stop or a probe saw, which are
//! locked only when the plan says so and their real path holds the plan's
//! evidence.
//!
//! The lock: on macOS and Linux the execute bits of the file are removed;
//! on Windows one entry is added to its access list that denies everyone to
//! execute it. A lock keeps a program from being started: what already runs
//! runs on (the stop beside this module ends it), and an interpreter that is
//! handed a script as an argument reads it without its execute bits.
//!
//! This runs as root (SYSTEM on Windows) on paths users control. The links of
//! a place are resolved once; then the file is opened by its real path,
//! without following a link at its name or anywhere on the way, and
//! everything that is checked (what it is, its real path, its owner, its
//! bits, how many names it has) and everything that is changed goes through
//! that open file. A path the ledger holds is opened the same way. Never
//! locked, whatever a plan says: a runtime, a shell or a tool other programs
//! share, a program of the operating system or of this product, a file in
//! another user's home, one that belongs to another account and is not where
//! the plan names programs installed for every user (macOS, Linux), one that
//! runs as its owner (set-user-id), one that has a name (a hard link) that is
//! not known to be the agent's, and a file whose real path holds none of the
//! plan's evidence.
//!
//! What was changed is written to a ledger only this account can write
//! before the file is touched, and on macOS and Linux in a mark on the file
//! itself (an extended attribute). Either one is enough for an exact
//! release: only the bits that were removed are given back. Where the ledger
//! cannot be kept nothing is locked, and each row begins with the reason; the
//! log has the whole error. A mark alone is believed only on a file that is
//! locked like any other (its place, its evidence, its owner) and that nobody
//! may write to but those it answers to. A locked file that was moved, or whose folder was replaced, is found by its
//! number on its file system; where that cannot be done it is told as not
//! released ([`QUARANTINE_AWAY`]), and its entry stays in the ledger until it
//! is. A lock nobody confirmed for [`AGENT_QUARANTINE_UNCONFIRMED_MAX`] is
//! released by [`release_unconfirmed_agent_quarantines`].
//!
//! Orders that are about one file take turns: each reads the file and its
//! entry, decides, and changes both before the next one looks. One file can be
//! locked for several agents, and is released with the last of them. A lock is
//! the device's, not a user's: the release of an agent for one user makes a
//! program every user shares runnable for all of them, until the next `Apply`.
//! What can be read of a ledger that was damaged goes on in a new one, and a
//! copy that says more is kept: `RevertAll` tells it as failed until somebody
//! removed it.
//!
//! A home can be on a file system that does not answer: a call answers within
//! [`AGENT_QUARANTINE_CALL_BUDGET`] all the same, and says that it did not
//! measure. It locks nothing after that; a release it began goes on.

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::agent_visibility_params as params;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[cfg(any(test, target_os = "windows"))]
mod access_list;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod engine;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod ledger;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod orders;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod places;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(super) use places::matches;
#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
mod at_once_tests;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod program;
#[cfg(target_os = "windows")]
pub(super) use program::stays_here;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod steps;
#[cfg(all(
    test,
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
mod tests;
#[cfg(all(test, target_os = "windows"))]
mod windows_tests;

/// The helper utility order that runs [`quarantine_agent_programs`].
pub const AGENT_QUARANTINE_ORDER: &str = "agent_quarantine";

/// The file is locked by us and the lock is in force.
pub const QUARANTINE_LOCKED: &str = "locked";
/// The file is there and runnable.
pub const QUARANTINE_OPEN: &str = "open";
/// A place the plan names holds no file.
pub const QUARANTINE_MISSING: &str = "missing";
/// The file is never locked: the detail gives the reason. Nothing was
/// changed.
pub const QUARANTINE_REFUSED: &str = "refused";
/// The change was tried and the system refused it, or the file could not be
/// read.
pub const QUARANTINE_FAILED: &str = "failed";

/// The detail of a file a call locked, which no lock held before.
pub const QUARANTINE_LOCKED_NOW: &str = "locked now";
/// The detail of a file a call locked again: its lock had been removed
/// outside EDAMAME, or another file had taken its place (an update, a
/// reinstall).
pub const QUARANTINE_LOCKED_AGAIN: &str = "locked again";
/// The detail of a file a call released.
pub const QUARANTINE_RELEASED: &str = "released";
/// The detail of a file ([`QUARANTINE_OPEN`]) at the path of one that was
/// locked: the agent was updated or installed again. Nobody removed a lock.
pub const QUARANTINE_REPLACED: &str = "another file took its place, without a lock";
/// The detail of a file ([`QUARANTINE_MISSING`]) a release found to be no
/// more: nothing is left to release.
pub const QUARANTINE_GONE: &str = "the file is no longer there";
/// The detail of a file a release could not reach: its volume is away, or its
/// folder was moved or replaced. It stays locked, wherever it is, and its
/// release stays asked for: it is made once the file can be reached. The state
/// is [`QUARANTINE_FAILED`]; [`QUARANTINE_MISSING`] where the system lets an
/// ordinary account look for no file by its number (Linux). No other state
/// or detail stands for this, and a check or a lock never tells it.
pub const QUARANTINE_AWAY: &str =
    "its folder is away or was replaced: it is released once it is back";
/// Before the other names (hard links) of the file, separated by a comma. A
/// file is one row, whatever its names: this ends its detail, after `; ` when
/// the detail says something else first ([`AgentQuarantineFile::says`]).
pub const QUARANTINE_ALSO_NAMED: &str = "also named ";

/// How long a lock holds without a confirmation of its owner (an `Apply`
/// that names its agent) before [`release_unconfirmed_agent_quarantines`]
/// removes it.
pub const AGENT_QUARANTINE_UNCONFIRMED_MAX: Duration = Duration::from_secs(72 * 3_600);

/// The longest a call runs, whatever the file systems do: past it the report
/// says that nothing was measured. In practice a call is a few file reads and
/// changes, and the wait for another process of this product that is changing
/// the ledger (10 seconds at most).
pub const AGENT_QUARANTINE_CALL_BUDGET: Duration = Duration::from_secs(20);
/// The same for a `RevertAll` and for
/// [`release_unconfirmed_agent_quarantines`], which look at every home of the
/// machine. What they did not reach by then is told as not released.
pub const AGENT_QUARANTINE_RELEASE_ALL_BUDGET: Duration = Duration::from_secs(60);
/// How long the homes of the machine are waited for: the locks the ledger
/// knows are released without them.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const HOMES_BUDGET: Duration = Duration::from_secs(10);

/// The detail of the report on a platform without an implementation.
pub const AGENT_QUARANTINE_UNSUPPORTED: &str = "not supported on this platform";

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentQuarantineAction {
    /// Read the state of every launch program; change nothing.
    Verify,
    /// Verify, then lock every file found runnable.
    Apply,
    /// Remove the locks of the agents named.
    Revert,
    /// Remove every lock the ledger or a mark on a file names.
    RevertAll,
}

/// A quarantine (or its check, or its removal) of agents' launch programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuarantineRequest {
    /// Agent slugs. Each is resolved to its published quarantine plan by the
    /// process that changes the files. Empty for `RevertAll`.
    pub agents: Vec<String>,
    pub action: AgentQuarantineAction,
    /// The home of the user account: the plans name places under it. Never
    /// empty, except for `RevertAll`.
    pub home: String,
    /// Image paths of the agent's own processes that the last stop or probe
    /// saw. One is locked only when the plan says so and its real path holds
    /// the plan's evidence.
    pub images: Vec<String>,
}

/// The state of one launch program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuarantineFile {
    pub agent: String,
    /// The real path of the file (links resolved); the place as the plan
    /// names it when nothing is there.
    pub path: String,
    /// One of the `QUARANTINE_*` values.
    pub state: String,
    pub detail: String,
}

impl AgentQuarantineFile {
    /// Whether the detail starts with `words` ([`QUARANTINE_LOCKED_NOW`],
    /// [`QUARANTINE_LOCKED_AGAIN`], [`QUARANTINE_RELEASED`],
    /// [`QUARANTINE_REPLACED`]): the other names of the file may follow.
    pub fn says(&self, words: &str) -> bool {
        self.detail
            .strip_prefix(words)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("; "))
    }
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuarantineReport {
    /// `false`: this platform has no implementation, or nothing could be
    /// read. Never "nothing to lock".
    pub measured: bool,
    pub detail: String,
    pub files: Vec<AgentQuarantineFile>,
}

impl AgentQuarantineReport {
    fn unmeasured(detail: &str) -> Self {
        Self {
            measured: false,
            detail: detail.to_string(),
            files: Vec::new(),
        }
    }

    /// Nothing was to be done, and nothing was.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    fn nothing() -> Self {
        Self {
            measured: true,
            detail: String::new(),
            files: Vec::new(),
        }
    }

    /// How many files are in `state` (one of the `QUARANTINE_*` states).
    /// After a `RevertAll`, [`QUARANTINE_OPEN`] counts what was released and
    /// [`QUARANTINE_FAILED`] what could not be.
    pub fn count(&self, state: &str) -> usize {
        self.files.iter().filter(|file| file.state == state).count()
    }
}

/// Check, lock or unlock the launch programs of the agents a request names.
/// Blocking (file reads and changes), for [`AGENT_QUARANTINE_CALL_BUDGET`] at
/// most ([`AGENT_QUARANTINE_RELEASE_ALL_BUDGET`] for `RevertAll`): a caller on
/// an async runtime runs it on the blocking pool. After that the answer is
/// not measured, also for the orders that follow for the same home, until the
/// file system answered the first one.
///
/// `Apply` locks only where the plan was measured with the real product
/// (`validated_platforms`); elsewhere it reads the files and the report says
/// so. `RevertAll` needs nothing but the account it runs as: no home, no
/// other process of this product, no network.
pub fn quarantine_agent_programs(request: &AgentQuarantineRequest) -> AgentQuarantineReport {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        run_request(request, true)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = request;
        AgentQuarantineReport::unmeasured(AGENT_QUARANTINE_UNSUPPORTED)
    }
}

/// [`quarantine_agent_programs`] on a platform where the plan was not
/// measured yet, for the tool that measures it. Not in a production build.
#[cfg(all(
    feature = "testing",
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
pub fn quarantine_agent_programs_to_measure(
    request: &AgentQuarantineRequest,
) -> AgentQuarantineReport {
    run_request(request, false)
}

/// Release every lock that nobody confirmed for
/// [`AGENT_QUARANTINE_UNCONFIRMED_MAX`], what an earlier release could not
/// reach, and the files that carry a mark of this account and are in no
/// entry of the ledger. After a ledger was lost these are looked for in the
/// home of every user, as long after the loss was found. Nothing is read where this account never locked a
/// file. Blocking. The helper calls it when its server starts and every
/// [`AGENT_QUARANTINE_UPKEEP`] while it runs; a standalone daemon, which
/// confirms its own locks, calls it at its start.
pub fn release_unconfirmed_agent_quarantines() -> AgentQuarantineReport {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        in_time(true, AGENT_QUARANTINE_RELEASE_ALL_BUDGET, |context| {
            engine::prepare_upkeep(context, &homes_in_time)
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        AgentQuarantineReport::unmeasured(AGENT_QUARANTINE_UNSUPPORTED)
    }
}

/// How often the process that holds locks looks for those nobody confirms.
pub const AGENT_QUARANTINE_UPKEEP: Duration = Duration::from_secs(3_600);

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn run_request(request: &AgentQuarantineRequest, only_validated: bool) -> AgentQuarantineReport {
    let limit = match request.action {
        AgentQuarantineAction::RevertAll => AGENT_QUARANTINE_RELEASE_ALL_BUDGET,
        _ => AGENT_QUARANTINE_CALL_BUDGET,
    };
    in_time(only_validated, limit, |context| {
        engine::prepare(request, context, &homes_in_time).map(Some)
    })
}

/// Carries out the order `prepare` makes, if any, within `limit`.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn in_time(
    only_validated: bool,
    limit: Duration,
    prepare: impl FnOnce(&engine::Context) -> Result<Option<engine::Order>, AgentQuarantineReport>,
) -> AgentQuarantineReport {
    let started = std::time::Instant::now();
    let waited_for = std::sync::atomic::AtomicBool::new(false);
    let report = with_published_plans(only_validated, &waited_for, |context| {
        let order = match prepare(context) {
            Ok(Some(order)) => order,
            Ok(None) => return AgentQuarantineReport::nothing(),
            Err(report) => return report,
        };
        let left = limit.saturating_sub(started.elapsed());
        orders::carry_out(order, left, context, move |order, at, given_up| {
            with_published_plans(only_validated, given_up, |context| order.run(at, context))
                .unwrap_or_else(|| Err(AGENT_QUARANTINE_UNSUPPORTED.to_string()))
        })
    });
    report.unwrap_or_else(|| AgentQuarantineReport::unmeasured(AGENT_QUARANTINE_UNSUPPORTED))
}

/// The homes of the machine: one that is on another machine can keep the
/// list of them waiting.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn homes_in_time() -> Result<Vec<std::path::PathBuf>, String> {
    let key = [(engine::Kind::Homes, String::new())];
    let mut homes = orders::in_time(&key, HOMES_BUDGET, |_, _| engine::homes_of_this_machine());
    homes.remove(0)
}

/// Runs `call` with the published plans, this account's ledger and the
/// clock; `None` on a platform the plans do not know. `given_up` is set when
/// nobody waits for the call any more.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn with_published_plans<T>(
    only_validated: bool,
    given_up: &std::sync::atomic::AtomicBool,
    call: impl FnOnce(&engine::Context) -> T,
) -> Option<T> {
    let platform = params::DesktopPlatform::current()?;
    // A clock before 1970 reads 0: a release needs no clock, and a lock then
    // reads as never confirmed.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    Some(call(&engine::Context {
        platform,
        plans: params::agent_quarantine_plans(),
        own_names: &|agent| {
            params::agent_stop_plan(agent)
                .map(|plan| places::own_names(&plan, platform))
                .unwrap_or_default()
        },
        folders: params::agent_quarantine_command_folders()
            .for_platform(platform)
            .to_vec(),
        ledger: ledger::LedgerPlace::of_this_account(),
        last_read: Default::default(),
        now: now.as_secs(),
        own_image: std::env::current_exe()
            .ok()
            .map(|path| path.to_string_lossy().into_owned()),
        #[cfg(any(unix, test))]
        homes: &engine::homes_of_this_machine,
        only_validated,
        given_up,
        before_open: &|_| {},
        before_change: &|_| {},
    }))
}
