//! Which files an order acts on, and the check, the lock and the release of
//! each, over the published plans or those a test wrote.
//!
//! An order is prepared once and carried out in parts, one for each home it
//! is about: a home on a server that does not answer keeps nobody waiting but
//! its own part. No part holds the ledger while it looks at a file. What an
//! order reads of a file and of its entry, what it decides and what it changes
//! is one step, which no other order is in ([`super::steps`]). The ledger
//! tells the orders apart:
//!
//! - A lock confirms the entries of its agents before it looks at any file.
//!   For a new file it writes an entry, changes the file, and reads the entry
//!   again: when a release asked for it meanwhile, the change is undone at
//!   once. For a file that is locked already it adds its agent to the entry,
//!   and what was changed first stays written there.
//! - A release marks its agents in the entries as to be released, and that it
//!   was asked for, before it looks at any file: a lock that was asked for
//!   earlier writes no entry from then on. A file another agent holds stays
//!   locked for that one. Otherwise it is released, and its entry dropped, if
//!   nobody asked for the lock again since.
//!
//! So the later order holds, whichever is slower, and an interruption leaves
//! an entry without a lock, never a lock without an entry.
//!
//! A ledger that is there and cannot be read says nothing, not that nobody
//! holds a file: in the step nothing is changed then, but by a release of
//! everything, which is for all who hold it. Where the ledger is gone, the
//! file says itself for whom it is locked.
//!
//! The mark on a file is for a ledger that was lost. Alone, it is the word of
//! whoever may write to the file: it is believed on a file that is locked
//! like any other, at a place of a plan and with its evidence, and that only
//! those it answers to can have marked. The upkeep gives those who still hold
//! what was in the lost ledger as long to ask for it again as it gives every
//! holder. Then it releases what is left, in the home of every user, until
//! nothing kept it from looking anywhere.

use super::ledger::{Entry, Holder, Id, LastRead, Ledger, LedgerPlace, Loss, Reading};
use super::places::{
    command_file, entry_is_sound, expand, holds_evidence, is_shared_program, program_name, refusal,
    Expanded,
};
#[cfg(unix)]
use super::places::{
    evidence_folders, MAX_FOLDER_ENTRIES, MAX_PACKAGES_ENTRIES, MAX_PACKAGE_ENTRIES,
};
#[cfg(unix)]
use super::program::list;
use super::program::{
    by_number, folder_is_the_same, in_a_mark, open, resolve, ByNumber, Change, NotOpened, Program,
    State, Trace, HARD_LINKED, LINK_ON_THE_WAY, SPECIAL_FILE, TOO_MANY_NAMES,
};
use super::steps::Step;
use super::{
    AgentQuarantineAction, AgentQuarantineFile, AgentQuarantineReport, AgentQuarantineRequest,
    AGENT_QUARANTINE_UNCONFIRMED_MAX, QUARANTINE_ALSO_NAMED, QUARANTINE_AWAY, QUARANTINE_FAILED,
    QUARANTINE_GONE, QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN, QUARANTINE_LOCKED_NOW,
    QUARANTINE_MISSING, QUARANTINE_OPEN, QUARANTINE_REFUSED, QUARANTINE_RELEASED,
    QUARANTINE_REPLACED,
};
use crate::agent_visibility_params::{
    AgentQuarantineEntryJSON, AgentQuarantinePlanJSON, DesktopPlatform,
};
use crate::process_control::QUARANTINE_MACOS_REFUSES;
use crate::published_agents::{known_only_from_published_files, quarantine_entry_is_evidenced};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

type Key = super::orders::Key;

/// The most agents and images one request is resolved for.
const MAX_AGENTS: usize = 64;
const MAX_IMAGES: usize = 256;
/// How old a confirmation is before it is written again: a check that runs
/// every 30 seconds does not write the ledger every time.
const CONFIRM_AGAIN: Duration = Duration::from_secs(600);
/// A confirmation this far ahead of the clock was written under a wrong one.
const CLOCK_TOLERANCE: Duration = Duration::from_secs(3_600);
/// How long the entry of a file that is no more is kept, where nothing else
/// finds a copy of the file that is put back.
const MAY_BE_PUT_BACK: Duration = Duration::from_secs(30 * 24 * 3_600);
/// How often a file is read again that another account of this product is
/// changing.
const LOOKS: usize = 16;

pub(super) const NO_HOME: &str = "the home of the user account is needed, as a full path";
pub(super) const HOME_UNREADABLE: &str = "the home of the user account could not be read";
pub(super) const NO_LEDGER: &str = "no folder of this account is known for the record of the locks";
pub(super) const ANOTHER_HOME: &str = "a program in the home of another user";
#[cfg(unix)]
pub(super) const NOT_FOR_EVERYBODY: &str =
    "it belongs to another account and is not where the plan names programs installed for every \
     user";
/// Somebody removed the lock, or it was interrupted, or the record could not
/// be changed since: which of them, nothing says.
pub(super) const NOT_IN_FORCE: &str = "a lock is recorded for it, and is not in force";
pub(super) const NOT_RUNNABLE: &str = "it is not runnable, and EDAMAME did not lock it";
const IN_NO_FOLDER: &str = "in none of the folders programs are usually started from";
/// Of a file that does not say it itself, without a ledger that can be read.
pub(super) const FOR_WHOM_IS_NOT_KNOWN: &str = "locked, for whom is not known";
const RECORD_LOST: &str = "the record of the locks was lost";
const LATER_ORDER: &str = "it was locked again by a later order";
pub(super) const RELEASED_MEANWHILE: &str = "its release was asked for meanwhile";
pub(super) const GIVEN_UP: &str = "the order was given up before it was locked";
pub(super) const BUSY: &str = "another order is changing the file";
/// What is said of an entry that was given up, and of one no place leads to.
pub(super) const GAVE_WAY: &str =
    "it is away, and the record of the locks had no room left for it: once it is back, a release finds \
     it at the places of the plan";
pub(super) const GAVE_WAY_FOR_GOOD: &str =
    "it is away, and the record of the locks had no room left for it: no release finds it once it is \
     back, its owner can make it runnable again";
const NOT_STILL: &str = "it changed each time it was read";
/// Before the reason why it is no program that is locked.
pub(super) const MARKED: &str =
    "it carries the mark of a lock that no record has, and was left as it is: ";
pub(super) const MARKED_BY_ANYBODY: &str = "other accounts may write to it";
pub(super) const DAMAGED_LEDGER: &str =
    "a copy of a damaged record of the locks: a program only it names may still be locked; \
     remove this copy once none is";
const PLAN_ENTRY_LEFT_OUT: &str =
    "a quarantine plan entry that could name another program was left out";

/// What an order works with: the plans, the ledger, the clock.
#[cfg_attr(test, derive(Clone))]
pub(super) struct Context<'a> {
    pub platform: DesktopPlatform,
    /// Every published plan, by agent.
    pub plans: BTreeMap<String, AgentQuarantinePlanJSON>,
    /// The programs the stop plan of an agent knows by their own name
    /// ([`super::places::own_names`]).
    pub own_names: &'a dyn Fn(&str) -> Vec<String>,
    /// Where a plan's commands are looked up.
    pub folders: Vec<String>,
    pub ledger: Option<LedgerPlace>,
    pub last_read: LastRead,
    /// Seconds since the Unix epoch.
    pub now: u64,
    pub own_image: Option<String>,
    /// The homes of the machine's users, for a release without the ledger.
    #[cfg(any(unix, test))]
    pub homes: &'a dyn Fn() -> Vec<PathBuf>,
    /// Lock only where the plan was measured (`validated_platforms`).
    pub only_validated: bool,
    /// Set once the caller no longer waits: nothing is locked from then on.
    pub given_up: &'a AtomicBool,
    /// Runs on each path between its resolution and its opening: where a
    /// test puts another file. Does nothing outside the tests.
    pub before_open: &'a dyn Fn(&Path),
    /// Runs on each path once its lock is in the ledger and before the file
    /// is changed, for the tests as well.
    pub before_change: &'a dyn Fn(&Path),
}

/// Which places of a plan are looked at.
#[derive(Clone, Copy)]
enum Within<'a> {
    /// All of them, for the user of this home.
    Everywhere(&'a Path),
    /// Those under this home.
    Home(&'a Path),
    /// Those outside the homes.
    Outside,
    /// None: what the plan says of a file is asked, not where it looks.
    Nowhere,
}

impl Within<'_> {
    fn home(&self) -> &Path {
        match self {
            Within::Everywhere(home) | Within::Home(home) => home,
            Within::Outside | Within::Nowhere => Path::new("/"),
        }
    }

    fn holds(&self, place: &str) -> bool {
        match self {
            Within::Everywhere(_) => true,
            Within::Home(_) => place.starts_with("~/"),
            Within::Outside => !place.starts_with("~/"),
            Within::Nowhere => false,
        }
    }
}

/// One agent's plan, on this platform: its sound entries only.
struct Resolved {
    agent: String,
    /// Each place of the plan with the paths it names here.
    places: Vec<(String, Expanded)>,
    /// Each command with the paths it may be at.
    commands: Vec<(String, Expanded)>,
    needles: Vec<String>,
    own_names: Vec<String>,
    /// Where the plan names programs installed for every user.
    #[cfg(unix)]
    for_everybody: Vec<String>,
    lock_images: bool,
    /// Whether what is runnable may be locked here.
    may_lock: bool,
}

impl Resolved {
    /// Every path the plan names, found or not.
    fn every_path(&self) -> Vec<PathBuf> {
        let expanded = self.places.iter().chain(&self.commands);
        expanded
            .flat_map(|(_, found)| &found.paths)
            .cloned()
            .collect()
    }

    /// The folders that could not be read whole, each once.
    fn unread(&self) -> Vec<&(PathBuf, String)> {
        let mut seen = HashSet::new();
        let expanded = self.places.iter().chain(&self.commands);
        expanded
            .flat_map(|(_, found)| &found.unread)
            .filter(|(folder, _)| seen.insert(folder))
            .collect()
    }
}

/// A file a call looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// A place or a command of the plan.
    Plan,
    /// What is in a folder where the plan takes any name: beside the
    /// programs of the agent there may be folders, and programs others share.
    AnyName,
    /// The image of a process of the agent.
    Image,
    /// A file locked for the agent before.
    Ledger,
}

fn seconds(duration: Duration) -> u64 {
    duration.as_secs()
}

fn slug(agent: &str) -> String {
    agent.trim().to_ascii_lowercase()
}

/// The agents a request names, each once, in its order.
fn agents_of(request: &AgentQuarantineRequest) -> Vec<String> {
    let mut seen = HashSet::new();
    request
        .agents
        .iter()
        .map(|agent| slug(agent))
        .filter(|agent| !agent.is_empty() && seen.insert(agent.clone()))
        .take(MAX_AGENTS)
        .collect()
}

/// A home as the ledger names it.
fn home_text(home: &str) -> String {
    let home = home.trim();
    match home.trim_end_matches(['/', '\\']) {
        // A root alone.
        short if short.len() < 3 => home.to_string(),
        short => short.to_string(),
    }
}

/// The rows and the notes of a report as it is made. One file gives one row.
#[derive(Debug, Clone, Default)]
pub(super) struct Rows {
    files: Vec<AgentQuarantineFile>,
    notes: Vec<String>,
    /// Something kept a place from being looked at for a mark.
    is_partial: bool,
}

impl Rows {
    fn add(&mut self, agent: &str, path: &str, state: &str, detail: impl Into<String>) {
        self.files.push(AgentQuarantineFile {
            agent: agent.to_string(),
            path: path.to_string(),
            state: state.to_string(),
            detail: detail.into(),
        });
    }

    fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// Adds what another part of the order found. Two homes can lead to one
    /// program: what is said of it twice is said once.
    fn merge(&mut self, other: Rows) {
        let known: HashSet<_> = self
            .files
            .iter()
            .map(|file| (file.agent.clone(), file.path.clone(), file.state.clone()))
            .collect();
        self.files.extend(other.files.into_iter().filter(|file| {
            !known.contains(&(file.agent.clone(), file.path.clone(), file.state.clone()))
        }));
        for note in other.notes {
            self.note(note);
        }
        self.is_partial |= other.is_partial;
    }

    /// Says that a home, or the list of them, was not looked at. Where the
    /// ledger is whole, it has nothing there; where it is not, a lock may
    /// stay, `may_miss_a_lock`.
    fn not_looked_at(&mut self, what: &str, why: &str, may_miss_a_lock: bool) {
        if may_miss_a_lock {
            self.add("", what, QUARANTINE_FAILED, why);
        } else {
            self.note(format!("not looked at: {what}: {why}"));
        }
    }

    fn report(self) -> AgentQuarantineReport {
        AgentQuarantineReport {
            measured: true,
            detail: self.notes.join("; "),
            files: self.files,
        }
    }
}

impl Context<'_> {
    fn sound_entries<'p>(
        &'p self,
        agent: &str,
        plan: &'p AgentQuarantinePlanJSON,
    ) -> impl Iterator<Item = &'p AgentQuarantineEntryJSON> + 'p {
        let guarded = known_only_from_published_files(agent);
        plan.entries.iter().filter(move |entry| {
            entry.applies_to(self.platform)
                && entry_is_sound(entry)
                && (!guarded || quarantine_entry_is_evidenced(entry))
        })
    }

    /// Whether anything is locked for `agent` on this platform.
    fn may_lock(&self, agent: &str) -> bool {
        self.plans.get(agent).is_some_and(|plan| {
            self.is_measured(plan) && self.sound_entries(agent, plan).next().is_some()
        })
    }

    fn is_measured(&self, plan: &AgentQuarantinePlanJSON) -> bool {
        !self.only_validated || plan.is_validated_on(self.platform)
    }

    /// The plan of `agent` on this platform, with what it names `within`;
    /// `None` when it has none. A plan entry that could name another program
    /// is left out and noted. For an agent this build has no code for, that
    /// is also one whose evidence names no product, or that names a program
    /// of everyday use.
    fn resolve(&self, agent: &str, within: Within, rows: &mut Rows) -> Option<Resolved> {
        let plan = self.plans.get(agent)?;
        let sound: Vec<_> = self.sound_entries(agent, plan).collect();
        let here = plan
            .entries
            .iter()
            .filter(|entry| entry.applies_to(self.platform));
        if sound.len() < here.count() {
            rows.note(format!("{PLAN_ENTRY_LEFT_OUT}: {agent}"));
        }
        if sound.is_empty() {
            return None;
        }
        let mut resolved = Resolved {
            agent: agent.to_string(),
            places: Vec::new(),
            commands: Vec::new(),
            needles: Vec::new(),
            own_names: (self.own_names)(agent),
            #[cfg(unix)]
            for_everybody: Vec::new(),
            lock_images: plan.lock_images,
            may_lock: self.is_measured(plan),
        };
        for entry in sound {
            for place in entry.paths.iter().filter(|place| within.holds(place)) {
                let found = expand(place, within.home());
                resolved.places.push((place.clone(), found));
            }
            for command in &entry.commands {
                let name = command_file(command, self.platform);
                let mut found = Expanded::default();
                for folder in self.folders.iter().filter(|folder| within.holds(folder)) {
                    let folders = expand(folder, within.home());
                    found.unread.extend(folders.unread);
                    let files = folders.paths.iter().map(|folder| folder.join(&name));
                    found.paths.extend(files);
                }
                resolved.commands.push((command.clone(), found));
            }
            resolved.needles.extend(entry.needles.iter().cloned());
            #[cfg(unix)]
            resolved
                .for_everybody
                .extend(super::places::folders_for_everybody(entry, &self.folders));
        }
        Some(resolved)
    }

    /// Opens the program a place names: the links are resolved first, once,
    /// then the real file is opened as itself, and a link that is on the way
    /// by then is not followed.
    fn open_place(&self, place: &Path) -> Result<Program, NotOpened> {
        if !place.is_absolute() {
            return Err(NotOpened::Missing);
        }
        let real = resolve(place).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => NotOpened::Missing,
            _ => NotOpened::Unreadable(error.to_string()),
        })?;
        (self.before_open)(&real);
        open(&real)
    }

    /// Why the open `program`, by its name `path`, is never locked for this
    /// agent.
    fn refusal(
        &self,
        program: &Program,
        path: &str,
        resolved: &Resolved,
        home: &Path,
    ) -> Option<&'static str> {
        refusal(
            path,
            self.platform,
            &resolved.needles,
            &resolved.own_names,
            self.own_image.as_deref(),
        )
        .or_else(|| another_owners(program, path, resolved, home))
    }

    /// The ledger as it is now; an empty one where there is none.
    fn ledger_now(&self) -> Reading {
        self.ledger
            .as_ref()
            .map(|place| place.read_now(&self.last_read))
            .unwrap_or_default()
    }

    fn is_given_up(&self) -> bool {
        self.given_up.load(Ordering::SeqCst)
    }

    /// Changes the ledger, where there is one. An error says why nothing was
    /// written.
    fn change_ledger<T>(&self, change: impl FnOnce(&mut Ledger) -> T) -> Result<Option<T>, String> {
        let Some(place) = &self.ledger else {
            return Ok(None);
        };
        let failed = |error: std::io::Error| place.not_kept(&error);
        let changed = place.change(change).map_err(failed)?;
        changed.written.map_err(failed)?;
        Ok(Some(changed.value))
    }

    /// Takes these holders out of the entry `key`, which goes with the last.
    fn let_go(&self, key: u64, out: &[Holder]) -> Result<(), String> {
        self.change_ledger(|ledger| ledger.let_go(key, out))?;
        Ok(())
    }

    /// Begins the step on an open file: until what is returned is dropped, no
    /// other order changes that file. What it is decided by is read now, in
    /// the step. An error: nothing is to be changed.
    fn begin(&self, program: &Program, locks: bool) -> Result<(Option<Step>, Seen), String> {
        let step = match &self.ledger {
            Some(place) if locks || place.exists() => {
                let is_over = || locks && self.is_given_up();
                match place.step(program.identity(), &is_over) {
                    Ok(step) => Some(step),
                    Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                        return Err(BUSY.to_string())
                    }
                    Err(error) => {
                        let reason = place.not_kept(&error);
                        if locks {
                            return Err(reason);
                        }
                        // Whatever keeps this file from being opened keeps no
                        // program locked.
                        None
                    }
                }
            }
            // Nothing was ever locked by this account.
            _ => None,
        };
        self.look(program).map(|seen| (step, seen))
    }

    /// Reads a file and the ledger as they are at one moment. An order of
    /// another account of this product has its own ledger, and steps of its
    /// own: a file it is changing is read again.
    fn look(&self, program: &Program) -> Result<Seen, String> {
        let mut state = program.state()?;
        for _ in 0..LOOKS {
            let Reading {
                ledger,
                unread,
                is_gone,
            } = self.ledger_now();
            let again = program.state()?;
            if again == state {
                let trace = state.trace.clone();
                let recorded = entry_of(&ledger.entries, program).cloned();
                let is_the_copy = |entry: &&Entry| recorded.is_none() && is_a_copy(entry, program);
                return Ok(Seen {
                    copy_of: ledger.entries.iter().find(is_the_copy).cloned(),
                    recorded,
                    trace: trace.filter(|_| program.has_its_own_mark()),
                    ledger,
                    unread,
                    is_gone,
                    state,
                });
            }
            state = again;
        }
        Err(NOT_STILL.to_string())
    }

    /// Takes the holders `out` from the entry of `program`, as it was read in
    /// the step on it. While another agent asks for the lock the file stays
    /// locked, and its mark names those that are left: they are returned. The
    /// file is released with the last of them. An error: the lock is as it
    /// was.
    fn leave(
        &self,
        program: &Program,
        entry: &Entry,
        out: &[Holder],
        rows: &mut Rows,
    ) -> Result<Vec<String>, String> {
        let stay = entry.who_stays(out);
        if !stay.is_empty() {
            let is_left = self.change_ledger(|ledger| {
                ledger.put_back(entry);
                ledger.leave_to_the_others(entry.key, out)
            })?;
            if is_left == Some(true) {
                // The ledger has it, whatever becomes of the mark.
                let _ = program.mark(&entry.trace(stay.clone()));
                return Ok(stay);
            }
        }
        program.release(entry.change)?;
        // Whoever asked for the lock since then keeps the entry, and locks
        // the file again.
        if let Err(error) = self.let_go(entry.key, &entry.holders) {
            rows.note(error);
        }
        Ok(Vec::new())
    }

    #[cfg(unix)]
    fn is_one_owners(&self, program: &Program, names: &[String], home: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let Ok(metadata) = std::fs::metadata(home) else {
            return false;
        };
        let mut homes = (self.homes)();
        homes.push(home.to_path_buf());
        homes.extend(home.parent().map(Path::to_path_buf));
        super::places::is_one_owners(
            program.owner,
            metadata.uid(),
            super::places::any_in_a_home(names, &homes),
        )
    }

    #[cfg(target_os = "windows")]
    fn is_one_owners(&self, _program: &Program, names: &[String], home: &Path) -> bool {
        super::places::are_in_one_profile(names, home)
    }
}

/// What is read of a file, and of its entry, to decide what is done with it.
struct Seen {
    state: State,
    /// What it carries of ours, where that is believed.
    trace: Option<Trace>,
    ledger: Arc<Ledger>,
    /// Why the ledger, which is there, could not be read: who holds the file
    /// is not known then.
    unread: Option<String>,
    /// There is no ledger.
    is_gone: bool,
    /// The entry of the file.
    recorded: Option<Entry>,
    /// The entry of another file, which is elsewhere by now: this one took
    /// its place, and has its lock.
    copy_of: Option<Entry>,
}

/// `detail` with the other names of the file it is about.
fn also_named(detail: &str, other_names: &[String]) -> String {
    match (detail, other_names) {
        (_, []) => detail.to_string(),
        ("", names) => format!("{QUARANTINE_ALSO_NAMED}{}", names.join(", ")),
        (_, names) => format!("{detail}; {QUARANTINE_ALSO_NAMED}{}", names.join(", ")),
    }
}

/// Why a program of another account than the user the request is for is not
/// locked: it is in the home of another user, or it is not where the plan
/// names programs installed for every user. `None` for that user's own.
#[cfg(unix)]
fn another_owners(
    program: &Program,
    path: &str,
    resolved: &Resolved,
    home: &Path,
) -> Option<&'static str> {
    use super::places::{is_for_everybody, is_in_another_home};
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = std::fs::metadata(home) else {
        return Some(ANOTHER_HOME);
    };
    let home_owner = metadata.uid();
    if program.owner == home_owner {
        return None;
    }
    let owners_home = crate::secret_store::account_home_dir(program.owner);
    if is_in_another_home(
        Path::new(path),
        program.owner,
        home,
        home_owner,
        owners_home.as_deref(),
    ) {
        Some(ANOTHER_HOME)
    } else {
        (!is_for_everybody(path, &resolved.for_everybody)).then_some(NOT_FOR_EVERYBODY)
    }
}

/// On Windows a program is another user's when it is under the profiles
/// folder and not in this profile, nor in the one every user shares.
#[cfg(target_os = "windows")]
fn another_owners(
    _program: &Program,
    path: &str,
    _resolved: &Resolved,
    home: &Path,
) -> Option<&'static str> {
    use super::places::comparable;
    let path = comparable(path);
    let folder = |path: &Path| {
        format!(
            "{}/",
            comparable(&path.to_string_lossy()).trim_end_matches('/')
        )
    };
    let profiles = home.parent().map(folder)?;
    let is_another_users = path.starts_with(&profiles)
        && !path.starts_with(&folder(home))
        && !path.starts_with(&format!("{profiles}public/"));
    is_another_users.then_some(ANOTHER_HOME)
}

/// What an order does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Task {
    /// Reads the state of every launch program of the agents.
    Check,
    /// The same, and locks what is runnable.
    Lock,
    /// Removes the locks of the agents.
    Release,
    /// Removes every lock.
    ReleaseAll,
    /// Removes the locks nobody confirms.
    Upkeep,
}

/// One part of an order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    /// The home the request names: the places of the plans for its user, and
    /// what the ledger holds of that home.
    Asked,
    /// What the ledger holds of another home.
    Entries(String),
    /// What the ledger holds of a home, and the marks at the places under it.
    Home(String),
    /// The marks at the places outside the homes.
    Outside,
}

/// Which orders wait for each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    /// The orders for the agents of a home.
    Agents,
    Everything,
    Upkeep,
    /// The list of the homes of the machine.
    Homes,
}

/// An order made ready: what is asked, and what of the ledger it is about.
pub(super) struct Order {
    task: Task,
    agents: Vec<String>,
    images: Vec<PathBuf>,
    /// The home the request names.
    home: String,
    /// The entries it is about, each with those holders only: its agents, or
    /// those to release.
    entries: Vec<Entry>,
    /// The other holders of each, by its key, as they were by then.
    others: HashMap<u64, Vec<Holder>>,
    parts: Vec<Part>,
    /// Why nothing can be locked.
    unopened: Option<String>,
    /// The number of the last release that was asked for before this order.
    after: u64,
    /// Nothing says of a lock that is in no entry that there is none.
    may_miss_a_lock: bool,
    /// The ledger that was lost, when the marks of what it held have not been
    /// looked for yet.
    loss: Option<Loss>,
    /// Since when the upkeep waits for those who hold what a lost ledger held.
    waits_since: Option<u64>,
    /// What was found while it was made ready.
    rows: Rows,
}

/// Lists the homes of the machine, or says why it could not.
type Homes<'a> = &'a dyn Fn() -> Result<Vec<PathBuf>, String>;

/// Makes a request ready. An error: the answer, when it cannot be carried
/// out.
pub(super) fn prepare(
    request: &AgentQuarantineRequest,
    context: &Context,
    homes: Homes,
) -> Result<Order, AgentQuarantineReport> {
    let mut order = Order {
        task: match request.action {
            AgentQuarantineAction::Verify => Task::Check,
            AgentQuarantineAction::Apply => Task::Lock,
            AgentQuarantineAction::Revert => Task::Release,
            AgentQuarantineAction::RevertAll => Task::ReleaseAll,
        },
        agents: agents_of(request),
        images: request
            .images
            .iter()
            .take(MAX_IMAGES)
            .map(|image| PathBuf::from(image.trim()))
            .collect(),
        home: home_text(&request.home),
        entries: Vec::new(),
        others: HashMap::new(),
        parts: vec![Part::Asked],
        unopened: None,
        after: 0,
        may_miss_a_lock: false,
        loss: None,
        waits_since: None,
        rows: Rows::default(),
    };
    if order.task == Task::ReleaseAll {
        order.pick_everything(context, homes);
        return Ok(order);
    }
    if order.home.is_empty() || !Path::new(&order.home).is_absolute() {
        return Err(AgentQuarantineReport::unmeasured(NO_HOME));
    }
    let agents = order.agents.clone();
    let is_asked = |holder: &Holder| agents.contains(&holder.agent);
    if order.task == Task::Release {
        // The marks on the files are looked for also without a ledger. One
        // that is there and cannot be changed is an error: a release it does
        // not record would be undone by nobody.
        order
            .mark_to_release(context, |_| {}, is_asked)
            .map_err(|error| AgentQuarantineReport::unmeasured(&error))?;
    } else {
        order.read_entries(context, is_asked);
    }
    for entry in &order.entries {
        let part = Part::Entries(entry.home.clone());
        if entry.home != order.home && !order.parts.contains(&part) {
            order.parts.push(part);
        }
    }
    Ok(order)
}

/// Makes ready the release of what nobody confirmed for
/// [`AGENT_QUARANTINE_UNCONFIRMED_MAX`], of what was to be released and was
/// not there or could not be, and of the files that carry a mark of this
/// account and are in no entry. `None` where this account never locked a
/// file.
pub(super) fn prepare_upkeep(
    context: &Context,
    homes: Homes,
) -> Result<Option<Order>, AgentQuarantineReport> {
    let mut order = Order {
        task: Task::Upkeep,
        agents: Vec::new(),
        images: Vec::new(),
        home: String::new(),
        entries: Vec::new(),
        others: HashMap::new(),
        parts: Vec::new(),
        unopened: None,
        after: 0,
        may_miss_a_lock: false,
        loss: None,
        waits_since: None,
        rows: Rows::default(),
    };
    if !context.ledger.as_ref().is_some_and(LedgerPlace::exists) {
        return Ok(None);
    }
    let now = context.now;
    let correct = |holder: &mut Holder| {
        if holder.confirmed_at > now + seconds(CLOCK_TOLERANCE) {
            // Written under a clock that ran ahead: the time counts from
            // now, or the lock would outlive its owner by that much.
            holder.confirmed_at = now;
        }
    };
    let is_overdue = |holder: &Holder| {
        now.saturating_sub(holder.confirmed_at) >= seconds(AGENT_QUARANTINE_UNCONFIRMED_MAX)
    };
    let mut known = order
        .mark_to_release(context, correct, is_overdue)
        .map_err(|error| AgentQuarantineReport::unmeasured(&error))?;
    if order.loss.is_some() && !order.waits_for_holders(context) {
        known.extend(order.list(homes));
    }
    order.part_by_home(known);
    Ok(Some(order))
}

/// Runs a request in this thread, one part after the other.
#[cfg(test)]
pub(super) fn run(request: &AgentQuarantineRequest, context: &Context) -> AgentQuarantineReport {
    match prepare(request, context, &|| Ok((context.homes)())) {
        Ok(order) => order.run_all(context),
        Err(report) => report,
    }
}

/// Runs the upkeep in this thread, one part after the other.
#[cfg(test)]
pub(super) fn release_unconfirmed(context: &Context) -> AgentQuarantineReport {
    match prepare_upkeep(context, &|| Ok((context.homes)())) {
        Ok(Some(order)) => order.run_all(context),
        Ok(None) => AgentQuarantineReport::nothing(),
        Err(report) => report,
    }
}

impl Order {
    #[cfg(test)]
    pub(super) fn run_all(&self, context: &Context) -> AgentQuarantineReport {
        let answers = (0..self.parts.len())
            .map(|at| self.run(at, context))
            .collect();
        self.finish(answers, context)
    }

    /// `RevertAll`: every lock the ledger or a mark on a file names, for
    /// every user of the machine.
    fn pick_everything(&mut self, context: &Context, homes: Homes) {
        let mut known = match self.mark_to_release(context, |_| {}, |_| true) {
            Ok(known) => known,
            Err(error) => {
                // Nobody may be left to ask again: what can still be read of
                // the ledger is released, and so are the marks. What only the
                // ledger knows counts as not released.
                let place = context.ledger.as_ref();
                let file = place.map(LedgerPlace::file).unwrap_or_default();
                self.rows
                    .add("", &file.to_string_lossy(), QUARANTINE_FAILED, error);
                self.may_miss_a_lock = true;
                let ledger = place.map(|place| place.read().0).unwrap_or_default();
                self.pick(ledger.entries, |_| true);
                ledger.homes
            }
        };
        known.extend(self.list(homes));
        self.part_by_home(known);
    }

    /// The homes of the machine. One that could not be listed may hold a lock
    /// only its file tells of.
    fn list(&mut self, homes: Homes) -> Vec<String> {
        match homes() {
            Ok(homes) => homes
                .iter()
                .map(|home| home_text(&home.to_string_lossy()))
                .collect(),
            Err(error) => {
                self.rows.is_partial = true;
                self.rows
                    .not_looked_at("the homes of this machine", &error, self.may_miss_a_lock);
                Vec::new()
            }
        }
    }

    /// A part for each home, those of the entries first, and one for the
    /// places outside them.
    fn part_by_home(&mut self, homes: Vec<String>) {
        let of_entries = self.entries.iter().map(|entry| entry.home.clone());
        let mut seen = HashSet::new();
        self.parts = of_entries
            .chain(homes)
            .filter(|home| seen.insert(home.clone()))
            .map(Part::Home)
            .chain([Part::Outside])
            .collect();
    }

    /// Reads which entries the order is about. A lock confirms them in the
    /// same step, where anything may be locked: what an earlier release did
    /// not reach is no longer to be released.
    fn read_entries(&mut self, context: &Context, is_asked: impl Fn(&Holder) -> bool) {
        let confirmed: Vec<&String> = self
            .agents
            .iter()
            .filter(|agent| context.may_lock(agent))
            .collect();
        let now = context.now;
        let confirm = |ledger: &mut Ledger| {
            let holders = ledger.entries.iter_mut().flat_map(|e| &mut e.holders);
            for holder in holders.filter(|holder| confirmed.contains(&&holder.agent)) {
                let is_old = holder.confirmed_at > now
                    || now - holder.confirmed_at >= seconds(CONFIRM_AGAIN);
                if is_old {
                    holder.confirmed_at = now;
                    holder.asked = ledger.releases.next();
                }
            }
            ledger.clone()
        };
        let (ledger, note) = match &context.ledger {
            Some(place) if self.task == Task::Lock => match place.change(confirm) {
                Ok(changed) => {
                    if let Err(error) = changed.written {
                        self.unopened = Some(place.not_kept(&error));
                    }
                    (changed.value, changed.note)
                }
                Err(error) => {
                    self.unopened = Some(place.not_kept(&error));
                    place.read()
                }
            },
            Some(place) => place.read(),
            None => {
                self.unopened = Some(NO_LEDGER.to_string());
                Default::default()
            }
        };
        if let Some(note) = note {
            self.rows.note(note);
        }
        self.after = ledger.releases.last;
        self.pick(ledger.entries, is_asked);
    }

    fn pick(&mut self, entries: Vec<Entry>, is_picked: impl Fn(&Holder) -> bool) {
        for mut entry in entries {
            let holders = std::mem::take(&mut entry.holders);
            let (picked, others) = holders.into_iter().partition(&is_picked);
            entry.holders = picked;
            if !entry.holders.is_empty() {
                self.others.insert(entry.key, others);
                self.entries.push(entry);
            }
        }
    }

    /// Marks the holders that are to be released, at once and before any
    /// file is looked at: whatever keeps this order from a file, the release
    /// is known, and made later. Returns the homes the ledger knows. An
    /// error: a ledger is there and cannot be changed.
    fn mark_to_release(
        &mut self,
        context: &Context,
        correct: impl Fn(&mut Holder),
        is_to_be_released: impl Fn(&Holder) -> bool,
    ) -> Result<Vec<String>, String> {
        let Some(place) = context.ledger.as_ref().filter(|place| place.exists()) else {
            return Ok(Vec::new());
        };
        // As they were, in case the change is not written.
        let mut before = Vec::new();
        let changed = place
            .change(|ledger| {
                before = ledger.entries.clone();
                match self.task {
                    Task::Release => {
                        let known = |agent: &&String| {
                            context.plans.contains_key(*agent)
                                || before.iter().any(|entry| entry.holder(agent).is_some())
                        };
                        for agent in self.agents.iter().filter(known) {
                            ledger.releases.ask_for(agent);
                        }
                    }
                    Task::ReleaseAll => ledger.releases.ask_for_everything(),
                    _ => {}
                }
                if let (Task::Upkeep, Some(loss)) = (self.task, &mut ledger.loss) {
                    let is_ahead = |at: &u64| *at > context.now + seconds(CLOCK_TOLERANCE);
                    let found_at = loss.found_at.filter(|at| !is_ahead(at));
                    loss.found_at = Some(found_at.unwrap_or(context.now));
                }
                for holder in ledger.entries.iter_mut().flat_map(|e| &mut e.holders) {
                    correct(holder);
                    if is_to_be_released(holder) {
                        holder.confirmed_at = 0;
                    }
                }
                ledger.clone()
            })
            .map_err(|error| place.not_kept(&error))?;
        if let Some(note) = changed.note {
            self.rows.note(note);
        }
        let ledger = changed.value;
        self.may_miss_a_lock = ledger.lost_one;
        self.loss = ledger.loss.clone();
        if self.task == Task::Upkeep {
            self.wait(place, context);
        }
        let entries = match changed.written {
            Ok(()) => ledger.entries,
            Err(error) => {
                // The files are released all the same: without a word in the
                // ledger, as it is on the disk.
                self.rows.note(place.not_kept(&error));
                before
            }
        };
        self.pick(entries, is_to_be_released);
        Ok(ledger.homes)
    }

    /// For each part, what other orders it waits for, and which home.
    pub(super) fn keys(&self) -> Vec<Key> {
        let kind = match self.task {
            Task::Check | Task::Lock | Task::Release => Kind::Agents,
            Task::ReleaseAll => Kind::Everything,
            Task::Upkeep => Kind::Upkeep,
        };
        self.parts
            .iter()
            .map(|part| match part {
                Part::Asked => (kind, self.home.clone()),
                Part::Entries(home) | Part::Home(home) => (kind, home.clone()),
                Part::Outside => (kind, String::new()),
            })
            .collect()
    }

    /// The entries of one home.
    fn entries_of<'a>(&'a self, home: &'a str) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries.iter().filter(move |entry| entry.home == home)
    }

    /// Carries out one part. An error: nothing could be read.
    pub(super) fn run(&self, at: usize, context: &Context) -> Result<Rows, String> {
        let mut rows = Rows::default();
        match (self.task, &self.parts[at]) {
            (Task::Check | Task::Lock, Part::Asked) => {
                let home = home_to_read(&self.home)?;
                self.check(&self.home, &home, true, context, &mut rows);
            }
            (Task::Check | Task::Lock, Part::Entries(home)) => {
                // As it is named, when it is away.
                let real = home_to_read(home).unwrap_or_else(|_| PathBuf::from(home));
                self.check(home, &real, false, context, &mut rows);
            }
            (_, Part::Asked) => {
                let home = home_to_read(&self.home)?;
                self.release(&home, context, &mut rows);
            }
            (_, Part::Entries(home)) => {
                let away = self.release_entries(home, context, &mut rows);
                away.tell(self, &mut rows);
            }
            (_, Part::Home(home)) => {
                let away = self.release_entries(home, context, &mut rows);
                let real = home_to_read(home);
                // It may be back later: a folder without anything in it is
                // where a volume is mounted.
                let holds_something = |home: &PathBuf| {
                    std::fs::read_dir(home).is_ok_and(|mut entries| entries.next().is_some())
                };
                rows.is_partial |= !real.as_ref().is_ok_and(holds_something);
                let real = real.unwrap_or_else(|_| PathBuf::from(home));
                self.release_marks(Within::Home(&real), away, context, &mut rows);
            }
            (_, Part::Outside) => {
                self.release_marks(Within::Outside, AwayEntries::default(), context, &mut rows);
            }
        }
        Ok(rows)
    }

    /// The report of the whole order, from what each part gave: its rows, or
    /// why there are none.
    pub(super) fn finish(
        &self,
        answers: Vec<Result<Rows, String>>,
        context: &Context,
    ) -> AgentQuarantineReport {
        let mut rows = self.rows.clone();
        for (part, answer) in self.parts.iter().zip(answers) {
            let reason = match answer {
                Ok(found) => {
                    rows.merge(found);
                    continue;
                }
                Err(reason) => reason,
            };
            rows.is_partial = true;
            match part {
                Part::Asked => return AgentQuarantineReport::unmeasured(&reason),
                Part::Entries(home) | Part::Home(home) => {
                    let mut entries = self.entries_of(home).peekable();
                    if entries.peek().is_none() {
                        rows.not_looked_at(home, &reason, self.may_miss_a_lock);
                    }
                    for entry in entries {
                        self.tell(entry, &entry.path, QUARANTINE_FAILED, &reason, &mut rows);
                    }
                }
                Part::Outside => {
                    rows.not_looked_at("the programs of every user", &reason, self.may_miss_a_lock)
                }
            }
        }
        let is_left = |file: &AgentQuarantineFile| file.state == QUARANTINE_FAILED;
        let looked_everywhere = !rows.is_partial && !rows.files.iter().any(is_left);
        let place = context.ledger.as_ref().filter(|place| place.exists());
        if let (Task::Upkeep, Some(_), Some(place), false) = (
            self.task,
            &self.loss,
            place,
            self.waits_for_holders(context),
        ) {
            // A loss after this one begins a wait of its own.
            if let Err(error) = place.wait_since(None) {
                rows.note(place.not_kept(&error));
            }
            let made_up_for = |ledger: &mut Ledger| {
                if ledger.loss == self.loss {
                    ledger.loss = None;
                }
            };
            if looked_everywhere {
                if let Err(error) = context.change_ledger(made_up_for) {
                    rows.note(error);
                }
            }
        }
        if let (Task::Release | Task::ReleaseAll, Some(place)) = (self.task, place) {
            if self.task == Task::ReleaseAll && !rows.files.iter().any(is_left) {
                if let Err(error) = place.remove_if_empty() {
                    rows.note(place.not_kept(&error));
                }
            }
            for copy in place.copies_with_more() {
                let copy = copy.to_string_lossy();
                if self.task == Task::ReleaseAll {
                    rows.add("", &copy, QUARANTINE_FAILED, DAMAGED_LEDGER);
                } else {
                    rows.note(format!("{copy}: {DAMAGED_LEDGER}"));
                }
            }
        }
        rows.report()
    }

    /// The rows of an entry: one for each agent the request names, one for
    /// the file where the order names none.
    fn tell(&self, entry: &Entry, path: &str, state: &str, detail: &str, rows: &mut Rows) {
        let of_a_request = !matches!(self.task, Task::ReleaseAll | Task::Upkeep);
        let most = if of_a_request { usize::MAX } else { 1 };
        for holder in entry.holders.iter().take(most) {
            rows.add(&holder.agent, path, state, detail);
        }
    }

    /// Reads the state of the programs of the agents, and locks what is
    /// runnable when that was asked for: those the ledger holds of the home
    /// `named`, and, `with_places`, those the plans name for its user.
    fn check(
        &self,
        named: &str,
        home: &Path,
        with_places: bool,
        context: &Context,
        rows: &mut Rows,
    ) {
        let applies = self.task == Task::Lock;
        let Reading {
            ledger: before,
            unread,
            ..
        } = context.ledger_now();
        if let Some(reason) = unread {
            rows.note(reason);
        }
        let mut without_plan = Vec::new();
        let mut not_validated = Vec::new();
        for agent in &self.agents {
            let Some(resolved) = context.resolve(agent, Within::Everywhere(home), rows) else {
                without_plan.push(agent.as_str());
                continue;
            };
            if applies && !resolved.may_lock {
                not_validated.push(agent.as_str());
            }
            let locks = applies && resolved.may_lock;
            let mut turn = Turn {
                context,
                named,
                home,
                resolved: &resolved,
                before: &before,
                locks,
                unopened: self.unopened.as_deref().filter(|_| locks),
                after: self.after,
                rows,
                seen: HashSet::new(),
                files: HashSet::new(),
                at_places: HashSet::new(),
                #[cfg(unix)]
                names: Names::default(),
            };
            if with_places {
                turn.look_at_places(&self.images);
            }
            turn.look_at_entries();
        }
        if !without_plan.is_empty() {
            rows.note(no_plan(&without_plan));
        }
        if !not_validated.is_empty() {
            rows.note(format!(
                "the quarantine plan is not validated on this platform, nothing is locked: {}",
                not_validated.join(", ")
            ));
        }
    }

    /// Begins the step on a file that is to be released. Who holds it has to
    /// be known, but for a release of everything. The upkeep, which asks for
    /// no agent by its name, began with a ledger, and goes by no other word:
    /// of a file with nothing of ours on it none is needed. Another order
    /// released it, and removed the ledger that held nothing more.
    fn begin(&self, program: &Program, context: &Context) -> Result<(Option<Step>, Seen), String> {
        let (step, seen) = context.begin(program, false)?;
        match &seen.unread {
            Some(reason) if self.task != Task::ReleaseAll => Err(reason.clone()),
            None if self.task == Task::Upkeep
                && seen.is_gone
                && (seen.state.is_locked || seen.state.trace.is_some()) =>
            {
                Err(RECORD_LOST.to_string())
            }
            _ => Ok((step, seen)),
        }
    }

    /// `Revert`, for the home the request names: the locks the ledger holds
    /// of the agents there, then those only their files tell of.
    fn release(&self, home: &Path, context: &Context, rows: &mut Rows) {
        let mut away = self.release_entries(&self.home, context, rows);
        let released: HashSet<&str> = self
            .entries_of(&self.home)
            .map(|entry| entry.path.as_str())
            .collect();
        let mut files = HashSet::new();
        let mut not_ours = NotOurs::default();
        let mut without_plan = Vec::new();
        for agent in &self.agents {
            let Some(resolved) = context.resolve(agent, Within::Everywhere(home), rows) else {
                without_plan.push(agent.as_str());
                continue;
            };
            let not_looked_at =
                |rows: &mut Rows, why: &str| rows.note(not_looked_at_for_a_lock(agent, why));
            for (_, why) in resolved.unread() {
                not_looked_at(rows, why);
            }
            for place in resolved.every_path().iter().chain(&self.images) {
                let program = match context.open_place(place) {
                    Ok(program) => program,
                    Err(NotOpened::Missing) | Err(NotOpened::NotAFile(_)) => continue,
                    Err(NotOpened::LinkOnTheWay) => {
                        not_looked_at(rows, LINK_ON_THE_WAY);
                        continue;
                    }
                    Err(NotOpened::Unreadable(error)) => {
                        not_looked_at(rows, &error);
                        continue;
                    }
                };
                if !files.insert(program.identity()) {
                    continue;
                }
                if let Some(entry) = away.take(&program) {
                    self.release_file(&entry, &program, context, rows);
                    continue;
                }
                if entry_of(&self.entries, &program).is_some() {
                    // Released above, or by the part of its home.
                    continue;
                }
                let (_step, seen) = match self.begin(&program, context) {
                    Ok(begun) => begun,
                    Err(error) if error == BUSY || program.trace().is_some() => {
                        rows.add(agent, &program.path, QUARANTINE_FAILED, error);
                        continue;
                    }
                    Err(error) => {
                        not_looked_at(rows, &error);
                        continue;
                    }
                };
                let refused = context.refusal(&program, &program.path, &resolved, home);
                if let Some(entry) = &seen.recorded {
                    // The ledger says whose a lock is before its file does:
                    // only this account writes it.
                    let mut asked = self.agents.iter().filter(|a| entry.holder(a).is_some());
                    if asked.clone().next().is_none() {
                        rows.note(stays_locked(agent, &entry.agents()));
                    }
                    asked.by_ref().for_each(|agent| {
                        rows.add(agent, &program.path, QUARANTINE_LOCKED, LATER_ORDER)
                    });
                } else if seen.may_be_ours() {
                    if let Some(reason) = refused {
                        // The plan of another agent may know it.
                        files.remove(&program.identity());
                        not_ours.add(&seen, &program, agent, reason);
                    } else {
                        self.release_by_mark(&program, &seen, agent, home, context, rows);
                    }
                } else if refused.is_none() && !released.contains(program.path.as_str()) {
                    let detail = match seen.state.is_locked {
                        true => NOT_RUNNABLE,
                        false => "it was not locked",
                    };
                    rows.add(agent, &program.path, QUARANTINE_OPEN, detail);
                }
            }
        }
        if !without_plan.is_empty() {
            rows.note(no_plan(&without_plan));
        }
        not_ours.tell(&files, rows);
        away.tell(self, rows);
    }

    /// Releases the files the ledger holds of the home `named`, a row for each,
    /// and drops from the ledger what is done. What cannot be released now stays
    /// marked, and is released once it can be. Returns the entries whose file
    /// cannot be reached, without a row: [`AwayEntries::tell`].
    fn release_entries(&self, named: &str, context: &Context, rows: &mut Rows) -> AwayEntries {
        let mut away = AwayEntries::default();
        for entry in self.entries_of(named) {
            // Each release is on the disk before the next: what an interruption
            // leaves is released again, which changes nothing.
            let noted = match whereabouts(entry) {
                Whereabouts::Here(program) => {
                    self.release_file(entry, &program, context, rows);
                    if program.path != entry.path {
                        self.release_copy(entry, context, rows);
                    }
                    Ok(())
                }
                Whereabouts::Gone(None) if may_be_put_back(entry, context.now) => {
                    self.tell(
                        entry,
                        &entry.path,
                        QUARANTINE_MISSING,
                        QUARANTINE_GONE,
                        rows,
                    );
                    let noted = |ledger: &mut Ledger| {
                        if !ledger.leave_to_the_others(entry.key, &entry.holders) {
                            set_away(ledger, entry.key, context.now);
                        }
                    };
                    context.change_ledger(noted).map(|_| ())
                }
                Whereabouts::Gone(another) => {
                    match another {
                        None => self.tell(
                            entry,
                            &entry.path,
                            QUARANTINE_MISSING,
                            QUARANTINE_GONE,
                            rows,
                        ),
                        // It has an entry of its own, and a row.
                        Some(another) if entry_of(&self.entries, &another).is_some() => {}
                        Some(another) => self.release_another(entry, &another, context, rows),
                    }
                    context.let_go(entry.key, &entry.holders)
                }
                Whereabouts::Away { state, .. } => {
                    self.leave_unseen(entry, context, rows, |rows| {
                        away.0.push(AwayEntry {
                            entry: entry.clone(),
                            state,
                        });
                        let noted = |ledger: &mut Ledger| set_away(ledger, entry.key, context.now);
                        if let Err(error) = context.change_ledger(noted) {
                            rows.note(error);
                        }
                    })
                }
                Whereabouts::Unreadable(error) => self.leave_unseen(entry, context, rows, |rows| {
                    self.tell(entry, &entry.path, QUARANTINE_FAILED, &error, rows)
                }),
            };
            if let Err(error) = noted {
                rows.note(error);
            }
        }
        away
    }

    /// Releases `entry` where its file cannot be looked at: when another
    /// agent holds the file too, the ledger is all there is to change. If not,
    /// `or_else` says that the lock stays.
    fn leave_unseen(
        &self,
        entry: &Entry,
        context: &Context,
        rows: &mut Rows,
        or_else: impl FnOnce(&mut Rows),
    ) -> Result<(), String> {
        let mut stay = Vec::new();
        let left = context.change_ledger(|ledger| {
            let is_left = ledger.leave_to_the_others(entry.key, &entry.holders);
            stay = ledger
                .entry(entry.key)
                .map(Entry::agents)
                .unwrap_or_default();
            is_left
        });
        if matches!(left, Ok(Some(true))) {
            rows.note(stays_locked(&entry.agents().join(", "), &stay));
        } else {
            or_else(rows);
        }
        left.map(|_| ())
    }

    /// Releases the open file of `entry`, for the holders the entry was
    /// picked with.
    fn release_file(&self, entry: &Entry, program: &Program, context: &Context, rows: &mut Rows) {
        let path = &program.path;
        let (_step, seen) = match self.begin(program, context) {
            Ok(begun) => begun,
            Err(error) => return self.tell(entry, path, QUARANTINE_FAILED, &error, rows),
        };
        if self.task == Task::Upkeep && seen.is_gone {
            return;
        }
        let now = match seen.ledger.entry(entry.key).or(seen.recorded.as_ref()) {
            Some(now) => now.clone(),
            None => match self.as_the_file_says(entry, &seen, context) {
                Ok(now) => now,
                Err((QUARANTINE_LOCKED, _)) if self.task == Task::Upkeep => return,
                Err((state, detail)) => return self.tell(entry, path, state, &detail, rows),
            },
        };
        let (later, out): (Vec<Holder>, Vec<Holder>) =
            entry.holders.iter().cloned().partition(|holder| {
                now.holder(&holder.agent)
                    .is_some_and(|there| there != holder)
            });
        if self.task != Task::Upkeep {
            for holder in later {
                rows.add(&holder.agent, path, QUARANTINE_LOCKED, LATER_ORDER);
            }
        }
        if out.is_empty() {
            return;
        }
        let entry = Entry {
            holders: out,
            ..entry.clone()
        };
        let others = self.held_by_another_entry(&entry, program, &seen.ledger);
        if !others.is_empty() {
            rows.note(stays_locked(&entry.agents().join(", "), &others));
            // An entry goes once nothing is locked by it: the file it was made
            // for may be away, with its lock.
            if entry.is_the_file(program)
                || matches!(whereabouts_of_itself(&entry), Whereabouts::Gone(_))
            {
                if let Err(error) = context.let_go(entry.key, &entry.holders) {
                    rows.note(error);
                }
            }
            return;
        }
        match context.leave(program, &now, &entry.holders, rows) {
            Ok(stay) if !stay.is_empty() => {
                rows.note(stays_locked(&entry.agents().join(", "), &stay));
            }
            Ok(_) if now.change.is_nothing() => {
                self.tell(&entry, path, QUARANTINE_OPEN, NOT_RUNNABLE, rows)
            }
            Ok(_) => {
                let detail = also_named(QUARANTINE_RELEASED, &names_beside(&now, program));
                self.tell(&entry, path, QUARANTINE_OPEN, &detail, rows)
            }
            Err(error) => self.tell(&entry, path, QUARANTINE_FAILED, &error, rows),
        }
    }

    /// Whom `program` is locked for by an entry of its own, where `entry` led to
    /// it as the file that took the place of another (an update): the lock does
    /// not say on every system which entry it is of. A release of everything is
    /// for them too.
    fn held_by_another_entry(
        &self,
        entry: &Entry,
        program: &Program,
        ledger: &Ledger,
    ) -> Vec<String> {
        if self.task == Task::ReleaseAll {
            return Vec::new();
        }
        let is_its_own = |other: &&Entry| {
            other.key != entry.key && other.is_named(&program.path) && other.is_the_file(program)
        };
        let entries = ledger.entries.iter().filter(is_its_own);
        let mut agents: Vec<String> = entries.flat_map(|other| other.who_stays(&[])).collect();
        agents.retain(|agent| entry.holder(agent).is_none());
        agents
    }

    /// The file of `entry` is at another path by now. One that took its place
    /// with its lock (some programs replace a file so that the new one has
    /// the access list of the old) is released with it.
    fn release_copy(&self, entry: &Entry, context: &Context, rows: &mut Rows) {
        let Some(copy) = copy_at_the_path_of(entry) else {
            return;
        };
        let path = &copy.path;
        let (_step, seen) = match self.begin(&copy, context) {
            Ok(begun) => begun,
            Err(error) => return self.tell(entry, path, QUARANTINE_FAILED, &error, rows),
        };
        let now = seen.ledger.entry(entry.key);
        let is_held = now.is_some_and(|now| !now.who_stays(&entry.holders).is_empty());
        // Without a ledger what became of the file itself is not known.
        let is_known = !seen.is_gone || self.task == Task::ReleaseAll;
        if seen.recorded.is_some() || is_held || !is_known || !is_a_copy(entry, &copy) {
            return;
        }
        match copy.release(entry.change) {
            Ok(()) => self.tell(entry, path, QUARANTINE_OPEN, QUARANTINE_RELEASED, rows),
            Err(error) => self.tell(entry, path, QUARANTINE_FAILED, &error, rows),
        }
    }

    /// The entry of an open file that had one when this order was made ready,
    /// `picked`, and has none now: another order released it, or the ledger
    /// was lost since. For whom else it is locked says its mark, and, where it
    /// has none, the ledger as it was. Otherwise a state and a reason.
    fn as_the_file_says(
        &self,
        picked: &Entry,
        seen: &Seen,
        context: &Context,
    ) -> Result<Entry, (&'static str, String)> {
        let mut entry = picked.clone();
        if self.task == Task::ReleaseAll || !seen.state.is_locked {
            return Ok(entry);
        }
        let others = self.others.get(&picked.key).map_or(&[][..], Vec::as_slice);
        match &seen.trace {
            Some(trace) if !picked.is_told_by(trace) => {
                return Err((QUARANTINE_LOCKED, LATER_ORDER.to_string()))
            }
            Some(trace) if !trace.names_nobody() => {
                entry.change = entry.change.with(trace.change);
                let is_another = |agent: &&String| {
                    !self.agents.contains(agent)
                        && picked.holder(agent).is_none()
                        && context.plans.contains_key(*agent)
                };
                let as_it_was = |agent: &String| {
                    let known = others.iter().find(|other| other.agent == *agent);
                    known.cloned().unwrap_or_else(|| Holder {
                        agent: agent.clone(),
                        confirmed_at: context.now,
                        asked: 0,
                    })
                };
                let named = trace.agents.iter().filter(is_another).map(as_it_was);
                entry.holders.extend(named);
            }
            _ if !seen.ledger.lost_one => return Err((QUARANTINE_OPEN, NOT_RUNNABLE.to_string())),
            Some(_) => {
                let detail = format!("{FOR_WHOM_IS_NOT_KNOWN}: {RECORD_LOST}");
                return Err((QUARANTINE_FAILED, detail));
            }
            None => entry.holders.extend_from_slice(others),
        }
        Ok(entry)
    }

    /// The file of `entry` is no more, and `another` is at its path: it is
    /// released where it carries a mark of ours.
    fn release_another(
        &self,
        entry: &Entry,
        another: &Program,
        context: &Context,
        rows: &mut Rows,
    ) {
        let path = &another.path;
        let (_step, seen) = match self.begin(another, context) {
            Ok(begun) => begun,
            Err(error) => return self.tell(entry, path, QUARANTINE_FAILED, &error, rows),
        };
        if let Some(there) = &seen.recorded {
            return rows.note(stays_locked(&entry.agents().join(", "), &there.agents()));
        }
        if self.leaves(&seen, context) {
            return self.tell(entry, path, QUARANTINE_MISSING, QUARANTINE_GONE, rows);
        }
        if !seen.may_be_ours() {
            let detail = match seen.state.is_locked {
                true => NOT_RUNNABLE,
                false => QUARANTINE_REPLACED,
            };
            return self.tell(entry, path, QUARANTINE_OPEN, detail, rows);
        }
        let agent = entry.holders[0].agent.as_str();
        let home = home_to_read(&entry.home).unwrap_or_else(|_| PathBuf::from(&entry.home));
        let mut unnoted = Rows::default();
        let resolved = context.resolve(agent, Within::Nowhere, &mut unnoted);
        let refused = match &resolved {
            Some(resolved) => context.refusal(another, path, resolved, &home),
            None => Some("no plan names it"),
        };
        match refused {
            Some(reason) => {
                let detail = format!("{MARKED}{reason}");
                self.tell(entry, path, QUARANTINE_REFUSED, &detail, rows)
            }
            None => self.release_by_mark(another, &seen, agent, &home, context, rows),
        }
    }

    /// Works out since when the upkeep waits, if it does. Each loss begins the
    /// wait again, for those who had asked again by then: since the first of
    /// them is kept beside the ledger.
    fn wait(&mut self, place: &LedgerPlace, context: &Context) {
        let found_at = self.loss.as_ref().and_then(|loss| loss.found_at);
        let found_at = found_at.filter(|at| {
            context.now.saturating_sub(*at) < seconds(AGENT_QUARANTINE_UNCONFIRMED_MAX)
        });
        self.waits_since =
            found_at.map(|at| place.waits_since().map_or(at, |earlier| earlier.min(at)));
        if let Err(error) = place.wait_since(self.waits_since) {
            self.rows.note(place.not_kept(&error));
        }
    }

    /// Whether those who hold what a lost ledger held may still ask for it
    /// again. However often a ledger is lost, not longer than twice the time
    /// a lock holds without its owner.
    fn waits_for_holders(&self, context: &Context) -> bool {
        self.waits_since.is_some_and(|since| {
            context.now.saturating_sub(since) < 2 * seconds(AGENT_QUARANTINE_UNCONFIRMED_MAX)
        })
    }

    /// Whether the lock on a file no entry holds is left as it is. The upkeep
    /// releases only what this account locked and lost, and what nobody asked
    /// for since. A ledger that was lost while it is at work is the next one's
    /// to wait for.
    fn leaves(&self, seen: &Seen, context: &Context) -> bool {
        let trace = seen.state.trace.as_ref();
        let is_ours = |trace: &Trace| trace.by.is_some() && trace.by == this_account();
        let is_lost_since = seen.ledger.loss.is_some() && seen.ledger.loss != self.loss;
        self.task == Task::Upkeep
            && (is_lost_since || self.waits_for_holders(context) || !trace.is_none_or(is_ours))
    }

    /// Releases a program no entry holds, in the step on it, on the word of
    /// the mark it carries, for those of its agents this order is about.
    /// `agent` is the one whose plan it is locked by like any other.
    fn release_by_mark(
        &self,
        program: &Program,
        seen: &Seen,
        agent: &str,
        home: &Path,
        context: &Context,
        rows: &mut Rows,
    ) {
        let path = &program.path;
        let Some(trace) = &seen.trace else {
            let detail = format!("{MARKED}{MARKED_BY_ANYBODY}");
            return rows.add(agent, path, QUARANTINE_FAILED, detail);
        };
        if let (Task::Release, true, Some(entry)) = (self.task, trace.names_nobody(), &seen.copy_of)
        {
            let mut others = entry.who_stays(&[]);
            others.retain(|other| !self.agents.contains(other));
            if !others.is_empty() {
                return rows.note(stays_locked(agent, &others));
            }
        } else if trace.names_nobody() && self.task == Task::Release {
            let others = self.who_may_hold(program, seen, home, context);
            if !others.is_empty() {
                let others = others.join(", ");
                let detail = format!(
                    "{FOR_WHOM_IS_NOT_KNOWN}: {RECORD_LOST}, and it may be locked for {others}"
                );
                return rows.add(agent, path, QUARANTINE_FAILED, detail);
            }
        }
        let is_asked = |name: &String| self.task != Task::Release || self.agents.contains(name);
        let (mut asked, mut others): (Vec<String>, Vec<String>) =
            trace.agents.iter().cloned().partition(is_asked);
        // One without a plan is asked for by nobody.
        others.retain(|other| context.plans.contains_key(other));
        if others.is_empty() {
            if asked.is_empty() {
                asked.push(agent.to_string());
            }
            if self.task != Task::Release {
                asked.truncate(1);
            }
        }
        let done = if !others.is_empty() {
            rows.note(stays_locked(agent, &others));
            if asked.is_empty() {
                return;
            }
            let lock = Trace {
                agents: others,
                ..trace.clone()
            };
            program.mark(&lock).map(|()| None)
        } else {
            // Whatever its names: one added after the lock keeps no file
            // locked. One that runs as its owner is given no execute bits.
            match program.objection(&[]) {
                Ok(Some(objection)) if objection == SPECIAL_FILE => Err(objection.to_string()),
                Ok(_) => program.release(trace.change).map(|()| Some(())),
                Err(error) => Err(error),
            }
        };
        for agent in &asked {
            match &done {
                Ok(Some(())) => {
                    let detail = match trace.change.is_nothing() {
                        true => NOT_RUNNABLE,
                        false => QUARANTINE_RELEASED,
                    };
                    rows.add(agent, path, QUARANTINE_OPEN, detail)
                }
                Ok(None) => {}
                Err(error) => rows.add(agent, path, QUARANTINE_FAILED, error),
            }
        }
    }

    /// The agents this order does not release whose plans know `program` as
    /// theirs, and that nobody asked to release since the ledger was lost.
    fn who_may_hold(
        &self,
        program: &Program,
        seen: &Seen,
        home: &Path,
        context: &Context,
    ) -> Vec<String> {
        let mut unnoted = Rows::default();
        let mut others: Vec<String> = context.plans.keys().cloned().collect();
        others.retain(|other| {
            !self.agents.contains(other)
                && !seen.ledger.releases.has(other)
                && context
                    .resolve(other, Within::Nowhere, &mut unnoted)
                    .is_some_and(|plan| {
                        plan.may_lock
                            && context
                                .refusal(program, &program.path, &plan, home)
                                .is_none()
                    })
        });
        others
    }

    /// Releases the files in the plans' places `within` that carry a mark of
    /// ours and that no entry holds. `away`: the entries of this part whose
    /// file could not be reached; a place of the plan may lead to it now.
    fn release_marks(
        &self,
        within: Within,
        mut away: AwayEntries,
        context: &Context,
        rows: &mut Rows,
    ) {
        let mut files = HashSet::new();
        let mut not_ours = NotOurs::default();
        for agent in context.plans.keys() {
            let mut unnoted = Rows::default();
            let Some(resolved) = context.resolve(agent, within, &mut unnoted) else {
                continue;
            };
            rows.is_partial |= !resolved.unread().is_empty();
            for place in resolved.every_path() {
                let program = match context.open_place(&place) {
                    Ok(program) => program,
                    Err(error) => {
                        let is_there =
                            matches!(error, NotOpened::Unreadable(_) | NotOpened::LinkOnTheWay);
                        rows.is_partial |= is_there;
                        continue;
                    }
                };
                if program.trace().is_none() || files.contains(&program.identity()) {
                    continue;
                }
                if let Some(entry) = away.take(&program) {
                    files.insert(program.identity());
                    self.release_file(&entry, &program, context, rows);
                    continue;
                }
                // Released by its entry, whatever name of the file a place
                // leads to.
                if entry_of(&self.entries, &program).is_some() {
                    continue;
                }
                let (_step, seen) = match self.begin(&program, context) {
                    Ok(begun) => begun,
                    Err(error) => {
                        files.insert(program.identity());
                        rows.is_partial = true;
                        if self.task != Task::Upkeep {
                            rows.add(agent, &program.path, QUARANTINE_FAILED, error);
                        } else if error != BUSY {
                            rows.note(not_looked_at_for_a_lock(agent, &error));
                        }
                        continue;
                    }
                };
                // What this order did not pick was locked by a later one, or
                // is confirmed.
                if seen.recorded.is_some() || !seen.may_be_ours() {
                    continue;
                }
                if self.leaves(&seen, context) {
                    continue;
                }
                let home = within.home();
                if let Some(reason) = context.refusal(&program, &program.path, &resolved, home) {
                    not_ours.add(&seen, &program, agent, reason);
                    continue;
                }
                files.insert(program.identity());
                self.release_by_mark(&program, &seen, agent, home, context, rows);
            }
        }
        not_ours.tell(&files, rows);
        away.tell(self, rows);
    }
}

fn no_plan(agents: &[&str]) -> String {
    format!("no quarantine plan on this platform: {}", agents.join(", "))
}

fn not_looked_at_for_a_lock(agent: &str, why: &str) -> String {
    format!("a file of {agent} could not be looked at for a lock: {why}")
}

/// The home as the system names it: the evidence and the refusals are read in
/// real paths.
fn home_to_read(home: &str) -> Result<PathBuf, String> {
    match resolve(Path::new(home)) {
        Ok(home) if home.is_dir() => Ok(home),
        _ => Err(HOME_UNREADABLE.to_string()),
    }
}

fn stays_locked(agent: &str, others: &[String]) -> String {
    let others = others.join(", ");
    format!("a file of {agent} stays locked for {others}, which was not released")
}

/// The one of `entries` that is of this open file. Two file systems can have
/// one number one after the other (homes that are mounted at a login), each
/// with a file of one number: only a file at a path of the entry, or in the
/// home of that path, is told by what the entry says. For another one it is
/// looked where the file of the entry is.
fn entry_of<'e>(entries: &'e [Entry], program: &Program) -> Option<&'e Entry> {
    let numbered = || {
        let same = |entry: &&Entry| entry.file_id == program.file_id;
        entries.iter().filter(same)
    };
    let named =
        || numbered().filter(|entry| entry.is_named(&program.path) && entry.is_the_file(program));
    named()
        .find(|entry| entry.born.is_some() && entry.born == program.born())
        .or_else(|| named().next())
        .or_else(|| numbered().find(|entry| was_moved(entry, program)))
        .or_else(|| {
            let mut entries = entries.iter();
            entries.find(|entry| is_a_copy(entry, program) && is_found_for(entry, program))
        })
}

/// Whether `program`, which has the numbers of the file of `entry` and none
/// of its names, is that file.
fn was_moved(entry: &Entry, program: &Program) -> bool {
    let is_in_the_home = |home: PathBuf| {
        let is_in = |path: &str| super::places::is_in(path, &home);
        is_in(&entry.path) && is_in(&program.path)
    };
    (entry.device == program.identity().0
        && entry.is_the_file(program)
        && home_to_read(&entry.home).is_ok_and(is_in_the_home))
        || is_found_for(entry, program)
}

/// Whether `program` is what is found when the file of `entry` is looked for.
fn is_found_for(entry: &Entry, program: &Program) -> bool {
    matches!(whereabouts(entry), Whereabouts::Here(there)
        if there.identity() == program.identity())
}

/// Whether `program`, at the path of `entry`, is a copy of its file, with the
/// mark of this very entry, on a file as [`Context::refusal`] and
/// [`Program::has_its_own_mark`] want it. A home that was put back holds
/// copies, and a file system in layers makes one when a file is changed. On
/// some systems a user changes the time a file was made: that is one too.
/// Where a mark does not say of which entry it is, the path tells: what this
/// entry added is on the file, and it took the place of the one it was added
/// to.
fn is_a_copy(entry: &Entry, program: &Program) -> bool {
    let trace = program.trace();
    entry.path == program.path
        && trace.is_some_and(|trace| entry.is_told_by(&trace) && trace.change == entry.change)
        && program.links() == Ok(1)
        && program.is_locked() == Ok(true)
        && program.has_its_own_mark()
        && is_the_users(entry, program)
}

/// The copy of the file of `entry` that took its place.
fn copy_at_the_path_of(entry: &Entry) -> Option<Program> {
    let program = open(Path::new(&entry.path)).ok()?;
    (!entry.is_the_file(&program) && is_a_copy(entry, &program)).then_some(program)
}

/// Whether the file belongs to the user of the home of `entry`, or to the
/// system account.
#[cfg(unix)]
fn is_the_users(entry: &Entry, program: &Program) -> bool {
    use std::os::unix::fs::MetadataExt;
    let home = std::fs::metadata(&entry.home);
    program.owner == 0 || home.is_ok_and(|home| home.uid() == program.owner)
}

#[cfg(not(unix))]
fn is_the_users(_entry: &Entry, _program: &Program) -> bool {
    true
}

/// An entry whose file could not be reached, and the state a release tells
/// of it.
struct AwayEntry {
    entry: Entry,
    state: &'static str,
}

/// The files of this part that could not be reached.
#[must_use]
#[derive(Default)]
struct AwayEntries(Vec<AwayEntry>);

impl AwayEntries {
    /// The entry of `program`, when a place of the plan led to one of them.
    fn take(&mut self, program: &Program) -> Option<Entry> {
        let is_it =
            |away: &AwayEntry| entry_of(std::slice::from_ref(&away.entry), program).is_some();
        let at = self.0.iter().position(is_it)?;
        Some(self.0.remove(at).entry)
    }

    /// The rows of those that are left: each stays locked, and its entry
    /// stays, marked as to be released.
    fn tell(&self, order: &Order, rows: &mut Rows) {
        for away in &self.0 {
            let entry = &away.entry;
            order.tell(entry, &entry.path, away.state, QUARANTINE_AWAY, rows);
        }
    }
}

/// The marks that are not believed: on files that are locked for no agent.
#[derive(Default)]
struct NotOurs(HashMap<Id, AgentQuarantineFile>);

impl NotOurs {
    fn add(&mut self, seen: &Seen, program: &Program, agent: &str, reason: &str) {
        // The entry of an access list may be anybody's.
        if seen.state.trace.as_ref().is_some_and(Trace::names_nobody) {
            return;
        }
        self.0
            .entry(program.identity())
            .or_insert_with(|| AgentQuarantineFile {
                agent: agent.to_string(),
                path: program.path.clone(),
                state: QUARANTINE_REFUSED.to_string(),
                detail: format!("{MARKED}{reason}"),
            });
    }

    /// Their rows, but for `files`: another plan knew them.
    fn tell(self, files: &HashSet<Id>, rows: &mut Rows) {
        let mut left: Vec<AgentQuarantineFile> = self
            .0
            .into_iter()
            .filter(|(id, _)| !files.contains(id))
            .map(|(_, file)| file)
            .collect();
        left.sort_by(|a, b| a.path.cmp(&b.path));
        rows.files.extend(left);
    }
}

impl Seen {
    /// Whether the mark of the file names all those `agents`, as far as one
    /// can.
    fn is_marked_for(&self, agents: &[String]) -> bool {
        let trace = self.state.trace.as_ref();
        let named = |agent| trace.is_some_and(|trace| trace.agents.contains(agent));
        in_a_mark(agents).iter().all(named)
    }

    /// Whether the file carries a trace of ours. A mark says so itself. The
    /// entry of the access list on Windows is one anybody can add: without a
    /// word in a ledger that is whole, somebody did.
    fn may_be_ours(&self) -> bool {
        let is_told = self.ledger.lost_one || self.copy_of.is_some();
        let trace = self.state.trace.as_ref();
        trace.is_some_and(|trace| !trace.names_nobody() || is_told)
    }

    /// For whom a file without an entry is locked: so says its mark, or the
    /// entry of the file whose place it took.
    fn agents(&self) -> Vec<String> {
        match (&self.trace, &self.copy_of) {
            (Some(trace), Some(entry)) if trace.names_nobody() => entry.who_stays(&[]),
            (Some(trace), _) => trace.agents.clone(),
            (None, _) => Vec::new(),
        }
    }

    /// What was changed on the file before, by the ledger and by its mark.
    fn earlier(&self) -> Option<Change> {
        let trace = self.trace.as_ref();
        match (&self.recorded, trace) {
            (Some(entry), Some(trace)) if !trace.names_nobody() => {
                Some(entry.change.with(trace.change))
            }
            (Some(entry), _) => Some(entry.change),
            (None, Some(_)) if self.state.is_locked && !self.may_be_ours() => {
                Some(Change::DeniedBefore)
            }
            (None, trace) => trace.map(|trace| trace.change),
        }
    }
}

/// The files of the agent that have several names, by what tells them from
/// the others. Each place and each folder is read once, however many files
/// ask for it.
#[cfg(unix)]
#[derive(Default)]
struct Names {
    at_places: Option<HashMap<Id, Vec<String>>>,
    in_folders: HashMap<Id, Vec<PathBuf>>,
    folders: HashSet<PathBuf>,
    looked_at: usize,
}

#[cfg(unix)]
impl Names {
    /// Reads what is below the folder of a package. No link is followed.
    fn read(&mut self, folder: PathBuf) {
        if !self.folders.insert(folder.clone()) {
            return;
        }
        let mut left = MAX_PACKAGE_ENTRIES.min(MAX_PACKAGES_ENTRIES - self.looked_at);
        let mut folders = vec![folder];
        while let Some(folder) = folders.pop().filter(|_| left > 0) {
            for entry in list(&folder, left) {
                left -= 1;
                self.looked_at += 1;
                let path = folder.join(&entry.name);
                if entry.is_folder {
                    folders.push(path);
                } else {
                    self.in_folders
                        .entry(entry.identity)
                        .or_default()
                        .push(path);
                }
            }
        }
    }
}

/// One agent's files in a check or a lock.
struct Turn<'a, 'c> {
    context: &'a Context<'c>,
    /// The home as the ledger names it, and as the system does.
    named: &'a str,
    home: &'a Path,
    resolved: &'a Resolved,
    /// The ledger as it was when this part started: where to look, never what
    /// to decide.
    before: &'a Ledger,
    /// Whether what is runnable is locked, and why it cannot be.
    locks: bool,
    unopened: Option<&'a str>,
    /// The number of the last release that was asked for before the lock.
    after: u64,
    rows: &'a mut Rows,
    /// The paths that gave a row without a program to look at.
    seen: HashSet<String>,
    /// The files looked at: one row for each, whatever its names.
    files: HashSet<Id>,
    /// Those a place of the plan leads to.
    at_places: HashSet<Id>,
    #[cfg(unix)]
    names: Names,
}

impl Turn<'_, '_> {
    fn look_at_places(&mut self, images: &[PathBuf]) {
        let resolved = self.resolved;
        for (folder, why) in resolved.unread() {
            self.unread(&folder.to_string_lossy(), why.as_str());
        }
        for (place, found) in &resolved.places {
            let any_name = place
                .rsplit('/')
                .next()
                .is_some_and(|name| name.contains('*'));
            let origin = if any_name {
                Origin::AnyName
            } else {
                Origin::Plan
            };
            if !self.any_found(&found.paths, origin) && found.unread.is_empty() {
                self.row(place, QUARANTINE_MISSING, "");
            }
        }
        for (command, found) in &resolved.commands {
            if !self.any_found(&found.paths, Origin::Plan) && found.unread.is_empty() {
                self.row(command, QUARANTINE_MISSING, IN_NO_FOLDER);
            }
        }
        if resolved.lock_images {
            for image in images {
                self.look_at(image, Origin::Image);
            }
        }
    }

    /// Looks at the files the ledger holds of the agent and the home. A lock
    /// writes where they are now. Nothing is said here of one that is away:
    /// it stays locked, wherever it is.
    fn look_at_entries(&mut self) {
        let before = self.before;
        let resolved = self.resolved;
        let is_asked =
            |entry: &&Entry| entry.home == self.named && entry.holder(&resolved.agent).is_some();
        let entries: Vec<&Entry> = before.entries.iter().filter(is_asked).collect();
        for entry in entries {
            match whereabouts(entry) {
                Whereabouts::Here(program) => {
                    if program.path != entry.path {
                        // Before the entry is of the other path alone.
                        if let Some(copy) = copy_at_the_path_of(entry) {
                            self.tell(&copy, Origin::Ledger, None);
                        }
                    }
                    if self.tell(&program, Origin::Ledger, Some(entry)).is_some() {
                        self.follow(entry, &program);
                    } else {
                        self.forget(entry);
                    }
                }
                Whereabouts::Gone(None) if may_be_put_back(entry, self.context.now) => {
                    self.note_away(entry)
                }
                Whereabouts::Gone(another) => {
                    if let Some(program) = another {
                        self.tell(&program, Origin::Ledger, None);
                    }
                    self.forget(entry);
                }
                Whereabouts::Away { another, .. } => {
                    if let Some(program) = another {
                        self.tell(&program, Origin::Ledger, None);
                    }
                    self.note_away(entry);
                }
                Whereabouts::Unreadable(error) => self.unread(&entry.path, error),
            }
        }
    }

    /// Looks at every path; whether there was anything at one of them.
    fn any_found(&mut self, paths: &[PathBuf], origin: Origin) -> bool {
        let mut found = false;
        for path in paths {
            found |= self.look_at(path, origin);
        }
        found
    }

    fn row(&mut self, path: &str, state: &str, detail: impl Into<String>) {
        self.rows.add(&self.resolved.agent, path, state, detail);
    }

    /// Changes the ledger where a lock may.
    fn change_ledger(&mut self, change: impl FnOnce(&mut Ledger)) {
        if self.locks && self.unopened.is_none() && !self.context.is_given_up() {
            if let Err(error) = self.context.change_ledger(change) {
                self.rows.note(error);
            }
        }
    }

    /// Takes the agent out of the entry of a file that is no more.
    fn forget(&mut self, entry: &Entry) {
        let mine = entry.holder(&self.resolved.agent).cloned();
        self.change_ledger(|ledger| ledger.let_go(entry.key, mine.as_slice()));
    }

    fn note_away(&mut self, entry: &Entry) {
        if entry.away_since.is_none() {
            let now = self.context.now;
            self.change_ledger(|ledger| set_away(ledger, entry.key, now));
        }
    }

    /// Writes the path a locked file has now: the lock went with the file.
    fn follow(&mut self, entry: &Entry, program: &Program) {
        if entry.path == program.path && entry.away_since.is_none() {
            return;
        }
        let at_a_place = self.at_places.contains(&program.identity())
            || (entry.at_a_place && entry.path == program.path);
        self.change_ledger(|ledger| {
            if let Some(entry) = ledger.entry_mut(entry.key) {
                entry.away_since = None;
                entry.at_a_place = at_a_place;
                entry.other_names.retain(|name| *name != program.path);
                entry.path.clone_from(&program.path);
                entry.folder = program.folder;
            }
        });
    }

    /// The row of a file or a folder that could not be read, once.
    fn unread(&mut self, path: &str, error: impl Into<String>) {
        if self.seen.insert(path.to_string()) {
            self.row(path, QUARANTINE_FAILED, error);
        }
    }

    /// Looks at the file a path names, and locks it when asked to. Whether
    /// there was anything at the path.
    fn look_at(&mut self, path: &Path, origin: Origin) -> bool {
        let program = match self.context.open_place(path) {
            Ok(program) => program,
            Err(NotOpened::Missing) => return false,
            Err(NotOpened::NotAFile(what)) => {
                let path = path.to_string_lossy();
                if origin == Origin::Plan && self.seen.insert(path.to_string()) {
                    self.row(&path, QUARANTINE_REFUSED, what);
                }
                return origin != Origin::AnyName;
            }
            Err(NotOpened::LinkOnTheWay) => {
                self.unread(&path.to_string_lossy(), LINK_ON_THE_WAY);
                return true;
            }
            Err(NotOpened::Unreadable(error)) => {
                self.unread(&path.to_string_lossy(), error);
                return true;
            }
        };
        if origin == Origin::Image && !holds_evidence(&program.path, &self.resolved.needles) {
            // The image of a runtime the agent runs on: not a launch program
            // of the agent.
            return true;
        }
        if origin == Origin::AnyName && is_shared_program(&program_name(&program.path)) {
            return false;
        }
        if origin != Origin::Image {
            self.at_places.insert(program.identity());
        }
        self.tell(&program, origin, None);
        true
    }

    /// The row of an open program, once for each file. `entry` is the entry
    /// of the ledger that led to it. `None`: it is not the agent's.
    fn tell(&mut self, program: &Program, origin: Origin, entry: Option<&Entry>) -> Option<()> {
        if self.files.insert(program.identity()) {
            let (state, detail) = self.judge(program, origin, entry)?;
            self.row(&program.path, state, detail);
        }
        Some(())
    }

    /// The state of one open program, after the lock when one was asked
    /// for. `None`: at the path of a file that was locked is another program
    /// now, which is not the agent's.
    fn judge(
        &mut self,
        program: &Program,
        origin: Origin,
        entry: Option<&Entry>,
    ) -> Option<(&'static str, String)> {
        let with = |state: &'static str, detail: &str| Some((state, detail.to_string()));
        let agent = self.resolved.agent.as_str();
        let path = &program.path;
        let refused = self
            .context
            .refusal(program, path, self.resolved, self.home);
        // Before the step: a package has many files. Not for a file of
        // several names that is locked, unless its lock is to be made again.
        let has_one_name = !program.links().is_ok_and(|links| links > 1);
        let names = match refused {
            None if has_one_name || !self.is_recorded(program) => Some(self.names_of(program)),
            _ => None,
        };
        let locks = self.locks && self.unopened.is_none();
        let (_step, seen) = match self.context.begin(program, locks) {
            Ok(begun) => begun,
            Err(error) => return with(QUARANTINE_FAILED, &error),
        };
        // The entry that led here is the file's, wherever that is by now.
        let recorded = entry
            .and_then(|entry| seen.ledger.entry(entry.key))
            .or(seen.recorded.as_ref())
            .cloned();
        let seen = Seen { recorded, ..seen };
        let is_locked = seen.state.is_locked;
        if let (true, Some(entry)) = (is_locked, &seen.recorded) {
            // Locked by us, says the ledger only we write: whatever a newer
            // plan would say of the file, the lock is there.
            let agents = entry.agents();
            let is_wanted = match entry.holder(agent) {
                // The entry of a copy is made the copy's.
                Some(_) => !seen.is_marked_for(&agents) || !entry.is_the_file(program),
                None => refused.is_none(),
            };
            return match self.hold(program, &seen, &agents, is_wanted, names) {
                Ok(detail) => with(
                    QUARANTINE_LOCKED,
                    &also_named(&detail, &names_beside(entry, program)),
                ),
                Err(error) => with(QUARANTINE_FAILED, &error),
            };
        }
        if let Some(reason) = refused {
            return match origin {
                Origin::Ledger => None,
                _ => with(QUARANTINE_REFUSED, reason),
            };
        }
        let names = names.unwrap_or_else(|| self.names_of(program));
        let other_names = names[1..].to_vec();
        let with = |state: &'static str, detail: &str| {
            Some(match state {
                QUARANTINE_REFUSED => (state, detail.to_string()),
                _ => (state, also_named(detail, &other_names)),
            })
        };
        if is_locked && seen.may_be_ours() {
            // The ledger lost it: the file says itself that it is ours.
            if seen.trace.is_none() {
                return with(QUARANTINE_FAILED, &format!("{MARKED}{MARKED_BY_ANYBODY}"));
            }
            return match self.hold(program, &seen, &seen.agents(), true, Some(names)) {
                Ok(detail) => with(QUARANTINE_LOCKED, &detail),
                Err(error) => with(QUARANTINE_FAILED, &error),
            };
        }
        if !is_locked {
            match program.objection(&names) {
                Ok(None) => {}
                Ok(Some(objection)) => return with(QUARANTINE_REFUSED, objection),
                Err(error) => return with(QUARANTINE_FAILED, &error),
            }
        }
        let ours = seen.recorded.is_some() || (!is_locked && seen.trace.is_some());
        // Another file at a path that was locked: the agent was updated or
        // installed again.
        let replaced = seen
            .ledger
            .entries
            .iter()
            .any(|entry| entry.path == program.path && entry.holder(agent).is_some());
        match self.lock(program, &seen, &names) {
            None if ours => with(QUARANTINE_OPEN, NOT_IN_FORCE),
            None if is_locked => with(QUARANTINE_OPEN, NOT_RUNNABLE),
            None if replaced => with(QUARANTINE_OPEN, QUARANTINE_REPLACED),
            None => with(QUARANTINE_OPEN, ""),
            Some(Ok(())) if ours || replaced => with(QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN),
            Some(Ok(())) => with(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW),
            Some(Err(error))
                if [HARD_LINKED, TOO_MANY_NAMES, SPECIAL_FILE].contains(&error.as_str()) =>
            {
                with(QUARANTINE_REFUSED, &error)
            }
            Some(Err(error)) => with(QUARANTINE_FAILED, &error),
        }
    }

    /// Whether the ledger holds `program`, locked: a look before the step.
    fn is_recorded(&self, program: &Program) -> bool {
        let seen = self.context.look(program);
        seen.is_ok_and(|seen| seen.state.is_locked && seen.recorded.is_some())
    }

    /// What is said of a file that is locked already, for `holders`, or, when
    /// there are none, for nobody knows whom: after a lock for this agent,
    /// where one was asked for and `is_wanted`: to add the agent, or to put
    /// the entry or the mark back. An error: the release for this agent was
    /// asked for meanwhile.
    fn hold(
        &mut self,
        program: &Program,
        seen: &Seen,
        holders: &[String],
        is_wanted: bool,
        names: Option<Vec<String>>,
    ) -> Result<String, String> {
        let agent = self.resolved.agent.as_str();
        let is_known = !holders.is_empty();
        let is_held = !is_known || holders.iter().any(|holder| holder == agent);
        let as_it_is = match is_held {
            true => String::new(),
            false => format!("locked for {}", holders.join(", ")),
        };
        if !self.locks {
            return Ok(as_it_is);
        }
        if let Some(reason) = self.unopened.or(seen.unread.as_deref()) {
            return Ok(match is_held {
                true if !is_known => format!("{FOR_WHOM_IS_NOT_KNOWN}: {reason}"),
                true => format!("not confirmed: {reason}"),
                false => format!("{as_it_is}, not for {agent}: {reason}"),
            });
        }
        if !is_wanted || self.context.is_given_up() {
            return Ok(as_it_is);
        }
        let names = names.unwrap_or_else(|| self.names_of(program));
        match self.lock(program, seen, &names) {
            None | Some(Ok(())) => Ok(String::new()),
            Some(Err(error)) if [RELEASED_MEANWHILE, GIVEN_UP].contains(&error.as_str()) => {
                Err(error)
            }
            // What is to be done about it is the user's.
            Some(Err(error)) if !is_held && error == QUARANTINE_MACOS_REFUSES => Err(error),
            Some(Err(error)) if is_held => Ok(format!("in force, but {error}")),
            Some(Err(error)) => Ok(format!("{as_it_is}, not for {agent}: {error}")),
        }
    }

    /// The names of `program` that are the agent's, its own path first: more
    /// than one only for a file that has several (hard links) and belongs to
    /// one owner, and then those found at the places of the plan and in the
    /// folders its evidence names, each looked at like the first. A lock needs
    /// every name of the file among them.
    fn names_of(&mut self, program: &Program) -> Vec<String> {
        let mut names = vec![program.path.clone()];
        let links = match program.links() {
            Ok(links) if links > 1 => links,
            _ => return names,
        };
        if program.objection(&[]) == Ok(Some(TOO_MANY_NAMES)) {
            return names;
        }
        self.look_for_names(program, links, &mut names);
        if !self.context.is_one_owners(program, &names, self.home) {
            names.truncate(1);
        }
        names
    }

    #[cfg(unix)]
    fn look_for_names(&mut self, program: &Program, links: u64, names: &mut Vec<String>) {
        let id = program.identity();
        let (context, resolved, home) = (self.context, self.resolved, self.home);
        let add = |names: &mut Vec<String>, path: &str| {
            // Looked at again: it was read for all the files at once.
            if !names.iter().any(|name| name == path)
                && context.refusal(program, path, resolved, home).is_none()
                && program.is_at(path)
            {
                names.push(path.to_string());
            }
        };
        let at_places = self.names.at_places.get_or_insert_with(|| {
            let mut found: HashMap<Id, Vec<String>> = HashMap::new();
            for place in resolved.every_path() {
                let Ok(other) = context.open_place(&place) else {
                    continue;
                };
                if other.links().is_ok_and(|links| links > 1) {
                    found.entry(other.identity()).or_default().push(other.path);
                }
            }
            found
        });
        for path in at_places.get(&id).into_iter().flatten() {
            add(names, path);
        }
        if links > names.len() as u64 {
            for folder in evidence_folders(&program.path, &resolved.needles) {
                self.names.read(folder);
            }
            for path in self.names.in_folders.get(&id).into_iter().flatten() {
                add(names, &path.to_string_lossy());
            }
        }
    }

    /// The system lists the names of a file: each is opened, and looked at
    /// like the first.
    #[cfg(target_os = "windows")]
    fn look_for_names(&mut self, program: &Program, _links: u64, names: &mut Vec<String>) {
        for path in program.all_names() {
            let Ok(other) = open(&path) else { continue };
            if other.identity() == program.identity()
                && !names.contains(&other.path)
                && self
                    .context
                    .refusal(&other, &other.path, self.resolved, self.home)
                    .is_none()
            {
                names.push(other.path);
            }
        }
    }

    /// Locks one open program, in the step on it: the ledger first, on the
    /// disk, then the file, then a look at the ledger again. A program that
    /// is locked already is so for this agent as well from then on. `None`
    /// when no lock was asked for.
    fn lock(
        &mut self,
        program: &Program,
        seen: &Seen,
        names: &[String],
    ) -> Option<Result<(), String>> {
        if !self.locks {
            return None;
        }
        if let Some(reason) = self.unopened.or(seen.unread.as_deref()) {
            return Some(Err(reason.to_string()));
        }
        let place = self.context.ledger.as_ref()?;
        Some(self.lock_with(place, program, seen, names))
    }

    fn lock_with(
        &mut self,
        place: &LedgerPlace,
        program: &Program,
        seen: &Seen,
        names: &[String],
    ) -> Result<(), String> {
        let context = self.context;
        if context.is_given_up() {
            return Err(GIVEN_UP.to_string());
        }
        let was_locked = seen.state.is_locked;
        let agent = self.resolved.agent.as_str();
        let holder = |agent: &str| Holder {
            agent: agent.to_string(),
            confirmed_at: context.now,
            // Given with the entry.
            asked: 0,
        };
        // Whom the ledger lost, says the mark: those that can still be
        // released, and that nobody asked to release since.
        let marked = match &seen.recorded {
            None if was_locked => seen.agents(),
            _ => Vec::new(),
        };
        let still_holds = |ledger: &Ledger, other: &str| match &seen.copy_of {
            Some(first) => {
                let holder = ledger.entry(first.key).and_then(|e| e.holder(other));
                holder.is_some_and(|holder| holder.confirmed_at != 0)
            }
            None => !ledger.releases.has(other),
        };
        let known = program.known();
        let entry = Entry {
            key: 0,
            holders: vec![holder(agent)],
            home: self.named.to_string(),
            path: program.path.clone(),
            other_names: names[1..].to_vec(),
            file_id: known.file_id,
            device: known.device,
            handle: known.handle,
            volume: known.volume,
            born: program.born(),
            folder: program.folder,
            at_a_place: self.at_places.contains(&program.identity()),
            change: Program::change_for(&seen.state, seen.earlier()),
            applied_at: context.now,
            away_since: None,
        };
        let key = seen.recorded.as_ref().map(|entry| entry.key);
        let put = place
            .change(|ledger| {
                if ledger.releases.is_asked_since(self.after, agent) {
                    return Err(RELEASED_MEANWHILE);
                }
                let there = key.and_then(|key| ledger.entry(key));
                let was_held = there.is_some_and(|entry| entry.holder(agent).is_some());
                // Whether this order is what the agent has a hold by.
                let is_others = there.is_some()
                    || (!marked.is_empty() && !marked.iter().any(|name| name == agent));
                let is_new = !was_held && (!was_locked || is_others);
                let mut entry = entry.clone();
                entry.holders.extend(
                    marked
                        .iter()
                        .filter(|other| *other != agent && context.plans.contains_key(*other))
                        .filter(|other| still_holds(ledger, other))
                        .map(|other| holder(other)),
                );
                ledger
                    .put(entry, key)
                    .map(|(entry, away)| (entry, away, is_new))
            })
            .map_err(|error| place.not_kept(&error))?;
        let (entry, away, is_new) = put.value.map_err(str::to_string)?;
        put.written.map_err(|error| place.not_kept(&error))?;
        for away in away {
            let detail = match away.at_a_place {
                true => GAVE_WAY,
                false => GAVE_WAY_FOR_GOOD,
            };
            for holder in &away.holders {
                self.rows
                    .add(&holder.agent, &away.path, QUARANTINE_FAILED, detail);
            }
        }
        // What this order asked for, and nothing else, is taken back.
        let mine = entry.holder(agent).cloned();
        (context.before_change)(Path::new(&program.path));
        // The ledger may have been waited for.
        let locked = if context.is_given_up() {
            Err(GIVEN_UP.to_string())
        } else {
            program.lock(&entry.trace(entry.agents()), names, &seen.state)
        };
        let is_locked = locked.is_ok() || program.is_locked() == Ok(true);
        if locked.is_err() && (!is_locked || (was_locked && is_new)) {
            // Nothing was locked for this agent: the ledger says so again.
            if is_new {
                let _ = context.let_go(entry.key, mine.as_slice());
            }
            return locked;
        }
        self.undo_a_lock_too_late(program, &entry, is_new)?;
        if program.born() != entry.born {
            // A file system in layers made a copy of the file to change it.
            let path = Path::new(&program.path);
            let copy = open(path).ok().filter(|copy| is_a_copy(&entry, copy));
            if let Some(copy) = copy {
                context.change_ledger(|ledger| {
                    if let Some(entry) = ledger.entry_mut(entry.key) {
                        entry.is_now(&copy);
                    }
                })?;
            }
        }
        locked
    }

    /// Undoes a lock when, by now, its release was asked for, or nobody waits
    /// for the order any more, and `is_new`: an error says so.
    fn undo_a_lock_too_late(
        &mut self,
        program: &Program,
        entry: &Entry,
        is_new: bool,
    ) -> Result<(), String> {
        let agent = self.resolved.agent.as_str();
        let asked = entry.holder(agent).map(|holder| holder.asked);
        let Reading { ledger, unread, .. } = self.context.ledger_now();
        let there = ledger.entry(entry.key);
        if unread.is_some() || (there.is_none() && !is_new) {
            // The entry was written, and nothing says that a release was
            // asked for since: a file that was locked stays so.
            return Ok(());
        }
        let entry = there.unwrap_or(entry);
        let there = there
            .and_then(|entry| entry.holder(agent))
            .filter(|holder| holder.confirmed_at != 0);
        let Some(mine) = there else {
            // Its entry is the release's to change, which waits for the step.
            let mine = entry.holder(agent).cloned();
            if entry.who_stays(mine.as_slice()).is_empty() {
                program.release(entry.change)?;
            }
            return Err(RELEASED_MEANWHILE.to_string());
        };
        // One that was asked for again since is another order's.
        if self.context.is_given_up() && is_new && Some(mine.asked) == asked {
            self.context
                .leave(program, entry, std::slice::from_ref(mine), self.rows)?;
            return Err(GIVEN_UP.to_string());
        }
        Ok(())
    }
}

fn set_away(ledger: &mut Ledger, key: u64, now: u64) {
    if let Some(entry) = ledger.entry_mut(key) {
        entry.away_since.get_or_insert(now);
    }
}

/// Whether a copy of the file of `entry`, which is no more, may come to its
/// path with its lock (a home that is moved to another disk), and would be
/// found by this entry alone: no place of a plan leads to it, or, on Windows,
/// its lock does not say that it is ours.
fn may_be_put_back(entry: &Entry, now: u64) -> bool {
    let is_recent = |since: u64| now.saturating_sub(since) < seconds(MAY_BE_PUT_BACK);
    (cfg!(windows) || !entry.at_a_place) && entry.away_since.is_none_or(is_recent)
}

/// The names an entry gives its file, without the one the open `program` has.
fn names_beside(entry: &Entry, program: &Program) -> Vec<String> {
    let names = entry.other_names.iter();
    names
        .filter(|name| **name != program.path)
        .cloned()
        .collect()
}

/// Where the file of an entry is now.
enum Whereabouts {
    /// The file itself, open: at its path, or at another one.
    Here(Program),
    /// It is no more. With what is at its path now.
    Gone(Option<Program>),
    /// Nothing says whether the file still is somewhere: its folder is not
    /// there, or another one is in its place. With what is at its path now.
    Away {
        another: Option<Program>,
        /// The state a release tells of it.
        state: &'static str,
    },
    /// Something is at its path, and could not be opened.
    Unreadable(String),
}

/// Looks for the file of `entry`, and, where it is not found, for the copy
/// that took its place.
fn whereabouts(entry: &Entry) -> Whereabouts {
    match whereabouts_of_itself(entry) {
        Whereabouts::Gone(Some(copy))
        | Whereabouts::Away {
            another: Some(copy),
            ..
        } if is_a_copy(entry, &copy) => Whereabouts::Here(copy),
        found => found,
    }
}

/// Looks for the very file: at its path, at another of the names it had, by
/// its number on its file system, and, where that cannot be asked, under
/// another name in its folder.
fn whereabouts_of_itself(entry: &Entry) -> Whereabouts {
    let path = Path::new(&entry.path);
    let (mut another, mut unreadable) = (None, None);
    match open(path) {
        Ok(program) if entry.is_the_file(&program) => return Whereabouts::Here(program),
        Ok(program) => another = Some(program),
        Err(NotOpened::Unreadable(error)) => unreadable = Some(error),
        Err(_) => {}
    }
    let the_file = |path: &Path| open(path).ok().filter(|program| entry.is_the_file(program));
    let by_a_name = entry
        .other_names
        .iter()
        .find_map(|name| the_file(Path::new(name)));
    if let Some(program) = by_a_name {
        return Whereabouts::Here(program);
    }
    let state = match by_number(path, &entry.known()) {
        ByNumber::Found(program) if entry.is_the_file(&program) => {
            return Whereabouts::Here(program)
        }
        #[cfg(unix)]
        ByNumber::Elsewhere(program) if entry.is_the_file(&program) => {
            return Whereabouts::Here(program)
        }
        #[cfg(unix)]
        ByNumber::Elsewhere(_) => QUARANTINE_FAILED,
        // It has the number, and nothing says that it is the file or that it
        // is not: its owner may have taken the mark off.
        ByNumber::Found(program)
            if (entry.born.is_none() || program.born().is_none())
                && program.is_locked() == Ok(true) =>
        {
            QUARANTINE_FAILED
        }
        // Its number is another file's now.
        ByNumber::Found(_) | ByNumber::Gone => return Whereabouts::Gone(another),
        ByNumber::Unknown => QUARANTINE_FAILED,
        #[cfg(unix)]
        ByNumber::NotAllowed => QUARANTINE_MISSING,
    };
    #[cfg(unix)]
    if let Some(program) = in_its_folder(entry).and_then(|path| the_file(&path)) {
        return Whereabouts::Here(program);
    }
    if let Some(error) = unreadable {
        return Whereabouts::Unreadable(error);
    }
    match folder_is_the_same(path.parent().unwrap_or(path), entry.folder, &entry.known()) {
        // Its folder is there without it.
        Some(true) => Whereabouts::Gone(another),
        _ => Whereabouts::Away { another, state },
    }
}

/// The path of the file of `entry` in its folder, by its number.
#[cfg(unix)]
fn in_its_folder(entry: &Entry) -> Option<PathBuf> {
    let folder = Path::new(&entry.path).parent()?;
    list(folder, MAX_FOLDER_ENTRIES)
        .into_iter()
        .find(|there| !there.is_folder && there.identity.1 == entry.file_id)
        .map(|there| folder.join(there.name))
}

#[cfg(unix)]
fn this_account() -> Option<u32> {
    Some(crate::secret_store::effective_uid())
}

#[cfg(not(unix))]
fn this_account() -> Option<u32> {
    None
}

/// The homes of the machine's users: what the system's folder of homes
/// holds, and on Linux the homes of the login accounts elsewhere.
pub(super) fn homes_of_this_machine() -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "macos")]
    let folder = Some(PathBuf::from("/Users"));
    #[cfg(target_os = "linux")]
    let folder = Some(PathBuf::from("/home"));
    #[cfg(target_os = "windows")]
    let folder = crate::model_copies::windows_user_profiles();
    if let Some(entries) = folder.and_then(|folder| std::fs::read_dir(folder).ok()) {
        let is_a_file = |entry: &std::fs::DirEntry| entry.file_type().is_ok_and(|it| it.is_file());
        let entries = entries.flatten().filter(|entry| !is_a_file(entry));
        homes.extend(entries.map(|entry| entry.path()));
    }
    #[cfg(target_os = "linux")]
    if let Ok(accounts) = std::fs::read_to_string("/etc/passwd") {
        homes.extend(login_homes(&accounts));
    }
    #[cfg(unix)]
    homes.extend(crate::secret_store::account_home_dir(
        crate::secret_store::effective_uid(),
    ));
    homes
}

/// The homes of the login accounts of a user database.
#[cfg(target_os = "linux")]
pub(super) fn login_homes(accounts: &str) -> Vec<PathBuf> {
    accounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let uid: u32 = fields.nth(2)?.parse().ok()?;
            let home = PathBuf::from(fields.nth(2)?);
            (crate::account_session::is_login_account_uid(uid)
                && home.is_absolute()
                && home != Path::new("/"))
            .then_some(home)
        })
        .collect()
}
