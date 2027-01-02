//! One pass over the records of an agent.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use serde_json::Value;

use edamame_backend::ai_folder_rule::CanonicalFolder;

use super::always_allowed::AlwaysAllowed;
use super::names::{Argument, Found, Names, Unplaced};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use super::records::{hermes_calls, hermes_outcome};
use super::records::{Event, FileCalls, Named, Outcome, Shape};
use super::stores::{self, Kind, Record};
use super::{
    joined, AgentFolderReading, FolderActs, FolderSource, FolderUse, FoldersNotMeasured, Times,
    FOLDER_WINDOW_DAYS,
};
use crate::agent_transcripts::canonical::{is_absolute_directory, read_small_json};
use crate::agent_transcripts::cline;
use crate::agent_visibility_params::{self, AgentFileAct, AgentFileArgument, AgentFoldersJSON};
use crate::regular_file::ReadFor;

/// What one pass reads before it ends: the next one goes on.
#[derive(Debug, Clone, Copy)]
pub(super) struct Budget {
    pub time: Duration,
    pub bytes: u64,
}

pub(super) const BUDGET: Budget = Budget {
    // The helper gives a pass 35 seconds
    // (`time_limit::HELPER_COLLECTION_LIMIT`).
    time: Duration::from_secs(15),
    bytes: 256 * 1024 * 1024,
};
/// Folders kept for one agent, four times what is sent.
pub(super) const MAX_FOLDERS: usize = 20_000;
/// Names kept of which it is not known whether they are folders.
const MAX_EITHER: usize = MAX_FOLDERS / 4;
/// A record dated later than this after the reading was written with a clock
/// that was ahead: when it was is not known.
const CLOCK_AHEAD: chrono::Duration = chrono::Duration::minutes(5);
/// Longest line parsed.
const MAX_LINE_BYTES: u64 = 16 * 1024 * 1024;
/// Most bytes of one line that are passed over to find its end. Past it, what
/// the record holds by then is given up, and what is added to it is read.
const MAX_LINE_BYTES_PASSED: u64 = 256 * 1024 * 1024;
/// Calls of one record that wait for their result.
const MAX_WAITING: usize = 256;
/// Bytes a file is recognized by.
const HEAD_BYTES: u64 = 1024;
/// A record that starts with a copy of another one is given the copy at once,
/// each line with the time of the copy.
const COPY_TIME: chrono::Duration = chrono::Duration::seconds(5);
/// Longest result of a call looked at in a database.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const MAX_RESULT_BYTES: i64 = 1024 * 1024;
/// Hermes writes the messages of a turn once it has ended, and all of them
/// again when a conversation is shortened: rows this close were written
/// together, and none of their times is the time of the call.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const WRITTEN_TOGETHER_SECONDS: f64 = 2.0;
/// Largest description of a session read.
const MAX_DESCRIPTION_BYTES: u64 = 4 * 1024 * 1024;

/// What is kept of an agent from one pass to the next.
#[derive(Default)]
pub(super) struct Kept {
    /// What the records were read with: other published tools read them
    /// again.
    vocabulary: u64,
    files: HashMap<PathBuf, FileState>,
    databases: HashMap<PathBuf, DatabaseState>,
    folders: HashMap<String, Uses>,
    either: HashMap<String, Either>,
    /// Folders were left out, for want of room or for a name longer than a
    /// list holds, last used then.
    dropped: Option<DateTime<Utc>>,
}

/// How far a file was read.
#[derive(Default)]
struct FileState {
    size: u64,
    modified: Option<SystemTime>,
    offset: u64,
    /// `offset` is inside a line that is too long, this far from its start.
    in_line: u64,
    /// The first bytes, and how many of them.
    head: (u64, u64),
    /// Read to its end, but for a line that is still being written.
    at_end: bool,
    /// A line, or the whole, was not read and will not be.
    gap: bool,
    session: Session,
}

/// Where a session stands at the point its record was read to.
#[derive(Default)]
struct Session {
    directory: Option<String>,
    waiting: VecDeque<Waiting>,
    first_at: Option<DateTime<Utc>>,
    last_at: Option<DateTime<Utc>>,
    /// What is written before is a copy.
    copied_until: Option<DateTime<Utc>>,
    descriptions: u32,
    /// Lines without a time were written after this one.
    undated_after: Option<DateTime<Utc>>,
}

impl Session {
    /// Until when a copy the session starts with was written.
    fn copy_ends(&self) -> Option<DateTime<Utc>> {
        self.first_at?.checked_add_signed(COPY_TIME)
    }
}

/// A call whose result was not read yet.
struct Waiting {
    /// The session, in a database that holds several.
    session: String,
    id: String,
    at: DateTime<Utc>,
    directory: Option<String>,
    named: Vec<Named>,
}

#[derive(Default)]
struct DatabaseState {
    at_end: bool,
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    modified: Option<SystemTime>,
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    last_row: i64,
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    waiting: VecDeque<Waiting>,
}

/// What is known of the use of a folder: what is certain, and what is not.
#[derive(Default, Clone, Copy)]
struct Uses {
    certain: Acts,
    uncertain: Acts,
}

/// The uses of a folder, or of a file, that is not there to be asked which.
struct Either {
    /// The folder it is in.
    above: String,
    uses: Uses,
}

#[derive(Default, Clone, Copy)]
struct Acts {
    read: Option<Times>,
    changed: Option<Times>,
}

impl Acts {
    fn times(&self) -> Option<Times> {
        joined(self.read, self.changed)
    }

    fn forget_before(&mut self, since: DateTime<Utc>) {
        self.read = self.read.filter(|times| times.last >= since);
        self.changed = self.changed.filter(|times| times.last >= since);
    }

    fn and(self, other: Self) -> Self {
        Self {
            read: joined(self.read, other.read),
            changed: joined(self.changed, other.changed),
        }
    }

    fn listed(self) -> Option<FolderActs> {
        self.times().map(|_| FolderActs {
            read: self.read,
            changed: self.changed,
            source: FolderSource::Record,
        })
    }
}

impl Uses {
    fn add(&mut self, act: AgentFileAct, at: DateTime<Utc>, certain: bool) {
        let acts = if certain {
            &mut self.certain
        } else {
            &mut self.uncertain
        };
        let times = match act {
            AgentFileAct::Read => &mut acts.read,
            AgentFileAct::Change | AgentFileAct::Remove => &mut acts.changed,
        };
        *times = joined(*times, Some(Times::at(at)));
    }

    fn and(self, other: Self) -> Self {
        Self {
            certain: self.certain.and(other.certain),
            uncertain: self.uncertain.and(other.uncertain),
        }
    }

    fn none_certain(self) -> Self {
        Self {
            certain: Acts::default(),
            uncertain: self.certain.and(self.uncertain),
        }
    }

    /// Without what is before `since`; whether anything is left.
    fn forget_before(&mut self, since: DateTime<Utc>) -> bool {
        self.certain.forget_before(since);
        self.uncertain.forget_before(since);
        self.last().is_some()
    }

    fn last(&self) -> Option<DateTime<Utc>> {
        joined(self.certain.times(), self.uncertain.times()).map(|times| times.last)
    }
}

/// What is kept for one agent of one home.
#[derive(Default)]
struct Place {
    kept: Box<Kept>,
    /// A pass has taken it.
    taken: bool,
}

/// By agent and home.
static KEPT: Lazy<undeadlock::CustomDashMap<(String, String), Place>> =
    Lazy::new(|| undeadlock::CustomDashMap::new("agent_folder_records"));

/// A pass that has taken what is kept, and gives it back when it ends.
struct Running {
    key: (String, String),
    kept: Box<Kept>,
}

impl Running {
    /// `None` while another pass has it.
    fn start(key: (String, String)) -> Option<Self> {
        let mut place = KEPT.entry(key.clone()).or_default();
        if place.taken {
            return None;
        }
        place.taken = true;
        let kept = std::mem::take(&mut place.kept);
        Some(Self { key, kept })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut place = KEPT.entry(self.key.clone()).or_default();
        place.taken = false;
        // A pass that failed in the middle leaves nothing to go on from.
        if !std::thread::panicking() {
            place.kept = std::mem::take(&mut self.kept);
        }
    }
}

/// The folders `agent` used in the last [`FOLDER_WINDOW_DAYS`] days, from its
/// records under `home`. The first pass after a start reads the whole window,
/// the next ones what was added. An error when a pass over the same records
/// still runs.
///
/// Blocking: a caller that must answer in time runs it under
/// `agent_transcripts::time_limit::within`.
pub fn read_agent_folders(agent: &str, home: &Path) -> anyhow::Result<AgentFolderReading> {
    let agent = agent.trim().to_ascii_lowercase();
    let published = agent_visibility_params::agent_folders();
    let key = (agent.clone(), home.to_string_lossy().into_owned());
    let Some(mut running) = Running::start(key) else {
        anyhow::bail!("a reading of this agent's folders has not ended");
    };
    Ok(read(
        &agent,
        Names::new(home),
        published.as_ref(),
        &mut running.kept,
        Utc::now(),
        BUDGET,
    ))
}

pub(super) fn read(
    agent: &str,
    names: Option<Names>,
    published: Option<&AgentFoldersJSON>,
    kept: &mut Kept,
    now: DateTime<Utc>,
    budget: Budget,
) -> AgentFolderReading {
    let since = now - chrono::Duration::days(FOLDER_WINDOW_DAYS);
    let mut reading = AgentFolderReading {
        agent: agent.to_string(),
        not_measured: Some(FoldersNotMeasured::NoReader),
        complete: false,
        truncated: false,
        since,
        read_at: now,
        folders: Vec::new(),
        records: 0,
        unread_records: 0,
        bytes_read: 0,
    };
    let (Some(names), Some(published)) = (names, published) else {
        return reading;
    };
    let Some(tools) = published.file_calls.get(agent) else {
        return reading;
    };
    if tools.is_empty() {
        reading.not_measured = Some(FoldersNotMeasured::NoFileInRecords);
        return reading;
    }
    let Some(listed) = stores::records(agent, &names, since.into()) else {
        return reading;
    };

    let mounts = published.machine_mounts.get(agent);
    let vocabulary = fingerprint(format!("{tools:?}{mounts:?}").as_bytes());
    if kept.vocabulary != vocabulary {
        *kept = Kept {
            vocabulary,
            ..Kept::default()
        };
    }
    let known: HashSet<&PathBuf> = listed.records.iter().map(|record| &record.path).collect();
    kept.files.retain(|path, _| known.contains(path));
    kept.databases.retain(|path, _| known.contains(path));

    let always = AlwaysAllowed::new(published, agent, names.system());
    let mut pass = Pass {
        names,
        calls: FileCalls::new(tools),
        mounts: mounts.and_then(|mounts| mounts.split_once('*')),
        machine: None,
        directories: HashMap::new(),
        folders: std::mem::take(&mut kept.folders),
        either: std::mem::take(&mut kept.either),
        dropped: kept.dropped,
        always,
        now,
        since,
        until: Instant::now() + budget.time,
        bytes_left: budget.bytes,
        histories: cline::TaskHistories::default(),
    };
    reading.complete = true;
    for record in &listed.records {
        let state = match pass.read_record(record, kept) {
            Some(state) => state,
            None => {
                reading.unread_records += 1;
                reading.truncated = true;
                continue;
            }
        };
        reading.complete &= state.at_end;
        reading.truncated |= state.gap;
    }
    reading.truncated |= listed.cut || listed.unseen;
    reading.records = listed.records.len().try_into().unwrap_or(u32::MAX);
    reading.bytes_read = budget.bytes - pass.bytes_left;

    pass.forget_old_uses();
    reading.truncated |= pass.dropped.is_some();
    reading.folders = pass.uses(reading.complete);
    kept.dropped = pass.dropped;
    kept.folders = pass.folders;
    kept.either = pass.either;
    reading.not_measured = if !reading.folders.is_empty() {
        None
    } else if listed.records.is_empty() && !listed.unseen {
        Some(FoldersNotMeasured::NoRecords)
    } else if reading.unread_records == reading.records {
        Some(FoldersNotMeasured::Unreadable)
    } else {
        None
    };
    reading
}

fn fingerprint(bytes: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// How a record was left by a pass.
struct Left {
    at_end: bool,
    gap: bool,
}

struct Pass<'a> {
    names: Names,
    calls: FileCalls,
    /// What comes before and after the name of a session in the path of a
    /// folder of this computer, inside a virtual machine.
    mounts: Option<(&'a str, &'a str)>,
    /// The virtual machine of the session being read.
    machine: Option<Machine>,
    /// The working directories already placed.
    directories: HashMap<String, Result<String, Unplaced>>,
    folders: HashMap<String, Uses>,
    either: HashMap<String, Either>,
    dropped: Option<DateTime<Utc>>,
    always: AlwaysAllowed,
    now: DateTime<Utc>,
    since: DateTime<Utc>,
    until: Instant,
    bytes_left: u64,
    histories: cline::TaskHistories,
}

impl Pass<'_> {
    fn is_over(&self) -> bool {
        self.bytes_left == 0 || Instant::now() >= self.until
    }

    /// `None` when the record cannot be read.
    fn read_record(&mut self, record: &Record, kept: &mut Kept) -> Option<Left> {
        match &record.kind {
            Kind::Unread => None,
            Kind::Lines(shape) => {
                let state = kept.files.entry(record.path.clone()).or_default();
                self.read_lines(&record.path, *shape, state).ok()?;
                Some(Left {
                    at_end: state.at_end,
                    gap: state.gap,
                })
            }
            Kind::Document => {
                let state = kept.files.entry(record.path.clone()).or_default();
                self.read_document(record, state)?;
                Some(Left {
                    at_end: state.at_end,
                    gap: state.gap,
                })
            }
            Kind::Database => {
                let state = kept.databases.entry(record.path.clone()).or_default();
                self.read_database(record, state)?;
                Some(Left {
                    at_end: state.at_end,
                    gap: false,
                })
            }
        }
    }

    // ---- Files of lines ----------------------------------------------------

    fn read_lines(
        &mut self,
        path: &Path,
        shape: Shape,
        state: &mut FileState,
    ) -> std::io::Result<()> {
        let mut file = stores::open(&self.names, path)?;
        let found = file.metadata()?;
        let (size, modified) = (found.len(), found.modified().ok());
        if state.at_end && state.size == size && state.modified == modified {
            return Ok(());
        }
        state.at_end = false;
        if self.is_over() {
            return Ok(());
        }
        let started = state.offset > 0;
        if started && (size < state.offset || head_of(&mut file, state.head.1)? != state.head) {
            // Written again: what it held before was used all the same.
            *state = FileState::default();
        }
        if state.offset == 0 {
            state.head = head_of(&mut file, HEAD_BYTES)?;
            state.session.undated_after = found.created().ok().map(DateTime::<Utc>::from);
        }
        state.size = size;
        state.modified = modified;
        self.machine = self.machine_of(path);

        file.seek(SeekFrom::Start(state.offset))?;
        let mut lines = BufReader::with_capacity(64 * 1024, file.take(size - state.offset));
        let mut line = Vec::new();
        loop {
            if self.is_over() {
                return Ok(());
            }
            line.clear();
            let taken = take_line(&mut lines, &mut line, state.in_line, |bytes| {
                bytes >= self.bytes_left || Instant::now() >= self.until
            })?;
            self.bytes_left = self.bytes_left.saturating_sub(taken.bytes);
            if state.in_line + taken.bytes > MAX_LINE_BYTES {
                state.gap = true;
                state.offset += taken.bytes;
                state.in_line = match taken.left {
                    LineLeft::Ended => 0,
                    _ => state.in_line + taken.bytes,
                };
                if state.in_line > MAX_LINE_BYTES_PASSED {
                    state.offset = size;
                    break;
                }
                match taken.left {
                    LineLeft::Ended => continue,
                    LineLeft::Unread => return Ok(()),
                    LineLeft::Unended => break,
                }
            }
            if taken.left != LineLeft::Ended {
                // The end, or a line that is still being written.
                break;
            }
            state.offset += taken.bytes;
            let Ok(text) = std::str::from_utf8(&line) else {
                continue;
            };
            self.read_line(text, shape, &mut state.session);
        }
        state.at_end = true;
        // What is added from now on was written after this pass started.
        state.session.undated_after = Some(self.now);
        Ok(())
    }

    fn read_line(&mut self, text: &str, shape: Shape, session: &mut Session) {
        if !shape.is_worth_parsing(text, !session.waiting.is_empty()) {
            return;
        }
        let Ok(line) = serde_json::from_str::<Value>(text) else {
            return;
        };
        let (at, events) = shape.read(&line, &self.calls);
        session.first_at = session.first_at.or(at);
        session.last_at = at.or(session.last_at);
        // Without a time: after the last one the record gives, or after the
        // file was there. It never says later than it was.
        let at = session
            .last_at
            .or(session.undated_after)
            .unwrap_or(self.since);
        if shape == Shape::Payloads && line["type"] == "session_meta" {
            session.descriptions += 1;
            if session.descriptions > 1 {
                session.copied_until = session.copy_ends();
            }
        }
        for event in events {
            self.apply(event, at, session);
        }
    }

    fn apply(&mut self, event: Event, at: DateTime<Utc>, session: &mut Session) {
        let is_copy = session.copied_until.is_some_and(|until| at < until);
        match event {
            Event::Directory(directory) => session.directory = Some(directory),
            Event::Copied => {
                session.copied_until = session.copy_ends();
            }
            _ if is_copy => {}
            Event::Acted => self.worked_in(session.directory.as_deref(), at),
            Event::Call { named, .. } if named.is_empty() => {}
            Event::Call { id: None, named } => {
                self.used(&named, session.directory.as_deref(), at, Outcome::Untold);
            }
            Event::Call {
                id: Some(id),
                named,
            } => {
                if session.waiting.len() >= MAX_WAITING {
                    // Nothing says that the oldest one was done.
                    session.waiting.pop_front();
                }
                session.waiting.push_back(Waiting {
                    session: String::new(),
                    id,
                    at,
                    directory: session.directory.clone(),
                    named,
                });
            }
            Event::Result { id, outcome } => {
                if let Some(call) = answered(&mut session.waiting, "", &id) {
                    self.used(&call.named, call.directory.as_deref(), call.at, outcome);
                }
            }
            Event::Used(named) => {
                self.used(&named, session.directory.as_deref(), at, Outcome::Done);
            }
        }
    }

    // ---- Documents written again as a whole --------------------------------

    fn read_document(&mut self, record: &Record, state: &mut FileState) -> Option<()> {
        let found = stores::open(&self.names, &record.path)
            .ok()?
            .metadata()
            .ok()?;
        let (size, modified) = (found.len(), found.modified().ok());
        if state.at_end && state.size == size && state.modified == modified {
            return Some(());
        }
        state.at_end = false;
        if self.is_over() {
            return Some(());
        }
        if !stores::is_all_theirs(&self.names, &record.path) {
            return None;
        }
        self.bytes_left = self.bytes_left.saturating_sub(size);
        let (lines, whole) = {
            let _theirs = ReadFor::new(self.names.person());
            cline::conversation_lines(&record.path, &self.histories)?
        };
        self.machine = None;
        let mut session = Session {
            undated_after: found.created().ok().map(DateTime::<Utc>::from),
            ..Session::default()
        };
        for line in lines.lines() {
            self.read_line(line, Shape::Blocks, &mut session);
        }
        *state = FileState {
            size,
            modified,
            at_end: true,
            gap: !whole,
            ..FileState::default()
        };
        Some(())
    }

    // ---- Uses --------------------------------------------------------------

    /// The session worked in `directory`: that is a read of it.
    fn worked_in(&mut self, directory: Option<&str>, at: DateTime<Utc>) {
        let Some(directory) = directory else {
            return;
        };
        if !self.directories.contains_key(directory) {
            let folder = on_this_computer(self.machine.as_ref(), directory, None)
                .ok_or(Unplaced::NoName)
                .and_then(|(text, _)| self.names.place(&text, None, Argument::Folder))
                .map(|placed| placed.folder);
            self.directories.insert(directory.to_string(), folder);
        }
        match self.directories.get(directory).cloned() {
            Some(Ok(folder)) => self.add(folder, None, AgentFileAct::Read, at, true),
            Some(Err(why)) => self.not_listed(why, at),
            None => {}
        }
    }

    fn used(
        &mut self,
        named: &[Named],
        directory: Option<&str>,
        at: DateTime<Utc>,
        outcome: Outcome,
    ) {
        if outcome == Outcome::Failed {
            return;
        }
        for named in named {
            let argument = match named.names {
                AgentFileArgument::File => Argument::File,
                AgentFileArgument::Folder => Argument::Either,
                _ => Argument::Folder,
            };
            let is_pattern = named.names == AgentFileArgument::Pattern;
            let text = if is_pattern {
                folder_of_pattern(&named.text)
            } else {
                named.text.as_str()
            };
            let Some((text, in_the_machine)) =
                on_this_computer(self.machine.as_ref(), text, directory)
            else {
                continue;
            };
            let placed = match self.names.place(&text, directory, argument) {
                Ok(placed) => placed,
                Err(why) => {
                    self.not_listed(why, at);
                    continue;
                }
            };
            if is_pattern && (placed.relative || placed.found != Found::Folder) {
                // `src/**` is below a folder another argument names, and a
                // name before a wildcard may be part of a file's name.
                continue;
            }
            // What is on the disk now, where the record alone does not say.
            let agrees = match named.act {
                AgentFileAct::Remove => placed.found == Found::Missing,
                _ => matches!(placed.found, Found::Folder | Found::File),
            };
            let is_sure = !placed.relative && !placed.shortened && !in_the_machine;
            if outcome == Outcome::Untold && !agrees {
                continue;
            }
            let certain = outcome == Outcome::Done && (is_sure || agrees);
            self.add(placed.folder, placed.above, named.act, at, certain);
        }
    }

    /// A use that led to no folder a list holds. One whose name is too long
    /// was a use of some folder: the list does not say all.
    fn not_listed(&mut self, why: Unplaced, at: DateTime<Utc>) {
        if why == Unplaced::TooLong {
            self.dropped = self.dropped.max(Some(at.min(self.now)));
        }
    }

    /// A use of `folder`; `above` is the folder it is in, when `folder` may be
    /// a file.
    fn add(
        &mut self,
        folder: String,
        above: Option<String>,
        act: AgentFileAct,
        at: DateTime<Utc>,
        certain: bool,
    ) {
        if at < self.since {
            return;
        }
        // Never dated later than it can be. A rule is held against a use that
        // is later than the rule: not against one whose time is not known.
        let certain = certain && at <= self.now + CLOCK_AHEAD;
        let at = at.min(self.now);
        let Some(above) = above else {
            self.folders
                .entry(folder)
                .or_default()
                .add(act, at, certain);
            self.keep_to_the_room();
            return;
        };
        if self.either.len() >= MAX_EITHER && !self.either.contains_key(&folder) {
            self.folders.entry(above).or_default().add(act, at, false);
            self.keep_to_the_room();
            return;
        }
        let uses = Uses::default();
        let either = self.either.entry(folder);
        let either = either.or_insert(Either { above, uses });
        either.uses.add(act, at, certain);
    }

    fn keep_to_the_room(&mut self) {
        if self.folders.len() > MAX_FOLDERS + MAX_FOLDERS / 4 {
            self.make_room();
        }
    }

    /// Drops the always-allowed folders first, then those used the longest
    /// time ago.
    fn make_room(&mut self) {
        let mut ranked: Vec<(bool, Option<DateTime<Utc>>, String)> = self
            .folders
            .iter()
            .map(|(folder, uses)| {
                let changes = uses.certain.changed.is_some() || uses.uncertain.changed.is_some();
                let is_allowed = CanonicalFolder::parse(folder, self.names.system())
                    .is_ok_and(|folder| self.always.allows(&folder, changes));
                (!is_allowed, uses.last(), folder.clone())
            })
            .collect();
        ranked.sort_unstable_by(|a, b| b.cmp(a));
        for (_, last, folder) in ranked.into_iter().skip(MAX_FOLDERS) {
            self.folders.remove(&folder);
            self.dropped = self.dropped.max(last);
        }
    }

    fn forget_old_uses(&mut self) {
        let since = self.since;
        self.folders.retain(|_, uses| uses.forget_before(since));
        self.either
            .retain(|_, either| either.uses.forget_before(since));
        if self.folders.len() > MAX_FOLDERS {
            self.make_room();
        }
        self.dropped = self.dropped.filter(|last| *last >= since);
    }

    /// The list. What may be a file is a folder when something else was used
    /// in it. Otherwise the folder it is in is listed, and not as certain: the
    /// name of a file is in no list. `complete`: everything was read, and
    /// nothing will come that shows it to be a folder.
    fn uses(&mut self, complete: bool) -> Vec<FolderUse> {
        let mut known: HashMap<&str, Uses> = self
            .folders
            .iter()
            .map(|(folder, uses)| (folder.as_str(), *uses))
            .collect();
        if complete && !self.either.is_empty() {
            let above = self.either.values().map(|either| &either.above);
            let folders: BTreeSet<&str> = self
                .folders
                .keys()
                .chain(above)
                .map(String::as_str)
                .collect();
            for (name, either) in &self.either {
                let inside = format!("{}/", name.trim_end_matches('/'));
                let is_folder = folders.contains(name.as_str())
                    || folders
                        .range(inside.as_str()..)
                        .next()
                        .is_some_and(|folder| folder.starts_with(&inside));
                let (folder, uses) = if is_folder {
                    (name, either.uses)
                } else {
                    (&either.above, either.uses.none_certain())
                };
                let listed = known.entry(folder).or_default();
                *listed = listed.and(uses);
            }
        }
        let mut uses: Vec<FolderUse> = Vec::with_capacity(known.len());
        for (folder, known) in known {
            uses.push(FolderUse {
                path: folder.to_string(),
                certain: known.certain.listed(),
                uncertain: known.uncertain.listed(),
                missing: self.names.is_gone(folder),
            });
        }
        uses.sort_by(|a, b| a.path.cmp(&b.path));
        uses
    }

    // ---- Virtual machines --------------------------------------------------

    /// The machine the session of the record at `path` may run in: the
    /// folder that holds everything of a session (`local_<id>`) has its
    /// description beside it (`local_<id>.json`).
    fn machine_of(&self, path: &Path) -> Option<Machine> {
        let (before, after) = self.mounts?;
        let shared = path
            .ancestors()
            .find(|folder| {
                folder
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("local_"))
            })
            .and_then(|folder| {
                let description = folder.with_extension("json");
                let _theirs = ReadFor::new(self.names.person());
                read_small_json(&description, MAX_DESCRIPTION_BYTES, false)
            })
            .and_then(|description| {
                let shared = description.get("userSelectedFolders")?.as_array()?;
                Some(
                    shared
                        .iter()
                        .filter_map(|folder| folder.as_str())
                        .map(without_dots)
                        .collect(),
                )
            })
            .unwrap_or_default();
        Some(Machine {
            before: before.to_string(),
            after: format!("{}/", after.trim_end_matches('/')),
            shared,
        })
    }

    // ---- Hermes ------------------------------------------------------------

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    fn read_database(&mut self, record: &Record, state: &mut DatabaseState) -> Option<()> {
        use crate::agent_transcripts::database::Database;
        if state.at_end && state.modified == Some(record.modified) {
            return Some(());
        }
        state.at_end = false;
        if self.is_over() {
            return Some(());
        }
        let database = Database::open(stores::open(&self.names, &record.path).ok()?).ok()?;
        let last: i64 = database
            .query_row("SELECT COALESCE(MAX(id), 0) FROM messages", [], |row| {
                row.get(0)
            })
            .ok()?;
        if last < state.last_row {
            // Another database.
            *state = DatabaseState::default();
        }
        self.machine = None;
        let mut statement = database
            .prepare(
                "SELECT id, session_id, role, timestamp, tool_calls, tool_call_id,
                        CASE WHEN role = 'tool' AND length(content) <= ?2 THEN content END
                 FROM messages WHERE id > ?1 ORDER BY id",
            )
            .ok()?;
        let mut rows = statement.query([state.last_row, MAX_RESULT_BYTES]).ok()?;
        let mut sessions: HashMap<String, Written> = HashMap::new();
        loop {
            // An error is the end of the time this database is given.
            let Ok(row) = rows.next() else {
                return Some(());
            };
            let Some(row) = row else {
                break;
            };
            if self.is_over() {
                return Some(());
            }
            let text = |column: usize| row.get::<_, Option<String>>(column).ok().flatten();
            let Ok(id) = row.get::<_, i64>(0) else {
                return Some(());
            };
            state.last_row = id;
            let (Some(session), Some(role), Ok(written)) = (text(1), text(2), row.get::<_, f64>(3))
            else {
                continue;
            };
            let (calls, answer, result) = (text(4), text(5), text(6));
            let size = [&calls, &result]
                .iter()
                .map(|text| text.as_ref().map_or(0, String::len))
                .sum::<usize>();
            self.bytes_left = self.bytes_left.saturating_sub(size as u64);
            let known = sessions
                .entry(session.clone())
                .or_insert_with(|| Written::before(&database, &session, id, written));
            known.next(written);
            let at = known.at.unwrap_or(self.since);
            match role.as_str() {
                "assistant" => {
                    let directory = known.directory.clone();
                    self.worked_in(directory.as_deref(), at);
                    for (id, named) in calls
                        .map(|calls| hermes_calls(&calls, &self.calls))
                        .unwrap_or_default()
                    {
                        if named.is_empty() {
                            continue;
                        }
                        if state.waiting.len() >= MAX_WAITING {
                            state.waiting.pop_front();
                        }
                        state.waiting.push_back(Waiting {
                            session: session.clone(),
                            id,
                            at,
                            directory: directory.clone(),
                            named,
                        });
                    }
                }
                "tool" => {
                    let Some(call) =
                        answer.and_then(|answer| answered(&mut state.waiting, &session, &answer))
                    else {
                        continue;
                    };
                    let outcome = result.as_deref().map_or(Outcome::Untold, hermes_outcome);
                    self.used(&call.named, call.directory.as_deref(), call.at, outcome);
                }
                _ => {}
            }
        }
        state.at_end = true;
        state.modified = Some(record.modified);
        Some(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    fn read_database(&mut self, _: &Record, _: &mut DatabaseState) -> Option<()> {
        None
    }
}

/// When the rows of a Hermes session were written, and what that says of when
/// their calls ran: after the rows that were there before.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
struct Written {
    /// The time of the row before those written together with this one, or
    /// the start of the session.
    at: Option<DateTime<Utc>>,
    last: f64,
    directory: Option<String>,
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl Written {
    /// What the database says of `session` before the row `id`.
    fn before(database: &rusqlite::Connection, session: &str, id: i64, written: f64) -> Self {
        let about = |columns: &str| {
            database
                .query_row(
                    &format!("SELECT {columns} FROM sessions WHERE id = ?1"),
                    [session],
                    |row| Ok((row.get::<_, f64>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .ok()
        };
        // An older database has no directory.
        let (started, directory) = about("started_at, cwd")
            .or_else(|| about("started_at, NULL"))
            .map_or((None, None), |(started, directory)| {
                (Some(started), directory)
            });
        let before: Option<f64> = database
            .query_row(
                "SELECT MAX(timestamp) FROM messages WHERE session_id = ?1 AND id < ?2",
                rusqlite::params![session, id],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        match before {
            Some(before) if written - before > WRITTEN_TOGETHER_SECONDS => Self {
                at: time_of(before),
                last: written,
                directory,
            },
            _ => Self {
                at: started.and_then(time_of),
                last: written,
                directory,
            },
        }
    }

    fn next(&mut self, written: f64) {
        if written - self.last > WRITTEN_TOGETHER_SECONDS {
            self.at = time_of(self.last);
        }
        self.last = written;
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn time_of(seconds: f64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis((seconds * 1000.0) as i64)
}

/// The virtual machine a session of Claude Desktop runs in. The folders of
/// this computer it was given are below `/sessions/<name>/mnt/` there;
/// everything else is inside the machine, and is no folder of this computer.
struct Machine {
    before: String,
    after: String,
    /// The folders it was given.
    shared: Vec<String>,
}

impl Machine {
    /// The folder of this computer that `path`, a path inside the machine,
    /// is in.
    fn on_this_computer(&self, path: &str) -> Option<String> {
        let path = without_dots(path);
        let (_, below) = path.strip_prefix(&self.before)?.split_once('/')?;
        let below = format!("/{below}/");
        let shared = below.strip_prefix(&self.after)?;
        let (name, below) = shared.split_once('/')?;
        let mut folders = self
            .shared
            .iter()
            .filter(|folder| folder.rsplit('/').next() == Some(name));
        let (folder, None) = (folders.next()?, folders.next()) else {
            // Two folders of one name: which one is not said.
            return None;
        };
        Some(format!("{folder}/{}", below.trim_end_matches('/')))
    }

    fn was_given(&self, path: &str) -> bool {
        let path = without_dots(path).to_lowercase();
        self.shared.iter().any(|folder| {
            path.strip_prefix(&folder.to_lowercase())
                .is_some_and(|below| below.is_empty() || below.starts_with('/'))
        })
    }
}

/// `path` with `/` between names, and without `.`, `..` and doubled slashes.
fn without_dots(path: &str) -> String {
    let path = path.replace('\\', "/");
    let mut names: Vec<&str> = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => {
                names.pop();
            }
            name => names.push(name),
        }
    }
    let root = if path.starts_with('/') { "/" } else { "" };
    format!("{root}{}", names.join("/"))
}

/// `text` as a path of this computer, and whether it was one inside a
/// machine; `None` when it stays inside it. `directory`: where the session
/// works.
fn on_this_computer<'t>(
    machine: Option<&Machine>,
    text: &'t str,
    directory: Option<&str>,
) -> Option<(Cow<'t, str>, bool)> {
    let Some(machine) = machine else {
        return Some((Cow::Borrowed(text), false));
    };
    let inside = directory.filter(|directory| directory.starts_with(&machine.before));
    let is_absolute = is_absolute_directory(text) || text.starts_with('~');
    let path = match inside {
        Some(directory) if !is_absolute => Cow::Owned(format!("{directory}/{text}")),
        _ => Cow::Borrowed(text),
    };
    if path.starts_with(&machine.before) {
        let path = machine.on_this_computer(&path)?;
        return Some((Cow::Owned(path), true));
    }
    // A session inside may be told of a folder by its name on this computer.
    (inside.is_none() || machine.was_given(&path)).then_some((path, false))
}

/// Takes the call `id` out of those that wait.
fn answered(waiting: &mut VecDeque<Waiting>, session: &str, id: &str) -> Option<Waiting> {
    let at = waiting
        .iter()
        .position(|call| call.id == id && call.session == session)?;
    waiting.remove(at)
}

/// The folder before the first wildcard of a pattern.
fn folder_of_pattern(pattern: &str) -> &str {
    let literal = match pattern.find(['*', '?', '[', '{']) {
        Some(at) => &pattern[..at],
        // A pattern without one names a file.
        None => pattern,
    };
    match literal.rfind(['/', '\\']) {
        // The slash of a root is part of its name.
        Some(at) => &literal[..=at],
        None => "",
    }
}

fn head_of(file: &mut std::fs::File, bytes: u64) -> std::io::Result<(u64, u64)> {
    let mut head = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.take(bytes).read_to_end(&mut head)?;
    Ok((fingerprint(&head), head.len() as u64))
}

/// Where reading a line stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineLeft {
    /// At its line feed.
    Ended,
    /// At the end of the file: the line may still be being written.
    Unended,
    /// Inside a line that is too long, with more of it to read.
    Unread,
}

struct Taken {
    bytes: u64,
    left: LineLeft,
}

/// The next line, or what is left of one that `passed` bytes were read of
/// before. One longer than [`MAX_LINE_BYTES`] is not kept, and the reading of
/// it stops once it `is_over`, asked with the bytes read, or has passed
/// [`MAX_LINE_BYTES_PASSED`]: a file can be one line of any length, and take
/// no room on the disk. A shorter line is read to its end, so that every pass
/// goes on by one line at least.
fn take_line(
    from: &mut impl BufRead,
    line: &mut Vec<u8>,
    passed: u64,
    is_over: impl Fn(u64) -> bool,
) -> std::io::Result<Taken> {
    let mut bytes = 0;
    let left = loop {
        let here = from.fill_buf()?;
        if here.is_empty() {
            break LineLeft::Unended;
        }
        let end = here.iter().position(|byte| *byte == b'\n');
        let part = &here[..end.map_or(here.len(), |end| end + 1)];
        let taken = part.len();
        bytes += taken as u64;
        let is_too_long = passed + bytes > MAX_LINE_BYTES;
        if is_too_long {
            line.clear();
        } else {
            line.extend_from_slice(part);
        }
        from.consume(taken);
        if end.is_some() {
            break LineLeft::Ended;
        }
        if is_too_long && (is_over(bytes) || passed + bytes > MAX_LINE_BYTES_PASSED) {
            break LineLeft::Unread;
        }
    };
    Ok(Taken { bytes, left })
}
