//! The ledger of the files this product made non-runnable: what was changed
//! on each, so that it can be undone exactly, for whom, and when each of them
//! last confirmed the lock. A file of the account that changes the files
//! (root, SYSTEM; a posture run by a user keeps its own), in a directory no
//! other account can write in (`model_copies::prepared_shared_private_dir`),
//! shared by every process of this product that runs as that account.
//!
//! It is in two files of one text, which ends with its sum: where the one is
//! damaged or gone, the other says all of it. On Windows the ledger alone
//! says that a lock is ours.

use super::program::{Change, Known, Program, Trace, Volume, A_NUMBER_IS_ONE_FILES};
use super::steps::{Patience, Step};
use crate::owner_only_fs::{open_own_file_for_read, open_private_file};
use crate::secret_store::fnv1a64;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;
use undeadlock::CustomDashMap;

const LEDGER_FILE: &str = "ledger.json";
const NEW_LEDGER_FILE: &str = "ledger.json.new";
/// A copy of a ledger that could not be parsed; the next ones have a number
/// after it.
const UNREADABLE_LEDGER_FILE: &str = "ledger.json.unreadable";
/// The second file of the ledger. An earlier version takes it, by its name,
/// for a copy it kept, all of which can be read: it does nothing with it, and
/// removes it with the last lock.
const SECOND_LEDGER_FILE: &str = "ledger.json.unreadable.second";
const LOCK_FILE: &str = "ledger.lock";
/// Since when the upkeep waits after a loss, in seconds since the Unix epoch.
/// It is beside the ledger, which may be lost again meanwhile.
const LOSS_FILE: &str = "ledger.lost";
/// Where the orders that change one file wait for each other.
const STEPS_FILE: &str = "steps.lock";
const LEDGER_VERSION: u32 = 1;
/// The end of the text of a ledger, around the sum of what is before it. An
/// earlier version wrote none, and does not look at it.
const SUM: (&str, &str) = (",\n  \"sum\": \"", "\"\n}");
const SUM_LENGTH: usize = 16;
/// What is read back, and so the most that is written.
const LEDGER_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// The most the entries of one home take: a user who has many long names
/// locked leaves the room of the others alone.
const HOME_MAX_BYTES: usize = 256 * 1024;

/// How long a call waits for another one that is changing the ledger. It is
/// held for a read and a write, never while a program is looked at.
const LOCK_WAIT: Duration = Duration::from_secs(10);
const LOCK_AGAIN: Duration = Duration::from_millis(20);
/// How often, and after what time, a ledger that cannot be read is tried
/// again.
const READ_AGAIN: u32 = 10;
const READ_AGAIN_AFTER: Duration = Duration::from_millis(20);

pub(super) const NO_ROOM: &str =
    "the record of the locks has no room for another program of this user, nothing was changed";
/// Before the reason why the ledger cannot be kept.
pub(super) const NOT_KEPT: &str = "the record of the locks cannot be kept: ";

/// What tells an open file from the others that are open: its file system
/// and its number. An entry is not found by it alone: two file systems can
/// have one number one after the other, and a number is given again.
pub(super) type Id = (u64, u64);

/// An agent a file is locked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Holder {
    pub agent: String,
    /// When the owner of the lock last asked for it for this agent, in
    /// seconds since the Unix epoch. 0: it is to be released.
    pub confirmed_at: u64,
    /// The number of that time, which no other one has ([`Releases::next`]):
    /// an order takes back what it asked for itself, and nothing else.
    pub asked: u64,
}

/// One file this product made non-runnable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Entry {
    /// What tells this entry from every other one: [`Ledger::put`] gives it.
    pub key: u64,
    /// Whom the file is locked for: it is released with the last of them.
    pub holders: Vec<Holder>,
    /// The home it was first locked for, as the request names it.
    pub home: String,
    /// The real path of the file when it was locked.
    pub path: String,
    /// The other names of the file (hard links) when it was locked, each a
    /// real path: the file is found by any of them.
    pub other_names: Vec<String>,
    /// The number the file system gave the file: another file at the same
    /// path (an update, a reinstall) has another one.
    pub file_id: u64,
    /// The file system it was on, and what Linux finds it by there: where the
    /// file is looked for once it is no longer at its path.
    pub device: u64,
    pub handle: Option<String>,
    pub volume: Option<Volume>,
    /// When the file was made, where the file system says so: a number is
    /// given again once its file is gone.
    pub born: Option<u64>,
    /// The number of the folder it was in, where that is asked.
    pub folder: Option<u64>,
    /// Whether a place of a plan leads to it: its mark alone finds it there.
    pub at_a_place: bool,
    /// What was changed, and what a release gives back.
    pub change: Change,
    /// Seconds since the Unix epoch.
    pub applied_at: u64,
    /// Since when the file cannot be reached, in seconds since the Unix
    /// epoch: its volume is away, or its folder was moved or replaced.
    pub away_since: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Ledger {
    pub version: u32,
    /// An earlier ledger was lost, or an entry was given up: a file may hold
    /// a lock of ours that is in no entry.
    pub lost_one: bool,
    /// The loss of an earlier ledger, until the marks of what it held were
    /// looked for in the home of every user.
    pub loss: Option<Loss>,
    /// The homes locks were applied for: where marks are looked for when an
    /// entry is lost.
    pub homes: Vec<String>,
    pub releases: Releases,
    pub entries: Vec<Entry>,
}

/// A ledger that was lost, or may have been.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Loss {
    /// What tells it from another loss.
    number: u64,
    /// When the upkeep found it, in seconds since the Unix epoch: whoever
    /// holds what is in no entry any more was asked by then, not before.
    pub found_at: Option<u64>,
}

/// The releases that were asked for, counted: a lock that was asked for
/// before one, and is slower, is not applied after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Releases {
    /// The last number that was given: to a release, an entry or a holder.
    pub last: u64,
    of_everything: u64,
    of_agents: BTreeMap<String, u64>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            version: LEDGER_VERSION,
            lost_one: false,
            loss: None,
            homes: Vec::new(),
            releases: Releases::default(),
            entries: Vec::new(),
        }
    }
}

/// A ledger is made anew after a release of everything, which removed the one
/// before: the numbers start at the time, past those of that one.
impl Default for Releases {
    fn default() -> Self {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        let now = now.as_micros().try_into().unwrap_or_default();
        Self {
            last: now,
            of_everything: now,
            of_agents: BTreeMap::new(),
        }
    }
}

impl Releases {
    pub(super) fn next(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    pub(super) fn ask_for(&mut self, agent: &str) {
        let number = self.next();
        self.of_agents.insert(agent.to_string(), number);
    }

    pub(super) fn ask_for_everything(&mut self) {
        self.of_everything = self.next();
        self.of_agents.clear();
    }

    /// Whether the release of `agent` was asked for since the last number
    /// was `known`.
    pub(super) fn is_asked_since(&self, known: u64, agent: &str) -> bool {
        let of_the_agent = self.of_agents.get(agent).copied().unwrap_or(0);
        // A number this ledger has not reached is of another one.
        known > self.last || known < self.of_everything.max(of_the_agent)
    }

    /// Whether this ledger was ever asked for the release of `agent` alone.
    pub(super) fn has(&self, agent: &str) -> bool {
        self.of_agents.contains_key(agent)
    }
}

impl Entry {
    pub(super) fn holder(&self, agent: &str) -> Option<&Holder> {
        self.holders.iter().find(|holder| holder.agent == agent)
    }

    /// The agents it is locked for.
    pub(super) fn agents(&self) -> Vec<String> {
        self.holders
            .iter()
            .map(|holder| holder.agent.clone())
            .collect()
    }

    /// The agents that still ask for the lock when `out` no longer do.
    pub(super) fn who_stays(&self, out: &[Holder]) -> Vec<String> {
        self.holders
            .iter()
            .filter(|holder| holder.confirmed_at != 0 && !out.contains(holder))
            .map(|holder| holder.agent.clone())
            .collect()
    }

    /// Whether `path` is one of the names the file had.
    pub(super) fn is_named(&self, path: &str) -> bool {
        self.path == path || self.other_names.iter().any(|name| name == path)
    }

    /// What finds the file again.
    pub(super) fn known(&self) -> Known {
        Known {
            device: self.device,
            file_id: self.file_id,
            handle: self.handle.clone(),
            volume: self.volume.clone(),
        }
    }

    /// Whether `program`, which was looked for as the file of this entry, is
    /// that very file: its number alone may have been given to a new one
    /// since. It was made at the same moment; where the file system does not
    /// say when, it carries the mark of this entry, or still has the name it
    /// was locked by.
    pub(super) fn is_the_file(&self, program: &Program) -> bool {
        let is_marked = || program.trace().is_some_and(|trace| self.is_told_by(&trace));
        self.file_id == program.file_id
            && match (self.born, program.born()) {
                (Some(then), Some(now)) => then == now,
                _ if A_NUMBER_IS_ONE_FILES => self.device == program.known().device,
                _ => self.is_named(&program.path) || is_marked(),
            }
    }

    /// Takes what finds the file again from the open file itself.
    pub(super) fn is_now(&mut self, program: &Program) {
        let known = program.known();
        self.file_id = known.file_id;
        self.device = known.device;
        self.handle = known.handle;
        self.volume = known.volume;
        self.born = program.born();
    }

    /// Whether `trace` is of this entry, as far as it says.
    pub(super) fn is_told_by(&self, trace: &Trace) -> bool {
        trace.names_nobody() || trace.entry == self.key
    }

    /// What its file is to say of itself, for these agents.
    pub(super) fn trace(&self, agents: Vec<String>) -> Trace {
        Trace {
            entry: self.key,
            agents,
            by: None,
            change: self.change,
        }
    }

    /// Whether the two entries are of one file, by what they say alone.
    fn is_of_the_same(&self, other: &Entry) -> bool {
        let made_at_two_moments = matches!((self.born, other.born), (Some(a), Some(b)) if a != b);
        let is_its_number = A_NUMBER_IS_ONE_FILES && self.device == other.device;
        self.file_id == other.file_id
            && (is_its_number || self.is_named(&other.path))
            && !made_at_two_moments
    }

    /// Takes over what an earlier entry of the same file says: never less
    /// was changed, nor for fewer agents.
    fn take_over(&mut self, earlier: Entry) {
        self.key = earlier.key;
        self.home = earlier.home;
        self.applied_at = earlier.applied_at;
        self.change = self.change.with(earlier.change);
        self.at_a_place |= earlier.at_a_place;
        let new = std::mem::replace(&mut self.holders, earlier.holders);
        for holder in new {
            match self.holders.iter_mut().find(|h| h.agent == holder.agent) {
                Some(known) => *known = holder,
                None => self.holders.push(holder),
            }
        }
    }

    fn length(&self) -> usize {
        serde_json::to_vec(self).map_or(HOME_MAX_BYTES, |text| text.len())
    }
}

impl Ledger {
    pub(super) fn entry(&self, key: u64) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.key == key)
    }

    pub(super) fn entry_mut(&mut self, key: u64) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|entry| entry.key == key)
    }

    /// Writes `entry`, and gives it back as it is written, with each entry
    /// that was given up for it. `known` is the key of the entry that is
    /// there of the same file: it is taken over. No other one is touched,
    /// whatever its number, while the home has room. When it has none left,
    /// its files that cannot be reached make room: first those that a place
    /// of a plan leads to, where their mark finds them again, and of these
    /// the ones that are away for the longest time. Without any, nothing is
    /// changed.
    pub(super) fn put(
        &mut self,
        mut entry: Entry,
        known: Option<u64>,
    ) -> Result<(Entry, Vec<Entry>), &'static str> {
        let home = entry.home.clone();
        let number = self.releases.last + 1;
        for holder in &mut entry.holders {
            holder.asked = number;
        }
        let mut entries = self.entries.clone();
        let place = |is_it: &dyn Fn(&Entry) -> bool| entries.iter().position(is_it);
        let at = place(&|other| Some(other.key) == known)
            .or_else(|| place(&|other| other.is_of_the_same(&entry)));
        if let Some(at) = at {
            entry.take_over(entries[at].clone());
            entries[at] = entry.clone();
        } else {
            entry.key = number;
            entries.push(entry.clone());
        }
        let of_the_home = entries.iter().filter(|other| other.home == entry.home);
        let mut length = of_the_home.map(Entry::length).sum::<usize>();
        let mut given_up = Vec::new();
        while length > HOME_MAX_BYTES {
            let longest_away = entries
                .iter()
                .enumerate()
                .filter(|(_, other)| other.home == entry.home && other.key != entry.key)
                .filter_map(|(at, other)| Some((!other.at_a_place, other.away_since?, at)))
                .min()
                .ok_or(NO_ROOM)?;
            let away = entries.remove(longest_away.2);
            length -= away.length();
            given_up.push(away);
        }
        self.releases.last = number;
        self.lost_one |= !given_up.is_empty();
        for home in [home, entry.home.clone()] {
            if !self.homes.contains(&home) {
                self.homes.push(home);
            }
        }
        self.entries = entries;
        Ok((entry, given_up))
    }

    /// Writes back an entry as it was read, where the ledger was lost since.
    pub(super) fn put_back(&mut self, entry: &Entry) {
        if self.entry(entry.key).is_none() {
            self.entries.push(entry.clone());
            if !self.homes.contains(&entry.home) {
                self.homes.push(entry.home.clone());
            }
        }
    }

    /// Takes these holders out of an entry, each where it still is as it was
    /// read. The entry goes with the last one.
    pub(super) fn let_go(&mut self, key: u64, out: &[Holder]) {
        if let Some(entry) = self.entry_mut(key) {
            entry.holders.retain(|holder| !out.contains(holder));
        }
        self.entries
            .retain(|entry| entry.key != key || !entry.holders.is_empty());
    }

    /// The same where another agent still asks for the lock. `false`: none
    /// does, and nothing was changed.
    pub(super) fn leave_to_the_others(&mut self, key: u64, out: &[Holder]) -> bool {
        let is_held = |entry: &Entry| !entry.who_stays(out).is_empty();
        let others_stay = self.entry(key).is_some_and(is_held);
        if others_stay {
            self.let_go(key, out);
        }
        others_stay
    }

    /// The ledger that is made in the place of one that was lost.
    fn after_a_loss(entries: Vec<Entry>) -> Ledger {
        let mut homes: Vec<String> = Vec::new();
        for entry in &entries {
            if !homes.contains(&entry.home) {
                homes.push(entry.home.clone());
            }
        }
        let releases = Releases::default();
        Ledger {
            lost_one: true,
            loss: Some(Loss {
                number: releases.last,
                found_at: None,
            }),
            homes,
            releases,
            entries,
            ..Ledger::default()
        }
    }

    pub(super) fn parsed(bytes: &[u8]) -> Result<Ledger, String> {
        if has_its_sum(bytes) == Some(false) {
            return Err("it is not what was written".to_string());
        }
        let ledger: Ledger = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if ledger.version != LEDGER_VERSION {
            return Err(format!("version {} is not known", ledger.version));
        }
        Ok(ledger)
    }
}

/// The text of a ledger, with its sum.
pub(super) fn text_of(ledger: &Ledger) -> serde_json::Result<Vec<u8>> {
    let mut text = serde_json::to_vec_pretty(ledger)?;
    // The sum is one more field, before the end of the object.
    text.truncate(text.len() - "\n}".len());
    let sum = fnv1a64(&text);
    let (start, end) = SUM;
    text.extend_from_slice(format!("{start}{sum:0SUM_LENGTH$x}{end}").as_bytes());
    Ok(text)
}

/// Whether the text is the one its sum was made of. `None`: it has none.
fn has_its_sum(text: &[u8]) -> Option<bool> {
    let text = text.strip_suffix(SUM.1.as_bytes())?;
    let (text, sum) = text.split_at_checked(text.len().checked_sub(SUM_LENGTH)?)?;
    let text = text.strip_suffix(SUM.0.as_bytes())?;
    Some(format!("{:0SUM_LENGTH$x}", fnv1a64(text)).as_bytes() == sum)
}

/// The entries that can be read of a ledger that cannot be as a whole, one by
/// one, wherever they are in its text; and whether they are all it said.
fn saved(bytes: &[u8]) -> (Vec<Entry>, bool) {
    let mut entries = Vec::new();
    let mut at = 0;
    while let Some(next) = bytes[at..].iter().position(|byte| *byte == b'{') {
        at += next;
        let mut found = serde_json::Deserializer::from_slice(&bytes[at..]).into_iter::<Entry>();
        match found.next() {
            Some(Ok(entry)) => {
                at += found.byte_offset();
                entries.push(entry);
            }
            _ => at += 1,
        }
    }
    let said = serde_json::from_slice::<serde_json::Value>(bytes).ok();
    let is_all = said.is_some_and(|said| {
        has_its_sum(bytes) != Some(false)
            && said["version"] == LEDGER_VERSION
            && said["entries"].as_array().map(Vec::len) == Some(entries.len())
    });
    (entries, is_all)
}

/// The ledger as an order last read it: the file is read each time, and
/// parsed when it is no longer the same.
#[derive(Default, Clone)]
pub(super) struct LastRead(RefCell<Last>);

#[derive(Default, Clone)]
struct Last {
    known: Option<(Vec<u8>, Arc<Ledger>)>,
    /// It could not be read the last time.
    has_failed: bool,
}

/// The ledger as it was at one moment.
#[derive(Default, Clone)]
pub(super) struct Reading {
    /// An empty one where none is there; what is left of one that could not
    /// be read.
    pub ledger: Arc<Ledger>,
    /// Why it could not be read, when it is there.
    pub unread: Option<String>,
    /// There is none.
    pub is_gone: bool,
}

/// The errors of a ledger that the log has: each is told once, until the
/// ledger was written again.
#[derive(Debug)]
pub(super) struct Told(CustomDashMap<String, ()>);

impl Default for Told {
    fn default() -> Self {
        Self(CustomDashMap::new("agent_quarantine_ledger_errors"))
    }
}

/// Why the ledger cannot be kept, for a row. A path is never in it: whoever
/// shows the reason may leave out one that names a file.
fn reason(error: &io::Error) -> String {
    use io::ErrorKind;
    let known = match (error.kind(), error.raw_os_error()) {
        (ErrorKind::StorageFull | ErrorKind::QuotaExceeded, _) => "the disk is full",
        (ErrorKind::ReadOnlyFilesystem, _) => "the disk is read-only",
        // What this product says itself.
        (ErrorKind::PermissionDenied, None) => "another account can change its folder",
        (ErrorKind::AlreadyExists, None) => "something else is at its place",
        (ErrorKind::TimedOut, None) => "another process is changing it",
        (ErrorKind::FileTooLarge, None) => "it has no room left",
        (ErrorKind::InvalidData, None) => "it is damaged",
        (ErrorKind::Other, None) => "its folder cannot be made private",
        (kind, None) => return kind.to_string(),
        (kind, Some(code)) => return format!("{kind} (os error {code})"),
    };
    known.to_string()
}

/// The error of a file that is no file of its own.
fn in_its_place(error: io::Error) -> io::Error {
    match (error.kind(), error.raw_os_error()) {
        (io::ErrorKind::PermissionDenied, None) => {
            io::Error::new(io::ErrorKind::AlreadyExists, error)
        }
        _ => error,
    }
}

/// Where the ledger is.
#[derive(Debug, Clone)]
pub(super) struct LedgerPlace {
    directory: PathBuf,
    patience: Patience,
    /// Its folder was found to be this account's alone.
    is_private: OnceLock<()>,
    told: Arc<Told>,
    #[cfg(test)]
    pub fault: Fault,
}

/// What a test makes fail: the error of making the "folder", of an "open" of
/// a file in it, or of a "write".
#[cfg(test)]
pub(super) type Fault = fn(&str) -> Option<io::Error>;

/// A change of the ledger that was carried out.
pub(super) struct Changed<T> {
    pub value: T,
    /// What was found wrong with the ledger before.
    pub note: Option<String>,
    /// Whether the change is on the disk. When it is not, the ledger is as it
    /// was.
    pub written: io::Result<()>,
}

impl LedgerPlace {
    #[cfg(test)]
    pub(super) fn at(directory: &Path) -> Self {
        Self::told_by(directory.to_path_buf(), Arc::default())
    }

    fn told_by(directory: PathBuf, told: Arc<Told>) -> Self {
        Self {
            directory,
            patience: Patience::default(),
            is_private: OnceLock::new(),
            told,
            #[cfg(test)]
            fault: |_| None,
        }
    }

    /// The same, whose errors are told in the log together with another
    /// one's.
    #[cfg(test)]
    pub(super) fn with(self, told: &Arc<Told>, fault: Fault) -> Self {
        Self {
            told: told.clone(),
            fault,
            ..self
        }
    }

    /// The ledger of the account this process runs as.
    pub(super) fn of_this_account() -> Option<Self> {
        static TOLD: LazyLock<Arc<Told>> = LazyLock::new(Arc::default);
        let directory = crate::model_copies::shared_private_dir("agent-quarantine")?;
        Some(Self::told_by(directory, TOLD.clone()))
    }

    /// The reason for a row why the ledger cannot be kept. The whole error,
    /// with its path, is in the log.
    pub(super) fn not_kept(&self, error: &io::Error) -> String {
        self.tell_the_log(error);
        format!("{NOT_KEPT}{}", reason(error))
    }

    fn tell_the_log(&self, error: &dyn std::fmt::Display) {
        let line = format!("{}: {error}", self.directory.display());
        if self.told.0.inner().insert(line.clone(), ()).is_none() {
            tracing::warn!("The record of the locks of agents cannot be kept in {line}");
        }
    }

    /// Whether a lock was ever applied by this account on this machine. So it
    /// is where nobody can tell.
    pub(super) fn exists(&self) -> bool {
        !std::fs::symlink_metadata(&self.directory)
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    pub(super) fn file(&self) -> PathBuf {
        self.directory.join(LEDGER_FILE)
    }

    /// Reads the ledger and changes nothing. The second value says why it
    /// could not be read, when it is there and could not: what is left of it
    /// is in the first.
    pub(super) fn read(&self) -> (Ledger, Option<String>) {
        self.understood(&self.read_file(None))
    }

    /// What the bytes of the ledger say, or the error of reading them.
    fn understood(&self, read: &io::Result<Vec<u8>>) -> (Ledger, Option<String>) {
        let lost = || match self.exists() {
            true => Ledger::after_a_loss(Vec::new()),
            false => Ledger::default(),
        };
        let failed = |error: &dyn std::fmt::Display, reason: String| {
            self.tell_the_log(error);
            Some(format!(
                "the record of the locks could not be read: {reason}"
            ))
        };
        match read {
            Ok(bytes) => match Ledger::parsed(bytes) {
                Ok(ledger) => (ledger, None),
                Err(error) => {
                    let ledger = Ledger::after_a_loss(saved(bytes).0);
                    (ledger, failed(&error, "it is damaged".to_string()))
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => (lost(), None),
            Err(error) => (lost(), failed(error, reason(error))),
        }
    }

    /// The ledger as it is at this moment. One that cannot be read for an
    /// instant (a scanner has it open, too many files are) is read again, the
    /// first time an order finds it so.
    pub(super) fn read_now(&self, last: &LastRead) -> Reading {
        let mut last = last.0.borrow_mut();
        let mut again = if last.has_failed { 0 } else { READ_AGAIN };
        let (read, ledger, unread) = loop {
            let read = self.read_file(last.known.as_ref().map(|(bytes, _)| bytes.as_slice()));
            if let (Ok(bytes), Some((known, ledger))) = (&read, &last.known) {
                if bytes == known {
                    let ledger = ledger.clone();
                    last.has_failed = false;
                    return Reading {
                        ledger,
                        ..Reading::default()
                    };
                }
            }
            let (ledger, unread) = self.understood(&read);
            if unread.is_none() || again == 0 {
                break (read, Arc::new(ledger), unread);
            }
            again -= 1;
            std::thread::sleep(READ_AGAIN_AFTER);
        };
        let is_missing = |error: &io::Error| error.kind() == io::ErrorKind::NotFound;
        let is_gone = read.as_ref().is_err_and(is_missing);
        last.has_failed = unread.is_some();
        if let (Ok(bytes), None) = (read, &unread) {
            last.known = Some((bytes, ledger.clone()));
        }
        Reading {
            ledger,
            unread,
            is_gone,
        }
    }

    /// The text of the ledger, from its second file where the first is damaged
    /// or cannot be read. Where neither is whole, what the first is, or, where
    /// that is gone, the second. `known` was found whole before. What is in a
    /// folder that is not this account's alone is not believed.
    fn read_file(&self, known: Option<&[u8]>) -> io::Result<Vec<u8>> {
        if self.exists() {
            self.be_private()?;
        }
        let is_whole = |text: &Vec<u8>| {
            known == Some(text.as_slice())
                || has_its_sum(text).unwrap_or_else(|| Ledger::parsed(text).is_ok())
        };
        let first = self.read_one(LEDGER_FILE);
        if first.as_ref().is_ok_and(is_whole) {
            return first;
        }
        let is_missing = |error: &io::Error| error.kind() == io::ErrorKind::NotFound;
        match self.read_one(SECOND_LEDGER_FILE) {
            Ok(second) if is_whole(&second) || first.as_ref().is_err_and(is_missing) => Ok(second),
            _ => first,
        }
    }

    fn read_one(&self, name: &str) -> io::Result<Vec<u8>> {
        let file = open_own_file_for_read(&self.directory.join(name)).map_err(in_its_place)?;
        crate::regular_file::read_open(file, LEDGER_MAX_BYTES)
    }

    /// Whether both files hold this text.
    fn is_in_both(&self, text: &[u8]) -> bool {
        [LEDGER_FILE, SECOND_LEDGER_FILE]
            .iter()
            .all(|name| self.read_one(name).is_ok_and(|there| there == text))
    }

    /// Makes the folder ready, once for a part of an order.
    fn be_private(&self) -> io::Result<()> {
        if self.is_private.get().is_none() {
            self.prepare()?;
            let _ = self.is_private.set(());
        }
        Ok(())
    }

    fn open(&self, name: &str, create_new: bool) -> io::Result<std::fs::File> {
        #[cfg(test)]
        if let Some(error) = (self.fault)("open") {
            return Err(error);
        }
        open_private_file(&self.directory.join(name), create_new).map_err(in_its_place)
    }

    /// Waits for the step on a file ([`Step`]). `is_over`: nobody needs it
    /// any more.
    pub(super) fn step(&self, file: Id, is_over: &dyn Fn() -> bool) -> io::Result<Step> {
        self.be_private()?;
        Step::on(self.open(STEPS_FILE, false)?, file, &self.patience, is_over)
    }

    /// Changes the ledger, alone: another call, of this process or another
    /// one of this product, waits. `change` works on what was read and looks
    /// at no file. Of a ledger that is there and cannot be parsed a copy is
    /// kept first, and what can be read of it goes on: for the rest, the
    /// marks on the files say what was changed. An error: the ledger could
    /// not be opened, and `change` was not called.
    pub(super) fn change<T>(
        &self,
        change: impl FnOnce(&mut Ledger) -> T,
    ) -> io::Result<Changed<T>> {
        let was_there = self.exists();
        self.prepare()?;
        let _lock = self.lock()?;
        let aside = |error: &dyn std::fmt::Display| {
            self.tell_the_log(error);
            Some(format!(
                "the record of the locks could not be read and was put aside: {error}"
            ))
        };
        let (mut ledger, on_disk, note) = match self.read_file(None) {
            Ok(bytes) => match Ledger::parsed(&bytes) {
                Ok(ledger) => {
                    let is_kept = self.is_in_both(&bytes);
                    (ledger.clone(), is_kept.then_some(ledger), None)
                }
                Err(error) => {
                    self.keep_a_copy(&bytes)?;
                    let ledger = Ledger::after_a_loss(saved(&bytes).0);
                    (ledger, None, aside(&error))
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let ledger = match was_there {
                    true => Ledger::after_a_loss(Vec::new()),
                    false => Ledger::default(),
                };
                (ledger, None, None)
            }
            // Longer than any ledger that was written.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                std::fs::rename(self.file(), self.name_of_a_copy()?)?;
                (Ledger::after_a_loss(Vec::new()), None, aside(&error))
            }
            Err(error) => return Err(error),
        };
        let value = change(&mut ledger);
        let written = if on_disk.as_ref() == Some(&ledger) {
            Ok(())
        } else {
            self.write(&ledger)
        };
        Ok(Changed {
            value,
            note,
            written,
        })
    }

    /// The copies that were kept of ledgers that could not be parsed.
    fn copies(&self) -> io::Result<Vec<PathBuf>> {
        let mut copies = Vec::new();
        for entry in std::fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(UNREADABLE_LEDGER_FILE) && name != SECOND_LEDGER_FILE {
                copies.push(entry.path());
            }
        }
        copies.sort();
        Ok(copies)
    }

    /// A name no copy has.
    fn name_of_a_copy(&self) -> io::Result<PathBuf> {
        let copies = self.copies()?;
        let numbered = (1..).map(|number: u32| format!("{UNREADABLE_LEDGER_FILE}.{number}"));
        std::iter::once(UNREADABLE_LEDGER_FILE.to_string())
            .chain(numbered)
            .map(|name| self.directory.join(name))
            .find(|copy| !copies.contains(copy))
            .ok_or_else(|| io::ErrorKind::AlreadyExists.into())
    }

    /// Keeps a copy of a ledger that could not be parsed, once.
    fn keep_a_copy(&self, bytes: &[u8]) -> io::Result<()> {
        let is_this = |copy: &PathBuf| read_copy(copy).is_ok_and(|kept| kept == bytes);
        if self.copies()?.iter().any(is_this) {
            return Ok(());
        }
        let copy = self.name_of_a_copy()?;
        let mut file = open_private_file(&copy, true)?;
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if written.is_err() {
            // Half of it would read as another one.
            let _ = std::fs::remove_file(&copy);
        }
        written
    }

    /// The copies that say more than what could be read of them, or that
    /// could not be read: a file only they name may still be locked.
    pub(super) fn copies_with_more(&self) -> Vec<PathBuf> {
        let has_more = |copy: &PathBuf| !read_copy(copy).is_ok_and(|bytes| saved(&bytes).1);
        let mut copies = self.copies().unwrap_or_default();
        copies.retain(has_more);
        copies
    }

    /// The lock on the ledger, until the returned file is closed.
    fn lock(&self) -> io::Result<std::fs::File> {
        let lock = self.open(LOCK_FILE, false)?;
        let locked =
            self.patience
                .wait(LOCK_WAIT, LOCK_AGAIN, &|| false, || match lock.try_lock() {
                    Ok(()) => Ok(Some(())),
                    Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                    Err(std::fs::TryLockError::Error(error)) => Err(error),
                });
        match locked {
            Ok(()) => Ok(lock),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "another process is changing the locks",
            )),
            Err(error) => Err(error),
        }
    }

    /// Writes the ledger, the second file last: it never says what the first
    /// could not be made to say, and nobody acts on that. One that could not
    /// be read back is not written.
    fn write(&self, ledger: &Ledger) -> io::Result<()> {
        let text = text_of(ledger)?;
        if text.len() as u64 > LEDGER_MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "it would be longer than what is read back",
            ));
        }
        #[cfg(test)]
        if let Some(error) = (self.fault)("write") {
            return Err(error);
        }
        self.write_one(LEDGER_FILE, &text)?;
        if self.write_one(SECOND_LEDGER_FILE, &text).is_err() {
            // It says less than the first by now.
            let _ = removed(&self.directory.join(SECOND_LEDGER_FILE));
        }
        sync_directory(&self.directory);
        self.told.0.clear();
        Ok(())
    }

    /// Writes a new file, on the disk before it takes the place of the old one.
    fn write_one(&self, name: &str, text: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(error) = (self.fault)(name) {
            return Err(error);
        }
        let new = self.directory.join(NEW_LEDGER_FILE);
        removed(&new)?;
        let mut file = self.open(NEW_LEDGER_FILE, true)?;
        file.write_all(text)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&new, self.directory.join(name))
    }

    /// Since when the upkeep waits after a loss, whatever was lost since.
    pub(super) fn waits_since(&self) -> Option<u64> {
        let file = open_own_file_for_read(&self.directory.join(LOSS_FILE)).ok()?;
        let text = crate::regular_file::read_open(file, 64).ok()?;
        std::str::from_utf8(&text).ok()?.trim().parse().ok()
    }

    /// Keeps that time, or, with none, removes it: the wait is over.
    pub(super) fn wait_since(&self, since: Option<u64>) -> io::Result<()> {
        if since.is_some() && self.waits_since() == since {
            return Ok(());
        }
        removed(&self.directory.join(LOSS_FILE))?;
        if let Some(since) = since {
            let mut file = self.open(LOSS_FILE, true)?;
            file.write_all(since.to_string().as_bytes())?;
        }
        Ok(())
    }

    /// Removes the ledger when nothing is locked any more, and the copies all
    /// of whose entries it held. The lock files and the directory stay: a
    /// process that waits for a lock holds that very file. On Windows an
    /// empty ledger stays too: it says that a file that denies everyone to
    /// execute it was not made so by us.
    pub(super) fn remove_if_empty(&self) -> io::Result<()> {
        let _lock = self.lock()?;
        let ledger = match self.read_file(None) {
            Ok(bytes) => Ledger::parsed(&bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ledger::default(),
            Err(error) => return Err(error),
        };
        if !ledger.entries.is_empty() {
            return Ok(());
        }
        removed(&self.directory.join(NEW_LEDGER_FILE))?;
        self.wait_since(None)?;
        let kept = self.copies_with_more();
        for copy in self.copies()? {
            if !kept.contains(&copy) {
                removed(&copy)?;
            }
        }
        if cfg!(windows) {
            self.write(&Ledger {
                lost_one: ledger.lost_one,
                ..Ledger::default()
            })
        } else {
            // The first says that nothing is locked until it goes too.
            removed(&self.directory.join(SECOND_LEDGER_FILE))?;
            removed(&self.file())
        }
    }

    /// Loses both files, or puts `damage` in each.
    #[cfg(test)]
    pub(super) fn lose(&self, damage: Option<&str>) {
        for file in self.files() {
            match damage {
                Some(damage) => std::fs::write(file, damage).expect("damaged"),
                None => removed(&file).expect("removed"),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn files(&self) -> [PathBuf; 2] {
        [LEDGER_FILE, SECOND_LEDGER_FILE].map(|name| self.directory.join(name))
    }

    /// Whether neither file is whole.
    #[cfg(test)]
    pub(super) fn is_lost(&self) -> bool {
        let read = self.read_file(None);
        !read.is_ok_and(|text| Ledger::parsed(&text).is_ok())
    }

    #[cfg(not(test))]
    pub(super) fn prepare(&self) -> io::Result<()> {
        crate::model_copies::prepare_shared_private_dir(&self.directory)
    }

    /// A test's ledger is in its own temporary directory, whatever the
    /// account the tests run as.
    #[cfg(test)]
    pub(super) fn prepare(&self) -> io::Result<()> {
        if let Some(error) = (self.fault)("folder") {
            return Err(error);
        }
        crate::owner_only_fs::ensure_private_dir(&self.directory)
    }
}

fn read_copy(copy: &Path) -> io::Result<Vec<u8>> {
    crate::regular_file::read_open(open_own_file_for_read(copy)?, LEDGER_MAX_BYTES)
}

/// Removes a file; one that is not there is removed.
fn removed(file: &Path) -> io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The rename itself on the disk. A failure loses nothing that was not
/// already written: the change is made again at the next call.
#[cfg(unix)]
fn sync_directory(directory: &Path) {
    if let Ok(directory) = std::fs::File::open(directory) {
        let _ = directory.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) {}
