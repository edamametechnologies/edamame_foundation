//! One program file, opened once: everything that is checked and everything
//! that is changed goes through that open file, never through its path, so
//! that nothing put at the path in between is read or changed.

use serde::{Deserialize, Serialize};

#[cfg(unix)]
#[path = "program_unix.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "program_windows.rs"]
mod platform;

#[cfg(unix)]
pub(super) use platform::list;
#[cfg(target_os = "windows")]
pub(in crate::process_control) use platform::stays_here;
pub(super) use platform::{
    folder_is_the_same, in_a_mark, names, open, resolve, Program, A_NUMBER_IS_ONE_FILES,
};
#[cfg(all(test, unix))]
pub(super) use platform::{Call, Way, NOT_AT_ITS_PATH, OPENED, REFUSED, WAY};
use std::ffi::OsString;
use std::path::Path;

/// What a lock changed on a file, and so what a release gives back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Change {
    /// The execute bits that were removed (macOS, Linux). 0 when the file
    /// was not runnable: nothing is given back.
    ModeBits(u32),
    /// One entry added to the access list: nobody may execute (Windows).
    DenyExecute,
    /// Nothing: the access list had that very entry before the lock, and
    /// keeps it (Windows).
    DeniedBefore,
}

impl Change {
    /// What two locks of one file changed together. A release gives back what
    /// either says: never less than was taken.
    pub(super) fn with(self, other: Change) -> Change {
        match (self, other) {
            (Change::ModeBits(one), Change::ModeBits(two)) => Change::ModeBits(one | two),
            (Change::DeniedBefore, other) => other,
            (one, _) => one,
        }
    }

    /// Whether nothing was removed: the file was not runnable before.
    pub(super) fn is_nothing(self) -> bool {
        matches!(self, Change::DeniedBefore | Change::ModeBits(0))
    }
}

/// What a file itself says about a lock of ours: the mark (macOS, Linux) or
/// the access entry (Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Trace {
    /// The key of its entry in the ledger; 0 where the trace does not say.
    pub entry: u64,
    /// The agents it was locked for; none where the trace does not say.
    pub agents: Vec<String>,
    /// The account that locked it; `None` where the trace does not say.
    pub by: Option<u32>,
    pub change: Change,
}

impl Trace {
    /// Whether it does not say for whom it is: the access entry.
    pub(super) fn names_nobody(&self) -> bool {
        self.agents.is_empty()
    }
}

/// What a file says of itself at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct State {
    /// Whether nobody can start it.
    pub is_locked: bool,
    /// The execute bits it has (macOS, Linux).
    pub bits: u32,
    pub trace: Option<Trace>,
}

/// What finds a file again that is no longer at its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Known {
    /// Its file system, which has another number once the machine started
    /// again, on some systems.
    pub device: u64,
    pub file_id: u64,
    /// What Linux finds a file by, where the file system gives it.
    pub handle: Option<String>,
    /// What tells its file system from another one (macOS, Linux).
    pub volume: Option<Volume>,
}

/// A file system, told by the topmost folder of it that a path goes through:
/// another one that has its number, at the same place, has another folder
/// there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Volume {
    pub path: String,
    pub number: u64,
    /// When that folder was made, where the file system says so.
    pub born: Option<u64>,
}

/// A file looked for by its number on its file system.
pub(super) enum ByNumber {
    Found(Program),
    /// The file with the number, on a file system that is not known to be
    /// the one: another file there says nothing of the one looked for.
    #[cfg(unix)]
    Elsewhere(Program),
    /// Its file system says that there is no such file.
    Gone,
    /// The system lets an ordinary account find no file that way.
    #[cfg(unix)]
    NotAllowed,
    /// Its file system is not there, or cannot tell.
    Unknown,
}

#[cfg(all(test, unix))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Numbers {
    AsTheSystemCan,
    NotAllowed,
    Unknown,
}

#[cfg(all(test, unix))]
thread_local! {
    /// Set by a test: no file is found by its number, and why.
    pub(super) static NUMBERS: std::cell::Cell<Numbers> =
        const { std::cell::Cell::new(Numbers::AsTheSystemCan) };
}

/// Looks for the file `known`, which was at `path`, by its number on its file
/// system, wherever it is there now.
pub(super) fn by_number(path: &Path, known: &Known) -> ByNumber {
    #[cfg(all(test, unix))]
    match NUMBERS.get() {
        Numbers::AsTheSystemCan => {}
        Numbers::NotAllowed => return ByNumber::NotAllowed,
        Numbers::Unknown => return ByNumber::Unknown,
    }
    platform::by_number(path, known)
}

/// The names in a folder.
#[derive(Debug, Default)]
pub(super) struct Listed {
    pub names: Vec<OsString>,
    /// Why there may be more of them.
    pub cut_off: Option<&'static str>,
}

const TOO_MANY_ENTRIES: &str = "the folder has more entries than are looked at";

/// Why a path gave no program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NotOpened {
    /// Nothing is there.
    Missing,
    /// What is there is not a program file: a link, a directory, a device.
    NotAFile(&'static str),
    /// A folder on the way is a link: the path is not a real one, or no
    /// longer.
    LinkOnTheWay,
    /// It could not be opened or read.
    Unreadable(String),
}

/// What is said of a path with a link on the way, where it was a real one.
pub(super) const LINK_ON_THE_WAY: &str = "a folder on its way was replaced by a link";

/// What stands against locking a file that is runnable.
pub(super) const HARD_LINKED: &str =
    "the file has other names (hard links) that are not this agent's: another program may be the \
     same file";
pub(super) const SPECIAL_FILE: &str = "the file runs as its owner or its group (set-user-id)";
/// What is said of a file that is no longer as it was when it was decided
/// what to change on it.
const CHANGED: &str = "its permissions changed while it was read";
/// What is said of a path that is not followed (Windows).
#[cfg(target_os = "windows")]
pub(super) const ANOTHER_MACHINE: &str = "it leads to another machine, and is not followed there";
pub(super) const TOO_MANY_NAMES: &str = "the file has more names (hard links) than are looked for";

/// The most names a file that is locked may have: each is in the ledger.
pub(super) const MOST_NAMES: u64 = 65;
