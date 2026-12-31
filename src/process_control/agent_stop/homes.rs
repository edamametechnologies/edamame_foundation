//! Whether an agent's extension is in the home of the user of an editor.
//!
//! A home is its user's: a folder in it can be on a server that does not
//! answer, and a read there cannot be called off. A probe comes before every
//! stop, so it waits for none of this: what is asked is answered with what
//! the last look found, and a look runs on a thread of its own, never more
//! than one for an account.

use crate::process_control::agent_quarantine::matches;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use undeadlock::CustomDashMap;

/// How long a look may take before what it is for reads as not known.
const LOOK_LIMIT: Duration = Duration::from_secs(2);
/// How long what a look found is taken for what is there.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// The most accounts looked at in one life of the process, but for those
/// whose thread has ended.
const MAX_ACCOUNTS: usize = 64;
/// The most folder entries one look reads: an editor with thousands of
/// extensions is none.
const MAX_ENTRIES: usize = 20_000;
/// The most folders and links one look goes through, which also bounds how
/// deep it goes: links can lead to each other.
const MAX_STEPS: usize = 512;

type Look = dyn Fn(&str, &[String]) -> Option<bool> + Send + Sync;

#[derive(Default)]
struct Account {
    /// Whether the account's thread runs, or waits for a read that does not
    /// come back.
    looking: bool,
    /// By the folders asked for.
    answers: HashMap<Vec<String>, Answer>,
}

#[derive(Default)]
struct Answer {
    /// Since when a look is asked for that has not come back.
    wanted: Option<Instant>,
    /// When the last look came back, and what it found.
    last: Option<(Instant, Option<bool>)>,
}

/// What was found in the homes, by account.
#[derive(Clone)]
pub(super) struct Homes {
    accounts: Arc<CustomDashMap<String, Account>>,
    look: Arc<Look>,
    limit: Duration,
    again: Duration,
}

impl Homes {
    /// The homes of this machine: `home_of` gives an account's.
    pub(super) fn new(home_of: fn(&str) -> Option<PathBuf>) -> Self {
        let look = move |account: &str, folders: &[String]| holds(&home_of(account)?, folders);
        Self::with(look, LOOK_LIMIT, LOOK_AGAIN)
    }

    pub(super) fn with(
        look: impl Fn(&str, &[String]) -> Option<bool> + Send + Sync + 'static,
        limit: Duration,
        again: Duration,
    ) -> Self {
        Self {
            accounts: Arc::new(CustomDashMap::new("agent_editor_homes")),
            look: Arc::new(look),
            limit,
            again,
        }
    }

    /// Whether one of `folders` is under the home of `account`, as last
    /// seen; `None` when that is not known: not looked at yet, a look that
    /// does not come back, or one that could not tell. Returns at once, and
    /// has the home looked at when that is due.
    pub(super) fn known(&self, account: &str, folders: &[String]) -> Option<bool> {
        if !self.accounts.contains_key(account) && self.accounts.len() >= MAX_ACCOUNTS {
            self.accounts.retain(|_, held| held.looking);
            if self.accounts.len() >= MAX_ACCOUNTS {
                return None;
            }
        }
        let (known, start) = {
            let mut held = self.accounts.entry(account.to_string()).or_default();
            let held = &mut *held;
            let answer = held.answers.entry(folders.to_vec()).or_default();
            let due = answer
                .last
                .is_none_or(|(looked, _)| looked.elapsed() >= self.again);
            if answer.wanted.is_none() && due {
                answer.wanted = Some(Instant::now());
            }
            let late = answer
                .wanted
                .is_some_and(|since| since.elapsed() >= self.limit);
            let known = answer.last.filter(|_| !late).and_then(|(_, found)| found);
            let start = answer.wanted.is_some() && !held.looking;
            held.looking |= start;
            (known, start)
        };
        if start && !self.start(account) {
            if let Some(mut held) = self.accounts.get_mut(account) {
                held.looking = false;
            }
        }
        known
    }

    /// Starts the account's thread; whether there is one.
    fn start(&self, account: &str) -> bool {
        let (homes, account) = (self.clone(), account.to_string());
        std::thread::Builder::new()
            .name("agent-editor-homes".to_string())
            .spawn(move || {
                while let Some(folders) = homes.next(&account) {
                    let found = (homes.look)(&account, &folders);
                    if let Some(mut held) = homes.accounts.get_mut(&account) {
                        held.answers.insert(
                            folders,
                            Answer {
                                wanted: None,
                                last: Some((Instant::now(), found)),
                            },
                        );
                    }
                }
            })
            .is_ok()
    }

    /// What the account's thread looks for next. Without anything it ends,
    /// which is noted in the same step: what is asked for after that starts
    /// another.
    fn next(&self, account: &str) -> Option<Vec<String>> {
        let mut held = self.accounts.get_mut(account)?;
        let next = held
            .answers
            .iter()
            .filter_map(|(folders, answer)| Some((answer.wanted?, folders)))
            .min_by_key(|(since, _)| *since)
            .map(|(_, folders)| folders.clone());
        held.looking = next.is_some();
        next
    }
}

/// Whether one of `folders` (`~/...`, with `*` for any text in a name) is
/// under `home`; `None` when that could not be told: a folder that cannot be
/// read, one with more entries than are read, or a link out of the home,
/// which is not followed.
pub(super) fn holds(home: &Path, folders: &[String]) -> Option<bool> {
    let mut walk = Walk {
        home,
        entries: MAX_ENTRIES,
        steps: MAX_STEPS,
    };
    any(folders.iter().map(|folder| {
        let names: Vec<OsString> = folder
            .strip_prefix("~/")?
            .split('/')
            .map(Into::into)
            .collect();
        walk.holds(Path::new(""), &names)
    }))
}

/// Whether one of `answers` is yes: one that could not be told leaves the
/// others open.
fn any(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut found = Some(false);
    for answer in answers {
        match answer {
            Some(true) => return Some(true),
            Some(false) => {}
            None => found = None,
        }
    }
    found
}

/// One look below a home. A link is read and never followed by the system:
/// the walk goes on where it leads while that is in the home. What the user
/// changes under the walk can only change the answer they are shown.
struct Walk<'a> {
    home: &'a Path,
    entries: usize,
    steps: usize,
}

impl Walk<'_> {
    /// Whether `names` leads to a folder from `here`, a folder of the home
    /// without a link in its path (written from the home on).
    fn holds(&mut self, here: &Path, names: &[OsString]) -> Option<bool> {
        let Some((name, rest)) = names.split_first() else {
            return Some(true);
        };
        self.steps = self.steps.checked_sub(1)?;
        if name == ".." {
            return self.holds(here.parent()?, rest);
        }
        let Some(pattern) = name.to_str().filter(|name| name.contains('*')) else {
            return self.enters(here, name, rest);
        };
        let entries = match std::fs::read_dir(self.home.join(here)) {
            Ok(entries) => entries,
            Err(error) => return absent(&error),
        };
        let mut found = Some(false);
        for entry in entries {
            self.entries = self.entries.checked_sub(1)?;
            let Ok(entry) = entry else {
                found = None;
                continue;
            };
            let name = entry.file_name();
            if !matches(pattern, &name.to_string_lossy()) {
                continue;
            }
            match self.enters(here, &name, rest) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => found = None,
            }
        }
        found
    }

    /// The same for the entry `name` of `here`, whatever it is.
    fn enters(&mut self, here: &Path, name: &OsStr, rest: &[OsString]) -> Option<bool> {
        let path = self.home.join(here).join(name);
        let kind = match std::fs::symlink_metadata(&path) {
            Ok(entry) => entry.file_type(),
            Err(error) => return absent(&error),
        };
        if !kind.is_symlink() {
            return if kind.is_dir() {
                self.holds(&here.join(name), rest)
            } else {
                Some(false)
            };
        }
        let target = std::fs::read_link(&path).ok()?;
        let (from, target) = if target.is_absolute() {
            (Path::new(""), target.strip_prefix(self.home).ok()?)
        } else {
            (here, target.as_path())
        };
        let mut names = Vec::new();
        for part in target.components() {
            match part {
                Component::CurDir => {}
                Component::ParentDir => names.push("..".into()),
                // A `*` in a target is a letter, and here it would be read
                // as any text.
                Component::Normal(name) if !name.to_string_lossy().contains('*') => {
                    names.push(name.to_os_string());
                }
                _ => return None,
            }
        }
        names.extend_from_slice(rest);
        self.holds(from, &names)
    }
}

/// What a read that failed says: that nothing is there, or nothing at all.
fn absent(error: &std::io::Error) -> Option<bool> {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory).then_some(false)
}
