//! The folders each AI agent used, from the records the agents keep.
//!
//! An act counts, a mention never does: a folder is listed when a record says
//! that a file tool ran on it, or that a session worked in it. A refused or
//! failed call, a path in a text or in a shell command, and a call of an
//! agent whose records name no file argument give no folder. What is not
//! known is said (`not_measured`, `complete`, `uncertain`), never left to
//! read as "none".
//!
//! The parts:
//! - [`read_agent_folders`]: the reader. Files are read from where the last
//!   pass ended, within a time and a number of bytes, and each name is
//!   resolved on the disk as it is found (`names`). Blocking; the helper runs
//!   it for the application, a program that runs as the person calls it.
//! - [`changed_folders`]: the second source, the file changes the system
//!   attributed to an agent.
//! - [`merge_folder_uses`]: what is kept from one reading to the next.
//! - [`FolderRules`]: what a list allows, the report, and what is refused.
//!
//! Which tools name a file, and the folders that are always allowed, are
//! published (`agent_visibility_params::agent_folders`).

mod always_allowed;
pub(crate) mod disks;
mod names;
mod reader;
mod records;
mod stores;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use edamame_backend::ai_folder_backend::{
    bound_folders, folders_digest, AiFolderBackend, AiFoldersSummaryBackend, FOLDER_KIND,
    FOLDER_SOURCE_RECORD, FOLDER_SOURCE_SYSTEM,
};
use edamame_backend::ai_folder_rule::{CanonicalFolder, FolderRule, FolderSystem};
use edamame_backend::ai_whitelist_backend::AiWhitelistSelectorBackend;
use serde::{Deserialize, Serialize};

use crate::agent_visibility_params;
use always_allowed::AlwaysAllowed;

pub use reader::read_agent_folders;

/// Uses older than this are not listed.
pub const FOLDER_WINDOW_DAYS: i64 = 30;

/// When something was first and last done.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times {
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
}

impl Times {
    fn at(at: DateTime<Utc>) -> Self {
        Self {
            first: at,
            last: at,
        }
    }

    fn with(self, other: Self) -> Self {
        Self {
            first: self.first.min(other.first),
            last: self.last.max(other.last),
        }
    }
}

fn joined(a: Option<Times>, b: Option<Times>) -> Option<Times> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.with(b)),
        (a, b) => a.or(b),
    }
}

/// Where a use was seen.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FolderSource {
    /// The agent's own record.
    Record,
    /// A file change the system attributed to the agent.
    System,
}

/// What was done in a folder, and when.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderActs {
    /// When files in it were read, or the folder itself was listed, searched
    /// or worked in.
    pub read: Option<Times>,
    /// When files in it were written or deleted.
    pub changed: Option<Times>,
    pub source: FolderSource,
}

impl FolderActs {
    fn times(&self) -> Option<Times> {
        joined(self.read, self.changed)
    }

    fn with(self, other: Self) -> Self {
        Self {
            read: joined(self.read, other.read),
            changed: joined(self.changed, other.changed),
            source: self.source.min(other.source),
        }
    }

    /// Without what ended before `since`; `None` when nothing is left.
    fn in_the_window(self, since: DateTime<Utc>) -> Option<Self> {
        let recent = |times: Option<Times>| times.filter(|times| times.last >= since);
        let left = Self {
            read: recent(self.read),
            changed: recent(self.changed),
            ..self
        };
        left.times().map(|_| left)
    }
}

/// The uses of one folder by one agent. A list holds one per `path`.
///
/// The two sorts of uses are kept apart, each with its own times: an agent is
/// stopped for a certain use only, at the time of that use.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FolderUse {
    /// The canonical name (`edamame_backend::ai_folder_rule`).
    pub path: String,
    /// The uses known to have happened, and to be the agent's.
    pub certain: Option<FolderActs>,
    /// The others. The record shows a call and not what became of it, and the
    /// disk only does not say otherwise; or a program the agent started
    /// changed the file. They are shown, and nothing is stopped for them.
    pub uncertain: Option<FolderActs>,
    /// The folder was no longer there when it was looked at.
    pub missing: bool,
}

impl FolderUse {
    /// An agent's record names the folder: a reading then says whether it is
    /// still there. The system's changes do not.
    fn is_in_a_record(&self) -> bool {
        [self.certain, self.uncertain]
            .iter()
            .flatten()
            .any(|acts| acts.source == FolderSource::Record)
    }
}

/// Why the folders of an agent are not known.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FoldersNotMeasured {
    /// There is no reader for this agent, or for this system.
    NoReader,
    /// The agent's records name no file argument.
    NoFileInRecords,
    /// The agent left no record in the window.
    NoRecords,
    /// There are records, and none could be read.
    Unreadable,
}

/// What a pass over the records of one agent gives.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AgentFolderReading {
    pub agent: String,
    /// `None` when the folders are measured.
    pub not_measured: Option<FoldersNotMeasured>,
    /// Everything in the window was read. `false` while a first reading goes
    /// on over several passes: call again.
    pub complete: bool,
    /// Something of the window will never be in the list: too many folders,
    /// one with too long a name, a record that cannot be read, a line that is
    /// too long.
    pub truncated: bool,
    /// Uses before this time are not in the list.
    pub since: DateTime<Utc>,
    pub read_at: DateTime<Utc>,
    /// Sorted by folder.
    pub folders: Vec<FolderUse>,
    /// Records in the window, and those of them that could not be read.
    pub records: u32,
    pub unread_records: u32,
    /// Bytes read by this pass.
    pub bytes_read: u64,
}

/// A file change the system attributed to an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    /// As the system reports it, without links.
    pub path: String,
    pub at: DateTime<Utc>,
    /// The agent's own process wrote it. `false`: a program it started did,
    /// which may be one a person went on using (an editor opened from the
    /// agent).
    pub by_the_agent_itself: bool,
}

/// The folders of the files `agent` changed, from the changes the system
/// attributed to it. Those of the programs it started are not certain.
/// Empty for an agent whose processes also write for a person (an editor):
/// whose change it was is then not known.
pub fn changed_folders(agent: &str, home: &Path, changes: &[FileChange]) -> Vec<FolderUse> {
    let writes_alone = agent_visibility_params::agent_folders()
        .is_some_and(|published| published.file_changes.iter().any(|known| known == agent));
    let (true, Some(system), Some(home)) = (writes_alone, FolderSystem::current(), home.to_str())
    else {
        return Vec::new();
    };
    let uses = changes.iter().filter_map(|change| {
        let file = CanonicalFolder::parse_with_home(&change.path, home, system).ok()?;
        let acts = Some(FolderActs {
            read: None,
            changed: Some(Times::at(change.at)),
            source: FolderSource::System,
        });
        let certain = change.by_the_agent_itself;
        Some(FolderUse {
            path: folder_of(file.as_str())?,
            certain: acts.filter(|_| certain),
            uncertain: acts.filter(|_| !certain),
            missing: false,
        })
    });
    merge_folder_uses(uses.collect(), Vec::new(), DateTime::<Utc>::MIN_UTC)
}

/// The folder of a file with a canonical name.
fn folder_of(file: &str) -> Option<String> {
    let (folder, name) = file.rsplit_once('/')?;
    if name.is_empty() {
        return None;
    }
    Some(match folder {
        "" => "/".to_string(),
        // The root of a drive.
        drive if drive.ends_with(':') => format!("{drive}/"),
        folder => folder.to_string(),
    })
}

/// `held`, what is known of an agent's folders, with a newer reading. A use
/// stays until it is older than `since`: agents delete old records. What is
/// certain is not mixed with what is not.
pub fn merge_folder_uses(
    held: Vec<FolderUse>,
    newer: Vec<FolderUse>,
    since: DateTime<Utc>,
) -> Vec<FolderUse> {
    let both = |a: Option<FolderActs>, b: Option<FolderActs>| match (a, b) {
        (Some(a), Some(b)) => Some(a.with(b)),
        (a, b) => a.or(b),
    };
    let mut folders: BTreeMap<String, FolderUse> = BTreeMap::new();
    for next in held.into_iter().chain(newer) {
        let Some(known) = folders.get_mut(&next.path) else {
            folders.insert(next.path.clone(), next);
            continue;
        };
        if next.is_in_a_record() {
            known.missing = next.missing;
        }
        known.certain = both(known.certain, next.certain);
        known.uncertain = both(known.uncertain, next.uncertain);
    }
    folders
        .into_values()
        .map(|folder| FolderUse {
            certain: folder.certain.and_then(|acts| acts.in_the_window(since)),
            uncertain: folder.uncertain.and_then(|acts| acts.in_the_window(since)),
            ..folder
        })
        .filter(|folder| folder.certain.is_some() || folder.uncertain.is_some())
        .collect()
}

/// A folder an agent used after its list was in force, and that the list does
/// not allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedFolder {
    pub path: String,
    /// The last use the list does not allow.
    pub last_seen: DateTime<Utc>,
    /// Files in it were changed, not only read.
    pub changed: bool,
}

/// What the list of one agent allows on this system, with what is always
/// allowed.
pub struct FolderRules {
    system: FolderSystem,
    rules: Vec<FolderRule>,
    always: AlwaysAllowed,
    unread: Vec<String>,
}

impl FolderRules {
    /// `selectors`: the entries of the agent's list; those of another kind
    /// are left out. `None` where no agent is followed (phones), or when
    /// nothing is published on folders.
    pub fn new(agent: &str, selectors: &[AiWhitelistSelectorBackend]) -> Option<Self> {
        let system = FolderSystem::current()?;
        let published = agent_visibility_params::agent_folders()?;
        let mut rules = Vec::new();
        let mut unread = Vec::new();
        for selector in selectors.iter().filter(|s| s.kind == FOLDER_KIND) {
            let named = selector.system.as_deref().unwrap_or("any").trim();
            let on = match named {
                "any" | "" => None,
                named => match FolderSystem::parse(named) {
                    Some(other) if other != system => continue,
                    Some(this) => Some(this),
                    None => {
                        unread.push(selector.key.clone());
                        continue;
                    }
                },
            };
            match FolderRule::parse(&selector.key, on) {
                Ok(rule) => rules.push(rule),
                Err(_) => unread.push(selector.key.clone()),
            }
        }
        Some(Self {
            system,
            rules,
            always: AlwaysAllowed::new(&published, agent, system),
            unread,
        })
    }

    /// The entries this build cannot read. The list would seem to allow less
    /// than it does: nothing is refused while there is one.
    pub fn unread(&self) -> &[String] {
        &self.unread
    }

    fn allows(&self, folder: &CanonicalFolder, changes: bool) -> bool {
        self.rules.iter().any(|rule| rule.allows(folder)) || self.always.allows(folder, changes)
    }

    /// The folders used after `since` that the list does not allow, the most
    /// recent first. Only certain uses, by their own times, and each for what
    /// it was: a read is not refused because of an older change.
    pub fn refused(&self, uses: &[FolderUse], since: DateTime<Utc>) -> Vec<RefusedFolder> {
        if !self.unread.is_empty() {
            return Vec::new();
        }
        let mut refused: Vec<RefusedFolder> = uses
            .iter()
            .filter_map(|folder| {
                let certain = folder.certain?;
                let name = CanonicalFolder::parse(&folder.path, self.system).ok()?;
                let last = |times: Option<Times>, changes: bool| {
                    times
                        .map(|times| times.last)
                        .filter(|last| *last > since && !self.allows(&name, changes))
                };
                let changed = last(certain.changed, true);
                Some(RefusedFolder {
                    path: folder.path.clone(),
                    last_seen: changed.max(last(certain.read, false))?,
                    changed: changed.is_some(),
                })
            })
            .collect();
        refused.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.path.cmp(&b.path))
        });
        refused
    }

    /// The list as it is sent, within its bound, and whether folders were
    /// left out. Those the list does not allow stay first.
    ///
    /// `since`: from when a use counts for the Hub, the latest `folders_since`
    /// of the lists that cover the agent and say something of folders; `None`
    /// when there is no such list. (What is refused here also waits for the
    /// first time this device had the list: [`Self::refused`].)
    pub fn report(
        &self,
        uses: &[FolderUse],
        since: Option<DateTime<Utc>>,
    ) -> (Vec<AiFolderBackend>, bool) {
        let mut outside = std::collections::HashSet::new();
        let rows = uses
            .iter()
            .filter_map(|folder| {
                let name = CanonicalFolder::parse(&folder.path, self.system).ok()?;
                let (told, confirmed) = self.told(&name, folder, since)?;
                let times = told.times()?;
                let changes = changes_that_count(&told, since).unwrap_or(told.changed.is_some());
                if !self.allows(&name, changes) {
                    outside.insert(folder.path.clone());
                }
                Some(AiFolderBackend {
                    path: folder.path.clone(),
                    system: self.system.as_str().to_string(),
                    read: told.read.is_some(),
                    changed: told.changed.is_some(),
                    source: match told.source {
                        FolderSource::Record => FOLDER_SOURCE_RECORD,
                        FolderSource::System => FOLDER_SOURCE_SYSTEM,
                    }
                    .to_string(),
                    confirmed,
                    builtin: self.always.allows(&name, changes),
                    missing: folder.missing,
                    first_seen: times.first,
                    last_seen: times.last,
                })
            })
            .collect();
        bound_folders(rows, |row| outside.contains(&row.path))
    }

    /// The uses the one row of a folder tells, and whether they are certain.
    ///
    /// A row has one time and one `confirmed`, so it tells one sort of uses,
    /// with the times of that sort: never a certain use at the time of one
    /// that is not. The certain ones, unless they give no reason to refuse the
    /// folder and the others do: those would be told as "none".
    fn told(
        &self,
        name: &CanonicalFolder,
        folder: &FolderUse,
        since: Option<DateTime<Utc>>,
    ) -> Option<(FolderActs, bool)> {
        let is_refused = |acts: &FolderActs| {
            changes_that_count(acts, since).is_some_and(|changes| !self.allows(name, changes))
        };
        match (folder.certain, folder.uncertain) {
            (Some(certain), Some(uncertain)) if is_refused(&uncertain) && !is_refused(&certain) => {
                Some((uncertain, false))
            }
            (Some(certain), _) => Some((certain, true)),
            (None, uncertain) => uncertain.map(|acts| (acts, false)),
        }
    }
}

/// Whether something was changed, among the uses after `since`; `None` when
/// there is no such use.
fn changes_that_count(acts: &FolderActs, since: Option<DateTime<Utc>>) -> Option<bool> {
    let counts = |times: Option<Times>| {
        times.is_some_and(|times| since.is_none_or(|since| times.last > since))
    };
    let changed = counts(acts.changed);
    (changed || counts(acts.read)).then_some(changed)
}

/// What the report says of a list sent whole.
pub fn folders_summary(
    rows: &[AiFolderBackend],
    truncated: bool,
    since: DateTime<Utc>,
) -> AiFoldersSummaryBackend {
    AiFoldersSummaryBackend {
        digest: folders_digest(rows),
        count: rows.len().try_into().unwrap_or(u32::MAX),
        truncated,
        since,
    }
}
