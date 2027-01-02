//! Where the agents keep their records, and what of them is read.
//!
//! The helper reads these files for the person whose home it was given, with
//! more rights than the person has. What a link or a file of somebody else in
//! that home would lead to is not theirs, and is not read.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::names::Names;
use super::records::Shape;
use crate::agent_transcripts::{cline, codex, pi};
use crate::agent_visibility_params::{self, DesktopPlatform};
use crate::regular_file::ReadFor;

/// Folders below a store's root that are walked: a session of Claude Desktop
/// keeps a whole home of its own (`<a>/<b>/local_<id>/.claude/projects/...`).
const MAX_DEPTH: usize = 10;
/// Entries looked at in one pass, and files kept of them.
const MAX_ENTRIES: usize = 200_000;
const MAX_FILES: usize = 20_000;

/// How the records of an agent are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// A file of lines, which grows.
    Lines(Shape),
    /// A document that is written again as a whole (Cline).
    Document,
    /// A database (Hermes).
    Database,
    /// A record this build does not read.
    Unread,
}

#[derive(Debug, Clone)]
pub(super) struct Record {
    pub path: PathBuf,
    pub kind: Kind,
    pub modified: SystemTime,
}

/// The records of an agent, those used last first.
#[derive(Debug, Default)]
pub(super) struct Records {
    pub records: Vec<Record>,
    /// Not all of them were listed.
    pub cut: bool,
    /// A folder of theirs is there and could not be looked into: that none
    /// was found says nothing.
    pub unseen: bool,
}

/// The shape of the lines of `agent`; `None` for an agent this build has no
/// reader for.
fn kind_of(agent: &str) -> Option<Kind> {
    Some(match agent {
        "claude_code" | "claude_desktop" | "cursor" => Kind::Lines(Shape::Blocks),
        "codex" => Kind::Lines(Shape::Payloads),
        "openclaw" | "pi" => Kind::Lines(Shape::Messages),
        "cline" => Kind::Document,
        "hermes" => Kind::Database,
        _ => return None,
    })
}

/// The records of `agent` written since `since`. `None` for an agent this
/// build has no reader for.
pub(super) fn records(agent: &str, names: &Names, since: SystemTime) -> Option<Records> {
    let kind = kind_of(agent)?;
    let home = names.real_home().to_path_buf();
    let mut listing = Listing {
        since,
        records: Vec::new(),
        entries: 0,
        cut: false,
        unseen: false,
    };
    match agent {
        "cline" => {
            for folder in cline::conversation_folders(&home) {
                listing.look_into(&folder);
            }
            for document in cline::conversation_documents(&home) {
                listing.add(document, &kind);
            }
        }
        "hermes" => {
            for database in hermes_databases(&home) {
                if let Some(folder) = database.parent() {
                    listing.look_into(folder);
                    listing.look_into(&folder.join("profiles"));
                }
                listing.add(database, &kind);
            }
        }
        "pi" => {
            let below = Below {
                suffixes: &[".jsonl".to_string()],
                segment: "",
                excluded: &[],
            };
            for root in pi::session_roots(&home, &pi::agent_dir(&home)) {
                listing.walk(&root, &below, &kind, 0);
            }
        }
        _ => {
            let store = agent_visibility_params::transcript_store(agent)?;
            let platform = DesktopPlatform::current()?;
            let mut roots: Vec<PathBuf> = store
                .roots
                .for_platform(platform)
                .iter()
                .map(|root| home.join(root))
                .collect();
            if agent == "codex" {
                let codex_home = codex::resolve_codex_home(&home);
                // A session that was put away keeps its record.
                roots = vec![
                    codex_home.join("sessions"),
                    codex_home.join("archived_sessions"),
                ];
            }
            let below = Below {
                suffixes: &store.file_suffixes,
                segment: &store.path_segment,
                excluded: &store.excluded_segments,
            };
            for root in roots {
                listing.walk(&root, &below, &kind, 0);
            }
        }
    }
    let mut records = listing.records;
    if agent == "openclaw" {
        // The second record of a session that has its own.
        let known: std::collections::HashSet<PathBuf> =
            records.iter().map(|record| record.path.clone()).collect();
        records.retain(|record| {
            let name = record.path.file_name().and_then(|name| name.to_str());
            name.and_then(|name| name.strip_suffix(".trajectory.jsonl"))
                .is_none_or(|stem| {
                    !known.contains(&record.path.with_file_name(format!("{stem}.jsonl")))
                })
        });
    }
    if agent == "claude_desktop" {
        // What the application notes of a session beside the session's record.
        records.retain(|record| record.path.file_name().is_none_or(|n| n != "audit.jsonl"));
    }
    if agent == "cursor" {
        records = with_text_records(records);
    }
    records.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.path.cmp(&b.path))
    });
    let cut = listing.cut || records.len() > MAX_FILES;
    records.truncate(MAX_FILES);
    records.retain(|record| !names.is_in_another_profile(&record.path));
    Some(Records {
        records,
        cut,
        unseen: listing.unseen,
    })
}

/// Cursor writes a session as lines, as a text, or both: the text names no
/// argument this reads.
fn with_text_records(records: Vec<Record>) -> Vec<Record> {
    let is_text = |path: &Path| path.extension().is_some_and(|extension| extension == "txt");
    let with_lines: std::collections::HashSet<PathBuf> = records
        .iter()
        .filter(|record| !is_text(&record.path))
        .map(|record| record.path.with_extension(""))
        .collect();
    records
        .into_iter()
        .filter_map(|mut record| {
            if is_text(&record.path) {
                if with_lines.contains(&record.path.with_extension("")) {
                    return None;
                }
                record.kind = Kind::Unread;
            }
            Some(record)
        })
        .collect()
}

/// `~/.hermes`, the place its installer on Windows uses, and the homes of its
/// profiles.
fn hermes_databases(home: &Path) -> Vec<PathBuf> {
    const DATABASE: &str = "state.db";
    let mut homes = vec![home.join(".hermes")];
    #[cfg(windows)]
    homes.push(home.join("AppData").join("Local").join("hermes"));
    if let Some(moved) = crate::supported_agents::agent_home_env("HERMES_HOME") {
        homes.push(moved);
    }
    let profiles: Vec<PathBuf> = homes
        .iter()
        .filter_map(|home| std::fs::read_dir(home.join("profiles")).ok())
        .flat_map(|entries| entries.flatten().take(256))
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect();
    homes.extend(profiles);
    homes.sort();
    homes.dedup();
    homes.into_iter().map(|home| home.join(DATABASE)).collect()
}

/// Which files below a root are records.
struct Below<'a> {
    suffixes: &'a [String],
    /// A folder that is on their way.
    segment: &'a str,
    /// Folders that are not looked into.
    excluded: &'a [String],
}

struct Listing {
    since: SystemTime,
    records: Vec<Record>,
    entries: usize,
    cut: bool,
    unseen: bool,
}

impl Listing {
    /// The entries of a folder; none of one that is not there.
    fn look_into(&mut self, folder: &Path) -> Option<std::fs::ReadDir> {
        match std::fs::read_dir(folder) {
            Ok(entries) => Some(entries),
            Err(e) => {
                self.unseen |= e.kind() != std::io::ErrorKind::NotFound;
                None
            }
        }
    }

    /// Links to folders are not followed.
    fn walk(&mut self, folder: &Path, below: &Below<'_>, kind: &Kind, depth: usize) {
        let Some(entries) = self.look_into(folder) else {
            return;
        };
        for entry in entries.flatten() {
            self.entries += 1;
            if self.entries > MAX_ENTRIES {
                self.cut = true;
                return;
            }
            let Ok(found) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if found.is_dir() {
                if depth < MAX_DEPTH && !below.excluded.iter().any(|excluded| excluded == name) {
                    self.walk(&entry.path(), below, kind, depth + 1);
                }
            } else if found.is_file() && below.suffixes.iter().any(|suffix| name.ends_with(suffix))
            {
                let path = entry.path();
                let on_its_way = below.segment.is_empty()
                    || path
                        .components()
                        .any(|part| part.as_os_str() == below.segment);
                if on_its_way {
                    self.add(path, kind);
                }
            }
        }
    }

    fn add(&mut self, path: PathBuf, kind: &Kind) {
        let Ok(found) = std::fs::symlink_metadata(&path) else {
            return;
        };
        let mut modified = found.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if *kind == Kind::Database {
            // What was written last is in the log beside it.
            let mut log = path.clone().into_os_string();
            log.push("-wal");
            if let Ok(log) = std::fs::symlink_metadata(&log).and_then(|log| log.modified()) {
                modified = modified.max(log);
            }
        }
        if modified >= self.since {
            self.records.push(Record {
                path,
                kind: kind.clone(),
                modified,
            });
        }
    }
}

/// Opens a record of the person whose home `names` was made for.
pub(super) fn open(names: &Names, path: &Path) -> std::io::Result<File> {
    let _theirs = ReadFor::new(names.person());
    crate::regular_file::open(path, false)
}

/// Whether every file beside `document` is this person's: a conversation of
/// Cline is several files.
pub(super) fn is_all_theirs(names: &Names, document: &Path) -> bool {
    let Some(entries) = document
        .parent()
        .and_then(|dir| std::fs::read_dir(dir).ok())
    else {
        return false;
    };
    let Some(person) = names.person() else {
        return true;
    };
    entries.flatten().all(|entry| {
        let file = crate::regular_file::open(&entry.path(), false);
        file.is_ok_and(|file| person.owns(&file))
            || entry.file_type().is_ok_and(|found| !found.is_file())
    })
}
