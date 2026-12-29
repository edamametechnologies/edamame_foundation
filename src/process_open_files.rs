//! Open files of a batch of processes, read now, for the attack pattern
//! detector's live open-file scan.
//!
//! Measured where other processes' open files are readable: in-process for
//! standalone core (posture, root), and in the helper for the app
//! (`process_open_files` utility order), which keeps the per-process handle
//! enumeration out of the app process.
//!
//! A pid names whichever process holds it when the files are read, and a
//! pid the consumer took from an old record may belong to another process
//! by then. Each reported process therefore carries the identity of the
//! process that held the pid during the read (its start and its image), so
//! the consumer can tell its own process from a later one.

use flodbadd::open_files::OpenFilesRead;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Processes measured per batch; the rest are reported as `truncated`.
pub const MAX_PROCESSES: usize = 1024;

/// Time spent enumerating per batch; the processes left are reported as
/// `truncated`. Below the helper order's 45 s timeout. Each process is
/// given a share of what is left (what is left, divided by the processes
/// left), and a process its share does not cover reads partial
/// (`flodbadd::open_files::read_open_files_fresh_by`, Linux).
pub const MEASUREMENT_BUDGET: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOpenFiles {
    pub pid: u32,
    /// Open disk-backed file paths, read from the OS now.
    pub files: Vec<String>,
    /// The start of the process that held the pid when the reading of its
    /// files began, in milliseconds since the Unix epoch, as every reader of
    /// a live process derives it
    /// (`flodbadd::process_events::process_start_ms`). A process that lost
    /// its pid never gets it back, so when this is another process than the
    /// one the consumer knows under the pid, none of `files` is that one's,
    /// whatever held the pid when the reading ended. `None` when it was not
    /// measured: the process or its start could not be read, or the pid was
    /// free when the reading began and taken before it ended. A missing
    /// field (a sender that predates it) reads as `None`.
    pub start_ms: Option<u64>,
    /// The image of that process (`process_control::process_image_path`),
    /// under the same rule as `start_ms`.
    pub image_path: Option<String>,
    /// Handles of the process whose name was not read
    /// (`flodbadd::open_files::OpenFilesRead::unanswered`: on Windows, a
    /// name query that waited past `flodbadd::open_files::NAME_QUERY_TIMEOUT`
    /// behind an I/O pending on the file, the handles left once the read
    /// spent `flodbadd::open_files::NAME_QUERY_PROCESS_BUDGET` or while a
    /// query of the process waited, and those not asked at the host-wide
    /// ceiling; on Linux, the descriptors whose holding was not decided,
    /// whose paths are in `files` and `files_without_read`). Above 0, `files`
    /// is partial: those handles were not measured, never "not held". A
    /// missing field (a sender that predates it) reads as `None`: that sender
    /// waited on every name query instead.
    pub unanswered_names: Option<u32>,
    /// Of `files`, those the process was not shown to hold through a
    /// descriptor opened to read the file's content, each once, sorted
    /// (`flodbadd::open_files::OpenFilesRead::without_read`). The detector
    /// reads them as open files of the process; the content scan does not
    /// read them. A missing field (a sender that predates it) reads as
    /// `None`: the scan reads none of the process's files.
    pub files_without_read: Option<Vec<String>>,
}

/// The name queries of the reader that measured a batch
/// (`flodbadd::open_files::name_queries_*`), on Linux its walks of a
/// descriptor's path. All 0 on macOS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameQueryCounts {
    /// Queries given up on that still waited when the batch ended, each
    /// holding a thread of the reader.
    pub waiting: u32,
    /// Queries given up on since the reader started.
    pub abandoned_total: u64,
    /// Handles left unnamed since the reader started because
    /// `flodbadd::open_files::MAX_NAME_QUERY_THREADS` queries were in
    /// flight or waiting: while that lasts no process's files are named.
    pub capped_total: u64,
    /// Of those, the handles of this batch: above 0, the host-wide ceiling
    /// was reached during it.
    pub capped_in_batch: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOpenFilesBatch {
    /// Only the processes with at least one open file, or with a handle
    /// whose name was not read (`ProcessOpenFiles::unanswered_names`).
    pub processes: Vec<ProcessOpenFiles>,
    /// Processes past `MAX_PROCESSES` or the time budget were not measured.
    pub truncated: bool,
    /// How many of the distinct processes asked for were read before the
    /// batch ended (those past `MAX_PROCESSES` or the time budget were not),
    /// so a truncated batch says how far it got. `None` from a sender that
    /// predates the count: a missing field reads as `None`.
    pub measured: Option<usize>,
    /// How many distinct processes were asked for: the pids given, without
    /// duplicates, pid 0 and the measuring process, the same processes
    /// `measured` counts from. `None` from a sender that predates the count.
    pub requested: Option<usize>,
    /// The processes holding each lock file found around `lock_material`
    /// (`flodbadd::open_files::lock_file_candidates`), by path. Only where
    /// the enumeration above cannot see a handle held for writing (Windows,
    /// `flodbadd::open_files::lock_file_holders`); empty elsewhere, and when
    /// no material was given.
    pub lock_holders: HashMap<String, Vec<u32>>,
    /// The reader's name queries when the batch ended. A missing field (a
    /// sender that predates it) reads as `None`: unknown.
    pub name_queries: Option<NameQueryCounts>,
    /// Whether the reader's kernel prints no inode or mount in a
    /// descriptor's fdinfo record
    /// (`flodbadd::open_files::kernel_hides_descriptor_inodes`), named here
    /// by the side that measures; `Some(false)` where it does not apply. A
    /// missing field (a sender that predates it) reads as `None`: unknown.
    pub read_mode_hidden_by_kernel: Option<bool>,
}

/// Read the open files of each pid now, bypassing the per-pid cache the
/// L7 resolver uses (on Windows, from each process's own handle table), and
/// the holders of the lock files around `lock_material` (paths the
/// processes hold open) where the enumeration leaves those out.
///
/// The process taking the measurement (this one: a standalone daemon, or
/// the helper) is never reported, as a holder of a lock file neither: what
/// it holds open is what the observation opened, the file monitor's watches
/// and the files it hashes or scans, not material of its own
/// (`flodbadd::open_files::is_measuring_process`).
pub fn collect_process_open_files(pids: &[u32], lock_material: &[String]) -> ProcessOpenFilesBatch {
    let measured: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|pid| !flodbadd::open_files::is_measuring_process(*pid))
        .collect();
    let mut batch = collect_with(
        &measured,
        MEASUREMENT_BUDGET,
        flodbadd::open_files::read_open_files_fresh_by,
        read_occupant,
    );
    batch.read_mode_hidden_by_kernel = Some(flodbadd::open_files::kernel_hides_descriptor_inodes());
    let capped_in_batch = batch
        .name_queries
        .map_or(0, |counts| counts.capped_in_batch);
    let counts = NameQueryCounts {
        waiting: u32::try_from(flodbadd::open_files::name_queries_waiting()).unwrap_or(u32::MAX),
        abandoned_total: flodbadd::open_files::name_queries_abandoned_total(),
        capped_total: flodbadd::open_files::name_queries_capped_total(),
        capped_in_batch,
    };
    batch.name_queries = Some(counts);
    let partial: Vec<(u32, u32)> = batch
        .processes
        .iter()
        .filter_map(|p| p.unanswered_names.filter(|n| *n > 0).map(|n| (p.pid, n)))
        .collect();
    if counts.capped_in_batch > 0 {
        // The last resort: no process's files were named meanwhile.
        tracing::warn!(
            "process_open_files: {} handle(s) not named, {} name queries in flight or waiting (the host-wide ceiling); read partially (pid, handles not named): {:?}",
            counts.capped_in_batch,
            flodbadd::open_files::MAX_NAME_QUERY_THREADS,
            partial
        );
    } else if !partial.is_empty() {
        // Loud when a name query was given up on since the last batch; a
        // process with a query still waiting is skipped at once afterwards,
        // every batch.
        static ABANDONED_SEEN: AtomicU64 = AtomicU64::new(0);
        let new_wait = ABANDONED_SEEN.swap(counts.abandoned_total, Ordering::Relaxed)
            != counts.abandoned_total;
        if new_wait {
            tracing::warn!(
                "process_open_files: read partially (pid, handles not named): {:?}; a name query waited past {:?} ({} waiting); those files are unmeasured",
                partial,
                flodbadd::open_files::NAME_QUERY_TIMEOUT,
                counts.waiting
            );
        } else {
            tracing::debug!(
                "process_open_files: read partially (pid, handles not named): {:?} ({} name queries waiting)",
                partial,
                counts.waiting
            );
        }
    }
    if !lock_material.is_empty() {
        batch.lock_holders = without_measuring_process(flodbadd::open_files::lock_file_holders(
            &flodbadd::open_files::lock_file_candidates(lock_material),
        ));
    }
    batch
}

/// The lock holders with the process taking the measurement left out; a
/// lock file no other process holds is dropped.
fn without_measuring_process(holders: HashMap<String, Vec<u32>>) -> HashMap<String, Vec<u32>> {
    holders
        .into_iter()
        .filter_map(|(path, pids)| {
            let pids: Vec<u32> = pids
                .into_iter()
                .filter(|pid| !flodbadd::open_files::is_measuring_process(*pid))
                .collect();
            (!pids.is_empty()).then_some((path, pids))
        })
        .collect()
}

/// The process holding a pid, as one reading sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Occupant {
    start_ms: Option<u64>,
    image_path: Option<String>,
}

/// One reading of the process holding `pid` now: its start and its image,
/// each `None` where it could not be read (a free pid, a process this one
/// may not inspect, a platform without a process table).
fn read_occupant(pid: u32) -> Occupant {
    Occupant {
        start_ms: flodbadd::process_events::process_start_ms(pid),
        image_path: crate::process_control::process_image_path(pid),
    }
}

/// The open files of each pid, `read` given the moment each process's read
/// must end: its share of what is left of `budget`.
fn collect_with(
    pids: &[u32],
    budget: Duration,
    mut read: impl FnMut(u32, Instant) -> OpenFilesRead,
    mut occupant: impl FnMut(u32) -> Occupant,
) -> ProcessOpenFilesBatch {
    let mut seen: HashSet<u32> = HashSet::new();
    let unique: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|pid| *pid != 0 && seen.insert(*pid))
        .collect();
    let mut truncated = unique.len() > MAX_PROCESSES;
    let measured = &unique[..unique.len().min(MAX_PROCESSES)];
    if measured.is_empty() {
        return ProcessOpenFilesBatch {
            processes: Vec::new(),
            truncated,
            measured: Some(0),
            requested: Some(unique.len()),
            lock_holders: HashMap::new(),
            name_queries: Some(NameQueryCounts::default()),
            read_mode_hidden_by_kernel: None,
        };
    }

    let started = Instant::now();
    // Every occupant is read once, before the files (and before the shared
    // handle snapshot on Windows). A second reading after them, and no
    // identity when the two disagreed, reported the files of a process that
    // ended during the read without saying whose they were, and a consumer
    // that knew an earlier process under the pid took them for its own.
    let mut before: HashMap<u32, Occupant> =
        measured.iter().map(|pid| (*pid, occupant(*pid))).collect();
    flodbadd::open_files::begin_fresh_open_files_scan();
    let mut processes = Vec::new();
    let mut read_count = 0usize;
    let mut capped_in_batch: u32 = 0;
    for (index, pid) in measured.iter().enumerate() {
        let left = budget.saturating_sub(started.elapsed());
        if left.is_zero() {
            truncated = true;
            break;
        }
        read_count += 1;
        // At least one process is left (this one): the share is never
        // divided by zero.
        let processes_left = u32::try_from(measured.len() - index).unwrap_or(u32::MAX);
        let deadline = Instant::now() + left / processes_left;
        let OpenFilesRead {
            paths,
            unanswered,
            capped,
            without_read,
        } = read(*pid, deadline);
        capped_in_batch = capped_in_batch.saturating_add(u32::try_from(capped).unwrap_or(u32::MAX));
        if !paths.is_empty() || unanswered > 0 {
            processes.push(ProcessOpenFiles {
                pid: *pid,
                files: paths,
                start_ms: None,
                image_path: None,
                unanswered_names: Some(u32::try_from(unanswered).unwrap_or(u32::MAX)),
                files_without_read: Some(without_read),
            });
        }
    }
    for process in &mut processes {
        let holder = before.remove(&process.pid).unwrap_or_default();
        process.start_ms = holder.start_ms;
        process.image_path = holder.image_path;
    }
    ProcessOpenFilesBatch {
        processes,
        truncated,
        measured: Some(read_count),
        requested: Some(unique.len()),
        lock_holders: HashMap::new(),
        // The reader's own counts are added by the caller.
        name_queries: Some(NameQueryCounts {
            capped_in_batch,
            ..NameQueryCounts::default()
        }),
        read_mode_hidden_by_kernel: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete(paths: Vec<String>) -> OpenFilesRead {
        OpenFilesRead::from(paths)
    }

    #[test]
    fn duplicates_and_pid_zero_are_read_once_and_empty_lists_left_out() {
        let mut asked = Vec::new();
        let batch = collect_with(
            &[7, 0, 7, 9],
            MEASUREMENT_BUDGET,
            |pid, _| {
                asked.push(pid);
                if pid == 7 {
                    complete(vec!["/home/user/.ssh/id_ed25519".to_string()])
                } else {
                    complete(Vec::new())
                }
            },
            |_| Occupant::default(),
        );
        assert_eq!(asked, vec![7, 9]);
        assert_eq!(
            batch,
            ProcessOpenFilesBatch {
                processes: vec![ProcessOpenFiles {
                    pid: 7,
                    files: vec!["/home/user/.ssh/id_ed25519".to_string()],
                    start_ms: None,
                    image_path: None,
                    unanswered_names: Some(0),
                    files_without_read: Some(Vec::new()),
                }],
                truncated: false,
                measured: Some(2),
                requested: Some(2),
                lock_holders: HashMap::new(),
                name_queries: Some(NameQueryCounts::default()),
                read_mode_hidden_by_kernel: None,
            }
        );
    }

    #[test]
    fn a_spent_budget_reports_the_batch_truncated() {
        let batch = collect_with(
            &[1, 2, 3],
            Duration::ZERO,
            |_, _| complete(vec!["/x".to_string()]),
            |_| Occupant::default(),
        );
        assert!(batch.processes.is_empty());
        assert!(batch.truncated);
        assert_eq!(
            batch.measured,
            Some(0),
            "the budget was spent before the first read"
        );
        assert_eq!(batch.requested, Some(3));
    }

    #[test]
    fn past_the_process_cap_is_truncated() {
        let pids: Vec<u32> = (1..=(MAX_PROCESSES as u32 + 1)).collect();
        let mut count = 0usize;
        let batch = collect_with(
            &pids,
            MEASUREMENT_BUDGET,
            |_, _| {
                count += 1;
                complete(Vec::new())
            },
            |_| Occupant::default(),
        );
        assert_eq!(count, MAX_PROCESSES);
        assert!(batch.truncated);
        assert_eq!(batch.measured, Some(MAX_PROCESSES));
        assert_eq!(batch.requested, Some(MAX_PROCESSES + 1));
    }

    #[test]
    fn the_batch_round_trips_through_json() {
        let batch = ProcessOpenFilesBatch {
            processes: vec![ProcessOpenFiles {
                pid: 42,
                files: vec!["C:\\Users\\u\\AppData\\Local\\x.db".to_string()],
                start_ms: Some(1_794_839_456_000),
                image_path: Some("C:\\Program Files\\Tool\\tool.exe".to_string()),
                unanswered_names: Some(2),
                files_without_read: Some(vec!["C:\\Users\\u\\AppData\\Local\\x.db".to_string()]),
            }],
            truncated: true,
            measured: Some(1),
            requested: Some(2),
            lock_holders: HashMap::from([(
                "C:\\Users\\u\\AppData\\Local\\lockfile".to_string(),
                vec![42, 7],
            )]),
            name_queries: Some(NameQueryCounts {
                waiting: 1,
                abandoned_total: 3,
                capped_total: 5,
                capped_in_batch: 2,
            }),
            read_mode_hidden_by_kernel: Some(true),
        };
        let json = serde_json::to_string(&batch).unwrap();
        assert_eq!(
            serde_json::from_str::<ProcessOpenFilesBatch>(&json).unwrap(),
            batch
        );
    }

    /// The occupant reported is the one that held the pid when the reading
    /// began, also when it ended or lost the pid before the reading did:
    /// what a consumer needs to know is whether its own process still held
    /// the pid then. A pid that was free then reports none.
    #[test]
    fn the_occupant_reported_held_the_pid_when_the_read_began() {
        let gh = Occupant {
            start_ms: Some(1_794_839_456_120),
            image_path: Some("/opt/homebrew/bin/gh".to_string()),
        };
        let daemon = Occupant {
            start_ms: Some(1_794_850_000_000),
            image_path: Some("/usr/libexec/daemon".to_string()),
        };
        let holders: std::cell::RefCell<HashMap<u32, Occupant>> =
            std::cell::RefCell::new(HashMap::from([
                (11, gh.clone()),
                (12, gh.clone()),
                (13, daemon.clone()),
                (14, Occupant::default()),
            ]));
        let batch = collect_with(
            &[11, 12, 13, 14],
            MEASUREMENT_BUDGET,
            |pid, _| {
                match pid {
                    // Another process takes the pid while its files are read.
                    12 | 14 => holders.borrow_mut().insert(pid, daemon.clone()),
                    // The process ends while its files are read.
                    13 => holders.borrow_mut().remove(&pid),
                    _ => None,
                };
                complete(vec!["/Library/Keychains/system-keychain-2.db".to_string()])
            },
            |pid| holders.borrow().get(&pid).cloned().unwrap_or_default(),
        );
        let identity = |pid: u32| {
            let process = batch.processes.iter().find(|p| p.pid == pid).unwrap();
            (process.start_ms, process.image_path.clone())
        };
        assert_eq!(identity(11), (gh.start_ms, gh.image_path.clone()));
        assert_eq!(identity(12), (gh.start_ms, gh.image_path.clone()));
        assert_eq!(identity(13), (daemon.start_ms, daemon.image_path.clone()));
        assert_eq!(identity(14), (None, None));
    }

    /// A reply from a sender that predates the identity parses, and its
    /// processes read as unmeasured.
    #[test]
    fn a_reply_without_the_identity_parses_as_unmeasured() {
        let old =
            r#"{"processes":[{"pid":985,"files":["/x"]}],"truncated":false,"lock_holders":{}}"#;
        let batch: ProcessOpenFilesBatch = serde_json::from_str(old).unwrap();
        assert_eq!(batch.processes[0].start_ms, None);
        assert_eq!(batch.processes[0].image_path, None);
        assert_eq!(batch.processes[0].unanswered_names, None);
        assert_eq!(batch.processes[0].files_without_read, None);
        assert_eq!(batch.name_queries, None);
        assert_eq!(batch.read_mode_hidden_by_kernel, None);
    }

    /// The files a process held through no descriptor opened
    /// for reading are reported apart, and only for that process; its
    /// files stay listed whole for the detector.
    #[test]
    fn the_files_held_without_read_are_reported_apart() {
        let batch = collect_with(
            &[41, 42],
            MEASUREMENT_BUDGET,
            |pid, _| match pid {
                41 => OpenFilesRead {
                    paths: vec![
                        "/etc/ssh/ssh_host_ed25519_key".to_string(),
                        "/x".to_string(),
                    ],
                    unanswered: 0,
                    capped: 0,
                    without_read: vec!["/etc/ssh/ssh_host_ed25519_key".to_string()],
                },
                _ => complete(vec!["/y".to_string()]),
            },
            |_| Occupant::default(),
        );
        let reported: Vec<(u32, usize, Option<Vec<String>>)> = batch
            .processes
            .iter()
            .map(|p| (p.pid, p.files.len(), p.files_without_read.clone()))
            .collect();
        assert_eq!(
            reported,
            vec![
                (
                    41,
                    2,
                    Some(vec!["/etc/ssh/ssh_host_ed25519_key".to_string()])
                ),
                (42, 1, Some(Vec::new())),
            ]
        );
    }

    /// A process some of whose handles went unnamed is reported, with their
    /// count, even when no file of it was named; the batch is not
    /// truncated (every process was measured, one of them partially).
    #[test]
    fn a_process_read_partially_is_reported_with_its_unanswered_handles() {
        let batch = collect_with(
            &[21, 22, 23],
            MEASUREMENT_BUDGET,
            |pid, _| match pid {
                21 => OpenFilesRead {
                    paths: vec!["C:\\Users\\u\\.ssh\\id_ed25519".to_string()],
                    unanswered: 1,
                    capped: 0,
                    without_read: Vec::new(),
                },
                22 => OpenFilesRead {
                    paths: Vec::new(),
                    unanswered: 3,
                    capped: 0,
                    without_read: Vec::new(),
                },
                _ => complete(Vec::new()),
            },
            |_| Occupant::default(),
        );
        let unanswered: Vec<(u32, Option<u32>, usize)> = batch
            .processes
            .iter()
            .map(|p| (p.pid, p.unanswered_names, p.files.len()))
            .collect();
        assert_eq!(unanswered, vec![(21, Some(1), 1), (22, Some(3), 0)]);
        assert!(!batch.truncated);
        assert_eq!(batch.name_queries.map(|c| c.capped_in_batch), Some(0));
    }

    /// Handles not asked at the host-wide ceiling are summed over the batch:
    /// the batch says the ceiling was reached during it.
    #[test]
    fn handles_left_at_the_ceiling_are_counted_for_the_batch() {
        let batch = collect_with(
            &[31, 32, 33],
            MEASUREMENT_BUDGET,
            |pid, _| match pid {
                31 => complete(vec!["C:\\Users\\u\\a.txt".to_string()]),
                32 => OpenFilesRead {
                    paths: Vec::new(),
                    unanswered: 4,
                    capped: 4,
                    without_read: Vec::new(),
                },
                _ => OpenFilesRead {
                    paths: Vec::new(),
                    unanswered: 3,
                    capped: 2,
                    without_read: Vec::new(),
                },
            },
            |_| Occupant::default(),
        );
        assert_eq!(batch.name_queries.map(|c| c.capped_in_batch), Some(6));
        assert_eq!(batch.processes.len(), 3);
        assert!(!batch.truncated);
    }

    /// On the host platform the identity of a live process is measured: this
    /// test process, holding a file open, is reported with its start (the
    /// reading every sensor uses) and its own executable.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn the_identity_of_a_live_process_is_measured() {
        let path = std::env::temp_dir().join(format!(
            "edamame_open_files_identity_{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, "held").unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let own = std::process::id();
        // The readers the public batch uses, on this process: the batch
        // itself leaves the measuring process out (the test below).
        let batch = collect_with(
            &[own],
            MEASUREMENT_BUDGET,
            flodbadd::open_files::read_open_files_fresh_by,
            read_occupant,
        );
        drop(held);
        let _ = std::fs::remove_file(&path);

        let me = batch
            .processes
            .iter()
            .find(|process| process.pid == own)
            .expect("this process holds a file open");
        assert_eq!(
            me.start_ms,
            flodbadd::process_events::process_start_ms(own),
            "the start every sensor reads"
        );
        let start = me.start_ms.expect("its own start is readable");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(start <= now + 1_000, "{start} {now}");
        let image = me.image_path.as_deref().expect("its own image is readable");
        let canonical = |p: &std::path::Path| std::fs::canonicalize(p).unwrap();
        assert_eq!(
            canonical(std::path::Path::new(image)),
            canonical(&std::env::current_exe().unwrap())
        );
    }

    /// The process taking the measurement holds a file open and is not
    /// reported: its open files are the observation's (FP-WIN-51, the
    /// Windows helper credited with the stores its file monitor watches).
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn the_measuring_process_is_not_reported() {
        let path = std::env::temp_dir().join(format!(
            "edamame_open_files_measuring_{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, "held").unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let own = std::process::id();
        let batch = collect_process_open_files(&[own], &[]);
        drop(held);
        let _ = std::fs::remove_file(&path);

        assert!(
            batch.processes.iter().all(|process| process.pid != own),
            "{:?}",
            batch.processes
        );
        assert!(!batch.truncated);
    }

    /// A lock file the measuring process holds is not credited to it, and a
    /// lock file only it holds is dropped; another holder stays.
    #[test]
    fn the_measuring_process_holds_no_lock_file() {
        let own = std::process::id();
        let other = own.wrapping_add(1).max(1);
        let holders = HashMap::from([
            ("/profile/lockfile".to_string(), vec![own, other]),
            ("/profile/parent.lock".to_string(), vec![own]),
        ]);
        let kept = without_measuring_process(holders);
        assert_eq!(
            kept,
            HashMap::from([("/profile/lockfile".to_string(), vec![other])])
        );
    }

    /// A sender that predates the count: the batch still parses, with the
    /// count unknown.
    #[test]
    fn a_batch_without_the_count_reads_as_unknown() {
        let batch: ProcessOpenFilesBatch =
            serde_json::from_str(r#"{"processes":[],"truncated":true,"lock_holders":{}}"#).unwrap();
        assert!(batch.truncated);
        assert_eq!(batch.measured, None);
        assert_eq!(batch.requested, None);
    }

    /// The processes asked for are counted as the ones read are: distinct,
    /// without pid 0, so a list that names a process twice is not read as a
    /// batch that got through half of it.
    #[test]
    fn the_requested_count_is_of_distinct_processes() {
        let pids: Vec<u32> = (1..=(MAX_PROCESSES as u32 + 1)).collect();
        let mut asked_twice = pids.clone();
        asked_twice.extend(pids.iter().copied());
        asked_twice.push(0);
        let batch = collect_with(
            &asked_twice,
            MEASUREMENT_BUDGET,
            |_, _| complete(Vec::new()),
            |_| Occupant::default(),
        );
        assert!(batch.truncated);
        assert_eq!(batch.measured, Some(MAX_PROCESSES));
        assert_eq!(batch.requested, Some(MAX_PROCESSES + 1));
    }

    /// Each process is read with a share of what is left of the budget: a
    /// process that spends the whole of its share leaves the processes after
    /// it their time, and the batch is not truncated; a process that took
    /// less leaves the rest to the others.
    #[test]
    fn each_process_is_read_within_its_share_of_the_budget() {
        let budget = Duration::from_millis(400);
        let mut shares: Vec<Duration> = Vec::new();
        let batch = collect_with(
            &[1, 2, 3, 4],
            budget,
            |pid, deadline| {
                shares.push(deadline.saturating_duration_since(Instant::now()));
                if pid == 1 {
                    // Holds its read until its deadline, then reads partial.
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    OpenFilesRead {
                        paths: vec!["/a".to_string()],
                        unanswered: 1,
                        capped: 0,
                        without_read: Vec::new(),
                    }
                } else {
                    complete(vec!["/b".to_string()])
                }
            },
            |_| Occupant::default(),
        );
        assert!(!batch.truncated, "{batch:?}");
        assert_eq!(batch.measured, Some(4));
        assert_eq!(batch.processes.len(), 4);
        assert!(shares[0] <= budget / 4, "{shares:?}");
        // The second process is given a third of what the first left.
        assert!(
            shares[1] <= budget * 3 / 4 / 3 + Duration::from_millis(20),
            "{shares:?}"
        );
        // The others took nothing: the last is given nearly all that is left.
        assert!(shares[3] >= shares[1], "{shares:?}");
        let partial: Vec<(u32, Option<u32>)> = batch
            .processes
            .iter()
            .map(|p| (p.pid, p.unanswered_names))
            .collect();
        assert_eq!(partial[0], (1, Some(1)));
    }

    /// The measuring process is not asked for: it is neither read nor
    /// counted as requested.
    #[test]
    fn the_measuring_process_is_not_requested() {
        let batch = collect_process_open_files(&[std::process::id(), 0], &[]);
        assert_eq!(batch.requested, Some(0));
        assert_eq!(batch.measured, Some(0));
    }
}
