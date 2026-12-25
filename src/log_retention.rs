//! Retention of the rolling file logs, across runs and in size.
//!
//! Every process that keeps a file log writes `{stem}_{pid}.{YYYY-MM-DD}` in
//! its directory (`logger::file_log_target`; the date is the UTC day, one
//! file a day). The pid is in the name, so each run has files of its own,
//! and every launch starts new ones, which the appender's own pruning (a
//! count of the files of its run) never removes. A process that runs for
//! weeks, or one that logs at DEBUG, needs its logs looked at while it runs
//! and bounded in size.
//!
//! A retention pass ([`prune_logs`]) runs when the logger starts and then at
//! every hour the process logs in (the daily roll included). It looks only
//! at the files whose names are exactly this logger's pattern, that are
//! regular files (a link is never followed nor removed) and, on Unix, that
//! the process's own user owns and that have no other name ([`Owner`]). Of
//! those, the ones no live process may be writing are the older logs: not
//! the process's own file of the day, not a file written within
//! [`LOG_RECENT_GUARD`] or dated in the future (another live process of the
//! same executable type, the posture daemon and its launcher or two CLI
//! one-shots, shares the directory and may be writing it). The pass removes:
//! - every older log whose last write is older than [`LOG_RETENTION_DAYS`],
//!   of any run (the appender's own count-based pruning matched by prefix,
//!   so pid 4007 counted and could remove pid 40074's files, and is not
//!   used);
//! - then, while the older logs take more than [`LOG_DIRECTORY_CAP_BYTES`]
//!   of disk, the oldest by last write.
//!
//! So a logger keeps its current file, the files written within the guard,
//! and at most the cap of older ones. The files it does not remove never
//! count toward the cap: a file another account planted in a shared
//! directory, a future-dated one and a live one cannot make it remove more.
//! On Unix that includes a hard link: it carries its target's owner (macOS
//! has no `protected_hardlinks`, so any account may link a file of ours
//! into a directory it can write), so a file with more than one name is
//! neither counted nor removed. Removing one name of it would free nothing,
//! and a link to a large file of the same user (planted under the
//! pattern) would otherwise make the pass remove the logger's own older
//! logs.
//!
//! The decision is read again from the file itself right before each
//! removal, opened without following a link: a live process may have written
//! it since the scan (on NTFS the directory entry's time and size can lag for
//! a file a writer holds open; the handle's do not), and a link may have
//! taken its name. Windows does not protect a live log by itself: Rust's std
//! opens files with delete sharing, so removing another process's open log
//! succeeds there as on Unix; the guard is what spares it. A file that cannot
//! be removed (no permission, a reader that opened it without delete
//! sharing) is kept, counted once and not tried again in the pass.

use std::fs::{read_dir, remove_file, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Days of history kept: a file last written longer ago is removed.
pub(crate) const LOG_RETENTION_DAYS: u64 = 7;

/// Disk space one logger's older files may take in its directory, above
/// which the oldest are removed: 2 GiB. Its current file and the files
/// written within [`LOG_RECENT_GUARD`] do not count.
///
/// What the logs weigh: the helper at INFO writes 20-28 MB a day, so seven
/// days of a release build stay under 200 MB and the age window governs. A
/// build at DEBUG can write several GB a day: the cap keeps its current file
/// (whatever its size), the files written within the guard, and at most
/// 2 GiB of older ones. 2 GiB is room for a week of a verbose release build
/// and a fraction of the free space of any host this runs on.
pub(crate) const LOG_DIRECTORY_CAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// A file written this recently is never removed, whoever wrote it.
pub(crate) const LOG_RECENT_GUARD: Duration = Duration::from_secs(6 * 60 * 60);

/// What a retention pass may remove.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Retention {
    /// Files last written longer ago than this are removed.
    pub max_age: Duration,
    /// Above this disk space of older files, the oldest are removed.
    pub cap_bytes: u64,
    /// Files written within this are never removed.
    pub recent_guard: Duration,
}

impl Retention {
    pub(crate) const DEFAULT: Retention = Retention {
        max_age: Duration::from_secs(LOG_RETENTION_DAYS * 24 * 60 * 60),
        cap_bytes: LOG_DIRECTORY_CAP_BYTES,
        recent_guard: LOG_RECENT_GUARD,
    };
}

/// What a retention pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PruneReport {
    /// Files removed, and the disk space they took.
    pub removed: usize,
    pub removed_bytes: u64,
    /// Files the pass meant to remove and could not, each counted once.
    pub failed: usize,
    /// The first such failure's kind.
    pub first_failure: Option<io::ErrorKind>,
    /// The disk space of the older files left (what the cap bounds).
    pub kept_bytes: u64,
}

/// Whose files a pass looks at.
///
/// On Unix, the files the process's effective user owns. A daemon's
/// directory may be shared with other accounts (mode 1777): another
/// account's file under this logger's pattern neither counts toward the cap
/// nor is removed.
///
/// A file with more than one name (a hard link) is not counted either: a
/// link carries its target's owner, so the owner alone does not tell who
/// put the name there.
///
/// On Windows no owner or link count is compared: the directory's ACL is
/// the barrier. The helper writes beside its executable under Program Files
/// (the WiX install); the posture daemon beside its executable, which the
/// service install copies to `%ProgramFiles%\EDAMAME\Posture` (a binary
/// run where it was downloaded writes there, by default the account's
/// home); the CLI beside its executable; the app and the verbose daemons in
/// the account's own `%APPDATA%\com.edamametech\EDAMAME Security`. A file
/// counts by its length there ([`Metadata::len`]), not by its allocated
/// space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owner {
    #[cfg(unix)]
    uid: u32,
}

impl Owner {
    /// The process's own user.
    pub(crate) fn this_process() -> Self {
        Owner {
            // SAFETY: `geteuid` has no preconditions and cannot fail.
            #[cfg(unix)]
            uid: unsafe { libc::geteuid() },
        }
    }
}

/// The pid and the date of a file named exactly `{stem}_{pid}.{YYYY-MM-DD}`,
/// `None` for any other name (another stem, a longer stem sharing this one's
/// prefix, a non-numeric pid, a suffix after the date).
pub(crate) fn parse_log_file_name<'a>(name: &'a str, stem: &str) -> Option<(u32, &'a str)> {
    let rest = name.strip_prefix(stem)?.strip_prefix('_')?;
    let (pid, date) = rest.split_once('.')?;
    if pid.is_empty() || pid.len() > 10 || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pid = pid.parse::<u32>().ok()?;
    let bytes = date.as_bytes();
    let is_date = bytes.len() == 10
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        });
    is_date.then_some((pid, date))
}

/// One file of this logger, as the pass read it.
struct LogFile {
    path: PathBuf,
    pid: u32,
    today: bool,
    /// The disk space it takes ([`disk_size`]).
    size: u64,
    modified: Option<SystemTime>,
}

/// Whether the file may not be removed: the process's own file of the day,
/// one written within the guard (or in the future), or one whose time cannot
/// be read.
fn protected(file: &LogFile, own_pid: u32, now: SystemTime, retention: &Retention) -> bool {
    if file.pid == own_pid && file.today {
        return true;
    }
    match file.modified.map(|modified| now.duration_since(modified)) {
        Some(Ok(age)) => age < retention.recent_guard,
        _ => true,
    }
}

/// The age of the file's last write; `None` when it cannot be told.
fn age(modified: Option<SystemTime>, now: SystemTime) -> Option<Duration> {
    now.duration_since(modified?).ok()
}

/// The disk space a file takes: its allocated blocks on Unix (a sparse file
/// counts what it holds, not its length), its length elsewhere.
fn disk_size(metadata: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        metadata.len()
    }
}

/// The file at `path` opened as itself: a link is not followed (`O_NOFOLLOW`
/// fails on one), and a FIFO does not hold the open waiting for a writer.
#[cfg(unix)]
fn open_unfollowed(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// The file at `path` opened as itself: a link or any reparse point is
/// opened, not followed, and refused by its kind. Attributes only, which no
/// writer's share mode refuses.
#[cfg(windows)]
fn open_unfollowed(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // winnt.h and winbase.h.
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// No way to open a file without following a link: nothing is removed.
#[cfg(not(any(unix, windows)))]
fn open_unfollowed(_path: &Path) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// The metadata of the file at `path`, read from the file itself, when it is
/// a regular file `owner` may count and remove (see [`Owner`]). `None`: it
/// is gone, is something else (a link, a directory, a FIFO), is another
/// account's, has another name (a hard link), or cannot be opened.
fn own_file_metadata(path: &Path, owner: Owner) -> Option<Metadata> {
    let metadata = open_unfollowed(path).ok()?.metadata().ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != owner.uid || metadata.nlink() != 1 {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = owner;
    Some(metadata)
}

/// What became of a file the pass meant to remove.
enum Removal {
    /// Removed (by this pass, or by another process of the same type first).
    Gone,
    /// Kept: read again, it is no longer an older log of this logger (written
    /// since the scan, replaced by a link, gone).
    Spared,
    /// It could not be removed.
    Failed,
}

/// Remove `file` if, read again from the file itself right before, it is
/// still a regular file of `owner` and still not protected.
fn remove(
    file: &LogFile,
    owner: Owner,
    own_pid: u32,
    now: SystemTime,
    retention: &Retention,
    report: &mut PruneReport,
) -> Removal {
    let Some(metadata) = own_file_metadata(&file.path, owner) else {
        return Removal::Spared;
    };
    let current = LogFile {
        path: file.path.clone(),
        pid: file.pid,
        today: file.today,
        size: disk_size(&metadata),
        modified: metadata.modified().ok(),
    };
    if protected(&current, own_pid, now, retention) {
        return Removal::Spared;
    }
    match remove_file(&file.path) {
        Ok(()) => {
            report.removed += 1;
            report.removed_bytes += current.size;
            Removal::Gone
        }
        // Another process of the same type pruned it first.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Removal::Gone,
        Err(e) => {
            report.failed += 1;
            report.first_failure.get_or_insert(e.kind());
            Removal::Failed
        }
    }
}

/// Apply `retention` to the files of `stem` in `dir`. `own_pid` is the
/// calling process, `today` the UTC date of its current file (`YYYY-MM-DD`),
/// `now` the time the ages are measured from.
pub(crate) fn prune_logs(
    dir: &Path,
    stem: &str,
    own_pid: u32,
    today: &str,
    now: SystemTime,
    retention: &Retention,
) -> PruneReport {
    let owner = Owner::this_process();
    let files = scan(dir, stem, owner, today);
    apply(files, owner, own_pid, now, retention)
}

/// The files of `stem` in `dir` that `owner` may count and remove, each
/// read from the file itself.
fn scan(dir: &Path, stem: &str, owner: Owner, today: &str) -> Vec<LogFile> {
    let Ok(entries) = read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let (pid, date) = name.to_str().and_then(|n| parse_log_file_name(n, stem))?;
            let path = entry.path();
            let metadata = own_file_metadata(&path, owner)?;
            Some(LogFile {
                pid,
                today: date == today,
                size: disk_size(&metadata),
                modified: metadata.modified().ok(),
                path,
            })
        })
        .collect()
}

/// The age window, then the cap, over the older logs among `files`.
fn apply(
    files: Vec<LogFile>,
    owner: Owner,
    own_pid: u32,
    now: SystemTime,
    retention: &Retention,
) -> PruneReport {
    let mut report = PruneReport::default();
    // The older logs: the only files that count toward the cap and may go.
    let mut older: Vec<LogFile> = files
        .into_iter()
        .filter(|file| !protected(file, own_pid, now, retention))
        .collect();

    // Past the window. A file spared on the second look no longer counts; one
    // that could not be removed still takes its space, and is not tried again.
    let mut stuck_bytes: u64 = 0;
    older.retain(|file| {
        if !age(file.modified, now).is_some_and(|age| age > retention.max_age) {
            return true;
        }
        if let Removal::Failed = remove(file, owner, own_pid, now, retention, &mut report) {
            stuck_bytes += file.size;
        }
        false
    });

    // Above the cap, oldest first.
    let mut total = stuck_bytes + older.iter().map(|file| file.size).sum::<u64>();
    older.sort_by(|a, b| a.modified.cmp(&b.modified).then(a.path.cmp(&b.path)));
    for file in &older {
        if total <= retention.cap_bytes {
            break;
        }
        match remove(file, owner, own_pid, now, retention, &mut report) {
            Removal::Gone | Removal::Spared => total = total.saturating_sub(file.size),
            Removal::Failed => {}
        }
    }
    report.kept_bytes = total;
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, FileTimes};
    use std::io::Write;

    const STEM: &str = "edamame";
    const OWN: u32 = 4242;
    const TODAY: &str = "2026-12-20";

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "edamame_log_retention_{}_{}",
                tag,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        /// A file holding `len` bytes, last written `age_hours` ago.
        fn file(&self, name: &str, len: usize, age_hours: u64) -> PathBuf {
            self.file_at(
                name,
                len,
                SystemTime::now() - Duration::from_secs(age_hours * 3600),
            )
        }

        /// A file holding `len` bytes (that no file system compresses away),
        /// last written at `modified`.
        fn file_at(&self, name: &str, len: usize, modified: SystemTime) -> PathBuf {
            let path = self.0.join(name);
            let mut file = File::create(&path).unwrap();
            let mut state: u32 = 0x9e37_79b9;
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            file.write_all(&bytes).unwrap();
            file.sync_all().unwrap();
            set_modified(&path, modified);
            path
        }

        fn prune(&self, retention: &Retention) -> PruneReport {
            prune_logs(&self.0, STEM, OWN, TODAY, SystemTime::now(), retention)
        }

        fn scan(&self) -> Vec<LogFile> {
            scan(&self.0, STEM, Owner::this_process(), TODAY)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn set_modified(path: &Path, modified: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(modified))
            .unwrap();
    }

    /// The disk space the pass counts for `path`.
    fn size(path: &Path) -> u64 {
        disk_size(&fs::symlink_metadata(path).unwrap())
    }

    const DAY: u64 = 24;

    /// A retention that removes whatever it may: no age, no cap, no guard.
    const EVERYTHING: Retention = Retention {
        max_age: Duration::ZERO,
        cap_bytes: 0,
        recent_guard: Duration::ZERO,
    };

    #[test]
    fn only_the_exact_pattern_is_a_log_file_of_the_stem() {
        assert_eq!(
            parse_log_file_name("edamame_40074.2026-12-19", "edamame"),
            Some((40074, "2026-12-19"))
        );
        assert_eq!(
            parse_log_file_name("edamame_helper_66057.2026-12-19", "edamame_helper"),
            Some((66057, "2026-12-19"))
        );
        for name in [
            "edamame_helper_66057.2026-12-19", // a longer stem
            "edamame_posture_1.2026-12-19",
            "edamame_.2026-12-19",
            "edamame_12a.2026-12-19",
            "edamame_123.2026-12-19.bak",
            "edamame_123.2026-12-1",
            "edamame_123.2026_12_19",
            "edamame_123",
            "edamame_123.log",
            "edamame_99999999999.2026-12-19", // not a pid
            "edamame_panic_1700000000.txt",
            "Edamame_123.2026-12-19",
        ] {
            assert_eq!(parse_log_file_name(name, "edamame"), None, "{name}");
        }
    }

    /// The files of earlier runs past the window go, whatever their pid;
    /// those inside it, the own file of the day and other names stay.
    #[test]
    fn files_past_the_window_go_across_runs() {
        let dir = Dir::new("age");
        let old_run = dir.file("edamame_28928.2026-12-05", 10, 8 * DAY);
        let other_run = dir.file("edamame_80539.2026-12-10", 10, 3 * DAY);
        let own_old = dir.file("edamame_4242.2026-12-01", 10, 9 * DAY);
        let own_today = dir.file("edamame_4242.2026-12-20", 10, 10 * DAY);
        let other_stem = dir.file("edamame_helper_1.2026-12-01", 10, 30 * DAY);
        let suffixed = dir.file("edamame_1.2026-12-01.keep", 10, 30 * DAY);
        let panic = dir.file("edamame_panic_1.txt", 10, 30 * DAY);
        let removed_bytes = size(&old_run) + size(&own_old);

        let report = dir.prune(&Retention::DEFAULT);

        assert!(!old_run.exists(), "an earlier run past the window");
        assert!(!own_old.exists(), "the own run's file past the window");
        assert!(other_run.exists(), "inside the window");
        assert!(
            own_today.exists(),
            "the own file of the day, whatever its time"
        );
        assert!(other_stem.exists() && suffixed.exists() && panic.exists());
        assert_eq!(report.removed, 2);
        assert_eq!(report.removed_bytes, removed_bytes);
        assert_eq!(report.failed, 0);
    }

    /// Above the cap the oldest older logs go first, until they fit; the own
    /// file of the day and recent files neither go nor count, however large.
    #[test]
    fn the_cap_bounds_the_older_logs_oldest_first() {
        let dir = Dir::new("cap");
        let oldest = dir.file("edamame_1.2026-12-15", 40_000, 5 * DAY);
        let older = dir.file("edamame_2.2026-12-17", 40_000, 3 * DAY);
        let own_yesterday = dir.file("edamame_4242.2026-12-19", 40_000, 2 * DAY);
        let own_today = dir.file("edamame_4242.2026-12-20", 400_000, 1);
        // Another live process's file: written an hour ago.
        let live_other = dir.file("edamame_7.2026-12-20", 400_000, 1);
        let kept = size(&own_yesterday);

        // Room for one older file: the two oldest go, whatever the live
        // files weigh.
        let report = dir.prune(&Retention {
            cap_bytes: kept,
            ..Retention::DEFAULT
        });
        assert!(!oldest.exists() && !older.exists(), "oldest first");
        assert!(
            own_yesterday.exists(),
            "the older logs fit once two are gone"
        );
        assert!(own_today.exists() && live_other.exists());
        assert_eq!(report.removed, 2);
        assert_eq!(report.kept_bytes, kept);

        // A smaller cap: the last older file goes, the live ones stay and
        // are not counted.
        let report = dir.prune(&Retention {
            cap_bytes: kept - 1,
            ..Retention::DEFAULT
        });
        assert!(!own_yesterday.exists());
        assert!(own_today.exists() && live_other.exists());
        assert_eq!(report.removed, 1);
        assert_eq!(report.kept_bytes, 0);

        // Under the cap with the live files alone above it: nothing goes.
        let report = dir.prune(&Retention {
            cap_bytes: 1,
            ..Retention::DEFAULT
        });
        assert_eq!(report, PruneReport::default());
    }

    /// A file written within the guard is never removed, even past the
    /// window by its name and above the cap.
    #[test]
    fn a_recently_written_file_is_never_removed() {
        let dir = Dir::new("recent");
        let written_now = dir.file("edamame_9.2026-01-01", 5000, 5);
        let report = dir.prune(&Retention {
            cap_bytes: 0,
            ..Retention::DEFAULT
        });
        assert!(written_now.exists());
        assert_eq!(report, PruneReport::default());
    }

    /// A file dated in the future is protected and does not count: whatever
    /// its size, it removes nothing else and is not removed.
    #[test]
    fn a_future_dated_file_is_kept_and_not_counted() {
        let dir = Dir::new("future");
        let future = dir.file_at(
            "edamame_9.2026-01-01",
            50_000,
            SystemTime::now() + Duration::from_secs(DAY * 3600),
        );
        let older = dir.file("edamame_8.2026-12-17", 4_000, 3 * DAY);
        let report = dir.prune(&Retention {
            cap_bytes: size(&older),
            ..Retention::DEFAULT
        });
        assert!(future.exists(), "the future-dated file stays");
        assert!(older.exists(), "the future-dated file did not count");
        assert_eq!(report.kept_bytes, size(&older));

        let report = dir.prune(&EVERYTHING);
        assert!(future.exists(), "no age, no cap, no guard: still kept");
        assert!(!older.exists());
        assert_eq!(report.removed, 1);
    }

    /// A file written between the scan and the removal is spared: the
    /// decision is read again from the file right before it is removed.
    #[test]
    fn a_file_written_after_the_scan_is_spared() {
        let dir = Dir::new("rewritten");
        let rewritten = dir.file("edamame_8.2026-12-01", 100, 30 * DAY);
        let files = dir.scan();
        assert_eq!(files.len(), 1);
        // A live process of the same type writes it now.
        set_modified(&rewritten, SystemTime::now());
        let report = apply(
            files,
            Owner::this_process(),
            OWN,
            SystemTime::now(),
            &Retention {
                cap_bytes: 0,
                ..Retention::DEFAULT
            },
        );
        assert!(rewritten.exists(), "written since the scan");
        assert_eq!(report.removed, 0);
        assert_eq!(report.kept_bytes, 0, "and no longer counted");
    }

    /// A file spared on the second look in the cap pass stops counting: the
    /// next file is weighed against the cap without it.
    #[test]
    fn a_file_spared_in_the_cap_pass_no_longer_counts() {
        let dir = Dir::new("cap_spared");
        let a = dir.file("edamame_1.2026-12-17", 100_000, 3 * DAY);
        let b = dir.file("edamame_2.2026-12-18", 100_000, 2 * DAY);
        let files = dir.scan();
        assert_eq!(files.len(), 2);
        // A live process of the same type writes the oldest now: the cap
        // pass reaches it first and spares it.
        set_modified(&a, SystemTime::now());
        let report = apply(
            files,
            Owner::this_process(),
            OWN,
            SystemTime::now(),
            &Retention {
                cap_bytes: size(&b),
                ..Retention::DEFAULT
            },
        );
        assert!(a.exists(), "written since the scan");
        assert!(
            b.exists(),
            "fits the cap once the spared file is not counted"
        );
        assert_eq!(report.removed, 0);
        assert_eq!(report.kept_bytes, size(&b));
    }

    /// Nothing but a regular file is counted or removed: a link (and the file
    /// it names) and a directory under the pattern stay, and the pass says
    /// nothing of them.
    #[cfg(unix)]
    #[test]
    fn only_regular_files_are_counted_or_removed() {
        let dir = Dir::new("link");
        let outside = Dir::new("link_target");
        let target = outside.file("precious", 5000, 30 * DAY);
        let link = dir.0.join("edamame_5.2026-01-01");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let directory = dir.0.join("edamame_6.2026-01-01");
        fs::create_dir(&directory).unwrap();
        set_modified_dir(&directory);
        let report = dir.prune(&EVERYTHING);
        assert!(fs::symlink_metadata(&link).is_ok(), "the link stays");
        assert!(target.exists(), "the file it names stays");
        assert!(directory.is_dir(), "the directory stays");
        assert_eq!(report, PruneReport::default());
    }

    /// A directory made a month old, so only its kind keeps it.
    #[cfg(unix)]
    fn set_modified_dir(path: &Path) {
        File::open(path)
            .unwrap()
            .set_times(
                FileTimes::new()
                    .set_modified(SystemTime::now() - Duration::from_secs(30 * DAY * 3600)),
            )
            .unwrap();
    }

    /// A FIFO under the pattern (another account's, in a world-writable
    /// directory) does not hold the pass: opening it does not wait for a
    /// writer, and it is neither counted nor removed.
    #[cfg(unix)]
    #[test]
    fn a_fifo_under_the_pattern_does_not_hold_the_pass() {
        let dir = Dir::new("fifo");
        let fifo = dir.0.join("edamame_6.2026-01-01");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        let (done, finished) = std::sync::mpsc::channel();
        let path = dir.0.clone();
        std::thread::spawn(move || {
            let report = prune_logs(&path, STEM, OWN, TODAY, SystemTime::now(), &EVERYTHING);
            let _ = done.send(report);
        });
        let report = finished.recv_timeout(Duration::from_secs(10));
        if report.is_err() {
            // Release the pass blocked in the open before failing.
            let _ = File::options().write(true).open(&fifo);
        }
        assert_eq!(
            report,
            Ok(PruneReport::default()),
            "the pass waited on a FIFO"
        );
        assert!(fs::symlink_metadata(&fifo).is_ok(), "the FIFO stays");
    }

    /// A link that takes a scanned file's name before the removal is not
    /// followed: the link stays, and so does the old file it names.
    #[cfg(unix)]
    #[test]
    fn a_link_swapped_in_after_the_scan_is_not_followed() {
        let dir = Dir::new("swap");
        let outside = Dir::new("swap_target");
        let target = outside.file("precious", 5000, 30 * DAY);
        let swapped = dir.file("edamame_6.2026-01-01", 100, 30 * DAY);
        let files = dir.scan();
        assert_eq!(files.len(), 1);
        fs::remove_file(&swapped).unwrap();
        std::os::unix::fs::symlink(&target, &swapped).unwrap();
        let report = apply(
            files,
            Owner::this_process(),
            OWN,
            SystemTime::now(),
            &EVERYTHING,
        );
        assert!(fs::symlink_metadata(&swapped).is_ok(), "the link stays");
        assert!(target.exists(), "the file it names stays");
        assert_eq!(report.removed, 0);
        assert_eq!(report.failed, 0);
    }

    /// Another account's files under the pattern (a world-writable daemon
    /// directory) neither count nor go.
    #[cfg(unix)]
    #[test]
    fn another_accounts_files_neither_count_nor_go() {
        let dir = Dir::new("owner");
        let planted = dir.file("edamame_6.2026-01-01", 5000, 30 * DAY);
        // The files are this process's; a pass run for another user sees
        // them as that user would see a stranger's.
        let stranger = Owner {
            uid: Owner::this_process().uid.wrapping_add(1),
        };
        let report = apply(
            scan(&dir.0, STEM, stranger, TODAY),
            stranger,
            OWN,
            SystemTime::now(),
            &EVERYTHING,
        );
        assert!(planted.exists());
        assert_eq!(report, PruneReport::default());
    }

    /// A file with another name (a hard link, which carries its target's
    /// owner) neither counts nor goes: a link to a large file planted under
    /// the pattern does not make the pass remove the logger's own older log,
    /// and is not removed even when everything else is.
    #[cfg(unix)]
    #[test]
    fn a_file_with_another_name_neither_counts_nor_goes() {
        let dir = Dir::new("hardlink");
        let outside = Dir::new("hardlink_target");
        let big = outside.file("big", 8 << 20, 10);
        let own_older = dir.file("edamame_4242.2026-12-18", 64 << 10, 30);
        let planted = dir.0.join("edamame_1.2026-12-19");
        fs::hard_link(&big, &planted).unwrap();
        let kept = size(&own_older);

        let report = dir.prune(&Retention {
            cap_bytes: kept,
            ..Retention::DEFAULT
        });
        assert!(own_older.exists(), "the link did not count toward the cap");
        assert!(planted.exists() && big.exists());
        assert_eq!(
            report,
            PruneReport {
                kept_bytes: kept,
                ..PruneReport::default()
            }
        );

        let report = dir.prune(&EVERYTHING);
        assert!(!own_older.exists());
        assert!(planted.exists(), "a linked name is never removed");
        assert!(big.exists());
        assert_eq!(report.removed, 1);
        assert_eq!(report.removed_bytes, kept);
    }

    /// The cap counts the disk a file takes, not its length: a sparse file
    /// of 64 MiB, older than the guard, does not make the pass remove the
    /// older logs.
    #[cfg(unix)]
    #[test]
    fn the_cap_counts_allocated_space() {
        let dir = Dir::new("sparse");
        let sparse = dir.0.join("edamame_6.2026-12-18");
        File::create(&sparse)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        set_modified(
            &sparse,
            SystemTime::now() - Duration::from_secs(2 * DAY * 3600),
        );
        // Measured here, not through the pass's own `disk_size`.
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(&sparse).unwrap().blocks() * 512 > 1024 * 1024 {
            eprintln!("no sparse files on this file system: nothing to show");
            return;
        }
        let real = dir.file("edamame_7.2026-12-19", 10_000, 7);
        let report = dir.prune(&Retention {
            cap_bytes: 1024 * 1024,
            ..Retention::DEFAULT
        });
        assert!(sparse.exists() && real.exists());
        assert_eq!(report.removed, 0);
        assert_eq!(report.kept_bytes, size(&sparse) + size(&real));
    }

    /// A file the pass cannot remove is kept and counted once, though both
    /// the window and the cap would remove it; the pass goes on.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_removed_is_counted_once_and_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("readonly");
        let stuck = dir.file("edamame_3.2026-01-01", 10, 30 * DAY);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        // Root writes in a read-only directory: nothing to show there.
        if File::create(dir.0.join("probe")).is_ok() {
            fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let report = dir.prune(&EVERYTHING);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(stuck.exists());
        assert_eq!(report.removed, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(report.first_failure, Some(io::ErrorKind::PermissionDenied));
        assert_eq!(report.kept_bytes, size(&stuck));
    }

    /// A directory that cannot be read is a pass that does nothing.
    #[test]
    fn a_missing_directory_is_a_pass_that_does_nothing() {
        let report = prune_logs(
            Path::new("/nonexistent/edamame/logs"),
            STEM,
            OWN,
            TODAY,
            SystemTime::now(),
            &Retention::DEFAULT,
        );
        assert_eq!(report, PruneReport::default());
    }
}
