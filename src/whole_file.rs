//! A file replaced as a whole: whatever stops the writer (a kill, a power
//! cut, a full disk, a refused rename), its path holds the content it had or
//! the new one, never an empty file and never a part of either.
//!
//! [`replace`] writes the new content to a file of its own in the same
//! folder, flushes it, and renames it over the old one. The rename is the only
//! moment the path changes, and the system does it in one step.
//!
//! - **What the old file was stays.** The new file takes its mode, owner,
//!   group, access list and extended attributes before it takes its place
//!   (Windows: its access list, when it is not the one the folder hands
//!   down). What the system lets no process set, a security label for
//!   example, is the system's own on the new file. A process that is not root
//!   cannot give a file away: one that another account left in this process's
//!   folder becomes this account's, without the group's permissions when the
//!   group could not be kept.
//! - **A link is followed**, as an open does: the file it leads to is
//!   replaced, in its own folder, and the link stays.
//! - **A failure leaves the old file as it was** and removes the unfinished
//!   one. A writer that died left its unfinished file: [`remove_unfinished`]
//!   takes those away at the next start.
//! - **On disk when it returns.** The content is flushed before the rename
//!   and the folder after it (Windows: a write-through rename).

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Who may read a file that was not there before. One that was there keeps
/// what it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewFile {
    /// What the folder and the process's file mask give, as for any file the
    /// process creates.
    AsCreated,
    /// The process's own account alone (`0600`; Windows: as created).
    OwnerOnly,
}

/// A moment of [`replace`], for the tests: a failure or a kill there must
/// leave a whole file at the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// About to create the unfinished file.
    Create,
    /// It is there, empty, with what the old one was.
    Created,
    /// Half of the content is in it.
    HalfWritten,
    /// All of the content is in it, not flushed.
    Written,
    /// It is flushed; about to rename it.
    Rename,
    /// It has taken the old file's place; the folder is not flushed.
    Renamed,
}

/// How long an unfinished file of another process is left alone: that process
/// may still be writing it. A write takes milliseconds, a slow disk seconds.
const UNFINISHED_AFTER: Duration = Duration::from_secs(10 * 60);

/// Numbers this process's unfinished files.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Puts `bytes` at `path`, whole (module doc).
pub fn replace(path: &Path, bytes: &[u8], new_file: NewFile) -> io::Result<()> {
    replace_at(path, bytes, new_file, &mut |_| Ok(()))
}

fn replace_at(
    path: &Path,
    bytes: &[u8],
    new_file: NewFile,
    at: &mut dyn FnMut(Step) -> io::Result<()>,
) -> io::Result<()> {
    let path = &followed(path)?;
    let old = match std::fs::metadata(path) {
        Ok(old) if old.is_file() => Some(old),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "what is there is not a file",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    at(Step::Create)?;
    let (mut file, unfinished) = Unfinished::create(path, old.is_some(), new_file)?;
    if let Some(old) = &old {
        keep_what_it_was(path, old, &file, &unfinished.path)?;
    }
    at(Step::Created)?;
    let (first, second) = bytes.split_at(bytes.len() / 2);
    file.write_all(first)?;
    at(Step::HalfWritten)?;
    file.write_all(second)?;
    at(Step::Written)?;
    file.sync_all()?;
    // Windows renames no file that is open without the right to be deleted.
    drop(file);
    at(Step::Rename)?;
    rename_over(&unfinished.path, path)?;
    unfinished.took_its_place();
    at(Step::Renamed)?;
    flush_folder(path);
    Ok(())
}

/// Where `path` leads: itself, or the file a link names. A link to nothing
/// names the file an open would create.
fn followed(path: &Path) -> io::Result<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_symlink() => {}
        _ => return Ok(path.to_path_buf()),
    }
    match std::fs::canonicalize(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let named = std::fs::read_link(path)?;
            Ok(match path.parent() {
                Some(folder) => folder.join(named),
                None => named,
            })
        }
        found => found,
    }
}

/// The file that is being written, removed unless it took its place.
struct Unfinished {
    path: PathBuf,
    in_place: bool,
}

impl Unfinished {
    /// A new file beside `path`, under a name no other write has. When it is
    /// to become what an old file was, nobody else can open it until then.
    fn create(path: &Path, replaces: bool, new_file: NewFile) -> io::Result<(File, Self)> {
        let unfinished = unfinished_name(path)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if replaces || new_file == NewFile::OwnerOnly {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = (replaces, new_file);
        let file = options.open(&unfinished)?;
        Ok((
            file,
            Self {
                path: unfinished,
                in_place: false,
            },
        ))
    }

    fn took_its_place(mut self) {
        self.in_place = true;
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if !self.in_place {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// `.<name>.<process>-<number>-<random>.tmp`, beside `path`: hidden on unix,
/// and never the name of a file somebody lists by its extension.
fn unfinished_name(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
    Ok(path.with_file_name(format!(
        ".{}.{}-{}-{:08x}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed),
        rand::random::<u32>()
    )))
}

/// The process that writes the unfinished file called `name`, `None` for any
/// other file.
fn writer_of(name: &str) -> Option<u32> {
    let unique = name
        .strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')?
        .1;
    let mut parts = unique.split('-');
    let (process, number, random) = (parts.next()?, parts.next()?, parts.next()?);
    let whole = parts.next().is_none()
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && random.len() == 8
        && random.bytes().all(|b| b.is_ascii_hexdigit());
    if whole {
        process.parse().ok()
    } else {
        None
    }
}

/// Removes what writers that died left in `folder`: their unfinished files
/// ([`replace`]), once they are ten minutes old, and at once those that carry
/// this process's own number. Call it at the start, before the first
/// [`replace`]. The number of files removed.
pub fn remove_unfinished(folder: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(writer) = name.to_str().and_then(writer_of) else {
            continue;
        };
        let old = || {
            entry
                .metadata()
                .and_then(|found| found.modified())
                .ok()
                .and_then(|written| written.elapsed().ok())
                .is_some_and(|age| age >= UNFINISHED_AFTER)
        };
        let abandoned = writer == std::process::id() || old();
        if abandoned && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Gives the new file what the old one at `path` was: its owner, its mode, its
/// access list and its extended attributes.
#[cfg(unix)]
fn keep_what_it_was(path: &Path, old: &Metadata, new: &File, _new_path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
    let created = new.metadata()?;
    // Before the mode, which a change of owner can reset. Only root gives a
    // file away.
    let same_group = created.gid() == old.gid() || fchown(new, None, Some(old.gid())).is_ok();
    if created.uid() != old.uid() {
        let _ = fchown(new, Some(old.uid()), None);
    }
    let mode = old.permissions().mode() & 0o7777;
    let mode = if same_group { mode } else { mode & !0o070 };
    new.set_permissions(std::fs::Permissions::from_mode(mode))?;
    // Read like any other file: one this account may replace and not read
    // gives its mode and its owner only.
    if let Ok(old) = File::open(path) {
        copy_attributes(&old, new);
    }
    Ok(())
}

/// The access list and the extended attributes of `old`, on `new`. What the
/// system refuses to set stays its own.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn copy_attributes(old: &File, new: &File) {
    use std::os::fd::AsRawFd;
    // SAFETY: both descriptors are open for the length of the call, and a
    // null state is the documented way to ask for a copy without one.
    let _ = unsafe {
        libc::fcopyfile(
            old.as_raw_fd(),
            new.as_raw_fd(),
            std::ptr::null_mut(),
            libc::COPYFILE_ACL | libc::COPYFILE_XATTR,
        )
    };
}

/// The extended attributes of `old`, the access list among them, on `new`.
/// What the system refuses to set stays its own.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn copy_attributes(old: &File, new: &File) {
    use std::os::fd::AsRawFd;
    let (old, new) = (old.as_raw_fd(), new.as_raw_fd());
    // SAFETY: a null buffer of length 0 asks for the length.
    let length = unsafe { libc::flistxattr(old, std::ptr::null_mut(), 0) };
    let Ok(length) = usize::try_from(length) else {
        return;
    };
    let mut names = vec![0u8; length];
    // SAFETY: the buffer is as long as the length given.
    let length = unsafe { libc::flistxattr(old, names.as_mut_ptr().cast(), names.len()) };
    names.truncate(usize::try_from(length).unwrap_or(0));
    for name in names.split_inclusive(|byte| *byte == 0) {
        let Ok(name) = std::ffi::CStr::from_bytes_with_nul(name) else {
            continue;
        };
        // Android keeps an application from setting a label, and logs each
        // attempt.
        if cfg!(target_os = "android") && name.to_bytes().starts_with(b"security.") {
            continue;
        }
        // SAFETY: the name ends with a null byte; as above for the lengths.
        let length = unsafe { libc::fgetxattr(old, name.as_ptr(), std::ptr::null_mut(), 0) };
        let Ok(length) = usize::try_from(length) else {
            continue;
        };
        let mut value = vec![0u8; length];
        // SAFETY: the buffer is as long as the length given.
        let length =
            unsafe { libc::fgetxattr(old, name.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
        let Ok(length) = usize::try_from(length) else {
            continue;
        };
        // SAFETY: `length` bytes of the buffer were filled just above.
        let _ = unsafe { libc::fsetxattr(new, name.as_ptr(), value.as_ptr().cast(), length, 0) };
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    ))
))]
fn copy_attributes(_old: &File, _new: &File) {}

/// Gives the new file the access list of the one at `path`, when that is not
/// the one the new file got from the folder.
#[cfg(windows)]
fn keep_what_it_was(path: &Path, _old: &Metadata, _new: &File, new_path: &Path) -> io::Result<()> {
    if let (Some(kept), Some(given)) = (access_list(path), access_list(new_path)) {
        if kept != given {
            set_access_list(new_path, &kept);
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn keep_what_it_was(
    _path: &Path,
    _old: &Metadata,
    _new: &File,
    _new_path: &Path,
) -> io::Result<()> {
    Ok(())
}

/// A security descriptor with the access list of the file at `path` and
/// nothing else, aligned as the system asks.
#[cfg(windows)]
fn access_list(path: &Path) -> Option<Vec<u64>> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::{
        GetFileSecurityW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let path = crate::machine_scope::wide(path);
    let path = PCWSTR(path.as_ptr());
    let mut length = 0u32;
    // SAFETY: a null-terminated path; no buffer asks for the length.
    let _ = unsafe { GetFileSecurityW(path, DACL_SECURITY_INFORMATION.0, None, 0, &mut length) };
    if length == 0 {
        return None;
    }
    let mut descriptor = vec![0u64; (length as usize).div_ceil(8)];
    let buffer = PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr().cast());
    let read = length;
    // SAFETY: the buffer holds at least `read` bytes and is 8-aligned.
    let answered = unsafe {
        GetFileSecurityW(
            path,
            DACL_SECURITY_INFORMATION.0,
            Some(buffer),
            read,
            &mut length,
        )
    };
    answered.as_bool().then_some(descriptor)
}

/// Best effort: a file with the folder's access list is worth more than none.
#[cfg(windows)]
fn set_access_list(path: &Path, descriptor: &[u64]) {
    use windows::core::PCWSTR;
    use windows::Win32::Security::{
        SetFileSecurityW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    /// The control bits, after a byte of revision and one of padding: "the
    /// list took part in inheritance", which Windows keeps only of a
    /// descriptor that asks for it, and the bit that asks.
    const AUTO_INHERITED: u64 = 0x0400 << 16;
    const AUTO_INHERIT_ASKED: u64 = 0x0100 << 16;
    let mut descriptor = descriptor.to_vec();
    if let Some(head) = descriptor.first_mut() {
        if *head & AUTO_INHERITED != 0 {
            *head |= AUTO_INHERIT_ASKED;
        }
    }
    let path = crate::machine_scope::wide(path);
    // SAFETY: a null-terminated path and a descriptor `access_list` read,
    // which the call does not change.
    let _ = unsafe {
        SetFileSecurityW(
            PCWSTR(path.as_ptr()),
            DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR(descriptor.as_ptr() as *mut _),
        )
    };
}

#[cfg(not(windows))]
fn rename_over(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::rename(from, to)
}

/// One step on the volume, and on the disk when it returns
/// (`MOVEFILE_WRITE_THROUGH`); a refusal leaves both files as they were.
/// Windows refuses it for a moment while another process holds one of them (a
/// reader, an antivirus scan of the file just closed): tried again for about
/// a second, the second way with the rename that lets such a reader keep the
/// old file.
#[cfg(windows)]
fn rename_over(from: &Path, to: &Path) -> io::Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    /// Access denied, sharing violation, lock violation.
    const HELD: [i32; 3] = [5, 32, 33];
    let (from_w, to_w) = (
        crate::machine_scope::wide(from),
        crate::machine_scope::wide(to),
    );
    let mut attempt = 0u64;
    loop {
        // SAFETY: two null-terminated paths.
        let moved = unsafe {
            MoveFileExW(
                PCWSTR(from_w.as_ptr()),
                PCWSTR(to_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved.is_ok() {
            return Ok(());
        }
        let refused = match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(refused) => refused,
        };
        let held = refused.raw_os_error().is_some_and(|e| HELD.contains(&e));
        if !held || attempt == 10 {
            return Err(refused);
        }
        attempt += 1;
        std::thread::sleep(Duration::from_millis(20 * attempt));
    }
}

/// The rename itself on the disk. The new content is in place whether or not
/// the folder can be flushed.
#[cfg(unix)]
fn flush_folder(path: &Path) {
    use std::os::fd::AsRawFd;
    if let Some(Ok(folder)) = path.parent().map(File::open) {
        // SAFETY: the descriptor is open for the length of the call.
        let _ = unsafe { libc::fsync(folder.as_raw_fd()) };
    }
}

#[cfg(not(unix))]
fn flush_folder(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    const STEPS: [Step; 6] = [
        Step::Create,
        Step::Created,
        Step::HalfWritten,
        Step::Written,
        Step::Rename,
        Step::Renamed,
    ];

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_file_is_created_and_replaced() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        for content in ["{\"a\": 1}", "", "{\"a\": \"a longer one\"}", "{}"] {
            replace(&path, content.as_bytes(), NewFile::AsCreated).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
            assert_eq!(names(folder.path()), ["record.json"]);
        }
    }

    /// A failure at any step leaves the old content, or the new one once it
    /// took its place, and no other file.
    #[test]
    fn a_failure_at_any_step_leaves_a_whole_file() {
        for failing in STEPS {
            for existed in [true, false] {
                let folder = tempfile::tempdir().unwrap();
                let path = folder.path().join("record.json");
                if existed {
                    std::fs::write(&path, "old").unwrap();
                }
                let mut met = Vec::new();
                let outcome = replace_at(&path, b"new", NewFile::AsCreated, &mut |step| {
                    met.push(step);
                    if step == failing {
                        Err(io::ErrorKind::StorageFull.into())
                    } else {
                        Ok(())
                    }
                });
                assert_eq!(
                    outcome.unwrap_err().kind(),
                    io::ErrorKind::StorageFull,
                    "{failing:?}"
                );
                assert_eq!(met.last(), Some(&failing));
                let left = std::fs::read_to_string(&path).ok();
                let expected = match (failing, existed) {
                    (Step::Renamed, _) => Some("new"),
                    (_, true) => Some("old"),
                    (_, false) => None,
                };
                assert_eq!(left.as_deref(), expected, "{failing:?}");
                let whole = if expected.is_some() {
                    vec!["record.json"]
                } else {
                    vec![]
                };
                assert_eq!(names(folder.path()), whole, "{failing:?}");
            }
        }
    }

    /// A process that dies at any step, without a chance to clean up, leaves
    /// a whole file; the next start removes what it was writing. The test
    /// runs itself again as the process that dies.
    #[test]
    fn a_kill_at_any_step_leaves_a_whole_file() {
        const STEP: &str = "WHOLE_FILE_TEST_DIES_AT";
        const PATH: &str = "WHOLE_FILE_TEST_PATH";
        if let (Ok(step), Ok(path)) = (std::env::var(STEP), std::env::var(PATH)) {
            let _ = replace_at(Path::new(&path), b"new", NewFile::AsCreated, &mut |at| {
                if format!("{at:?}") == step {
                    std::process::abort();
                }
                Ok(())
            });
            unreachable!("the step was not met");
        }
        for step in STEPS {
            let folder = tempfile::tempdir().unwrap();
            let path = folder.path().join("record.json");
            std::fs::write(&path, "old").unwrap();
            let died = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "whole_file::tests::a_kill_at_any_step_leaves_a_whole_file",
                ])
                .env(STEP, format!("{step:?}"))
                .env(PATH, &path)
                .output()
                .unwrap();
            assert!(!died.status.success(), "{step:?}");
            let expected = if step == Step::Renamed { "new" } else { "old" };
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                expected,
                "{step:?}"
            );
            let unfinished = usize::from(!matches!(step, Step::Create | Step::Renamed));
            assert_eq!(names(folder.path()).len(), 1 + unfinished, "{step:?}");

            // Just written, by another process: it may still be at work.
            assert_eq!(remove_unfinished(folder.path()), 0, "{step:?}");
            for name in names(folder.path()) {
                if name != "record.json" {
                    let long_ago = std::time::SystemTime::now() - 2 * UNFINISHED_AFTER;
                    let file = OpenOptions::new()
                        .write(true)
                        .open(folder.path().join(name))
                        .unwrap();
                    file.set_modified(long_ago).unwrap();
                }
            }
            assert_eq!(remove_unfinished(folder.path()), unfinished, "{step:?}");
            assert_eq!(names(folder.path()), ["record.json"]);
        }
    }

    #[test]
    fn only_unfinished_files_are_removed_at_the_start() {
        let folder = tempfile::tempdir().unwrap();
        let own = unfinished_name(&folder.path().join("record.json")).unwrap();
        let kept = [
            "record.json",
            "record.tmp",
            ".record.json.tmp",
            ".record.json.tmp-12",
            ".record.json.12-1-0000000g.tmp",
            ".record.json.x-1-00000000.tmp",
            ".12-1-00000000.tmp",
        ];
        for name in kept {
            let file = File::create(folder.path().join(name)).unwrap();
            file.set_modified(std::time::SystemTime::now() - 2 * UNFINISHED_AFTER)
                .unwrap();
        }
        File::create(&own).unwrap();
        assert_eq!(remove_unfinished(folder.path()), 1);
        assert!(!own.exists());
        assert_eq!(names(folder.path()).len(), kept.len());
        assert_eq!(remove_unfinished(&folder.path().join("nowhere")), 0);
    }

    /// A folder where the file belongs: the rename is refused by the system
    /// itself, and nothing is left behind.
    #[test]
    fn what_is_not_a_file_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::create_dir(&path).unwrap();
        assert!(replace(&path, b"new", NewFile::AsCreated).is_err());
        assert!(path.is_dir());
        assert_eq!(names(folder.path()), ["record.json"]);
        assert!(rename_over(&folder.path().join("nothing"), &path).is_err());
    }

    /// Concurrent writers never meet: the file is one of theirs at any time.
    #[test]
    fn a_reader_beside_writers_never_sees_a_part() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        let contents: Vec<Vec<u8>> = (0..3u8).map(|n| vec![b'a' + n; 200_000]).collect();
        replace(&path, &contents[0], NewFile::AsCreated).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let writers: Vec<_> = contents
                .iter()
                .map(|content| {
                    scope.spawn(|| {
                        for _ in 0..20 {
                            replace(&path, content, NewFile::AsCreated).unwrap();
                        }
                    })
                })
                .collect();
            let reader = scope.spawn(|| {
                let mut reads = 0;
                while !done.load(Ordering::Relaxed) || reads == 0 {
                    // Windows refuses an open in the middle of the rename.
                    match std::fs::read(&path) {
                        Ok(read) => {
                            assert!(contents.contains(&read), "{} bytes", read.len());
                            reads += 1;
                        }
                        Err(err) if !cfg!(windows) => panic!("{err}"),
                        Err(_) => {}
                    }
                }
            });
            for writer in writers {
                writer.join().unwrap();
            }
            done.store(true, Ordering::Relaxed);
            reader.join().unwrap();
        });
        assert_eq!(names(folder.path()), ["record.json"]);
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn the_mode_and_the_owner_stay() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        replace(&path, b"1", NewFile::OwnerOnly).unwrap();
        assert_eq!(mode(&path), 0o600);
        for kept in [0o644, 0o640, 0o600, 0o666, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(kept)).unwrap();
            let before = std::fs::metadata(&path).unwrap();
            replace(&path, b"2", NewFile::OwnerOnly).unwrap();
            let after = std::fs::metadata(&path).unwrap();
            assert_eq!(mode(&path), kept);
            assert_eq!((before.uid(), before.gid()), (after.uid(), after.gid()));
        }
        // A file that was not there gets what any other new one does.
        let other = folder.path().join("other.json");
        File::create(folder.path().join("any")).unwrap();
        replace(&other, b"3", NewFile::AsCreated).unwrap();
        assert_eq!(mode(&other), mode(&folder.path().join("any")));
    }

    /// Root gives the file back to the account it was of.
    #[cfg(unix)]
    #[test]
    fn root_keeps_another_accounts_file_that_accounts() {
        use std::os::unix::fs::{chown, MetadataExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::write(&path, "old").unwrap();
        chown(&path, Some(12345), Some(23456)).unwrap();
        replace(&path, b"new", NewFile::OwnerOnly).unwrap();
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!((after.uid(), after.gid()), (12345, 23456));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_extended_attributes_stay() {
        use std::os::unix::ffi::OsStrExt;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::write(&path, "old").unwrap();
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let set = |name: &std::ffi::CStr, value: &[u8]| {
            // SAFETY: a null-terminated path and name, a buffer of its length.
            unsafe {
                libc::setxattr(
                    c_path.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            }
        };
        if set(c"user.edamame.kept", b"a value") != 0 {
            // This file system has none.
            return;
        }
        assert_eq!(set(c"user.empty", b""), 0);
        replace(&path, b"new", NewFile::OwnerOnly).unwrap();
        let mut value = [0u8; 32];
        // SAFETY: as above; the buffer is as long as said.
        let mut read = |name: &std::ffi::CStr| unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        assert_eq!(read(c"user.empty"), 0);
        assert_eq!(read(c"user.edamame.kept"), 7);
        assert_eq!(&value[..7], b"a value");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_stays_and_its_file_is_replaced() {
        let folder = tempfile::tempdir().unwrap();
        let elsewhere = folder.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let link = folder.path().join("record.json");
        for target in [elsewhere.join("there.json"), PathBuf::from("beside.json")] {
            std::os::unix::fs::symlink(&target, &link).unwrap();
            // To nothing first, then to a file.
            for content in ["1", "2"] {
                replace(&link, content.as_bytes(), NewFile::AsCreated).unwrap();
                assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
                let read = std::fs::read_to_string(folder.path().join(&target)).unwrap();
                assert_eq!(read, content);
            }
            std::fs::remove_file(&link).unwrap();
        }
    }

    /// The system's own refusal in the middle of the content: a process that
    /// may write no file longer than a limit.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_disk_that_takes_only_a_part_leaves_the_old_file() {
        const PATH: &str = "WHOLE_FILE_TEST_LIMITED";
        if let Ok(path) = std::env::var(PATH) {
            let limit = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            // SAFETY: a valid limit; the signal is ignored so that the write
            // answers with an error.
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            let error = replace(Path::new(&path), &[b'n'; 100_000], NewFile::AsCreated);
            std::process::exit(match error {
                Err(e) if e.raw_os_error() == Some(libc::EFBIG) => 42,
                _ => 1,
            });
        }
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::write(&path, "old").unwrap();
        let limited = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "whole_file::tests::a_disk_that_takes_only_a_part_leaves_the_old_file",
            ])
            .env(PATH, &path)
            .output()
            .unwrap();
        assert_eq!(limited.status.code(), Some(42), "{limited:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(names(folder.path()), ["record.json"]);
    }

    /// A folder that takes no new file: the old one stays, and the error says
    /// why.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_takes_no_file_leaves_the_old_one() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::write(&path, "old").unwrap();
        let set = |mode| {
            std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(mode)).unwrap()
        };
        set(0o500);
        let refused = replace(&path, b"new", NewFile::AsCreated);
        set(0o700);
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        replace(&path, b"new", NewFile::AsCreated).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }

    /// A file with an access list of its own keeps it.
    #[cfg(windows)]
    #[test]
    fn an_access_list_of_its_own_stays() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::write(&path, "old").unwrap();
        let inherited = access_list(&path).unwrap();
        let account = std::env::var("USERNAME").unwrap();
        let set = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/inheritance:r", "/grant:r", &format!("{account}:F")])
            .output()
            .unwrap();
        assert!(set.status.success(), "{set:?}");
        let own = access_list(&path).unwrap();
        assert_ne!(own, inherited);
        replace(&path, b"new", NewFile::AsCreated).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(access_list(&path).unwrap(), own);
    }

    /// Another process reads the file, without the right to delete it, while
    /// it is replaced: refused for good, and the old content stays; replaced
    /// once the reader is done.
    #[cfg(windows)]
    #[test]
    fn a_file_somebody_holds_keeps_its_content() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record.json");
        std::fs::write(&path, "old").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        assert!(replace(&path, b"new", NewFile::AsCreated).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(names(folder.path()), ["record.json"]);
        drop(held);
        replace(&path, b"new", NewFile::AsCreated).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }
}
