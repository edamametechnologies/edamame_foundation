//! The managed preferences of macOS: what an organization's configuration
//! profile sets for the app, from the two places macOS keeps it.
//!
//! - **CFPreferences** ([`crate::managed_config`] reads the forced values).
//!   A process keeps what it read first: Apple documents that changes made
//!   outside are not taken up until `CFPreferencesAppSynchronize`, and a
//!   process that had read before was seen to miss a new file even after it.
//! - **The files** under `/Library/Managed Preferences`: `<domain>.plist` of
//!   the computer and `<account>/<domain>.plist` of the account. They say it
//!   at once, and Apple does not document them.
//!
//! [`Memory::answer`] combines the two:
//!
//! - No file seen in this process: CFPreferences alone decides. That is a
//!   build in the App Sandbox (it may not look), and a macOS that keeps the
//!   values elsewhere.
//! - A file was seen: the files decide, the account's value over the
//!   computer's (the order of CFPreferences). So a policy is in force when
//!   its file arrives and ends when its file goes, whatever this process's
//!   CFPreferences still says.
//! - A file that is there and cannot be read is never "no policy". What it
//!   said last stays; a process that never read it takes the values macOS
//!   gives; with neither, the answer is "could not tell"
//!   ([`Answer::could_not_tell`]) and nothing that was applied is taken back.
//! - A file somebody other than root owns or can change, or that a link leads
//!   to, never counts, and neither do the forced values macOS may have read
//!   from it: only what this process read while it was root's own stays.

use crate::managed_config::ManagedValue;
use std::collections::BTreeMap;

/// Policy keys and their values, as one source holds them.
pub(crate) type Values = BTreeMap<String, ManagedValue>;

/// What one managed preferences file says now.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FileReading {
    /// No such file.
    Absent,
    /// This process may not look: the App Sandbox of a store build.
    Closed,
    /// Root's own file, read. Empty when it holds no policy key.
    Values(Values),
    /// There, and not read or not understood.
    Unread(String),
    /// There, and not root's alone.
    NotRoots(String),
}

/// One file as this process has known it.
#[derive(Debug, Default)]
struct KnownFile {
    /// It has been there, read or not.
    seen: bool,
    /// What it said when it was last read; `None` once it is gone.
    last: Option<Values>,
}

/// What this process knows of the managed preferences, across its reads.
#[derive(Debug, Default)]
pub(crate) struct Memory {
    computer: KnownFile,
    account: KnownFile,
    /// The last policy that could be told; `None` before the first.
    told: Option<Values>,
    /// The notes of the last read, so that each is logged once.
    notes: Vec<String>,
}

/// The policy as the managed preferences hold it.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Answer {
    pub values: Values,
    /// What the organization's administrator has to know (the status).
    pub problems: Vec<String>,
    /// A file is there, nothing says what it holds, and there was no policy
    /// before: this is not "no policy".
    pub could_not_tell: bool,
    /// What is new to say in the log.
    pub news: Vec<String>,
}

impl Memory {
    /// Whether a file this process has read is gone. The caller looks again
    /// after a moment before it believes it: macOS replaces these files, and
    /// the end of a policy takes back what came with it.
    pub(crate) fn misses_a_file(&self, computer: &FileReading, account: &FileReading) -> bool {
        [(&self.computer, computer), (&self.account, account)]
            .iter()
            .any(|(known, reading)| known.last.is_some() && **reading == FileReading::Absent)
    }

    /// The policy, from the forced values CFPreferences gives and from the
    /// two files.
    pub(crate) fn answer(
        &mut self,
        forced: &Values,
        computer: &FileReading,
        account: &FileReading,
    ) -> Answer {
        let mut files = Values::new();
        let mut never_read = false;
        let mut forced_counts = true;
        // (note, whether the forced values make up for it)
        let mut notes: Vec<(String, bool)> = Vec::new();
        for (whose, known, reading) in [
            ("computer", &mut self.computer, computer),
            ("account", &mut self.account, account),
        ] {
            let trouble = match reading {
                FileReading::Absent => {
                    known.last = None;
                    None
                }
                FileReading::Values(values) => {
                    known.seen = true;
                    known.last = Some(values.clone());
                    None
                }
                FileReading::Closed if !known.seen => None,
                FileReading::Closed => Some("this program may no longer read it"),
                FileReading::Unread(reason) => Some(reason.as_str()),
                FileReading::NotRoots(reason) => {
                    forced_counts = false;
                    Some(reason.as_str())
                }
            };
            if let Some(reason) = trouble {
                known.seen = true;
                never_read |= known.last.is_none();
                notes.push((
                    format!(
                        "the {whose}'s managed preferences file is not used: {reason}. \
                         What was in force stays"
                    ),
                    known.last.is_none(),
                ));
            }
            // The account's file comes second: its value is the one kept.
            if let Some(values) = &known.last {
                files.extend(values.clone());
            }
        }

        let macos_answers = forced_counts && !forced.is_empty();
        let values = if !self.computer.seen && !self.account.seen {
            forced.clone()
        } else if !never_read {
            files
        } else {
            let mut values = if macos_answers {
                forced.clone()
            } else {
                self.told.clone().unwrap_or_default()
            };
            values.extend(files);
            values
        };
        let could_not_tell =
            never_read && !macos_answers && self.told.as_ref().is_none_or(|told| told.is_empty());
        if !could_not_tell {
            self.told = Some(values.clone());
        }

        let all: Vec<String> = notes.iter().map(|(note, _)| note.clone()).collect();
        let news = all
            .iter()
            .filter(|note| !self.notes.contains(note))
            .cloned()
            .collect();
        self.notes = all;
        Answer {
            values,
            problems: notes
                .into_iter()
                .filter(|(_, made_up_for)| !(*made_up_for && macos_answers))
                .map(|(note, _)| note)
                .collect(),
            could_not_tell,
            news,
        }
    }
}

#[cfg(unix)]
mod files {
    use super::{FileReading, Values};
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    /// Upper bound on one file: the keys of one app, a few short strings.
    const MAX_FILE_BYTES: u64 = 1024 * 1024;

    /// Whether only `root` can change what has this owner and mode.
    pub(crate) fn only_root_changes(owner: u32, mode: u32, root: u32) -> bool {
        owner == root && mode & 0o022 == 0
    }

    /// The name of the account `uid`, which is the one of its folder.
    pub(crate) fn account_name(uid: u32) -> Option<String> {
        let mut size: usize = 16 * 1024;
        loop {
            // SAFETY: `passwd` holds integers and raw pointers, for which zero
            // is a valid value.
            let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
            let mut buf = vec![0 as libc::c_char; size];
            let mut found: *mut libc::passwd = std::ptr::null_mut();
            // SAFETY: `entry`, `buf` and `found` outlive the call, which writes
            // at most `buf.len()` bytes into `buf`.
            let rc = unsafe {
                libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found)
            };
            if rc == libc::ERANGE && size < 1024 * 1024 {
                size *= 4;
                continue;
            }
            if rc != 0 || found.is_null() || entry.pw_name.is_null() {
                return None;
            }
            // SAFETY: the call succeeded, so `pw_name` is a NUL-terminated
            // string in `buf`; it is copied before `buf` is dropped.
            let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }.to_str();
            return name
                .ok()
                .filter(|name| !name.is_empty() && !name.contains('/') && !name.starts_with('.'))
                .map(str::to_string);
        }
    }

    /// `name` in the open folder `folder`, never through a link.
    fn open_in(folder: &File, name: &str, flags: libc::c_int) -> io::Result<File> {
        let name = std::ffi::CString::new(name)?;
        // SAFETY: `folder` is open and `name` is NUL-terminated for the call;
        // a descriptor that is not negative is new and owned by the `File`.
        unsafe {
            let fd = libc::openat(
                folder.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | flags,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(File::from_raw_fd(fd))
        }
    }

    /// What a refused open says.
    fn refused(error: &io::Error) -> FileReading {
        match error.raw_os_error() {
            Some(libc::ENOENT) => FileReading::Absent,
            // The App Sandbox refuses with this one; the mode of a file or
            // of a folder with EACCES.
            Some(libc::EPERM) => FileReading::Closed,
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                FileReading::NotRoots("it is reached through a link".to_string())
            }
            _ => FileReading::Unread(format!("it cannot be read ({})", error.kind())),
        }
    }

    /// The managed preferences file `name` of `folder` (the computer's), or
    /// of its folder `account`. Each folder is opened from the one before and
    /// looked at open, as the file is, so what was checked is what is read.
    /// `root` is 0 but in a test. The folders above `folder` are not looked
    /// at: whoever can change those can take the file away, not write one
    /// that root owns.
    pub(crate) fn read(
        folder: &Path,
        account: Option<&str>,
        name: &str,
        root: u32,
        parse: impl Fn(&[u8]) -> Result<Values, String>,
    ) -> FileReading {
        match read_or_refused(folder, account, name, root, parse) {
            Ok(reading) => reading,
            Err(e) => refused(&e),
        }
    }

    fn read_or_refused(
        folder: &Path,
        account: Option<&str>,
        name: &str,
        root: u32,
        parse: impl Fn(&[u8]) -> Result<Values, String>,
    ) -> io::Result<FileReading> {
        let mut roots_alone = true;
        let mut open = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(folder)?;
        let metadata = open.metadata()?;
        roots_alone &= only_root_changes(metadata.uid(), metadata.mode(), root);
        if let Some(account) = account {
            open = open_in(&open, account, libc::O_DIRECTORY)?;
            let metadata = open.metadata()?;
            roots_alone &= only_root_changes(metadata.uid(), metadata.mode(), root);
        }
        // Not blocking: a pipe of that name must not hold the reader.
        let file = open_in(&open, name, libc::O_NONBLOCK)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Ok(FileReading::NotRoots("it is not a file".to_string()));
        }
        if !roots_alone || !only_root_changes(metadata.uid(), metadata.mode(), root) {
            return Ok(FileReading::NotRoots(
                "an account other than root can change it; the file and its folder must \
                 belong to root and be writable by root only"
                    .to_string(),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Ok(FileReading::Unread("it is too large".to_string()));
        }
        Ok(match parse(&bytes) {
            Ok(values) => FileReading::Values(values),
            Err(reason) => FileReading::Unread(reason),
        })
    }
}

/// The managed preferences of one domain, on macOS.
#[cfg(target_os = "macos")]
pub(crate) struct ManagedPreferences {
    domain: String,
    memory: undeadlock::CustomMutex<Memory>,
}

#[cfg(target_os = "macos")]
impl ManagedPreferences {
    /// Where macOS keeps the files.
    const FOLDER: &'static str = "/Library/Managed Preferences";

    /// How long a file that is gone is given to come back.
    const REPLACED_WITHIN: std::time::Duration = std::time::Duration::from_secs(1);

    pub(crate) fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_string(),
            memory: undeadlock::CustomMutex::new(Memory::default()),
        }
    }

    /// The policy now. Blocking (a file of a few hundred bytes, `cfprefsd`,
    /// and a second when a file has just gone). Both sources are read without
    /// the lock, which covers only the decision.
    pub(crate) fn read(&self) -> Answer {
        let forced = crate::managed_config::macos::read_forced_values(&self.domain);
        let mut files = self.read_files();
        if self.with_memory(|memory| memory.misses_a_file(&files.0, &files.1)) {
            std::thread::sleep(Self::REPLACED_WITHIN);
            files = self.read_files();
        }
        let answer = self.with_memory(|memory| memory.answer(&forced, &files.0, &files.1));
        for note in &answer.news {
            tracing::warn!("Managed configuration: {}", note);
        }
        answer
    }

    /// The computer's file and the one of the account this process runs as.
    fn read_files(&self) -> (FileReading, FileReading) {
        let folder = std::path::Path::new(Self::FOLDER);
        let name = format!("{}.plist", self.domain);
        let parse = crate::managed_config::macos::parse_preferences_file;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        (
            files::read(folder, None, &name, 0, parse),
            match files::account_name(uid) {
                Some(account) => files::read(folder, Some(&account), &name, 0, parse),
                None => FileReading::Absent,
            },
        )
    }

    fn with_memory<R>(&self, mut decide: impl FnMut(&mut Memory) -> R) -> R {
        use undeadlock::CustomMutexExt;
        loop {
            if let Some(result) = self.memory.try_with(&mut decide) {
                return result;
            }
            // Held for one decision, never across a read.
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FileReading::{Absent, Closed, NotRoots, Unread};
    use super::*;

    fn values(pairs: &[(&str, &str)]) -> Values {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), ManagedValue::Str(value.to_string())))
            .collect()
    }

    fn file(pairs: &[(&str, &str)]) -> FileReading {
        FileReading::Values(values(pairs))
    }

    fn unread() -> FileReading {
        Unread("it cannot be read (permission denied)".to_string())
    }

    fn not_roots() -> FileReading {
        NotRoots("an account other than root can change it".to_string())
    }

    const NONE: &[(&str, &str)] = &[];
    const ACME: &[(&str, &str)] = &[("OrganizationName", "Acme")];

    #[test]
    fn a_policy_that_arrives_is_in_force_although_cfpreferences_does_not_say_it() {
        let mut memory = Memory::default();
        let none = values(NONE);
        assert_eq!(memory.answer(&none, &Absent, &Absent), Answer::default());
        let answer = memory.answer(&none, &file(ACME), &Absent);
        assert_eq!(answer.values, values(ACME));
        assert!(answer.problems.is_empty() && !answer.could_not_tell);
        // A change of a value too, and in the file of the account.
        let changed = file(&[("OrganizationName", "Acme Two")]);
        let answer = memory.answer(&none, &changed, &Absent);
        assert_eq!(answer.values, values(&[("OrganizationName", "Acme Two")]));
        let answer = memory.answer(&none, &Absent, &file(&[("LLMModel", "m")]));
        assert_eq!(answer.values, values(&[("LLMModel", "m")]));
    }

    #[test]
    fn a_policy_that_is_removed_ends_although_cfpreferences_still_says_it() {
        let mut memory = Memory::default();
        let stale = values(ACME);
        assert_eq!(
            memory.answer(&stale, &file(ACME), &Absent).values,
            values(ACME)
        );
        assert!(memory.misses_a_file(&Absent, &Absent));
        for _ in 0..2 {
            let answer = memory.answer(&stale, &Absent, &Absent);
            assert_eq!(answer, Answer::default());
            assert!(!memory.misses_a_file(&Absent, &Absent), "said once");
        }
        // One key of two goes: the file is read, so the key is gone.
        memory.answer(
            &stale,
            &file(&[("OrganizationName", "Acme"), ("LockLLM", "true")]),
            &Absent,
        );
        let answer = memory.answer(
            &values(&[("OrganizationName", "Acme"), ("LockLLM", "true")]),
            &file(ACME),
            &Absent,
        );
        assert_eq!(answer.values, values(ACME));
    }

    #[test]
    fn without_a_file_cfpreferences_alone_decides() {
        for reading in [Absent, Closed] {
            let mut memory = Memory::default();
            let answer = memory.answer(&values(ACME), &reading, &reading);
            assert_eq!(answer.values, values(ACME));
            assert!(answer.problems.is_empty() && answer.news.is_empty());
            // It ends with the values macOS gives.
            let answer = memory.answer(&values(NONE), &reading, &reading);
            assert_eq!(answer, Answer::default());
        }
    }

    #[test]
    fn the_accounts_value_is_over_the_computers() {
        let mut memory = Memory::default();
        let computer = file(&[("OrganizationName", "Acme"), ("LLMModel", "a")]);
        let account = file(&[("LLMModel", "b")]);
        let answer = memory.answer(&values(NONE), &computer, &account);
        assert_eq!(
            answer.values,
            values(&[("OrganizationName", "Acme"), ("LLMModel", "b")])
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_keeps_what_was_in_force_and_is_said_once() {
        for trouble in [unread(), Closed, not_roots()] {
            let mut memory = Memory::default();
            memory.answer(&values(NONE), &file(ACME), &Absent);
            for round in 0..3 {
                assert!(!memory.misses_a_file(&trouble, &Absent));
                let answer = memory.answer(&values(NONE), &trouble, &Absent);
                assert_eq!(answer.values, values(ACME), "{trouble:?}");
                assert!(!answer.could_not_tell);
                assert_eq!(answer.problems.len(), 1, "{trouble:?}");
                assert_eq!(answer.news.len(), usize::from(round == 0));
            }
            // Read again: the trouble is over, and would be news once more.
            let answer = memory.answer(&values(NONE), &file(ACME), &Absent);
            assert!(answer.problems.is_empty() && answer.news.is_empty());
            let answer = memory.answer(&values(NONE), &trouble, &Absent);
            assert_eq!(answer.news.len(), 1);
            // The file goes: so does the policy.
            let answer = memory.answer(&values(NONE), &Absent, &Absent);
            assert_eq!(answer, Answer::default());
        }
    }

    #[test]
    fn a_file_never_read_is_could_not_tell_and_not_no_policy() {
        for trouble in [unread(), not_roots()] {
            // From the start, and after a time without a policy.
            for policy_free_before in [false, true] {
                let mut memory = Memory::default();
                if policy_free_before {
                    memory.answer(&values(NONE), &Absent, &Absent);
                }
                for _ in 0..2 {
                    let answer = memory.answer(&values(NONE), &trouble, &Absent);
                    assert!(answer.could_not_tell && answer.values.is_empty());
                    assert_eq!(answer.problems.len(), 1);
                }
                // The readable one of two files is known, the other is not.
                let answer = memory.answer(&values(NONE), &trouble, &file(ACME));
                assert!(answer.could_not_tell);
                assert_eq!(answer.values, values(ACME));
                // Once both can be told it is an answer like any other.
                let answer = memory.answer(&values(NONE), &Absent, &file(ACME));
                assert!(!answer.could_not_tell && answer.problems.is_empty());
            }
        }
    }

    #[test]
    fn macos_answers_for_a_file_this_program_may_not_read() {
        let mut memory = Memory::default();
        let answer = memory.answer(&values(ACME), &unread(), &Absent);
        assert_eq!(answer.values, values(ACME));
        assert!(!answer.could_not_tell);
        // Nothing for the administrator to repair: one line in the log.
        assert!(answer.problems.is_empty());
        assert_eq!(answer.news.len(), 1);
        // CFPreferences falls silent while the file is there: not a removal.
        let answer = memory.answer(&values(NONE), &unread(), &Absent);
        assert_eq!(answer.values, values(ACME));
        assert_eq!(answer.problems.len(), 1);
        // The file is gone: the policy ends although CFPreferences says it.
        let answer = memory.answer(&values(ACME), &Absent, &Absent);
        assert_eq!(answer, Answer::default());
    }

    #[test]
    fn a_value_somebody_else_can_write_never_counts() {
        let theirs = values(&[("OrganizationName", "Mallory"), ("LLMBaseURL", "x")]);
        // Not from the forced values either: macOS may have read them there.
        let mut memory = Memory::default();
        let answer = memory.answer(&theirs, &not_roots(), &Absent);
        assert!(answer.values.is_empty() && answer.could_not_tell);
        assert_eq!(answer.problems.len(), 1);
        // What was read while the file was root's own stays, as it was.
        let mut memory = Memory::default();
        memory.answer(&values(NONE), &file(ACME), &Absent);
        let answer = memory.answer(&theirs, &not_roots(), &Absent);
        assert_eq!(answer.values, values(ACME));
        // The other file is root's own and counts.
        let answer = memory.answer(&theirs, &not_roots(), &file(&[("LLMModel", "m")]));
        assert_eq!(
            answer.values,
            values(&[("OrganizationName", "Acme"), ("LLMModel", "m")])
        );
    }

    #[cfg(unix)]
    mod on_disk {
        use super::super::files::{account_name, only_root_changes, read};
        use super::*;
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::path::{Path, PathBuf};

        const NAME: &str = "com.example.app.plist";

        /// `Key=value` lines, in place of a property list.
        fn parse(bytes: &[u8]) -> Result<Values, String> {
            let text = std::str::from_utf8(bytes).map_err(|_| "not text".to_string())?;
            text.lines()
                .map(|line| {
                    line.split_once('=')
                        .map(|(k, v)| (k.to_string(), ManagedValue::Str(v.to_string())))
                        .ok_or_else(|| "not understood".to_string())
                })
                .collect()
        }

        fn us() -> u32 {
            // SAFETY: geteuid has no preconditions and cannot fail.
            unsafe { libc::geteuid() }
        }

        fn mode(path: &Path, mode: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        /// The computer's folder with the folder of the account `alice` in
        /// it; the account running the test stands for root.
        fn folders() -> (tempfile::TempDir, PathBuf, PathBuf) {
            let root = tempfile::tempdir().unwrap();
            let folder = root.path().join("Managed Preferences");
            let alice = folder.join("alice");
            std::fs::create_dir_all(&alice).unwrap();
            mode(&folder, 0o755);
            mode(&alice, 0o755);
            (root, folder, alice)
        }

        fn write(path: &Path, text: &str) {
            std::fs::write(path, text).unwrap();
            mode(path, 0o644);
        }

        #[test]
        fn the_rule_of_ownership() {
            assert!(only_root_changes(0, 0o100644, 0));
            assert!(only_root_changes(0, 0o100600, 0));
            assert!(only_root_changes(0, 0o040755, 0));
            assert!(!only_root_changes(501, 0o100644, 0));
            assert!(!only_root_changes(0, 0o100664, 0), "the group");
            assert!(!only_root_changes(0, 0o100646, 0), "everybody");
        }

        #[test]
        fn an_account_has_the_folder_of_its_name() {
            assert_eq!(account_name(0).as_deref(), Some("root"));
            assert_eq!(account_name(u32::MAX - 7), None);
        }

        #[test]
        fn each_file_is_read_from_its_own_folder() {
            let (_root, folder, alice) = folders();
            assert_eq!(read(&folder, None, NAME, us(), parse), Absent);
            assert_eq!(read(&folder, Some("alice"), NAME, us(), parse), Absent);
            assert_eq!(read(&folder, Some("bob"), NAME, us(), parse), Absent);
            assert_eq!(
                read(&folder.join("missing"), None, NAME, us(), parse),
                Absent
            );
            write(&folder.join(NAME), "OrganizationName=Acme");
            write(&alice.join(NAME), "LLMModel=m\n");
            assert_eq!(read(&folder, None, NAME, us(), parse), file(ACME));
            assert_eq!(
                read(&folder, Some("alice"), NAME, us(), parse),
                file(&[("LLMModel", "m")])
            );
        }

        #[test]
        fn a_file_or_a_folder_others_can_change_is_refused() {
            let (_root, folder, alice) = folders();
            write(&folder.join(NAME), "OrganizationName=Acme");
            write(&alice.join(NAME), "OrganizationName=Acme");
            let refused = |account: Option<&str>, root: u32| {
                matches!(read(&folder, account, NAME, root, parse), NotRoots(_))
            };
            assert!(!refused(None, us()) && !refused(Some("alice"), us()));
            assert!(refused(None, us() + 1), "another owner");
            for bad in [0o664, 0o646, 0o666] {
                mode(&folder.join(NAME), bad);
                assert!(refused(None, us()), "{bad:o}");
            }
            mode(&folder.join(NAME), 0o644);
            mode(&alice, 0o775);
            assert!(refused(Some("alice"), us()) && !refused(None, us()));
            mode(&alice, 0o755);
            mode(&folder, 0o777);
            assert!(refused(Some("alice"), us()) && refused(None, us()));
            // A lax folder without our file is nobody's policy and no trouble.
            assert_eq!(
                read(&folder, None, "com.example.other.plist", us(), parse),
                Absent
            );
        }

        #[test]
        fn a_link_is_never_followed() {
            let (root, folder, alice) = folders();
            let elsewhere = root.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            write(&elsewhere.join(NAME), "OrganizationName=Mallory");
            let refused = |folder: &Path, account: Option<&str>| {
                matches!(read(folder, account, NAME, us(), parse), NotRoots(_))
            };
            symlink(elsewhere.join(NAME), folder.join(NAME)).unwrap();
            assert!(refused(&folder, None), "the file");
            symlink(&elsewhere, folder.join("bob")).unwrap();
            assert!(refused(&folder, Some("bob")), "the account's folder");
            symlink(&elsewhere, root.path().join("link")).unwrap();
            assert!(refused(&root.path().join("link"), None), "the folder");
            std::fs::create_dir(alice.join(NAME)).unwrap();
            assert!(refused(&folder, Some("alice")), "a folder of that name");
        }

        #[test]
        fn a_file_that_is_not_understood_is_unread_and_not_empty() {
            let (_root, folder, _alice) = folders();
            let path = folder.join(NAME);
            for text in ["half a fi".to_string(), "k=v\n".repeat(300 * 1024)] {
                write(&path, &text);
                assert!(matches!(read(&folder, None, NAME, us(), parse), Unread(_)));
            }
            // Root reads every file: only another account can see this one.
            if us() != 0 {
                write(&path, "OrganizationName=Acme");
                mode(&path, 0o000);
                assert!(matches!(read(&folder, None, NAME, us(), parse), Unread(_)));
            }
            let _ = std::fs::remove_file(&path);
            write(&path, "");
            assert_eq!(read(&folder, None, NAME, us(), parse), file(NONE));
        }
    }
}

/// The real folder and the real CFPreferences of a Mac. Root only, and it
/// writes to `/Library/Managed Preferences` under a domain of its own: for a
/// hosted runner (`tests.yml`), never for a computer in use.
#[cfg(all(test, target_os = "macos"))]
mod native {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// The files and the folders the test made, removed whatever happens.
    struct Made {
        files: Vec<PathBuf>,
        folders: Vec<PathBuf>,
    }

    impl Made {
        fn folder(&mut self, path: PathBuf) {
            if !path.exists() {
                std::fs::create_dir(&path).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                self.folders.push(path);
            }
        }

        fn write(&mut self, path: &std::path::Path, text: &str) {
            let new = !path.exists();
            // As macOS does: a new file in place of the old one.
            let next = path.with_extension("next");
            std::fs::write(&next, text).unwrap();
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::rename(&next, path).unwrap();
            if new {
                self.files.push(path.to_path_buf());
            }
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            for file in &self.files {
                let _ = std::fs::remove_file(file);
            }
            // Only the empty ones go.
            for folder in self.folders.iter().rev() {
                let _ = std::fs::remove_dir(folder);
            }
        }
    }

    fn plist(pairs: &[(&str, &str)]) -> String {
        let keys: String = pairs
            .iter()
            .map(|(key, value)| format!("<key>{key}</key>{value}"))
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>{keys}</dict></plist>\n"
        )
    }

    #[test]
    #[ignore = "writes to /Library/Managed Preferences as root: a hosted runner only"]
    fn a_policy_arrives_changes_and_goes_while_this_process_runs() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        assert_eq!(uid, 0, "run as root");
        let account = files::account_name(uid).unwrap();
        let domain = format!(
            "com.edamametechnologies.edamame.policytest{}",
            std::process::id()
        );
        let folder = PathBuf::from(ManagedPreferences::FOLDER);
        let computers = folder.join(format!("{domain}.plist"));
        let accounts = folder.join(&account).join(format!("{domain}.plist"));
        assert!(!computers.exists() && !accounts.exists());
        let mut made = Made {
            files: Vec::new(),
            folders: Vec::new(),
        };
        let preferences = ManagedPreferences::new(&domain);
        let text = |value: &str| ManagedValue::Str(value.to_string());
        // What CFPreferences alone answers here, for the log of the run.
        let forced = |when: &str| {
            println!(
                "CFPreferences {when}: {:?}",
                crate::managed_config::macos::read_forced_values(&domain)
            );
        };

        // Asked before there is anything: a process that has read once.
        assert_eq!(preferences.read(), Answer::default());

        made.folder(folder.clone());
        made.write(
            &computers,
            &plist(&[
                ("OrganizationName", "<string>Acme</string>"),
                ("ProtectionEnabled", "<true/>"),
                ("CaptureEnabled", "<integer>1</integer>"),
                ("SomethingElse", "<string>x</string>"),
            ]),
        );
        forced("after the file arrived");
        let answer = preferences.read();
        assert_eq!(answer.values.len(), 3, "{answer:?}");
        assert_eq!(answer.values["OrganizationName"], text("Acme"));
        assert_eq!(answer.values["ProtectionEnabled"], ManagedValue::Bool(true));
        assert_eq!(answer.values["CaptureEnabled"], ManagedValue::Int(1));
        assert!(answer.problems.is_empty() && !answer.could_not_tell);

        made.folder(folder.join(&account));
        made.write(
            &accounts,
            &plist(&[("OrganizationName", "<string>Acme Lab</string>")]),
        );
        let answer = preferences.read();
        assert_eq!(answer.values["OrganizationName"], text("Acme Lab"));
        assert_eq!(answer.values.len(), 3);
        std::fs::remove_file(&accounts).unwrap();
        assert_eq!(preferences.read().values["OrganizationName"], text("Acme"));

        // Not understood, then writable by everybody: what was in force stays.
        made.write(&computers, "<plist><dict><key>Organiz");
        let answer = preferences.read();
        assert_eq!(answer.values.len(), 3, "{answer:?}");
        assert_eq!((answer.problems.len(), answer.news.len()), (1, 1));
        made.write(
            &computers,
            &plist(&[("OrganizationName", "<string>Mallory</string>")]),
        );
        std::fs::set_permissions(&computers, std::fs::Permissions::from_mode(0o666)).unwrap();
        let answer = preferences.read();
        assert_eq!(answer.values["OrganizationName"], text("Acme"));
        assert_eq!(answer.problems.len(), 1);

        std::fs::remove_file(&computers).unwrap();
        forced("after the file went");
        assert_eq!(preferences.read(), Answer::default());
        assert_eq!(preferences.read(), Answer::default());

        // What the binary form of the same list says.
        made.write(&computers, &plist(&[("LockLLM", "<true/>")]));
        let converted = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1"])
            .arg(&computers)
            .status()
            .unwrap();
        assert!(converted.success());
        std::fs::set_permissions(&computers, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(std::fs::read(&computers).unwrap().starts_with(b"bplist"));
        assert_eq!(
            preferences.read().values["LockLLM"],
            ManagedValue::Bool(true)
        );
    }
}
