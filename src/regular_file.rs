//! Files at a path that a program of the user can choose, or put something
//! else at: an agent's store, its settings, a build tree, a path read in
//! another file.
//!
//! Such a file is opened without waiting, and what it is is checked on the
//! open file, so that nothing put in its place in between is read. Every
//! reader of such a path goes through here. Left alone: `/proc` and `/sys`,
//! this product's own storage, and files only root can write.
//! `secret_content_scan` and `agent_transcripts::capture`, which refuse a
//! link in any component of the path, have an open of their own.

use std::cell::RefCell;
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result};
use std::path::{Path, PathBuf};

/// Opens `path` for reading when it is a regular file, and refuses anything
/// else at once.
///
/// Without `follow_links` a link in the last component is refused: the reader
/// may have more rights than the owner of the directory.
///
/// - Unix: no open waits (`O_NONBLOCK`) or takes a controlling terminal, and
///   only a regular file is opened: opening a device can act on it.
/// - Windows: only a file on a disk. A directory does not open, and is refused
///   as what it is: the system answers as for a file the person may not read.
///   A pipe or a device is refused by its kind once open, and learns nothing
///   of this process from it (`SECURITY_ANONYMOUS`). Without `follow_links` a
///   reparse point is opened itself: a symbolic link is then refused, another
///   kind (a file a cloud provider keeps) is read as the file it is.
pub fn open(path: &Path, follow_links: bool) -> Result<File> {
    let is_file = || {
        let found = if follow_links {
            std::fs::metadata(path)
        } else {
            std::fs::symlink_metadata(path)
        };
        found.map(|found| found.is_file())
    };
    #[cfg(unix)]
    if !is_file()? {
        return Err(not_regular());
    }
    let opened = open_checked(path, follow_links);
    #[cfg(windows)]
    if opened.is_err() && is_file().is_ok_and(|is_file| !is_file) {
        return Err(not_regular());
    }
    opened
}

/// The open, whatever is at `path` by now, and the check on what was opened.
fn open_checked(path: &Path, follow_links: bool) -> Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let no_follow = if follow_links { 0 } else { libc::O_NOFOLLOW };
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | no_follow);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, SECURITY_ANONYMOUS,
        };
        options.security_qos_flags(SECURITY_ANONYMOUS.0);
        if !follow_links {
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        }
    }
    let file = options.open(path)?;
    if !on_disk(&file) || !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    let is_read = READ_FOR.with_borrow(|person| person.as_ref().is_none_or(|p| p.owns(&file)));
    if !is_read {
        return Err(not_theirs());
    }
    Ok(file)
}

/// Opens `path`, links followed, when the file that opens lies below one of
/// `folders` and is read for the person whose home is `home`.
///
/// Both are asked of the open file, which is the one that is read: a name can
/// lead somewhere else by the time it is looked at again.
pub fn open_below(path: &Path, folders: &[&Path], home: &Path) -> Result<File> {
    let file = open(path, true)?;
    let place = place(&file)?;
    let is_below = folders
        .iter()
        .filter_map(|folder| place_of_folder(folder).ok())
        .any(|folder| place.starts_with(folder));
    if !is_below || Person::of_home(home).is_some_and(|person| !person.owns(&file)) {
        return Err(not_theirs());
    }
    Ok(file)
}

/// The path of an open file, without links, as the system names it now:
/// whatever was put at the name it was opened by. An error for a file that
/// has no name any more.
pub fn place(file: &File) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() == 0 {
            return Err(ErrorKind::NotFound.into());
        }
    }
    place_of_open(file)
}

/// The path of a folder, without links, in the form [`place`] gives.
pub fn place_of_folder(folder: &Path) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let folder = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
            .open(folder)?;
        place_of_open(&folder)
    }
    #[cfg(not(unix))]
    {
        std::fs::canonicalize(folder).map(without_the_long_prefix)
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn place_of_open(file: &File) -> Result<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStringExt;
    let mut buffer = vec![0u8; libc::PATH_MAX as usize + 1];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, its end included, to
    // the buffer, which is longer and outlives the call.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) };
    if rc < 0 {
        return Err(Error::last_os_error());
    }
    let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(0);
    buffer.truncate(end);
    Ok(std::ffi::OsString::from_vec(buffer).into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn place_of_open(file: &File) -> Result<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(windows)]
fn place_of_open(file: &File) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, GETFINALPATHNAMEBYHANDLE_FLAGS,
    };
    // The longest path of the system.
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: the handle of `file`, open for the call, and a buffer the call
    // is given the length of. Flags 0: the normalized name, by its drive.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            HANDLE(file.as_raw_handle()),
            &mut buffer,
            GETFINALPATHNAMEBYHANDLE_FLAGS(0),
        )
    } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(Error::last_os_error());
    }
    let place = std::ffi::OsString::from_wide(&buffer[..length]);
    Ok(without_the_long_prefix(place.into()))
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    windows
)))]
fn place_of_open(_file: &File) -> Result<PathBuf> {
    Err(ErrorKind::Unsupported.into())
}

/// `\\?\C:\...` as `C:\...`, and `\\?\UNC\server\...` as `\\server\...`.
#[cfg(not(unix))]
fn without_the_long_prefix(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.get(1..2) == Some(":") => rest.into(),
        Some(rest) => match rest.strip_prefix(r"UNC\") {
            Some(share) => format!(r"\\{share}").into(),
            None => path,
        },
        None => path,
    }
}

/// The person files are read for, where this process may read more than the
/// person may.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    #[cfg_attr(not(unix), allow(dead_code))]
    uid: u32,
    #[cfg_attr(not(unix), allow(dead_code))]
    home: PathBuf,
}

impl Person {
    /// The person whose home is `home`; `None` where this process reads with
    /// that person's own rights, or for the home of the system itself. For a
    /// home that cannot be looked at, somebody who owns nothing.
    pub fn of_home(home: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: reads the id of this process.
            if unsafe { libc::geteuid() } != 0 {
                return None;
            }
            match std::fs::metadata(home).map(|home| home.uid()) {
                Ok(0) => None,
                uid => Some(Self::new(uid.unwrap_or(u32::MAX), home)),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = home;
            None
        }
    }

    /// The account `uid`, whose home is `home`.
    #[cfg(unix)]
    pub fn new(uid: u32, home: &Path) -> Self {
        Self {
            uid,
            home: place_of_folder(home).unwrap_or_else(|_| home.to_path_buf()),
        }
    }

    /// Whether an open file is theirs to read: they own it, or the system
    /// wrote it in their home (an agent started with `sudo`) and it has no
    /// other name.
    pub fn owns(&self, file: &File) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(found) = file.metadata() else {
                return false;
            };
            found.uid() == self.uid
                || (found.uid() == 0
                    && found.nlink() == 1
                    && place(file).is_ok_and(|place| place.starts_with(&self.home)))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            true
        }
    }
}

thread_local! {
    static READ_FOR: RefCell<Option<Person>> = const { RefCell::new(None) };
}

/// Until it is dropped, this thread opens nothing here that is not the
/// person's: for a reader that opens files of its own, by names found on its
/// way.
pub struct ReadFor {
    before: Option<Person>,
    // Of the thread it was made on.
    _here: std::marker::PhantomData<*const ()>,
}

impl ReadFor {
    pub fn new(person: Option<Person>) -> Self {
        Self {
            before: READ_FOR.replace(person),
            _here: std::marker::PhantomData,
        }
    }
}

impl Drop for ReadFor {
    fn drop(&mut self) {
        READ_FOR.set(self.before.take());
    }
}

/// The bytes of the regular file at `path`, links followed; an error when it
/// holds more than `max_bytes`.
pub fn read(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    read_open(open(path, true)?, max_bytes)
}

/// [`read`], as text.
pub fn read_to_string(path: &Path, max_bytes: u64) -> Result<String> {
    String::from_utf8(read(path, max_bytes)?).map_err(|e| Error::new(ErrorKind::InvalidData, e))
}

/// What is left to read of an open file; an error past `max_bytes`.
pub fn read_open(file: File, max_bytes: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(Error::new(ErrorKind::InvalidData, "larger than its bound"));
    }
    Ok(bytes)
}

fn not_regular() -> Error {
    Error::new(ErrorKind::InvalidInput, "not a regular file")
}

fn not_theirs() -> Error {
    Error::new(ErrorKind::PermissionDenied, "not a file of this person")
}

/// A pipe and a device can answer a query of their attributes as a file does.
#[cfg(windows)]
fn on_disk(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK};
    // SAFETY: the handle of `file`, open for the call.
    unsafe { GetFileType(HANDLE(file.as_raw_handle())) == FILE_TYPE_DISK }
}

#[cfg(not(windows))]
fn on_disk(_file: &File) -> bool {
    true
}

/// Test helpers of every reader's test: a pipe at a path, and an answer
/// waited for within a time, so that a reader that waits fails its test and
/// does not hold the suite.
#[cfg(test)]
pub(crate) mod testing {
    use std::time::Duration;

    #[cfg(unix)]
    pub(crate) fn put_a_pipe_at(path: &std::path::Path) {
        use std::os::unix::ffi::OsStrExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    pub(crate) fn answers<T: Send + 'static>(
        what: &str,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(read()));
        answer
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|e| panic!("{what}: no answer ({e})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_regular_file_is_read_up_to_its_bound() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("f");
        std::fs::write(&path, "héllo").unwrap();
        assert_eq!(read(&path, 6).unwrap(), "héllo".as_bytes());
        assert_eq!(read_to_string(&path, u64::MAX).unwrap(), "héllo");
        assert_eq!(read(&path, 5).unwrap_err().kind(), ErrorKind::InvalidData);
        std::fs::write(&path, [0xff]).unwrap();
        assert!(read_to_string(&path, 6).is_err());
        let missing = read(&temp.path().join("none"), 6).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn a_directory_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        for follow in [true, false] {
            let refused = open(temp.path(), follow).unwrap_err();
            // Not as a file the person may not read.
            assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{refused}");
            assert_eq!(refused.raw_os_error(), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_a_regular_file_is_opened() {
        let temp = tempfile::tempdir().unwrap();
        let pipe = temp.path().join("pipe");
        testing::put_a_pipe_at(&pipe);
        let socket = temp.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let link_to_pipe = temp.path().join("link");
        std::os::unix::fs::symlink(&pipe, &link_to_pipe).unwrap();
        for path in [pipe, socket, link_to_pipe, "/dev/null".into()] {
            for follow in [true, false] {
                let path = path.clone();
                let what = format!("{} {follow}", path.display());
                let opened = testing::answers(&what, move || {
                    [open, open_checked].map(|open| open(&path, follow).is_ok())
                });
                assert_eq!(opened, [false; 2], "{what}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_followed_only_when_asked() {
        let temp = tempfile::tempdir().unwrap();
        let (file, link) = (temp.path().join("f"), temp.path().join("link"));
        std::fs::write(&file, "x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for open in [open, open_checked] {
            assert!(open(&file, false).is_ok());
            assert!(open(&link, true).is_ok());
            assert!(open(&link, false).is_err());
        }
    }

    /// Makes a link to a folder; `false` where this account may not.
    fn link_folder(to: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        return std::os::unix::fs::symlink(to, link).is_ok();
        #[cfg(windows)]
        return std::os::windows::fs::symlink_dir(to, link).is_ok();
        #[cfg(not(any(unix, windows)))]
        return false;
    }

    #[test]
    fn an_open_file_is_where_it_is_and_not_where_its_name_leads() {
        let temp = tempfile::tempdir().unwrap();
        let root = place_of_folder(temp.path()).unwrap();
        for name in ["kept", "other"] {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("f"), name).unwrap();
        }
        let path = root.join("kept").join("f");
        let file = open(&path, true).unwrap();
        assert_eq!(place(&file).unwrap(), path);
        drop(file);

        let link = root.join("link");
        if link_folder(&root.join("other"), &link) {
            let file = open(&link.join("f"), true).unwrap();
            assert_eq!(place(&file).unwrap(), root.join("other").join("f"));
        }

        #[cfg(unix)]
        {
            let file = open(&path, true).unwrap();
            std::fs::rename(root.join("kept"), root.join("moved")).unwrap();
            assert!(link_folder(&root.join("other"), &root.join("kept")));
            assert_eq!(place(&file).unwrap(), root.join("moved").join("f"));
            std::fs::remove_file(root.join("moved").join("f")).unwrap();
            assert!(place(&file).is_err());
        }
    }

    #[test]
    fn a_file_is_opened_below_its_folders_only() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let (kept, moved, other) = (home.join("kept"), home.join("moved"), home.join("kept2"));
        for folder in [&kept, &moved, &other] {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("f"), "x").unwrap();
        }
        let linked = link_folder(&moved, &kept.join("link"));
        let is_open = |path: &Path, folders: &[&Path]| open_below(path, folders, home).is_ok();
        assert!(is_open(&kept.join("f"), &[&kept]));
        assert!(!is_open(&other.join("f"), &[&kept]));
        assert!(!is_open(&kept.join("..").join("kept2").join("f"), &[&kept]));
        assert!(is_open(&other.join("f"), &[&kept, &other]));
        assert!(!is_open(&kept.join("f"), &[&home.join("none")]));
        if linked {
            let through = kept.join("link").join("f");
            assert!(!is_open(&through, &[&kept]));
            // A folder that is a link itself is the folder it leads to.
            assert!(is_open(&through, &[&kept, &kept.join("link")]));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_of_somebody_else_is_not_opened_for_a_person() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("f");
        std::fs::write(&path, "x").unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        {
            let _theirs = ReadFor::new(Some(Person::new(uid, temp.path())));
            assert!(open(&path, true).is_ok());
            {
                let _nobody = ReadFor::new(Some(Person::new(u32::MAX, temp.path())));
                // What the system wrote in a home is of that home.
                assert_eq!(open(&path, true).is_ok(), uid == 0);
                std::fs::hard_link(&path, temp.path().join("g")).unwrap();
                assert!(open(&path, true).is_err());
            }
            assert!(open(&path, true).is_ok());
        }
        assert!(open(&path, true).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn only_a_file_on_a_disk_is_opened() {
        use std::os::windows::io::FromRawHandle;
        use windows::core::{link, w, PCWSTR};
        use windows::Win32::Foundation::HANDLE;
        link!("kernel32.dll" "system" fn CreateNamedPipeW(name: PCWSTR, open: u32, mode: u32, instances: u32, outgoing: u32, incoming: u32, timeout: u32, security: *const core::ffi::c_void) -> HANDLE);
        const PIPE_ACCESS_DUPLEX: u32 = 3;
        // SAFETY: a literal name and plain numbers.
        let served = unsafe {
            let name = w!(r"\\.\pipe\edamame-regular-file-test");
            CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, 0, 1, 0, 0, 0, std::ptr::null())
        };
        assert!(!served.is_invalid());
        // SAFETY: the handle just made, owned by nothing else.
        let _served = unsafe { File::from_raw_handle(served.0) };
        for path in [r"\\.\pipe\edamame-regular-file-test", r"\\.\NUL"] {
            let opened = testing::answers(path, move || open(Path::new(path), true).is_ok());
            assert!(!opened, "{path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_link_is_followed_only_when_asked() {
        let temp = tempfile::tempdir().unwrap();
        let (file, link) = (temp.path().join("f"), temp.path().join("link"));
        std::fs::write(&file, "x").unwrap();
        // Making a link takes a right the account may not have.
        let made = std::os::windows::fs::symlink_file(&file, &link).is_ok();
        if made && link.symlink_metadata().is_ok() {
            assert!(open(&link, true).is_ok());
            assert!(open(&link, false).is_err());
        }
        assert!(open(&file, false).is_ok());
    }
}
