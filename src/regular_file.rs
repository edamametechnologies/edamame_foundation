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

use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result};
use std::path::Path;

/// Opens `path` for reading when it is a regular file, and refuses anything
/// else at once.
///
/// Without `follow_links` a link in the last component is refused: the reader
/// may have more rights than the owner of the directory.
///
/// - Unix: no open waits (`O_NONBLOCK`) or takes a controlling terminal, and
///   only a regular file is opened: opening a device can act on it.
/// - Windows: only a file on a disk. A directory does not open; a pipe or a
///   device is refused by its kind once open, and learns nothing of this
///   process from it (`SECURITY_ANONYMOUS`). Without `follow_links` a reparse
///   point is opened itself: a symbolic link is then refused, another kind (a
///   file a cloud provider keeps) is read as the file it is.
pub fn open(path: &Path, follow_links: bool) -> Result<File> {
    #[cfg(unix)]
    {
        let found = if follow_links {
            std::fs::metadata(path)?
        } else {
            std::fs::symlink_metadata(path)?
        };
        if !found.is_file() {
            return Err(not_regular());
        }
    }
    open_checked(path, follow_links)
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
    Ok(file)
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
            assert!(open(temp.path(), follow).is_err());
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
