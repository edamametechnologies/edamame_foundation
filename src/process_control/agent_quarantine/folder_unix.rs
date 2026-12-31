//! macOS and Linux: a folder opened without following a link anywhere on the
//! way to it, and what is in it.
//!
//! The folders on the way to a program belong to its user, who can put a link
//! in the place of any of them at any moment. A path that was resolved leads
//! through folders only, so a link on it is one that came later: it is never
//! followed, whatever its kind (the links of `/proc` too).

use super::super::{Listed, TOO_MANY_ENTRIES};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// Enough to look a name up in the folder: its content is read through
/// [`Folder::to_read`].
#[cfg(target_os = "linux")]
const LOOK_UP: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
#[cfg(target_os = "macos")]
const LOOK_UP: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

/// Never waits, never takes a terminal.
const READ: libc::c_int = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;

/// A folder, open.
pub(super) struct Folder(File);

/// What is at a name of a folder: the thing itself, not what a link leads to.
pub(super) struct Found {
    pub device: u64,
    pub number: u64,
    kind: libc::mode_t,
}

/// What a name of a folder gave when its file was asked for.
pub(super) enum Opened {
    /// The regular file there, open to read.
    File(File),
    Link,
    /// Neither: it was not opened.
    Other,
}

impl Found {
    pub(super) fn is_file(&self) -> bool {
        self.kind == libc::S_IFREG
    }

    pub(super) fn is_folder(&self) -> bool {
        self.kind == libc::S_IFDIR
    }

    pub(super) fn is_link(&self) -> bool {
        self.kind == libc::S_IFLNK
    }
}

/// Whether an open failed because a link is there.
pub(super) fn is_a_link(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ELOOP)
}

fn text(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// The file a call that opens gives, asked again when a signal cut it short.
fn opened(mut call: impl FnMut() -> RawFd) -> io::Result<File> {
    loop {
        let descriptor = call();
        if descriptor >= 0 {
            // SAFETY: a descriptor the system just gave, which nothing else
            // owns.
            return Ok(unsafe { File::from_raw_fd(descriptor) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn open_at(folder: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: a NUL-terminated name that outlives the call; no file is
    // created, so no mode is read.
    opened(|| unsafe { libc::openat(folder, name.as_ptr(), flags) })
}

/// The folder at `path`, by the one call that refuses every link on the way.
/// `None` when this system has no such call, or a filter on this process
/// refuses it: the way is then walked.
#[cfg(target_os = "linux")]
fn at_once(path: &CStr) -> Option<io::Result<File>> {
    // SAFETY: a structure of integers only, for which zero is a value.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = LOOK_UP as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: a NUL-terminated path and a structure of the size given, which
    // outlive the call.
    let opened = opened(|| unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        ) as RawFd
    });
    match &opened {
        Ok(_) => Some(opened),
        // What it says of the path. Anything else (ENOSYS before Linux 5.6,
        // EPERM and others from a filter) is said of the call.
        Err(error) => matches!(
            error.raw_os_error(),
            Some(libc::ELOOP | libc::ENOENT | libc::ENOTDIR | libc::EACCES)
        )
        .then_some(opened),
    }
}

/// `O_NOFOLLOW_ANY` is there since macOS 11. An older system does not refuse
/// a flag it does not know, it leaves it out: a link that is on every macOS
/// tells.
#[cfg(target_os = "macos")]
fn at_once(path: &CStr) -> Option<io::Result<File>> {
    static KNOWN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let open = |path: &CStr| open_at(libc::AT_FDCWD, path, LOOK_UP | libc::O_NOFOLLOW_ANY);
    KNOWN
        .get_or_init(|| open(c"/etc").is_err_and(|error| is_a_link(&error)))
        .then(|| open(path))
}

/// How a folder is opened. A test forces another way than the first one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) enum Way {
    /// By the one call, and walked where that call is not there.
    AtOnce,
    /// Walked, as where the one call is not there.
    #[cfg(test)]
    Walked,
    /// As any program opens a path, links and all: what else stands in the
    /// way of a wrong lock is then seen.
    #[cfg(test)]
    Followed,
}

#[cfg(test)]
thread_local! {
    pub(in super::super::super) static WAY: std::cell::Cell<Way> =
        const { std::cell::Cell::new(Way::AtOnce) };
    /// How many folders and files this thread opened.
    pub(in super::super::super) static OPENED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

fn way() -> Way {
    #[cfg(test)]
    return WAY.get();
    #[cfg(not(test))]
    Way::AtOnce
}

fn count_one() {
    #[cfg(test)]
    OPENED.set(OPENED.get() + 1);
}

/// The file behind a descriptor that was opened to look at it only, open to
/// read: that very file, whatever is at its name by now.
#[cfg(target_os = "linux")]
pub(super) fn to_read(looked_at: &File) -> io::Result<File> {
    let itself = format!("/proc/self/fd/{}", looked_at.as_raw_fd());
    open_at(libc::AT_FDCWD, &text(itself.as_bytes())?, READ)
}

impl Folder {
    /// Opens the folder at the full path `path`. A link on the way, or at
    /// its end, is an error ([`is_a_link`]).
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let is_plain = path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
        if !is_plain {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        count_one();
        match way() {
            Way::AtOnce => match at_once(&text(path.as_os_str().as_bytes())?) {
                Some(opened) => opened.map(Self),
                None => Self::walk(path),
            },
            #[cfg(test)]
            Way::Walked => Self::walk(path),
            #[cfg(test)]
            Way::Followed => File::open(path).map(Self),
        }
    }

    /// The same, one name at a time from the root on.
    fn walk(path: &Path) -> io::Result<Self> {
        let mut folder = Self(open_at(libc::AT_FDCWD, c"/", LOOK_UP)?);
        for part in path.components() {
            if let Component::Normal(name) = part {
                folder = folder.step(name)?;
            }
        }
        Ok(folder)
    }

    fn step(&self, name: &OsStr) -> io::Result<Self> {
        open_at(
            self.0.as_raw_fd(),
            &text(name.as_bytes())?,
            LOOK_UP | libc::O_NOFOLLOW,
        )
        .map(Self)
        .map_err(|error| {
            // Linux says "not a folder" of a link here.
            if self.at(name).is_ok_and(|found| found.is_link()) {
                io::Error::from_raw_os_error(libc::ELOOP)
            } else {
                error
            }
        })
    }

    /// Its file system, and its number there.
    pub(super) fn identity(&self) -> io::Result<(u64, u64)> {
        let metadata = self.0.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }

    /// When it was made, where the file system says so.
    pub(super) fn born(&self) -> Option<u64> {
        super::born(&self.0)
    }

    /// What is at `name`.
    pub(super) fn at(&self, name: &OsStr) -> io::Result<Found> {
        let name = text(name.as_bytes())?;
        // SAFETY: a structure of integers only, for which zero is a value.
        let mut found: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: an open descriptor, a NUL-terminated name, and a structure
        // of the right type that outlives the call.
        let rc = unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                &mut found,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // The types of these numbers are not the same on every system.
        #[allow(clippy::unnecessary_cast)]
        Ok(Found {
            device: found.st_dev as u64,
            number: found.st_ino as u64,
            kind: found.st_mode & libc::S_IFMT,
        })
    }

    /// Opens the file at `name`, when a regular file is there: an open waits
    /// on a pipe, and acts on some devices. What is there is held first, and
    /// what was looked at is what is opened.
    #[cfg(target_os = "linux")]
    pub(super) fn file(&self, name: &OsStr) -> io::Result<Opened> {
        count_one();
        let held = open_at(
            self.0.as_raw_fd(),
            &text(name.as_bytes())?,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )?;
        let kind = held.metadata()?.file_type();
        Ok(if kind.is_symlink() {
            Opened::Link
        } else if kind.is_file() {
            Opened::File(to_read(&held)?)
        } else {
            Opened::Other
        })
    }

    /// Opens the file at `name`, when a regular file is there: an open waits
    /// on a pipe, and acts on some devices. This open does not wait, and what
    /// it opened is looked at before anything else is done with it.
    #[cfg(target_os = "macos")]
    pub(super) fn file(&self, name: &OsStr) -> io::Result<Opened> {
        count_one();
        let found = self.at(name)?;
        if !found.is_file() {
            return Ok(if found.is_link() {
                Opened::Link
            } else {
                Opened::Other
            });
        }
        let opened = open_at(
            self.0.as_raw_fd(),
            &text(name.as_bytes())?,
            READ | libc::O_NOFOLLOW,
        );
        match opened {
            Ok(file) if file.metadata()?.is_file() => Ok(Opened::File(file)),
            Ok(_) => Ok(Opened::Other),
            Err(error) if is_a_link(&error) => Ok(Opened::Link),
            Err(error) => Err(error),
        }
    }

    /// The same folder, open to read what is in it.
    pub(super) fn to_read(&self) -> io::Result<File> {
        open_at(self.0.as_raw_fd(), c".", READ | libc::O_DIRECTORY)
    }

    /// The real path of the folder, as the system gives it.
    pub(super) fn path(&self) -> io::Result<String> {
        super::real_path(&self.0)
    }

    /// Whether the volume finds its files by their number (`/.vol`).
    #[cfg(target_os = "macos")]
    pub(super) fn is_found_by_number(&self) -> bool {
        // SAFETY: a structure of integers and arrays of them, for which zero
        // is a value.
        let mut volume: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: an open descriptor and a structure of the right type.
        let rc = unsafe { libc::fstatfs(self.0.as_raw_fd(), &mut volume) };
        rc == 0 && volume.f_flags & libc::MNT_DOVOLFS as u32 != 0
    }

    /// The names in the folder, the first `most` of them.
    pub(super) fn names(&self, most: usize) -> io::Result<Listed> {
        use std::os::fd::IntoRawFd;
        count_one();
        let descriptor = self.to_read()?.into_raw_fd();
        // SAFETY: an open descriptor of a folder, which the listing owns from
        // here on when it could be made.
        let listing = unsafe { libc::fdopendir(descriptor) };
        if listing.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: the descriptor is still ours, and closed once.
            drop(unsafe { File::from_raw_fd(descriptor) });
            return Err(error);
        }
        let mut listed = Listed::default();
        let mut failed = None;
        loop {
            // The end and an error give the same answer, but for this number.
            // SAFETY: the number of the last error of this very thread.
            unsafe { *last_error() = 0 };
            // SAFETY: the listing opened above, read by this call alone.
            let entry = unsafe { libc::readdir(listing) };
            if entry.is_null() {
                failed = Some(io::Error::last_os_error()).filter(|e| e.raw_os_error() != Some(0));
                break;
            }
            // SAFETY: an entry holds a NUL-terminated name, and is there
            // until the next one is read.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if listed.names.len() == most {
                listed.cut_off = Some(TOO_MANY_ENTRIES);
                break;
            }
            listed.names.push(OsString::from_vec(name.to_vec()));
        }
        // SAFETY: the listing opened above, closed once.
        unsafe { libc::closedir(listing) };
        failed.map_or(Ok(listed), Err)
    }
}

/// Where the system writes the number of the last error of this thread.
fn last_error() -> *mut libc::c_int {
    // SAFETY: a call without arguments that gives an address of this thread.
    #[cfg(target_os = "linux")]
    return unsafe { libc::__errno_location() };
    // SAFETY: a call without arguments that gives an address of this thread.
    #[cfg(target_os = "macos")]
    return unsafe { libc::__error() };
}
