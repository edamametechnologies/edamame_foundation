//! The system calls SQLite reads an agent's database with.
//!
//! SQLite opens files by their names. For a database that is read here, the
//! file it gets at that name is the open one it was handed, and what lies
//! beside it is opened for reading only, as a file of the same folder and the
//! same person. Nothing is created, and no owner or mode is changed: a reader
//! may have more rights than the programs that use the database.
//!
//! The calls are SQLite's own to replace (`xSetSystemCall`), for the whole
//! process. They differ for the databases read on the calling thread, and for
//! nothing else.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rusqlite::ffi;

use super::MAX_LOG_BYTES;
use crate::regular_file;

struct Read {
    id: u64,
    name: PathBuf,
    /// The database, until SQLite asks for it.
    file: Option<File>,
    #[cfg(unix)]
    owner: u32,
}

thread_local! {
    static READ_HERE: RefCell<Vec<Read>> = const { RefCell::new(Vec::new()) };
    static NEXT_ID: Cell<u64> = const { Cell::new(0) };
}

/// A database that is read on this thread, until it is dropped.
pub(super) struct Reading {
    id: u64,
    _here: PhantomData<*const ()>,
}

impl Reading {
    /// SQLite gets `file` when it opens the database `name`.
    pub(super) fn new(name: &Path, file: File) -> Result<Self> {
        static REPLACED: OnceLock<bool> = OnceLock::new();
        if !*REPLACED.get_or_init(replace_the_calls) {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "no call of SQLite to replace",
            ));
        }
        let id = NEXT_ID.get();
        NEXT_ID.set(id + 1);
        let read = Read {
            id,
            name: name.to_path_buf(),
            #[cfg(unix)]
            owner: std::os::unix::fs::MetadataExt::uid(&file.metadata()?),
            file: Some(file),
        };
        READ_HERE.with_borrow_mut(|reads| reads.push(read));
        Ok(Self {
            id,
            _here: PhantomData,
        })
    }

    /// Whether SQLite has the file it was handed: it reads no other.
    pub(super) fn is_taken(&self) -> bool {
        READ_HERE.with_borrow(|reads| {
            reads
                .iter()
                .any(|read| read.id == self.id && read.file.is_none())
        })
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        READ_HERE.with_borrow_mut(|reads| reads.retain(|read| read.id != self.id));
    }
}

impl Read {
    /// The file SQLite gets for `asked`; `None` for one that is not of this
    /// database.
    fn open(&mut self, asked: &Path) -> Option<Result<File>> {
        let asked_bytes = asked.as_os_str().as_encoded_bytes();
        let after = asked_bytes.strip_prefix(self.name.as_os_str().as_encoded_bytes())?;
        match after {
            b"" => Some(self.file.take().ok_or_else(refused)),
            b"-wal" => Some(self.log(asked)),
            _ if after.starts_with(b"-") => Some(self.beside(asked)),
            _ => None,
        }
    }

    /// The write-ahead log. SQLite would make the one that is missing: it
    /// gets an empty file.
    fn log(&self, path: &Path) -> Result<File> {
        match self.beside(path) {
            Ok(file) if file.metadata()?.len() > MAX_LOG_BYTES => Err(refused()),
            Err(error) if error.kind() == ErrorKind::NotFound => empty_file(),
            opened => opened,
        }
    }

    fn beside(&self, path: &Path) -> Result<File> {
        let file = regular_file::open(path, false)?;
        if regular_file::place(&file)?.parent() != self.name.parent() {
            return Err(refused());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let found = file.metadata()?;
            if found.uid() != self.owner && found.nlink() != 1 {
                return Err(refused());
            }
        }
        Ok(file)
    }
}

/// An answer to `asked` where it is of a database read on this thread.
fn answer(asked: &Path) -> Option<Result<File>> {
    READ_HERE.with_borrow_mut(|reads| reads.iter_mut().rev().find_map(|read| read.open(asked)))
}

/// Whether SQLite has not asked yet for the database `asked` of this thread.
#[cfg(unix)]
fn is_awaited(asked: &Path) -> bool {
    READ_HERE.with_borrow(|reads| {
        reads
            .iter()
            .any(|read| read.file.is_some() && read.name.as_os_str() == asked.as_os_str())
    })
}

fn refused() -> Error {
    ErrorKind::PermissionDenied.into()
}

/// Sets the calls of the file system SQLite uses by default.
fn replace_the_calls() -> bool {
    // SAFETY: SQLite's own file system, which lives as long as the process.
    // Each call is set by its name to one of the same signature.
    unsafe {
        let system = ffi::sqlite3_vfs_find(std::ptr::null());
        let Some(set) = system.as_ref().and_then(|system| system.xSetSystemCall) else {
            return false;
        };
        #[cfg(unix)]
        {
            let get = system.as_ref().and_then(|system| system.xGetSystemCall);
            let Some(stat) = get.and_then(|get| get(system, c"stat".as_ptr())) else {
                return false;
            };
            system::STAT_OF_SQLITE.get_or_init(|| stat);
        }
        system::REPLACED
            .iter()
            .all(|(name, call)| set(system, name.as_ptr(), Some(*call)) == ffi::SQLITE_OK)
    }
}

#[cfg(unix)]
fn empty_file() -> Result<File> {
    File::open("/dev/null")
}

#[cfg(windows)]
fn empty_file() -> Result<File> {
    tempfile::tempfile()
}

#[cfg(unix)]
mod system {
    use std::ffi::{c_char, c_int, c_void, CStr, OsStr};
    use std::mem::transmute;
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::OnceLock;

    type Open = unsafe extern "C" fn(*const c_char, c_int, c_int) -> c_int;
    /// The record is the C library's, of the size SQLite was compiled with:
    /// it is handed on, not read.
    type Stat = unsafe extern "C" fn(*const c_char, *mut c_void) -> c_int;
    type Owner = unsafe extern "C" fn(c_int, libc::uid_t, libc::gid_t) -> c_int;
    type Mode = unsafe extern "C" fn(c_int, libc::mode_t) -> c_int;

    // SAFETY: SQLite keeps a call as a pointer to a function of no arguments,
    // and calls it by the signature that goes with its name.
    pub(super) const REPLACED: [(&CStr, unsafe extern "C" fn()); 4] = unsafe {
        [
            (c"open", transmute::<Open, unsafe extern "C" fn()>(open)),
            (c"stat", transmute::<Stat, unsafe extern "C" fn()>(stat)),
            (
                c"fchown",
                transmute::<Owner, unsafe extern "C" fn()>(fchown),
            ),
            (c"fchmod", transmute::<Mode, unsafe extern "C" fn()>(fchmod)),
        ]
    };

    unsafe extern "C" fn open(name: *const c_char, flags: c_int, mode: c_int) -> c_int {
        // SAFETY: SQLite opens a file by a NUL-terminated name.
        let asked = unsafe { CStr::from_ptr(name) }.to_bytes();
        match super::answer(Path::new(OsStr::from_bytes(asked))) {
            Some(Ok(file)) => file.into_raw_fd(),
            Some(Err(error)) => {
                // SQLite tries again on EINTR, and may on no other.
                set_errno(error.raw_os_error().unwrap_or(libc::EACCES));
                -1
            }
            // SAFETY: the arguments SQLite calls `open` with.
            None => unsafe { libc::open(name, flags, mode) },
        }
    }

    /// The `stat` SQLite had.
    pub(super) static STAT_OF_SQLITE: OnceLock<unsafe extern "C" fn()> = OnceLock::new();

    /// Before it opens a database, SQLite looks at its name for a descriptor
    /// of the same file that it kept (it closes none while another connection
    /// of the process holds a lock on the file). There is no file at that
    /// name until it asked for the one it is handed.
    unsafe extern "C" fn stat(name: *const c_char, record: *mut c_void) -> c_int {
        // SAFETY: SQLite looks at a file by a NUL-terminated name.
        let asked = unsafe { CStr::from_ptr(name) }.to_bytes();
        let system = STAT_OF_SQLITE.get();
        let Some(system) =
            system.filter(|_| !super::is_awaited(Path::new(OsStr::from_bytes(asked))))
        else {
            set_errno(libc::ENOENT);
            return -1;
        };
        // SAFETY: the function SQLite had for this call, and its arguments.
        unsafe { transmute::<unsafe extern "C" fn(), Stat>(*system)(name, record) }
    }

    unsafe extern "C" fn fchown(file: c_int, owner: libc::uid_t, group: libc::gid_t) -> c_int {
        if is_read_here() {
            return 0;
        }
        // SAFETY: the arguments SQLite calls `fchown` with.
        unsafe { libc::fchown(file, owner, group) }
    }

    unsafe extern "C" fn fchmod(file: c_int, mode: libc::mode_t) -> c_int {
        if is_read_here() {
            return 0;
        }
        // SAFETY: the arguments SQLite calls `fchmod` with.
        unsafe { libc::fchmod(file, mode) }
    }

    fn is_read_here() -> bool {
        super::READ_HERE.with_borrow(|reads| !reads.is_empty())
    }

    fn set_errno(error: c_int) {
        // SAFETY: this thread's own error number.
        unsafe {
            #[cfg(target_os = "macos")]
            let errno = libc::__error();
            #[cfg(target_os = "linux")]
            let errno = libc::__errno_location();
            *errno = error;
        }
    }
}

#[cfg(windows)]
mod system {
    use std::ffi::{c_void, CStr, OsString};
    use std::mem::transmute;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::IntoRawHandle;
    use std::path::Path;

    use windows::core::{link, PCWSTR};
    use windows::Win32::Foundation::{
        SetLastError, ERROR_OPEN_FAILED, HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR,
    };

    link!("kernel32.dll" "system" fn CreateFileW(name: PCWSTR, access: u32, share: u32, security: *const c_void, disposition: u32, flags: u32, template: HANDLE) -> HANDLE);

    type Open =
        unsafe extern "system" fn(PCWSTR, u32, u32, *const c_void, u32, u32, HANDLE) -> HANDLE;

    // SAFETY: SQLite keeps a call as a pointer to a function of no arguments,
    // and calls it by the signature that goes with its name.
    pub(super) const REPLACED: [(&CStr, unsafe extern "C" fn()); 1] = unsafe {
        [(
            c"CreateFileW",
            transmute::<Open, unsafe extern "C" fn()>(open),
        )]
    };

    unsafe extern "system" fn open(
        name: PCWSTR,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: HANDLE,
    ) -> HANDLE {
        // SAFETY: SQLite opens a file by a NUL-terminated name.
        let asked = OsString::from_wide(unsafe { name.as_wide() });
        match super::answer(Path::new(&asked)) {
            Some(Ok(file)) => HANDLE(file.into_raw_handle()),
            Some(Err(error)) => {
                // SQLite waits and tries again on a few errors: one of the
                // system is told as it is, a refusal of ours is final.
                let code = error
                    .raw_os_error()
                    .map_or(ERROR_OPEN_FAILED, |code| WIN32_ERROR(code as u32));
                // SAFETY: sets this thread's own error number.
                unsafe { SetLastError(code) };
                INVALID_HANDLE_VALUE
            }
            // SAFETY: the arguments SQLite calls `CreateFileW` with.
            None => unsafe {
                CreateFileW(name, access, share, security, disposition, flags, template)
            },
        }
    }
}
