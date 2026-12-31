//! macOS and Linux: the execute bits of a file are removed through its
//! descriptor, and an extended attribute on the file says which ones.

use super::{
    ByNumber, Change, Known, Listed, NotOpened, State, Trace, Volume, CHANGED, HARD_LINKED,
    MOST_NAMES, SPECIAL_FILE, TOO_MANY_NAMES,
};
use crate::process_control::QUARANTINE_MACOS_REFUSES;
use folder::{is_a_link, Folder, Opened};
#[cfg(test)]
pub(in super::super) use folder::{Way, OPENED, WAY};
#[cfg(test)]
pub(in super::super) use refusal::{Call, REFUSED};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[path = "folder_unix.rs"]
mod folder;

/// Whether the number of a file is never given to another one: here a new
/// file may have the number of one that was removed.
pub(in super::super) const A_NUMBER_IS_ONE_FILES: bool = false;

const EXECUTE_BITS: u32 = 0o111;
/// Set-user-id and set-group-id.
const SPECIAL_BITS: u32 = 0o6000;
/// The longest mark that is read.
const MARK_MAX_BYTES: usize = 512;

const LINK: &str = "a link, not a program file";
const NOT_REGULAR: &str = "not a regular file";
pub(in super::super) const NOT_AT_ITS_PATH: &str = "its real path leads to another file";

/// One regular file, open.
pub(in super::super) struct Program {
    file: File,
    /// The real path of the open file, as the system gives it.
    pub path: String,
    pub file_id: u64,
    device: u64,
    /// The account that owns the file.
    pub owner: u32,
    /// The number of the folder it was opened in; `None` when it was found by
    /// its own number.
    pub folder: Option<u64>,
}

/// Opens the program file at the full path `path`: the file itself, never
/// what a link leads to, at its name or anywhere on the way. It does not
/// wait (a pipe), and opens nothing but a regular file: opening a device can
/// act on it.
///
/// The path the system then gives for the open file is looked up again, and
/// must lead to that file: it is what says whose the program is.
pub(in super::super) fn open(path: &Path) -> Result<Program, NotOpened> {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(NotOpened::NotAFile(NOT_REGULAR));
    };
    let folder = Folder::open(folder).map_err(|error| {
        if is_a_link(&error) {
            NotOpened::LinkOnTheWay
        } else {
            not_opened(error)
        }
    })?;
    let file = match folder.file(name).map_err(not_opened)? {
        Opened::File(file) => file,
        Opened::Link => return Err(NotOpened::NotAFile(LINK)),
        Opened::Other => return Err(NotOpened::NotAFile(NOT_REGULAR)),
    };
    let unreadable = |error: io::Error| {
        NotOpened::Unreadable(format!("its real path could not be read: {error}"))
    };
    let mut program = checked(file)?;
    program.path = if program.links().is_ok_and(|links| links > 1) {
        // A descriptor of a file with several names does not say which one
        // it was opened by (macOS gives the last one anybody used): the name
        // is taken from the folder, which has one name only.
        full_path(Path::new(&folder.path().map_err(unreadable)?).join(name))
    } else {
        real_path(&program.file)
    }
    .map_err(unreadable)?;
    if !program.is_at(&program.path) {
        return Err(NotOpened::Unreadable(NOT_AT_ITS_PATH.to_string()));
    }
    program.folder = folder.identity().ok().map(|(_, number)| number);
    Ok(program)
}

/// The program in an open file, without its path.
fn checked(file: File) -> Result<Program, NotOpened> {
    let metadata = file.metadata().map_err(not_opened)?;
    if !metadata.is_file() {
        return Err(NotOpened::NotAFile(NOT_REGULAR));
    }
    if metadata.nlink() == 0 {
        // Removed since it was opened.
        return Err(NotOpened::Missing);
    }
    Ok(Program {
        path: String::new(),
        file_id: metadata.ino(),
        device: metadata.dev(),
        owner: metadata.uid(),
        folder: None,
        file,
    })
}

/// The real path `path` leads to.
pub(in super::super) fn resolve(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

/// Whether the folder at `path` is the one with the number `number`, on the
/// file system of the file `known`; `None` when no folder is there, or a link
/// is on the way to it.
pub(in super::super) fn folder_is_the_same(
    path: &Path,
    number: Option<u64>,
    known: &Known,
) -> Option<bool> {
    let (_, there) = Folder::open(path).ok()?.identity().ok()?;
    let is_its_own = known.volume.is_none() || file_system_of(known).is_some();
    Some(Some(there) == number && is_its_own)
}

/// The topmost folder of the file system `device` on the way to `path`.
fn volume_of(path: &Path, device: u64) -> Option<Volume> {
    let mut topmost = None;
    for path in path.ancestors().skip(1) {
        let Ok(folder) = Folder::open(path) else {
            break;
        };
        match folder.identity() {
            Ok((there, number)) if there == device => {
                topmost = Some(Volume {
                    path: path.to_str()?.to_string(),
                    number,
                    born: folder.born(),
                });
            }
            _ => break,
        }
    }
    topmost
}

/// The file system of the file `known`, where it was, and the number it has
/// now: that of a device can change when the machine starts again. `None`
/// when it is not there, or cannot be told from another one.
fn file_system_of(known: &Known) -> Option<(Folder, u64)> {
    let volume = known.volume.as_ref()?;
    let folder = Folder::open(Path::new(&volume.path)).ok()?;
    let (device, number) = folder.identity().ok()?;
    let is_it = match (volume.born, folder.born()) {
        (Some(then), Some(now)) => then == now,
        _ => device == known.device,
    };
    (number == volume.number && is_it).then_some((folder, device))
}

/// The folder nearest to `path` that is there: on the file system with the
/// number `device`, if one is.
fn nearest_folder(path: &Path, device: u64) -> Option<(Folder, u64)> {
    let mut nearest = None;
    for folder in path.ancestors().skip(1) {
        let Ok(folder) = Folder::open(folder) else {
            continue;
        };
        let Ok((there, _)) = folder.identity() else {
            continue;
        };
        if there == device {
            return Some((folder, there));
        }
        nearest.get_or_insert((folder, there));
    }
    nearest
}

/// One name in a folder: a file or a folder, never a link.
pub(in super::super) struct InFolder {
    pub name: OsString,
    pub is_folder: bool,
    /// What tells it from every other ([`Program::identity`]).
    pub identity: (u64, u64),
}

/// The files and the folders among the first `most` names of the folder at
/// `path`, which no link leads to.
pub(in super::super) fn list(path: &Path, most: usize) -> Vec<InFolder> {
    let Ok(folder) = Folder::open(path) else {
        return Vec::new();
    };
    let listed = folder.names(most).unwrap_or_default();
    listed
        .names
        .into_iter()
        .filter_map(|name| {
            let found = folder.at(&name).ok()?;
            (found.is_file() || found.is_folder()).then(|| InFolder {
                name,
                is_folder: found.is_folder(),
                identity: (found.device, found.number),
            })
        })
        .collect()
}

/// The names in the folder at `path`, which no link leads to: the first
/// `most` of them.
pub(in super::super) fn names(path: &Path, most: usize) -> io::Result<Listed> {
    Folder::open(path)?.names(most)
}

/// Looks for the file `known`, which was at `path`, by its number on its file
/// system, wherever it is there now.
pub(in super::super) fn by_number(path: &Path, known: &Known) -> ByNumber {
    let its_own = file_system_of(known);
    let is_its_own = its_own.is_some();
    let Some((folder, device)) = its_own.or_else(|| nearest_folder(path, known.device)) else {
        return ByNumber::Unknown;
    };
    match number::open(&folder, device, known) {
        Ok(file) => match checked(file) {
            Ok(mut program) if program.file_id == known.file_id => {
                // A file system can lose the way back to a file it finds by
                // its number: it is then known by the path it had.
                program.path = real_path(&program.file)
                    .ok()
                    .filter(|path| program.is_at(path))
                    .unwrap_or_else(|| path.to_string_lossy().into_owned());
                if is_its_own {
                    ByNumber::Found(program)
                } else {
                    ByNumber::Elsewhere(program)
                }
            }
            // Without a name, and still open somewhere.
            Err(NotOpened::Missing) if is_its_own => ByNumber::Gone,
            _ => ByNumber::Unknown,
        },
        // Only its own file system can say that it is gone.
        Err(Some(libc::ENOENT | libc::ESTALE)) if is_its_own => ByNumber::Gone,
        Err(Some(libc::EPERM)) if crate::secret_store::effective_uid() != 0 => ByNumber::NotAllowed,
        Err(_) => ByNumber::Unknown,
    }
}

/// When the file was made. The standard library has no answer where it is
/// built with musl, so the kernel is asked there without it.
#[cfg(all(target_os = "linux", target_env = "musl"))]
fn born(file: &File) -> Option<u64> {
    /// The kernel's `struct statx`, which `libc` does not have with musl: the
    /// time a file was made is at byte 80 of 256, on every processor.
    #[repr(C)]
    struct Told {
        mask: u32,
        _before: [u32; 19],
        seconds: i64,
        nanoseconds: u32,
        _after: [u32; 41],
    }
    const _: () = assert!(std::mem::size_of::<Told>() == 256);
    const _: () = assert!(std::mem::offset_of!(Told, seconds) == 80);
    const BORN: u32 = 0x800;
    let mut told = Told {
        mask: 0,
        _before: [0; 19],
        seconds: 0,
        nanoseconds: 0,
        _after: [0; 41],
    };
    // SAFETY: the file is open, the name is empty and ends with a zero byte,
    // and the kernel writes at most the 256 bytes of the one structure.
    let done = unsafe {
        libc::syscall(
            libc::SYS_statx,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            BORN,
            &mut told as *mut Told,
        )
    };
    if done != 0 || told.mask & BORN == 0 {
        return None;
    }
    let seconds = u64::try_from(told.seconds).ok()?;
    seconds
        .checked_mul(1_000_000_000)?
        .checked_add(told.nanoseconds.into())
}

#[cfg(not(all(target_os = "linux", target_env = "musl")))]
fn born(file: &File) -> Option<u64> {
    let born = file.metadata().ok()?.created().ok()?;
    let since = born.duration_since(std::time::UNIX_EPOCH).ok()?;
    since.as_nanos().try_into().ok()
}

fn not_opened(error: io::Error) -> NotOpened {
    match error.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::ENOTDIR) => NotOpened::Missing,
        _ => NotOpened::Unreadable(error.to_string()),
    }
}

impl Program {
    fn mode(&self) -> io::Result<u32> {
        Ok(self.file.metadata()?.permissions().mode() & 0o7777)
    }

    /// Whether nobody can start the file.
    pub(in super::super) fn is_locked(&self) -> Result<bool, String> {
        self.mode()
            .map(|mode| mode & EXECUTE_BITS == 0)
            .map_err(|error| error.to_string())
    }

    /// How many names the file has.
    pub(in super::super) fn links(&self) -> Result<u64, String> {
        self.file
            .metadata()
            .map(|metadata| metadata.nlink())
            .map_err(|error| error.to_string())
    }

    /// What tells this file from every other, whatever its names.
    pub(in super::super) fn identity(&self) -> (u64, u64) {
        (self.device, self.file_id)
    }

    /// What a ledger keeps to find the file again.
    pub(in super::super) fn known(&self) -> Known {
        Known {
            device: self.device,
            file_id: self.file_id,
            handle: number::handle(&self.file),
            volume: volume_of(Path::new(&self.path), self.device),
        }
    }

    /// When the file was made, in nanoseconds since the Unix epoch, where the
    /// file system says so: the next file that gets its number has another.
    pub(in super::super) fn born(&self) -> Option<u64> {
        born(&self.file)
    }

    /// Whether `path` leads to this very file, without a link on the way.
    pub(in super::super) fn is_at(&self, path: &str) -> bool {
        let path = Path::new(path);
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        Folder::open(folder)
            .and_then(|folder| folder.at(name))
            .is_ok_and(|found| (found.device, found.number) == self.identity())
    }

    /// What stands against locking this file, of which `names` are the names
    /// known to be the agent's; read again right before a lock.
    pub(in super::super) fn objection(
        &self,
        names: &[String],
    ) -> Result<Option<&'static str>, String> {
        let metadata = self.file.metadata().map_err(|error| error.to_string())?;
        Ok(if metadata.permissions().mode() & SPECIAL_BITS != 0 {
            Some(SPECIAL_FILE)
        } else if metadata.nlink() > MOST_NAMES {
            Some(TOO_MANY_NAMES)
        } else if metadata.nlink() != names.len() as u64 {
            Some(HARD_LINKED)
        } else {
            None
        })
    }

    /// What the file says of itself: the bits first, then the mark. A lock
    /// writes the mark before it removes the bits, so bits that are found
    /// gone are in the mark that is read after them.
    pub(in super::super) fn state(&self) -> Result<State, String> {
        let bits = self.mode().map_err(|error| error.to_string())? & EXECUTE_BITS;
        Ok(State {
            is_locked: bits == 0,
            bits,
            trace: self.trace(),
        })
    }

    /// Our mark on the file, when it has one that can be read.
    pub(in super::super) fn trace(&self) -> Option<Trace> {
        parse_mark(&attribute::read(&self.file)?)
    }

    /// What a lock changes on a file in this state: the execute bits it has,
    /// and those an earlier lock of this very file removed.
    pub(in super::super) fn change_for(state: &State, earlier: Option<Change>) -> Change {
        let present = Change::ModeBits(state.bits);
        earlier.map_or(present, |earlier| present.with(earlier))
    }

    /// Whether nobody can have written the mark but root and those the file
    /// answers to already. Whoever may write to a file may write one, and a
    /// release gives execute bits on its word. A file every account may
    /// write to is nobody's, and one of root that a group may write to is
    /// not the group's. A group that may write to the program of a user
    /// decides already what that program does.
    pub(in super::super) fn has_its_own_mark(&self) -> bool {
        let Ok(metadata) = self.file.metadata() else {
            return false;
        };
        // The administrators of macOS are root when they ask to be.
        let is_roots = |group: u32| group == 0 || (cfg!(target_os = "macos") && group == 80);
        let by_all = metadata.mode() & 0o002 != 0;
        let by_a_group = metadata.mode() & 0o020 != 0;
        !by_all
            && !(by_a_group && metadata.uid() == 0 && !is_roots(metadata.gid()))
            && !access::has_a_list(&self.file)
    }

    /// Removes the execute bits, the mark first: a file is never without
    /// them and without a word on how to give them back. `change` is what
    /// the ledger already holds, worked out from what was `seen` of the
    /// file, which still has to be so; `names` is every name of the file.
    pub(in super::super) fn lock(
        &self,
        lock: &Trace,
        names: &[String],
        seen: &State,
    ) -> Result<(), String> {
        if let Some(objection) = self.objection(names)? {
            return Err(objection.to_string());
        }
        // What was judged is a path: it still has to be this file's.
        if !names.iter().all(|name| self.is_at(name)) {
            return Err(NOT_AT_ITS_PATH.to_string());
        }
        let mode = self.mode().map_err(|error| error.to_string())?;
        if self.state()? != *seen || Self::change_for(seen, Some(lock.change)) != lock.change {
            return Err(CHANGED.to_string());
        }
        let earlier = attribute::read(&self.file);
        self.mark(lock)?;
        let locked = self.set_mode(mode & !EXECUTE_BITS);
        if locked.is_err() {
            // No mark of a lock that was not made.
            let _ = match earlier {
                Some(earlier) => attribute::write(&self.file, &earlier),
                None => attribute::remove(&self.file),
            };
        }
        locked
    }

    /// Writes the mark of a lock, and changes nothing else.
    pub(in super::super) fn mark(&self, lock: &Trace) -> Result<(), String> {
        let Change::ModeBits(bits) = lock.change else {
            return Err("not a change of this platform".to_string());
        };
        attribute::write(&self.file, &format_mark(bits, lock)).map_err(|error| {
            match error.raw_os_error() {
                Some(libc::ENOTSUP) => {
                    "the file system keeps no mark on a file: a lock could not be undone \
                     without the ledger, so none is applied"
                        .to_string()
                }
                _ => self.not_changed("its mark could not be written", &error),
            }
        })
    }

    /// Gives back what `change` says was removed, and nothing else, then
    /// removes the mark. An error: the file is locked as it was.
    pub(in super::super) fn release(&self, change: Change) -> Result<(), String> {
        let Change::ModeBits(bits) = change else {
            return Err("not a change of this platform".to_string());
        };
        let mode = self.mode().map_err(|error| error.to_string())?;
        let given_back = mode | (bits & EXECUTE_BITS);
        if given_back != mode {
            self.set_mode(given_back)?;
        }
        attribute::remove(&self.file).map_err(|error| {
            if given_back != mode {
                let _ = self.set_mode(mode);
            }
            self.not_changed("its mark could not be removed", &error)
        })
    }

    /// Why a change of the file failed: `what`, and the word of the system.
    fn not_changed(&self, what: &str, error: &io::Error) -> String {
        match error.raw_os_error() {
            Some(libc::EPERM) if refusal::is_for_want_of_access(&self.file) => {
                QUARANTINE_MACOS_REFUSES.to_string()
            }
            _ => format!("{what}: {error}"),
        }
    }

    /// Sets the mode through the descriptor and reads it back.
    fn set_mode(&self, mode: u32) -> Result<(), String> {
        refusal::of(refusal::Call::Mode)
            .and_then(|()| {
                let permissions = std::fs::Permissions::from_mode(mode);
                self.file.set_permissions(permissions)
            })
            .map_err(|error| self.not_changed("its permissions could not be changed", &error))?;
        match self.mode() {
            Ok(now) if now & EXECUTE_BITS == mode & EXECUTE_BITS => Ok(()),
            Ok(_) => Err("the change of its permissions did not take".to_string()),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// Those of the agents a mark has room for; the ledger has them all.
pub(in super::super) fn in_a_mark(agents: &[String]) -> &[String] {
    // What stands before them takes 63 bytes at most.
    let mut room = MARK_MAX_BYTES - 64;
    let fit = agents.iter().take_while(|agent| {
        let length = agent.len() + 1;
        let fits = length <= room;
        room = room.saturating_sub(length);
        fits
    });
    &agents[..fit.count()]
}

/// `v1 removed=0111 by=0 entry=7 agent=claude_code`, with `,` between the
/// agents. It is this account that writes it.
fn format_mark(bits: u32, lock: &Trace) -> String {
    format!(
        "v1 removed={bits:04o} by={} entry={} agent={}",
        crate::secret_store::effective_uid(),
        lock.entry,
        in_a_mark(&lock.agents).join(",")
    )
}

/// The mark, when it is one of ours: the owner of a file can write any text
/// there, and one that names other bits than the execute bits is no mark.
pub(in super::super) fn parse_mark(text: &str) -> Option<Trace> {
    let mut fields = text.split(' ');
    if fields.next()? != "v1" {
        return None;
    }
    let bits = u32::from_str_radix(fields.next()?.strip_prefix("removed=")?, 8).ok()?;
    let by = fields.next()?.strip_prefix("by=")?.parse().ok()?;
    let entry = fields.next()?.strip_prefix("entry=")?.parse().ok()?;
    let agents: Vec<&str> = fields.next()?.strip_prefix("agent=")?.split(',').collect();
    let are_slugs = agents.iter().all(|agent| {
        !agent.is_empty()
            && agent
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    });
    (bits & !EXECUTE_BITS == 0 && are_slugs && fields.next().is_none()).then(|| Trace {
        entry,
        agents: agents.into_iter().map(str::to_string).collect(),
        by: Some(by),
        change: Change::ModeBits(bits),
    })
}

/// The path of the file behind an open descriptor, whatever its name was
/// when it was opened.
#[cfg(not(target_os = "macos"))]
fn real_path(file: &File) -> io::Result<String> {
    full_path(std::fs::read_link(format!(
        "/proc/self/fd/{}",
        file.as_raw_fd()
    ))?)
}

#[cfg(target_os = "macos")]
fn real_path(file: &File) -> io::Result<String> {
    use std::os::unix::ffi::OsStringExt;
    let mut buffer = vec![0u8; libc::PATH_MAX as usize + 1];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, its end included, to
    // the buffer, which is longer and outlives the call.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(0);
    buffer.truncate(end);
    full_path(std::ffi::OsString::from_vec(buffer).into())
}

fn full_path(path: PathBuf) -> io::Result<String> {
    path.into_os_string()
        .into_string()
        .ok()
        .filter(|path| path.starts_with('/'))
        .ok_or_else(|| io::Error::other("not a full path in text"))
}

/// A file by its number on its file system.
#[cfg(target_os = "linux")]
mod number {
    use super::folder::Folder;
    use super::Known;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};

    /// The longest handle there is (`MAX_HANDLE_SZ`).
    const LONGEST: usize = 128;

    /// `struct file_handle` with room for the longest one.
    #[repr(C)]
    struct Handle {
        length: libc::c_uint,
        kind: libc::c_int,
        bytes: [u8; LONGEST],
    }

    /// The handle of the file, in text: its number, and which file it is of
    /// those that had this number. `None` where the file system gives none.
    pub(super) fn handle(file: &File) -> Option<String> {
        let mut handle = Handle {
            length: LONGEST as libc::c_uint,
            kind: 0,
            bytes: [0; LONGEST],
        };
        let mut mount: libc::c_int = 0;
        // SAFETY: an open descriptor, an empty name, and a handle with the
        // room it says it has.
        let rc = unsafe {
            libc::name_to_handle_at(
                file.as_raw_fd(),
                c"".as_ptr(),
                (&mut handle as *mut Handle).cast(),
                &mut mount,
                libc::AT_EMPTY_PATH,
            )
        };
        let bytes = handle.bytes.get(..handle.length as usize)?;
        (rc == 0).then(|| {
            let bytes: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("{}:{bytes}", handle.kind)
        })
    }

    fn parse(text: &str) -> Option<Handle> {
        let (kind, digits) = text.split_once(':')?;
        let mut handle = Handle {
            length: 0,
            kind: kind.parse().ok()?,
            bytes: [0; LONGEST],
        };
        for at in (0..digits.len()).step_by(2) {
            let byte = u8::from_str_radix(digits.get(at..at + 2)?, 16).ok()?;
            *handle.bytes.get_mut(handle.length as usize)? = byte;
            handle.length += 1;
        }
        Some(handle)
    }

    /// Opens the file on the file system of `folder`. An error without a
    /// number: it cannot be tried. The system lets root do it only.
    pub(super) fn open(folder: &Folder, _device: u64, known: &Known) -> Result<File, Option<i32>> {
        let mut handle = known.handle.as_deref().and_then(parse).ok_or(None)?;
        let folder = folder.to_read().map_err(|error| error.raw_os_error())?;
        // Held, looked at, and then opened: see `Folder::file`.
        // SAFETY: an open descriptor and a handle of the length it says.
        let descriptor = unsafe {
            libc::open_by_handle_at(
                folder.as_raw_fd(),
                (&mut handle as *mut Handle).cast(),
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error());
        }
        // SAFETY: a descriptor the system just gave, which nothing else owns.
        let held = unsafe { File::from_raw_fd(descriptor) };
        if !held.metadata().is_ok_and(|metadata| metadata.is_file()) {
            return Err(None);
        }
        super::folder::to_read(&held).map_err(|error| error.raw_os_error())
    }
}

/// A file by its number on its volume.
#[cfg(target_os = "macos")]
mod number {
    use super::folder::Folder;
    use super::Known;
    use std::fs::File;
    use std::os::unix::fs::OpenOptionsExt;

    /// The number alone finds the file here.
    pub(super) fn handle(_file: &File) -> Option<String> {
        None
    }

    /// Opens the file on the volume `device`, by the name `/.vol` gives to
    /// every file. An error without a number: it cannot be tried.
    pub(super) fn open(folder: &Folder, device: u64, known: &Known) -> Result<File, Option<i32>> {
        if !folder.is_found_by_number() {
            return Err(None);
        }
        let itself = format!("/.vol/{device}/{}", known.file_id);
        let failed = |error: std::io::Error| error.raw_os_error();
        // Looked at first: an open waits on a pipe, and acts on some devices.
        if !std::fs::symlink_metadata(&itself)
            .map_err(failed)?
            .is_file()
        {
            return Err(None);
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(itself)
            .map_err(failed)
    }
}

/// The access list a file can have beside its permission bits.
mod access {
    use std::fs::File;

    /// On Linux the bits of the group cover what a list allows.
    #[cfg(not(target_os = "macos"))]
    pub(super) fn has_a_list(_file: &File) -> bool {
        false
    }

    #[cfg(target_os = "macos")]
    pub(super) fn has_a_list(file: &File) -> bool {
        use std::ffi::{c_int, c_void};
        use std::os::fd::AsRawFd;
        /// `ACL_TYPE_EXTENDED` of `sys/acl.h`.
        const EXTENDED: c_int = 0x100;
        extern "C" {
            fn acl_get_fd_np(file: c_int, kind: c_int) -> *mut c_void;
            fn acl_free(list: *mut c_void) -> c_int;
        }
        // SAFETY: an open descriptor and the one kind of list there is.
        let list = unsafe { acl_get_fd_np(file.as_raw_fd(), EXTENDED) };
        if list.is_null() {
            return false;
        }
        // SAFETY: a list the system just gave, freed once.
        unsafe { acl_free(list) };
        true
    }
}

/// macOS lets no program change an application that was opened once, one of
/// root neither, unless it was given the access to the whole disk.
mod refusal {
    use std::fs::File;
    use std::io;

    /// The calls that change a file.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in super::super::super) enum Call {
        Write,
        Remove,
        Mode,
    }

    #[cfg(test)]
    thread_local! {
        /// Those the system refuses this thread, as macOS does.
        pub(in super::super::super) static REFUSED: std::cell::Cell<&'static [Call]> =
            const { std::cell::Cell::new(&[]) };
    }

    /// An error where a test wants `call` refused.
    pub(super) fn of(call: Call) -> io::Result<()> {
        #[cfg(test)]
        if REFUSED.get().contains(&call) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let _ = call;
        Ok(())
    }

    /// Whether a change of `file` the system did not permit wants nothing but
    /// that access: root may change every other file, save one with a flag
    /// that keeps everybody from it.
    pub(super) fn is_for_want_of_access(file: &File) -> bool {
        #[cfg(test)]
        if !REFUSED.get().is_empty() {
            return true;
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt;
            /// `SF_RESTRICTED`: the files of the system itself.
            const RESTRICTED: u32 = 0x0008_0000;
            const KEPT: u32 = libc::UF_IMMUTABLE
                | libc::UF_APPEND
                | libc::SF_IMMUTABLE
                | libc::SF_APPEND
                | RESTRICTED;
            let has_no_flag = |metadata: std::fs::Metadata| metadata.st_flags() & KEPT == 0;
            crate::secret_store::effective_uid() == 0 && file.metadata().is_ok_and(has_no_flag)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = file;
            false
        }
    }
}

/// The extended attribute on the open file.
mod attribute {
    use super::{refusal, MARK_MAX_BYTES};
    use std::ffi::CStr;
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    #[cfg(target_os = "macos")]
    const NAME: &CStr = c"com.edamametechnologies.agent-quarantine";
    #[cfg(not(target_os = "macos"))]
    const NAME: &CStr = c"user.edamame.agent-quarantine";

    /// The text of the attribute; `None` when the file has none, or one
    /// that cannot be read as a short text.
    pub(super) fn read(file: &File) -> Option<String> {
        let mut buffer = [0u8; MARK_MAX_BYTES];
        // SAFETY: an open descriptor, a NUL-terminated name, and a buffer of
        // the length given.
        #[cfg(target_os = "macos")]
        let read = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                NAME.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                0,
            )
        };
        // SAFETY: an open descriptor, a NUL-terminated name, and a buffer of
        // the length given.
        #[cfg(not(target_os = "macos"))]
        let read = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                NAME.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        let read = usize::try_from(read).ok()?;
        std::str::from_utf8(buffer.get(..read)?)
            .ok()
            .map(str::to_string)
    }

    pub(super) fn write(file: &File, text: &str) -> io::Result<()> {
        refusal::of(refusal::Call::Write)?;
        // SAFETY: an open descriptor, a NUL-terminated name, and a value of
        // the length given.
        #[cfg(target_os = "macos")]
        let rc = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                NAME.as_ptr(),
                text.as_ptr().cast(),
                text.len(),
                0,
                0,
            )
        };
        // SAFETY: an open descriptor, a NUL-terminated name, and a value of
        // the length given.
        #[cfg(not(target_os = "macos"))]
        let rc = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                NAME.as_ptr(),
                text.as_ptr().cast(),
                text.len(),
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Removes the attribute; one that is not there is removed.
    pub(super) fn remove(file: &File) -> io::Result<()> {
        refusal::of(refusal::Call::Remove)?;
        // SAFETY: an open descriptor and a NUL-terminated name.
        #[cfg(target_os = "macos")]
        let rc = unsafe { libc::fremovexattr(file.as_raw_fd(), NAME.as_ptr(), 0) };
        // SAFETY: an open descriptor and a NUL-terminated name.
        #[cfg(not(target_os = "macos"))]
        let rc = unsafe { libc::fremovexattr(file.as_raw_fd(), NAME.as_ptr()) };
        if rc == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        #[cfg(target_os = "macos")]
        const NO_ATTRIBUTE: i32 = libc::ENOATTR;
        #[cfg(not(target_os = "macos"))]
        const NO_ATTRIBUTE: i32 = libc::ENODATA;
        match error.raw_os_error() {
            Some(NO_ATTRIBUTE) | Some(libc::ENOTSUP) => Ok(()),
            _ => Err(error),
        }
    }
}
