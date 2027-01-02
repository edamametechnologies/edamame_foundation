//! Windows: one entry is added to the access list of a file, which denies
//! everyone to execute it, through the open handle.

use super::super::access_list;
use super::super::places::comparable;
use super::{
    ByNumber, Change, Known, Listed, NotOpened, State, Trace, ANOTHER_MACHINE, CHANGED,
    HARD_LINKED, LINK_ON_THE_WAY, MOST_NAMES, TOO_MANY_ENTRIES, TOO_MANY_NAMES,
};
use std::ffi::c_void;
use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use windows::core::{BOOL, HSTRING, PWSTR};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_PARAMETER, HANDLE,
};
use windows::Win32::Security::{
    GetKernelObjectSecurity, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    InitializeSecurityDescriptor, SetKernelObjectSecurity, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR,
    SECURITY_DESCRIPTOR_CONTROL, SE_DACL_AUTO_INHERITED, SE_DACL_AUTO_INHERIT_REQ,
    SE_DACL_PROTECTED,
};
use windows::Win32::Storage::FileSystem::{
    FileIdType, FindClose, FindFirstFileNameW, FindNextFileNameW, GetDriveTypeW,
    GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW, OpenFileById,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, GETFINALPATHNAMEBYHANDLE_FLAGS, READ_CONTROL,
    SECURITY_ANONYMOUS, WRITE_DAC,
};
use windows::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;

/// Whether the number of a file is never given to another one: here it says
/// how often its place in the table of files was used.
pub(in super::super) const A_NUMBER_IS_ONE_FILES: bool = true;

/// The longest path the system gives, in characters.
const PATH_MAX_CHARS: usize = 32_768;

const NOT_REGULAR: &str = "not a regular file";
const LINK: &str = "a link, not a program file";
const NO_LIST: &str = "the file has no access list to add an entry to";
const LIST_UNREADABLE: &str = "its access list could not be read";

/// One regular file, open.
pub(in super::super) struct Program {
    file: File,
    /// The real path of the open file, as the system gives it.
    pub path: String,
    pub file_id: u64,
    /// Never set: a file is found by its number here, or its volume is away.
    pub folder: Option<u64>,
    volume: u32,
    /// Why the handle may not change the access list; `None` when it may.
    read_only: Option<String>,
}

/// The access list of a file, with what else its descriptor says of it.
struct List {
    bytes: Vec<u8>,
    control: SECURITY_DESCRIPTOR_CONTROL,
}

/// A drive of another machine (`DRIVE_REMOTE`).
const REMOTE: u32 = 4;
/// The most links that are followed on one way.
const MOST_LINKS: usize = 40;

/// The real path `path` leads to.
pub(in super::super) fn resolve(path: &Path) -> std::io::Result<PathBuf> {
    stays_here(path)?;
    std::fs::canonicalize(path)
}

/// Whether what `path` starts with is a folder of this machine: a letter of
/// a drive, or a volume by its number.
fn starts_here(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(start)) = path.components().next() else {
        return false;
    };
    match start.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            let drive = HSTRING::from(format!("{}:\\", char::from(letter)));
            // SAFETY: a NUL-terminated name, which outlives the call.
            unsafe { GetDriveTypeW(&drive) != REMOTE }
        }
        Prefix::Verbatim(name) => name.to_string_lossy().starts_with("Volume{"),
        _ => false,
    }
}

/// An error when a link on the way of `path` leads to another machine. The
/// links are read one by one, and none is followed: whatever is opened there
/// is asked for in the name of the account this runs as.
pub(in crate::process_control) fn stays_here(path: &Path) -> std::io::Result<()> {
    let refused = || std::io::Error::other(ANOTHER_MACHINE);
    let parts = |path: &Path| -> Vec<PathBuf> {
        let mut parts: Vec<PathBuf> = path
            .components()
            .filter(|part| !matches!(part, std::path::Component::CurDir))
            .map(|part| PathBuf::from(part.as_os_str()))
            .collect();
        parts.reverse();
        parts
    };
    if !starts_here(path) {
        return Err(refused());
    }
    let (mut here, mut left, mut links) = (PathBuf::new(), parts(path), 0);
    while let Some(part) = left.pop() {
        if part.as_os_str() == ".." {
            here.pop();
            continue;
        }
        here.push(part);
        if here.parent().is_none() || !here.has_root() {
            // The drive itself.
            continue;
        }
        if !std::fs::symlink_metadata(&here)?.file_type().is_symlink() {
            continue;
        }
        let leads_to = std::fs::read_link(&here)?;
        if is_a_volume(&leads_to) {
            // Another volume of this machine, put into a folder.
            continue;
        }
        links += 1;
        if links > MOST_LINKS {
            return Err(std::io::Error::other("too many links on its way"));
        }
        here.pop();
        // A full path takes the place of what came before.
        if !starts_here(&here.join(&leads_to)) {
            return Err(refused());
        }
        left.extend(parts(&leads_to));
    }
    Ok(())
}

/// Whether a link leads to a volume by its number, and to no folder in it.
fn is_a_volume(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    let mut parts = path.components();
    let is_one = matches!(parts.next(), Some(Component::Prefix(start))
        if matches!(start.kind(), Prefix::Verbatim(name)
            if name.to_string_lossy().starts_with("Volume{")));
    is_one && parts.all(|part| part == Component::RootDir)
}

/// Opens the program file at the full path `path`: the file itself, never
/// what a link leads to, at its name or anywhere on the way (a junction), and
/// learns nothing to a pipe about this process.
pub(in super::super) fn open(path: &Path) -> Result<Program, NotOpened> {
    stays_here(path).map_err(not_opened)?;
    let with = |access: u32| {
        std::fs::OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
            .security_qos_flags(SECURITY_ANONYMOUS.0)
            .open(path)
    };
    // A file this account may read and not change is still read.
    let (file, read_only) = match with(READ | WRITE_DAC.0) {
        Ok(file) => (file, None),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            (with(READ).map_err(not_opened)?, Some(error.to_string()))
        }
        Err(error) => return Err(not_opened(error)),
    };
    let mut program = checked(file, read_only)?;
    let asked = path.to_string_lossy();
    if comparable(&asked) != comparable(&program.path) {
        // The system names a file by where it is, whatever led to it. One
        // with several names (hard links) may be told by another of them.
        let is_a_name_of_it = program.links().is_ok_and(|links| links > 1)
            && drive_of(&asked).is_some_and(|drive| Some(drive) == drive_of(&program.path))
            && listed_names(&program.path).is_ok_and(|names| {
                let asked = without_drive(&asked);
                names.iter().any(|name| without_drive(name) == asked)
            });
        if !is_a_name_of_it {
            return Err(NotOpened::LinkOnTheWay);
        }
        program.path = by_its_drive(asked.into_owned());
    }
    Ok(program)
}

/// What is read of a file: its access list, and what it is.
const READ: u32 = READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0;

/// The program in an open file.
fn checked(file: File, read_only: Option<String>) -> Result<Program, NotOpened> {
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: the handle of `file`, open for the call.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(NotOpened::NotAFile(NOT_REGULAR));
    }
    let information =
        information(handle).map_err(|error| NotOpened::Unreadable(error.to_string()))?;
    if information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(NotOpened::NotAFile(LINK));
    }
    if information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Err(NotOpened::NotAFile(NOT_REGULAR));
    }
    let path = real_path(handle)
        .ok_or_else(|| NotOpened::Unreadable("its real path could not be read".to_string()))?;
    Ok(Program {
        path,
        file_id: u64::from(information.nFileIndexHigh) << 32 | u64::from(information.nFileIndexLow),
        folder: None,
        volume: information.dwVolumeSerialNumber,
        read_only,
        file,
    })
}

fn information(handle: HANDLE) -> windows::core::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an open handle and a structure of the right size.
    unsafe { GetFileInformationByHandle(handle, &mut information) }?;
    Ok(information)
}

/// The folder at `path`, open to ask about it.
fn open_folder(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .security_qos_flags(SECURITY_ANONYMOUS.0)
        .open(path)
}

/// Our entry in an access list names no agent.
pub(in super::super) fn in_a_mark(_agents: &[String]) -> &[String] {
    &[]
}

/// Whether the folder at `path` is there, without a link on the way.
fn folder_is_there(path: &Path) -> bool {
    let folder = stays_here(path).and_then(|()| open_folder(path));
    folder.is_ok_and(|folder| {
        let handle = HANDLE(folder.as_raw_handle());
        information(handle).is_ok_and(|information| {
            information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
                && information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
        }) && real_path(handle)
            .is_some_and(|real| comparable(&real) == comparable(&path.to_string_lossy()))
    })
}

/// `Some(true)` when a folder is at `path`, `None` when none is, or a link is
/// on the way to it. Which one it is is not asked: the file system finds a
/// file by its number.
pub(in super::super) fn folder_is_the_same(
    path: &Path,
    _number: Option<u64>,
    _known: &Known,
) -> Option<bool> {
    folder_is_there(path).then_some(true)
}

/// The names in the folder at `path`, which no link leads to: the first
/// `most` of them.
pub(in super::super) fn names(path: &Path, most: usize) -> std::io::Result<Listed> {
    stays_here(path)?;
    // Not there, or not to be read: the listing says which.
    let entries = std::fs::read_dir(path)?;
    if !folder_is_there(path) {
        return Err(std::io::Error::other(LINK_ON_THE_WAY));
    }
    let mut listed = Listed::default();
    for entry in entries {
        if listed.names.len() == most {
            listed.cut_off = Some(TOO_MANY_ENTRIES);
            break;
        }
        listed.names.push(entry?.file_name());
    }
    Ok(listed)
}

/// Looks for the file `known`, which was at `path`, by its number on its
/// volume, wherever it is there now.
pub(in super::super) fn by_number(path: &Path, known: &Known) -> ByNumber {
    let Some(volume) = drive_of(&path.to_string_lossy())
        .and_then(|drive| open_folder(Path::new(&format!(r"{drive}:\"))).ok())
    else {
        return ByNumber::Unknown;
    };
    let volume_handle = HANDLE(volume.as_raw_handle());
    let is_its_own = information(volume_handle)
        .is_ok_and(|information| u64::from(information.dwVolumeSerialNumber) == known.device);
    if !is_its_own {
        return ByNumber::Unknown;
    }
    let wanted = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: known.file_id as i64,
        },
    };
    let with = |access: u32| {
        // SAFETY: a handle of the volume and a structure of the size it says,
        // which outlive the call.
        unsafe {
            OpenFileById(
                volume_handle,
                &wanted,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            )
        }
    };
    let (handle, read_only) = match with(READ | WRITE_DAC.0) {
        Ok(handle) => (handle, None),
        // NTFS says "invalid parameter" of a number no file has.
        Err(error)
            if [ERROR_INVALID_PARAMETER, ERROR_FILE_NOT_FOUND]
                .iter()
                .any(|gone| error.code() == gone.to_hresult()) =>
        {
            return ByNumber::Gone
        }
        Err(error) => match with(READ) {
            Ok(handle) => (handle, Some(error.to_string())),
            Err(_) => return ByNumber::Unknown,
        },
    };
    // SAFETY: a handle the system just gave, which nothing else owns.
    let file = unsafe { File::from_raw_handle(handle.0) };
    match checked(file, read_only) {
        Ok(program) if program.file_id == known.file_id => ByNumber::Found(program),
        _ => ByNumber::Unknown,
    }
}

fn not_opened(error: std::io::Error) -> NotOpened {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => NotOpened::Missing,
        _ => NotOpened::Unreadable(error.to_string()),
    }
}

/// The full path of an open file by its drive, without the `\\?\` the system
/// puts before it.
fn real_path(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; PATH_MAX_CHARS];
    // SAFETY: an open handle and a buffer the call is given the length of;
    // flags 0: the normalized name, by its drive letter.
    let length = unsafe {
        GetFinalPathNameByHandleW(handle, &mut buffer, GETFINALPATHNAMEBYHANDLE_FLAGS(0))
    } as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    Some(by_its_drive(String::from_utf16(&buffer[..length]).ok()?))
}

/// `\\?\C:\...` as `C:\...`; any other path as it is.
fn by_its_drive(path: String) -> String {
    match path.strip_prefix(r"\\?\") {
        Some(rest) if rest.get(1..2) == Some(":") => rest.to_string(),
        _ => path,
    }
}

/// The letter of the drive a path starts with.
fn drive_of(path: &str) -> Option<char> {
    let path = comparable(path);
    (path.get(1..3) == Some(":/"))
        .then(|| path.chars().next())
        .flatten()
        .filter(char::is_ascii_alphabetic)
}

/// Every name of the file at `path`, as the system lists them: full paths
/// without the drive.
fn listed_names(path: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let mut buffer = vec![0u16; PATH_MAX_CHARS];
    let mut length = buffer.len() as u32;
    let failed = |error: windows::core::Error| format!("its names could not be listed: {error}");
    // SAFETY: a NUL-terminated path, and a buffer of the length given.
    let listing = unsafe {
        FindFirstFileNameW(
            &HSTRING::from(path),
            0,
            &mut length,
            PWSTR(buffer.as_mut_ptr()),
        )
    }
    .map_err(failed)?;
    let ended = loop {
        let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(0);
        names.push(String::from_utf16_lossy(&buffer[..end]));
        if names.len() as u64 > MOST_NAMES {
            break Err(TOO_MANY_NAMES.to_string());
        }
        length = buffer.len() as u32;
        // SAFETY: the listing opened above, and a buffer of the length given.
        match unsafe { FindNextFileNameW(listing, &mut length, PWSTR(buffer.as_mut_ptr())) } {
            Ok(()) => {}
            Err(error) if error.code() == ERROR_HANDLE_EOF.to_hresult() => break Ok(()),
            Err(error) => break Err(failed(error)),
        }
    };
    // SAFETY: the listing opened above, closed once.
    let _ = unsafe { FindClose(listing) };
    ended.map(|()| names)
}

/// `C:\Users\U\x.exe` as `/users/u/x.exe`.
fn without_drive(path: &str) -> String {
    let path = comparable(path);
    match path.get(1..3) {
        Some(":/") => path[2..].to_string(),
        _ => path,
    }
}

impl Program {
    fn handle(&self) -> HANDLE {
        HANDLE(self.file.as_raw_handle())
    }

    /// How many names the file has.
    pub(in super::super) fn links(&self) -> Result<u64, String> {
        information(self.handle())
            .map(|information| u64::from(information.nNumberOfLinks))
            .map_err(|error| error.to_string())
    }

    /// What a ledger keeps to find the file again.
    pub(in super::super) fn known(&self) -> Known {
        Known {
            device: u64::from(self.volume),
            file_id: self.file_id,
            handle: None,
            volume: None,
        }
    }

    /// Not asked: the number of a file is never given to another here, and a
    /// user can write any time.
    pub(in super::super) fn born(&self) -> Option<u64> {
        None
    }

    /// The full path of every name of the file, on its drive.
    pub(in super::super) fn all_names(&self) -> Vec<PathBuf> {
        let Some(drive) = self.path.get(..2) else {
            return Vec::new();
        };
        let names = listed_names(&self.path).unwrap_or_default();
        names
            .into_iter()
            .map(|name| PathBuf::from(format!("{drive}{name}")))
            .collect()
    }

    /// What tells this file from every other, whatever its names.
    pub(in super::super) fn identity(&self) -> (u64, u64) {
        (u64::from(self.volume), self.file_id)
    }

    /// The access list, read from the open file.
    fn list(&self) -> Result<List, String> {
        let handle = self.handle();
        let wanted = DACL_SECURITY_INFORMATION.0;
        let mut needed = 0u32;
        // SAFETY: a sizing call (no buffer).
        let _ = unsafe { GetKernelObjectSecurity(handle, wanted, None, 0, &mut needed) };
        if needed == 0 {
            return Err(LIST_UNREADABLE.to_string());
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let descriptor = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr() as *mut c_void);
        // SAFETY: the buffer holds `needed` bytes, aligned.
        unsafe { GetKernelObjectSecurity(handle, wanted, Some(descriptor), needed, &mut needed) }
            .map_err(|error| format!("{LIST_UNREADABLE}: {error}"))?;
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: the descriptor just read.
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }
            .map_err(|error| format!("{LIST_UNREADABLE}: {error}"))?;
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut list: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor just read; `list` points into it.
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut list, &mut defaulted) }
            .map_err(|error| format!("{LIST_UNREADABLE}: {error}"))?;
        if !present.as_bool() || list.is_null() {
            // Everyone has every right: a list with our entry alone would
            // take the others away, and could not be undone exactly.
            return Err(NO_LIST.to_string());
        }
        // SAFETY: a valid access list inside `buffer`, of the size it says.
        let bytes = unsafe {
            std::slice::from_raw_parts(list as *const u8, usize::from((*list).AclSize)).to_vec()
        };
        Ok(List {
            bytes,
            control: SECURITY_DESCRIPTOR_CONTROL(control),
        })
    }

    /// Sets the access list through the open handle, with what the
    /// descriptor said of inheritance, and reads it back.
    fn set_list(&self, list: &List, bytes: Vec<u8>) -> Result<(), String> {
        if let Some(reason) = &self.read_only {
            return Err(format!("its access list may not be changed: {reason}"));
        }
        // Aligned as the system wants a list.
        let mut aligned = vec![0u32; bytes.len().div_ceil(4)];
        // SAFETY: both hold `bytes.len()` bytes and do not overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                aligned.as_mut_ptr() as *mut u8,
                bytes.len(),
            );
        }
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let pointer = PSECURITY_DESCRIPTOR(&mut descriptor as *mut _ as *mut c_void);
        let protected = list.control.0 & SE_DACL_PROTECTED.0 != 0;
        let mut keep = SECURITY_DESCRIPTOR_CONTROL(0);
        if protected {
            keep.0 |= SE_DACL_PROTECTED.0;
        }
        if list.control.0 & SE_DACL_AUTO_INHERITED.0 != 0 {
            // Without the request the system drops "auto inherited", and a
            // later change of the folder no longer reaches the file.
            keep.0 |= SE_DACL_AUTO_INHERITED.0 | SE_DACL_AUTO_INHERIT_REQ.0;
        }
        let failed =
            |error: windows::core::Error| format!("its access list could not be changed: {error}");
        let what = if protected {
            DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0
        } else {
            DACL_SECURITY_INFORMATION.0
        };
        // SAFETY: the descriptor and the list outlive the calls; the list is
        // one `access_list` made from the one the system gave.
        unsafe {
            InitializeSecurityDescriptor(pointer, SECURITY_DESCRIPTOR_REVISION).map_err(failed)?;
            SetSecurityDescriptorDacl(pointer, true, Some(aligned.as_ptr() as *const ACL), false)
                .map_err(failed)?;
            if keep.0 != 0 {
                SetSecurityDescriptorControl(pointer, keep, keep).map_err(failed)?;
            }
            SetKernelObjectSecurity(self.handle(), OBJECT_SECURITY_INFORMATION(what), pointer)
                .map_err(failed)?;
        }
        if self.list()?.bytes == bytes {
            Ok(())
        } else {
            Err("the change of its access list did not take whole".to_string())
        }
    }

    /// Whether nobody can start the file because of our entry.
    pub(in super::super) fn is_locked(&self) -> Result<bool, String> {
        self.state().map(|state| state.is_locked)
    }

    /// What stands against locking this file, of which `names` are the names
    /// known to be the agent's; read again right before a lock. A file with
    /// several is compared with the names the system lists, one by one.
    pub(in super::super) fn objection(
        &self,
        names: &[String],
    ) -> Result<Option<&'static str>, String> {
        let links = self.links()?;
        if links > MOST_NAMES {
            return Ok(Some(TOO_MANY_NAMES));
        }
        if links != names.len() as u64 {
            return Ok(Some(HARD_LINKED));
        }
        if links == 1 {
            return Ok(None);
        }
        let compared = |names: &[String]| -> Vec<String> {
            names.iter().map(|name| without_drive(name)).collect()
        };
        let (listed, known) = (compared(&listed_names(&self.path)?), compared(names));
        let all_known = listed.len() == known.len()
            && listed.iter().all(|name| known.contains(name))
            && known.iter().all(|name| listed.contains(name));
        Ok((!all_known).then_some(HARD_LINKED))
    }

    /// What the file says of itself, from one reading of its access list. Our
    /// entry does not say for whom it was added: the ledger does.
    pub(in super::super) fn state(&self) -> Result<State, String> {
        let ours = Trace {
            entry: 0,
            agents: Vec::new(),
            by: None,
            change: Change::DenyExecute,
        };
        let (is_locked, trace) = match self.list() {
            Ok(list) => (
                access_list::denies(&list.bytes).ok_or(LIST_UNREADABLE.to_string())?,
                (access_list::holds_ours(&list.bytes) == Some(true)).then_some(ours),
            ),
            Err(error) if error == NO_LIST => (false, None),
            Err(error) => return Err(error),
        };
        Ok(State {
            is_locked,
            bits: 0,
            trace,
        })
    }

    /// Our entry, when the list holds it.
    pub(in super::super) fn trace(&self) -> Option<Trace> {
        self.state().ok()?.trace
    }

    /// What a lock changes on a file in this state. An entry that somebody
    /// else had there before is not ours to take out.
    pub(in super::super) fn change_for(state: &State, earlier: Option<Change>) -> Change {
        if earlier == Some(Change::DeniedBefore) && state.is_locked {
            Change::DeniedBefore
        } else {
            Change::DenyExecute
        }
    }

    /// Whoever may add the entry may take it out.
    pub(in super::super) fn has_its_own_mark(&self) -> bool {
        true
    }

    /// The entry does not say for whom it is.
    pub(in super::super) fn mark(&self, _lock: &Trace) -> Result<(), String> {
        Ok(())
    }

    /// Adds our entry, first in the list, to a file that still is as it was
    /// `seen`. `names` is every name of the file.
    pub(in super::super) fn lock(
        &self,
        lock: &Trace,
        names: &[String],
        seen: &State,
    ) -> Result<(), String> {
        if !matches!(lock.change, Change::DenyExecute | Change::DeniedBefore) {
            return Err("not a change of this platform".to_string());
        }
        if let Some(objection) = self.objection(names)? {
            return Err(objection.to_string());
        }
        let list = self.list()?;
        if self.state()? != *seen {
            return Err(CHANGED.to_string());
        }
        if access_list::denies(&list.bytes) == Some(true) {
            return Ok(());
        }
        let locked = access_list::with_ours(&list.bytes).ok_or(LIST_UNREADABLE.to_string())?;
        self.set_list(&list, locked)
    }

    /// Takes our entry out, and nothing else.
    pub(in super::super) fn release(&self, change: Change) -> Result<(), String> {
        match change {
            Change::DenyExecute => {}
            Change::DeniedBefore => return Ok(()),
            Change::ModeBits(_) => return Err("not a change of this platform".to_string()),
        }
        let list = match self.list() {
            Ok(list) => list,
            // No list at all: our entry went with it.
            Err(error) if error == NO_LIST => return Ok(()),
            Err(error) => return Err(error),
        };
        if access_list::holds_ours(&list.bytes) == Some(false) {
            return Ok(());
        }
        let released = access_list::without_ours(&list.bytes).ok_or(LIST_UNREADABLE.to_string())?;
        self.set_list(&list, released)
    }
}
