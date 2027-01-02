//! Whether a path on Windows belongs to the machine and only SYSTEM and the
//! Administrators can change it: a directory (or a file) that is not a
//! reparse point, owned by SYSTEM or the Administrators, whose access list
//! lets no other account write in it, delete it or from it, or change its
//! access or owner. What an elevated process keeps or reads there (kept
//! model downloads, a service's configuration, managed secrets), an
//! unelevated account cannot plant or change.
//!
//! The type, the owner and the access list are read from one handle opened
//! without following a link (`FILE_FLAG_OPEN_REPARSE_POINT`): a junction
//! swapped in after a check by path cannot answer for the path.
//!
//! The decision on each entry of an access list is a pure function over
//! plain data ([`classify_ace`], [`dacl_admin_only`]), the same on every
//! platform. Reading a path is Windows only: elsewhere
//! [`require_admin_only_dir`], [`require_admin_only_file`],
//! [`open_admin_only_file`] and [`require_machine_folders`] refuse
//! (`Unsupported`), so a caller that needs machine scope keeps nothing
//! rather than trusting a path it did not check.

use std::io;
use std::path::Path;

/// The rights that write an object, delete it or from it, or change who
/// may: write data / add a file (`0x2`), append data / add a directory
/// (`0x4`), write extended attributes (`0x10`), delete a child (`0x40`),
/// write attributes (`0x100`), delete (`DELETE`), change the access list
/// (`WRITE_DAC`) or the owner (`WRITE_OWNER`), and the generic all and
/// write.
pub const WRITE_CLASS_RIGHTS: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
/// The rights that read what a file holds: read data (`0x1`), and the
/// generic all and read.
pub const READ_CONTENT_RIGHTS: u32 = 0x1 | 0x1000_0000 | 0x8000_0000;
/// `ACCESS_ALLOWED_ACE_TYPE`.
pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// The deny entries (`ACCESS_DENIED_ACE_TYPE`, `_OBJECT_`, `_CALLBACK_`,
/// `_CALLBACK_OBJECT_`): they only take rights away.
pub const ACCESS_DENIED_ACE_TYPES: [u8; 4] = [1, 6, 10, 12];
/// `OBJECT_INHERIT_ACE`.
pub const OBJECT_INHERIT_ACE: u8 = 0x1;
/// `CONTAINER_INHERIT_ACE`.
pub const CONTAINER_INHERIT_ACE: u8 = 0x2;
/// `INHERIT_ONLY_ACE`: the entry does not apply to the object itself, only
/// to what is created in it.
pub const INHERIT_ONLY_ACE: u8 = 0x8;
/// `INHERITED_ACE`: the entry came from the parent; it applies as any other.
pub const INHERITED_ACE: u8 = 0x10;

/// Who an access entry names, as far as the decision goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcePrincipal {
    /// SYSTEM or the Administrators.
    Trusted,
    /// `CREATOR OWNER` (S-1-3-0): a placeholder replaced by the creator of
    /// each child; on the object itself it grants nothing.
    CreatorOwner,
    /// `OWNER RIGHTS` (S-1-3-4): the object's owner, which the check
    /// requires to be SYSTEM or the Administrators.
    OwnerRights,
    /// Any other account or group (Users, Everyone, a user).
    Other,
}

/// One entry of an access list, as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AceEntry {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: u32,
    pub principal: AcePrincipal,
}

/// What one entry means for "only SYSTEM and the Administrators can change
/// this".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceVerdict {
    /// The entry takes rights away, or grants nobody anything here.
    Ignored,
    /// It grants no write-class right to anyone but the trusted.
    Harmless,
    /// It lets another account change the object or what is created in it,
    /// or it is an allow entry this check cannot read: refused.
    LetsAnotherWrite,
}

/// The decision on one entry. A deny entry is ignored. An allow entry of a
/// type other than `ACCESS_ALLOWED_ACE_TYPE` (object, callback: their SID
/// sits elsewhere) is refused. An allow entry without a write-class right is
/// harmless whoever it names. With one: harmless for SYSTEM and the
/// Administrators, and for `OWNER RIGHTS` on the object (the owner is
/// required to be trusted); ignored for `CREATOR OWNER`, and for `OWNER
/// RIGHTS` inherit-only (both grant a child's creator, who must be able to
/// create there by another entry); refused for anyone else, inherited or
/// inherit-only included (an inheritable grant makes what is created in the
/// directory writable by that account).
pub fn classify_ace(entry: &AceEntry) -> AceVerdict {
    if ACCESS_DENIED_ACE_TYPES.contains(&entry.ace_type) {
        return AceVerdict::Ignored;
    }
    if entry.ace_type != ACCESS_ALLOWED_ACE_TYPE {
        return AceVerdict::LetsAnotherWrite;
    }
    if entry.mask & WRITE_CLASS_RIGHTS == 0 {
        return AceVerdict::Harmless;
    }
    let inherit_only = entry.flags & INHERIT_ONLY_ACE != 0;
    match entry.principal {
        AcePrincipal::Trusted => AceVerdict::Harmless,
        AcePrincipal::CreatorOwner => AceVerdict::Ignored,
        AcePrincipal::OwnerRights if inherit_only => AceVerdict::Ignored,
        AcePrincipal::OwnerRights => AceVerdict::Harmless,
        AcePrincipal::Other => AceVerdict::LetsAnotherWrite,
    }
}

/// Whether an access list lets only SYSTEM and the Administrators change
/// the object. `None` (no access list: everyone has every right) answers
/// no.
pub fn dacl_admin_only(dacl: Option<&[AceEntry]>) -> bool {
    match dacl {
        None => false,
        Some(entries) => entries
            .iter()
            .all(|entry| classify_ace(entry) != AceVerdict::LetsAnotherWrite),
    }
}

/// Whether an access list gives an account other than SYSTEM and the
/// Administrators the right to read what the object holds. For a warning,
/// not a refusal: an entry that takes the right away again is not weighed.
/// `None` (no access list: everyone has every right) answers yes.
pub fn dacl_lets_others_read(dacl: Option<&[AceEntry]>) -> bool {
    dacl.is_none_or(|entries| {
        entries.iter().any(|entry| {
            entry.ace_type == ACCESS_ALLOWED_ACE_TYPE
                && entry.flags & INHERIT_ONLY_ACE == 0
                && entry.principal == AcePrincipal::Other
                && entry.mask & READ_CONTENT_RIGHTS != 0
        })
    })
}

/// Refuse unless `path` is a directory of the machine that only SYSTEM and
/// the Administrators can change (see the module docs), read from one
/// handle opened without following a link. Windows only: elsewhere it
/// refuses (`Unsupported`).
pub fn require_admin_only_dir(path: &Path) -> io::Result<()> {
    require_admin_only(path, true)
}

/// [`require_admin_only_dir`] for a file.
pub fn require_admin_only_file(path: &Path) -> io::Result<()> {
    require_admin_only(path, false)
}

/// Open a file of the machine to read it, refused as
/// [`require_admin_only_file`] refuses it. The check is made on the handle
/// that is returned: what is read from it is the file that was checked,
/// whatever is put at its path afterwards. Windows only: elsewhere it
/// refuses (`Unsupported`).
pub fn open_admin_only_file(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(target_os = "windows")]
    {
        let (file, inspected) = win::open_to_read(path)?;
        require_unchanged_by_others(&inspected, path, false)?;
        Ok(file)
    }
    #[cfg(not(target_os = "windows"))]
    Err(windows_only(path))
}

/// Whether an account other than SYSTEM and the Administrators can read the
/// open file ([`dacl_lets_others_read`]). `path` is for the messages. Windows
/// only: elsewhere it refuses (`Unsupported`).
pub fn others_can_read(file: &std::fs::File, path: &Path) -> io::Result<bool> {
    #[cfg(target_os = "windows")]
    {
        Ok(win::inspect_file(file, path)?.others_can_read)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = file;
        Err(windows_only(path))
    }
}

/// Refuse unless every folder on the way from `base` (not looked at itself)
/// down to `dir` is a folder of its own that SYSTEM or the Administrators
/// own: none is a link, and none belongs to an account that could put
/// another in its place. The first one refused is named. Who may create in
/// them is not looked at: Windows lets every account do so in a folder made
/// in `ProgramData` without an access list of its own. Windows only:
/// elsewhere it refuses (`Unsupported`).
pub fn require_machine_folders(base: &Path, dir: &Path) -> io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        let below = dir.strip_prefix(base).map_err(|_| {
            io::Error::other(format!("{} is not below {}", dir.display(), base.display()))
        })?;
        let mut folder = base.to_path_buf();
        for component in below.components() {
            folder.push(component);
            win::inspect(&folder)?.require_owned(&folder, true)?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = base;
        Err(windows_only(dir))
    }
}

/// The commands an administrator runs, in a prompt opened as an
/// administrator, once they have looked at what `path` holds, to make it
/// pass the check: the Administrators own it, what was granted on it goes,
/// and only they and SYSTEM have access.
pub fn repair_commands(path: &Path, directory: bool) -> String {
    let path = path.display();
    let rights = if directory { "(OI)(CI)F" } else { "F" };
    format!(
        "icacls \"{path}\" /setowner *S-1-5-32-544, then icacls \"{path}\" /reset, then icacls \"{path}\" /inheritance:r /grant:r *S-1-5-18:{rights} *S-1-5-32-544:{rights}"
    )
}

#[cfg(target_os = "windows")]
fn require_admin_only(path: &Path, directory: bool) -> io::Result<()> {
    require_unchanged_by_others(&win::inspect(path)?, path, directory)
}

#[cfg(target_os = "windows")]
fn require_unchanged_by_others(
    inspected: &win::Inspected,
    path: &Path,
    directory: bool,
) -> io::Result<()> {
    inspected.require_owned(path, directory)?;
    if !inspected.dacl_admin_only {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} lets another account than SYSTEM or the Administrators change it",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn require_admin_only(path: &Path, _directory: bool) -> io::Result<()> {
    Err(windows_only(path))
}

#[cfg(not(target_os = "windows"))]
fn windows_only(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{}: the machine-scope check reads Windows access lists only",
            path.display()
        ),
    )
}

// For `whole_file`, which every build has.
#[cfg(target_os = "windows")]
pub(crate) use win::wide;

// For `model_copies`.
#[cfg(all(target_os = "windows", feature = "monitoring"))]
pub(crate) use win::{hand_to_the_administrators, inspect, Sid};

#[cfg(target_os = "windows")]
mod win {
    use super::{dacl_admin_only, dacl_lets_others_read, AceEntry, AcePrincipal};
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use windows::core::{BOOL, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetAce, GetKernelObjectSecurity, GetSecurityDescriptorDacl,
        GetSecurityDescriptorOwner, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid,
        WinCreatorOwnerSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_MAX_SID_SIZE, WELL_KNOWN_SID_TYPE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        READ_CONTROL,
    };
    #[cfg(feature = "monitoring")]
    use windows::Win32::{
        Security::{
            GetLengthSid, InitializeSecurityDescriptor, SetKernelObjectSecurity,
            SetSecurityDescriptorOwner, SECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::WRITE_OWNER,
        System::SystemServices::SECURITY_DESCRIPTOR_REVISION,
    };

    fn failed(what: &str, e: impl std::fmt::Display) -> io::Error {
        io::Error::other(format!("{what}: {e}"))
    }

    /// `path` as a NUL-terminated wide string.
    pub(crate) fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// A well-known SID in a buffer of its own (DWORD aligned).
    pub(crate) struct Sid(Vec<u32>);

    impl Sid {
        pub(crate) fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
            let mut buffer = vec![0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
            let mut size = SECURITY_MAX_SID_SIZE;
            // SAFETY: the buffer holds SECURITY_MAX_SID_SIZE bytes.
            unsafe {
                CreateWellKnownSid(
                    kind,
                    None,
                    Some(PSID(buffer.as_mut_ptr() as *mut c_void)),
                    &mut size,
                )
            }
            .map_err(|e| failed("well-known SID", e))?;
            Ok(Self(buffer))
        }

        pub(crate) fn system() -> io::Result<Self> {
            Self::well_known(WinLocalSystemSid)
        }

        pub(crate) fn administrators() -> io::Result<Self> {
            Self::well_known(WinBuiltinAdministratorsSid)
        }

        pub(crate) fn psid(&self) -> PSID {
            PSID(self.0.as_ptr() as *mut c_void)
        }

        fn is(&self, sid: PSID) -> bool {
            // SAFETY: two valid SIDs.
            unsafe { EqualSid(sid, self.psid()) }.is_ok()
        }
    }

    /// What one handle on a path says of it.
    pub(crate) struct Inspected {
        pub(crate) is_dir: bool,
        pub(crate) is_reparse: bool,
        pub(crate) owner_trusted: bool,
        pub(crate) dacl_admin_only: bool,
        /// The SID of the owner; empty when there is none.
        #[cfg(feature = "monitoring")]
        owner: Vec<u8>,
        pub(crate) others_can_read: bool,
    }

    impl Inspected {
        /// Refuse a reparse point, the other type, or an owner other than
        /// SYSTEM or the Administrators.
        pub(crate) fn require_owned(&self, path: &Path, directory: bool) -> io::Result<()> {
            if self.is_reparse || self.is_dir != directory {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} is not a {} of its own",
                        path.display(),
                        if directory { "directory" } else { "file" }
                    ),
                ));
            }
            if !self.owner_trusted {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} is owned by another account than SYSTEM or the Administrators",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
    }

    /// A handle closed when dropped.
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle this module opened, closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// Whether `e` says the path does not exist.
    fn not_found(e: &windows::core::Error) -> bool {
        let code = e.code().0 as u32;
        // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND).
        code == 0x8007_0002 || code == 0x8007_0003
    }

    /// The type, the owner and the access list of `path`, from one handle
    /// opened as the path itself (a reparse point is opened, not followed;
    /// a directory needs the backup-semantics flag). `NotFound` when it does
    /// not exist.
    pub(crate) fn inspect(path: &Path) -> io::Result<Inspected> {
        read(&open(path, 0)?, path)
    }

    /// Makes the directory at `path`, owned by the account of one
    /// administrator, the Administrators' own: Windows may give what an
    /// administrator makes to that one account. Refused for a directory of
    /// anyone else, and for a link: the owner is read and changed through one
    /// handle on the path itself.
    #[cfg(feature = "monitoring")]
    pub(crate) fn hand_to_the_administrators(path: &Path) -> io::Result<()> {
        let handle = open(path, WRITE_OWNER.0)?;
        let found = read(&handle, path)?;
        let of_an_administrator = !found.owner.is_empty()
            && crate::agent_visibility::windows_account::is_an_administrator(&found.owner)
                == Some(true);
        if found.is_reparse || !found.is_dir || !of_an_administrator {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not an administrator's directory", path.display()),
            ));
        }
        let administrators = Sid::administrators()?;
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let psd = PSECURITY_DESCRIPTOR(&mut descriptor as *mut SECURITY_DESCRIPTOR as *mut c_void);
        // SAFETY: a descriptor and a SID that outlive the calls, and an open
        // handle.
        unsafe {
            InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION)
                .and_then(|()| SetSecurityDescriptorOwner(psd, Some(administrators.psid()), false))
                .and_then(|()| SetKernelObjectSecurity(handle.0, OWNER_SECURITY_INFORMATION, psd))
        }
        .map_err(|e| failed(&format!("owner of {}", path.display()), e))
    }

    /// A handle on `path` itself that may read what it is, with `more`
    /// rights.
    fn open(path: &Path, more: u32) -> io::Result<Handle> {
        let path_w = wide(path);
        // SAFETY: a NUL-terminated path; the handle is closed by `Handle`.
        match unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0 | more,
                FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0,
                ),
                None,
            )
        } {
            Ok(handle) => Ok(Handle(handle)),
            Err(e) if not_found(&e) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} does not exist", path.display()),
            )),
            Err(e) => Err(failed(&format!("open {}", path.display()), e)),
        }
    }

    fn read(handle: &Handle, path: &Path) -> io::Result<Inspected> {
        inspect_open(handle.0, path)
    }

    /// `path` opened to read it, itself and not what a link at its place
    /// names, with what that same handle says of it.
    pub(super) fn open_to_read(path: &Path) -> io::Result<(std::fs::File, Inspected)> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)?;
        let inspected = inspect_file(&file, path)?;
        Ok((file, inspected))
    }

    /// What an open file says of itself.
    pub(super) fn inspect_file(file: &std::fs::File, path: &Path) -> io::Result<Inspected> {
        inspect_open(HANDLE(file.as_raw_handle()), path)
    }

    /// What an open handle on `path` says of it. The handle needs
    /// `READ_CONTROL` and stays open.
    fn inspect_open(handle: HANDLE, path: &Path) -> io::Result<Inspected> {
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: an open handle and a structure of the right size.
        unsafe { GetFileInformationByHandle(handle, &mut information) }
            .map_err(|e| failed(&format!("attributes of {}", path.display()), e))?;
        let attributes = information.dwFileAttributes;

        let wanted = OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0;
        let mut needed = 0u32;
        // SAFETY: a sizing call (no buffer).
        let _ = unsafe { GetKernelObjectSecurity(handle, wanted, None, 0, &mut needed) };
        if needed == 0 {
            return Err(failed(
                &format!("security of {}", path.display()),
                io::Error::last_os_error(),
            ));
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let psd = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr() as *mut c_void);
        // SAFETY: the buffer holds `needed` bytes.
        unsafe { GetKernelObjectSecurity(handle, wanted, Some(psd), needed, &mut needed) }
            .map_err(|e| failed(&format!("security of {}", path.display()), e))?;

        let system = Sid::system()?;
        let administrators = Sid::administrators()?;
        let creator_owner = Sid::well_known(WinCreatorOwnerSid)?;
        let owner_rights = Sid::well_known(WinCreatorOwnerRightsSid)?;

        let mut owner = PSID::default();
        let mut owner_defaulted = BOOL::default();
        // SAFETY: `psd` is the descriptor just read; `owner` points into it.
        unsafe { GetSecurityDescriptorOwner(psd, &mut owner, &mut owner_defaulted) }
            .map_err(|e| failed("owner", e))?;
        let owner_trusted = !owner.0.is_null() && (system.is(owner) || administrators.is(owner));
        #[cfg(feature = "monitoring")]
        let owner = if owner.0.is_null() {
            Vec::new()
        } else {
            // SAFETY: a valid SID inside `buffer`, of the length it says.
            unsafe {
                std::slice::from_raw_parts(owner.0 as *const u8, GetLengthSid(owner) as usize)
            }
            .to_vec()
        };

        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut pacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: `psd` is the descriptor just read; `pacl` points into it.
        unsafe { GetSecurityDescriptorDacl(psd, &mut present, &mut pacl, &mut defaulted) }
            .map_err(|e| failed("access list", e))?;
        let entries = if !present.as_bool() || pacl.is_null() {
            None
        } else {
            // SAFETY: a valid access list inside `buffer`.
            let count = unsafe { (*pacl).AceCount };
            let mut entries = Vec::with_capacity(usize::from(count));
            for index in 0..u32::from(count) {
                let mut ace: *mut c_void = std::ptr::null_mut();
                // SAFETY: `index` is below the list's entry count.
                unsafe { GetAce(pacl, index, &mut ace) }.map_err(|e| failed("access entry", e))?;
                // SAFETY: every entry starts with its header.
                let header = unsafe { *(ace as *const ACE_HEADER) };
                let (mask, principal) = if header.AceType == super::ACCESS_ALLOWED_ACE_TYPE
                    || super::ACCESS_DENIED_ACE_TYPES[0] == header.AceType
                {
                    // An allow or deny entry: its mask, then its SID at
                    // `SidStart` (the same layout for both).
                    // SAFETY: the entry is of that layout.
                    let (mask, sid) = unsafe {
                        let entry = ace as *const ACCESS_ALLOWED_ACE;
                        (
                            (*entry).Mask,
                            PSID(std::ptr::addr_of!((*entry).SidStart) as *mut c_void),
                        )
                    };
                    let principal = if system.is(sid) || administrators.is(sid) {
                        AcePrincipal::Trusted
                    } else if creator_owner.is(sid) {
                        AcePrincipal::CreatorOwner
                    } else if owner_rights.is(sid) {
                        AcePrincipal::OwnerRights
                    } else {
                        AcePrincipal::Other
                    };
                    (mask, principal)
                } else {
                    // Another layout: decided by its type alone.
                    (0, AcePrincipal::Other)
                };
                entries.push(AceEntry {
                    ace_type: header.AceType,
                    flags: header.AceFlags,
                    mask,
                    principal,
                });
            }
            Some(entries)
        };
        Ok(Inspected {
            is_dir: attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            is_reparse: attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
            owner_trusted,
            dacl_admin_only: dacl_admin_only(entries.as_deref()),
            #[cfg(feature = "monitoring")]
            owner,
            others_can_read: dacl_lets_others_read(entries.as_deref()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(flags: u8, mask: u32, principal: AcePrincipal) -> AceEntry {
        AceEntry {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags,
            mask,
            principal,
        }
    }

    #[test]
    fn who_can_read_a_file_is_told_from_its_access_list() {
        use AcePrincipal::*;
        let full = 0x1F_01FF;
        let owners = [allow(0, full, Trusted), allow(0, full, Trusted)];
        assert!(!dacl_lets_others_read(Some(&owners)));
        assert!(!dacl_lets_others_read(Some(&[])), "nobody");
        assert!(dacl_lets_others_read(None), "everyone");
        let with = |entry: AceEntry| dacl_lets_others_read(Some(&[owners[0], entry]));
        assert!(
            with(allow(INHERITED_ACE, 0x12_00A9, Other)),
            "Users (I)(RX)"
        );
        assert!(with(allow(0, 0x1, Other)), "read data alone");
        assert!(with(allow(0, 0x8000_0000, Other)), "generic read");
        assert!(with(allow(0, full, Other)));
        assert!(!with(allow(0, 0x12_0080, Other)), "attributes alone");
        assert!(!with(allow(INHERIT_ONLY_ACE, 0x12_00A9, Other)));
        assert!(!with(allow(INHERIT_ONLY_ACE, full, CreatorOwner)));
        assert!(!with(allow(0, full, OwnerRights)));
        assert!(!with(AceEntry {
            ace_type: ACCESS_DENIED_ACE_TYPES[0],
            ..allow(0, full, Other)
        }));
    }

    /// The entries the machine directory meets, each decided as stated.
    #[test]
    fn each_access_entry_is_decided_as_stated() {
        use AcePrincipal::*;
        use AceVerdict::*;
        let full = 0x1F_01FF;
        let cases = [
            // ProgramData's own grant to Users, inherited by what is created
            // in it: write data, append data, write extended attributes and
            // attributes on directories.
            (
                allow(INHERITED_ACE | CONTAINER_INHERIT_ACE, 0x116, Other),
                LetsAnotherWrite,
                "Users (I)(CI)(WD,AD,WEA,WA)",
            ),
            (
                allow(CONTAINER_INHERIT_ACE, 0x116, Other),
                LetsAnotherWrite,
                "Users (CI)(WD,AD,WEA,WA)",
            ),
            // Each write-class right alone, for another account.
            (allow(0, 0x2, Other), LetsAnotherWrite, "Users (WD) alone"),
            (allow(0, 0x4, Other), LetsAnotherWrite, "Users (AD) alone"),
            (allow(0, 0x10, Other), LetsAnotherWrite, "Users (WEA) alone"),
            (allow(0, 0x40, Other), LetsAnotherWrite, "Users (DC) alone"),
            (allow(0, 0x100, Other), LetsAnotherWrite, "Users (WA) alone"),
            (allow(0, 0x1_0000, Other), LetsAnotherWrite, "DELETE alone"),
            (
                allow(0, 0x4_0000, Other),
                LetsAnotherWrite,
                "WRITE_DAC alone",
            ),
            (
                allow(0, 0x8_0000, Other),
                LetsAnotherWrite,
                "WRITE_OWNER alone",
            ),
            (
                allow(0, 0x4000_0000, Other),
                LetsAnotherWrite,
                "GENERIC_WRITE",
            ),
            (
                allow(0, 0x1000_0000, Other),
                LetsAnotherWrite,
                "GENERIC_ALL",
            ),
            // Inheritable to children only: what is created there would be
            // writable by that account.
            (
                allow(
                    INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    0x2,
                    Other,
                ),
                LetsAnotherWrite,
                "Users (OI)(CI)(IO)(W)",
            ),
            // Read and execute: harmless.
            (
                allow(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, 0x1200A9, Other),
                Harmless,
                "Users (OI)(CI)(RX)",
            ),
            (
                allow(0, 0x8000_0000 | 0x2000_0000, Other),
                Harmless,
                "GENERIC_READ | GENERIC_EXECUTE",
            ),
            // The trusted, full control.
            (
                allow(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, full, Trusted),
                Harmless,
                "SYSTEM / Administrators (F)",
            ),
            (
                allow(INHERITED_ACE, 0x1000_0000, Trusted),
                Harmless,
                "Administrators (I)(GA)",
            ),
            // CREATOR OWNER: a placeholder for each child's creator.
            (
                allow(
                    INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    full,
                    CreatorOwner,
                ),
                Ignored,
                "CREATOR OWNER (OI)(CI)(IO)(F)",
            ),
            (
                allow(0, full, CreatorOwner),
                Ignored,
                "CREATOR OWNER (F) on the object",
            ),
            // OWNER RIGHTS: the trusted owner on the object; a child's owner
            // when inherit-only.
            (allow(0, full, OwnerRights), Harmless, "OWNER RIGHTS (F)"),
            (
                allow(INHERIT_ONLY_ACE | CONTAINER_INHERIT_ACE, full, OwnerRights),
                Ignored,
                "OWNER RIGHTS (CI)(IO)(F)",
            ),
            // Deny entries take rights away.
            (
                AceEntry {
                    ace_type: 1,
                    flags: 0,
                    mask: full,
                    principal: Other,
                },
                Ignored,
                "a deny entry",
            ),
            (
                AceEntry {
                    ace_type: 6,
                    flags: 0,
                    mask: full,
                    principal: Other,
                },
                Ignored,
                "a deny object entry",
            ),
            // An allow entry of another layout cannot be read: refused,
            // whatever it names.
            (
                AceEntry {
                    ace_type: 5,
                    flags: 0,
                    mask: 0x1,
                    principal: Trusted,
                },
                LetsAnotherWrite,
                "an allow object entry",
            ),
            (
                AceEntry {
                    ace_type: 9,
                    flags: 0,
                    mask: 0x1,
                    principal: Other,
                },
                LetsAnotherWrite,
                "an allow callback entry",
            ),
        ];
        for (entry, expected, what) in cases {
            assert_eq!(classify_ace(&entry), expected, "{what}: {entry:?}");
        }
    }

    /// A whole access list: the protected list the copies' directories are
    /// given passes; ProgramData's inherited one, no list at all, and a list
    /// with one write grant to another account do not.
    #[test]
    fn an_access_list_is_admin_only_when_no_entry_lets_another_write() {
        use AcePrincipal::*;
        let full = 0x1F_01FF;
        let protected = [
            allow(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, full, Trusted),
            allow(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, full, Trusted),
        ];
        assert!(dacl_admin_only(Some(&protected)));
        let program_data_child = [
            allow(INHERITED_ACE, full, Trusted),
            allow(
                INHERITED_ACE | INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                full,
                CreatorOwner,
            ),
            allow(
                INHERITED_ACE | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                0x1200A9,
                Other,
            ),
            allow(INHERITED_ACE | CONTAINER_INHERIT_ACE, 0x116, Other),
        ];
        assert!(!dacl_admin_only(Some(&program_data_child)));
        assert!(!dacl_admin_only(None), "no access list: everyone");
        assert!(dacl_admin_only(Some(&[])), "an empty list: nobody");
        let with_a_deny = [
            allow(0, full, Trusted),
            AceEntry {
                ace_type: 1,
                flags: 0,
                mask: full,
                principal: Other,
            },
        ];
        assert!(dacl_admin_only(Some(&with_a_deny)));
    }

    /// Off Windows there is no access list to read: the check refuses, so a
    /// caller needing machine scope keeps nothing.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn off_windows_the_check_refuses() {
        let dir = std::env::temp_dir();
        let error = require_admin_only_dir(&dir).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            require_admin_only_file(&dir.join("x")).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            open_admin_only_file(&dir.join("x")).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            require_machine_folders(&dir, &dir.join("x"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn the_repair_names_the_owner_and_the_rights_of_a_file_and_of_a_folder() {
        let file = repair_commands(Path::new("conf"), false);
        assert_eq!(
            file,
            "icacls \"conf\" /setowner *S-1-5-32-544, then icacls \"conf\" /reset, then icacls \"conf\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F"
        );
        let folder = repair_commands(Path::new("kept"), true);
        assert!(folder.ends_with("*S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F"));
    }
}
