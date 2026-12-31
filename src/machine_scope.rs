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
//! [`require_admin_only_dir`] and [`require_admin_only_file`] refuse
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

#[cfg(target_os = "windows")]
fn require_admin_only(path: &Path, directory: bool) -> io::Result<()> {
    let inspected = win::inspect(path)?;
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
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{}: the machine-scope check reads Windows access lists only",
            path.display()
        ),
    ))
}

// For `model_copies`.
#[cfg(all(target_os = "windows", feature = "monitoring"))]
pub(crate) use win::{inspect, wide, Sid};

#[cfg(target_os = "windows")]
mod win {
    use super::{dacl_admin_only, AceEntry, AcePrincipal};
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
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
        let path_w = wide(path);
        // SAFETY: a NUL-terminated path; the handle is closed by `Handle`.
        let handle = match unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0,
                ),
                None,
            )
        } {
            Ok(handle) => Handle(handle),
            Err(e) if not_found(&e) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} does not exist", path.display()),
                ))
            }
            Err(e) => return Err(failed(&format!("open {}", path.display()), e)),
        };
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: an open handle and a structure of the right size.
        unsafe { GetFileInformationByHandle(handle.0, &mut information) }
            .map_err(|e| failed(&format!("attributes of {}", path.display()), e))?;
        let attributes = information.dwFileAttributes;

        let wanted = OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0;
        let mut needed = 0u32;
        // SAFETY: a sizing call (no buffer).
        let _ = unsafe { GetKernelObjectSecurity(handle.0, wanted, None, 0, &mut needed) };
        if needed == 0 {
            return Err(failed(
                &format!("security of {}", path.display()),
                io::Error::last_os_error(),
            ));
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let psd = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr() as *mut c_void);
        // SAFETY: the buffer holds `needed` bytes.
        unsafe { GetKernelObjectSecurity(handle.0, wanted, Some(psd), needed, &mut needed) }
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
        drop(handle);
        Ok(Inspected {
            is_dir: attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            is_reparse: attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
            owner_trusted,
            dacl_admin_only: dacl_admin_only(entries.as_deref()),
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
    }
}
