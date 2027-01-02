//! Where a process keeps its last verified download of each model, and how
//! its start uses them (`threatmodels_rs::verified_copy`).
//!
//! The process that keeps its models current (the app's or the posture
//! daemon's core, the helper) calls [`start`] once, before its first
//! refresh: the store is installed, so every model initialized from then on
//! starts from its kept copy when that copy passes its checks (and every
//! verified download is kept); the models this module knows that were
//! initialized before take theirs now; the params put in force; and, when
//! asked, the params switches held until the published params are known
//! (`switch_hold`). A process that does not call it (a CLI one-shot, a test,
//! a replay) starts from the embedded data, as before.
//!
//! The directory belongs to the process's own account: `<home>/.edamame/
//! models/<owner>/<branch>` on Unix, with `$HOME` for a process that is not
//! root and root's own home from the user database for root, never an
//! inherited `$HOME` (`sudo` keeps the calling user's on macOS), made
//! owner-only and refused when it is a link or another account's. On
//! Windows a process that is not elevated keeps them in its account's local
//! application data; an elevated one (an administrator's elevated process,
//! SYSTEM: the helper, the posture service) in the machine's ProgramData
//! (the known folder, never the environment) `EDAMAME\models\<owner>\<branch>`,
//! never in a directory its unelevated self could write: each directory on
//! the way is refused when it is a reparse point (a link, a junction) or
//! owned by another account than SYSTEM or the Administrators, `EDAMAME` and
//! `models` when they let another account write, delete or change their
//! access, and the directories of the copies carry an access list of SYSTEM
//! and the Administrators alone, nothing inherited, owned by the
//! Administrators (`windows_machine_dir`). A process whose elevation cannot
//! be read keeps no copies. What is in it is checked again at every start
//! whoever wrote it.

use crate::switch_hold::{Known, SwitchModel, HOLD, HOLD_BOUND};
use std::path::{Path, PathBuf};
use threatmodels_rs::{
    CloudModel, CloudSignature, CopyLoad, ModelAuthenticator, VerifiedCopyStore,
};
use tracing::{info, warn};

/// Which process's copies: the core's and the helper's never share a
/// directory (a root posture daemon and the helper share root's home), so
/// two builds never remove each other's copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopiesOwner {
    Core,
    Helper,
}

impl CopiesOwner {
    fn dir_name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Helper => "helper",
        }
    }
}

/// A branch as a directory name: anything outside `[A-Za-z0-9._-]` is `_`.
fn branch_dir(branch: &str) -> String {
    let safe: String = branch
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() || safe.chars().all(|c| c == '.') {
        "_".to_string()
    } else {
        safe
    }
}

/// The home whose `.edamame` keeps a Unix process's copies: `env_home` for a
/// process that is not root, root's own home (`root_home`, from the user
/// database, else `root_fallback`) for root whatever `$HOME` says.
pub fn copies_home(
    euid: u32,
    env_home: Option<&str>,
    root_home: Option<&Path>,
    root_fallback: &Path,
) -> Option<PathBuf> {
    if euid == 0 {
        return Some(root_home.unwrap_or(root_fallback).to_path_buf());
    }
    env_home
        .map(str::trim)
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// The directory of `owner`'s copies of the models downloaded from `branch`,
/// in this process's account. `None` where no account directory is known
/// (Android: the core gives its storage directory to [`start_in`]).
pub fn copies_dir(owner: CopiesOwner, branch: &str) -> Option<PathBuf> {
    models_base().map(|base| copies_dir_under(&base, owner, branch))
}

/// The models directory of this process's account, in its EDAMAME folder.
fn models_base() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = {
        let elevation = crate::admin::windows_elevation();
        if elevation.is_none() {
            warn!("This process's elevation cannot be read: it keeps no verified model downloads");
        }
        windows_copies_base(
            elevation,
            dirs::data_local_dir(),
            if elevation == Some(true) {
                windows_program_data()
            } else {
                None
            },
        )
    };
    #[cfg(all(unix, not(target_os = "android")))]
    let base = {
        let euid = crate::secret_store::effective_uid();
        let root_home = if euid == 0 {
            crate::secret_store::account_home_dir(0)
        } else {
            None
        };
        let fallback = if cfg!(target_os = "macos") {
            "/var/root"
        } else {
            "/root"
        };
        copies_home(
            euid,
            std::env::var("HOME").ok().as_deref(),
            root_home.as_deref(),
            Path::new(fallback),
        )
        .map(|home| home.join(".edamame").join("models"))
    };
    #[cfg(not(any(target_os = "windows", all(unix, not(target_os = "android")))))]
    let base: Option<PathBuf> = None;
    base
}

/// The directory `name` in the EDAMAME folder of this process's account,
/// beside the models directory, for a file every process of this product
/// that runs as the account shares (the helper and a root posture: root's
/// own `.edamame`; on Windows the machine's `ProgramData\EDAMAME`). `None`
/// where no account directory is known. Nothing is created:
/// [`prepare_shared_private_dir`] does.
pub fn shared_private_dir(name: &str) -> Option<PathBuf> {
    models_base()?.parent().map(|folder| folder.join(name))
}

/// Make `dir` ([`shared_private_dir`]) private to the account, as the
/// directories of the copies are ([`prepare_copies_dir`]): another account
/// (on Windows, anyone but SYSTEM and the Administrators for an elevated
/// process) neither reads nor writes it.
pub fn prepare_shared_private_dir(dir: &Path) -> std::io::Result<()> {
    prepare_copies_dir(dir)
}

/// The directory of `owner`'s copies for `branch` below `base` (a models
/// directory of the process's account).
pub fn copies_dir_under(base: &Path, owner: CopiesOwner, branch: &str) -> PathBuf {
    base.join(owner.dir_name()).join(branch_dir(branch))
}

/// Where a Windows process keeps its copies: an elevated one (SYSTEM
/// included) under the machine's `ProgramData`, never under a directory its
/// unelevated self could write; another under its own local application
/// data. `None` (no copy kept, as a one-shot) when its elevation is unknown
/// (`elevation` `None`: the token could not be read) or the directory it
/// would use is: never the account's directory for want of the machine's.
pub fn windows_copies_base(
    elevation: Option<bool>,
    local_app_data: Option<PathBuf>,
    program_data: Option<PathBuf>,
) -> Option<PathBuf> {
    match elevation? {
        true => program_data.map(|dir| dir.join("EDAMAME").join("models")),
        false => local_app_data.map(|dir| dir.join("EDAMAME").join("models")),
    }
}

/// The directories from `base` down to `dir`, `base` first; `None` when
/// `dir` is not below `base`.
pub fn directories_from(base: &Path, dir: &Path) -> Option<Vec<PathBuf>> {
    let below = dir.strip_prefix(base).ok()?;
    let mut path = base.to_path_buf();
    let mut directories = vec![path.clone()];
    for component in below.components() {
        path.push(component);
        directories.push(path.clone());
    }
    Some(directories)
}

/// The machine's ProgramData, from the known folder (`FOLDERID_ProgramData`,
/// the machine's registry), never from the environment: an elevated process
/// started from a user's session inherits an environment that user can set.
/// `None` when the shell does not answer.
#[cfg(target_os = "windows")]
pub fn windows_program_data() -> Option<PathBuf> {
    use windows::Win32::UI::Shell::FOLDERID_ProgramData;
    windows_known_folder(&FOLDERID_ProgramData, "The machine's ProgramData")
}

/// The folder the profiles of the machine's accounts are in
/// (`FOLDERID_UserProfiles`), read as [`windows_program_data`] is.
#[cfg(target_os = "windows")]
pub(crate) fn windows_user_profiles() -> Option<PathBuf> {
    use windows::Win32::UI::Shell::FOLDERID_UserProfiles;
    windows_known_folder(&FOLDERID_UserProfiles, "The machine's profiles folder")
}

#[cfg(target_os = "windows")]
fn windows_known_folder(id: &windows::core::GUID, what: &str) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    // SAFETY: a known folder id and the default flags; the returned buffer
    // is the caller's to free with CoTaskMemFree, once read.
    let path = match unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) } {
        Ok(path) => path,
        Err(e) => {
            warn!("{} is not known: {}", what, e);
            return None;
        }
    };
    // SAFETY: a NUL-terminated wide string the shell allocated.
    let read = unsafe { path.to_string() };
    // SAFETY: the shell's allocation, freed once.
    unsafe { CoTaskMemFree(Some(path.0 as *const std::ffi::c_void)) };
    match read {
        Ok(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => {
            warn!("{} is not a path", what);
            None
        }
    }
}

/// A directory of `owner`'s named `name`, beside its copies and made
/// private to its account as they are ([`prepare_copies_dir`]): another
/// account (on Windows, anyone but SYSTEM and the Administrators for an
/// elevated process) neither reads nor writes it.
pub fn prepared_private_dir(owner: CopiesOwner, name: &str) -> std::io::Result<PathBuf> {
    let dir = copies_dir(owner, name)
        .ok_or_else(|| std::io::Error::other("no directory of this account is known"))?;
    prepare_copies_dir(&dir)?;
    Ok(dir)
}

/// Make `dir` a directory the process may keep its copies in.
fn prepare_copies_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    match crate::admin::windows_elevation() {
        Some(true) => {
            let program_data = windows_program_data()
                .ok_or_else(|| std::io::Error::other("the machine's ProgramData is not known"))?;
            return windows_machine_dir::ensure(&program_data, dir);
        }
        Some(false) => {}
        None => {
            return Err(std::io::Error::other(
                "this process's elevation cannot be read",
            ))
        }
    }
    crate::owner_only_fs::ensure_private_dir(dir)
}

/// The machine directory of an elevated Windows process's copies.
#[cfg(target_os = "windows")]
mod windows_machine_dir {
    use crate::machine_scope::{hand_to_the_administrators, inspect, wide, Sid};
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use windows::core::PCWSTR;
    use windows::Win32::Security::{
        AddAccessAllowedAceEx, InitializeAcl, InitializeSecurityDescriptor, SetFileSecurityW,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
        WinBuiltinUsersSid, ACE_FLAGS, ACL, ACL_REVISION, CONTAINER_INHERIT_ACE,
        DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, OBJECT_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    };
    use windows::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;

    /// The directories from `ProgramData` (index 0) and `EDAMAME` (1) are the
    /// machine's; from `models` (2) on they are the copies'.
    const FIRST_OWN_DIRECTORY: usize = 2;
    /// `EDAMAME`: whichever tool of the machine came first made it, and a
    /// directory made without an access list of its own has the one
    /// `ProgramData` hands down.
    const SHARED_DIRECTORY: usize = 1;
    /// `EDAMAME` (1) and `models` (2): what holds the copies' directories,
    /// whose access list must let no other account write in them, delete
    /// from them or change their access (`machine_scope::dacl_admin_only`).
    const ACCESS_CHECKED: std::ops::RangeInclusive<usize> = 1..=2;

    fn failed(what: &str, e: impl std::fmt::Display) -> io::Error {
        io::Error::other(format!("{what}: {e}"))
    }

    /// The access list of the copies' directories: SYSTEM and the
    /// Administrators, full control, inherited by what is created in them,
    /// nothing inherited from above (protected). With `users_read`, every
    /// account of the machine reads there too, and still writes nothing.
    struct ProtectedDescriptor {
        _acl: Vec<u64>,
        descriptor: Box<SECURITY_DESCRIPTOR>,
        _sids: Vec<Sid>,
    }

    impl ProtectedDescriptor {
        fn new(users_read: bool) -> io::Result<Self> {
            let administrators = Sid::administrators()?;
            let mut grants = vec![
                (Sid::system()?, FILE_ALL_ACCESS.0),
                (Sid::administrators()?, FILE_ALL_ACCESS.0),
            ];
            if users_read {
                grants.push((
                    Sid::well_known(WinBuiltinUsersSid)?,
                    FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0,
                ));
            }
            let mut acl = vec![0u64; 128];
            let pacl = acl.as_mut_ptr() as *mut ACL;
            let mut descriptor = Box::new(SECURITY_DESCRIPTOR::default());
            let psd =
                PSECURITY_DESCRIPTOR(&mut *descriptor as *mut SECURITY_DESCRIPTOR as *mut c_void);
            // SAFETY: the access list buffer is 1024 bytes, 8-aligned; the
            // SIDs and the buffers outlive the descriptor (held together).
            unsafe {
                InitializeAcl(pacl, (acl.len() * 8) as u32, ACL_REVISION)
                    .map_err(|e| failed("access list", e))?;
                for (sid, rights) in &grants {
                    AddAccessAllowedAceEx(
                        pacl,
                        ACL_REVISION,
                        ACE_FLAGS(OBJECT_INHERIT_ACE.0 | CONTAINER_INHERIT_ACE.0),
                        *rights,
                        sid.psid(),
                    )
                    .map_err(|e| failed("access entry", e))?;
                }
                InitializeSecurityDescriptor(psd, SECURITY_DESCRIPTOR_REVISION)
                    .map_err(|e| failed("security descriptor", e))?;
                SetSecurityDescriptorDacl(psd, true, Some(pacl as *const ACL), false)
                    .map_err(|e| failed("security descriptor access list", e))?;
                SetSecurityDescriptorControl(psd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
                    .map_err(|e| failed("protected access list", e))?;
                // Owned by the Administrators, not by the token's default
                // owner (with the "object creator" policy, the user whose
                // elevated process created it).
                SetSecurityDescriptorOwner(psd, Some(administrators.psid()), false)
                    .map_err(|e| failed("owner", e))?;
            }
            let mut sids: Vec<Sid> = grants.into_iter().map(|(sid, _)| sid).collect();
            sids.push(administrators);
            Ok(Self {
                _acl: acl,
                descriptor,
                _sids: sids,
            })
        }

        fn psd(&self) -> PSECURITY_DESCRIPTOR {
            PSECURITY_DESCRIPTOR(&*self.descriptor as *const SECURITY_DESCRIPTOR as *mut c_void)
        }

        /// Gives `path` this access list and nothing from above. What is in
        /// the directory keeps the list it has.
        fn set_on(&self, path: &Path) -> io::Result<()> {
            let path_w = wide(path);
            // SAFETY: valid path and descriptor.
            let set = unsafe {
                SetFileSecurityW(
                    PCWSTR(path_w.as_ptr()),
                    OBJECT_SECURITY_INFORMATION(
                        DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0,
                    ),
                    self.psd(),
                )
            };
            if !set.as_bool() {
                return Err(failed(
                    &format!("access list of {}", path.display()),
                    io::Error::last_os_error(),
                ));
            }
            Ok(())
        }
    }

    /// Takes a directory another account made at `path` out of the way,
    /// beside it and with what it holds. A link is moved itself, what it
    /// names is not. Only once the directory above lets no other account
    /// change it: none can come back at that place.
    fn set_aside(path: &Path) -> io::Result<()> {
        let mut aside = path.as_os_str().to_os_string();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_millis())
            .unwrap_or_default();
        aside.push(format!(".set-aside-{now}"));
        std::fs::rename(path, &aside)
            .map_err(|e| failed(&format!("set aside {}", path.display()), e))
    }

    /// Make `dir`, below `program_data`, the copies' machine directory. Each
    /// directory on the way is read from one handle that follows no link
    /// (`machine_scope::inspect`): its type, owner and access list answer
    /// for the path itself, never for a junction swapped in. It must be a
    /// directory of its own owned by SYSTEM or the Administrators, `EDAMAME`
    /// and `models` letting no other account change them; a missing one is
    /// created with the protected access list, owned by the Administrators,
    /// and read again. The copies' own directories get that list again at
    /// every start. Once `EDAMAME` is checked, nothing below it can be
    /// swapped by another account, so the work below by path stays there.
    ///
    /// An `EDAMAME` of SYSTEM or the Administrators that lets another account
    /// write (see [`SHARED_DIRECTORY`]) is not refused: that right is taken
    /// away, reading is left. What another account made in it at the place of
    /// the first directory of ours is then set aside. One that the account of
    /// one administrator owns is first made the Administrators' own; one of
    /// any other account is refused: a handle opened by that account before
    /// would still let it change the directory.
    pub(super) fn ensure(program_data: &Path, dir: &Path) -> io::Result<()> {
        let directories = super::directories_from(program_data, dir).ok_or_else(|| {
            io::Error::other(format!(
                "{} is not below {}",
                dir.display(),
                program_data.display()
            ))
        })?;
        let descriptor = ProtectedDescriptor::new(false)?;
        for (index, path) in directories.iter().enumerate() {
            let path_w = wide(path);
            if index == FIRST_OWN_DIRECTORY
                && inspect(path).is_ok_and(|found| found.require_owned(path, true).is_err())
            {
                set_aside(path)?;
            }
            let mut inspected = match inspect(path) {
                Ok(inspected) => inspected,
                Err(e) if e.kind() == io::ErrorKind::NotFound && index > 0 => {
                    let attributes = SECURITY_ATTRIBUTES {
                        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                        lpSecurityDescriptor: descriptor.psd().0,
                        bInheritHandle: false.into(),
                    };
                    // SAFETY: valid path and attributes for the call.
                    unsafe {
                        CreateDirectoryW(
                            PCWSTR(path_w.as_ptr()),
                            Some(&attributes as *const SECURITY_ATTRIBUTES),
                        )
                    }
                    .map_err(|e| failed(&format!("create {}", path.display()), e))?;
                    // The owner asked for is the Administrators; a token that
                    // may not name it fails the creation above, and anything
                    // else is refused below.
                    inspect(path)?
                }
                Err(e) => return Err(e),
            };
            if index == SHARED_DIRECTORY
                && !inspected.owner_trusted
                && hand_to_the_administrators(path).is_ok()
            {
                inspected = inspect(path)?;
            }
            inspected.require_owned(path, true)?;
            if index == SHARED_DIRECTORY && !inspected.dacl_admin_only {
                ProtectedDescriptor::new(true)?.set_on(path)?;
                inspected = inspect(path)?;
                inspected.require_owned(path, true)?;
            }
            if ACCESS_CHECKED.contains(&index) && !inspected.dacl_admin_only {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} lets another account than SYSTEM or the Administrators write in it or change its access",
                        path.display()
                    ),
                ));
            }
            if index >= FIRST_OWN_DIRECTORY {
                descriptor.set_on(path)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::path::PathBuf;

        fn icacls(path: &Path, words: &[&str]) {
            let run = std::process::Command::new("icacls")
                .arg(path)
                .args(words)
                .output()
                .expect("icacls runs");
            assert!(run.status.success(), "{words:?}: {run:?}");
        }

        /// A folder that hands down what `ProgramData` does: every account
        /// may create in what is made in it. `None` where the tests do not
        /// run as an administrator: these directories are never one's own.
        fn machine() -> Option<(tempfile::TempDir, PathBuf)> {
            if crate::admin::windows_elevation() != Some(true) {
                println!("SKIPPED: not run as an administrator");
                return None;
            }
            let folder = tempfile::tempdir().expect("a folder");
            let program_data = folder.path().join("ProgramData");
            std::fs::create_dir(&program_data).expect("ProgramData");
            icacls(&program_data, &["/setowner", "*S-1-5-32-544"]);
            icacls(
                &program_data,
                &[
                    "/grant",
                    "*S-1-5-32-545:(OI)(CI)(RX)",
                    "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)",
                ],
            );
            Some((folder, program_data))
        }

        #[test]
        fn a_shared_folder_another_tool_made_no_longer_lets_every_account_write() {
            let Some((_folder, program_data)) = machine() else {
                return;
            };
            let shared = program_data.join("EDAMAME");
            let other = shared.join("Posture");
            std::fs::create_dir_all(&other).expect("made without an access list of its own");
            std::fs::write(other.join("conf"), "kept").expect("a file of the other tool");
            icacls(&shared, &["/setowner", "*S-1-5-32-544"]);
            assert!(!inspect(&shared).expect("read").dacl_admin_only);

            let own = shared.join("agent-quarantine");
            ensure(&program_data, &own).expect("the folder is made its own");

            let read = inspect(&shared).expect("read again");
            assert!(read.dacl_admin_only && read.owner_trusted);
            let read = inspect(&own).expect("its own folder");
            assert!(read.dacl_admin_only && read.owner_trusted && read.is_dir);
            assert_eq!(
                std::fs::read_to_string(other.join("conf")).expect("still there"),
                "kept"
            );
            // Again, as at every start: nothing is refused and nothing moved.
            ensure(&program_data, &own).expect("once more");
            assert_eq!(std::fs::read_dir(&shared).expect("listed").count(), 2);
        }

        #[test]
        fn what_another_account_put_at_the_place_of_our_folder_is_set_aside() {
            let Some((_folder, program_data)) = machine() else {
                return;
            };
            let own = program_data.join("EDAMAME").join("agent-quarantine");
            std::fs::create_dir_all(&own).expect("the planted folder");
            std::fs::write(own.join("ledger.json"), "planted").expect("the planted file");
            icacls(
                &program_data.join("EDAMAME"),
                &["/setowner", "*S-1-5-32-544"],
            );
            icacls(&own, &["/setowner", "*S-1-5-32-545"]);

            ensure(&program_data, &own).expect("the folder is made its own");

            let read = inspect(&own).expect("its own folder");
            assert!(read.dacl_admin_only && read.owner_trusted);
            assert_eq!(std::fs::read_dir(&own).expect("listed").count(), 0);
            let beside: Vec<String> = std::fs::read_dir(program_data.join("EDAMAME"))
                .expect("listed")
                .map(|entry| {
                    let name = entry.expect("an entry").file_name();
                    name.to_string_lossy().into_owned()
                })
                .filter(|name| name.starts_with("agent-quarantine.set-aside-"))
                .collect();
            assert_eq!(beside.len(), 1, "kept beside: {beside:?}");
        }

        #[test]
        fn a_shared_folder_of_one_administrator_becomes_the_administrators() {
            let Some((_folder, program_data)) = machine() else {
                return;
            };
            let me = |name: &str| std::env::var(name).unwrap_or_default();
            if me("USERNAME").is_empty() || me("USERNAME").ends_with('$') {
                println!("SKIPPED: run by the system, not by an administrator's account");
                return;
            }
            let shared = program_data.join("EDAMAME");
            std::fs::create_dir(&shared).expect("the folder");
            std::fs::write(shared.join("conf"), "kept").expect("a file in it");
            let account = format!("{}\\{}", me("USERDOMAIN"), me("USERNAME"));
            icacls(&shared, &["/setowner", &account]);
            assert!(!inspect(&shared).expect("read").owner_trusted);

            let own = shared.join("agent-quarantine");
            ensure(&program_data, &own).expect("the folder is made its own");

            let read = inspect(&shared).expect("read again");
            assert!(read.dacl_admin_only && read.owner_trusted);
            assert!(inspect(&own).expect("its own folder").owner_trusted);
            let kept = std::fs::read_to_string(shared.join("conf"));
            assert_eq!(kept.expect("still there"), "kept");
        }

        #[test]
        fn a_shared_folder_of_another_account_is_refused() {
            let Some((_folder, program_data)) = machine() else {
                return;
            };
            let shared = program_data.join("EDAMAME");
            std::fs::create_dir(&shared).expect("the folder");
            icacls(&shared, &["/setowner", "*S-1-5-32-545"]);
            let own = shared.join("agent-quarantine");
            let refused = ensure(&program_data, &own).expect_err("not ours to use");
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
            assert!(!own.exists());
        }
    }
}

/// [`start_in`] with the directory of `owner`'s copies for `branch`.
pub async fn start(owner: CopiesOwner, branch: &str, hold_switches: bool) {
    start_in(copies_dir(owner, branch), branch, hold_switches).await;
}

/// The start: hold the params switches when `hold_switches` (the process
/// refreshes its models; first, so no reader sees them before the hold),
/// install the store in `dir` (`None`: no copy is kept or read this run),
/// take the kept copies of the models this module knows (read on a blocking
/// thread), and put the params in force. Once per process.
pub async fn start_in(dir: Option<PathBuf>, branch: &str, hold_switches: bool) {
    if hold_switches {
        HOLD.arm(HOLD_BOUND);
    }
    match dir {
        Some(dir) => match prepare_copies_dir(&dir) {
            Ok(()) => {
                if threatmodels_rs::verified_copy::install(VerifiedCopyStore::new(&dir, branch)) {
                    info!("Verified model downloads kept in {}", dir.display());
                }
            }
            Err(e) => warn!(
                "Verified model downloads not kept ({}): {}; every model starts from its embedded data",
                dir.display(),
                e
            ),
        },
        None => info!("No directory for verified model downloads: every model starts from its embedded data"),
    }
    initialize_known_models().await;
    adopt_known_models(Adoption::Installed).await;
}

/// Start the models this module knows on a blocking thread: a model's start
/// reads, verifies and parses its kept copy synchronously, wherever it is
/// first touched. One that started before the store was installed takes its
/// copy at its adoption, off the executor too (`threatmodels_rs`).
async fn initialize_known_models() {
    let started = tokio::task::spawn_blocking(|| {
        lazy_static::initialize(&crate::vuln_detector_params::CVE_PARAMS);
        lazy_static::initialize(&crate::agent_visibility_params::AGENT_VISIBILITY_PARAMS);
        lazy_static::initialize(&crate::threat_factory::THREATS);
        lazy_static::initialize(&flodbadd::sensitive_paths::SENSITIVE_PATHS);
        // The capture's first session would start this one otherwise, on an
        // executor thread. Its start puts the kept copy in force itself.
        let _ = flodbadd::whitelists::shared_infrastructure_owners();
    })
    .await;
    if let Err(e) = started {
        warn!("The models' start on a blocking thread failed: {}", e);
    }
}

/// [`start_in`] with a store and an authenticator of the test's own (a
/// test cannot sign with the production keys): installs `store` as the
/// process's, takes the kept copies checked by `authenticator`.
#[doc(hidden)]
pub async fn start_with_for_tests(
    store: VerifiedCopyStore,
    authenticator: &ModelAuthenticator,
    hold_switches: bool,
) {
    if hold_switches {
        HOLD.arm(HOLD_BOUND);
    }
    threatmodels_rs::verified_copy::install(store.clone());
    adopt_known_models(Adoption::With {
        store: &store,
        authenticator,
    })
    .await;
}

enum Adoption<'a> {
    /// The installed store, each model's own authenticator.
    Installed,
    With {
        store: &'a VerifiedCopyStore,
        authenticator: &'a ModelAuthenticator,
    },
}

async fn adopt<T, F>(model: &CloudModel<T>, parser: F, how: &Adoption<'_>) -> Option<CopyLoad>
where
    T: CloudSignature + Send + Sync + Clone + 'static,
    F: Fn(&str) -> anyhow::Result<T>,
{
    match how {
        Adoption::Installed => model.adopt_verified_copy(parser).await,
        Adoption::With {
            store,
            authenticator,
        } => Some(
            model
                .adopt_verified_copy_with(store, Some(authenticator), parser)
                .await,
        ),
    }
}

/// The models a start reads before its first refresh: the two params models
/// the switches come from (their snapshots put in force, and the hold told
/// when a kept copy made their published value known), the threat model and
/// the sensitive-path catalog (its snapshots put in force). A model this
/// list does not name takes its copy when it is first initialized, after
/// the store is installed.
async fn adopt_known_models(how: Adoption<'_>) {
    let cve = adopt(
        &crate::vuln_detector_params::CVE_PARAMS,
        crate::vuln_detector_params::parse_params,
        &how,
    )
    .await;
    crate::vuln_detector_params::refresh_params_snapshot().await;
    if matches!(cve, Some(CopyLoad::Loaded { .. })) {
        HOLD.note_known(SwitchModel::CveDetectionParams, Known::KeptCopy);
    }

    let visibility = adopt(
        &crate::agent_visibility_params::AGENT_VISIBILITY_PARAMS,
        crate::agent_visibility_params::parse_params,
        &how,
    )
    .await;
    crate::agent_visibility_params::refresh_params_snapshot().await;
    if matches!(visibility, Some(CopyLoad::Loaded { .. })) {
        HOLD.note_known(SwitchModel::AgentVisibilityParams, Known::KeptCopy);
    }

    adopt(
        &crate::threat_factory::THREATS,
        crate::threat_factory::parse_threat_model,
        &how,
    )
    .await;

    // The client parse, as the model's own downloads: an entry of a tolerant
    // list this build cannot read is skipped and recorded, not a refusal of
    // the kept copy (`threatmodels_rs::tolerant`).
    adopt(
        &flodbadd::sensitive_paths::SENSITIVE_PATHS,
        flodbadd::sensitive_paths::catalog_from_published_json,
        &how,
    )
    .await;
    flodbadd::sensitive_paths::refresh_catalog_snapshots().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Root keeps its copies in its own home whatever `$HOME` says; another
    /// account in `$HOME`; no home, no copies.
    #[test]
    fn a_root_process_keeps_its_copies_in_roots_own_home() {
        let fallback = Path::new("/var/root");
        assert_eq!(
            copies_home(
                0,
                Some("/Users/alice"),
                Some(Path::new("/var/root")),
                fallback
            ),
            Some(PathBuf::from("/var/root"))
        );
        assert_eq!(
            copies_home(0, Some("/Users/alice"), None, fallback),
            Some(PathBuf::from("/var/root"))
        );
        assert_eq!(
            copies_home(501, Some("/Users/alice"), None, fallback),
            Some(PathBuf::from("/Users/alice"))
        );
        assert_eq!(copies_home(501, Some("  "), None, fallback), None);
        assert_eq!(copies_home(501, None, None, fallback), None);
    }

    /// The way back from a switch-on: a build that embeds the switches on,
    /// and a later publication that turns them off, kept from an earlier
    /// run. The params the start puts in force are the publication's, from
    /// the first read; with the copy's value known, nothing is held.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn a_published_off_holds_from_the_first_read_after_a_restart_over_an_embedded_on() {
        use crate::switch_hold::SwitchHold;
        use std::sync::Arc;
        use threatmodels_rs::authenticity::{sha256_hex, ManifestScope};
        use threatmodels_rs::testing::{plant_copy, PlantedCopy, TestSigner};

        const FILE: &str = "cve-detection-params-db.json";
        let shipped: serde_json::Value =
            serde_json::from_str(&crate::cve_detection_params_db::CVE_DETECTION_PARAMS_DB).unwrap();
        let mut embedded_on = shipped.clone();
        embedded_on["transcript_write_trust_enabled"] = serde_json::Value::Bool(false);
        // Switched on by the platform lists alone, on every desktop platform:
        // the 2.3.3 booleans stay false, as they are published.
        embedded_on["transcript_write_trust_platforms"] =
            serde_json::json!(["macos", "linux", "windows"]);
        embedded_on["session_binding_tool_call_enabled"] = serde_json::Value::Bool(false);
        embedded_on["session_binding_tool_call_platforms"] =
            serde_json::json!(["macos", "linux", "windows"]);
        embedded_on["destination_history"]["established_enabled"] = serde_json::Value::Bool(true);
        embedded_on["credential_destinations"]["mode"] = serde_json::json!("on");
        let embedded_on = embedded_on.to_string();
        let mut published_off = shipped;
        published_off["date"] = serde_json::Value::String("December 31st 2099".into());
        let published_off = published_off.to_string();

        let dir =
            std::env::temp_dir().join(format!("foundation-rollback-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = VerifiedCopyStore::new(&dir, "main");
        let signer = TestSigner::from_seed(1);
        plant_copy(
            &store,
            PlantedCopy {
                file_name: FILE,
                signature: &sha256_hex(published_off.as_bytes()),
                embedded: &embedded_on,
                model: &published_off,
                evidence: signer.signed_manifest(
                    ManifestScope::Data,
                    "main",
                    10,
                    &[(FILE, published_off.as_bytes())],
                ),
            },
        );

        let restarted = CloudModel::initialize(
            FILE.to_string(),
            &embedded_on,
            crate::vuln_detector_params::parse_params,
        )
        .unwrap()
        .with_authenticator(Some(Arc::new(signer.authenticator(0, 0))))
        .with_verified_copy_store(store, crate::vuln_detector_params::parse_params);
        assert_eq!(
            restarted.copy_load(),
            Some(CopyLoad::Loaded { sequence: 10 })
        );
        let params = restarted.data.read().await.clone();
        assert!(params.transcript_write_trust_platforms.is_empty());
        assert!(params.session_binding_tool_call_platforms.is_empty());
        assert!(!params.destination_history.established_enabled);
        assert_eq!(params.credential_destinations.mode.as_str(), "shadow");

        // The copy made the value known: a hold armed afterwards holds
        // nothing once the other params model is known too.
        let hold: &'static SwitchHold = Box::leak(Box::new(SwitchHold::new()));
        hold.note_known(SwitchModel::CveDetectionParams, Known::KeptCopy);
        hold.note_known(SwitchModel::AgentVisibilityParams, Known::KeptCopy);
        hold.arm(HOLD_BOUND);
        assert!(!hold.held());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An elevated Windows process (SYSTEM included) keeps its copies under
    /// the machine's ProgramData, never under its account's local
    /// application data, which its unelevated self can write; another keeps
    /// them in its own. A process whose elevation cannot be read, or an
    /// elevated one without the machine's directory, keeps none: never the
    /// account's directory instead.
    #[test]
    fn an_elevated_windows_process_keeps_its_copies_at_machine_scope() {
        let local = PathBuf::from("C:/Users/alice/AppData/Local");
        let program_data = PathBuf::from("C:/ProgramData");
        let machine = Some(program_data.join("EDAMAME").join("models"));
        assert_eq!(
            windows_copies_base(Some(true), Some(local.clone()), Some(program_data.clone())),
            machine
        );
        assert_eq!(
            windows_copies_base(Some(true), None, Some(program_data.clone())),
            machine
        );
        assert_eq!(
            windows_copies_base(Some(true), Some(local.clone()), None),
            None
        );
        assert_eq!(
            windows_copies_base(Some(false), Some(local.clone()), Some(program_data.clone())),
            Some(local.join("EDAMAME").join("models"))
        );
        assert_eq!(
            windows_copies_base(Some(false), None, Some(program_data.clone())),
            None
        );
        assert_eq!(
            windows_copies_base(None, Some(local), Some(program_data)),
            None,
            "an unknown elevation keeps no copies"
        );
    }

    /// The start arms the hold before anything can read the params: before
    /// the store is installed, before any model is started or takes its
    /// kept copy, and only when the process refreshes its models. Read from
    /// `start_in` in this file's source; that a start that does not refresh
    /// holds nothing is `tests/no_hold_without_refresh.rs`.
    #[test]
    fn the_start_arms_the_hold_before_any_model_is_read() {
        // A Windows checkout can carry CRLF line endings.
        let source = include_str!("model_copies.rs").replace("\r\n", "\n");
        let start = source.find("pub async fn start_in(").expect("start_in");
        let end = source[start..]
            .find("\n}\n")
            .map(|end| start + end)
            .expect("the end of start_in");
        let body = &source[start..end];
        let arm = "HOLD.arm(HOLD_BOUND);";
        assert_eq!(body.matches("HOLD.arm(").count(), 1, "one arm");
        let at = body.find(arm).expect("the arm");
        let code_before: Vec<&str> = body[..at]
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .collect();
        assert_eq!(
            code_before,
            vec![
                "pub async fn start_in(dir: Option<PathBuf>, branch: &str, hold_switches: bool) {",
                "if hold_switches {",
            ],
            "the arm is the start's first step, when the process refreshes"
        );
        for later in [
            "prepare_copies_dir(",
            "verified_copy::install(",
            "initialize_known_models().await",
            "adopt_known_models(",
        ] {
            let found = body
                .find(later)
                .unwrap_or_else(|| panic!("`{later}` in start_in"));
            assert!(at < found, "the hold is armed before `{later}`");
        }
    }

    /// The models read from synchronous code start here, on a blocking
    /// thread, not at their first reader: the shared-infrastructure owners'
    /// first reader is the capture. Read from `initialize_known_models` in
    /// this file's source (a model starts once per process, and another test
    /// may have started it).
    #[test]
    fn the_models_start_on_a_blocking_thread() {
        let source = include_str!("model_copies.rs").replace("\r\n", "\n");
        let start = source
            .find("async fn initialize_known_models(")
            .expect("initialize_known_models");
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        let blocking = body
            .split_once("spawn_blocking(|| {")
            .and_then(|(_, rest)| rest.split_once("})"))
            .map(|(inside, _)| inside)
            .expect("a blocking thread");
        for model in [
            "vuln_detector_params::CVE_PARAMS",
            "agent_visibility_params::AGENT_VISIBILITY_PARAMS",
            "threat_factory::THREATS",
            "sensitive_paths::SENSITIVE_PATHS",
            "whitelists::shared_infrastructure_owners()",
        ] {
            assert!(blocking.contains(model), "`{model}`");
        }
    }

    /// A kept copy is read as its model reads a download: the client parse of
    /// each detection params file (`threatmodels_rs::tolerant`), so an entry
    /// a download had skipped is skipped again at the next start, never a
    /// refusal of the copy that sends the process back to its embedded
    /// snapshot. Read from `adopt_known_models` in this file's source; that
    /// each client parse skips an unreadable tolerant entry is tested beside
    /// it.
    #[test]
    fn a_kept_copy_is_read_with_the_client_parse() {
        // A Windows checkout can carry CRLF line endings.
        let source = include_str!("model_copies.rs").replace("\r\n", "\n");
        let start = source
            .find("async fn adopt_known_models(")
            .expect("adopt_known_models");
        let end = source[start..]
            .find("\n}\n")
            .map(|end| start + end)
            .expect("the end of adopt_known_models");
        let body = &source[start..end];
        for parser in [
            "crate::vuln_detector_params::parse_params,",
            "crate::agent_visibility_params::parse_params,",
            "flodbadd::sensitive_paths::catalog_from_published_json,",
        ] {
            assert!(body.contains(parser), "`{parser}` reads its kept copy");
        }
        assert!(
            !body.contains("serde_json::from_str"),
            "no kept copy is read with a plain parse"
        );
    }

    /// Every directory from the machine's ProgramData down to the copies'
    /// is checked: each one on the way, in order.
    #[test]
    fn every_directory_on_the_way_to_the_machine_directory_is_checked() {
        let base = Path::new("/pd");
        let dir = copies_dir_under(
            &base.join("EDAMAME").join("models"),
            CopiesOwner::Helper,
            "main",
        );
        assert_eq!(
            directories_from(base, &dir).unwrap(),
            vec![
                PathBuf::from("/pd"),
                PathBuf::from("/pd/EDAMAME"),
                PathBuf::from("/pd/EDAMAME/models"),
                PathBuf::from("/pd/EDAMAME/models/helper"),
                PathBuf::from("/pd/EDAMAME/models/helper/main"),
            ]
        );
        assert_eq!(directories_from(base, Path::new("/elsewhere/x")), None);
    }

    #[test]
    fn the_core_and_the_helper_keep_their_copies_apart_by_branch() {
        assert_eq!(branch_dir("main"), "main");
        assert_eq!(branch_dir("feature/x"), "feature_x");
        assert_eq!(branch_dir(".."), "_");
        assert_eq!(branch_dir(""), "_");
        if let (Some(core), Some(helper)) = (
            copies_dir(CopiesOwner::Core, "main"),
            copies_dir(CopiesOwner::Helper, "main"),
        ) {
            assert_ne!(core, helper);
            assert!(core.ends_with(Path::new("core").join("main")));
            assert!(helper.ends_with(Path::new("helper").join("main")));
        }
    }
}
