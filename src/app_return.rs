//! The application comes back after an update that ended it (macOS).
//!
//! The App Store ends the running application to replace it, and the system
//! does not always open the new version: the menu bar icon is then gone until
//! somebody notices. The helper outlives the application, so it looks every
//! [`LOOK_EVERY`] and opens the application once when all of this holds for
//! the account at the screen ([`decide`]):
//!
//! - the application was seen running there within [`WINDOW_MS`], and no
//!   process of it runs now;
//! - its user did not quit it ([`note_user_quit`], an order the application
//!   sends before it ends on its user's wish). An application older than
//!   [`SAYS_QUIT_SINCE`] does not send it, so none is opened after one;
//! - another version is installed than the one that ran, and its files have
//!   not changed for [`SETTLED_MS`]: an application being replaced is left
//!   alone, and the application's own relauncher, which waits 25 s at most,
//!   goes first;
//! - this version was not opened before, and the installed bundle is our
//!   application, signed for distribution and unchanged since.
//!
//! It is opened as that account, in the background, through the account
//! layer, never as root. What is not known opens nothing. What was seen is
//! kept in this process only: after a restart of the helper the application
//! must be seen running again first. An application that crashed or was
//! forced to quit looks like one an update ended: it comes back with an
//! update installed within the window, and not without one.
//!
//! [`decide`] and what feeds it are pure and tested on every platform; only
//! macOS looks and opens.

use crate::helper_peer_rule::PeerVersion;
use std::collections::HashMap;
use std::time::Duration;

/// The first application that says when its user quits it.
const SAYS_QUIT_SINCE: PeerVersion = PeerVersion(2, 4, 3);
/// How often the helper looks.
pub const LOOK_EVERY: Duration = Duration::from_secs(30);
/// How long after the application was last seen running an update still
/// brings it back: the App Store may install hours after it ended it. The
/// application's relauncher waits as long.
const WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// How long, and over how many looks, the installed files must stay the same.
const SETTLED_MS: u64 = 60 * 1000;
const SETTLED_LOOKS: u32 = 3;
/// An application gone for this long was removed: installing it again is not
/// an update.
const REMOVED_MS: u64 = 10 * 60 * 1000;
/// How often opening one version is tried when the system refuses.
const TRIES: u32 = 3;

/// Whether the application runs for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Running {
    /// Since this time (Unix milliseconds).
    Yes {
        started_ms: u64,
    },
    No,
    /// The processes could not be read, or one of its name runs from
    /// somewhere else.
    Unknown,
}

/// The installed application: its version, and what tells its files from
/// other ones (device, inode, size and time of the files that every version
/// changes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Installed {
    pub version: String,
    pub files: Vec<(u64, u64, u64, i64)>,
}

/// What one look found, for the account at the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Look {
    pub uid: u32,
    pub now_ms: u64,
    pub running: Running,
    /// `None`: no application is installed, or not a complete one.
    pub installed: Option<Installed>,
}

/// The signature of the installed application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signature {
    Unchecked,
    Ours,
    Refused,
}

/// The process of the application seen last for an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ran {
    pub started_ms: u64,
    /// The version installed when this process was first seen.
    pub version: String,
    pub last_seen_ms: u64,
}

/// What [`decide`] goes by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Facts<'a> {
    pub now_ms: u64,
    pub running: Running,
    pub ran: Option<&'a Ran>,
    pub quit_by_user: bool,
    pub installed_version: Option<&'a str>,
    /// For how long, and over how many looks, the files have been the same.
    pub same_for_ms: u64,
    pub same_looks: u32,
    pub signature: Signature,
    /// The installed version was opened, or tried often enough.
    pub opened: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Nothing is opened now, and why.
    Wait(&'static str),
    /// Everything else says open: check the signature, look again, decide
    /// again.
    CheckSignature,
    Open,
}

/// Whether the application is opened now.
pub(crate) fn decide(facts: &Facts) -> Verdict {
    match facts.running {
        Running::Yes { .. } => return Verdict::Wait("it runs"),
        Running::Unknown => return Verdict::Wait("whether it runs is not known"),
        Running::No => {}
    }
    let Some(ran) = facts.ran else {
        return Verdict::Wait("it was not seen running");
    };
    if facts.quit_by_user {
        return Verdict::Wait("its user quit it");
    }
    if PeerVersion::parse(&ran.version).is_none_or(|version| version < SAYS_QUIT_SINCE) {
        return Verdict::Wait("whether its user quit it is not known");
    }
    if facts.now_ms.saturating_sub(ran.last_seen_ms) > WINDOW_MS {
        return Verdict::Wait("it ended too long ago");
    }
    let Some(installed) = facts.installed_version else {
        return Verdict::Wait("it is not installed");
    };
    if installed == ran.version {
        return Verdict::Wait("it was not updated");
    }
    if facts.same_for_ms < SETTLED_MS || facts.same_looks < SETTLED_LOOKS {
        return Verdict::Wait("it may still be replaced");
    }
    if facts.opened {
        return Verdict::Wait("this version was opened already");
    }
    match facts.signature {
        Signature::Unchecked => Verdict::CheckSignature,
        Signature::Refused => Verdict::Wait("the installed bundle is not our application"),
        Signature::Ours => Verdict::Open,
    }
}

/// What is known of one account.
#[derive(Debug, Default)]
struct Account {
    ran: Option<Ran>,
    quit_at_ms: Option<u64>,
    /// The version that was opened, and how often it was tried.
    opened: Option<(String, u32)>,
}

/// What the looks and the orders left.
#[derive(Debug, Default)]
pub(crate) struct Memory {
    accounts: HashMap<u32, Account>,
    /// The installed application, when it was first seen so and over how
    /// many looks.
    installed: Option<(Installed, u64, u32)>,
    missing_since_ms: Option<u64>,
    /// An installed application whose signature was refused: not checked
    /// again until its files change.
    refused: Option<Installed>,
}

impl Memory {
    /// Take in a look.
    pub(crate) fn note(&mut self, look: &Look) {
        match &look.installed {
            Some(installed) => {
                self.missing_since_ms = None;
                match &mut self.installed {
                    Some((known, _, looks)) if known == installed => {
                        *looks = looks.saturating_add(1);
                    }
                    other => *other = Some((installed.clone(), look.now_ms, 1)),
                }
            }
            None => {
                self.installed = None;
                let since = *self.missing_since_ms.get_or_insert(look.now_ms);
                if look.now_ms.saturating_sub(since) > REMOVED_MS {
                    self.accounts.clear();
                }
            }
        }
        let Running::Yes { started_ms } = look.running else {
            return;
        };
        let account = self.accounts.entry(look.uid).or_default();
        if account.quit_at_ms.is_some_and(|quit| started_ms > quit) {
            account.quit_at_ms = None;
        }
        match (&mut account.ran, &look.installed) {
            (Some(ran), _) if ran.started_ms == started_ms => ran.last_seen_ms = look.now_ms,
            (ran, Some(installed)) => {
                *ran = Some(Ran {
                    started_ms,
                    version: installed.version.clone(),
                    last_seen_ms: look.now_ms,
                });
            }
            // A process first seen while its bundle cannot be read: which
            // version runs is not known.
            (ran, None) => *ran = None,
        }
    }

    /// The user of this account quits the application: no update brings it
    /// back until it was started again.
    pub(crate) fn note_user_quit(&mut self, uid: u32, now_ms: u64) {
        self.accounts.entry(uid).or_default().quit_at_ms = Some(now_ms);
    }

    /// Whether the application is opened for this look, which was noted.
    pub(crate) fn decide(&self, look: &Look, signature: Signature) -> Verdict {
        let account = self.accounts.get(&look.uid);
        let installed = look.installed.as_ref();
        let (same_for_ms, same_looks) = match &self.installed {
            Some((known, since, looks)) if Some(known) == installed => {
                (look.now_ms.saturating_sub(*since), *looks)
            }
            _ => (0, 0),
        };
        let refused = installed.is_some() && self.refused.as_ref() == installed;
        decide(&Facts {
            now_ms: look.now_ms,
            running: look.running,
            ran: account.and_then(|account| account.ran.as_ref()),
            quit_by_user: account.is_some_and(|account| account.quit_at_ms.is_some()),
            installed_version: installed.map(|installed| installed.version.as_str()),
            same_for_ms,
            same_looks,
            signature: if refused {
                Signature::Refused
            } else {
                signature
            },
            opened: account
                .and_then(|account| account.opened.as_ref())
                .is_some_and(|(version, tries)| {
                    *tries >= TRIES && installed.is_some_and(|i| i.version == *version)
                }),
        })
    }

    /// The signature of this installed application was refused.
    pub(crate) fn note_refused(&mut self, installed: &Installed) {
        self.refused = Some(installed.clone());
    }

    /// Opening `version` is tried now. Counted before the try, so a helper
    /// order or a look that comes meanwhile never leads to a second one.
    pub(crate) fn note_try(&mut self, uid: u32, version: &str) {
        let account = self.accounts.entry(uid).or_default();
        let tries = match &account.opened {
            Some((known, tries)) if known == version => tries.saturating_add(1),
            _ => 1,
        };
        account.opened = Some((version.to_string(), tries));
    }

    /// The system took the request: this version is not opened again.
    pub(crate) fn note_opened(&mut self, uid: u32, version: &str) {
        self.accounts.entry(uid).or_default().opened = Some((version.to_string(), TRIES));
    }
}

#[cfg(target_os = "macos")]
pub use platform::{look_and_open, note_user_quit};

#[cfg(target_os = "macos")]
mod platform {
    use super::{Installed, Look, Memory, Running, Signature, Verdict};
    use crate::account_session::{
        account_record, is_login_account_uid, launch_for_home, macos_open_command, StartKind,
        UnixRunAs,
    };
    use crate::helper_peer_rule::{macos_check_bundle, APPLICATION_BUNDLE_ID, MACOS_INSTALL_ROOTS};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tracing::{debug, info, warn};

    /// How long `open` may take to hand the request over.
    const OPEN_WITHIN: Duration = Duration::from_secs(30);
    /// Most read of a bundle's `Info.plist`.
    const INFO_MAX_BYTES: u64 = 1024 * 1024;

    static MEMORY: once_cell::sync::Lazy<undeadlock::CustomMutex<Memory>> =
        once_cell::sync::Lazy::new(|| undeadlock::CustomMutex::new(Memory::default()));

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_millis() as u64)
            .unwrap_or_default()
    }

    /// The installed application.
    fn application() -> &'static Path {
        Path::new(MACOS_INSTALL_ROOTS[0])
    }

    /// The user of the account that owns `home`, an account's home directory,
    /// quits the application ([`Memory::note_user_quit`]).
    pub async fn note_user_quit(home: &Path) -> std::io::Result<()> {
        let uid = std::fs::metadata(home)?.uid();
        MEMORY.lock().await.note_user_quit(uid, now_ms());
        info!("The application is quit by its user: an update does not open it");
        Ok(())
    }

    /// One look, and the application opened when [`super::decide`] says so.
    /// The lock is never held while the disk, the signature check or `open`
    /// is waited for.
    pub async fn look_and_open() {
        let Some(first) = look().await else {
            return;
        };
        let verdict = {
            let mut memory = MEMORY.lock().await;
            memory.note(&first);
            memory.decide(&first, Signature::Unchecked)
        };
        if verdict != Verdict::CheckSignature {
            debug!("The application is not opened: {:?}", verdict);
            return;
        }
        let Some(installed) = first.installed else {
            return;
        };
        let checked = tokio::task::spawn_blocking(|| macos_check_bundle(application())).await;
        // The check reads the whole bundle, which takes seconds: look again.
        let Some(again) = look().await else {
            return;
        };
        {
            let mut memory = MEMORY.lock().await;
            memory.note(&again);
            match checked {
                Ok(Ok(())) => {}
                Ok(Err(why)) => {
                    warn!("The application was updated and is not opened: {}", why);
                    memory.note_refused(&installed);
                    return;
                }
                Err(e) => {
                    warn!("The signature check of the application did not end: {}", e);
                    return;
                }
            }
            if again.installed.as_ref() != Some(&installed)
                || memory.decide(&again, Signature::Ours) != Verdict::Open
            {
                return;
            }
            memory.note_try(again.uid, &installed.version);
        }
        let uid = again.uid;
        let opened = tokio::task::spawn_blocking(move || open(uid, application())).await;
        match opened {
            Ok(Ok(())) => {
                MEMORY.lock().await.note_opened(uid, &installed.version);
                info!(
                    "The application was updated to {} and did not come back: opened",
                    installed.version
                );
            }
            Ok(Err(why)) => warn!(
                "The application was updated and could not be opened: {}",
                why
            ),
            Err(e) => warn!("Opening the updated application did not end: {}", e),
        }
    }

    async fn look() -> Option<Look> {
        tokio::task::spawn_blocking(|| {
            let uid = account_at_the_screen()?;
            Some(Look {
                uid,
                now_ms: now_ms(),
                running: running(uid, application()),
                installed: installed(application()),
            })
        })
        .await
        .ok()
        .flatten()
    }

    /// The account whose desktop is shown: the console's owner. Root owns it
    /// while nobody is signed in.
    fn account_at_the_screen() -> Option<u32> {
        let uid = std::fs::metadata("/dev/console").ok()?.uid();
        is_login_account_uid(uid).then_some(uid)
    }

    /// The application in `bundle`, `None` unless it is complete: a folder of
    /// its own (not a link) with our identifier, a version, the executable
    /// and the sealed list of its files.
    pub(super) fn installed(bundle: &Path) -> Option<Installed> {
        if !std::fs::symlink_metadata(bundle).ok()?.is_dir() {
            return None;
        }
        let info_path = bundle.join("Contents/Info.plist");
        let info = info_strings(&crate::regular_file::read(&info_path, INFO_MAX_BYTES).ok()?)?;
        let [identifier, executable, version, build] = info;
        if identifier != APPLICATION_BUNDLE_ID || executable.contains('/') {
            return None;
        }
        let files = [
            info_path,
            bundle.join("Contents/MacOS").join(executable),
            bundle.join("Contents/_CodeSignature/CodeResources"),
        ]
        .iter()
        .map(|path| {
            let found = std::fs::symlink_metadata(path).ok()?;
            found.is_file().then(|| {
                let time = found.mtime_nsec() + found.mtime().saturating_mul(1_000_000_000);
                (found.dev(), found.ino(), found.size(), time)
            })
        })
        .collect::<Option<Vec<_>>>()?;
        Some(Installed {
            version: format!("{version} ({build})"),
            files,
        })
    }

    /// The identifier, the executable, the version and the build of an
    /// `Info.plist`. Read from its bytes: the system's bundle functions keep
    /// what they read of a path, and the file is replaced under it.
    fn info_strings(bytes: &[u8]) -> Option<[String; 4]> {
        use core_foundation::base::{CFType, TCFType};
        use core_foundation::data::CFData;
        use core_foundation::dictionary::CFDictionary;
        use core_foundation::propertylist::{create_with_data, kCFPropertyListImmutable};
        use core_foundation::string::CFString;
        let (list, _) =
            create_with_data(CFData::from_buffer(bytes), kCFPropertyListImmutable).ok()?;
        // SAFETY: a property list this function owns (create rule).
        let list = unsafe { CFType::wrap_under_create_rule(list) };
        let info = list.downcast::<CFDictionary>()?;
        // SAFETY: the dictionary outlives the wrapper; the keys of a property
        // list are strings, its values objects.
        let info: CFDictionary<CFString, CFType> =
            unsafe { CFDictionary::wrap_under_get_rule(info.as_concrete_TypeRef()) };
        let text = |key: &'static str| {
            let value = info.find(CFString::from_static_string(key))?;
            let text = value.downcast::<CFString>()?.to_string();
            (!text.is_empty()).then_some(text)
        };
        Some([
            text("CFBundleIdentifier")?,
            text("CFBundleExecutable")?,
            text("CFBundleShortVersionString")?,
            text("CFBundleVersion")?,
        ])
    }

    /// Whether the application in `bundle` runs for `uid`. A process of its
    /// name from another place, or whose place cannot be read, may be it: the
    /// files of a replaced application are moved away under its process.
    pub(super) fn running(uid: u32, bundle: &Path) -> Running {
        let Some(pids) = pids_of(uid) else {
            return Running::Unknown;
        };
        let inside = bundle.join("Contents/MacOS");
        let name = bundle
            .file_stem()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut found = Running::No;
        for pid in pids {
            // Gone since the listing, or already ended.
            let Some((started_ms, process_name)) = started_and_name(pid) else {
                continue;
            };
            let image = crate::process_control::process_image_path(pid as u32);
            let in_bundle = image.as_deref().is_some_and(|image| {
                let image = image.strip_prefix("/System/Volumes/Data").unwrap_or(image);
                Path::new(image).parent() == Some(&inside)
            });
            if in_bundle {
                return Running::Yes { started_ms };
            }
            if process_name == name {
                found = Running::Unknown;
            }
        }
        found
    }

    /// The processes of `uid`, or `None` when they could not be listed.
    fn pids_of(uid: u32) -> Option<Vec<i32>> {
        /// `PROC_UID_ONLY` (`sys/proc_info.h`): by effective account.
        const PROC_UID_ONLY: u32 = 4;
        const SIZE: usize = std::mem::size_of::<i32>();
        let mut pids = vec![0i32; 4096];
        loop {
            // SAFETY: the call writes at most the size given of the buffer.
            let bytes = unsafe {
                libc::proc_listpids(
                    PROC_UID_ONLY,
                    uid,
                    pids.as_mut_ptr() as *mut libc::c_void,
                    (pids.len() * SIZE) as libc::c_int,
                )
            };
            if bytes <= 0 {
                return None;
            }
            let count = bytes as usize / SIZE;
            // A full buffer may have been too small.
            if count < pids.len() {
                pids.truncate(count);
                pids.retain(|pid| *pid > 0);
                return Some(pids);
            }
            if pids.len() > 1_000_000 {
                return None;
            }
            pids = vec![0; pids.len() * 2];
        }
    }

    /// When a process started (Unix milliseconds) and its name. `None` for
    /// one that is gone or ended.
    fn started_and_name(pid: i32) -> Option<(u64, String)> {
        const SZOMB: u32 = 5;
        // SAFETY: a structure of integers, for which zero is a value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>();
        // SAFETY: the call writes at most `size` bytes.
        let read = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                &mut info as *mut libc::proc_bsdinfo as *mut libc::c_void,
                size as libc::c_int,
            )
        };
        if read as usize != size || info.pbi_status == SZOMB {
            return None;
        }
        let name: Vec<u8> = info
            .pbi_name
            .iter()
            .take_while(|byte| **byte != 0)
            .map(|byte| *byte as u8)
            .collect();
        Some((
            info.pbi_start_tvsec * 1000 + info.pbi_start_tvusec / 1000,
            String::from_utf8_lossy(&name).into_owned(),
        ))
    }

    /// Open `bundle` in the background, as the account `uid` and with its
    /// rights alone.
    fn open(uid: u32, bundle: &Path) -> Result<(), String> {
        let home = account_record(uid)
            .map(|account| account.home_dir)
            .ok_or("the account at the screen has no record")?;
        let launch = launch_for_home(Some(&home), StartKind::Background)
            .map_err(|refusal| refusal.to_string())?;
        if let UnixRunAs::Account(account) = &launch.run_as {
            if account.uid != uid {
                return Err("its home belongs to another account".to_string());
            }
        }
        let mut command = macos_open_command(&launch.run_as);
        command.arg("-g").arg(bundle);
        match crate::bounded_command::run_until(&mut command, Instant::now() + OPEN_WITHIN) {
            Some(ran) if ran.code == Some(0) => Ok(()),
            Some(ran) => Err(format!(
                "the desktop session did not accept the request (open ended with {:?})",
                ran.code
            )),
            None => Err("open did not end in time".to_string()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// An unsigned bundle with our identifier, whose executable is the
        /// system's `sleep`.
        fn stand_in(folder: &Path, name: &str, version: &str) -> std::path::PathBuf {
            let bundle = folder.join(format!("{name}.app"));
            let contents = bundle.join("Contents");
            std::fs::create_dir_all(contents.join("MacOS")).unwrap();
            std::fs::create_dir_all(contents.join("_CodeSignature")).unwrap();
            std::fs::write(contents.join("_CodeSignature/CodeResources"), "x").unwrap();
            std::fs::copy("/bin/sleep", contents.join("MacOS").join(name)).unwrap();
            let info = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{APPLICATION_BUNDLE_ID}</string>
<key>CFBundleExecutable</key><string>{name}</string>
<key>CFBundleShortVersionString</key><string>{version}</string>
<key>CFBundleVersion</key><string>7</string>
</dict></plist>"#
            );
            std::fs::write(contents.join("Info.plist"), info).unwrap();
            bundle
        }

        #[test]
        fn an_installed_application_is_read_whole_or_not_at_all() {
            let folder = tempfile::tempdir().unwrap();
            let bundle = stand_in(folder.path(), "Return Test", "2.4.3");
            let first = installed(&bundle).expect("a complete bundle");
            assert_eq!(first.version, "2.4.3 (7)");
            assert_eq!(installed(&bundle), Some(first.clone()), "nothing changed");

            // Another version in its place.
            std::fs::remove_dir_all(&bundle).unwrap();
            assert_eq!(installed(&bundle), None);
            let bundle = stand_in(folder.path(), "Return Test", "2.4.4");
            let second = installed(&bundle).expect("the new one");
            assert_eq!(second.version, "2.4.4 (7)");
            assert_ne!(second.files, first.files);

            // A link to a bundle, one without its executable, and another
            // application's.
            let link = folder.path().join("Link.app");
            std::os::unix::fs::symlink(&bundle, &link).unwrap();
            assert_eq!(installed(&link), None);
            std::fs::remove_file(bundle.join("Contents/MacOS/Return Test")).unwrap();
            assert_eq!(installed(&bundle), None);
            assert_eq!(
                installed(Path::new("/System/Applications/Calculator.app")),
                None
            );
        }

        #[test]
        fn a_process_counts_as_running_from_its_bundle_only() {
            // SAFETY: geteuid has no preconditions and cannot fail.
            let uid = unsafe { libc::geteuid() };
            let folder = tempfile::tempdir().unwrap();
            let folder = folder.path().canonicalize().unwrap();
            let name = "Return Run Test";
            let bundle = stand_in(&folder, name, "2.4.3");
            assert_eq!(running(uid, &bundle), Running::No);

            let before = now_ms();
            let mut process = std::process::Command::new(bundle.join("Contents/MacOS").join(name))
                .arg("60")
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(500));
            let in_place = running(uid, &bundle);
            let moved = folder.join("moved.app");
            std::fs::rename(&bundle, &moved).unwrap();
            let moved_away = running(uid, &bundle);
            process.kill().unwrap();
            process.wait().unwrap();
            let ended = running(uid, &bundle);

            match in_place {
                Running::Yes { started_ms } => assert!(
                    started_ms + 2_000 > before && started_ms < now_ms(),
                    "{started_ms} {before}"
                ),
                other => panic!("the process runs from its bundle: {other:?}"),
            }
            assert_eq!(moved_away, Running::Unknown, "it may be the application");
            assert_eq!(ended, Running::No);
        }

        /// Neither a bundle that says it is ours nor one of another
        /// publisher passes.
        #[test]
        fn only_our_signed_application_passes_the_check() {
            let folder = tempfile::tempdir().unwrap();
            let bundle = stand_in(folder.path(), "Return Check Test", "2.4.3");
            assert!(macos_check_bundle(&bundle).is_err());
            let others = Path::new("/System/Applications/Calculator.app");
            assert!(macos_check_bundle(others).is_err());
            assert!(macos_check_bundle(&folder.path().join("none.app")).is_err());
        }

        /// A released application passes, and no longer once a file in it
        /// changed. `EDAMAME_TEST_RELEASED_APP` is a copy of one that the
        /// test may change.
        #[test]
        #[ignore = "needs a copy of a released application"]
        fn a_released_application_passes_until_it_is_changed() {
            let bundle = std::env::var("EDAMAME_TEST_RELEASED_APP").expect("a bundle");
            let bundle = Path::new(&bundle);
            assert!(installed(bundle).is_some());
            let start = Instant::now();
            assert_eq!(macos_check_bundle(bundle), Ok(()));
            eprintln!("checked in {:?}", start.elapsed());
            let info = bundle.join("Contents/Info.plist");
            let mut bytes = std::fs::read(&info).unwrap();
            bytes.push(b'\n');
            std::fs::write(&info, bytes).unwrap();
            assert!(macos_check_bundle(bundle).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 501;
    const MINUTE: u64 = 60 * 1000;
    const HOUR: u64 = 60 * MINUTE;
    const STEP: u64 = 30 * 1000;

    fn bundle(version: &str) -> Option<Installed> {
        Some(Installed {
            version: version.to_string(),
            files: version.bytes().map(|b| (1, b.into(), 10, 20)).collect(),
        })
    }

    /// Everything says open.
    fn facts(ran: &Ran) -> Facts<'_> {
        Facts {
            now_ms: 10 * HOUR,
            running: Running::No,
            ran: Some(ran),
            quit_by_user: false,
            installed_version: Some("2.4.4 (2)"),
            same_for_ms: SETTLED_MS,
            same_looks: SETTLED_LOOKS,
            signature: Signature::Ours,
            opened: false,
        }
    }

    fn ran() -> Ran {
        Ran {
            started_ms: HOUR,
            version: "2.4.3 (1)".to_string(),
            last_seen_ms: 10 * HOUR - 5 * MINUTE,
        }
    }

    /// Each condition alone keeps the application closed.
    #[test]
    fn it_is_opened_only_when_every_condition_holds() {
        let ran = ran();
        let all = facts(&ran);
        assert_eq!(decide(&all), Verdict::Open);
        let unchecked = Facts {
            signature: Signature::Unchecked,
            ..all
        };
        assert_eq!(decide(&unchecked), Verdict::CheckSignature);

        let before = Ran {
            version: "2.4.2 (9)".to_string(),
            ..ran.clone()
        };
        let long_after = Facts {
            now_ms: 10 * HOUR + WINDOW_MS,
            ..all
        };
        let waits = [
            (
                "it runs",
                Facts {
                    running: Running::Yes { started_ms: HOUR },
                    ..all
                },
            ),
            (
                "it may run",
                Facts {
                    running: Running::Unknown,
                    ..all
                },
            ),
            ("it was never seen", Facts { ran: None, ..all }),
            (
                "its user quit it",
                Facts {
                    quit_by_user: true,
                    ..all
                },
            ),
            (
                "a version that does not say who quits it",
                Facts {
                    ran: Some(&before),
                    ..all
                },
            ),
            ("it ended long ago", long_after),
            (
                "no application",
                Facts {
                    installed_version: None,
                    ..all
                },
            ),
            (
                "the same version",
                Facts {
                    installed_version: Some("2.4.3 (1)"),
                    ..all
                },
            ),
            (
                "just replaced",
                Facts {
                    same_for_ms: SETTLED_MS - 1,
                    ..all
                },
            ),
            (
                "seen once, before the computer slept",
                Facts {
                    same_for_ms: HOUR,
                    same_looks: 1,
                    ..all
                },
            ),
            (
                "another publisher's",
                Facts {
                    signature: Signature::Refused,
                    ..all
                },
            ),
            (
                "opened before",
                Facts {
                    opened: true,
                    ..all
                },
            ),
        ];
        for (what, facts) in waits {
            assert!(
                matches!(decide(&facts), Verdict::Wait(_)),
                "{what}: {:?}",
                decide(&facts)
            );
            // Nor is the bundle read for nothing.
            if facts.signature != Signature::Refused {
                let unchecked = Facts {
                    signature: Signature::Unchecked,
                    ..facts
                };
                assert!(matches!(decide(&unchecked), Verdict::Wait(_)), "{what}");
            }
        }
    }

    /// The looks of a helper, 30 s apart.
    struct Host {
        memory: Memory,
        now_ms: u64,
    }

    impl Host {
        fn new() -> Self {
            Self {
                memory: Memory::default(),
                now_ms: 100 * HOUR,
            }
        }

        fn look(&mut self, running: Running, installed: Option<Installed>) -> Verdict {
            self.now_ms += STEP;
            let look = Look {
                uid: UID,
                now_ms: self.now_ms,
                running,
                installed,
            };
            self.memory.note(&look);
            self.memory.decide(&look, Signature::Ours)
        }

        /// Looks until the application is opened, at most `looks`; what
        /// `look_and_open` notes is noted.
        fn opened_within(
            &mut self,
            looks: u32,
            running: Running,
            installed: Option<Installed>,
        ) -> Option<u32> {
            for count in 1..=looks {
                if self.look(running, installed.clone()) == Verdict::Open {
                    let version = installed.expect("an application was opened").version;
                    self.memory.note_try(UID, &version);
                    self.memory.note_opened(UID, &version);
                    return Some(count);
                }
            }
            None
        }

        fn runs(&self) -> Running {
            Running::Yes {
                started_ms: self.now_ms,
            }
        }
    }

    /// An update ends the application and it stays away: opened once, a
    /// minute after its files last changed.
    #[test]
    fn an_application_that_an_update_ended_is_opened_once() {
        let mut host = Host::new();
        let first = host.runs();
        host.look(first, bundle("2.4.3"));
        host.look(first, bundle("2.4.3"));
        // Ended, its files away, the new ones in place.
        host.look(Running::No, bundle("2.4.3"));
        host.look(Running::No, None);
        assert_eq!(
            host.opened_within(20, Running::No, bundle("2.4.10")),
            Some(3)
        );
        // It did not stay (a crash at its start): never again for this one.
        assert_eq!(host.opened_within(200, Running::No, bundle("2.4.10")), None);
        // The next update of an application that ran again is another one.
        let second = host.runs();
        host.look(second, bundle("2.4.10"));
        assert_eq!(
            host.opened_within(20, Running::No, bundle("2.5.0")),
            Some(3)
        );
    }

    /// Files that go on changing are an application being replaced.
    #[test]
    fn an_application_being_replaced_is_left_alone() {
        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        for part in 0..50u64 {
            let partial = Installed {
                version: "2.4.10".to_string(),
                files: vec![(1, part / 2, 10, 20)],
            };
            assert_ne!(host.look(Running::No, Some(partial)), Verdict::Open);
        }
        assert_eq!(
            host.opened_within(20, Running::No, bundle("2.4.10")),
            Some(3)
        );
    }

    /// The user's own quit holds until the application was started again,
    /// whatever is installed meanwhile.
    #[test]
    fn an_application_its_user_quit_stays_closed() {
        let mut host = Host::new();
        let first = host.runs();
        host.look(first, bundle("2.4.3"));
        host.memory.note_user_quit(UID, host.now_ms);
        // Still ending at the next look: the same process, the quit stands.
        host.look(first, bundle("2.4.3"));
        assert_eq!(host.opened_within(100, Running::No, bundle("2.4.10")), None);
        // Another account's quit is not this one's.
        host.now_ms += STEP;
        let second = host.runs();
        host.look(second, bundle("2.4.10"));
        host.memory.note_user_quit(UID + 1, host.now_ms);
        assert_eq!(
            host.opened_within(20, Running::No, bundle("2.5.0")),
            Some(3)
        );
    }

    /// Without an update nothing is opened: a crash, a forced quit. Nor is
    /// an application that was never seen running, or that was removed and
    /// installed again.
    #[test]
    fn nothing_is_opened_without_an_update_of_one_that_ran() {
        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        assert_eq!(host.opened_within(100, Running::No, bundle("2.4.3")), None);

        let mut host = Host::new();
        host.look(Running::No, bundle("2.4.3"));
        assert_eq!(host.opened_within(100, Running::No, bundle("2.4.10")), None);

        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        for _ in 0..=(REMOVED_MS / STEP + 1) {
            host.look(Running::No, None);
        }
        assert_eq!(host.opened_within(100, Running::No, bundle("2.4.10")), None);
    }

    /// The version that ran is the one installed when the process was first
    /// seen: files replaced under a running application are an update too.
    #[test]
    fn an_update_installed_under_the_running_application_counts() {
        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        for _ in 0..10 {
            assert_eq!(
                host.look(runs, bundle("2.4.10")),
                Verdict::Wait("it runs"),
                "never a second one beside it"
            );
        }
        assert_eq!(
            host.opened_within(5, Running::No, bundle("2.4.10")),
            Some(1)
        );
        // A process first seen while its bundle cannot be read says nothing.
        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, None);
        host.look(runs, None);
        assert_eq!(host.opened_within(100, Running::No, bundle("2.4.10")), None);
    }

    /// The application's own relauncher, or the system, was faster.
    #[test]
    fn an_application_that_came_back_is_not_opened() {
        let mut host = Host::new();
        let first = host.runs();
        host.look(first, bundle("2.4.3"));
        host.look(Running::No, bundle("2.4.10"));
        let back = host.runs();
        for _ in 0..50 {
            host.look(back, bundle("2.4.10"));
        }
        assert_eq!(host.opened_within(100, Running::No, bundle("2.4.10")), None);
    }

    /// A bundle whose signature was refused is not read again at every look,
    /// and another one is.
    #[test]
    fn a_refused_bundle_is_checked_once() {
        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        let looks = host.opened_within(20, Running::No, bundle("2.4.10"));
        assert_eq!(looks, Some(3));

        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        host.memory.note_refused(&bundle("2.4.10").unwrap());
        assert_eq!(host.opened_within(20, Running::No, bundle("2.4.10")), None);
        assert_eq!(
            host.opened_within(20, Running::No, bundle("2.5.0")),
            Some(3)
        );
    }

    /// A system that refuses is asked again, a few times.
    #[test]
    fn a_refused_request_is_tried_a_few_times() {
        let mut host = Host::new();
        let runs = host.runs();
        host.look(runs, bundle("2.4.3"));
        let mut tries = 0;
        for _ in 0..100 {
            if host.look(Running::No, bundle("2.4.10")) == Verdict::Open {
                host.memory.note_try(UID, "2.4.10");
                tries += 1;
            }
        }
        assert_eq!(tries, TRIES);
    }
}
