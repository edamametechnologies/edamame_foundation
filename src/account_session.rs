//! Starting a program for the account that owns a home directory.
//!
//! The helper (root on macOS and Linux, SYSTEM on Windows) and a posture
//! daemon running as root start programs on behalf of an account: its agent
//! CLI, a terminal for an interactive fix run, its file manager, its browser.
//! The account chose those programs (they come from its own directories and
//! settings), so they run with the account's own identity and never with the
//! privileged one:
//!
//! - **macOS and Linux.** The home must be the home directory of an existing
//!   user account, as the user database records it, and that account must not
//!   be root or a system account. A root process switches to that account's
//!   uid and primary gid. A process that is not root starts a program only for
//!   its own account.
//! - **Windows.** The home must be the profile directory of a user account
//!   (`ProfileList`). A process that is that account starts the program itself
//!   (a posture run by the user). A service starts it with the logon token of
//!   a session the account has open, in that session, found by the account
//!   and not by the console. With no session of the account the start is
//!   refused: it never falls back to the service's own identity.
//!
//! The decision also returns the home every later step uses (the CLI's
//! search, `HOME`, the working directory, the files written for the run): the
//! account's home from the user database or the profile list, never the path
//! the caller gave, which is read once, by the check. A path that changes
//! after the check (a link another account controls) cannot redirect the run.
//!
//! A process running elevated on Windows (posture started as administrator)
//! starts none of these programs: a program the account chose would run with
//! the administrator's full token. Neither does posture running as a service
//! (SYSTEM, LOCAL SERVICE, NETWORK SERVICE) or outside a signed-in session
//! (`own_start_refusal_by`): a page it opened would run with the service's
//! identity, in a session nobody sees.
//!
//! The helper's orders that read an account's files for the app (its agent
//! transcripts, its agent configuration, an instruction file, the file
//! manager's target) take the same home through [`account_home`]: the home
//! the user database records for a login account (macOS, Linux) or a user
//! account's profile directory (Windows), returned from the record. A
//! process that is not root reads only its own account's home; the launch
//! rule's "any directory this process owns" does not name an account's home.
//!
//! Root on Linux runs system programs by their absolute path in the system
//! directories (`linux_system_binary`), and hands a program it starts for an
//! account only those directories as its `PATH` (`linux_system_path`): a
//! directory counts only where root owns it and nobody else may write to it.
//!
//! The decisions are pure functions over facts read from the system, so each
//! refusal and each accepted case is unit-tested on every platform; the
//! system reads and the process starts sit in thin per-platform wrappers.
//!
//! Platform matrix: macOS, Linux and Windows run a privileged EDAMAME process
//! that starts these programs. iOS and Android start none, and the module is
//! not compiled there.

use std::fmt;
use std::path::{Path, PathBuf};

/// Why a program was not started for an account. The text is the error the
/// caller shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountRefusal {
    /// No home directory was given, so no account can be named.
    NoHome,
    /// The home directory could not be read.
    HomeUnreadable { home: String, reason: String },
    /// The home directory belongs to root.
    HomeOwnedByRoot { home: String },
    /// No account of the user database owns the home directory.
    NoAccountForOwner { home: String, uid: u32 },
    /// No account of the user database has this uid.
    UnknownUid { uid: u32 },
    /// The owner is a system account, not a person's.
    SystemAccount { account: String },
    /// The directory is not its owner's home directory.
    NotTheAccountsHome { home: String, account: String },
    /// The process runs as another account, and only a privileged process
    /// starts programs for an account other than its own.
    AnotherAccount { home: String },
    /// Windows: no user profile has this home directory.
    NoProfile { home: String },
    /// Windows: the profile belongs to a service identity.
    NotUserAccount { account: String },
    /// Windows: the account has no session open on this computer.
    NoSession { account: String },
    /// Windows: the account's sessions are all disconnected, and the program
    /// opens a window the person must see.
    SessionDisconnected { account: String },
    /// Windows: the process runs elevated (High integrity while UAC is on),
    /// and a program the account chose would run with the administrator's
    /// full token.
    Elevated,
    /// Windows: the process is not a person's own (a service identity, or a
    /// process outside any signed-in session), so a program it started itself
    /// would run as the service, in a session nobody sees.
    NotAUserProcess,
    /// Windows: the process may not start programs for another account, or
    /// the system refused to list the sessions.
    CannotActForAccount { account: String, reason: String },
    /// Linux: no user account has a graphical session open.
    NoGraphicalSession,
    /// Linux: several user accounts have one and none is in front at the
    /// computer's seat.
    SeveralGraphicalSessions,
}

impl fmt::Display for AccountRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => write!(
                f,
                "no home directory was given, so the program cannot be started for the account that owns it"
            ),
            Self::HomeUnreadable { home, reason } => {
                write!(f, "cannot read the home directory {home}: {reason}")
            }
            Self::HomeOwnedByRoot { home } => write!(
                f,
                "the home directory {home} belongs to root: programs are started only for a user account, never as root"
            ),
            Self::NoAccountForOwner { home, uid } => write!(
                f,
                "no account owns the home directory {home} (owner uid {uid})"
            ),
            Self::UnknownUid { uid } => write!(f, "no account has the uid {uid}"),
            Self::SystemAccount { account } => write!(
                f,
                "{account} is a system account: programs are started only for a user account"
            ),
            Self::NotTheAccountsHome { home, account } => write!(
                f,
                "{home} is not the home directory of its owner {account}"
            ),
            Self::AnotherAccount { home } => write!(
                f,
                "{home} belongs to another account than the one this process runs as"
            ),
            Self::NoProfile { home } => write!(
                f,
                "no user profile on this computer has the home directory {home}"
            ),
            Self::NotUserAccount { account } => write!(
                f,
                "{account} is not a user account: programs are started only for a user account"
            ),
            Self::NoSession { account } => write!(
                f,
                "{account} has no Windows session open on this computer: sign in to Windows as {account} and try again"
            ),
            Self::SessionDisconnected { account } => write!(
                f,
                "{account}'s Windows session is disconnected: reconnect to it and try again"
            ),
            Self::Elevated => write!(
                f,
                "this process runs elevated (as administrator): run EDAMAME Posture without elevation to use the agent assistant, the interactive fix run or the sign-in page"
            ),
            Self::NotAUserProcess => write!(
                f,
                "this process runs as a Windows service or outside a signed-in Windows session: run EDAMAME Posture from your own Windows session, without elevation, to use the agent assistant, the interactive fix run or the sign-in page"
            ),
            Self::CannotActForAccount { account, reason } => write!(
                f,
                "this process cannot start programs for {account}: {reason}"
            ),
            Self::NoGraphicalSession => write!(
                f,
                "no user account has a graphical session open on this computer"
            ),
            Self::SeveralGraphicalSessions => write!(
                f,
                "several user accounts have a graphical session open and none is active at the computer's seat, so it is not known whose desktop to use"
            ),
        }
    }
}

impl std::error::Error for AccountRefusal {}

/// What a started program shows to the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartKind {
    /// No window (the agent CLI's insight run): a disconnected session of the
    /// account will do.
    Background,
    /// A window the person must see (the fix run's terminal, the file
    /// manager): only a session they are connected to.
    Window,
}

/// A decided start: who the program runs as, and the home every later step
/// takes (the CLI's search, `HOME`, the working directory, the files written
/// for the run). The home comes from the decision, never from the caller's
/// path. `None` only when no home was given and the process runs as itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch<R> {
    pub run_as: R,
    pub home: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// macOS and Linux
// ---------------------------------------------------------------------------

/// The first uid the platform gives to a person's account. macOS numbers user
/// accounts from 501 and keeps the uids below 500 for its own services; Linux
/// distributions start user accounts at `UID_MIN`, 1000.
#[cfg(any(unix, test))]
#[cfg(target_os = "macos")]
const FIRST_LOGIN_UID: u32 = 500;
#[cfg(any(unix, test))]
#[cfg(not(target_os = "macos"))]
const FIRST_LOGIN_UID: u32 = 1000;

/// `nobody` on Linux.
#[cfg(any(unix, test))]
const NOBODY_UID: u32 = 65_534;

/// `nobody` on macOS is -2; -1 is no uid at all.
#[cfg(any(unix, test))]
const HIGHEST_RESERVED_UIDS: u32 = 4_294_967_294;

/// Whether `uid` is a person's account rather than root, a system account or
/// `nobody`.
#[cfg(any(unix, test))]
pub fn is_login_account_uid(uid: u32) -> bool {
    uid >= FIRST_LOGIN_UID && uid != NOBODY_UID && uid < HIGHEST_RESERVED_UIDS
}

/// The account a program started for a home runs as.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixAccount {
    pub uid: u32,
    /// The account's primary group from the user database.
    pub gid: u32,
    pub name: String,
    /// The account's home directory.
    pub home: PathBuf,
}

/// Who a program started for a home runs as on macOS and Linux.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixRunAs {
    /// The process is not root and the home is its own: it starts the
    /// program as itself.
    Process,
    /// The process is root: the program switches to this account.
    Account(UnixAccount),
}

/// What the user database says about one account.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountRecord {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) name: String,
    pub(crate) home_dir: PathBuf,
}

/// What the system says about a home directory and its owner.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HomeFacts {
    /// The uid that owns the directory.
    pub(crate) owner_uid: u32,
    /// The user database's record for that uid.
    pub(crate) owner: Option<AccountRecord>,
    /// Whether the directory and the record's home directory are the same
    /// directory (one device and inode, whatever the names: a link, or a
    /// macOS firmlink, which resolving the links leaves apart).
    pub(crate) home_is_owners_home: bool,
    /// The directory with every link resolved, as the check saw it.
    pub(crate) resolved: PathBuf,
}

/// The rule, without the system calls. `facts` is `None` exactly when `home`
/// is. `euid` is the process's effective uid. The returned home is the
/// account's from the user database (root), or the directory as the check
/// resolved it (a process that is not root, acting for itself): never the
/// caller's path.
#[cfg(any(unix, test))]
pub(crate) fn decide_unix_launch(
    home: Option<&Path>,
    facts: Option<&HomeFacts>,
    euid: u32,
) -> Result<Launch<UnixRunAs>, AccountRefusal> {
    let (Some(home), Some(facts)) = (home, facts) else {
        // No account named: only a process that is not root may go on, as
        // itself.
        return if euid == 0 {
            Err(AccountRefusal::NoHome)
        } else {
            Ok(Launch {
                run_as: UnixRunAs::Process,
                home: None,
            })
        };
    };
    let shown = home.display().to_string();
    if facts.owner_uid == 0 {
        return Err(AccountRefusal::HomeOwnedByRoot { home: shown });
    }
    if euid != 0 {
        // A process that is not root cannot change identity: it starts a
        // program only for its own account.
        return if facts.owner_uid == euid {
            Ok(Launch {
                run_as: UnixRunAs::Process,
                home: Some(facts.resolved.clone()),
            })
        } else {
            Err(AccountRefusal::AnotherAccount { home: shown })
        };
    }
    let owner = login_account_of_home(home, facts)?;
    Ok(Launch {
        run_as: UnixRunAs::Account(UnixAccount {
            uid: owner.uid,
            gid: owner.gid,
            name: owner.name.clone(),
            home: owner.home_dir.clone(),
        }),
        home: Some(owner.home_dir.clone()),
    })
}

/// The login account whose home `home` is: the user database has a record
/// for the directory's owner, the owner is neither root, a system account
/// nor `nobody`, and the directory is the home that record names.
#[cfg(any(unix, test))]
fn login_account_of_home<'a>(
    home: &Path,
    facts: &'a HomeFacts,
) -> Result<&'a AccountRecord, AccountRefusal> {
    let shown = home.display().to_string();
    let owner = facts
        .owner
        .as_ref()
        .filter(|record| record.uid == facts.owner_uid)
        .ok_or(AccountRefusal::NoAccountForOwner {
            home: shown.clone(),
            uid: facts.owner_uid,
        })?;
    if !is_login_account_uid(owner.uid) {
        return Err(AccountRefusal::SystemAccount {
            account: owner.name.clone(),
        });
    }
    if !facts.home_is_owners_home {
        return Err(AccountRefusal::NotTheAccountsHome {
            home: shown,
            account: owner.name.clone(),
        });
    }
    Ok(owner)
}

/// The home an order that reads an account's files works in, without the
/// system calls: the launch rule ([`decide_unix_launch`]: never a home root
/// owns, and for a process that is not root only its own account's), and
/// then, whoever reads, the home the user database records for a login
/// account. The launch rule lets a process that is not root act for itself
/// in any directory it owns; such a directory names no account's home. The
/// returned home is the record's, never the caller's path.
#[cfg(any(unix, test))]
pub(crate) fn decide_unix_account_home(
    home: &Path,
    facts: &HomeFacts,
    euid: u32,
) -> Result<PathBuf, AccountRefusal> {
    decide_unix_launch(Some(home), Some(facts), euid)?;
    login_account_of_home(home, facts).map(|record| record.home_dir.clone())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn account_record(uid: u32) -> Option<AccountRecord> {
    use uzers::os::unix::UserExt;
    uzers::get_user_by_uid(uid).map(|user| AccountRecord {
        uid: user.uid(),
        gid: user.primary_group_id(),
        name: user.name().to_string_lossy().to_string(),
        home_dir: user.home_dir().to_path_buf(),
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn home_facts(home: &Path) -> Result<HomeFacts, AccountRefusal> {
    use std::os::unix::fs::MetadataExt;
    let unreadable = |e: std::io::Error| AccountRefusal::HomeUnreadable {
        home: home.display().to_string(),
        reason: e.to_string(),
    };
    let metadata = std::fs::metadata(home).map_err(unreadable)?;
    let owner_uid = metadata.uid();
    let resolved = home.canonicalize().map_err(unreadable)?;
    let owner = account_record(owner_uid);
    // The same directory: one file system object, whatever the name. On
    // macOS `/Users/x` and `/System/Volumes/Data/Users/x` are one directory
    // through a firmlink, which resolving the links does not unify.
    let home_is_owners_home = owner.as_ref().is_some_and(|record| {
        std::fs::metadata(&record.home_dir)
            .is_ok_and(|owners| owners.dev() == metadata.dev() && owners.ino() == metadata.ino())
    });
    Ok(HomeFacts {
        owner_uid,
        owner,
        home_is_owners_home,
        resolved,
    })
}

/// Who a program started for `home` runs as and the home it uses, or why it
/// is not started.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn unix_launch(home: Option<&Path>) -> Result<Launch<UnixRunAs>, AccountRefusal> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let facts = match home {
        Some(home) => Some(home_facts(home)?),
        None => None,
    };
    decide_unix_launch(home, facts.as_ref(), euid)
}

/// The home the helper's orders that read an account's files work in
/// ([`decide_unix_account_home`]): the user database's home of the login
/// account that owns `home`, or why `home` is not one.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn account_home(home: &Path) -> Result<PathBuf, AccountRefusal> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    decide_unix_account_home(home, &home_facts(home)?, euid)
}

/// Who a program started for a home runs as on this platform.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub type RunAs = UnixRunAs;

/// A decided start on this platform.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub type AccountLaunch = Launch<RunAs>;

/// Who a program started for `home` runs as and the home every later step
/// uses, or why it is not started. `kind` matters on Windows only: on macOS
/// `open` fails for an account with no desktop session shown, and Linux has
/// no disconnected desktop session the hand-off could pick.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn launch_for_home(
    home: Option<&Path>,
    kind: StartKind,
) -> Result<AccountLaunch, AccountRefusal> {
    let _ = kind;
    unix_launch(home)
}

/// macOS: `/usr/bin/open` as the account, in its GUI session. Root enters
/// the account's session with `launchctl asuser`, which keeps root's own
/// identity, and becomes the account with `sudo -H -u`, so the opened app
/// gets the account's `HOME` rather than root's; a process that is the
/// account runs `open` itself.
#[cfg(target_os = "macos")]
pub fn macos_open_command(run_as: &UnixRunAs) -> std::process::Command {
    match run_as {
        UnixRunAs::Account(account) => {
            let mut command = std::process::Command::new("/bin/launchctl");
            command
                .arg("asuser")
                .arg(account.uid.to_string())
                .arg("/usr/bin/sudo")
                .arg("-H")
                .arg("-u")
                .arg(&account.name)
                .arg("--")
                .arg("/usr/bin/open");
            command
        }
        UnixRunAs::Process => std::process::Command::new("/usr/bin/open"),
    }
}

/// macOS: the error when `open` refused the request, typically because the
/// account has no desktop session to show it in.
#[cfg(target_os = "macos")]
pub fn macos_open_failure(run_as: &UnixRunAs, status: std::process::ExitStatus) -> String {
    match run_as {
        UnixRunAs::Account(account) => format!(
            "no desktop session of {name} accepted the request (open exited with {status}): {name} must be signed in at the screen",
            name = account.name
        ),
        UnixRunAs::Process => format!(
            "the desktop session did not accept the request (open exited with {status})"
        ),
    }
}

/// The system directories, in `PATH` order. Each counts only where root owns
/// it and nobody else may write to it ([`root_only`]): the `/usr/local` pair
/// belongs to whoever installs software there, which on some machines is an
/// account.
#[cfg(any(target_os = "linux", test))]
const LINUX_SYSTEM_DIRS: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Whether a file or directory with this owner and mode is root's alone:
/// owned by root, and writable by neither its group nor anyone else.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn root_only(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// The system directories `keep` accepts, in `PATH` order.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn system_dirs_where(keep: impl Fn(&str) -> bool) -> Vec<&'static str> {
    LINUX_SYSTEM_DIRS
        .into_iter()
        .filter(|dir| keep(dir))
        .collect()
}

/// Whether `path` is a directory (`dir`) or a file that is root's alone.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn is_root_only(path: &Path, dir: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).is_ok_and(|meta| {
        let kind = if dir { meta.is_dir() } else { meta.is_file() };
        kind && root_only(meta.uid(), meta.mode())
    })
}

/// Linux: the system directories of this machine that are root's alone.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub fn linux_system_dirs() -> Vec<&'static str> {
    system_dirs_where(|dir| is_root_only(Path::new(dir), true))
}

/// Linux: the `PATH` of a program root starts for an account (the browser,
/// the terminal, the file manager): the system directories only, never one
/// taken from a process.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub fn linux_system_path() -> String {
    linux_system_dirs().join(":")
}

/// Linux: the absolute path of a system program, looked up only in the
/// system directories and only as a file root alone may change, never
/// through the process's `PATH` (a root process started with `sudo -E` keeps
/// the user's).
#[cfg(any(target_os = "linux", all(test, unix)))]
pub fn linux_system_binary(name: &str) -> Option<PathBuf> {
    linux_system_dirs()
        .into_iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|candidate| is_root_only(candidate, false))
}

// ---------------------------------------------------------------------------
// Linux: the graphical session a root daemon opens a page in
// ---------------------------------------------------------------------------

/// The session variables forwarded from the account's own process, in the
/// order they are passed. Nothing else of that process's environment is.
#[cfg(any(target_os = "linux", test))]
pub const LINUX_SESSION_VARIABLES: [&str; 5] = [
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
];

/// Whether `value` is a well-formed value of the session variable `name` for
/// the account `uid`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn valid_session_value(name: &str, value: &str, uid: u32) -> bool {
    let no_parent = |v: &str| !v.split('/').any(|part| part == "..");
    let printable = |v: &str| !v.chars().any(char::is_control);
    match name {
        // [host]:display[.screen]
        "DISPLAY" => {
            let Some((host, rest)) = value.rsplit_once(':') else {
                return false;
            };
            let (display, screen) = match rest.split_once('.') {
                Some((display, screen)) => (display, Some(screen)),
                None => (rest, None),
            };
            let digits =
                |s: &str| !s.is_empty() && s.len() <= 6 && s.bytes().all(|b| b.is_ascii_digit());
            value.len() <= 64
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                && digits(display)
                && screen.is_none_or(digits)
        }
        // A socket name under XDG_RUNTIME_DIR, or a path to one.
        "WAYLAND_DISPLAY" => {
            !value.is_empty()
                && value.len() <= 255
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
                && no_parent(value)
        }
        "XAUTHORITY" => {
            value.starts_with('/') && value.len() <= 4096 && printable(value) && no_parent(value)
        }
        "DBUS_SESSION_BUS_ADDRESS" => {
            value.starts_with("unix:") && value.len() <= 1024 && printable(value)
        }
        // The account's own runtime directory, as logind creates it.
        "XDG_RUNTIME_DIR" => value == format!("/run/user/{uid}"),
        _ => false,
    }
}

/// The session variables to forward from one process environment: the valid
/// values of [`LINUX_SESSION_VARIABLES`], in that order.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn session_env_from_environ(
    environ: &[(String, String)],
    uid: u32,
) -> Vec<(String, String)> {
    LINUX_SESSION_VARIABLES
        .iter()
        .filter_map(|name| {
            environ
                .iter()
                .find(|(key, _)| key == name)
                .filter(|(_, value)| valid_session_value(name, value, uid))
                .map(|(key, value)| (key.clone(), value.clone()))
        })
        .collect()
}

/// The account whose graphical session a page opens in:
///
/// 1. The account of the session active at the computer's seat (`seat0`),
///    when it is a user account: the person in front of the screen.
/// 2. Otherwise the one user account that has a process with a display
///    (a remote desktop, a seat-less session). Several such accounts and no
///    active seat session: refused, since nothing says whose desktop it is.
///
/// Root and system accounts are never chosen. `display_uids` lists the uid of
/// every process whose environment has `DISPLAY` or `WAYLAND_DISPLAY`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn pick_graphical_uid(
    seat_uid: Option<u32>,
    display_uids: &[u32],
) -> Result<u32, AccountRefusal> {
    if let Some(uid) = seat_uid.filter(|uid| is_login_account_uid(*uid)) {
        return Ok(uid);
    }
    let mut uids: Vec<u32> = display_uids
        .iter()
        .copied()
        .filter(|uid| is_login_account_uid(*uid))
        .collect();
    uids.sort_unstable();
    uids.dedup();
    match uids.as_slice() {
        [uid] => Ok(*uid),
        [] => Err(AccountRefusal::NoGraphicalSession),
        _ => Err(AccountRefusal::SeveralGraphicalSessions),
    }
}

/// Of the chosen account's processes with a display, the environment that
/// carries the most valid session variables; the lowest pid on a tie, so the
/// choice does not depend on the order `/proc` lists them in.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn pick_session_env(
    candidates: &[(u32, Vec<(String, String)>)],
) -> Vec<(String, String)> {
    candidates
        .iter()
        .max_by(|(pid_a, env_a), (pid_b, env_b)| {
            env_a.len().cmp(&env_b.len()).then(pid_b.cmp(pid_a))
        })
        .map(|(_, env)| env.clone())
        .unwrap_or_default()
}

/// The user of a `loginctl show-session -p User -p Class -p Active` answer,
/// when it is an active user session.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_seat_session(text: &str) -> Option<u32> {
    let mut user = None;
    let mut class_user = false;
    let mut active = false;
    for line in text.lines() {
        match line.split_once('=') {
            Some(("User", v)) => user = v.trim().parse::<u32>().ok(),
            Some(("Class", v)) => class_user = v.trim() == "user",
            Some(("Active", v)) => active = v.trim().eq_ignore_ascii_case("yes"),
            _ => {}
        }
    }
    user.filter(|_| class_user && active)
}

/// A user account's graphical session, for a root process that opens a page
/// in it.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct GraphicalSession {
    /// The account the browser runs as (from the user database).
    pub account: UnixAccount,
    /// The validated session variables to give it.
    pub env: Vec<(String, String)>,
}

#[cfg(target_os = "linux")]
fn seat0_active_uid() -> Option<u32> {
    let loginctl = linux_system_binary("loginctl")?;
    let out = std::process::Command::new(&loginctl)
        .args(["show-seat", "seat0", "-p", "ActiveSession", "--value"])
        .output()
        .ok()?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let out = std::process::Command::new(&loginctl)
        .args([
            "show-session",
            &id,
            "-p",
            "User",
            "-p",
            "Class",
            "-p",
            "Active",
        ])
        .output()
        .ok()?;
    parse_seat_session(&String::from_utf8_lossy(&out.stdout))
}

/// (pid, uid, environment) of every user account's process that has a
/// display. A process whose real and effective uids differ is skipped.
#[cfg(target_os = "linux")]
fn display_processes() -> Vec<(u32, u32, Vec<(String, String)>)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        let Ok(status) = std::fs::read_to_string(path.join("status")) else {
            continue;
        };
        let Some(uids) = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .map(|rest| {
                rest.split_whitespace()
                    .filter_map(|v| v.parse::<u32>().ok())
                    .collect::<Vec<u32>>()
            })
        else {
            continue;
        };
        let (Some(&real), Some(&effective)) = (uids.first(), uids.get(1)) else {
            continue;
        };
        if real != effective || !is_login_account_uid(real) {
            continue;
        }
        let Ok(bytes) = std::fs::read(path.join("environ")) else {
            continue;
        };
        let environ: Vec<(String, String)> = bytes
            .split(|b| *b == 0)
            .filter_map(|chunk| {
                let entry = std::str::from_utf8(chunk).ok()?;
                let (key, value) = entry.split_once('=')?;
                Some((key.to_string(), value.to_string()))
            })
            .collect();
        if environ
            .iter()
            .any(|(key, _)| key == "DISPLAY" || key == "WAYLAND_DISPLAY")
        {
            found.push((pid, real, environ));
        }
    }
    found
}

/// The graphical session a root process opens a page in: the account from
/// [`pick_graphical_uid`] and the user database, the session variables from
/// that account's own processes ([`pick_session_env`]).
#[cfg(target_os = "linux")]
pub fn linux_graphical_session() -> Result<GraphicalSession, AccountRefusal> {
    let processes = display_processes();
    let display_uids: Vec<u32> = processes.iter().map(|(_, uid, _)| *uid).collect();
    let uid = pick_graphical_uid(seat0_active_uid(), &display_uids)?;
    let record = account_record(uid).ok_or(AccountRefusal::UnknownUid { uid })?;
    let candidates: Vec<(u32, Vec<(String, String)>)> = processes
        .iter()
        .filter(|(_, owner, _)| *owner == uid)
        .map(|(pid, _, environ)| (*pid, session_env_from_environ(environ, uid)))
        .collect();
    Ok(GraphicalSession {
        account: UnixAccount {
            uid: record.uid,
            gid: record.gid,
            name: record.name,
            home: record.home_dir,
        },
        env: pick_session_env(&candidates),
    })
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/// The High mandatory integrity level (`S-1-16-12288`).
#[cfg(any(target_os = "windows", test))]
pub(crate) const SECURITY_MANDATORY_HIGH_RID: u32 = 0x3000;

/// Whether a token at integrity `rid` (`None`: unknown) is elevated while
/// `EnableLUA` holds `enable_lua` (`None`: absent, UAC on by default).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn elevated_by(rid: Option<u32>, enable_lua: Option<u32>) -> bool {
    let Some(rid) = rid else {
        return true;
    };
    rid >= SECURITY_MANDATORY_HIGH_RID && enable_lua.is_none_or(|value| value != 0)
}

/// The last sub-authority of a binary SID (the level of a mandatory label,
/// the RID of an account), `None` when the SID is malformed.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn last_sub_authority(sid: &[u8]) -> Option<u32> {
    let count = *sid.get(1)? as usize;
    if count == 0 || sid.len() != 8 + 4 * count {
        return None;
    }
    let at = 8 + 4 * (count - 1);
    Some(u32::from_le_bytes([
        sid[at],
        sid[at + 1],
        sid[at + 2],
        sid[at + 3],
    ]))
}

/// Whether a binary SID names a user account: a local or domain account
/// (`S-1-5-21-<domain>-<rid>`) or a Microsoft Entra account
/// (`S-1-12-1-<4 parts>`). Service identities (SYSTEM `S-1-5-18`, LOCAL
/// SERVICE, NETWORK SERVICE, the `S-1-5-80` service SIDs) are not.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_user_account_sid(sid: &[u8]) -> bool {
    // Revision (1 byte), sub-authority count (1), identifier authority (6,
    // big endian), then the sub-authorities (4 bytes each, little endian).
    if sid.len() < 12 || sid[0] != 1 {
        return false;
    }
    let count = sid[1] as usize;
    if count != 5 || sid.len() != 8 + 4 * count {
        return false;
    }
    let authority = sid[2..8]
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let first = u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]);
    matches!((authority, first), (5, 21) | (12, 1))
}

/// Why a Windows process may not start a program the account chose as
/// itself, nor open a page itself: `own_sid` is its user, `own_session` its
/// session (`None`: unknown) and `own_elevated` whether it runs elevated.
/// A service identity (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, a service SID)
/// is refused whatever UAC's state: with UAC off SYSTEM does not count as
/// elevated, and a page it opened would run as SYSTEM. So is any process in
/// session 0, where services run and no person signs in, and a process whose
/// session is unknown. Posture calls it before the agent CLI, the interactive
/// fix run, the file manager and the browser; the helper, which starts those
/// for the account with the token of the account's own session, does not.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn own_start_refusal_by(
    own_sid: Option<&[u8]>,
    own_session: Option<u32>,
    own_elevated: bool,
) -> Option<AccountRefusal> {
    if !own_sid.is_some_and(is_user_account_sid) || own_session.is_none_or(|id| id == 0) {
        return Some(AccountRefusal::NotAUserProcess);
    }
    own_elevated.then_some(AccountRefusal::Elevated)
}

/// What a Windows process does for a home, before any session is looked up.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsDecision {
    /// The process is the account: it starts the program itself.
    Process,
    /// The program needs the logon token of a session the account has open.
    NeedsSession,
}

/// The Windows rule, without the system calls. `own_sid` is the process's
/// user and `own_elevated` whether its token is elevated; `account` is the
/// (name, SID) of the profile whose directory is `home`, `None` when no
/// profile has it. A process that would start the program itself refuses
/// when it runs elevated: the program, which the account chose, would get the
/// administrator's full token.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decide_windows_run_as(
    home: Option<&Path>,
    own_sid: Option<&[u8]>,
    own_elevated: bool,
    account: Option<(&str, &[u8])>,
) -> Result<WindowsDecision, AccountRefusal> {
    let as_itself = || {
        if own_elevated {
            Err(AccountRefusal::Elevated)
        } else {
            Ok(WindowsDecision::Process)
        }
    };
    let Some(home) = home else {
        // No account named: only a process that is itself a user account may
        // go on, as itself.
        return match own_sid {
            Some(sid) if is_user_account_sid(sid) => as_itself(),
            _ => Err(AccountRefusal::NoHome),
        };
    };
    let sid = decide_windows_account(home, account)?;
    if own_sid == Some(sid) {
        return as_itself();
    }
    Ok(WindowsDecision::NeedsSession)
}

/// Whether `home` is a user account's profile directory: `account` is the
/// (name, SID) of the profile whose directory it is, `None` when no profile
/// has it. Returns the account's SID.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decide_windows_account<'a>(
    home: &Path,
    account: Option<(&str, &'a [u8])>,
) -> Result<&'a [u8], AccountRefusal> {
    let (name, sid) = account.ok_or_else(|| AccountRefusal::NoProfile {
        home: home.display().to_string(),
    })?;
    if !is_user_account_sid(sid) {
        return Err(AccountRefusal::NotUserAccount {
            account: name.to_string(),
        });
    }
    Ok(sid)
}

/// The refusal when no session of the account could be used: the system
/// refused the process the right to take another account's token (`denied`),
/// the account has sessions but all are disconnected and a window must be
/// seen (`disconnected_only`), or it has no session.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn no_session_refusal(
    account: &str,
    denied: Option<String>,
    disconnected_only: bool,
) -> AccountRefusal {
    match denied {
        Some(reason) => AccountRefusal::CannotActForAccount {
            account: account.to_string(),
            reason,
        },
        None if disconnected_only => AccountRefusal::SessionDisconnected {
            account: account.to_string(),
        },
        None => AccountRefusal::NoSession {
            account: account.to_string(),
        },
    }
}

/// A session whose logon token is the account's.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionCandidate {
    pub(crate) id: u32,
    /// Signed in and connected (a disconnected session is not).
    pub(crate) active: bool,
    /// The session attached to the physical console.
    pub(crate) console: bool,
}

/// Of the account's own sessions, the one a program starts in: an active
/// session first, then the console's, then the lowest id. A window opens only
/// in a session the person is connected to; a program with no window may use
/// a disconnected one. `None` when no session qualifies.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn pick_session(candidates: &[SessionCandidate], kind: StartKind) -> Option<u32> {
    candidates
        .iter()
        .filter(|session| session.active || kind == StartKind::Background)
        .min_by_key(|session| (!session.active, !session.console, session.id))
        .map(|session| session.id)
}

/// One argument quoted the way `CommandLineToArgvW` and the C runtime read
/// it back.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_string();
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat_n('\\', backslashes));
                quoted.push(c);
                backslashes = 0;
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

/// The application and command line that start `program` with `args`. A
/// batch file (`.cmd`, `.bat`, as npm installs its command shims) runs
/// through `cmd.exe` from `system_dir`, explicitly, with AutoRun and delayed
/// expansion off; its path and arguments must then hold nothing `cmd.exe`
/// would read as syntax.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn windows_command_line(
    program: &Path,
    args: &[String],
    system_dir: &Path,
) -> Result<(PathBuf, String), String> {
    let program_text = program.to_string_lossy();
    let is_batch = program
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"));
    if !is_batch {
        let mut line = quote_windows_arg(&program_text);
        for arg in args {
            line.push(' ');
            line.push_str(&quote_windows_arg(arg));
        }
        return Ok((program.to_path_buf(), line));
    }
    if program_text.contains(['"', '%', '\r', '\n']) {
        return Err(format!(
            "the batch file path {program_text} holds a character cmd.exe would interpret"
        ));
    }
    let plain = |arg: &str| {
        arg.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '=' | ':' | '/'))
    };
    if let Some(arg) = args.iter().find(|arg| !plain(arg)) {
        return Err(format!(
            "the argument {arg:?} holds a character cmd.exe would interpret"
        ));
    }
    let mut inner = format!("\"{program_text}\"");
    for arg in args {
        inner.push(' ');
        inner.push_str(if arg.is_empty() { "\"\"" } else { arg });
    }
    Ok((
        system_dir.join("cmd.exe"),
        format!("cmd.exe /d /v:off /s /c \"{inner}\""),
    ))
}

/// A path without the `\\?\` prefix `canonicalize` gives on Windows, for
/// programs (Explorer) that do not read it: `\\?\C:\x` is `C:\x` and
/// `\\?\UNC\server\share` is `\\server\share`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn without_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match path.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        _ => path.to_string(),
    }
}

#[cfg(target_os = "windows")]
pub use win::{
    account_home, own_start_refusal, process_elevated, run_in_session_captured, spawn_in_session,
    system_dir, windows_dir, windows_launch, CaptureError, Captured, SessionToken, WindowsRunAs,
};

/// Who a program started for a home runs as on this platform.
#[cfg(target_os = "windows")]
pub type RunAs = WindowsRunAs;

/// A decided start on this platform.
#[cfg(target_os = "windows")]
pub type AccountLaunch = Launch<RunAs>;

/// Who a program started for `home` runs as and the home every later step
/// uses (the profile's directory from the profile list), or why it is not
/// started. A [`StartKind::Window`] start needs a session the person is
/// connected to.
#[cfg(target_os = "windows")]
pub fn launch_for_home(
    home: Option<&Path>,
    kind: StartKind,
) -> Result<AccountLaunch, AccountRefusal> {
    win::windows_launch(home, kind)
}

#[cfg(target_os = "windows")]
mod win {
    use super::{
        decide_windows_account, decide_windows_run_as, no_session_refusal, pick_session,
        AccountRefusal, Launch, SessionCandidate, StartKind, WindowsDecision,
    };
    use std::ffi::{c_void, OsStr};
    use std::io::{Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use windows::core::{HRESULT, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        SetHandleInformation, ERROR_PRIVILEGE_NOT_HELD, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
    };
    use windows::Win32::Security::{
        DuplicateTokenEx, GetLengthSid, GetTokenInformation, SecurityImpersonation,
        TokenIntegrityLevel, TokenPrimary, TokenUser, TOKEN_ALL_ACCESS, TOKEN_MANDATORY_LABEL,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSActive, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory,
        WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE,
        WTS_SESSION_INFOW,
    };
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess,
        GetCurrentProcessId, GetExitCodeProcess, InitializeProcThreadAttributeList,
        OpenProcessToken, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
        CREATE_NEW_CONSOLE, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
        EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_CREATION_FLAGS,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES,
        STARTUPINFOEXW, STARTUPINFOW,
    };
    use windows::Win32::UI::Shell::{
        FOLDERID_System, FOLDERID_Windows, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };

    /// The primary logon token of a session the account has open.
    pub struct SessionToken {
        token: OwnedHandle,
        /// The session the program starts in.
        pub session_id: u32,
    }

    impl SessionToken {
        fn handle(&self) -> HANDLE {
            HANDLE(self.token.as_raw_handle())
        }
    }

    impl std::fmt::Debug for WindowsRunAs {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Process => write!(f, "Process"),
                Self::Session { account, token } => {
                    write!(f, "Session({account}, session {})", token.session_id)
                }
            }
        }
    }

    /// Who a program started for a home runs as on Windows.
    pub enum WindowsRunAs {
        /// The process is that account (a posture run by the user): it starts
        /// the program itself.
        Process,
        /// The process is a service: the program starts with the token of a
        /// session the account has open, in that session.
        Session {
            /// `DOMAIN\name`, for messages.
            account: String,
            token: SessionToken,
        },
    }

    fn owned(handle: HANDLE) -> OwnedHandle {
        // SAFETY: called once per handle a successful call just returned to
        // this process; the OwnedHandle closes it.
        unsafe { OwnedHandle::from_raw_handle(handle.0 as RawHandle) }
    }

    fn wide(text: &OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The binary SID of a token's user.
    fn token_user_sid(token: HANDLE) -> Option<Vec<u8>> {
        let mut size = 0u32;
        // SAFETY: a size query; nothing is written but `size`.
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut size) };
        if size == 0 {
            return None;
        }
        // u64 units keep the TOKEN_USER (which holds a pointer) aligned.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: the buffer holds at least `size` bytes.
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr() as *mut c_void),
                size,
                &mut size,
            )
        }
        .ok()?;
        // SAFETY: the call above filled a TOKEN_USER whose SID points into
        // the same buffer, which outlives these reads.
        unsafe {
            let user = &*(buffer.as_ptr() as *const TOKEN_USER);
            let length = GetLengthSid(user.User.Sid) as usize;
            Some(std::slice::from_raw_parts(user.User.Sid.0 as *const u8, length).to_vec())
        }
    }

    fn process_sid() -> Option<Vec<u8>> {
        let mut token = HANDLE::default();
        // SAFETY: the current-process pseudo handle needs no closing; the
        // token is owned below.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
        let token = owned(token);
        token_user_sid(HANDLE(token.as_raw_handle()))
    }

    /// The account whose profile directory is `home`: (`DOMAIN\name`, SID,
    /// the profile directory as the profile list records it).
    fn account_for_home(home: &Path) -> Option<(String, Vec<u8>, PathBuf)> {
        use crate::agent_visibility::windows_account::{account_for_profile, profile_sid_bytes};
        let account = account_for_profile(home)?;
        let sid = profile_sid_bytes(&account.sid)?;
        let profile = crate::runner_cli::profile_path_from_sid(&account.sid)?;
        Some((account.qualified_name(), sid, profile))
    }

    /// The home the helper's orders that read an account's files work in:
    /// the profile list's directory of the user account whose profile `home`
    /// is, or why it is not one. No session is needed: nothing is started.
    pub fn account_home(home: &Path) -> Result<PathBuf, AccountRefusal> {
        let account = account_for_home(home);
        decide_windows_account(
            home,
            account
                .as_ref()
                .map(|(name, sid, _)| (name.as_str(), sid.as_slice())),
        )?;
        account
            .map(|(_, _, profile)| profile)
            .ok_or_else(|| AccountRefusal::NoProfile {
                home: home.display().to_string(),
            })
    }

    /// Whether this process runs elevated while UAC is on: its token's
    /// integrity is High or above (an administrator's process started "as
    /// administrator", or reached over SSH, which gives a High token that is
    /// not split). That is the boundary a program the account chose must not
    /// cross: any process of the account at Medium integrity can plant it.
    /// With UAC off every administrator process runs at High and there is no
    /// lower level to cross from. SYSTEM is above High too; the service never
    /// starts such a program as itself (the account's SID is not SYSTEM's).
    /// Unknown reads as elevated: such a process starts nothing.
    pub fn process_elevated() -> bool {
        super::elevated_by(
            process_integrity_rid(),
            crate::agent_visibility::windows_account::uac_policy().enable_lua,
        )
    }

    /// Why this process may not start a program the account chose as itself
    /// nor open a page itself ([`super::own_start_refusal_by`]), `None` when
    /// it may: posture asks before the agent CLI, the interactive fix run,
    /// the file manager and the browser.
    pub fn own_start_refusal() -> Option<AccountRefusal> {
        super::own_start_refusal_by(
            process_sid().as_deref(),
            process_session_id(),
            process_elevated(),
        )
    }

    /// The session this process runs in.
    fn process_session_id() -> Option<u32> {
        let mut session = 0u32;
        // SAFETY: GetCurrentProcessId has no preconditions; the call writes
        // one u32.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.ok()?;
        Some(session)
    }

    /// The integrity level of this process's token (the last sub-authority of
    /// its mandatory label).
    fn process_integrity_rid() -> Option<u32> {
        let mut token = HANDLE::default();
        // SAFETY: the current-process pseudo handle needs no closing; the
        // token is owned below.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
        let token = owned(token);
        let mut size = 0u32;
        // SAFETY: a size query; nothing is written but `size`.
        let _ = unsafe {
            GetTokenInformation(
                HANDLE(token.as_raw_handle()),
                TokenIntegrityLevel,
                None,
                0,
                &mut size,
            )
        };
        if size == 0 {
            return None;
        }
        // u64 units keep the TOKEN_MANDATORY_LABEL (which holds a pointer)
        // aligned.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: the buffer holds at least `size` bytes.
        unsafe {
            GetTokenInformation(
                HANDLE(token.as_raw_handle()),
                TokenIntegrityLevel,
                Some(buffer.as_mut_ptr() as *mut c_void),
                size,
                &mut size,
            )
        }
        .ok()?;
        // SAFETY: the call above filled a TOKEN_MANDATORY_LABEL whose SID
        // points into the same buffer, which outlives these reads.
        let sid = unsafe {
            let label = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
            let length = GetLengthSid(label.Label.Sid) as usize;
            std::slice::from_raw_parts(label.Label.Sid.0 as *const u8, length).to_vec()
        };
        super::last_sub_authority(&sid)
    }

    /// The token of a session the account has open ([`pick_session`]).
    fn session_token(
        account: &str,
        sid: &[u8],
        kind: StartKind,
    ) -> Result<SessionToken, AccountRefusal> {
        // SAFETY: no preconditions; u32::MAX when no session is attached.
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: the API allocates `info` (freed below) holding `count`
        // entries.
        unsafe {
            WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut info, &mut count)
        }
        .map_err(|e| AccountRefusal::CannotActForAccount {
            account: account.to_string(),
            reason: format!("the sessions could not be listed: {e}"),
        })?;
        let sessions: Vec<(u32, bool)> = if info.is_null() {
            Vec::new()
        } else {
            // SAFETY: `info` holds `count` entries until it is freed.
            unsafe { std::slice::from_raw_parts(info, count as usize) }
                .iter()
                .filter(|s| s.State == WTSActive || s.State == WTSDisconnected)
                .map(|s| (s.SessionId, s.State == WTSActive))
                .collect()
        };
        if !info.is_null() {
            // SAFETY: allocated by WTSEnumerateSessionsW above, freed once.
            unsafe { WTSFreeMemory(info as *mut c_void) };
        }
        let privilege_missing = HRESULT::from_win32(ERROR_PRIVILEGE_NOT_HELD.0);
        let mut matching: Vec<(SessionCandidate, OwnedHandle)> = Vec::new();
        let mut denied: Option<String> = None;
        for (id, active) in sessions {
            let mut token = HANDLE::default();
            // SAFETY: `token` outlives the call; a successful call returns a
            // token this process owns.
            match unsafe { WTSQueryUserToken(id, &mut token) } {
                Ok(()) => {
                    let token = owned(token);
                    if token_user_sid(HANDLE(token.as_raw_handle())).as_deref() == Some(sid) {
                        let candidate = SessionCandidate {
                            id,
                            active,
                            console: id == console,
                        };
                        matching.push((candidate, token));
                    }
                }
                Err(e) if e.code() == privilege_missing => denied = Some(e.message()),
                Err(_) => {}
            }
        }
        let candidates: Vec<SessionCandidate> = matching.iter().map(|(c, _)| *c).collect();
        let Some(chosen) = pick_session(&candidates, kind) else {
            return Err(no_session_refusal(account, denied, !candidates.is_empty()));
        };
        let Some((_, user_token)) = matching.into_iter().find(|(c, _)| c.id == chosen) else {
            return Err(AccountRefusal::NoSession {
                account: account.to_string(),
            });
        };
        let mut primary = HANDLE::default();
        // SAFETY: `user_token` is a valid token handle; a successful call
        // returns a new primary token this process owns.
        unsafe {
            DuplicateTokenEx(
                HANDLE(user_token.as_raw_handle()),
                TOKEN_ALL_ACCESS,
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        }
        .map_err(|e| AccountRefusal::CannotActForAccount {
            account: account.to_string(),
            reason: format!("the session token could not be duplicated: {e}"),
        })?;
        Ok(SessionToken {
            token: owned(primary),
            session_id: chosen,
        })
    }

    /// Who a program started for `home` runs as and the home every later
    /// step uses (the profile list's directory), or why it is not started.
    pub fn windows_launch(
        home: Option<&Path>,
        kind: StartKind,
    ) -> Result<Launch<WindowsRunAs>, AccountRefusal> {
        let own = process_sid();
        let account = home.and_then(account_for_home);
        let decision = decide_windows_run_as(
            home,
            own.as_deref(),
            process_elevated(),
            account
                .as_ref()
                .map(|(name, sid, _)| (name.as_str(), sid.as_slice())),
        )?;
        match (decision, account) {
            (WindowsDecision::NeedsSession, Some((account, sid, profile))) => {
                let token = session_token(&account, &sid, kind)?;
                Ok(Launch {
                    run_as: WindowsRunAs::Session { account, token },
                    home: Some(profile),
                })
            }
            // The decision needs a session only for a profile's account.
            (WindowsDecision::NeedsSession, None) => Err(AccountRefusal::NoHome),
            (WindowsDecision::Process, account) => Ok(Launch {
                run_as: WindowsRunAs::Process,
                home: account.map(|(_, _, profile)| profile),
            }),
        }
    }

    /// A known folder of the system, from the shell API rather than the
    /// environment (a process started by a user inherits that user's
    /// `SystemRoot`).
    fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
        // SAFETY: the API returns a CoTaskMem string, freed below.
        let path = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.ok()?;
        // SAFETY: a NUL-terminated string the API returned.
        let text = unsafe { path.to_string() }.ok();
        // SAFETY: allocated by SHGetKnownFolderPath, freed once.
        unsafe { CoTaskMemFree(Some(path.0 as *const c_void)) };
        text.map(PathBuf::from)
    }

    /// The Windows directory, from the system.
    pub fn windows_dir() -> PathBuf {
        known_folder(&FOLDERID_Windows).unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    }

    /// The System32 directory, from the system.
    pub fn system_dir() -> PathBuf {
        known_folder(&FOLDERID_System).unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"))
    }

    /// The account's own environment block, destroyed on drop.
    struct EnvironmentBlock(*mut c_void);

    impl EnvironmentBlock {
        fn for_token(token: HANDLE) -> Option<Self> {
            let mut block: *mut c_void = std::ptr::null_mut();
            // SAFETY: `block` outlives the call; it is destroyed on drop.
            unsafe { CreateEnvironmentBlock(&mut block, Some(token), false) }.ok()?;
            (!block.is_null()).then_some(Self(block))
        }
    }

    impl Drop for EnvironmentBlock {
        fn drop(&mut self) {
            // SAFETY: created by CreateEnvironmentBlock, destroyed once.
            let _ = unsafe { DestroyEnvironmentBlock(self.0) };
        }
    }

    /// Start `application` with `command_line` as the session's account, in
    /// that session's interactive desktop. Returns the process id.
    pub fn spawn_in_session(
        token: &SessionToken,
        application: &Path,
        command_line: &str,
        workdir: &Path,
        new_console: bool,
    ) -> Result<u32, String> {
        let environment = EnvironmentBlock::for_token(token.handle());
        let application_w = wide(application.as_os_str());
        let mut command_w = wide(OsStr::new(command_line));
        let workdir_w = wide(workdir.as_os_str());
        let mut desktop = wide(OsStr::new("winsta0\\default"));
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let mut flags = if new_console {
            CREATE_NEW_CONSOLE
        } else {
            PROCESS_CREATION_FLAGS(0)
        };
        if environment.is_some() {
            flags |= CREATE_UNICODE_ENVIRONMENT;
        }
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: every buffer outlives the call; the returned handles are
        // owned and closed below.
        unsafe {
            CreateProcessAsUserW(
                Some(token.handle()),
                PCWSTR(application_w.as_ptr()),
                Some(PWSTR(command_w.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                environment.as_ref().map(|block| block.0 as *const c_void),
                PCWSTR(workdir_w.as_ptr()),
                &startup,
                &mut process,
            )
        }
        .map_err(|e| format!("CreateProcessAsUserW failed: {e}"))?;
        drop(owned(process.hThread));
        drop(owned(process.hProcess));
        Ok(process.dwProcessId)
    }

    /// Why [`run_in_session_captured`] has no result.
    #[derive(Debug)]
    pub enum CaptureError {
        /// The program ran past its time and was stopped.
        TimedOut,
        /// The program could not be started or waited for.
        Failed(String),
    }

    impl std::fmt::Display for CaptureError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::TimedOut => write!(f, "timed out"),
                Self::Failed(reason) => write!(f, "{reason}"),
            }
        }
    }

    /// The result of [`run_in_session_captured`].
    pub struct Captured {
        pub exit_code: u32,
        pub stdout: Vec<u8>,
        pub stderr: Vec<u8>,
    }

    /// A process attribute list naming the only handles a child inherits.
    struct HandleList {
        buffer: Vec<u64>,
    }

    impl HandleList {
        fn new(handles: &[HANDLE]) -> Result<Self, String> {
            let mut size = 0usize;
            // SAFETY: a size query.
            let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
            let mut buffer = vec![0u64; size.div_ceil(8)];
            let list = LPPROC_THREAD_ATTRIBUTE_LIST(buffer.as_mut_ptr() as *mut c_void);
            // SAFETY: the buffer holds `size` bytes.
            unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size) }
                .map_err(|e| format!("InitializeProcThreadAttributeList failed: {e}"))?;
            let this = Self { buffer };
            // SAFETY: the list was initialized above; `handles` outlives the
            // process creation that reads it.
            unsafe {
                UpdateProcThreadAttribute(
                    this.list(),
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    Some(handles.as_ptr() as *const c_void),
                    std::mem::size_of_val(handles),
                    None,
                    None,
                )
            }
            .map_err(|e| format!("UpdateProcThreadAttribute failed: {e}"))?;
            Ok(this)
        }

        fn list(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            LPPROC_THREAD_ATTRIBUTE_LIST(self.buffer.as_ptr() as *mut c_void)
        }
    }

    impl Drop for HandleList {
        fn drop(&mut self) {
            // SAFETY: initialized in `new`, deleted once.
            unsafe { DeleteProcThreadAttributeList(self.list()) };
        }
    }

    /// Run `application` as the session's account with no window, `input` on
    /// its standard input, and collect its standard output and error. The
    /// child inherits only its three pipe ends. Stopped after `timeout`.
    pub fn run_in_session_captured(
        token: &SessionToken,
        application: &Path,
        command_line: &str,
        workdir: &Path,
        input: Vec<u8>,
        timeout: Duration,
    ) -> Result<Captured, CaptureError> {
        let failed = CaptureError::Failed;
        let pipe = |what: &str| {
            std::io::pipe().map_err(|e| CaptureError::Failed(format!("{what} pipe: {e}")))
        };
        let (stdin_read, stdin_write) = pipe("stdin")?;
        let (stdout_read, stdout_write) = pipe("stdout")?;
        let (stderr_read, stderr_write) = pipe("stderr")?;
        let child_ends = [
            HANDLE(stdin_read.as_raw_handle()),
            HANDLE(stdout_write.as_raw_handle()),
            HANDLE(stderr_write.as_raw_handle()),
        ];
        for handle in child_ends {
            // SAFETY: a pipe end this process owns.
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
                .map_err(|e| failed(format!("SetHandleInformation failed: {e}")))?;
        }
        let handle_list = HandleList::new(&child_ends).map_err(failed)?;
        let environment = EnvironmentBlock::for_token(token.handle());
        let application_w = wide(application.as_os_str());
        let mut command_w = wide(OsStr::new(command_line));
        let workdir_w = wide(workdir.as_os_str());
        let mut desktop = wide(OsStr::new("winsta0\\default"));
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = child_ends[0];
        startup.StartupInfo.hStdOutput = child_ends[1];
        startup.StartupInfo.hStdError = child_ends[2];
        startup.lpAttributeList = handle_list.list();
        let mut flags = CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
        if environment.is_some() {
            flags |= CREATE_UNICODE_ENVIRONMENT;
        }
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: every buffer and handle outlives the call; the returned
        // handles are owned below.
        unsafe {
            CreateProcessAsUserW(
                Some(token.handle()),
                PCWSTR(application_w.as_ptr()),
                Some(PWSTR(command_w.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                environment.as_ref().map(|block| block.0 as *const c_void),
                PCWSTR(workdir_w.as_ptr()),
                &startup.StartupInfo,
                &mut process,
            )
        }
        .map_err(|e| failed(format!("CreateProcessAsUserW failed: {e}")))?;
        drop(owned(process.hThread));
        let child = owned(process.hProcess);
        // The child holds its own copies now.
        drop((stdin_read, stdout_write, stderr_write));
        drop(handle_list);

        // The prompt goes in from its own thread, so a child that writes a
        // lot before it reads cannot block both sides.
        std::thread::spawn(move || {
            let mut stdin_write = stdin_write;
            let _ = stdin_write.write_all(&input);
        });
        let (sender, receiver) = std::sync::mpsc::channel();
        for (stream, mut reader) in [(1u8, stdout_read), (2u8, stderr_read)] {
            let sender = sender.clone();
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = reader.read_to_end(&mut bytes);
                let _ = sender.send((stream, bytes));
            });
        }
        drop(sender);

        let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: a process handle this process owns.
        let waited = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle()), wait_ms) };
        if waited != WAIT_OBJECT_0 {
            // SAFETY: as above.
            let _ = unsafe { TerminateProcess(HANDLE(child.as_raw_handle()), 1) };
            return Err(CaptureError::TimedOut);
        }
        let mut exit_code = 0u32;
        // SAFETY: as above; the process has exited.
        unsafe { GetExitCodeProcess(HANDLE(child.as_raw_handle()), &mut exit_code) }
            .map_err(|e| failed(format!("GetExitCodeProcess failed: {e}")))?;
        // A pipe end a concurrent spawn inherited can keep a stream open
        // after the child exits: the output is collected for a bounded time.
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok((1, bytes)) => stdout = bytes,
                Ok((_, bytes)) => stderr = bytes,
                Err(_) => break,
            }
        }
        Ok(Captured {
            exit_code,
            stdout,
            stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(uid: u32, name: &str, home: &str) -> AccountRecord {
        AccountRecord {
            uid,
            gid: 20,
            name: name.to_string(),
            home_dir: PathBuf::from(home),
        }
    }

    fn facts(owner_uid: u32, owner: Option<AccountRecord>, home_is_owners_home: bool) -> HomeFacts {
        HomeFacts {
            owner_uid,
            owner,
            home_is_owners_home,
            resolved: PathBuf::from(RESOLVED),
        }
    }

    /// The directory as the check resolved it, in the facts of these tests.
    const RESOLVED: &str = "/resolved/by/the/check";

    /// Who runs the program, without the home (most tests read only that).
    fn decide_unix_run_as(
        home: Option<&Path>,
        facts: Option<&HomeFacts>,
        euid: u32,
    ) -> Result<UnixRunAs, AccountRefusal> {
        decide_unix_launch(home, facts, euid).map(|launch| launch.run_as)
    }

    fn decide_win(
        home: Option<&Path>,
        own_sid: Option<&[u8]>,
        account: Option<(&str, &[u8])>,
    ) -> Result<WindowsDecision, AccountRefusal> {
        decide_windows_run_as(home, own_sid, false, account)
    }

    fn pick_any(candidates: &[SessionCandidate]) -> Option<u32> {
        pick_session(candidates, StartKind::Background)
    }

    const USER: u32 = 1501;

    #[test]
    fn login_account_uids_exclude_root_system_accounts_and_nobody() {
        assert!(!is_login_account_uid(0));
        assert!(!is_login_account_uid(1));
        assert!(!is_login_account_uid(FIRST_LOGIN_UID - 1));
        assert!(is_login_account_uid(FIRST_LOGIN_UID));
        assert!(is_login_account_uid(USER));
        assert!(!is_login_account_uid(65_534));
        assert!(is_login_account_uid(65_533));
        assert!(is_login_account_uid(1_234_567));
        assert!(!is_login_account_uid(4_294_967_294));
        assert!(!is_login_account_uid(u32::MAX));
    }

    #[test]
    fn root_runs_a_program_as_the_owner_of_a_user_home() {
        let home = Path::new("/home/alice");
        let alice = record(USER, "alice", "/home/alice");
        let decided = decide_unix_run_as(Some(home), Some(&facts(USER, Some(alice), true)), 0);
        assert_eq!(
            decided,
            Ok(UnixRunAs::Account(UnixAccount {
                uid: USER,
                gid: 20,
                name: "alice".into(),
                home: PathBuf::from("/home/alice"),
            }))
        );
    }

    #[test]
    fn root_refuses_a_home_root_owns() {
        let decided = decide_unix_run_as(
            Some(Path::new("/tmp")),
            Some(&facts(0, Some(record(0, "root", "/root")), false)),
            0,
        );
        assert_eq!(
            decided,
            Err(AccountRefusal::HomeOwnedByRoot {
                home: "/tmp".into()
            })
        );
        // Even when the root-owned directory is root's own home.
        let decided = decide_unix_run_as(
            Some(Path::new("/root")),
            Some(&facts(0, Some(record(0, "root", "/root")), true)),
            0,
        );
        assert!(matches!(
            decided,
            Err(AccountRefusal::HomeOwnedByRoot { .. })
        ));
    }

    #[test]
    fn root_refuses_a_home_no_account_owns() {
        let decided = decide_unix_run_as(
            Some(Path::new("/srv/x")),
            Some(&facts(4242, None, false)),
            0,
        );
        assert_eq!(
            decided,
            Err(AccountRefusal::NoAccountForOwner {
                home: "/srv/x".into(),
                uid: 4242
            })
        );
        // A record for another uid is not the owner's.
        let other = record(USER + 1, "bob", "/srv/x");
        let decided = decide_unix_run_as(
            Some(Path::new("/srv/x")),
            Some(&facts(4242, Some(other), true)),
            0,
        );
        assert!(matches!(
            decided,
            Err(AccountRefusal::NoAccountForOwner { .. })
        ));
    }

    #[test]
    fn root_refuses_a_system_account() {
        let daemon = record(FIRST_LOGIN_UID - 1, "_svc", "/var/svc");
        let decided = decide_unix_run_as(
            Some(Path::new("/var/svc")),
            Some(&facts(FIRST_LOGIN_UID - 1, Some(daemon), true)),
            0,
        );
        assert_eq!(
            decided,
            Err(AccountRefusal::SystemAccount {
                account: "_svc".into()
            })
        );
        let nobody = record(65_534, "nobody", "/nonexistent");
        let decided = decide_unix_run_as(
            Some(Path::new("/x")),
            Some(&facts(65_534, Some(nobody), true)),
            0,
        );
        assert!(matches!(decided, Err(AccountRefusal::SystemAccount { .. })));
    }

    #[test]
    fn root_refuses_a_directory_that_is_not_the_owners_home() {
        let alice = record(USER, "alice", "/home/alice");
        let decided = decide_unix_run_as(
            Some(Path::new("/home/alice/Desktop")),
            Some(&facts(USER, Some(alice), false)),
            0,
        );
        assert_eq!(
            decided,
            Err(AccountRefusal::NotTheAccountsHome {
                home: "/home/alice/Desktop".into(),
                account: "alice".into()
            })
        );
    }

    #[test]
    fn root_refuses_when_no_home_is_given() {
        assert_eq!(
            decide_unix_run_as(None, None, 0),
            Err(AccountRefusal::NoHome)
        );
    }

    #[test]
    fn a_process_that_is_not_root_runs_programs_for_its_own_home_only() {
        let alice = record(USER, "alice", "/home/alice");
        // Its own home, even one the user database does not list (a test
        // harness's temporary home).
        assert_eq!(
            decide_unix_run_as(
                Some(Path::new("/tmp/h")),
                Some(&facts(USER, None, false)),
                USER
            ),
            Ok(UnixRunAs::Process)
        );
        assert_eq!(
            decide_unix_run_as(
                Some(Path::new("/home/alice")),
                Some(&facts(USER, Some(alice.clone()), true)),
                USER
            ),
            Ok(UnixRunAs::Process)
        );
        // Another account's home.
        assert_eq!(
            decide_unix_run_as(
                Some(Path::new("/home/alice")),
                Some(&facts(USER, Some(alice), true)),
                USER + 1
            ),
            Err(AccountRefusal::AnotherAccount {
                home: "/home/alice".into()
            })
        );
        // Root's.
        assert!(matches!(
            decide_unix_run_as(Some(Path::new("/tmp")), Some(&facts(0, None, false)), USER),
            Err(AccountRefusal::HomeOwnedByRoot { .. })
        ));
        // No home: as itself.
        assert_eq!(decide_unix_run_as(None, None, USER), Ok(UnixRunAs::Process));
    }

    #[test]
    fn the_account_comes_from_the_user_database_not_the_directory() {
        // The record's gid and home are used, not the directory's group.
        let alice = AccountRecord {
            uid: USER,
            gid: 1501,
            name: "alice".into(),
            home_dir: PathBuf::from("/home/alice"),
        };
        let decided = decide_unix_run_as(
            Some(Path::new("/home/./alice")),
            Some(&facts(USER, Some(alice), true)),
            0,
        );
        let Ok(UnixRunAs::Account(account)) = decided else {
            panic!("expected an account, got {decided:?}");
        };
        assert_eq!(account.gid, 1501);
        assert_eq!(account.home, PathBuf::from("/home/alice"));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_system_reads_give_this_process_its_own_home() {
        // This test process is not root on a developer machine; CI runs some
        // suites as root, where the planted directory is root's.
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let decided = unix_launch(Some(dir.path())).map(|launch| launch.run_as);
        if euid == 0 {
            assert!(matches!(
                decided,
                Err(AccountRefusal::HomeOwnedByRoot { .. })
            ));
        } else {
            assert_eq!(decided, Ok(UnixRunAs::Process));
        }
        assert!(matches!(
            unix_launch(Some(Path::new("/nonexistent-wu-home"))),
            Err(AccountRefusal::HomeUnreadable { .. })
        ));
    }

    #[test]
    fn session_values_are_forwarded_only_when_well_formed() {
        let uid = 1000;
        for good in [":0", ":10.0", "localhost:11", "host-a.example:2"] {
            assert!(valid_session_value("DISPLAY", good, uid), "{good}");
        }
        for bad in [
            "",
            "0",
            ":",
            ":x",
            ":0.",
            "a b:0",
            ":0;id",
            "/tmp/.X11-unix/X0",
            ":1234567",
        ] {
            assert!(!valid_session_value("DISPLAY", bad, uid), "{bad}");
        }
        for good in ["wayland-0", "/run/user/1000/wayland-1"] {
            assert!(valid_session_value("WAYLAND_DISPLAY", good, uid), "{good}");
        }
        for bad in ["", "wayland 0", "../x", "/run/user/1000/../0/w", "w;x"] {
            assert!(!valid_session_value("WAYLAND_DISPLAY", bad, uid), "{bad}");
        }
        assert!(valid_session_value(
            "XAUTHORITY",
            "/run/user/1000/gdm/Xauthority",
            uid
        ));
        assert!(valid_session_value(
            "XAUTHORITY",
            "/home/a b/.Xauthority",
            uid
        ));
        for bad in ["", ".Xauthority", "/home/a/../root/.Xauthority", "/x\n/y"] {
            assert!(!valid_session_value("XAUTHORITY", bad, uid), "{bad}");
        }
        assert!(valid_session_value(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/user/1000/bus",
            uid
        ));
        for bad in ["", "tcp:host=x,port=1", "unix:path=/x\n"] {
            assert!(
                !valid_session_value("DBUS_SESSION_BUS_ADDRESS", bad, uid),
                "{bad}"
            );
        }
        assert!(valid_session_value(
            "XDG_RUNTIME_DIR",
            "/run/user/1000",
            uid
        ));
        for bad in ["/run/user/0", "/run/user/10000", "/tmp", "/run/user/1000/"] {
            assert!(!valid_session_value("XDG_RUNTIME_DIR", bad, uid), "{bad}");
        }
        // Nothing outside the five variables is a session value.
        for name in ["PATH", "USER", "HOME", "LD_PRELOAD", "SHELL"] {
            assert!(!valid_session_value(name, "/usr/bin", uid), "{name}");
        }
    }

    #[test]
    fn only_the_five_session_variables_leave_a_process_environment() {
        let environ: Vec<(String, String)> = [
            ("USER", "root"),
            ("PATH", "/home/a/bin"),
            ("HOME", "/root"),
            ("LD_PRELOAD", "/home/a/x.so"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("DISPLAY", ":0"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("WAYLAND_DISPLAY", "bad name"),
            ("XAUTHORITY", "/home/a/.Xauthority"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let env = session_env_from_environ(&environ, 1000);
        let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "DISPLAY",
                "XAUTHORITY",
                "DBUS_SESSION_BUS_ADDRESS",
                "XDG_RUNTIME_DIR"
            ]
        );
        // Another account's runtime directory is not forwarded.
        let env = session_env_from_environ(&environ, 1001);
        assert!(!env.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR"));
    }

    #[test]
    fn the_graphical_account_is_the_seat_user_else_the_only_one_with_a_display() {
        // The account at the seat wins over other accounts with a display.
        assert_eq!(pick_graphical_uid(Some(1000), &[1001, 1002]), Ok(1000));
        // A seat session of root or a system account (a greeter) is ignored.
        assert_eq!(pick_graphical_uid(Some(0), &[1001]), Ok(1001));
        assert_eq!(pick_graphical_uid(Some(120), &[1001, 1001]), Ok(1001));
        // No seat: the single account with a display.
        assert_eq!(pick_graphical_uid(None, &[1001, 1001, 0, 120]), Ok(1001));
        // Root and system processes with a display never count.
        assert_eq!(
            pick_graphical_uid(None, &[0, 120, 65_534]),
            Err(AccountRefusal::NoGraphicalSession)
        );
        assert_eq!(
            pick_graphical_uid(None, &[]),
            Err(AccountRefusal::NoGraphicalSession)
        );
        // Several accounts and nobody at the seat: refused.
        assert_eq!(
            pick_graphical_uid(None, &[1001, 1000]),
            Err(AccountRefusal::SeveralGraphicalSessions)
        );
        assert_eq!(
            pick_graphical_uid(Some(0), &[1001, 1000]),
            Err(AccountRefusal::SeveralGraphicalSessions)
        );
    }

    #[test]
    fn the_session_environment_is_the_fullest_then_the_lowest_pid() {
        let env = |names: &[&str]| -> Vec<(String, String)> {
            names
                .iter()
                .map(|n| (n.to_string(), "v".to_string()))
                .collect()
        };
        let candidates = vec![
            (900, env(&["DISPLAY"])),
            (700, env(&["DISPLAY", "XAUTHORITY"])),
            (800, env(&["DISPLAY", "XDG_RUNTIME_DIR"])),
        ];
        assert_eq!(
            pick_session_env(&candidates),
            env(&["DISPLAY", "XAUTHORITY"])
        );
        let reversed: Vec<_> = candidates.into_iter().rev().collect();
        assert_eq!(pick_session_env(&reversed), env(&["DISPLAY", "XAUTHORITY"]));
        assert!(pick_session_env(&[]).is_empty());
    }

    #[test]
    fn the_seat_session_counts_only_when_it_is_an_active_user_session() {
        assert_eq!(
            parse_seat_session("User=1000\nClass=user\nActive=yes\n"),
            Some(1000)
        );
        assert_eq!(
            parse_seat_session("Class=user\nActive=yes\nUser=1001"),
            Some(1001)
        );
        assert_eq!(
            parse_seat_session("User=120\nClass=greeter\nActive=yes\n"),
            None
        );
        assert_eq!(
            parse_seat_session("User=1000\nClass=user\nActive=no\n"),
            None
        );
        assert_eq!(parse_seat_session("User=x\nClass=user\nActive=yes\n"), None);
        assert_eq!(parse_seat_session(""), None);
    }

    fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
        let mut bytes = vec![1u8, subs.len() as u8, 0, 0, 0, 0, 0, authority];
        for sub in subs {
            bytes.extend_from_slice(&sub.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn user_account_sids_are_local_domain_and_entra_accounts_only() {
        // S-1-5-21-a-b-c-1001: a local or domain account.
        assert!(is_user_account_sid(&sid(5, &[21, 1, 2, 3, 1001])));
        // The built-in Administrator is a user account too.
        assert!(is_user_account_sid(&sid(5, &[21, 1, 2, 3, 500])));
        // S-1-12-1-a-b-c-d: an Entra account; another S-1-12 sub-authority is
        // not one.
        assert!(is_user_account_sid(&sid(12, &[1, 7, 8, 9, 10])));
        assert!(!is_user_account_sid(&sid(12, &[2, 7, 8, 9, 10])));
        // SYSTEM, LOCAL SERVICE, NETWORK SERVICE.
        for rid in [18, 19, 20] {
            assert!(!is_user_account_sid(&sid(5, &[rid])), "S-1-5-{rid}");
        }
        // A service SID, a machine SID (no RID), a well-known group.
        assert!(!is_user_account_sid(&sid(5, &[80, 1, 2, 3, 4])));
        assert!(!is_user_account_sid(&sid(5, &[21, 1, 2, 3])));
        assert!(!is_user_account_sid(&sid(5, &[32, 544])));
        assert!(!is_user_account_sid(&sid(1, &[0])));
        // Malformed.
        assert!(!is_user_account_sid(&[]));
        let mut truncated = sid(5, &[21, 1, 2, 3, 1001]);
        truncated.pop();
        assert!(!is_user_account_sid(&truncated));
        let mut revision = sid(5, &[21, 1, 2, 3, 1001]);
        revision[0] = 2;
        assert!(!is_user_account_sid(&revision));
    }

    #[test]
    fn windows_runs_as_the_account_itself_or_through_its_session_only() {
        let alice = sid(5, &[21, 1, 2, 3, 1001]);
        let bob = sid(5, &[21, 1, 2, 3, 1002]);
        let system = sid(5, &[18]);
        let home = Some(Path::new(r"C:\Users\alice"));
        let account = Some((r"HOST\alice", alice.as_slice()));
        // The helper as SYSTEM: the account's session.
        assert_eq!(
            decide_win(home, Some(&system), account),
            Ok(WindowsDecision::NeedsSession)
        );
        // Another user account (a posture run by bob): also a session, which
        // the system then refuses it.
        assert_eq!(
            decide_win(home, Some(&bob), account),
            Ok(WindowsDecision::NeedsSession)
        );
        // The process is the account: it starts the program itself.
        assert_eq!(
            decide_win(home, Some(&alice), account),
            Ok(WindowsDecision::Process)
        );
        // No profile has the home.
        assert_eq!(
            decide_win(Some(Path::new(r"C:\tmp")), Some(&system), None),
            Err(AccountRefusal::NoProfile {
                home: r"C:\tmp".into()
            })
        );
        // The profile of a service identity, even when the process is it.
        let system_profile = Some((r"NT AUTHORITY\SYSTEM", system.as_slice()));
        assert_eq!(
            decide_win(home, Some(&system), system_profile),
            Err(AccountRefusal::NotUserAccount {
                account: r"NT AUTHORITY\SYSTEM".into()
            })
        );
        // No home: only a user account runs as itself.
        assert_eq!(
            decide_win(None, Some(&alice), None),
            Ok(WindowsDecision::Process)
        );
        assert_eq!(
            decide_win(None, Some(&system), None),
            Err(AccountRefusal::NoHome)
        );
        assert_eq!(decide_win(None, None, None), Err(AccountRefusal::NoHome));
        // An unknown process identity never counts as the account.
        assert_eq!(
            decide_win(home, None, account),
            Ok(WindowsDecision::NeedsSession)
        );
    }

    #[test]
    fn no_session_is_refused_with_the_reason() {
        assert_eq!(
            no_session_refusal(r"HOST\alice", None, false),
            AccountRefusal::NoSession {
                account: r"HOST\alice".into()
            }
        );
        let denied = "A required privilege is not held by the client.".to_string();
        assert_eq!(
            no_session_refusal(r"HOST\alice", Some(denied.clone()), true),
            AccountRefusal::CannotActForAccount {
                account: r"HOST\alice".into(),
                reason: denied
            }
        );
    }

    #[test]
    fn the_session_is_the_accounts_active_one_then_the_console_then_the_lowest() {
        let s = |id, active, console| SessionCandidate {
            id,
            active,
            console,
        };
        assert_eq!(pick_any(&[]), None);
        assert_eq!(pick_any(&[s(3, false, false)]), Some(3));
        assert_eq!(pick_any(&[s(1, false, true), s(4, true, false)]), Some(4));
        assert_eq!(pick_any(&[s(4, true, false), s(2, true, true)]), Some(2));
        assert_eq!(pick_any(&[s(7, true, false), s(5, true, false)]), Some(5));
        assert_eq!(pick_any(&[s(6, false, false), s(5, false, true)]), Some(5));
    }

    #[test]
    fn windows_arguments_round_trip_the_c_runtime_rules() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("a b"), "\"a b\"");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\x\"),
            r#""C:\Program Files\x\\""#
        );
        assert_eq!(quote_windows_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_windows_arg(r"C:\no\spaces"), r"C:\no\spaces");
    }

    #[test]
    fn an_executable_starts_directly_and_a_batch_file_through_cmd() {
        let system = Path::new(r"C:\Windows\System32");
        let args: Vec<String> = ["-p", "--tools", ""]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (app, line) = windows_command_line(
            Path::new(r"C:\Users\a b\.local\bin\claude.exe"),
            &args,
            system,
        )
        .unwrap();
        assert_eq!(app, PathBuf::from(r"C:\Users\a b\.local\bin\claude.exe"));
        assert_eq!(
            line,
            r#""C:\Users\a b\.local\bin\claude.exe" -p --tools """#
        );

        let (app, line) = windows_command_line(
            Path::new(r"C:\Users\a b\AppData\Roaming\npm\claude.CMD"),
            &args,
            system,
        )
        .unwrap();
        assert_eq!(app, system.join("cmd.exe"));
        assert_eq!(
            line,
            r#"cmd.exe /d /v:off /s /c ""C:\Users\a b\AppData\Roaming\npm\claude.CMD" -p --tools """"#
        );
        assert!(windows_command_line(Path::new(r"C:\x\a.bat"), &[], system).is_ok());

        // Anything cmd.exe would interpret is refused for a batch file.
        assert!(
            windows_command_line(Path::new(r"C:\Users\%x%\claude.cmd"), &args, system).is_err()
        );
        for bad in ["a&b", "a|b", "a>b", "a^b", "a%b", "a b", "\"", "a!b"] {
            assert!(
                windows_command_line(Path::new(r"C:\x\claude.cmd"), &[bad.to_string()], system)
                    .is_err(),
                "{bad}"
            );
        }
        // ...and quoted for an executable.
        let (_, line) =
            windows_command_line(Path::new(r"C:\x\codex.exe"), &["a&b".to_string()], system)
                .unwrap();
        assert_eq!(line, r"C:\x\codex.exe a&b");
    }

    #[test]
    fn verbatim_windows_paths_lose_their_prefix() {
        assert_eq!(
            without_verbatim_prefix(r"\\?\C:\Users\a\ws"),
            r"C:\Users\a\ws"
        );
        assert_eq!(
            without_verbatim_prefix(r"\\?\UNC\srv\share\x"),
            r"\\srv\share\x"
        );
        assert_eq!(without_verbatim_prefix(r"C:\Users\a"), r"C:\Users\a");
        assert_eq!(
            without_verbatim_prefix(r"\\?\Volume{1}\x"),
            r"\\?\Volume{1}\x"
        );
    }

    #[test]
    fn the_launch_home_is_the_records_never_the_given_path() {
        // Root: a link that resolves to alice's home is alice's, and every
        // later step uses alice's home from the user database, not the link.
        let alice = record(USER, "alice", "/home/alice");
        let launch = decide_unix_launch(
            Some(Path::new("/tmp/other/link")),
            Some(&facts(USER, Some(alice), true)),
            0,
        )
        .unwrap();
        assert_eq!(launch.home, Some(PathBuf::from("/home/alice")));
        // A process acting for itself uses the directory the check resolved.
        let launch = decide_unix_launch(
            Some(Path::new("/tmp/link")),
            Some(&facts(USER, None, false)),
            USER,
        )
        .unwrap();
        assert_eq!(launch.home, Some(PathBuf::from(RESOLVED)));
        // No home given: none to use.
        assert_eq!(decide_unix_launch(None, None, USER).unwrap().home, None);
    }

    #[test]
    fn a_read_for_an_account_takes_the_records_home_only() {
        let alice = record(USER, "alice", "/home/alice");
        let given = Path::new("/given/path");
        // Root: the login account's home, as the record names it.
        assert_eq!(
            decide_unix_account_home(given, &facts(USER, Some(alice.clone()), true), 0),
            Ok(PathBuf::from("/home/alice"))
        );
        // Root: another directory of the account, a system account's home, a
        // home root owns, a directory no account owns.
        assert_eq!(
            decide_unix_account_home(given, &facts(USER, Some(alice.clone()), false), 0),
            Err(AccountRefusal::NotTheAccountsHome {
                home: "/given/path".into(),
                account: "alice".into()
            })
        );
        assert_eq!(
            decide_unix_account_home(
                given,
                &facts(1, Some(record(1, "daemon", "/given/path")), true),
                0
            ),
            Err(AccountRefusal::SystemAccount {
                account: "daemon".into()
            })
        );
        assert_eq!(
            decide_unix_account_home(
                given,
                &facts(0, Some(record(0, "root", "/given/path")), true),
                0
            ),
            Err(AccountRefusal::HomeOwnedByRoot {
                home: "/given/path".into()
            })
        );
        assert_eq!(
            decide_unix_account_home(given, &facts(USER, None, false), 0),
            Err(AccountRefusal::NoAccountForOwner {
                home: "/given/path".into(),
                uid: USER
            })
        );
        // A process that is not root: its own account's home only. A
        // directory it owns is not its home, though it may start a program
        // there for itself.
        assert_eq!(
            decide_unix_account_home(given, &facts(USER, Some(alice.clone()), true), USER),
            Ok(PathBuf::from("/home/alice"))
        );
        assert!(decide_unix_launch(
            Some(given),
            Some(&facts(USER, Some(alice.clone()), false)),
            USER
        )
        .is_ok());
        assert_eq!(
            decide_unix_account_home(given, &facts(USER, Some(alice.clone()), false), USER),
            Err(AccountRefusal::NotTheAccountsHome {
                home: "/given/path".into(),
                account: "alice".into()
            })
        );
        assert_eq!(
            decide_unix_account_home(given, &facts(USER, Some(alice), true), USER + 1),
            Err(AccountRefusal::AnotherAccount {
                home: "/given/path".into()
            })
        );
    }

    #[test]
    fn a_windows_read_for_an_account_takes_a_user_profile_only() {
        let alice = sid(5, &[21, 1, 2, 3, 1001]);
        let system = sid(5, &[18]);
        let home = Path::new(r"C:\Users\alice");
        assert_eq!(
            decide_windows_account(home, Some((r"HOST\alice", alice.as_slice()))),
            Ok(alice.as_slice())
        );
        assert_eq!(
            decide_windows_account(home, Some((r"NT AUTHORITY\SYSTEM", system.as_slice()))),
            Err(AccountRefusal::NotUserAccount {
                account: r"NT AUTHORITY\SYSTEM".into()
            })
        );
        assert_eq!(
            decide_windows_account(Path::new(r"C:\tmp"), None),
            Err(AccountRefusal::NoProfile {
                home: r"C:\tmp".into()
            })
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_system_reads_take_this_accounts_home_and_refuse_a_directory_it_made() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let dir = tempfile::tempdir().unwrap();
        let refusal = account_home(dir.path()).unwrap_err();
        if euid == 0 {
            assert!(
                matches!(refusal, AccountRefusal::HomeOwnedByRoot { .. }),
                "{refusal}"
            );
        } else {
            assert!(
                matches!(refusal, AccountRefusal::NotTheAccountsHome { .. }),
                "{refusal}"
            );
        }
        let Some(own) = account_record(euid) else {
            return;
        };
        if !own.home_dir.is_dir() {
            return;
        }
        let decided = account_home(&own.home_dir);
        if euid == 0 {
            assert!(matches!(
                decided,
                Err(AccountRefusal::HomeOwnedByRoot { .. })
            ));
        } else {
            assert_eq!(decided, Ok(own.home_dir.clone()));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_data_volume_path_of_a_home_is_the_same_home() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let Some(own) = account_record(euid) else {
            return;
        };
        let data = Path::new("/System/Volumes/Data")
            .join(own.home_dir.strip_prefix("/").unwrap_or(&own.home_dir));
        if euid == 0 || !data.is_dir() {
            return;
        }
        // Resolving the links does not unify the two names...
        assert_ne!(
            data.canonicalize().unwrap(),
            own.home_dir.canonicalize().unwrap()
        );
        // ...the directory's identity does.
        assert!(home_facts(&data).unwrap().home_is_owners_home);
        assert_eq!(account_home(&data), Ok(own.home_dir.clone()));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_link_is_read_once_by_the_check() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            // As root a planted directory is root's: refused, covered above.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (real, other, link) = (
            dir.path().join("real"),
            dir.path().join("other"),
            dir.path().join("link"),
        );
        std::fs::create_dir(&real).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let launch = unix_launch(Some(&link)).unwrap();
        let resolved = real.canonicalize().unwrap();
        assert_eq!(launch.home.as_deref(), Some(resolved.as_path()));
        // The link changes after the check: the launch keeps what the check
        // resolved.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert_eq!(launch.home.as_deref(), Some(resolved.as_path()));
        assert_ne!(link.canonicalize().unwrap(), resolved);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_check_compares_the_resolved_directory_with_the_records_home() {
        // A directory the process owns is not its record's home...
        let dir = tempfile::tempdir().unwrap();
        let facts = home_facts(dir.path()).unwrap();
        assert!(!facts.home_is_owners_home);
        assert_eq!(facts.resolved, dir.path().canonicalize().unwrap());
        // ...and the record's home is.
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let Some(own) = account_record(euid) else {
            return;
        };
        if own.home_dir.is_dir() {
            assert!(home_facts(&own.home_dir).unwrap().home_is_owners_home);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_hand_off_runs_open_as_the_account_with_its_home() {
        let account = UnixAccount {
            uid: 501,
            gid: 20,
            name: "alice".into(),
            home: PathBuf::from("/Users/alice"),
        };
        let command = macos_open_command(&UnixRunAs::Account(account));
        assert_eq!(command.get_program(), "/bin/launchctl");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            [
                "asuser",
                "501",
                "/usr/bin/sudo",
                "-H",
                "-u",
                "alice",
                "--",
                "/usr/bin/open"
            ]
        );
        let command = macos_open_command(&UnixRunAs::Process);
        assert_eq!(command.get_program(), "/usr/bin/open");
        assert_eq!(command.get_args().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn system_binaries_come_from_the_system_directories_only() {
        use std::os::unix::fs::MetadataExt;
        let env = linux_system_binary("env").expect("env is a system program");
        assert!(linux_system_dirs()
            .iter()
            .any(|dir| env.parent() == Some(Path::new(dir))));
        let meta = std::fs::metadata(&env).unwrap();
        assert!(root_only(meta.uid(), meta.mode()));
        // A program found only through PATH is not a system program.
        assert_eq!(linux_system_binary("wu-not-a-system-program"), None);
        // The PATH handed to a program started for an account is the same
        // list, and holds the base directories.
        assert_eq!(linux_system_path(), linux_system_dirs().join(":"));
        assert!(linux_system_path().split(':').any(|dir| dir == "/usr/bin"));
    }

    #[test]
    fn a_system_directory_counts_only_where_root_alone_owns_it() {
        assert!(root_only(0, 0o040755));
        assert!(root_only(0, 0o100755));
        assert!(root_only(0, 0o104755)); // setuid sudo
                                         // An account's directory, as /usr/local/bin is where an account
                                         // installs its own software there.
        assert!(!root_only(501, 0o040755));
        assert!(!root_only(1000, 0o040755));
        // Root's, but writable by its group or by anyone.
        assert!(!root_only(0, 0o040775));
        assert!(!root_only(0, 0o040757));
        assert!(!root_only(0, 0o041777));
        // The order is PATH's, and a directory that is not root's alone is
        // left out, the others kept.
        assert_eq!(system_dirs_where(|_| true), LINUX_SYSTEM_DIRS);
        assert_eq!(
            system_dirs_where(|dir| !dir.starts_with("/usr/local/")),
            ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        );
        assert_eq!(
            system_dirs_where(|dir| dir != "/usr/local/bin"),
            ["/usr/local/sbin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        );
    }

    #[test]
    fn a_service_process_starts_nothing_for_itself() {
        let alice = sid(5, &[21, 1, 2, 3, 1001]);
        let entra = sid(12, &[1, 11, 22, 33, 44]);
        let system = sid(5, &[18]);
        let local_service = sid(5, &[19]);
        let network_service = sid(5, &[20]);
        let service_sid = sid(5, &[80, 1, 2, 3, 4, 5]);
        // A service identity, wherever it runs and whatever UAC says: with
        // UAC off SYSTEM is not "elevated", and SYSTEM can run in a person's
        // session too.
        for own in [&system, &local_service, &network_service, &service_sid] {
            for session in [Some(0), Some(1), None] {
                for elevated in [false, true] {
                    assert_eq!(
                        own_start_refusal_by(Some(own), session, elevated),
                        Some(AccountRefusal::NotAUserProcess),
                        "{own:?} {session:?} {elevated}"
                    );
                }
            }
        }
        assert_eq!(
            own_start_refusal_by(None, Some(1), false),
            Some(AccountRefusal::NotAUserProcess)
        );
        // A person's account outside any signed-in session (session 0: a
        // service run under the account, an SSH logon), or session unknown.
        for own in [&alice, &entra] {
            assert_eq!(
                own_start_refusal_by(Some(own), Some(0), false),
                Some(AccountRefusal::NotAUserProcess)
            );
            assert_eq!(
                own_start_refusal_by(Some(own), None, false),
                Some(AccountRefusal::NotAUserProcess)
            );
            // In its own session: elevated is refused as before, otherwise
            // the process may start the program itself.
            assert_eq!(
                own_start_refusal_by(Some(own), Some(1), true),
                Some(AccountRefusal::Elevated)
            );
            assert_eq!(own_start_refusal_by(Some(own), Some(1), false), None);
            assert_eq!(own_start_refusal_by(Some(own), Some(3), false), None);
        }
        let text = AccountRefusal::NotAUserProcess.to_string();
        assert!(text.contains("Windows service"), "{text}");
        assert!(text.contains("from your own Windows session"), "{text}");
    }

    #[test]
    fn an_elevated_process_starts_nothing_for_an_account() {
        let alice = sid(5, &[21, 1, 2, 3, 1001]);
        let system = sid(5, &[18]);
        let home = Some(Path::new(r"C:\Users\alice"));
        let account = Some((r"HOST\alice", alice.as_slice()));
        // The account itself, elevated (posture started as administrator).
        assert_eq!(
            decide_windows_run_as(home, Some(&alice), true, account),
            Err(AccountRefusal::Elevated)
        );
        assert_eq!(
            decide_windows_run_as(None, Some(&alice), true, None),
            Err(AccountRefusal::Elevated)
        );
        // Not elevated: as itself.
        assert_eq!(
            decide_windows_run_as(home, Some(&alice), false, account),
            Ok(WindowsDecision::Process)
        );
        // SYSTEM (the helper) is elevated too, and still uses the account's
        // own session token.
        assert_eq!(
            decide_windows_run_as(home, Some(&system), true, account),
            Ok(WindowsDecision::NeedsSession)
        );
        assert!(AccountRefusal::Elevated
            .to_string()
            .contains("without elevation"));
    }

    #[test]
    fn elevated_means_high_integrity_while_uac_is_on() {
        // Medium: not elevated, whatever UAC says.
        assert!(!elevated_by(Some(0x2000), None));
        assert!(!elevated_by(Some(0x2000), Some(1)));
        // High or System with UAC on (or the value absent): elevated.
        assert!(elevated_by(Some(SECURITY_MANDATORY_HIGH_RID), None));
        assert!(elevated_by(Some(0x3000), Some(1)));
        assert!(elevated_by(Some(0x4000), Some(5)));
        // UAC off: no lower level exists to cross from.
        assert!(!elevated_by(Some(0x3000), Some(0)));
        // Unknown integrity reads as elevated.
        assert!(elevated_by(None, Some(0)));
        // The level is the mandatory label's last sub-authority.
        assert_eq!(last_sub_authority(&sid(16, &[0x3000])), Some(0x3000));
        assert_eq!(
            last_sub_authority(&sid(5, &[21, 1, 2, 3, 1001])),
            Some(1001)
        );
        assert_eq!(last_sub_authority(&[1, 0, 0, 0, 0, 0, 0, 16]), None);
        assert_eq!(last_sub_authority(&[1]), None);
    }

    #[test]
    fn a_window_opens_only_in_a_connected_session() {
        let s = |id, active, console| SessionCandidate {
            id,
            active,
            console,
        };
        let disconnected = [s(3, false, true)];
        assert_eq!(pick_session(&disconnected, StartKind::Window), None);
        assert_eq!(pick_session(&disconnected, StartKind::Background), Some(3));
        let both = [s(3, false, true), s(5, true, false)];
        assert_eq!(pick_session(&both, StartKind::Window), Some(5));
        assert_eq!(pick_session(&both, StartKind::Background), Some(5));
        assert_eq!(
            no_session_refusal(r"HOST\alice", None, true),
            AccountRefusal::SessionDisconnected {
                account: r"HOST\alice".into()
            }
        );
        assert!(AccountRefusal::SessionDisconnected {
            account: "a".into()
        }
        .to_string()
        .contains("reconnect"));
    }

    #[test]
    fn refusals_read_as_errors_the_app_can_show() {
        let text = AccountRefusal::NoSession {
            account: r"HOST\alice".into(),
        }
        .to_string();
        assert!(
            text.contains(r"HOST\alice has no Windows session open"),
            "{text}"
        );
        assert!(text.contains("sign in to Windows as"), "{text}");
        assert!(AccountRefusal::HomeOwnedByRoot {
            home: "/tmp".into()
        }
        .to_string()
        .contains("never as root"));
    }
}
