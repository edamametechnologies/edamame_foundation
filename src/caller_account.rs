//! Which account calls a local RPC server, and whether that account may
//! command the service.
//!
//! The core's RPC server answers on the loopback, where every account of the
//! computer can connect, and the client certificate is part of the published
//! programs: neither says who calls. The system does. This module asks it for
//! the account behind a connection's client end and holds the rule that
//! account is judged by; the core asks it before it serves a call
//! (`core_caller_account`).
//!
//! What is read, by system:
//!
//! | System | The account | Read from |
//! |---|---|---|
//! | Linux | the account whose credentials created the client's socket | the kernel's socket record (`sock_diag`, `flodbadd::local_peer::client_end_uids`) |
//! | macOS | the same | the kernel's socket table (`so_uid`); for a service an ordinary account runs, the processes that hold the socket when the table does not serve it |
//! | Windows | the token of the process that created the client's socket | the TCP table's owner, and its token while that process is held open |
//!
//! A socket handed to another process keeps the account that created it. What
//! cannot be read names no one ([`Standing::Unread`]): the server refuses it,
//! it never reads as an administrator.
//!
//! Who commands the service:
//!
//! - root (SYSTEM), and the account the service runs as;
//! - when the service runs as root: the accounts that administer the computer
//!   ([`ADMINISTRATOR_GROUPS`]) and the account that started it through
//!   `sudo` or `doas`, which has shown that it may act as root;
//! - on Windows: a process whose token carries the Administrators group
//!   enabled, which a program started without "Run as administrator" does
//!   not. A service that runs without it also answers its own account.
//!
//! The application's core runs as the signed-in account, which the system
//! does not show another account's connections. There the helper reads the
//! account ([`client_account`], in its `resolve_rpc_peer` answer) and the
//! core judges it ([`standing_of`]).

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// The groups whose members administer a computer, by the system's own
/// convention: `sudo` (Debian, Ubuntu), `wheel` (Fedora, RHEL, Arch, Alpine),
/// `admin` (macOS, older Ubuntu).
#[cfg(target_os = "macos")]
pub const ADMINISTRATOR_GROUPS: &[&str] = &["admin"];
#[cfg(not(target_os = "macos"))]
pub const ADMINISTRATOR_GROUPS: &[&str] = &["sudo", "wheel", "admin"];

/// What an account may do with the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// It may command the service.
    Operator,
    /// It was read, and it may not. `who` names it for the service's log.
    Other { who: String },
    /// It could not be read: why.
    Unread { why: &'static str },
}

/// The accounts a service on Linux or macOS knows without asking: its own,
/// and the ones that started it through `sudo` or `doas`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnixService {
    pub account: u32,
    pub started_by: Vec<u32>,
}

/// Whether the account `caller` commands `service`. `administers` is asked
/// last, and only for a service that runs as root: one that an ordinary
/// account runs answers that account and root.
pub fn unix_operator(
    caller: u32,
    service: &UnixService,
    administers: impl FnOnce(u32) -> bool,
) -> bool {
    if caller == 0 || caller == service.account {
        return true;
    }
    service.account == 0 && (service.started_by.contains(&caller) || administers(caller))
}

/// What a Windows token says of its holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsToken {
    /// The account's SID, as its bytes.
    pub account: Vec<u8>,
    /// The Administrators group is in the token and enabled: an elevated
    /// administrator, or SYSTEM. An administrator's program that was started
    /// without elevation has the group for refusals only.
    pub administrator: bool,
}

/// The account behind the client end of a connection, as the system records
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAccount {
    /// Linux and macOS: the account that created the client's socket.
    Unix { uid: u32 },
    /// Windows: the processes the TCP table names, never none.
    Windows { processes: Vec<WindowsClient> },
}

/// A process the TCP table names, and its token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsClient {
    pub pid: u32,
    pub token: WindowsToken,
}

/// Whether the holder of the token `caller` commands the service that holds
/// `service`.
pub fn windows_operator(caller: &WindowsToken, service: &WindowsToken) -> bool {
    caller.administrator || (!service.administrator && caller.account == service.account)
}

/// The standing of the account behind the client end of the connection a
/// server accepted on `server_local` from `peer`. `accepted_at_ms` is when it
/// was accepted. Blocking: the kernel's socket record, and for an account
/// that is not known yet its groups, which a directory server may hold.
pub fn standing(server_local: SocketAddr, peer: SocketAddr, accepted_at_ms: u64) -> Standing {
    match client_account(server_local, peer, accepted_at_ms) {
        Ok(account) => standing_of(&account),
        Err(why) => Standing::Unread { why },
    }
}

/// The account behind the client end of that connection, or why it could not
/// be read. Blocking.
pub fn client_account(
    server_local: SocketAddr,
    peer: SocketAddr,
    accepted_at_ms: u64,
) -> Result<ClientAccount, &'static str> {
    platform::client_account(server_local, peer, accepted_at_ms)
}

/// Whether `account` commands THIS process's service. Blocking, as
/// [`standing`] is.
pub fn standing_of(account: &ClientAccount) -> Standing {
    platform::standing_of(account)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform {
    use super::{unix_operator, ClientAccount, Standing, UnixService, ADMINISTRATOR_GROUPS};
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    /// How long the groups read for an account serve the next connections:
    /// an account added to a group commands the service within this time, and
    /// one taken out of it stops.
    const GROUPS_KEPT: Duration = Duration::from_secs(30);
    /// The accounts whose groups are kept. Past it all are read again.
    const ACCOUNTS_KEPT: usize = 256;

    static ADMINISTERS: once_cell::sync::Lazy<undeadlock::CustomDashMap<u32, (Instant, bool)>> =
        once_cell::sync::Lazy::new(|| undeadlock::CustomDashMap::new("caller_account_groups"));

    static SERVICE: std::sync::OnceLock<UnixService> = std::sync::OnceLock::new();

    pub(super) fn client_account(
        server_local: SocketAddr,
        peer: SocketAddr,
        _accepted_at_ms: u64,
    ) -> Result<ClientAccount, &'static str> {
        client_uid(server_local, peer, SERVICE.get_or_init(own_service).account)
            .map(|uid| ClientAccount::Unix { uid })
            .ok_or("the system names no account for the connection")
    }

    pub(super) fn standing_of(account: &ClientAccount) -> Standing {
        let ClientAccount::Unix { uid } = account else {
            return Standing::Unread {
                why: "the account is another system's",
            };
        };
        if unix_operator(*uid, SERVICE.get_or_init(own_service), administers) {
            Standing::Operator
        } else {
            Standing::Other {
                who: format!("uid {uid}"),
            }
        }
    }

    /// The account of this process and, when it is root, those that started
    /// it: `SUDO_UID` and `DOAS_USER` are set by `sudo` and `doas`, and only
    /// root's own environment reaches this process.
    fn own_service() -> UnixService {
        let account = uzers::get_effective_uid();
        let mut started_by = Vec::new();
        if account == 0 {
            started_by.extend(
                std::env::var("SUDO_UID")
                    .ok()
                    .and_then(|uid| uid.trim().parse::<u32>().ok()),
            );
            started_by.extend(
                std::env::var("DOAS_USER")
                    .ok()
                    .and_then(|name| uzers::get_user_by_name(&name))
                    .map(|user| user.uid()),
            );
        }
        UnixService {
            account,
            started_by,
        }
    }

    #[cfg(target_os = "linux")]
    fn client_uid(server_local: SocketAddr, peer: SocketAddr, _own: u32) -> Option<u32> {
        flodbadd::local_peer::client_end_uid(server_local, peer)
    }

    /// The socket table's account; for a service an ordinary account runs,
    /// which some releases serve its own sockets alone, the account of the
    /// processes that hold the client's socket, when they all run as one.
    #[cfg(all(target_os = "macos", feature = "caller-lookup"))]
    fn client_uid(server_local: SocketAddr, peer: SocketAddr, own: u32) -> Option<u32> {
        if let Some(uid) = flodbadd::local_peer::client_end_uid(server_local, peer) {
            return Some(uid);
        }
        if own == 0 {
            return None;
        }
        let flodbadd::local_peer::PeerLookup::Found { holders } =
            flodbadd::local_peer::resolve_loopback_peer(server_local, peer)
        else {
            return None;
        };
        let mut accounts = holders.iter().map(|holder| process_account(holder.pid));
        let first = accounts.next()??;
        accounts
            .all(|account| account == Some(first))
            .then_some(first)
    }

    /// The application's core: it may not list the processes.
    #[cfg(all(target_os = "macos", not(feature = "caller-lookup")))]
    fn client_uid(server_local: SocketAddr, peer: SocketAddr, _own: u32) -> Option<u32> {
        flodbadd::local_peer::client_end_uid(server_local, peer)
    }

    /// The account the process `pid` acts as.
    #[cfg(all(target_os = "macos", feature = "caller-lookup"))]
    fn process_account(pid: u32) -> Option<u32> {
        // SAFETY: proc_bsdinfo is plain data, and the call writes at most the
        // size given.
        unsafe {
            let mut info: libc::proc_bsdinfo = std::mem::zeroed();
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let read = libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                &mut info as *mut _ as *mut libc::c_void,
                size,
            );
            (read == size).then_some(info.pbi_uid)
        }
    }

    /// Whether the account is a member of one of [`ADMINISTRATOR_GROUPS`],
    /// by the system's user database. An account or a group list that cannot
    /// be read administers nothing.
    fn administers(uid: u32) -> bool {
        if let Some(kept) = ADMINISTERS.get(&uid) {
            let (at, member) = *kept.value();
            if at.elapsed() < GROUPS_KEPT {
                return member;
            }
        }
        let member = uzers::get_user_by_uid(uid).is_some_and(|user| {
            uzers::get_user_groups(user.name(), user.primary_group_id())
                .unwrap_or_default()
                .iter()
                .any(|group| {
                    ADMINISTRATOR_GROUPS
                        .iter()
                        .any(|name| group.name().to_str() == Some(name))
                })
        });
        if ADMINISTERS.len() >= ACCOUNTS_KEPT {
            ADMINISTERS.clear();
        }
        ADMINISTERS.insert(uid, (Instant::now(), member));
        member
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The groups are the system's: this account's, as `id -Gn` lists
        /// them, and an account nobody has administers nothing.
        #[test]
        fn an_accounts_groups_are_the_systems() {
            let listed = std::process::Command::new("id")
                .arg("-Gn")
                .output()
                .expect("id runs");
            let listed = String::from_utf8_lossy(&listed.stdout).to_string();
            let expected = listed
                .split_whitespace()
                .any(|group| ADMINISTRATOR_GROUPS.contains(&group));
            let own = uzers::get_current_uid();
            // `id` lists the groups of this process, the database those of its
            // account: they part only for a process started with others.
            if uzers::get_user_by_uid(own).is_some() && expected {
                assert!(administers(own), "{listed}");
            }
            assert!(!administers(4_000_000_123));
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use super::{ClientAccount, Standing};
    use std::net::SocketAddr;

    const NOT_READ: &str = "no account is read on this system";

    pub(super) fn client_account(
        _: SocketAddr,
        _: SocketAddr,
        _: u64,
    ) -> Result<ClientAccount, &'static str> {
        Err(NOT_READ)
    }

    pub(super) fn standing_of(_: &ClientAccount) -> Standing {
        Standing::Unread { why: NOT_READ }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{windows_operator, ClientAccount, Standing, WindowsClient, WindowsToken};
    use flodbadd::local_peer::{kernel_client_record, KernelRecord};
    use std::ffi::c_void;
    use std::net::SocketAddr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows::Win32::Foundation::{FILETIME, HANDLE};
    use windows::Win32::Security::{
        GetLengthSid, GetTokenInformation, IsWellKnownSid, TokenGroups, TokenUser,
        WinBuiltinAdministratorsSid, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// `SE_GROUP_ENABLED` and `SE_GROUP_USE_FOR_DENY_ONLY` (`winnt.h`).
    const GROUP_ENABLED: u32 = 0x4;
    const GROUP_FOR_REFUSALS_ONLY: u32 = 0x10;

    /// A process reads as the client's only when it started before the
    /// connection was accepted, by the two clocks' rounding.
    const START_TOLERANCE_MS: u64 = 1_000;

    static SERVICE: std::sync::OnceLock<WindowsToken> = std::sync::OnceLock::new();

    pub(super) fn client_account(
        server_local: SocketAddr,
        peer: SocketAddr,
        accepted_at_ms: u64,
    ) -> Result<ClientAccount, &'static str> {
        let owners = match kernel_client_record(server_local, peer) {
            KernelRecord::Named { processes } if !processes.is_empty() => processes,
            _ => return Err("the system names no process for the connection"),
        };
        let mut processes = Vec::with_capacity(owners.len());
        for owner in owners {
            let token = owner
                .start_ms
                .filter(|start| *start <= accepted_at_ms.saturating_add(START_TOLERANCE_MS))
                .and_then(|start| token_of(owner.pid, start))
                .ok_or("the process that opened the connection is gone or could not be read")?;
            processes.push(WindowsClient {
                pid: owner.pid,
                token,
            });
        }
        Ok(ClientAccount::Windows { processes })
    }

    /// Every process must command the service.
    pub(super) fn standing_of(account: &ClientAccount) -> Standing {
        let processes = match account {
            ClientAccount::Windows { processes } if !processes.is_empty() => processes,
            _ => {
                return Standing::Unread {
                    why: "no process was read",
                }
            }
        };
        let service = match SERVICE.get() {
            Some(service) => service,
            None => {
                // SAFETY: the pseudo handle of this process needs no closing.
                let Some(own) = process_token(unsafe { GetCurrentProcess() }) else {
                    return Standing::Unread {
                        why: "this service's own account could not be read",
                    };
                };
                SERVICE.get_or_init(|| own)
            }
        };
        match processes
            .iter()
            .find(|process| !windows_operator(&process.token, service))
        {
            None => Standing::Operator,
            Some(other) => Standing::Other {
                who: format!("process {}", other.pid),
            },
        }
    }

    /// The token of the process `pid`, when it is still the one that started
    /// at `start_ms`: read while the process is held open, so its number
    /// cannot pass to another one in between.
    fn token_of(pid: u32, start_ms: u64) -> Option<WindowsToken> {
        // SAFETY: the handle is owned below.
        let process =
            owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? });
        let process = HANDLE(process.as_raw_handle());
        (started_ms(process)? == start_ms).then(|| process_token(process))?
    }

    /// When the process was created, as `flodbadd::process_events::process_start_ms`
    /// reads it.
    fn started_ms(process: HANDLE) -> Option<u64> {
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: the out parameters are local.
        unsafe { GetProcessTimes(process, created, exited, kernel, user) }.ok()?;
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        flodbadd::process_events::filetime_unix_ms(ticks)
    }

    fn process_token(process: HANDLE) -> Option<WindowsToken> {
        let mut token = HANDLE::default();
        // SAFETY: a query of the token of an open process; owned below.
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
        let token = owned(token);
        let token = HANDLE(token.as_raw_handle());
        let user = information(token, TokenUser)?;
        // SAFETY: the buffer holds the TOKEN_USER the system wrote, whose SID
        // points into the same buffer.
        let account = unsafe {
            let sid = (*(user.as_ptr() as *const TOKEN_USER)).User.Sid;
            std::slice::from_raw_parts(sid.0 as *const u8, GetLengthSid(sid) as usize).to_vec()
        };
        let groups = information(token, TokenGroups)?;
        // SAFETY: the buffer holds the TOKEN_GROUPS the system wrote: the
        // count, then that many entries, whose SIDs point into the same
        // buffer.
        let administrator = unsafe {
            let groups = groups.as_ptr() as *const TOKEN_GROUPS;
            let first = std::ptr::addr_of!((*groups).Groups)
                as *const windows::Win32::Security::SID_AND_ATTRIBUTES;
            std::slice::from_raw_parts(first, (*groups).GroupCount as usize)
                .iter()
                .any(|group| {
                    group.Attributes & GROUP_ENABLED != 0
                        && group.Attributes & GROUP_FOR_REFUSALS_ONLY == 0
                        && IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid).as_bool()
                })
        };
        Some(WindowsToken {
            account,
            administrator,
        })
    }

    /// What the token says for `class`, in a buffer aligned for the pointers
    /// it holds.
    fn information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
        let mut size = 0u32;
        // SAFETY: a size query; nothing is written but `size`.
        let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut size) };
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: the buffer holds at least `size` bytes.
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some(buffer.as_mut_ptr() as *mut c_void),
                size,
                &mut size,
            )
        }
        .ok()?;
        Some(buffer)
    }

    fn owned(handle: HANDLE) -> OwnedHandle {
        // SAFETY: the handle was just opened by this module and is given to
        // its one owner.
        unsafe { OwnedHandle::from_raw_handle(handle.0) }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// This process's token says what `whoami` says of it, and a process
        /// that started at another time is not read.
        #[test]
        fn a_token_says_whether_its_holder_is_an_elevated_administrator() {
            // SAFETY: the pseudo handle of this process needs no closing.
            let own = process_token(unsafe { GetCurrentProcess() }).expect("the own token");
            assert_eq!(
                Some(own.administrator),
                crate::admin::windows_elevation(),
                "the group and the elevation agree for an ordinary account's process"
            );
            assert!(!own.account.is_empty());
            let pid = std::process::id();
            let start = flodbadd::process_events::process_start_ms(pid).expect("the own start");
            assert_eq!(token_of(pid, start), Some(own));
            assert_eq!(token_of(pid, start + 1), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: u32 = 1000;
    const BOB: u32 = 1001;

    /// Who commands a service on Linux and macOS, by the account it runs as.
    #[test]
    fn an_account_commands_the_service_by_what_it_may_do() {
        let root = UnixService {
            account: 0,
            started_by: vec![BOB],
        };
        let of_alice = UnixService {
            account: ALICE,
            started_by: Vec::new(),
        };
        for (caller, service, administers, commands) in [
            // Root, always.
            (0, &root, false, true),
            (0, &of_alice, false, true),
            // An administrator of the computer commands root's service.
            (ALICE, &root, true, true),
            // Any other account does not.
            (ALICE, &root, false, false),
            (65534, &root, false, false),
            // The account that started it through sudo does.
            (BOB, &root, false, true),
            // A service an ordinary account runs answers that account, and no
            // other, an administrator included: it has that account's files.
            (ALICE, &of_alice, false, true),
            (BOB, &of_alice, true, false),
        ] {
            assert_eq!(
                unix_operator(caller, service, |_| administers),
                commands,
                "{caller} on {service:?}, administers: {administers}"
            );
        }
    }

    /// The groups of an account are asked only when they can change the
    /// answer.
    #[test]
    fn groups_are_asked_for_roots_service_alone() {
        let root = UnixService::default();
        let of_alice = UnixService {
            account: ALICE,
            started_by: Vec::new(),
        };
        let not_asked = |uid: u32| -> bool { panic!("the groups of {uid} were asked") };
        assert!(unix_operator(0, &root, not_asked));
        assert!(unix_operator(ALICE, &of_alice, not_asked));
        assert!(!unix_operator(BOB, &of_alice, not_asked));
    }

    /// Who commands a service on Windows, by the two tokens.
    #[test]
    fn a_token_commands_the_service_by_its_administrators_group() {
        let token = |account: u8, administrator: bool| WindowsToken {
            account: vec![account],
            administrator,
        };
        for (caller, service, commands) in [
            // SYSTEM's service: an elevated administrator, SYSTEM itself.
            (token(2, true), token(1, true), true),
            (token(1, true), token(1, true), true),
            // An administrator's program without elevation, another account.
            (token(2, false), token(1, true), false),
            (token(3, false), token(1, true), false),
            // A service an administrator started elevated: the same account
            // without elevation has fewer rights than it.
            (token(2, false), token(2, true), false),
            // A service an ordinary account runs: that account, and an
            // elevated administrator.
            (token(3, false), token(3, false), true),
            (token(4, false), token(3, false), false),
            (token(2, true), token(3, false), true),
        ] {
            assert_eq!(
                windows_operator(&caller, &service),
                commands,
                "{caller:?} on {service:?}"
            );
        }
    }

    /// A connection of this process's own is read, and commands a service
    /// that runs as it does; an end nobody has is not read.
    #[cfg(any(target_os = "linux", target_os = "macos", feature = "caller-lookup"))]
    #[test]
    fn the_account_behind_a_connection_is_read() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, peer) = listener.accept().unwrap();
        let now = flodbadd::process_events::now_ms();
        let server_local = accepted.local_addr().unwrap();
        assert_eq!(standing(server_local, peer, now), Standing::Operator);
        // Read here and judged elsewhere, as the helper's answer is.
        let read = client_account(server_local, peer, now).unwrap();
        let sent: ClientAccount =
            serde_json::from_str(&serde_json::to_string(&read).unwrap()).unwrap();
        assert_eq!(sent, read);
        assert_eq!(standing_of(&sent), Standing::Operator);
        let nobody = SocketAddr::new(peer.ip(), 1);
        assert!(matches!(
            standing(server_local, nobody, now),
            Standing::Unread { .. }
        ));
        let elsewhere: SocketAddr = "10.0.0.1:4000".parse().unwrap();
        assert!(matches!(
            standing(server_local, elsewhere, now),
            Standing::Unread { .. }
        ));
        drop(client);
    }
}
