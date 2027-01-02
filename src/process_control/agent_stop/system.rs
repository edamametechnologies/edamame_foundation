//! The running system, as the stop engine reads and signals it.

#[cfg(any(test, target_os = "windows"))]
use super::engine::Program;
#[cfg(unix)]
use super::engine::{image_tool_name, script_argument};
use super::engine::{Detail, Host, Owner, Row, Sent, Signal};
use super::homes::Homes;
#[cfg(any(test, target_os = "windows"))]
use super::services::ServiceManager;
use crate::agent_folders::disks::Disks;
use flodbadd::process_events::{process_start_ms, rundown_row_holds};
use once_cell::sync::Lazy;
use std::cell::OnceCell;
use std::collections::HashMap;
#[cfg(any(test, target_os = "windows"))]
use std::collections::HashSet;
use std::time::Duration;
#[cfg(any(test, target_os = "windows"))]
use std::time::Instant;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, UpdateKind};

/// This machine's processes.
pub(super) struct System;

fn lower_name(name: &std::ffi::OsStr) -> String {
    let name = name.to_string_lossy().trim().to_ascii_lowercase();
    name.strip_suffix(".exe")
        .map(str::to_string)
        .unwrap_or(name)
}

/// A process that ended and waits to be collected is no running process: it
/// is not listed, so it is neither stopped nor taken for the agent still
/// running.
fn has_ended(process: &sysinfo::Process) -> bool {
    matches!(
        process.status(),
        sysinfo::ProcessStatus::Zombie | sysinfo::ProcessStatus::Dead
    )
}

/// The file a process runs, which is what a program is known by. On macOS
/// and Windows the library gives the path the program was started by, which
/// may be a link; the kernel gives the file, as the library does on Linux.
///
/// The kernel gives none on macOS for a file that was removed since the
/// start (an agent that updated itself): what the program was started by is
/// then all there is. For one that was replaced it gives the path, where the
/// new file is.
fn image_of(pid: u32, process: &sysinfo::Process) -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    if let Some(file) = super::super::process_image_path(pid) {
        return Some(file);
    }
    #[cfg(target_os = "linux")]
    let _ = pid;
    started_as(process)
}

/// The path of a process's program as the library gives it: see
/// [`image_of`].
fn started_as(process: &sysinfo::Process) -> Option<String> {
    process
        .exe()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.trim_end_matches(" (deleted)").to_string())
        .filter(|path| !path.trim().is_empty())
}

/// Whether `pid` is still the process that started at `start_ms`, and not one
/// that ended and waits to be collected. `None` when a process runs there and
/// its start could not be read.
fn is_still(pid: u32, start_ms: u64) -> Option<bool> {
    let alive = || super::super::process_is_alive(pid);
    if !alive() {
        return Some(false);
    }
    match process_start_ms(pid) {
        Some(now) => Some(now == start_ms),
        // It may have ended since.
        None => (!alive()).then_some(false),
    }
}

const START_UNREADABLE: &str = "its start could not be read";

/// A process's command line. On macOS it is read with flodbadd's exact
/// parse of the kernel's argument area: a program that replaced its command
/// line with a title (Node, Bun) leaves empty arguments behind the title,
/// and the library's own reading would take the environment that follows
/// for the rest of the arguments, so a title would never be read whole.
/// Linux and Windows give the argument area only.
fn command_line_of(pid: u32, process: &sysinfo::Process) -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let _ = process;
        flodbadd::process_args::macos_command_line(pid).unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        process
            .cmd()
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }
}

/// Where the script a runtime runs as `argv` leads, when it is a link: the
/// command of a package is one (`/usr/local/bin/<command>`), and the runtime
/// is given the link's own path. Only the link is read, never what it leads
/// to, and only for a user's process: the link of a process of the system
/// account can be in a folder a user may write to, and it is evidence there.
/// A link on another machine is not read: the process says the path, and a
/// machine that does not answer would hold every stop.
#[cfg(unix)]
pub(super) fn script_file_of(
    image: Option<&str>,
    argv: &[String],
    owner: Owner,
    disks: &OnceCell<Disks>,
) -> Option<String> {
    use std::path::{Path, PathBuf};
    /// The most links one command goes through.
    const MOST_LINKS: usize = 4;
    let tool = image.and_then(image_tool_name)?;
    let stem = crate::vuln_detector_params::script_runtime_stem(&tool);
    if owner != Owner::User || !crate::vuln_detector_params::is_script_runtime_basename(stem) {
        return None;
    }
    let mut script = PathBuf::from(script_argument(argv)?);
    if !script.is_absolute() {
        return None;
    }
    let mut leads_to = None;
    for _ in 0..MOST_LINKS {
        let Some(target) = disks.get_or_init(Disks::read).link_at(&script) else {
            break;
        };
        // A relative target starts in the folder of the link.
        script = script.parent().unwrap_or(Path::new("/")).join(target);
        leads_to = Some(script.to_string_lossy().into_owned());
    }
    leads_to
}

/// On Windows the command of a package is a script of its own, which gives
/// the runtime the file's path: there is no link to read.
#[cfg(target_os = "windows")]
fn script_file_of(
    _image: Option<&str>,
    _argv: &[String],
    _owner: Owner,
    _disks: &OnceCell<Disks>,
) -> Option<String> {
    None
}

#[cfg(unix)]
fn owner_of(process: &sysinfo::Process) -> Owner {
    // The account a process started as and the one it acts as: either one
    // being root makes it the system's.
    match (process.user_id(), process.effective_user_id()) {
        (None, _) | (_, None) => Owner::Unknown,
        (Some(real), Some(effective)) if **real == 0 || **effective == 0 => Owner::Privileged,
        _ => Owner::User,
    }
}

#[cfg(target_os = "windows")]
fn owner_of(process: &sysinfo::Process) -> Owner {
    // LocalSystem, LocalService and NetworkService.
    const SERVICE_ACCOUNTS: [&str; 3] = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];
    match process.user_id() {
        None => Owner::Unknown,
        Some(user) => {
            let sid = std::ops::Deref::deref(user).to_string();
            if SERVICE_ACCOUNTS.contains(&sid.as_str()) {
                Owner::Privileged
            } else {
                Owner::User
            }
        }
    }
}

/// The home of an account (a number, or a SID on Windows), from the system's
/// own list of accounts.
fn home_of(account: &str) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    return crate::secret_store::account_home_dir(account.parse().ok()?);
    #[cfg(target_os = "windows")]
    return crate::runner_cli::profile_path_from_sid(account);
}

static HOMES: Lazy<Homes> = Lazy::new(|| Homes::new(home_of));

impl Host for System {
    fn self_pid(&self) -> u32 {
        std::process::id()
    }

    fn own_image(&self) -> Option<String> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if let Some(file) = super::super::process_image_path(std::process::id()) {
            return Some(file);
        }
        std::env::current_exe()
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
    }

    fn table(&self) -> Option<Vec<Row>> {
        let mut system = sysinfo::System::new().ok()?;
        // Processes only: a thread is no process of its own.
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .without_tasks(),
        );
        let rows: Vec<Row> = system
            .processes()
            .iter()
            .filter(|(_, process)| !has_ended(process))
            .map(|(pid, process)| Row {
                pid: pid.as_u32(),
                ppid: process.parent().map(Pid::as_u32),
                started_secs: process.start_time(),
                name: lower_name(process.name()),
                image: image_of(pid.as_u32(), process),
            })
            .collect();
        // An empty table is one that was not read.
        (!rows.is_empty()).then_some(rows)
    }

    fn details(&self, pids: &[u32]) -> HashMap<u32, Detail> {
        // Each pid once: a refresh of a list that names a pid twice drops
        // that process from the table it fills.
        let mut pids: Vec<u32> = pids.iter().copied().filter(|pid| *pid != 0).collect();
        pids.sort_unstable();
        pids.dedup();
        let before: Vec<Option<u64>> = pids.iter().map(|pid| process_start_ms(*pid)).collect();
        let wanted: Vec<Pid> = pids.iter().map(|pid| Pid::from_u32(*pid)).collect();
        let Ok(mut system) = sysinfo::System::new() else {
            return HashMap::new();
        };
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&wanted),
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .with_cmd(UpdateKind::Always)
                .with_user(UpdateKind::Always)
                .without_tasks(),
        );
        let mut details = HashMap::new();
        let disks = OnceCell::new();
        for (pid, before) in pids.iter().zip(before) {
            let Some(process) = system
                .process(Pid::from_u32(*pid))
                .filter(|process| !has_ended(process))
            else {
                continue;
            };
            let argv = command_line_of(*pid, process);
            let image = image_of(*pid, process);
            let owner = owner_of(process);
            let detail = Detail {
                start_ms: before.unwrap_or(0),
                script_file: script_file_of(image.as_deref(), &argv, owner, &disks),
                image,
                started_as: started_as(process),
                // An empty command line is one that was not read (rights, a
                // process that is exiting).
                argv: (!argv.is_empty()).then_some(argv),
                owner,
            };
            // The pid must still be the process that was read: one that
            // ended, or whose pid went to another process meanwhile, gives
            // no detail.
            if rundown_row_holds(before, process_start_ms(*pid)) {
                details.insert(*pid, detail);
            }
        }
        details
    }

    fn alive(&self, pid: u32) -> bool {
        super::super::process_is_alive(pid)
    }

    /// A process whose start cannot be read is not one that ended.
    fn running(&self, pid: u32, start_ms: u64) -> bool {
        is_still(pid, start_ms) != Some(false)
    }

    fn signal(&self, pid: u32, start_ms: u64, signal: Signal) -> Sent {
        platform::signal(pid, start_ms, signal)
    }

    fn homes_hold(&self, pids: &[u32], folders: &[String]) -> HashMap<u32, (u64, Option<bool>)> {
        let wanted: Vec<Pid> = pids.iter().map(|pid| Pid::from_u32(*pid)).collect();
        let Ok(mut system) = sysinfo::System::new() else {
            return HashMap::new();
        };
        // The account alone: a command line can be made to be waited for.
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&wanted),
            true,
            ProcessRefreshKind::nothing()
                .with_user(UpdateKind::Always)
                .without_tasks(),
        );
        pids.iter()
            .filter_map(|pid| {
                let process = system.process(Pid::from_u32(*pid))?;
                let start_ms = process_start_ms(*pid)?;
                let holds = process.user_id().and_then(|user| {
                    HOMES.known(&std::ops::Deref::deref(user).to_string(), folders)
                });
                Some((*pid, (start_ms, holds)))
            })
            .collect()
    }

    fn no_quit_request(&self) -> Option<&'static str> {
        platform::NO_QUIT_REQUEST
    }

    #[cfg(any(test, target_os = "windows"))]
    fn ask_to_close(&self, programs: &[Program], until: Instant) -> HashSet<u32> {
        super::windows_asked::ask(programs, until, platform::close_program)
    }

    #[cfg(any(test, target_os = "windows"))]
    fn services(&self) -> Option<&dyn ServiceManager> {
        platform::SERVICES
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[cfg(unix)]
mod platform {
    use super::{is_still, Sent, Signal, START_UNREADABLE};

    pub const NO_QUIT_REQUEST: Option<&str> = None;

    /// Not called: this platform has a request to quit.
    #[cfg(test)]
    pub fn close_program(_: &super::Program, _: super::Duration) -> bool {
        false
    }
    /// No agent brings a service here.
    #[cfg(test)]
    pub const SERVICES: Option<&dyn super::ServiceManager> = None;

    fn number(signal: Signal) -> libc::c_int {
        match signal {
            Signal::Quit => libc::SIGTERM,
            Signal::Force => libc::SIGKILL,
        }
    }

    /// What became of a signal call that returned zero or not.
    fn sent(delivered: bool) -> Sent {
        if delivered {
            return Sent::Delivered;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Sent::Gone,
            Some(libc::EPERM) => Sent::Denied,
            other => Sent::Failed(format!("the signal failed: errno {other:?}")),
        }
    }

    /// Why nothing is sent: the process is gone, or it cannot be told to be
    /// the one meant. `None` when it is.
    fn withheld(pid: u32, start_ms: u64) -> Option<Sent> {
        match is_still(pid, start_ms) {
            Some(true) => None,
            Some(false) => Some(Sent::Gone),
            None => Some(Sent::Failed(START_UNREADABLE.to_string())),
        }
    }

    /// Checks, then signals by pid: between the two, the process may end
    /// and its pid go to another. The system hands a pid out again only
    /// after every other one, so the window is the time of two system
    /// calls against the turn of the whole pid space.
    fn signal_by_pid(pid: u32, start_ms: u64, signal: Signal) -> Sent {
        if let Some(why) = withheld(pid, start_ms) {
            return why;
        }
        // SAFETY: plain kill(2).
        sent(unsafe { libc::kill(pid as libc::pid_t, number(signal)) } == 0)
    }

    /// On Linux the signal goes to a descriptor of the process: what the
    /// descriptor names does not change when the pid is handed out again,
    /// so the start read after it was opened is that of the process that is
    /// signalled.
    #[cfg(target_os = "linux")]
    pub fn signal(pid: u32, start_ms: u64, signal: Signal) -> Sent {
        // SAFETY: pidfd_open takes a pid and flags and returns a descriptor
        // or -1; the descriptor is closed below.
        let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        if descriptor < 0 {
            return match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => Sent::Gone,
                // A kernel or a sandbox without process descriptors.
                _ => signal_by_pid(pid, start_ms, signal),
            };
        }
        let descriptor = descriptor as libc::c_int;
        let outcome = if let Some(why) = withheld(pid, start_ms) {
            why
        } else {
            // SAFETY: the descriptor is the one opened above; no signal
            // information is passed.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    descriptor,
                    number(signal),
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            sent(rc == 0)
        };
        // SAFETY: the descriptor was opened above and is not used again.
        unsafe { libc::close(descriptor) };
        outcome
    }

    #[cfg(not(target_os = "linux"))]
    pub fn signal(pid: u32, start_ms: u64, signal: Signal) -> Sent {
        signal_by_pid(pid, start_ms, signal)
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::super::services_windows::Manager;
    use super::{process_start_ms, Sent, ServiceManager, Signal};
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE,
    };

    const STILL_ACTIVE: u32 = 259;

    pub const SERVICES: Option<&dyn ServiceManager> = Some(&Manager);

    /// A console event would reach every program that shares the console, so
    /// a program without a window is terminated. One that has a window is
    /// asked to close it (`close_program`).
    pub const NO_QUIT_REQUEST: Option<&str> =
        Some("terminated: it has no window that could be asked to close");

    pub use super::super::windows_asked::in_session::close_program;

    pub fn signal(pid: u32, start_ms: u64, signal: Signal) -> Sent {
        if signal == Signal::Quit {
            return Sent::Failed("no request to quit on this platform".to_string());
        }
        // SAFETY: the handle is opened, used and closed here.
        unsafe {
            let handle = match OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            ) {
                Ok(handle) => handle,
                Err(error) if error.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    return Sent::Denied
                }
                Err(error) if error.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                    return Sent::Gone
                }
                Err(error) => return Sent::Failed(format!("OpenProcess failed: {error}")),
            };
            // While the handle is open the pid is not handed out again: the
            // start read by pid now is that of the process the handle names.
            let mut code: u32 = 0;
            let has_ended = GetExitCodeProcess(handle, &mut code).is_ok() && code != STILL_ACTIVE;
            let start = process_start_ms(pid);
            let outcome = if has_ended || start.is_some_and(|now| now != start_ms) {
                Sent::Gone
            } else if start.is_none() {
                Sent::Failed(super::START_UNREADABLE.to_string())
            } else {
                match TerminateProcess(handle, 137) {
                    Ok(()) => Sent::Delivered,
                    Err(error) if error.code() == ERROR_ACCESS_DENIED.to_hresult() => Sent::Denied,
                    Err(error) => Sent::Failed(format!("TerminateProcess failed: {error}")),
                }
            };
            let _ = CloseHandle(handle);
            outcome
        }
    }
}
