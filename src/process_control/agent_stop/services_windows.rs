//! The Windows service manager, as the stop engine reads and asks it.
//!
//! A request to stop or start a service returns when the service answered,
//! which may take thirty seconds, and any call waits while the service
//! manager is busy. Each is made on a thread of its own and waited for a
//! short time only, so that a request stays within its budget.

use super::services::{
    program_of, Asked, Service, ServiceManager, ServiceReading, ServiceState, Starts,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;
use windows::core::{Error, HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_DATABASE_LOCKED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_REQUEST_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatusEx, StartServiceW, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START, SERVICE_CONTROL_STOP, SERVICE_DISABLED,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
};

/// How long one call is waited for.
const LONGEST_CALL: Duration = Duration::from_secs(2);
/// The most calls that are still under way after they were given up.
const MOST_CALLS: usize = 8;
/// The most bytes the system gives for the configuration of a service.
const LONGEST_CONFIG: usize = 8 * 1024;

/// The calls under way.
static CALLS: AtomicUsize = AtomicUsize::new(0);

/// One call under way, until it returned.
struct Call;

impl Call {
    fn begin() -> Option<Self> {
        let call = Self;
        // Counted before it is compared: two that begin at once are two.
        (CALLS.fetch_add(1, Ordering::SeqCst) < MOST_CALLS).then_some(call)
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        CALLS.fetch_sub(1, Ordering::SeqCst);
    }
}

enum Answer<T> {
    Given(T),
    /// The call is still under way.
    Late,
    /// The call was not made.
    NotMade,
}

fn in_time<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Answer<T> {
    let Some(call) = Call::begin() else {
        return Answer::NotMade;
    };
    let (answer, answered) = mpsc::channel();
    let thread = std::thread::Builder::new().name("agent-service".to_string());
    let started = thread.spawn(move || {
        let _call = call;
        // Nobody waits any more when it took too long.
        let _ = answer.send(work());
    });
    if started.is_err() {
        return Answer::NotMade;
    }
    match answered.recv_timeout(LONGEST_CALL) {
        Ok(given) => Answer::Given(given),
        Err(_) => Answer::Late,
    }
}

const NO_ANSWER: &str = "the service manager did not answer";

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by this module and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn is(error: &Error, code: WIN32_ERROR) -> bool {
    error.code() == code.to_hresult()
}

/// The service manager and the service `name`, opened for `rights` only.
fn open(name: &str, rights: u32) -> Result<(Handle, Handle), Error> {
    // SAFETY: the name outlives the calls, and each handle is closed by its
    // owner, the service's before the manager's.
    unsafe {
        let manager = Handle(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )?);
        let service = Handle(OpenServiceW(manager.0, &HSTRING::from(name), rights)?);
        Ok((service, manager))
    }
}

fn read(name: &str) -> Result<Service, Error> {
    let (service, _manager) = open(name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)?;
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: the buffer is the whole of `status`, whose fields are numbers.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(service.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed)?;
    }
    // Eight bytes an item: the structure at its start holds pointers.
    let mut buffer = vec![0u64; LONGEST_CONFIG / 8];
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: the buffer is aligned for the structure and as long as said.
    // What the structure points to is in the buffer, which outlives it.
    let (kind, start, command) = unsafe {
        QueryServiceConfigW(service.0, Some(config), LONGEST_CONFIG as u32, &mut needed)?;
        let command = (*config).lpBinaryPathName;
        (
            (*config).dwServiceType,
            (*config).dwStartType,
            if command.is_null() {
                String::new()
            } else {
                command.to_string().unwrap_or_default()
            },
        )
    };
    Ok(Service {
        state: match status.dwCurrentState {
            SERVICE_STOPPED => ServiceState::Stopped,
            SERVICE_START_PENDING => ServiceState::Starting,
            SERVICE_STOP_PENDING => ServiceState::Stopping,
            _ => ServiceState::Running,
        },
        pid: (status.dwProcessId != 0).then_some(status.dwProcessId),
        alone: kind.0 & SERVICE_WIN32_OWN_PROCESS.0 != 0
            && kind.0 & SERVICE_WIN32_SHARE_PROCESS.0 == 0,
        starts: match start {
            SERVICE_AUTO_START => Starts::WithTheMachine,
            SERVICE_DISABLED => Starts::Never,
            _ => Starts::OnDemand,
        },
        program: program_of(&command).and_then(real_path),
    })
}

/// The file a path leads to, on a drive of this machine.
fn real_path(path: &str) -> Option<String> {
    let real = std::fs::canonicalize(path).ok()?;
    let real = real.to_str()?;
    let real = real.strip_prefix(r"\\?\").unwrap_or(real);
    // A share of another machine is no program an agent brings.
    (!real.starts_with(r"UNC\") && !real.starts_with(r"\\")).then(|| real.to_string())
}

fn ask_to_stop(name: &str) -> Result<(), Error> {
    let (service, _manager) = open(name, SERVICE_STOP)?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the status outlives the call.
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }
}

fn ask_to_start(name: &str) -> Result<(), Error> {
    let (service, _manager) = open(name, SERVICE_START)?;
    // SAFETY: no arguments are passed.
    unsafe { StartServiceW(service.0, None) }
}

fn asked(answer: Answer<Result<(), Error>>) -> Asked {
    match answer {
        Answer::Given(Ok(())) => Asked::Taken,
        // The request was made: what the service does is looked at.
        Answer::Late => Asked::Taken,
        Answer::NotMade => Asked::Failed(NO_ANSWER.to_string()),
        Answer::Given(Err(error)) => {
            if is(&error, ERROR_SERVICE_NOT_ACTIVE) || is(&error, ERROR_SERVICE_ALREADY_RUNNING) {
                Asked::Already
            } else if is(&error, ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
                || is(&error, ERROR_SERVICE_DATABASE_LOCKED)
            {
                Asked::NotNow
            } else if is(&error, ERROR_SERVICE_REQUEST_TIMEOUT) {
                Asked::Taken
            } else if is(&error, ERROR_ACCESS_DENIED) {
                Asked::Denied
            } else {
                Asked::Failed(format!(
                    "the service manager refused: {}",
                    error.message().trim()
                ))
            }
        }
    }
}

/// This machine's service manager.
pub(super) struct Manager;

impl ServiceManager for Manager {
    fn read(&self, name: &str) -> ServiceReading {
        let name = name.to_string();
        match in_time(move || read(&name)) {
            Answer::Given(Ok(service)) => ServiceReading::Installed(service),
            Answer::Given(Err(error)) if is(&error, ERROR_SERVICE_DOES_NOT_EXIST) => {
                ServiceReading::Absent
            }
            Answer::Given(Err(error)) => ServiceReading::Unreadable(format!(
                "it could not be read: {}",
                error.message().trim()
            )),
            Answer::Late | Answer::NotMade => ServiceReading::Unreadable(NO_ANSWER.to_string()),
        }
    }

    fn stop(&self, name: &str) -> Asked {
        let name = name.to_string();
        asked(in_time(move || ask_to_stop(&name)))
    }

    fn start(&self, name: &str) -> Asked {
        let name = name.to_string();
        asked(in_time(move || ask_to_start(&name)))
    }
}
