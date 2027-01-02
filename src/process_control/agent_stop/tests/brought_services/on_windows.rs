//! The services on the service manager of a Windows machine: a service each
//! test installs, under a name and in a folder of its own, and removes.
//! Installing one takes an administrator, so these run when asked for:
//! `cargo test --lib -- --ignored brought_services::on_windows`. The one that
//! ends a process runs as the system account, as the product does: a process
//! of that account is not an administrator's to end.
//!
//! The service is a copy of this test program, which the system starts as
//! [`the_service_itself`].

use super::super::super::services_windows::Manager;
use super::super::super::system::System;
use super::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Condvar, Mutex};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::System::Services::*;

/// The folder the service's program lies in, and the published piece of it.
const FOLDER: &str = "InventedTool_1.0";
const PLACE: &str = "/inventedtool_";
/// On the command line of a service that ignores the request to stop.
const STUBBORN: &str = "ignores-the-request-to-stop";

/// One service of the test's own, removed with its process when it is
/// dropped.
struct Installed {
    name: String,
    program: PathBuf,
    handle: SC_HANDLE,
    manager: SC_HANDLE,
    _folder: tempfile::TempDir,
}

/// The libraries this program needs beside the system's: the account a
/// service runs as does not find them where this one does.
fn copy_libraries(to: &Path) {
    let system = crate::account_session::windows_dir()
        .join("System32")
        .join("Npcap");
    let places: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    for library in ["wpcap.dll", "Packet.dll"] {
        let found = std::iter::once(&system)
            .chain(&places)
            .map(|place| place.join(library))
            .find(|file| file.is_file());
        if let Some(file) = found {
            std::fs::copy(file, to.join(library)).expect("a copy of the library");
        }
    }
}

impl Installed {
    fn new(start: SERVICE_START_TYPE, stubborn: bool) -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "InventedToolService-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        );
        // Not the temporary folder: the system account's is the system's own,
        // where no program is an agent's.
        let data = std::env::var_os("ProgramData").expect("the machine's data folder");
        let folder = tempfile::tempdir_in(data).expect("a directory");
        let place = folder.path().join(FOLDER);
        std::fs::create_dir(&place).expect("the program's folder");
        let program = place.join("invented-svc.exe");
        std::fs::copy(std::env::current_exe().expect("this program"), &program)
            .expect("a copy of this program");
        copy_libraries(&place);
        let command = format!(
            "\"{}\" --ignored --exact {}::the_service_itself --nocapture {}",
            program.display(),
            module_path!()
                .split_once("::")
                .expect("a module of the crate")
                .1,
            if stubborn { STUBBORN } else { "" }
        );
        // SAFETY: the texts outlive the calls; the handles are closed when
        // the service is dropped.
        let (manager, handle) = unsafe {
            let manager = OpenSCManagerW(
                PCWSTR::null(),
                PCWSTR::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
            .expect("an administrator runs this test");
            let name = HSTRING::from(&name);
            let handle = CreateServiceW(
                manager,
                &name,
                &name,
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                start,
                SERVICE_ERROR_IGNORE,
                &HSTRING::from(command),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
            .expect("the test's own service");
            (manager, handle)
        };
        Self {
            name,
            program,
            handle,
            manager,
            _folder: folder,
        }
    }

    fn rules(&self, place: &str) -> Rules {
        rules_with(vec![service_entry(&["windows"], &[&self.name], &[place])])
    }

    fn read(&self) -> Service {
        match Manager.read(&self.name) {
            ServiceReading::Installed(service) => service,
            other => panic!("the test's own service: {other:?}"),
        }
    }

    fn is_its_program(&self, image: &str) -> bool {
        let real = |path: &Path| path.canonicalize().expect("the program");
        real(Path::new(image)) == real(&self.program)
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        // The test's own service, and the process it runs in.
        if let ServiceReading::Installed(Service { pid: Some(pid), .. }) = Manager.read(&self.name)
        {
            if let Some(detail) = System.details(&[pid]).remove(&pid) {
                let ours = detail
                    .image
                    .as_deref()
                    .is_some_and(|image| self.is_its_program(image));
                if ours {
                    let _ = System.signal(pid, detail.start_ms, Signal::Force);
                }
            }
        }
        // SAFETY: the handles were opened by `new` and are closed once.
        unsafe {
            let _ = DeleteService(self.handle);
            let _ = CloseServiceHandle(self.handle);
            let _ = CloseServiceHandle(self.manager);
        }
        // Its program can be removed once the process let go of it.
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn asked(action: AgentStopAction) -> AgentStopRequest {
    AgentStopRequest {
        grace_ms: 5_000,
        ..with_services(action)
    }
}

/// The only row of the answer.
fn the_row(request: &AgentStopRequest, rules: &Rules) -> AgentProcessOutcome {
    let started = Instant::now();
    let mut report = run(request, rules, &System);
    eprintln!(
        "{:?} after {} ms: {:?}",
        request.action,
        started.elapsed().as_millis(),
        report.processes
    );
    assert!(report.measured, "{}", report.detail);
    assert!(started.elapsed() < agent_stop_call_budget(request.grace_ms));
    assert_eq!(report.processes.len(), 1, "{report:?}");
    report.processes.remove(0)
}

#[test]
#[ignore = "installs a service: for an administrator"]
fn a_service_is_started_named_and_stopped_by_the_service_manager() {
    let installed = Installed::new(SERVICE_AUTO_START, false);
    let rules = installed.rules(PLACE);
    let service = installed.read();
    assert_eq!(
        (service.state, service.pid, service.alone, service.starts),
        (ServiceState::Stopped, None, true, Starts::WithTheMachine)
    );
    assert!(installed.is_its_program(service.program.as_deref().expect("its program")));
    // Stopped: there is nothing to name, nor to stop.
    for action in [AgentStopAction::Probe, AgentStopAction::Stop] {
        let report = run(&asked(action), &rules, &System);
        assert!(report.processes.is_empty(), "{report:?}");
    }

    for _ in 0..2 {
        let started = the_row(&asked(AgentStopAction::StartServices), &rules);
        assert_eq!(started.outcome, OUTCOME_STARTED, "{started:?}");
        assert!(installed.is_its_program(&started.image), "{started:?}");
        let again = the_row(&asked(AgentStopAction::StartServices), &rules);
        assert_eq!(
            (again.outcome.as_str(), again.pid, again.start_ms),
            (OUTCOME_RUNNING, started.pid, started.start_ms)
        );
        let named = the_row(&asked(AgentStopAction::Probe), &rules);
        assert_eq!(
            (named.outcome.as_str(), named.pid),
            (OUTCOME_RUNNING, started.pid)
        );
        let stopped = the_row(&asked(AgentStopAction::Stop), &rules);
        assert_eq!(
            (stopped.outcome.as_str(), stopped.pid),
            (OUTCOME_STOPPED, started.pid)
        );
        assert!(!System.running(started.pid, started.start_ms));
        assert_eq!(installed.read().state, ServiceState::Stopped);
        // It comes back with the machine: its start type is as it was.
        assert_eq!(installed.read().starts, Starts::WithTheMachine);
    }
}

/// The name is the entry's and the program lies elsewhere: neither stopped
/// nor started.
#[test]
#[ignore = "installs a service: for an administrator"]
fn a_service_of_another_place_is_neither_stopped_nor_started() {
    let installed = Installed::new(SERVICE_AUTO_START, false);
    let elsewhere = installed.rules("/anothertool_");
    let row = the_row(&asked(AgentStopAction::StartServices), &elsewhere);
    assert_eq!(row.outcome, OUTCOME_REFUSED, "{row:?}");
    assert_eq!(installed.read().state, ServiceState::Stopped);

    let ours = installed.rules(PLACE);
    let started = the_row(&asked(AgentStopAction::StartServices), &ours);
    let row = the_row(&asked(AgentStopAction::Stop), &elsewhere);
    assert_eq!(
        (row.outcome.as_str(), row.pid),
        (OUTCOME_REFUSED, started.pid)
    );
    assert!(System.running(started.pid, started.start_ms));
}

#[test]
#[ignore = "installs a service and ends its process: for the system account"]
fn a_service_that_ignores_the_request_is_ended_and_started_again() {
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    assert!(
        profile.to_ascii_lowercase().ends_with("systemprofile"),
        "run this test as the system account"
    );
    let installed = Installed::new(SERVICE_AUTO_START, true);
    let rules = installed.rules(PLACE);
    let started = the_row(&asked(AgentStopAction::StartServices), &rules);
    assert_eq!(started.outcome, OUTCOME_STARTED, "{started:?}");
    let row = the_row(
        &AgentStopRequest {
            grace_ms: 1_000,
            ..asked(AgentStopAction::Stop)
        },
        &rules,
    );
    assert_eq!(
        (row.outcome.as_str(), row.pid),
        (OUTCOME_FORCED, started.pid)
    );
    assert!(!System.running(started.pid, started.start_ms));
    let again = the_row(&asked(AgentStopAction::StartServices), &rules);
    assert_eq!(again.outcome, OUTCOME_STARTED, "{again:?}");
}

#[test]
#[ignore = "installs a service: for an administrator"]
fn a_service_started_by_hand_stays_stopped() {
    let installed = Installed::new(SERVICE_DEMAND_START, false);
    let row = the_row(
        &asked(AgentStopAction::StartServices),
        &installed.rules(PLACE),
    );
    assert_eq!(row.outcome, OUTCOME_REFUSED, "{row:?}");
    assert_eq!(installed.read().state, ServiceState::Stopped);
}

#[test]
fn a_service_that_is_not_installed_is_absent() {
    assert_eq!(
        Manager.read("InventedToolService-of-nobody"),
        ServiceReading::Absent
    );
}

// ---------------------------------------------------------------------------
// The service itself, in the process the system started
// ---------------------------------------------------------------------------

static STOP: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

fn is_stubborn() -> bool {
    std::env::args().any(|argument| argument == STUBBORN)
}

unsafe extern "system" fn on_control(
    control: u32,
    _kind: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP && !is_stubborn() {
        *STOP.0.lock().unwrap() = true;
        STOP.1.notify_all();
    }
    0
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut PWSTR) {
    // SAFETY: a service that has its process to itself needs no name here.
    let Ok(status) =
        (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR::null(), Some(on_control), None) })
    else {
        return;
    };
    let say = |state: SERVICE_STATUS_CURRENT_STATE| {
        let now = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: SERVICE_ACCEPT_STOP,
            ..SERVICE_STATUS::default()
        };
        // SAFETY: the handle is this service's, and the status outlives the
        // call.
        let _ = unsafe { SetServiceStatus(status, &now) };
    };
    say(SERVICE_RUNNING);
    let mut stop = STOP.0.lock().unwrap();
    while !*stop {
        stop = STOP.1.wait(stop).unwrap();
    }
    say(SERVICE_STOPPED);
}

/// What the installed service runs. Started by anything but the service
/// manager it returns at once.
#[test]
#[ignore = "run by the service manager"]
fn the_service_itself() {
    let mut name = [0u16; 1];
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry and outlives the call,
    // which returns once the service stopped.
    let _ = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
}
