//! Tests of the services an agent's application brings: the rules over a
//! written service manager. `on_windows` runs them on the real one.

use super::super::engine::Guard;
use super::super::services::{
    program_of, Asked, Found, Round, Service, ServiceManager, ServiceReading, ServiceState,
    Services, Starts,
};
use super::*;
use crate::agent_visibility_params::AgentStopServiceJSON;
use std::collections::HashSet;
use std::time::Instant;

#[cfg(target_os = "windows")]
mod on_windows;

const NAME: &str = "ToolService";
const PROGRAM: &str = r"C:\Program Files\WindowsApps\Tool_1.2_x64__abc\app\tool-svc.exe";
const APP: &str = r"C:\Program Files\WindowsApps\Tool_1.2_x64__abc\app\tool.exe";
const NEEDLE: &str = "/windowsapps/tool_";
const APP_PID: u32 = 5_000_300;
const SERVICE_PID: u32 = 5_000_400;
const NEXT_PID: u32 = 5_000_500;

/// What a written service does when it is asked for something.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Follows {
    Yes,
    /// It takes the request and does nothing.
    Ignores,
    /// It starts, and ends at once.
    Ends,
    /// It takes no request this many times, then follows.
    NotNow(u32),
    Answers(Asked),
}

#[derive(Debug, Clone)]
struct Written {
    name: String,
    service: Service,
    on_stop: Follows,
    on_start: Follows,
    /// What it runs as once started.
    runs: String,
}

/// A service manager a test wrote.
#[derive(Default)]
pub(super) struct Manager {
    services: RefCell<Vec<Written>>,
    unreadable: Cell<bool>,
    /// Every request made of it, in order, with the processes that ran then.
    asked: RefCell<Vec<(String, &'static str, Vec<u32>)>>,
}

impl Machine {
    fn manager(&self) -> &Manager {
        self.services.as_ref().expect("a machine with services")
    }

    fn requests(&self) -> Vec<(String, &'static str)> {
        self.manager()
            .asked
            .borrow()
            .iter()
            .map(|(name, what, _)| (name.clone(), *what))
            .collect()
    }

    /// Whether `name` runs, as its manager says.
    fn service_runs(&self, name: &str) -> bool {
        matches!(
            ServiceManager::read(self, name),
            ServiceReading::Installed(Service {
                state: ServiceState::Running,
                ..
            })
        )
    }

    fn note(&self, name: &str, what: &'static str) {
        let running = self
            .processes
            .borrow()
            .iter()
            .filter(|process| process.running)
            .map(|process| process.row.pid)
            .collect();
        self.manager()
            .asked
            .borrow_mut()
            .push((name.to_string(), what, running));
    }

    fn end(&self, pid: u32) {
        for process in self.processes.borrow_mut().iter_mut() {
            process.running &= process.row.pid != pid;
        }
    }
}

impl ServiceManager for Machine {
    fn read(&self, name: &str) -> ServiceReading {
        if self.manager().unreadable.get() {
            return ServiceReading::Unreadable("no answer".to_string());
        }
        let mut services = self.manager().services.borrow_mut();
        let Some(written) = services
            .iter_mut()
            .find(|written| written.name.eq_ignore_ascii_case(name))
        else {
            return ServiceReading::Absent;
        };
        // A service whose process ended is stopped.
        if written.service.pid.is_some_and(|pid| !self.is_running(pid)) {
            written.service.pid = None;
            written.service.state = ServiceState::Stopped;
        }
        let read = written.service.clone();
        // One that starts without a process, or that is stopping, has ended
        // at the next look.
        if read.state == ServiceState::Stopping
            || (read.state == ServiceState::Starting && read.pid.is_none())
        {
            written.service.state = ServiceState::Stopped;
            let pid = written.service.pid.take();
            pid.into_iter().for_each(|pid| self.end(pid));
        }
        ServiceReading::Installed(read)
    }

    fn stop(&self, name: &str) -> Asked {
        self.note(name, "stop");
        let mut services = self.manager().services.borrow_mut();
        let written = services
            .iter_mut()
            .find(|written| written.name == name)
            .expect("only what was read is asked");
        match &mut written.on_stop {
            Follows::Yes | Follows::Ends => {
                let pid = written.service.pid.take();
                written.service.state = ServiceState::Stopped;
                pid.into_iter().for_each(|pid| self.end(pid));
                Asked::Taken
            }
            Follows::Ignores => Asked::Taken,
            Follows::NotNow(0) => {
                written.on_stop = Follows::Yes;
                Asked::NotNow
            }
            Follows::NotNow(left) => {
                *left -= 1;
                Asked::NotNow
            }
            Follows::Answers(asked) => asked.clone(),
        }
    }

    fn start(&self, name: &str) -> Asked {
        self.note(name, "start");
        let mut services = self.manager().services.borrow_mut();
        let written = services
            .iter_mut()
            .find(|written| written.name == name)
            .expect("only what was read is asked");
        match &mut written.on_start {
            Follows::Yes => {
                self.processes
                    .borrow_mut()
                    .push(process(NEXT_PID, 1, &written.runs).owned_by(Owner::Privileged));
                written.service.pid = Some(NEXT_PID);
                written.service.state = ServiceState::Running;
                Asked::Taken
            }
            Follows::Ends => {
                written.service.state = ServiceState::Starting;
                Asked::Taken
            }
            Follows::Ignores => Asked::Taken,
            Follows::NotNow(0) => {
                written.on_start = Follows::Yes;
                Asked::NotNow
            }
            Follows::NotNow(left) => {
                *left -= 1;
                Asked::NotNow
            }
            Follows::Answers(asked) => asked.clone(),
        }
    }
}

fn service_entry(platforms: &[&str], names: &[&str], needles: &[&str]) -> AgentStopServiceJSON {
    AgentStopServiceJSON {
        platforms: list(platforms),
        names: list(names),
        image_needles: list(needles),
    }
}

/// The agent `ag`, whose application is `tool`, with `services`.
fn rules_with(services: Vec<AgentStopServiceJSON>) -> Rules {
    let mut app = entry(&["tool"]);
    app.path_needles = list(&[NEEDLE]);
    let rules = rules_on("windows", &["ag"], &[("ag", plan(vec![], vec![app]))]);
    let services = BTreeMap::from([("ag".to_string(), services)]);
    Rules {
        services: Services::of(["ag"].into_iter(), &services, |_| false, "windows"),
        ..rules
    }
}

fn the_rules() -> Rules {
    rules_with(vec![service_entry(&["windows"], &[NAME], &[NEEDLE])])
}

fn running_service(program: &str) -> Written {
    Written {
        name: NAME.to_string(),
        service: Service {
            state: ServiceState::Running,
            pid: Some(SERVICE_PID),
            alone: true,
            starts: Starts::WithTheMachine,
            program: Some(program.to_string()),
        },
        on_stop: Follows::Yes,
        on_start: Follows::Yes,
        runs: program.to_string(),
    }
}

fn stopped_service(program: &str) -> Written {
    let mut written = running_service(program);
    written.service.pid = None;
    written.service.state = ServiceState::Stopped;
    written
}

/// A Windows machine with the application, when `app`, and `service`, whose
/// process runs as the system.
fn machine_with(app: bool, service: Written) -> Machine {
    let mut processes = Vec::new();
    if app {
        processes.push(process(APP_PID, 1, APP));
    }
    if let Some(pid) = service.service.pid {
        processes.push(process(pid, 1, &service.runs).owned_by(Owner::Privileged));
    }
    let mut machine = Machine::new(processes);
    machine.no_quit_request = Some("no request to quit");
    machine.services = Some(Manager {
        services: RefCell::new(vec![service]),
        ..Manager::default()
    });
    machine
}

fn with_services(action: AgentStopAction) -> AgentStopRequest {
    AgentStopRequest {
        services: Some(true),
        ..request(&["ag"], action)
    }
}

fn detail_of(report: &AgentStopReport, pid: u32) -> &str {
    &row_of(report, pid).detail
}

#[test]
fn the_service_action_and_role_have_their_wire_names() {
    let asked: AgentStopRequest = serde_json::from_str(
        r#"{"agents":["ag"],"action":"start_services","root":null,"grace_ms":0,"services":true}"#,
    )
    .unwrap();
    assert_eq!(asked.action, AgentStopAction::StartServices);
    assert_eq!(asked.services, Some(true));
    // A caller from before the services says nothing of them.
    let before: AgentStopRequest =
        serde_json::from_str(r#"{"agents":["ag"],"action":"stop","root":null,"grace_ms":0}"#)
            .unwrap();
    assert_eq!(before.services, None);
    assert_eq!((ROLE_SERVICE, OUTCOME_STARTED), ("service", "started"));
}

#[test]
fn a_probe_names_the_service_and_asks_nothing_of_it() {
    let machine = machine_with(true, running_service(PROGRAM));
    let report = run(
        &with_services(AgentStopAction::Probe),
        &the_rules(),
        &machine,
    );
    assert_eq!(
        rows(&report),
        [
            (APP_PID, ROLE_HOST, OUTCOME_RUNNING),
            (SERVICE_PID, ROLE_SERVICE, OUTCOME_RUNNING),
        ]
    );
    let row = row_of(&report, SERVICE_PID);
    assert_eq!(row.agent, "ag");
    assert_eq!(row.image, PROGRAM);
    assert_eq!(row.start_ms, start_ms_of(SERVICE_PID));
    assert!(row.detail.contains(NAME), "{}", row.detail);
    assert!(machine.requests().is_empty());
    assert!(machine.delivered().is_empty());
}

/// The service is asked once the application ended: one that still ran
/// could start it again.
#[test]
fn a_stop_ends_the_application_and_then_the_service() {
    let machine = machine_with(true, running_service(PROGRAM));
    let report = run(
        &with_services(AgentStopAction::Stop),
        &the_rules(),
        &machine,
    );
    assert_eq!(
        rows(&report),
        [
            (APP_PID, ROLE_HOST, OUTCOME_FORCED),
            (SERVICE_PID, ROLE_SERVICE, OUTCOME_STOPPED),
        ]
    );
    assert!(!machine.is_running(APP_PID) && !machine.is_running(SERVICE_PID));
    let asked = machine.manager().asked.borrow();
    assert_eq!(asked.len(), 1);
    assert_eq!((asked[0].0.as_str(), asked[0].1), (NAME, "stop"));
    assert!(!asked[0].2.contains(&APP_PID), "the application still ran");
    // The service manager ended it: it got no signal.
    assert_eq!(machine.delivered(), [(APP_PID, Signal::Force)]);
}

#[test]
fn a_service_that_runs_alone_is_ended_too() {
    let machine = machine_with(false, running_service(PROGRAM));
    let report = run(
        &with_services(AgentStopAction::Stop),
        &the_rules(),
        &machine,
    );
    assert_eq!(
        rows(&report),
        [(SERVICE_PID, ROLE_SERVICE, OUTCOME_STOPPED)]
    );
    // The next look finds nothing.
    let after = run(
        &with_services(AgentStopAction::Probe),
        &the_rules(),
        &machine,
    );
    assert!(after.processes.is_empty(), "{after:?}");
}

/// A caller that did not ask (one from before the services) and one that
/// names an instance of the agent get what they got before.
#[test]
fn the_service_is_left_alone_for_whoever_did_not_ask() {
    let root = ProcessRef {
        pid: APP_PID,
        start_ms: start_ms_of(APP_PID),
        image: APP.to_string(),
    };
    for (services, root) in [(None, None), (Some(false), None), (Some(true), Some(root))] {
        for action in [AgentStopAction::Probe, AgentStopAction::Stop] {
            let machine = machine_with(true, running_service(PROGRAM));
            let asked = AgentStopRequest {
                services,
                root: root.clone(),
                ..request(&["ag"], action)
            };
            let report = run(&asked, &the_rules(), &machine);
            assert_eq!(report.processes.len(), 1, "{report:?}");
            assert_eq!(report.processes[0].role, ROLE_HOST);
            assert!(machine.requests().is_empty());
            assert!(machine.is_running(SERVICE_PID));
        }
    }
}

/// The name alone is no evidence: the program that runs decides, and one
/// that is not the agent's is named and left alone.
#[test]
fn a_service_of_that_name_that_is_not_the_agents_is_refused() {
    let shared = {
        let mut written = running_service(PROGRAM);
        written.service.alone = false;
        written
    };
    let cases = [
        (
            running_service(r"C:\Program Files\Other\tool-svc.exe"),
            "runs another program",
        ),
        (
            running_service(r"C:\Windows\WindowsApps\Tool_1\svchost.exe"),
            "runs another program",
        ),
        (
            running_service(
                r"C:\Program Files\WindowsApps\EdamameTechnologies.EdamameSecurity_2\WindowsApps\Tool_1\a.exe",
            ),
            "EDAMAME",
        ),
        (
            running_service(r"C:\Program Files\WindowsApps\Tool_1\edamame_helper.exe"),
            "protected",
        ),
        (shared, "shares its process"),
    ];
    for (written, reason) in cases {
        let machine = machine_with(false, written);
        for action in [AgentStopAction::Probe, AgentStopAction::Stop] {
            let report = run(&with_services(action), &the_rules(), &machine);
            assert_eq!(
                rows(&report),
                [(SERVICE_PID, ROLE_SERVICE, OUTCOME_REFUSED)]
            );
            let detail = detail_of(&report, SERVICE_PID);
            assert!(detail.contains(reason), "{detail}");
        }
        assert!(machine.requests().is_empty());
        assert!(machine.delivered().is_empty());
        assert!(machine.is_running(SERVICE_PID));
    }
}

/// The program that runs is what counts, not the one the service is set to
/// run next.
#[test]
fn a_service_set_to_another_program_is_known_by_the_one_that_runs() {
    let mut written = running_service(r"C:\Program Files\Other\other.exe");
    written.service.program = Some(PROGRAM.to_string());
    let machine = machine_with(false, written);
    let report = run(
        &with_services(AgentStopAction::Stop),
        &the_rules(),
        &machine,
    );
    assert_eq!(
        rows(&report),
        [(SERVICE_PID, ROLE_SERVICE, OUTCOME_REFUSED)]
    );
    assert!(machine.is_running(SERVICE_PID));
}

/// What could not be read is neither the agent's nor absent.
#[test]
fn a_service_that_cannot_be_read_is_refused_with_why() {
    let machine = machine_with(false, running_service(PROGRAM));
    machine.manager().unreadable.set(true);
    let stop = with_services(AgentStopAction::Stop);
    let report = run(&stop, &the_rules(), &machine);
    assert_eq!(rows(&report), [(0, ROLE_SERVICE, OUTCOME_REFUSED)]);
    assert!(detail_of(&report, 0).contains("no answer"));

    let machine = machine_with(false, running_service(PROGRAM));
    for process in machine.processes.borrow_mut().iter_mut() {
        if process.row.pid == SERVICE_PID {
            process.detail.as_mut().unwrap().image = None;
        }
    }
    let report = run(&stop, &the_rules(), &machine);
    assert_eq!(
        rows(&report),
        [(SERVICE_PID, ROLE_SERVICE, OUTCOME_REFUSED)]
    );
    assert!(machine.is_running(SERVICE_PID) && machine.requests().is_empty());

    let machine = machine_with(false, running_service(PROGRAM));
    for process in machine.processes.borrow_mut().iter_mut() {
        if process.row.pid == SERVICE_PID {
            process.detail = None;
        }
    }
    let report = run(&stop, &the_rules(), &machine);
    assert_eq!(rows(&report), [(0, ROLE_SERVICE, OUTCOME_REFUSED)]);
    assert!(machine.is_running(SERVICE_PID) && machine.requests().is_empty());
}

#[test]
fn a_service_that_does_not_follow_is_ended_by_its_process() {
    for (on_stop, why) in [
        (Follows::Ignores, "did not stop within 40 ms"),
        // Stopped, for its manager, in a process that goes on.
        (
            Follows::Answers(Asked::Already),
            "did not stop within 40 ms",
        ),
        (
            Follows::Answers(Asked::Failed("it takes no stop".to_string())),
            "it takes no stop",
        ),
        (
            Follows::Answers(Asked::NotNow),
            "it took no request to stop",
        ),
    ] {
        let mut written = running_service(PROGRAM);
        written.on_stop = on_stop;
        let machine = machine_with(false, written);
        let report = run(
            &with_services(AgentStopAction::Stop),
            &the_rules(),
            &machine,
        );
        assert_eq!(rows(&report), [(SERVICE_PID, ROLE_SERVICE, OUTCOME_FORCED)]);
        let detail = detail_of(&report, SERVICE_PID);
        assert!(detail.contains(why), "{detail}");
        assert_eq!(machine.delivered(), [(SERVICE_PID, Signal::Force)]);
        assert!(!machine.is_running(SERVICE_PID));
    }
}

/// A service that is starting takes no request yet: it is asked again.
#[test]
fn a_service_that_takes_no_request_yet_is_asked_again() {
    let mut written = running_service(PROGRAM);
    written.on_stop = Follows::NotNow(0);
    let machine = machine_with(false, written);
    let stop = AgentStopRequest {
        grace_ms: 5_000,
        ..with_services(AgentStopAction::Stop)
    };
    let report = run(&stop, &the_rules(), &machine);
    assert_eq!(
        rows(&report),
        [(SERVICE_PID, ROLE_SERVICE, OUTCOME_STOPPED)]
    );
    assert_eq!(machine.requests().len(), 2);
    assert!(machine.delivered().is_empty());
}

#[test]
fn a_service_the_system_does_not_let_go_is_failed() {
    // Not allowed to ask: its process is not ended behind its back.
    let mut written = running_service(PROGRAM);
    written.on_stop = Follows::Answers(Asked::Denied);
    let machine = machine_with(false, written);
    let stop = with_services(AgentStopAction::Stop);
    let report = run(&stop, &the_rules(), &machine);
    assert_eq!(rows(&report), [(SERVICE_PID, ROLE_SERVICE, OUTCOME_FAILED)]);
    assert!(detail_of(&report, SERVICE_PID).contains("not permitted"));
    assert!(machine.delivered().is_empty());

    // Nor its process, which goes on.
    let mut written = running_service(PROGRAM);
    written.on_stop = Follows::Ignores;
    let machine = machine_with(false, written);
    for process in machine.processes.borrow_mut().iter_mut() {
        process.on_force = Reaction::Denied;
    }
    let deadline = Instant::now() + Duration::from_millis(200);
    let guard = guard_of(&machine);
    let round = Round {
        host: &machine,
        manager: &machine,
        guard: &guard,
        deadline,
    };
    let mut found = round.running(&the_rules().services, &HashSet::new());
    round.stop(&mut found, Duration::from_secs(60));
    // The longest grace leaves the request its end.
    assert!(Instant::now() < deadline + Duration::from_secs(5));
    let row = found[0].row();
    assert_eq!(row.outcome, OUTCOME_FAILED);
    assert!(row.detail.contains("not permitted"), "{}", row.detail);
}

/// The process the service manager named is bound by its start: a service
/// that ended is gone, and whoever has its number now is not touched.
#[test]
fn a_service_is_bound_to_the_process_it_ran_in() {
    let machine = machine_with(false, running_service(PROGRAM));
    let guard = guard_of(&machine);
    let round = Round {
        host: &machine,
        manager: &machine,
        guard: &guard,
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let mut found = round.running(&the_rules().services, &HashSet::new());
    // The number goes to another process.
    for process in machine.processes.borrow_mut().iter_mut() {
        if process.row.pid == SERVICE_PID {
            process.detail.as_mut().unwrap().start_ms += 7_000;
        }
    }
    round.stop(&mut found, Duration::from_millis(20));
    assert_eq!(found[0].row().outcome, OUTCOME_GONE);
    assert!(machine.requests().is_empty() && machine.delivered().is_empty());

    // The number changed hands while the service was looked at.
    let machine = machine_with(false, running_service(PROGRAM));
    let later = process(NEXT_PID, 1, PROGRAM).owned_by(Owner::Privileged);
    machine.processes.borrow_mut().push(later);
    let service = {
        let mut services = machine.manager().services.borrow_mut();
        let before = services[0].service.clone();
        services[0].service.pid = Some(NEXT_PID);
        before
    };
    let guard = guard_of(&machine);
    let round = Round {
        host: &machine,
        manager: &OnceThen(&machine, RefCell::new(Some(service))),
        guard: &guard,
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let found = round.running(&the_rules().services, &HashSet::new());
    assert!(found.is_empty(), "{found:?}");
}

/// A service manager that gives one reading first, then the machine's.
struct OnceThen<'a>(&'a Machine, RefCell<Option<Service>>);

impl ServiceManager for OnceThen<'_> {
    fn read(&self, name: &str) -> ServiceReading {
        match self.1.borrow_mut().take() {
            Some(service) => ServiceReading::Installed(service),
            None => ServiceManager::read(self.0, name),
        }
    }
    fn stop(&self, name: &str) -> Asked {
        ServiceManager::stop(self.0, name)
    }
    fn start(&self, name: &str) -> Asked {
        ServiceManager::start(self.0, name)
    }
}

fn guard_of(machine: &Machine) -> Guard {
    Guard::of_test(machine.self_pid, machine.own_image())
}

// ---------------------------------------------------------------------------
// Started again
// ---------------------------------------------------------------------------

#[test]
fn a_stopped_service_is_started_again_once() {
    let machine = machine_with(false, stopped_service(PROGRAM));
    let start = request(&["ag"], AgentStopAction::StartServices);
    let report = run(&start, &the_rules(), &machine);
    assert!(report.measured);
    assert_eq!(rows(&report), [(NEXT_PID, ROLE_SERVICE, OUTCOME_STARTED)]);
    assert!(machine.service_runs(NAME));
    // Asked again, it does nothing.
    let report = run(&start, &the_rules(), &machine);
    assert_eq!(rows(&report), [(NEXT_PID, ROLE_SERVICE, OUTCOME_RUNNING)]);
    assert_eq!(machine.requests(), [(NAME.to_string(), "start")]);
}

/// One that is still stopping is started once it stopped.
#[test]
fn a_service_that_is_stopping_is_started_after_it() {
    let mut written = running_service(PROGRAM);
    written.service.state = ServiceState::Stopping;
    let machine = machine_with(false, written);
    let start = request(&["ag"], AgentStopAction::StartServices);
    let report = run(&start, &the_rules(), &machine);
    assert_eq!(rows(&report), [(NEXT_PID, ROLE_SERVICE, OUTCOME_STARTED)]);
    assert_eq!(machine.requests(), [(NAME.to_string(), "start")]);
    assert!(!machine.is_running(SERVICE_PID));
}

#[test]
fn a_start_stops_nothing_and_a_missing_service_is_gone() {
    let machine = machine_with(true, stopped_service(PROGRAM));
    machine.manager().services.borrow_mut().clear();
    let start = request(&["ag"], AgentStopAction::StartServices);
    let report = run(&start, &the_rules(), &machine);
    assert_eq!(rows(&report), [(0, ROLE_SERVICE, OUTCOME_GONE)]);
    assert!(machine.is_running(APP_PID) && machine.delivered().is_empty());
}

/// Only a service this stop could have ended is started: one an
/// administrator turned off or starts by hand stays as they left it, and one
/// that runs another program is never run. A program that could not be read
/// is a failure, which is tried again, not another program.
#[test]
fn a_service_is_started_only_when_it_is_the_agents_and_starts_by_itself() {
    let changed = |change: &dyn Fn(&mut Service)| {
        let mut written = stopped_service(PROGRAM);
        change(&mut written.service);
        written
    };
    let cases = [
        (
            changed(&|service| service.starts = Starts::OnDemand),
            OUTCOME_REFUSED,
            "not set to start with the machine",
        ),
        (
            changed(&|service| service.starts = Starts::Never),
            OUTCOME_REFUSED,
            "turned off",
        ),
        (
            changed(&|service| service.alone = false),
            OUTCOME_REFUSED,
            "shares its process",
        ),
        (
            changed(&|service| service.program = None),
            OUTCOME_FAILED,
            "could not be read",
        ),
        (
            stopped_service(r"C:\Program Files\Other\tool-svc.exe"),
            OUTCOME_REFUSED,
            "runs another program",
        ),
        (
            stopped_service(r"C:\Program Files\WindowsApps\Tool_1\edamame_posture.exe"),
            OUTCOME_REFUSED,
            "EDAMAME",
        ),
        (
            stopped_service(r"C:\Program Files\WindowsApps\Tool_1\services.exe"),
            OUTCOME_REFUSED,
            "protected",
        ),
    ];
    for (written, outcome, reason) in cases {
        let machine = machine_with(false, written);
        let start = request(&["ag"], AgentStopAction::StartServices);
        let report = run(&start, &the_rules(), &machine);
        assert_eq!(rows(&report), [(0, ROLE_SERVICE, outcome)]);
        let detail = detail_of(&report, 0);
        assert!(detail.contains(reason), "{detail}");
        assert!(machine.requests().is_empty(), "{reason}");
    }
}

/// A service that starts on demand and that the caller ended while it ran is
/// started again: the machine would not. One that an administrator turned
/// off meanwhile stays off.
#[test]
fn a_service_that_starts_on_demand_is_started_for_the_caller_that_ended_it() {
    for (starts, outcome) in [
        (Starts::OnDemand, OUTCOME_STARTED),
        (Starts::WithTheMachine, OUTCOME_STARTED),
        (Starts::Never, OUTCOME_REFUSED),
    ] {
        let mut written = stopped_service(PROGRAM);
        written.service.starts = starts;
        let machine = machine_with(false, written);
        let start = AgentStopRequest {
            services: Some(true),
            ..request(&["ag"], AgentStopAction::StartServices)
        };
        let report = run(&start, &the_rules(), &machine);
        assert_eq!(report.processes[0].outcome, outcome, "{starts:?}");
        assert_eq!(machine.service_runs(NAME), outcome == OUTCOME_STARTED);
    }
}

#[test]
fn a_start_for_one_instance_of_an_agent_does_nothing() {
    let machine = machine_with(true, stopped_service(PROGRAM));
    let start = AgentStopRequest {
        root: Some(ProcessRef {
            pid: APP_PID,
            start_ms: start_ms_of(APP_PID),
            image: APP.to_string(),
        }),
        ..request(&["ag"], AgentStopAction::StartServices)
    };
    let report = run(&start, &the_rules(), &machine);
    assert!(report.processes.is_empty(), "{report:?}");
    assert!(machine.requests().is_empty());
}

/// A start that did not lead to a running service is a failure, never a
/// service that runs, and is given up in time.
#[test]
fn a_service_that_does_not_come_back_is_failed() {
    let started = |on_start: Follows, wait: Duration| {
        let mut written = stopped_service(PROGRAM);
        written.on_start = on_start;
        let machine = machine_with(false, written);
        let guard = guard_of(&machine);
        let round = Round {
            host: &machine,
            manager: &machine,
            guard: &guard,
            deadline: Instant::now() + wait,
        };
        let found = round.start(&the_rules().services, false);
        found.iter().map(Found::row).collect::<Vec<_>>().remove(0)
    };
    let long = Duration::from_secs(60);
    for (on_start, wait, reason) in [
        (Follows::Ends, long, "stopped again"),
        (
            Follows::Ignores,
            Duration::from_millis(100),
            "did not run in time",
        ),
        (Follows::Answers(Asked::Denied), long, "not permitted"),
        (
            Follows::Answers(Asked::Failed("it is disabled".to_string())),
            long,
            "it is disabled",
        ),
    ] {
        let row = started(on_start, wait);
        assert_eq!(row.outcome, OUTCOME_FAILED, "{row:?}");
        assert!(row.detail.contains(reason), "{}", row.detail);
    }
    // The database of services was locked for a moment.
    assert_eq!(started(Follows::NotNow(1), long).outcome, OUTCOME_STARTED);
}

// ---------------------------------------------------------------------------
// What is published
// ---------------------------------------------------------------------------

fn found(services: &Services) -> usize {
    let machine = machine_with(false, stopped_service(PROGRAM));
    let guard = guard_of(&machine);
    Round {
        host: &machine,
        manager: &machine,
        guard: &guard,
        deadline: Instant::now() + Duration::from_secs(5),
    }
    .start(services, false)
    .len()
}

/// An entry that could name a service of ours, or any product's, is left out
/// whole, and the report says so.
#[test]
fn an_entry_that_could_name_another_service_is_left_out() {
    for (names, needles) in [
        (&["EDAMAME Helper"][..], &[NEEDLE][..]),
        (&["edamame_helper"][..], &[NEEDLE][..]),
        (&[NAME, "x"][..], &[NEEDLE][..]),
        (&[NAME, r"a\b"][..], &[NEEDLE][..]),
        (&[NAME][..], &["tool"][..]),
        (&[NAME][..], &["/tool*/"][..]),
        (&[NAME][..], &["/program files/"][..]),
        (&[NAME][..], &["/windowsapps/"][..]),
        (&[NAME][..], &[NEEDLE, "/a/"][..]),
        (&[NAME][..], &[][..]),
        (&[][..], &[NEEDLE][..]),
    ] {
        let rules = rules_with(vec![service_entry(&["windows"], names, needles)]);
        assert_eq!(found(&rules.services), 0, "{names:?} {needles:?}");
        let machine = machine_with(false, running_service(PROGRAM));
        let report = run(&with_services(AgentStopAction::Stop), &rules, &machine);
        assert!(report.processes.is_empty(), "{report:?}");
        assert!(report.detail.contains("was left out: ag"), "{names:?}");
        assert!(machine.is_running(SERVICE_PID));
    }
}

#[test]
fn a_service_is_of_its_platform_and_of_an_agent_there_is_code_for() {
    let entries = |platform: &str| {
        BTreeMap::from([(
            "ag".to_string(),
            vec![
                service_entry(&[platform], &[NAME], &[NEEDLE]),
                // The same service, by another place: one row.
                service_entry(&[platform], &["toolservice"], &["/program files/tool/"]),
            ],
        )])
    };
    let of = |platform: &str, published_only: bool| {
        Services::of(
            ["ag"].into_iter(),
            &entries(platform),
            |_| published_only,
            "windows",
        )
    };
    assert_eq!(found(&of("windows", false)), 1);
    assert_eq!(found(&of("linux", false)), 0);
    assert_eq!(found(&of("windows", true)), 0);
}

/// A platform without a service manager answers as before.
#[test]
fn a_platform_without_services_names_none() {
    let mut machine = machine_with(true, running_service(PROGRAM));
    machine.services = None;
    let probe = run(
        &with_services(AgentStopAction::Probe),
        &the_rules(),
        &machine,
    );
    assert_eq!(rows(&probe), [(APP_PID, ROLE_HOST, OUTCOME_RUNNING)]);
    let start = request(&["ag"], AgentStopAction::StartServices);
    let report = run(&start, &the_rules(), &machine);
    assert!(report.measured && report.processes.is_empty());
}

/// The built-in copy: the service of Claude Desktop as it was measured on
/// Windows, whatever the release, and not one of that name elsewhere.
#[test]
fn the_published_service_of_claude_desktop_is_found_where_it_is_installed() {
    let services = Services::of(
        ["claude_desktop"].into_iter(),
        &crate::agent_visibility_params::agent_stop_services(),
        crate::published_agents::known_only_from_published_files,
        "windows",
    );
    assert!(services.with_unsound_entry.is_empty());
    let started = |program: &str| {
        let mut written = stopped_service(program);
        written.name = "CoworkVMService".to_string();
        let machine = machine_with(false, written);
        let guard = guard_of(&machine);
        let rows = Round {
            host: &machine,
            manager: &machine,
            guard: &guard,
            deadline: Instant::now() + Duration::from_secs(5),
        }
        .start(&services, false);
        rows[0].row().outcome
    };
    for program in [
        r"C:\Program Files\WindowsApps\Claude_19.56994.1.0_x64__pzs8sxrjxfjjc\app\resources\cowork-svc.exe",
        r"D:\WindowsApps\Claude_20.1.0.0_arm64__pzs8sxrjxfjjc\app\resources\cowork-svc.exe",
    ] {
        assert_eq!(started(program), OUTCOME_STARTED, "{program}");
    }
    assert_eq!(
        started(r"C:\Program Files\Other\cowork-svc.exe"),
        OUTCOME_REFUSED
    );
}

#[test]
fn the_program_of_a_service_is_read_from_its_command_line() {
    for (command, program) in [
        (
            r#""C:\Program Files\Tool\a.exe" --service"#,
            Some(r"C:\Program Files\Tool\a.exe"),
        ),
        (r"C:\Tool\a.exe -k x", Some(r"C:\Tool\a.exe")),
        (r"  C:\Tool\A.EXE  ", Some(r"C:\Tool\A.EXE")),
        // Read in more than one way by the system.
        (r"C:\Program Files\Tool\a.exe", None),
        (r#""C:\Program Files\Tool\a.exe"#, None),
        (r"\SystemRoot\System32\a.exe", None),
        (r"%SystemRoot%\System32\svchost.exe -k x", None),
        (r#""\\server\share\a.exe""#, None),
        (r"C:a.exe", None),
        ("", None),
    ] {
        assert_eq!(program_of(command), program, "{command}");
    }
}
