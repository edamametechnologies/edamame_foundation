//! Tests of the stop of an agent's processes: the rules over a written
//! process table, and on Linux the stop itself, of processes each test
//! starts under names of its own (copies of `sleep` and `sh`).

use super::engine::{
    entry_is_sound, entry_verdict, image_tool_name, is_own_program, run, Detail, Host, Owner, Row,
    Rules, Sent, Signal, Verdict, ARGV_UNREADABLE, IMAGE_UNREADABLE, PROCESS_UNREADABLE,
    TABLE_UNREADABLE,
};
use super::*;
use crate::agent_visibility_params::{AgentStopEntryJSON, AgentStopPlanJSON};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

#[test]
fn the_wire_names_are_lowercase() {
    let request = AgentStopRequest {
        agents: vec!["claude_code".to_string()],
        action: AgentStopAction::Probe,
        root: None,
        grace_ms: 5_000,
    };
    assert_eq!(
        serde_json::to_string(&request).unwrap(),
        r#"{"agents":["claude_code"],"action":"probe","root":null,"grace_ms":5000}"#
    );
    let stop: AgentStopRequest = serde_json::from_str(
        r#"{"agents":["codex"],"action":"stop","root":{"pid":7,"start_ms":9,"image":"/x/codex"},"grace_ms":0}"#,
    )
    .unwrap();
    assert_eq!(stop.action, AgentStopAction::Stop);
    assert_eq!(stop.root.unwrap().pid, 7);
    let report = AgentStopReport {
        measured: true,
        detail: String::new(),
        processes: vec![AgentProcessOutcome {
            agent: "codex".to_string(),
            pid: 7,
            start_ms: 9,
            image: "/x/codex".to_string(),
            role: ROLE_SEPARABLE.to_string(),
            outcome: OUTCOME_RUNNING.to_string(),
            detail: String::new(),
        }],
    };
    assert_eq!(
        serde_json::to_string(&report).unwrap(),
        r#"{"measured":true,"detail":"","processes":[{"agent":"codex","pid":7,"start_ms":9,"image":"/x/codex","role":"separable","outcome":"running","detail":""}]}"#
    );
}

#[test]
fn the_call_budget_covers_the_grace_the_confirmation_and_the_reads() {
    assert_eq!(agent_stop_call_budget(5_000), Duration::from_secs(12));
    // A grace beyond the longest is read as the longest.
    assert_eq!(
        agent_stop_call_budget(u64::MAX),
        agent_stop_call_budget(AGENT_STOP_MAX_GRACE_MS)
    );
}

// ---------------------------------------------------------------------------
// A written process table
// ---------------------------------------------------------------------------

const EVERYWHERE: [&str; 3] = ["linux", "macos", "windows"];

fn entry(names: &[&str]) -> AgentStopEntryJSON {
    AgentStopEntryJSON {
        platforms: EVERYWHERE.iter().map(|name| name.to_string()).collect(),
        names: names.iter().map(|name| name.to_string()).collect(),
        path_needles: Vec::new(),
        path_excludes: Vec::new(),
        script_needles: Vec::new(),
        titles: Vec::new(),
    }
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn plan(separable: Vec<AgentStopEntryJSON>, host: Vec<AgentStopEntryJSON>) -> AgentStopPlanJSON {
    AgentStopPlanJSON {
        separable,
        host,
        signers: Vec::new(),
        include_privileged: false,
        validated_platforms: Vec::new(),
        to_measure: Vec::new(),
    }
}

fn rules_on(platform: &str, agents: &[&str], plans: &[(&str, AgentStopPlanJSON)]) -> Rules {
    let plans: HashMap<String, AgentStopPlanJSON> = plans
        .iter()
        .map(|(agent, plan)| (agent.to_string(), plan.clone()))
        .collect();
    Rules::resolve(
        &list(agents),
        |agent| plans.get(agent).cloned(),
        platform,
        list(&["bun", "node"]),
        2_000,
    )
}

fn rules(agents: &[&str], plans: &[(&str, AgentStopPlanJSON)]) -> Rules {
    rules_on("linux", agents, plans)
}

fn request(agents: &[&str], action: AgentStopAction) -> AgentStopRequest {
    AgentStopRequest {
        agents: list(agents),
        action,
        root: None,
        grace_ms: 40,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reaction {
    Ends,
    Ignores,
    Denied,
}

#[derive(Debug, Clone)]
struct Process {
    row: Row,
    detail: Option<Detail>,
    on_quit: Reaction,
    on_force: Reaction,
    running: bool,
}

const SELF_PID: u32 = 5_000_900;

fn start_ms_of(pid: u32) -> u64 {
    1_700_000_000_000 + u64::from(pid % 1_000) * 1_000
}

/// A user's process `pid`, started by `ppid`, running `image`. A higher pid
/// is a later start.
fn process(pid: u32, ppid: u32, image: &str) -> Process {
    let name = image
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(image)
        .to_ascii_lowercase();
    Process {
        row: Row {
            pid,
            ppid: Some(ppid),
            started_secs: start_ms_of(pid) / 1_000,
            name: name.strip_suffix(".exe").unwrap_or(&name).to_string(),
            image: Some(image.to_string()),
        },
        detail: Some(Detail {
            start_ms: start_ms_of(pid),
            image: Some(image.to_string()),
            argv: Some(vec![image.to_string()]),
            owner: Owner::User,
        }),
        on_quit: Reaction::Ends,
        on_force: Reaction::Ends,
        running: true,
    }
}

impl Process {
    fn argv(mut self, argv: &[&str]) -> Self {
        self.detail.as_mut().unwrap().argv = Some(list(argv));
        self
    }
    fn no_argv(mut self) -> Self {
        self.detail.as_mut().unwrap().argv = None;
        self
    }
    fn no_image(mut self) -> Self {
        self.row.image = None;
        self.detail.as_mut().unwrap().image = None;
        self
    }
    fn named(mut self, name: &str) -> Self {
        self.row.name = name.to_string();
        self
    }
    fn owned_by(mut self, owner: Owner) -> Self {
        self.detail.as_mut().unwrap().owner = owner;
        self
    }
    fn unread(mut self) -> Self {
        self.detail = None;
        self
    }
    fn on_quit(mut self, reaction: Reaction) -> Self {
        self.on_quit = reaction;
        self
    }
    fn on_force(mut self, reaction: Reaction) -> Self {
        self.on_force = reaction;
        self
    }
}

type Change = Box<dyn Fn(&mut Vec<Process>)>;

/// A machine whose processes a test wrote. pid 1 and this process (under a
/// shell and a terminal) are always there.
struct Machine {
    processes: RefCell<Vec<Process>>,
    /// Every signal asked for, in order, with what became of it.
    signals: RefCell<Vec<(u32, Signal, Sent)>>,
    readable: Cell<bool>,
    table_reads: Cell<u32>,
    self_pid: u32,
    no_quit_request: Option<&'static str>,
    /// What happens on the machine right after a signal to this pid.
    after_signal: RefCell<Vec<(u32, Change)>>,
    /// What happens on the machine right before this read of the table.
    before_table_read: RefCell<Vec<(u32, Change)>>,
}

impl Machine {
    fn new(processes: Vec<Process>) -> Self {
        let mut all = vec![
            process(1, 0, "/sbin/init"),
            process(5_000_100, 1, "/usr/bin/kitty"),
            process(5_000_200, 5_000_100, "/usr/bin/zsh"),
            process(SELF_PID, 5_000_200, "/opt/tools/watcher"),
        ];
        all.extend(processes);
        Self {
            processes: RefCell::new(all),
            signals: RefCell::new(Vec::new()),
            readable: Cell::new(true),
            table_reads: Cell::new(0),
            self_pid: SELF_PID,
            no_quit_request: None,
            after_signal: RefCell::new(Vec::new()),
            before_table_read: RefCell::new(Vec::new()),
        }
    }

    fn is_running(&self, pid: u32) -> bool {
        self.processes
            .borrow()
            .iter()
            .any(|process| process.row.pid == pid && process.running)
    }

    /// The signals that reached a process, in order.
    fn delivered(&self) -> Vec<(u32, Signal)> {
        self.signals
            .borrow()
            .iter()
            .filter(|(_, _, sent)| *sent == Sent::Delivered)
            .map(|(pid, signal, _)| (*pid, *signal))
            .collect()
    }
}

impl Host for Machine {
    fn self_pid(&self) -> u32 {
        self.self_pid
    }
    fn own_image(&self) -> Option<String> {
        Some("/opt/tools/watcher".to_string())
    }
    fn table(&self) -> Option<Vec<Row>> {
        let read = self.table_reads.get() + 1;
        self.table_reads.set(read);
        for (when, change) in self.before_table_read.borrow().iter() {
            if *when == read {
                change(&mut self.processes.borrow_mut());
            }
        }
        self.readable.get().then(|| {
            self.processes
                .borrow()
                .iter()
                .filter(|process| process.running)
                .map(|process| process.row.clone())
                .collect()
        })
    }
    fn details(&self, pids: &[u32]) -> HashMap<u32, Detail> {
        self.processes
            .borrow()
            .iter()
            .filter(|process| process.running && pids.contains(&process.row.pid))
            .filter_map(|process| Some((process.row.pid, process.detail.clone()?)))
            .collect()
    }
    fn alive(&self, pid: u32) -> bool {
        self.is_running(pid)
    }
    fn running(&self, pid: u32, start_ms: u64) -> bool {
        self.processes.borrow().iter().any(|process| {
            process.running
                && process.row.pid == pid
                && process
                    .detail
                    .as_ref()
                    .is_some_and(|detail| detail.start_ms == start_ms)
        })
    }
    fn signal(&self, pid: u32, start_ms: u64, signal: Signal) -> Sent {
        let sent = {
            let mut processes = self.processes.borrow_mut();
            let bound = processes.iter_mut().find(|process| {
                process.running
                    && process.row.pid == pid
                    && process
                        .detail
                        .as_ref()
                        .is_some_and(|detail| detail.start_ms == start_ms)
            });
            match bound {
                None => Sent::Gone,
                Some(process) => {
                    let reaction = match signal {
                        Signal::Quit => process.on_quit,
                        Signal::Force => process.on_force,
                    };
                    match reaction {
                        Reaction::Ends => {
                            process.running = false;
                            Sent::Delivered
                        }
                        Reaction::Ignores => Sent::Delivered,
                        Reaction::Denied => Sent::Denied,
                    }
                }
            }
        };
        self.signals.borrow_mut().push((pid, signal, sent.clone()));
        for (of, change) in self.after_signal.borrow().iter() {
            if *of == pid {
                change(&mut self.processes.borrow_mut());
            }
        }
        sent
    }
    fn no_quit_request(&self) -> Option<&'static str> {
        self.no_quit_request
    }
    fn sleep(&self, _duration: Duration) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// `(pid, role, outcome)` of every row, in the report's order.
fn rows(report: &AgentStopReport) -> Vec<(u32, &str, &str)> {
    report
        .processes
        .iter()
        .map(|row| (row.pid, row.role.as_str(), row.outcome.as_str()))
        .collect()
}

fn row_of(report: &AgentStopReport, pid: u32) -> &AgentProcessOutcome {
    report
        .processes
        .iter()
        .find(|row| row.pid == pid)
        .unwrap_or_else(|| panic!("no row for {pid}: {report:?}"))
}

/// An agent `ag` whose own program is `agent-cli` and whose host is
/// `agent-editor`.
fn cli_and_editor() -> Vec<(&'static str, AgentStopPlanJSON)> {
    vec![(
        "ag",
        plan(vec![entry(&["agent-cli"])], vec![entry(&["agent-editor"])]),
    )]
}

#[test]
fn a_separable_process_is_stopped_with_what_it_started_deepest_first() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_310, 5_000_300, "/bin/bash"),
        process(5_000_320, 5_000_310, "/usr/bin/curl"),
        // Another program of the same user: not the agent's.
        process(5_000_400, 5_000_200, "/usr/bin/vim"),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert!(report.measured);
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    assert_eq!(report.processes[0].agent, "ag");
    assert_eq!(report.processes[0].image, "/home/u/bin/agent-cli");
    assert_eq!(report.processes[0].start_ms, start_ms_of(5_000_300));
    // What the agent started is asked before the agent: the deepest first.
    assert_eq!(
        machine.delivered(),
        vec![
            (5_000_320, Signal::Quit),
            (5_000_310, Signal::Quit),
            (5_000_300, Signal::Quit),
        ]
    );
    // The shell and the terminal above the agent, and its neighbour, run on.
    for pid in [1, 5_000_100, 5_000_200, SELF_PID, 5_000_400] {
        assert!(machine.is_running(pid), "{pid}");
    }
}

#[test]
fn the_host_is_kept_while_a_separable_process_runs() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/opt/editor/agent-editor"),
        process(5_000_310, 5_000_300, "/home/u/bin/agent-cli"),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![(5_000_310, ROLE_SEPARABLE, OUTCOME_STOPPED)]
    );
    assert!(machine.is_running(5_000_300), "the editor runs on");
    assert_eq!(machine.delivered(), vec![(5_000_310, Signal::Quit)]);
}

#[test]
fn the_host_is_closed_when_no_separable_process_runs() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/opt/editor/agent-editor"),
        process(5_000_310, 5_000_300, "/opt/editor/agent-editor"),
        process(5_000_320, 5_000_310, "/usr/bin/git"),
    ]);
    // The application ends its other processes and what it started when its
    // top process is asked.
    machine.after_signal.borrow_mut().push((
        5_000_300,
        Box::new(|processes: &mut Vec<Process>| {
            for process in processes.iter_mut() {
                if process.row.pid == 5_000_310 || process.row.pid == 5_000_320 {
                    process.running = false;
                }
            }
        }),
    ));
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_310, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    // The application is asked at its top process only: its other processes
    // and what they started are left to it.
    assert_eq!(machine.delivered(), vec![(5_000_300, Signal::Quit)]);
    assert_eq!(row_of(&report, 5_000_300).detail, "quit when asked");
    for pid in [5_000_310, 5_000_320] {
        assert_eq!(
            row_of(&report, pid).detail,
            "ended with the process that started it"
        );
    }
}

#[test]
fn each_instance_of_a_host_is_asked_at_its_top_only() {
    let machine = Machine::new(vec![
        process(5_000_300, 1, "/opt/editor/agent-editor"),
        process(5_000_310, 5_000_300, "/opt/editor/agent-editor"),
        // A wrapper of the application's, then one more of its processes.
        process(5_000_320, 5_000_310, "/opt/editor/crashpad"),
        process(5_000_330, 5_000_320, "/opt/editor/agent-editor"),
        // Another instance, started from the shell.
        process(5_000_400, 5_000_200, "/opt/editor/agent-editor"),
    ]);
    for (top, below) in [
        (5_000_300, vec![5_000_310, 5_000_320, 5_000_330]),
        (5_000_400, vec![]),
    ] {
        machine.after_signal.borrow_mut().push((
            top,
            Box::new(move |processes: &mut Vec<Process>| {
                for process in processes.iter_mut() {
                    if below.contains(&process.row.pid) {
                        process.running = false;
                    }
                }
            }),
        ));
    }
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_310, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
            (5_000_400, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_330, ROLE_HOST, OUTCOME_STOPPED),
        ]
    );
    assert_eq!(
        machine.delivered(),
        vec![(5_000_300, Signal::Quit), (5_000_400, Signal::Quit)]
    );
}

#[test]
fn a_host_whose_top_is_never_stopped_is_left_whole() {
    // This process was started from the host program (the terminal of an
    // editor): the program's top is above it and is never stopped, so its
    // other processes are not ended under it either.
    let plans = vec![("ag", plan(Vec::new(), vec![entry(&["kitty"])]))];
    let machine = Machine::new(vec![
        process(5_000_150, 5_000_100, "/usr/bin/kitty"),
        process(5_000_160, 5_000_150, "/usr/bin/git"),
        // Another instance of the program, which nothing protects.
        process(5_000_700, 1, "/usr/bin/kitty"),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &plans),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_100, ROLE_HOST, OUTCOME_REFUSED),
            (5_000_700, ROLE_HOST, OUTCOME_STOPPED),
        ]
    );
    assert_eq!(
        row_of(&report, 5_000_100).detail,
        "an ancestor of the EDAMAME process"
    );
    assert_eq!(machine.delivered(), vec![(5_000_700, Signal::Quit)]);
    for pid in [5_000_100, 5_000_150, 5_000_160, SELF_PID] {
        assert!(machine.is_running(pid), "{pid}");
    }
}

#[test]
fn what_a_host_did_not_close_itself_is_forced_after_the_grace() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/opt/editor/agent-editor"),
        process(5_000_310, 5_000_300, "/opt/editor/agent-editor"),
        process(5_000_320, 5_000_300, "/usr/bin/git"),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_310, ROLE_HOST, OUTCOME_FORCED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_FORCED),
        ]
    );
    // Only the top was asked; what it left running is forced.
    assert_eq!(
        machine.delivered(),
        vec![
            (5_000_300, Signal::Quit),
            (5_000_310, Signal::Force),
            (5_000_320, Signal::Force),
        ]
    );
    assert_eq!(
        row_of(&report, 5_000_310).detail,
        "still running 40 ms after the request to quit"
    );
}

#[test]
fn a_process_that_may_be_separable_keeps_the_host_open() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/opt/editor/agent-editor"),
        // Named like the agent's own program; its image cannot be read.
        process(5_000_310, 5_000_300, "/home/u/bin/agent-cli").no_image(),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![(5_000_310, ROLE_SEPARABLE, OUTCOME_REFUSED)]
    );
    assert_eq!(row_of(&report, 5_000_310).detail, IMAGE_UNREADABLE);
    assert!(machine.signals.borrow().is_empty());
}

#[test]
fn a_probe_lists_what_a_stop_would_act_on_and_sends_nothing() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_310, 5_000_300, "/bin/bash"),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Probe),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert!(report.measured);
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_RUNNING),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_RUNNING),
        ]
    );
    assert!(machine.signals.borrow().is_empty());
    assert!(machine.is_running(5_000_300) && machine.is_running(5_000_310));
}

#[test]
fn a_table_that_cannot_be_read_is_unmeasured_and_stops_nothing() {
    let machine = Machine::new(vec![process(5_000_300, 5_000_200, "/home/u/bin/agent-cli")]);
    machine.readable.set(false);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert!(!report.measured);
    assert_eq!(report.detail, TABLE_UNREADABLE);
    assert!(report.processes.is_empty());
    assert!(machine.signals.borrow().is_empty());

    // A table that lacks this very process was read in part.
    let mut partial = Machine::new(vec![process(5_000_300, 5_000_200, "/home/u/bin/agent-cli")]);
    partial.self_pid = 5_000_999;
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &partial,
    );
    assert!(!report.measured);
    assert!(partial.signals.borrow().is_empty());
}

#[test]
fn a_process_that_ignores_the_request_is_forced_after_the_grace() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli").on_quit(Reaction::Ignores),
        process(5_000_310, 5_000_300, "/bin/bash"),
    ]);
    let mut stop = request(&["ag"], AgentStopAction::Stop);
    stop.grace_ms = 120;
    let started = std::time::Instant::now();
    let report = run(&stop, &rules(&["ag"], &cli_and_editor()), &machine);
    assert!(
        started.elapsed() >= Duration::from_millis(120),
        "the forced stop waited for the grace"
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_FORCED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    assert_eq!(
        row_of(&report, 5_000_300).detail,
        "did not quit within 120 ms"
    );
    assert_eq!(
        machine.delivered(),
        vec![
            (5_000_310, Signal::Quit),
            (5_000_300, Signal::Quit),
            (5_000_300, Signal::Force),
        ]
    );
    assert!(!machine.is_running(5_000_300));
}

#[test]
fn what_a_stubborn_process_started_meanwhile_is_forced_with_it() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli").on_quit(Reaction::Ignores)
    ]);
    // Started during the grace: there at the second read of the table.
    machine.before_table_read.borrow_mut().push((
        2,
        Box::new(|processes: &mut Vec<Process>| {
            processes.push(process(5_000_350, 5_000_300, "/usr/bin/curl"))
        }),
    ));
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_FORCED),
            (5_000_350, ROLE_DESCENDANT, OUTCOME_FORCED),
        ]
    );
    // Forced from the top down: the agent, then what it started.
    assert_eq!(
        machine.delivered(),
        vec![
            (5_000_300, Signal::Quit),
            (5_000_300, Signal::Force),
            (5_000_350, Signal::Force),
        ]
    );
}

#[test]
fn a_stop_the_system_refuses_or_that_does_not_take_is_failed() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli").on_quit(Reaction::Denied),
        process(5_000_400, 5_000_200, "/home/u/bin/agent-cli")
            .on_quit(Reaction::Ignores)
            .on_force(Reaction::Ignores),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_FAILED),
            (5_000_400, ROLE_SEPARABLE, OUTCOME_FAILED),
        ]
    );
    assert_eq!(
        row_of(&report, 5_000_300).detail,
        "not permitted to signal this process"
    );
    assert_eq!(
        row_of(&report, 5_000_400).detail,
        "still running after the forced stop"
    );
    assert!(machine.is_running(5_000_300) && machine.is_running(5_000_400));
}

/// A process that ends with the one above it may be ending when its own
/// forced stop comes, and the system then refuses the signal (Windows
/// answers "access denied" for a process that is already ending, as when a
/// program's children are bound to end with it). That is a process that
/// ended, not a failure; one that the system refuses and that runs on is a
/// failure, for the reason the system gave.
#[test]
fn a_process_that_ends_while_it_is_forced_has_not_failed() {
    let mut machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "C:\\Users\\u\\bin\\agent-cli.exe"),
        // Ends with the agent, a moment after it.
        process(5_000_310, 5_000_300, "C:\\Users\\u\\bin\\worker.exe").on_force(Reaction::Denied),
        // Another instance, whose worker the system keeps from us.
        process(5_000_400, 5_000_200, "C:\\Users\\u\\bin\\agent-cli.exe"),
        process(5_000_410, 5_000_400, "C:\\Users\\u\\bin\\worker.exe").on_force(Reaction::Denied),
    ]);
    machine.no_quit_request = Some("terminated: no request to quit");
    // The refused signal to the first worker finds it ending: it is gone
    // by the next look.
    machine.after_signal.borrow_mut().push((
        5_000_310,
        Box::new(|processes: &mut Vec<Process>| {
            for process in processes.iter_mut() {
                if process.row.pid == 5_000_310 {
                    process.running = false;
                }
            }
        }),
    ));
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules_on("windows", &["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_FORCED),
            (5_000_400, ROLE_SEPARABLE, OUTCOME_FORCED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_FORCED),
            (5_000_410, ROLE_DESCENDANT, OUTCOME_FAILED),
        ],
        "{report:?}"
    );
    assert_eq!(
        row_of(&report, 5_000_410).detail,
        "not permitted to signal this process"
    );
    assert!(machine.is_running(5_000_410));
    assert_eq!(
        machine.delivered(),
        vec![(5_000_300, Signal::Force), (5_000_400, Signal::Force)]
    );
}

#[test]
fn a_pid_handed_out_again_is_never_signalled() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_310, 5_000_300, "/bin/bash"),
    ]);
    // Right after its child is asked, the agent ends by itself and its pid
    // goes to another program.
    machine.after_signal.borrow_mut().push((
        5_000_310,
        Box::new(|processes: &mut Vec<Process>| {
            if let Some(agent) = processes
                .iter_mut()
                .find(|process| process.row.pid == 5_000_300 && process.running)
            {
                agent.row.image = Some("/usr/bin/postgres".to_string());
                agent.row.name = "postgres".to_string();
                let detail = agent.detail.as_mut().unwrap();
                detail.image = Some("/usr/bin/postgres".to_string());
                detail.start_ms += 5_000;
            }
        }),
    ));
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_GONE),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    // Nothing reached the program that holds the pid now.
    assert_eq!(machine.delivered(), vec![(5_000_310, Signal::Quit)]);
    assert!(machine.is_running(5_000_300), "the other program runs on");
}

#[test]
fn a_platform_without_a_request_to_quit_terminates_and_says_so() {
    let mut machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "C:\\Users\\u\\bin\\agent-cli.exe"),
        process(5_000_310, 5_000_300, "C:\\Windows\\System32\\cmd.exe"),
    ]);
    machine.no_quit_request = Some("terminated: no request to quit");
    let mut stop = request(&["ag"], AgentStopAction::Stop);
    stop.grace_ms = 5_000;
    let started = std::time::Instant::now();
    let report = run(
        &stop,
        &rules_on("windows", &["ag"], &cli_and_editor()),
        &machine,
    );
    assert!(
        started.elapsed() < Duration::from_millis(2_000),
        "no grace is waited for where nothing was asked"
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_FORCED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_FORCED),
        ]
    );
    assert_eq!(
        row_of(&report, 5_000_300).detail,
        "terminated: no request to quit"
    );
    // From the top down: the program, then what it started.
    assert_eq!(
        machine.delivered(),
        vec![(5_000_300, Signal::Force), (5_000_310, Signal::Force)]
    );
}

/// What still runs after the grace is forced from the top down. A process
/// that starts again what ends under it is ended before it can: forced
/// after its worker, it would leave a new worker that no row names.
#[test]
fn a_process_is_forced_before_what_it_started() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli").on_quit(Reaction::Ignores),
        process(5_000_310, 5_000_300, "/usr/bin/worker").on_quit(Reaction::Ignores),
    ]);
    // The agent starts its worker again as soon as the worker has ended,
    // for as long as the agent itself runs.
    machine.after_signal.borrow_mut().push((
        5_000_310,
        Box::new(|processes: &mut Vec<Process>| {
            let runs = |pid: u32| {
                processes
                    .iter()
                    .any(|process| process.row.pid == pid && process.running)
            };
            if runs(5_000_300) && !runs(5_000_310) {
                processes.push(process(5_000_360, 5_000_300, "/usr/bin/worker"));
            }
        }),
    ));
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_FORCED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_FORCED),
        ]
    );
    assert_eq!(
        machine.delivered(),
        vec![
            (5_000_310, Signal::Quit),
            (5_000_300, Signal::Quit),
            (5_000_300, Signal::Force),
            (5_000_310, Signal::Force),
        ]
    );
    // Nothing of the agent runs on: no worker was started again.
    for pid in [5_000_300, 5_000_310, 5_000_360] {
        assert!(!machine.is_running(pid), "{pid}");
    }
}

#[test]
fn this_process_its_ancestors_and_our_programs_are_never_stopped() {
    // What must never be stopped, reached the two ways a process is: a
    // plan names it (under a name a plan may hold: the terminal above this
    // process, this very program, a program installed with ours), or the
    // agent started it. A plan that names our programs or a system process
    // by their own names is left out before this guard is asked
    // (`a_plan_never_claims_what_cannot_be_an_agents`).
    let plans = vec![(
        "ag",
        plan(
            vec![entry(&["kitty", "watcher", "flutter_helper", "agent-cli"])],
            Vec::new(),
        ),
    )];
    let machine = Machine::new(vec![
        process(5_000_320, 1, "/usr/lib/edamame-security/flutter_helper"),
        // Another instance of this very program.
        process(5_000_350, 1, "/opt/tools/watcher"),
        // The agent, which runs our programs (one of which runs a check)
        // and, as a user's session would, a system and a session process.
        process(5_000_400, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_402, 5_000_400, "/usr/bin/edamame_posture"),
        process(5_000_404, 5_000_400, "/home/u/bin/edamame_future"),
        process(5_000_406, 5_000_400, "/usr/lib/systemd/systemd"),
        process(5_000_408, 5_000_400, "/usr/bin/gnome-shell"),
        process(5_000_410, 5_000_400, "/usr/bin/edamame_cli"),
        process(5_000_420, 5_000_410, "/usr/bin/sleep"),
        // A system process that is no session root: only the list of
        // protected names keeps it.
        process(
            5_000_430,
            5_000_400,
            "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer",
        ),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &plans),
        &machine,
    );
    let refused: Vec<(u32, &str)> = report
        .processes
        .iter()
        .filter(|row| row.outcome == OUTCOME_REFUSED)
        .map(|row| (row.pid, row.detail.as_str()))
        .collect();
    assert_eq!(
        refused,
        vec![
            (5_000_100, "an ancestor of the EDAMAME process"),
            (5_000_320, "a program of EDAMAME"),
            (5_000_350, "a program of EDAMAME"),
            (SELF_PID, "refusing to terminate the EDAMAME process itself"),
            (5_000_402, "edamame_posture is a protected process"),
            (5_000_404, "a program of EDAMAME"),
            (5_000_406, "systemd is a protected process"),
            (5_000_408, "gnome-shell is a session process"),
            (5_000_410, "edamame_cli is a protected process"),
            (5_000_430, "windowserver is a protected process"),
        ]
    );
    // The agent itself is stopped; nothing below our program is touched.
    assert_eq!(
        row_of(&report, 5_000_400).outcome,
        OUTCOME_STOPPED,
        "{report:?}"
    );
    assert!(report.processes.iter().all(|row| row.pid != 5_000_420));
    assert_eq!(machine.delivered(), vec![(5_000_400, Signal::Quit)]);
}

#[test]
fn a_process_of_the_system_account_is_stopped_only_when_the_plan_says_so() {
    let processes = || {
        vec![
            process(5_000_300, 1, "/usr/local/bin/agent-cli").owned_by(Owner::Privileged),
            process(5_000_400, 1, "/usr/local/bin/agent-cli").owned_by(Owner::Unknown),
            process(5_000_500, 5_000_200, "/home/u/bin/agent-cli"),
            // Started by the user's agent as the system account.
            process(5_000_510, 5_000_500, "/usr/bin/apt").owned_by(Owner::Privileged),
        ]
    };
    let machine = Machine::new(processes());
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_REFUSED),
            (5_000_400, ROLE_SEPARABLE, OUTCOME_REFUSED),
            (5_000_500, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_510, ROLE_DESCENDANT, OUTCOME_REFUSED),
        ]
    );
    assert_eq!(
        row_of(&report, 5_000_300).detail,
        "runs as the system account"
    );
    assert_eq!(
        row_of(&report, 5_000_400).detail,
        "its owner could not be read"
    );
    assert_eq!(machine.delivered(), vec![(5_000_500, Signal::Quit)]);

    let mut privileged = cli_and_editor();
    privileged[0].1.include_privileged = true;
    let machine = Machine::new(processes());
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &privileged),
        &machine,
    );
    assert!(
        report
            .processes
            .iter()
            .all(|row| row.outcome == OUTCOME_STOPPED),
        "{report:?}"
    );
    assert_eq!(report.processes.len(), 4);
}

fn root_of(pid: u32, image: &str) -> Option<ProcessRef> {
    Some(ProcessRef {
        pid,
        start_ms: start_ms_of(pid),
        image: image.to_string(),
    })
}

#[test]
fn a_root_stops_that_instance_only() {
    let processes = || {
        vec![
            process(5_000_300, 5_000_200, "/home/u/bin/agent-cli"),
            process(5_000_310, 5_000_300, "/bin/bash"),
            process(5_000_320, 5_000_310, "/usr/bin/curl"),
            process(5_000_400, 5_000_200, "/home/u/bin/agent-cli"),
            process(5_000_410, 5_000_400, "/bin/bash"),
        ]
    };
    let machine = Machine::new(processes());
    let mut stop = request(&["ag"], AgentStopAction::Stop);
    stop.root = root_of(5_000_300, "/home/u/bin/agent-cli");
    let report = run(&stop, &rules(&["ag"], &cli_and_editor()), &machine);
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    assert!(machine.is_running(5_000_400) && machine.is_running(5_000_410));

    // A process the instance started names the same instance.
    let machine = Machine::new(processes());
    stop.root = root_of(5_000_320, "/usr/bin/curl");
    let report = run(&stop, &rules(&["ag"], &cli_and_editor()), &machine);
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    assert!(machine.is_running(5_000_400) && machine.is_running(5_000_410));
}

#[test]
fn a_root_that_is_not_the_running_process_is_refused() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_400, 5_000_200, "/usr/bin/vim"),
    ]);
    let rules = rules(&["ag"], &cli_and_editor());
    let mut stop = request(&["ag"], AgentStopAction::Stop);
    let mut refused = |root: Option<ProcessRef>, outcome: &str, detail: &str| {
        stop.root = root;
        let report = run(&stop, &rules, &machine);
        assert!(report.measured);
        assert_eq!(report.processes.len(), 1, "{report:?}");
        assert_eq!(report.processes[0].outcome, outcome, "{report:?}");
        assert_eq!(report.processes[0].detail, detail);
    };
    // The pid went to another process since: another start.
    let mut recycled = root_of(5_000_300, "/home/u/bin/agent-cli");
    recycled.as_mut().unwrap().start_ms += 60_000;
    refused(
        recycled,
        OUTCOME_REFUSED,
        "the pid holds another process: its start differs",
    );
    refused(
        root_of(5_000_300, "/home/u/bin/other"),
        OUTCOME_REFUSED,
        "the pid runs another image",
    );
    refused(
        root_of(5_000_300, " "),
        OUTCOME_REFUSED,
        crate::process_control::KILL_WITHOUT_IMAGE_PATH_REASON,
    );
    // A running process no plan recognises, nor anything above it.
    refused(
        root_of(5_000_400, "/usr/bin/vim"),
        OUTCOME_REFUSED,
        "not a process of the agents named",
    );
    refused(
        root_of(5_000_777, "/home/u/bin/agent-cli"),
        OUTCOME_GONE,
        "",
    );
    assert!(machine.signals.borrow().is_empty());
    assert!(machine.is_running(5_000_300));

    // Within the tolerance of two reads of one start, it is the process.
    let mut near = root_of(5_000_300, "/home/u/bin/agent-cli");
    near.as_mut().unwrap().start_ms += 1_500;
    stop.root = near;
    let report = run(&stop, &rules, &machine);
    assert_eq!(
        rows(&report),
        vec![(5_000_300, ROLE_SEPARABLE, OUTCOME_STOPPED)]
    );
}

#[test]
fn a_root_inside_a_host_stops_what_is_separable_there_or_the_host() {
    let processes = || {
        vec![
            process(5_000_300, 5_000_200, "/opt/editor/agent-editor"),
            process(5_000_310, 5_000_300, "/home/u/bin/agent-cli"),
            process(5_000_320, 5_000_310, "/usr/bin/curl"),
            // Another window of the editor, with its own agent process.
            process(5_000_400, 5_000_200, "/opt/editor/agent-editor"),
            process(5_000_410, 5_000_400, "/home/u/bin/agent-cli"),
        ]
    };
    let machine = Machine::new(processes());
    let mut stop = request(&["ag"], AgentStopAction::Stop);
    stop.root = root_of(5_000_300, "/opt/editor/agent-editor");
    let report = run(&stop, &rules(&["ag"], &cli_and_editor()), &machine);
    assert_eq!(
        rows(&report),
        vec![
            (5_000_310, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    for pid in [5_000_300, 5_000_400, 5_000_410] {
        assert!(machine.is_running(pid), "{pid}");
    }

    // Nothing separable in it: the host program the root belongs to, from
    // its top process, and that instance only. The top is found through a
    // process of another name that the program put between two of its own.
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/opt/editor/agent-editor"),
        process(5_000_305, 5_000_300, "/opt/editor/sandbox"),
        process(5_000_310, 5_000_305, "/opt/editor/agent-editor"),
        process(5_000_320, 5_000_310, "/usr/bin/curl"),
        process(5_000_330, 5_000_300, "/opt/editor/agent-editor"),
        process(5_000_400, 5_000_200, "/opt/editor/agent-editor"),
    ]);
    stop.root = root_of(5_000_320, "/usr/bin/curl");
    let report = run(&stop, &rules(&["ag"], &cli_and_editor()), &machine);
    let mut listed = rows(&report);
    listed.sort_unstable();
    assert_eq!(
        listed,
        vec![
            (5_000_300, ROLE_HOST, OUTCOME_STOPPED),
            (5_000_305, ROLE_DESCENDANT, OUTCOME_FORCED),
            (5_000_310, ROLE_HOST, OUTCOME_FORCED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_FORCED),
            (5_000_330, ROLE_HOST, OUTCOME_FORCED),
        ]
    );
    // Asked at its top, and there only.
    let asked: Vec<u32> = machine
        .delivered()
        .into_iter()
        .filter(|(_, signal)| *signal == Signal::Quit)
        .map(|(pid, _)| pid)
        .collect();
    assert_eq!(asked, vec![5_000_300]);
    assert!(machine.is_running(5_000_400));
}

#[test]
fn an_agent_without_a_plan_stops_nothing_and_is_named() {
    let machine = Machine::new(vec![process(5_000_300, 5_000_200, "/home/u/bin/agent-cli")]);
    let mac_only = {
        let mut only = entry(&["agent-cli"]);
        only.platforms = list(&["macos"]);
        vec![("elsewhere", plan(vec![only], Vec::new()))]
    };
    let mut plans = cli_and_editor();
    plans.extend(mac_only);
    let asked = ["nobody", " AG ", "elsewhere", "ag"];
    let report = run(
        &request(&asked, AgentStopAction::Probe),
        &rules(&asked, &plans),
        &machine,
    );
    assert!(report.measured);
    assert_eq!(
        report.detail,
        "no stop plan on this platform: nobody, elsewhere"
    );
    // The slug is read trimmed and lower case, once.
    assert_eq!(
        rows(&report),
        vec![(5_000_300, ROLE_SEPARABLE, OUTCOME_RUNNING)]
    );
}

#[test]
fn a_process_is_one_agents_only_and_a_parent_link_needs_an_older_parent() {
    let plans = vec![
        ("first", plan(vec![entry(&["agent-cli"])], Vec::new())),
        (
            "second",
            plan(vec![entry(&["agent-cli", "other-cli"])], Vec::new()),
        ),
    ];
    let mut younger_parent = process(5_000_500, 5_000_600, "/usr/bin/redis");
    // Its parent pid names a process that started after it: the pid was
    // handed out again, and that process is no parent.
    younger_parent.row.started_secs = start_ms_of(5_000_600) / 1_000 - 50;
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_600, 5_000_200, "/home/u/bin/other-cli"),
        younger_parent,
    ]);
    let report = run(
        &request(&["first", "second"], AgentStopAction::Stop),
        &rules(&["first", "second"], &plans),
        &machine,
    );
    let owners: Vec<(u32, &str, &str)> = report
        .processes
        .iter()
        .map(|row| (row.pid, row.agent.as_str(), row.role.as_str()))
        .collect();
    assert_eq!(
        owners,
        vec![
            (5_000_300, "first", ROLE_SEPARABLE),
            (5_000_600, "second", ROLE_SEPARABLE),
        ]
    );
    assert!(machine.is_running(5_000_500), "not a child: left alone");
}

#[test]
fn a_named_process_that_cannot_be_read_is_refused_not_absent() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/bin/agent-cli").unread(),
        process(5_000_400, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_410, 5_000_400, "/bin/bash").unread(),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_REFUSED),
            (5_000_400, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_410, ROLE_DESCENDANT, OUTCOME_REFUSED),
        ]
    );
    assert_eq!(row_of(&report, 5_000_300).detail, PROCESS_UNREADABLE);
    assert_eq!(row_of(&report, 5_000_410).detail, PROCESS_UNREADABLE);
    assert_eq!(machine.delivered(), vec![(5_000_400, Signal::Quit)]);
}

#[test]
fn a_process_whose_image_cannot_be_read_is_never_stopped() {
    // What the agent started may be a program of ours or a session process:
    // without its image nothing tells, so it is left alone with what it
    // started, and said so.
    let machine = Machine::new(vec![
        process(5_000_400, 5_000_200, "/home/u/bin/agent-cli"),
        process(5_000_410, 5_000_400, "/usr/bin/edamame_cli").no_image(),
        process(5_000_420, 5_000_410, "/usr/bin/sleep"),
        process(5_000_430, 5_000_400, "/usr/bin/curl"),
    ]);
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &rules(&["ag"], &cli_and_editor()),
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![
            (5_000_400, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_410, ROLE_DESCENDANT, OUTCOME_REFUSED),
            (5_000_430, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    assert_eq!(row_of(&report, 5_000_410).detail, IMAGE_UNREADABLE);
    assert_eq!(
        machine.delivered(),
        vec![(5_000_430, Signal::Quit), (5_000_400, Signal::Quit)]
    );
    assert!(machine.is_running(5_000_410) && machine.is_running(5_000_420));
}

// ---------------------------------------------------------------------------
// Whether a process is an entry's
// ---------------------------------------------------------------------------

fn verdict(entry: &AgentStopEntryJSON, process: &Process) -> Verdict {
    entry_verdict(
        entry,
        &process.row,
        process.detail.as_ref().unwrap(),
        &list(&["bun", "node"]),
    )
}

#[test]
fn an_image_names_its_tool() {
    for (image, tool) in [
        ("/usr/local/bin/claude", Some("claude")),
        ("C:\\Users\\u\\AppData\\Local\\Programs\\cursor\\Cursor.exe", Some("cursor")),
        // A release installed under its version number.
        ("/home/u/.local/share/claude/versions/2.1.251", Some("claude")),
        ("/opt/tool/current/1.4.0-beta.2", Some("tool")),
        (
            "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)",
            Some("cursor helper (plugin)"),
        ),
        ("/usr/bin/7zip", Some("7zip")),
        ("/versions/2.1.251", None),
        ("", None),
    ] {
        assert_eq!(image_tool_name(image).as_deref(), tool, "{image}");
    }
}

#[test]
fn a_name_matches_whole_and_an_excluded_place_never() {
    let mut cli = entry(&["claude"]);
    cli.path_excludes = list(&["/claude.app/contents/macos/"]);
    let yes = [
        "/usr/local/bin/claude",
        "/home/u/.local/share/claude/versions/2.1.251",
        "C:\\Users\\u\\.local\\bin\\claude.exe",
    ];
    for image in yes {
        assert_eq!(
            verdict(&cli, &process(7, 1, image)),
            Verdict::Yes,
            "{image}"
        );
    }
    let no = [
        "/Applications/Claude.app/Contents/MacOS/Claude",
        "/usr/local/bin/claude-helper",
        "/usr/local/bin/preclaude",
        "/home/u/claude/bin/node",
    ];
    for image in no {
        assert_eq!(verdict(&cli, &process(7, 1, image)), Verdict::No, "{image}");
    }
    // A place that is asked for.
    let mut app = entry(&["claude"]);
    app.path_needles = list(&["/claude.app/contents/macos/"]);
    assert_eq!(
        verdict(
            &app,
            &process(7, 1, "/Applications/Claude.app/Contents/MacOS/Claude")
        ),
        Verdict::Yes
    );
    assert_eq!(
        verdict(&app, &process(7, 1, "/usr/local/bin/claude")),
        Verdict::No
    );
}

#[test]
fn a_script_runtime_is_an_agents_by_its_script_or_its_title_only() {
    // A runtime's name alone is every program that runs on it.
    let bare = entry(&["node", "python"]);
    for image in ["/usr/bin/node", "/usr/bin/python3.12", "/usr/bin/node22"] {
        assert_eq!(
            verdict(&bare, &process(7, 1, image)),
            Verdict::No,
            "{image}"
        );
    }
    let mut package = entry(&["bun", "node"]);
    package.script_needles = list(&["node_modules/@vendor/agent/"]);
    package.titles = list(&["agent"]);
    let node = |argv: &[&str]| process(7, 1, "/usr/bin/node").argv(argv);
    assert_eq!(
        verdict(
            &package,
            &node(&[
                "node",
                "/usr/lib/node_modules/@vendor/agent/cli.js",
                "--print"
            ])
        ),
        Verdict::Yes
    );
    assert_eq!(
        verdict(
            &package,
            &node(&[
                "node",
                "--max-old-space-size=4096",
                "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@vendor\\agent\\cli.js"
            ])
        ),
        Verdict::Yes
    );
    // The package's path as an argument of another program is not its script.
    assert_eq!(
        verdict(
            &package,
            &node(&[
                "node",
                "/srv/app/server.js",
                "/usr/lib/node_modules/@vendor/agent/cli.js"
            ])
        ),
        Verdict::No
    );
    // The title the program gave itself, whole.
    assert_eq!(verdict(&package, &node(&["agent"])), Verdict::Yes);
    assert_eq!(verdict(&package, &node(&["agent", "serve"])), Verdict::No);
    assert_eq!(verdict(&package, &node(&["node", "agent"])), Verdict::No);
    // A title is a runtime's of `title_runtimes` only.
    let mut python = entry(&["python"]);
    python.titles = list(&["agent"]);
    assert_eq!(
        verdict(&python, &process(7, 1, "/usr/bin/python3").argv(&["agent"])),
        Verdict::No
    );
    let mut script = entry(&["python"]);
    script.script_needles = list(&["/vendor-agent/"]);
    assert_eq!(
        verdict(
            &script,
            &process(7, 1, "/usr/bin/python3.12")
                .argv(&["python3.12", "/home/u/.vendor/vendor-agent/venv/bin/agent"])
        ),
        Verdict::Yes
    );
}

#[test]
fn what_could_not_be_read_is_neither_a_match_nor_an_absence() {
    let mut package = entry(&["node"]);
    package.script_needles = list(&["node_modules/@vendor/agent/"]);
    package.titles = list(&["agent"]);
    // No command line: cannot tell.
    assert_eq!(
        verdict(&package, &process(7, 1, "/usr/bin/node").no_argv()),
        Verdict::CannotTell(ARGV_UNREADABLE)
    );
    // Linux shows the title a program gave itself as its process name too.
    assert_eq!(
        verdict(
            &package,
            &process(7, 1, "/usr/bin/node").no_argv().named("agent")
        ),
        Verdict::Yes
    );
    // No image: a process named like the tool cannot be told apart, and one
    // named otherwise is not the tool.
    let cli = entry(&["agent-cli"]);
    assert_eq!(
        verdict(&cli, &process(7, 1, "/home/u/bin/agent-cli").no_image()),
        Verdict::CannotTell(IMAGE_UNREADABLE)
    );
    assert_eq!(
        verdict(&cli, &process(7, 1, "/usr/bin/vim").no_image()),
        Verdict::No
    );
    // An excluded place settles it before the command line is needed.
    let mut excluded = package.clone();
    excluded.path_excludes = list(&["/usr/bin/"]);
    assert_eq!(
        verdict(&excluded, &process(7, 1, "/usr/bin/node").no_argv()),
        Verdict::No
    );
}

#[test]
fn our_programs_are_known_by_name_by_place_and_by_being_this_one() {
    for image in [
        "/usr/bin/edamame_posture",
        "C:\\Program Files\\EDAMAME\\edamame_helper.exe",
        "/home/u/dev/target/debug/edamame_future_tool",
        "/Applications/EDAMAME Security.app/Contents/MacOS/EDAMAME Security",
        "/Applications/EDAMAME Security.app/Contents/Frameworks/FlutterMacOS.framework/x",
        "/Library/Application Support/EDAMAME/EDAMAME-Helper/x.app/Contents/MacOS/x",
        "/usr/lib/edamame-security/data/tool",
        "/opt/edamame/bin/tool",
        "C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.4.1.0_x64__abc\\tool.exe",
    ] {
        assert!(is_own_program(image, None), "{image}");
    }
    assert!(is_own_program(
        "/opt/tools/watcher",
        Some("/opt/tools/watcher")
    ));
    for image in [
        "/usr/local/bin/claude",
        "/home/u/edamame/bin/node",
        "/Applications/Cursor.app/Contents/MacOS/Cursor",
        "/opt/tools/other",
    ] {
        assert!(
            !is_own_program(image, Some("/opt/tools/watcher")),
            "{image}"
        );
    }
}

// ---------------------------------------------------------------------------
// The published plans
// ---------------------------------------------------------------------------

/// What each published plan makes of the processes its own data names. The
/// plans are still to validate on real machines: this holds them to what was
/// written, not to what the products do.
#[test]
fn the_published_plans_read_the_processes_they_were_written_for() {
    use crate::agent_visibility_params::agent_stop_plan;
    let titles = crate::agent_visibility_params::agent_title_runtimes();
    let role_of = |agent: &str, platform: &str, process: &Process| -> Option<&'static str> {
        let plan = agent_stop_plan(agent).unwrap_or_else(|| panic!("no plan for {agent}"));
        let holds = |entries: &[AgentStopEntryJSON]| {
            entries.iter().any(|entry| {
                entry.platforms.iter().any(|name| name == platform)
                    && entry_verdict(
                        entry,
                        &process.row,
                        process.detail.as_ref().unwrap(),
                        &titles,
                    ) == Verdict::Yes
            })
        };
        if holds(&plan.separable) {
            Some(ROLE_SEPARABLE)
        } else if holds(&plan.host) {
            Some(ROLE_HOST)
        } else {
            None
        }
    };
    let node = |argv: &[&str]| process(7, 1, "/usr/bin/node").argv(argv);
    let cases: Vec<(&str, &str, Process, Option<&str>)> = vec![
        ("claude_code", "linux", process(7, 1, "/home/u/.local/share/claude/versions/2.1.251"), Some(ROLE_SEPARABLE)),
        ("claude_code", "macos", process(7, 1, "/opt/homebrew/bin/claude"), Some(ROLE_SEPARABLE)),
        ("claude_code", "windows", process(7, 1, "C:\\Users\\u\\.local\\bin\\claude.exe"), Some(ROLE_SEPARABLE)),
        ("claude_code", "linux", node(&["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"]), Some(ROLE_SEPARABLE)),
        ("claude_code", "macos", node(&["claude"]), Some(ROLE_SEPARABLE)),
        // The desktop application is another agent's.
        ("claude_code", "macos", process(7, 1, "/Applications/Claude.app/Contents/MacOS/Claude"), None),
        ("claude_code", "windows", process(7, 1, "C:\\Users\\u\\AppData\\Local\\AnthropicClaude\\app-1.2.3\\claude.exe"), None),
        ("claude_desktop", "macos", process(7, 1, "/Applications/Claude.app/Contents/MacOS/Claude"), Some(ROLE_HOST)),
        ("claude_desktop", "windows", process(7, 1, "C:\\Users\\u\\AppData\\Local\\AnthropicClaude\\app-1.2.3\\claude.exe"), Some(ROLE_HOST)),
        ("claude_desktop", "windows", process(7, 1, "C:\\Program Files\\WindowsApps\\Claude_1.2.3.0_x64__abc\\app\\claude.exe"), Some(ROLE_HOST)),
        ("claude_desktop", "macos", process(7, 1, "/opt/homebrew/bin/claude"), None),
        ("claude_desktop", "linux", process(7, 1, "/usr/bin/claude-desktop"), Some(ROLE_HOST)),
        ("cline", "linux", process(7, 1, "/usr/local/bin/cline"), Some(ROLE_SEPARABLE)),
        ("cline", "linux", node(&["node", "/usr/lib/node_modules/cline/dist/cli.js"]), Some(ROLE_SEPARABLE)),
        ("codex", "linux", process(7, 1, "/usr/local/bin/codex"), Some(ROLE_SEPARABLE)),
        ("codex", "macos", process(7, 1, "/Applications/Codex.app/Contents/Resources/codex"), Some(ROLE_SEPARABLE)),
        // The desktop application's own window process is not an entry.
        ("codex", "macos", process(7, 1, "/Applications/Codex.app/Contents/MacOS/Codex"), None),
        ("codex", "windows", node(&["node", "C:\\npm\\node_modules\\@openai\\codex\\bin\\codex.js"]), Some(ROLE_SEPARABLE)),
        // The package form started through its link: the launcher's script
        // is the link, which no entry knows; the program it starts is the
        // agent's, and the launcher ends with it.
        ("codex", "linux", node(&["node", "/home/u/.nvm/versions/node/v22.11.0/bin/codex"]), None),
        (
            "codex",
            "linux",
            process(7, 1, "/home/u/.nvm/versions/node/v22.11.0/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex"),
            Some(ROLE_SEPARABLE),
        ),
        // The package form of Claude Code started through its link names
        // itself, and is read by that title; on Windows by its script.
        ("claude_code", "linux", node(&["claude"]), Some(ROLE_SEPARABLE)),
        (
            "claude_code",
            "windows",
            process(7, 1, "C:\\Program Files\\nodejs\\node.exe").argv(&[
                "node",
                "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js",
            ]),
            Some(ROLE_SEPARABLE),
        ),
        // Another program on the runtime is not Claude Code for a file or
        // an argument of that name.
        ("claude_code", "linux", node(&["node", "/srv/app/claude.js"]), None),
        ("claude_code", "linux", node(&["node", "/srv/app/server.js", "claude"]), None),
        ("claude_code", "linux", node(&["node", "--title=claude", "/srv/app/server.js"]), None),
        // The editor is the host on every platform: its main process is the
        // entry, and its other processes (the one that runs the extensions
        // too) are not entries of their own.
        ("cursor", "macos", process(7, 1, "/Applications/Cursor.app/Contents/MacOS/Cursor"), Some(ROLE_HOST)),
        (
            "cursor",
            "macos",
            process(7, 1, "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)"),
            None,
        ),
        // Another program of that name is not the editor.
        ("cursor", "macos", process(7, 1, "/Users/u/bin/cursor"), None),
        ("cursor", "linux", process(7, 1, "/usr/share/cursor/cursor"), Some(ROLE_HOST)),
        ("cursor", "windows", process(7, 1, "C:\\Users\\u\\AppData\\Local\\Programs\\cursor\\Cursor.exe"), Some(ROLE_HOST)),
        ("hermes", "linux", process(7, 1, "/home/u/.local/bin/hermes"), Some(ROLE_SEPARABLE)),
        (
            "hermes",
            "linux",
            process(7, 1, "/usr/bin/python3.12").argv(&["python3.12", "/home/u/.hermes/hermes-agent/venv/bin/hermes"]),
            Some(ROLE_SEPARABLE),
        ),
        ("hermes", "linux", process(7, 1, "/usr/bin/python3.12").argv(&["python3.12", "/srv/app/main.py"]), None),
        ("openclaw", "linux", process(7, 1, "/usr/local/bin/openclaw-gateway"), Some(ROLE_SEPARABLE)),
        ("openclaw", "linux", node(&["openclaw-gateway"]), Some(ROLE_SEPARABLE)),
        ("paseo", "macos", process(7, 1, "/Applications/Paseo.app/Contents/MacOS/Paseo"), Some(ROLE_HOST)),
        ("paseo", "linux", node(&["paseo daemon"]), Some(ROLE_HOST)),
        ("pi", "linux", node(&["pi"]), Some(ROLE_SEPARABLE)),
        ("pi", "linux", node(&["node", "/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/cli.js"]), Some(ROLE_SEPARABLE)),
        // Another program on the same runtime, for every agent.
        ("pi", "linux", node(&["node", "/srv/app/server.js"]), None),
    ];
    for (agent, platform, process, expected) in &cases {
        assert_eq!(
            role_of(agent, platform, process),
            *expected,
            "{agent} on {platform}: {:?} {:?}",
            process.row.image,
            process.detail.as_ref().unwrap().argv
        );
    }
    // No plan takes a shell, a terminal or an unrelated program for its
    // agent, on any platform.
    let innocent = [
        process(7, 1, "/bin/zsh"),
        process(7, 1, "/usr/bin/tmux"),
        process(7, 1, "/usr/sbin/sshd"),
        process(7, 1, "/usr/bin/code"),
        process(7, 1, "C:\\Windows\\explorer.exe"),
        process(7, 1, "/usr/bin/pip"),
        node(&["node", "/srv/app/server.js"]),
        process(7, 1, "/usr/bin/python3").argv(&["python3", "manage.py"]),
    ];
    for agent in crate::agent_visibility_params::agent_stop_plans().keys() {
        for platform in EVERYWHERE {
            for process in &innocent {
                assert_eq!(
                    role_of(agent, platform, process),
                    None,
                    "{agent} on {platform}: {:?}",
                    process.row.image
                );
            }
        }
    }
}

/// The function a caller reaches, on this machine and with the published
/// plans: a probe, which stops nothing.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
#[test]
fn a_probe_of_this_machine_is_measured() {
    let agents: Vec<String> = crate::agent_visibility_params::agent_stop_plans()
        .into_keys()
        .chain(["no_such_agent".to_string()])
        .collect();
    let report = stop_agent_processes(&AgentStopRequest {
        agents,
        action: AgentStopAction::Probe,
        root: None,
        grace_ms: 0,
    });
    assert!(report.measured, "{}", report.detail);
    assert!(report.detail.contains("no_such_agent"), "{}", report.detail);
    for row in &report.processes {
        assert!(
            row.outcome == OUTCOME_RUNNING || row.outcome == OUTCOME_REFUSED,
            "a probe only lists: {row:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// What a plan may name: decided here, whatever is published
// ---------------------------------------------------------------------------

/// A plan is data that changes without a release. Whatever it holds, it
/// never claims a system or session process, a remote or login session, a
/// shell or a multiplexer the user works in, or a program of ours, and a
/// text that is in every path is no evidence: such an entry is left out
/// whole, nothing is listed or signalled for it, and the report says so.
#[test]
fn a_plan_never_claims_what_cannot_be_an_agents() {
    let machine_of = || {
        Machine::new(vec![
            // The user's own service manager, session, multiplexer.
            process(5_000_300, 1, "/usr/lib/systemd/systemd"),
            process(5_000_305, 1, "/sbin/launchd"),
            process(5_000_310, 1, "/usr/sbin/sshd"),
            process(5_000_311, 5_000_310, "/bin/bash"),
            process(5_000_312, 5_000_311, "/usr/bin/vim"),
            process(5_000_315, 1, "/usr/lib/openssh/sshd-session"),
            process(5_000_320, 1, "/usr/bin/tmux"),
            process(5_000_325, 1, "/usr/bin/login"),
            process(5_000_330, 5_000_200, "/usr/bin/node").argv(&["node", "/home/u/app/server.js"]),
            process(5_000_340, 5_000_200, "/usr/bin/x"),
            process(5_000_350, 1, "/usr/bin/edamame_posture"),
            process(5_000_360, 1, "/usr/bin/gnome-shell"),
            process(5_000_365, 1, "C:\\Windows\\explorer.exe"),
            process(5_000_370, 5_000_200, "/home/u/bin/agent-cli"),
        ])
    };
    let with = |names: &[&str], edit: fn(&mut AgentStopEntryJSON)| {
        let mut crafted = entry(names);
        edit(&mut crafted);
        crafted
    };
    let crafted: Vec<(&str, AgentStopEntryJSON)> = vec![
        ("systemd", entry(&["systemd"])),
        ("launchd", entry(&["launchd"])),
        ("explorer", entry(&["explorer"])),
        ("sshd", entry(&["sshd"])),
        ("sshd-session", entry(&["sshd-session"])),
        ("login", entry(&["login"])),
        ("tmux", entry(&["tmux"])),
        (
            "bash with a place",
            with(&["bash"], |entry| entry.path_needles = list(&["/bin/bash"])),
        ),
        (
            "node with a place that is in every path",
            with(&["node"], |entry| entry.path_needles = list(&["/"])),
        ),
        (
            "node with a script place that is in every path",
            with(&["node"], |entry| entry.script_needles = list(&["/"])),
        ),
        (
            "node with a script place too short to be one product's",
            with(&["node"], |entry| entry.script_needles = list(&["/app/"])),
        ),
        (
            "a place without a separator",
            with(&["agent-cli"], |entry| entry.path_needles = list(&["home"])),
        ),
        ("one letter", entry(&["x"])),
        ("a program of ours", entry(&["edamame_posture"])),
        ("a session root", entry(&["gnome-shell"])),
        ("a path for a name", entry(&["/usr/bin/vim"])),
        (
            "a name of the agent beside a shell",
            entry(&["agent-cli", "bash"]),
        ),
        ("the window server", entry(&["windowserver"])),
        ("a later program of ours", entry(&["edamame_future"])),
        ("a name with its extension", entry(&["agent-cli.exe"])),
        ("no name", entry(&[])),
        (
            "a runtime's name as its title",
            with(&["node"], |entry| entry.titles = list(&["node"])),
        ),
        (
            "an excluded place that is in every path",
            with(&["agent-cli"], |entry| entry.path_excludes = list(&["/"])),
        ),
    ];
    for (what, crafted) in crafted {
        assert!(!entry_is_sound(&crafted), "{what}");
        for as_host in [false, true] {
            let machine = machine_of();
            let crafted = crafted.clone();
            let plan = if as_host {
                plan(Vec::new(), vec![crafted])
            } else {
                plan(vec![crafted], Vec::new())
            };
            let resolved = rules(&["ag"], &[("ag", plan)]);
            assert!(resolved.plans.is_empty(), "{what}");
            assert_eq!(resolved.with_unsound_entry, list(&["ag"]), "{what}");
            let report = run(
                &request(&["ag"], AgentStopAction::Stop),
                &resolved,
                &machine,
            );
            assert!(report.measured, "{what}");
            assert!(report.processes.is_empty(), "{what}: {report:?}");
            assert!(machine.delivered().is_empty(), "{what}");
            assert!(
                report.detail.contains("was left out: ag"),
                "{what}: {}",
                report.detail
            );
        }
    }

    // The entry beside it stands: the agent's own program is stopped, and
    // the report still says an entry was left out.
    let machine = machine_of();
    let resolved = rules(
        &["ag"],
        &[(
            "ag",
            plan(vec![entry(&["sshd"]), entry(&["agent-cli"])], Vec::new()),
        )],
    );
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &resolved,
        &machine,
    );
    assert_eq!(
        rows(&report),
        vec![(5_000_370, ROLE_SEPARABLE, OUTCOME_STOPPED)],
        "{report:?}"
    );
    assert_eq!(machine.delivered(), vec![(5_000_370, Signal::Quit)]);
    assert!(
        report.detail.contains("was left out: ag"),
        "{}",
        report.detail
    );

    // A runtime's bare name is a sound entry that recognises nothing.
    let machine = machine_of();
    let resolved = rules(&["ag"], &[("ag", plan(vec![entry(&["node"])], Vec::new()))]);
    assert!(resolved.with_unsound_entry.is_empty());
    let report = run(
        &request(&["ag"], AgentStopAction::Stop),
        &resolved,
        &machine,
    );
    assert!(report.processes.is_empty(), "{report:?}");
    assert!(machine.delivered().is_empty());
}

/// Every published entry is one this build uses: none is left out.
#[test]
fn every_published_entry_is_sound() {
    let plans = crate::agent_visibility_params::agent_stop_plans();
    assert!(!plans.is_empty());
    for (agent, plan) in &plans {
        for entry in plan.separable.iter().chain(&plan.host) {
            assert!(entry_is_sound(entry), "{agent}: {entry:?}");
        }
    }
    let agents: Vec<String> = plans.keys().cloned().collect();
    for platform in ["linux", "macos", "windows"] {
        let rules = Rules::resolve(
            &agents,
            crate::agent_visibility_params::agent_stop_plan,
            platform,
            crate::agent_visibility_params::agent_title_runtimes(),
            2_000,
        );
        assert!(rules.with_unsound_entry.is_empty(), "{platform}");
        assert!(rules.without_plan.is_empty(), "{platform}");
    }
}

// ---------------------------------------------------------------------------
// Real processes: each test starts its own, under names of its own. Linux
// only: the module copies `/bin/sleep` and `/bin/sh` and was not run on
// another Unix, where a copied shell may run under another image.
//
// A machine where these copies are not the programs they were copied from
// cannot run the module, and neither can the system account for the tests
// that stop something: each test then says so on stderr and measures
// nothing (`Stage::unfit`). They run where `sleep` and `sh` are files of
// their own and the tests are an ordinary account's.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod real_processes {
    use super::super::engine::{run, Detail, Host, Row, Rules, Sent, Signal};
    use super::super::system::System;
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Instant;

    static STAGES: AtomicU32 = AtomicU32::new(0);

    /// The programs and processes of one test: copies of `sleep` and `sh`
    /// under names no other program has, each process in a group of its
    /// own, all of them ended when the test is over.
    struct Stage {
        _directory: tempfile::TempDir,
        /// The directory, as the system names it in a process's image.
        root: PathBuf,
        label: String,
        children: Vec<Child>,
    }

    /// Whether a copy of `source` under another name still is that program:
    /// started with `arguments`, it ends with `code`. Where one file holds
    /// several programs and picks one by the name it was started under
    /// (BusyBox, the Rust coreutils of Ubuntu 25.10 and later), a copy under
    /// a name of ours is none of them and ends at once with an error.
    fn a_copy_runs(source: &str, arguments: &[&str], code: i32) -> bool {
        let directory = tempfile::tempdir().expect("a directory");
        let copy = directory.path().join("ksfake-fit");
        std::fs::copy(source, &copy).expect("a copy of the program");
        // A copy another thread was still writing when this one forked is
        // busy until that thread's own child has started.
        let busy_until = Instant::now() + Duration::from_secs(10);
        loop {
            let status = Command::new(&copy)
                .args(arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            match status {
                Ok(status) => return status.code() == Some(code),
                Err(error)
                    if error.raw_os_error() == Some(libc::ETXTBSY)
                        && Instant::now() < busy_until =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return false,
            }
        }
    }

    impl Stage {
        /// Why this machine cannot run a test of this module, when it
        /// cannot. `stops` is for a test that asks the engine to stop what
        /// it started: a process of the system account is refused by design
        /// ("runs as the system account"), so such a test needs an ordinary
        /// account.
        fn unfit(stops: bool) -> Option<&'static str> {
            static COPIES_RUN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let copies_run = *COPIES_RUN.get_or_init(|| {
                a_copy_runs("/bin/sleep", &["0"], 0) && a_copy_runs("/bin/sh", &["-c", "exit 7"], 7)
            });
            if !copies_run {
                return Some(
                    "a copy of /bin/sleep or /bin/sh under another name is not that program here",
                );
            }
            // SAFETY: takes no argument and cannot fail.
            if stops && unsafe { libc::geteuid() } == 0 {
                return Some(
                    "the tests run as the system account, whose processes are never stopped",
                );
            }
            None
        }

        /// The stage of a test that stops what it starts, or `None`, said on
        /// stderr, where this machine cannot run it.
        fn new() -> Option<Self> {
            Self::fit(true)
        }

        /// The stage of a test that only signals a process of its own.
        fn for_any_account() -> Option<Self> {
            Self::fit(false)
        }

        fn fit(stops: bool) -> Option<Self> {
            if let Some(reason) = Self::unfit(stops) {
                eprintln!("real_processes: not run on this machine: {reason}");
                return None;
            }
            let label = format!(
                "ksfake{}x{}",
                std::process::id(),
                STAGES.fetch_add(1, Ordering::SeqCst)
            );
            let directory = tempfile::tempdir().expect("a directory");
            Some(Self {
                root: directory.path().canonicalize().expect("its real path"),
                _directory: directory,
                label,
                children: Vec::new(),
            })
        }

        /// An entry that names the programs of this test with these roles.
        fn entry(&self, roles: &[&str]) -> AgentStopEntryJSON {
            let names: Vec<String> = roles.iter().map(|role| self.name(role)).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            entry(&names)
        }

        /// The name a program of this test runs under.
        fn name(&self, role: &str) -> String {
            format!("{}-{role}", self.label)
        }

        /// A copy of `source` named for `role`.
        fn program(&self, role: &str, source: &str) -> PathBuf {
            let path = self.root.join(self.name(role));
            if !path.exists() {
                std::fs::copy(source, &path).expect("a copy of the program");
            }
            path
        }

        fn sleeper(&self, role: &str) -> PathBuf {
            self.program(role, "/bin/sleep")
        }

        /// Starts `program` and waits until the process runs it.
        fn start(&mut self, program: &Path, arguments: &[&str], ignore_quit: bool) -> u32 {
            let mut command = Command::new(program);
            command
                .args(arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0);
            if ignore_quit {
                // SAFETY: only an async-signal-safe call between fork and
                // exec; an ignored signal stays ignored in the new program.
                unsafe {
                    command.pre_exec(|| {
                        libc::signal(libc::SIGTERM, libc::SIG_IGN);
                        Ok(())
                    });
                }
            }
            // A copy another thread was still writing when this one forked
            // is busy until that thread's own child has started.
            let busy_until = Instant::now() + Duration::from_secs(10);
            let child = loop {
                match command.spawn() {
                    Ok(child) => break child,
                    Err(error)
                        if error.raw_os_error() == Some(libc::ETXTBSY)
                            && Instant::now() < busy_until =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("the test's own process: {error}"),
                }
            };
            let pid = child.id();
            self.children.push(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            while crate::process_control::process_image_path(pid)
                .as_deref()
                .map(Path::new)
                != Some(program)
            {
                assert!(
                    Instant::now() < deadline,
                    "the process never ran {program:?}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            pid
        }

        /// Starts the program at `path` in `directory` and waits until the
        /// process runs `image`: the file `path` leads to (a link's
        /// target, the runtime a script names).
        fn start_through(
            &mut self,
            path: &Path,
            image: &Path,
            arguments: &[&str],
            directory: &Path,
        ) -> u32 {
            let child = Command::new(path)
                .args(arguments)
                .current_dir(directory)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .expect("the test's own process");
            let pid = child.id();
            self.children.push(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            while crate::process_control::process_image_path(pid)
                .as_deref()
                .map(Path::new)
                != Some(image)
            {
                assert!(Instant::now() < deadline, "the process never ran {image:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
            pid
        }

        /// A copy of `source` at `path`, in a directory made for it.
        fn copy_to(&self, source: &str, path: &Path) {
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
            std::fs::copy(source, path).expect("a copy of the program");
        }

        /// The process running `program` that `parent` started.
        fn child_of(&self, parent: u32, program: &Path) -> u32 {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let found = System.table().expect("the table").into_iter().find(|row| {
                    row.ppid == Some(parent) && row.image.as_deref().map(Path::new) == Some(program)
                });
                if let Some(row) = found {
                    return row.pid;
                }
                assert!(Instant::now() < deadline, "no child running {program:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn rules(&self, plan: AgentStopPlanJSON) -> Rules {
            super::rules(&["ag"], &[("ag", plan)])
        }
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            for child in &mut self.children {
                // The group this test made for its own process: that process
                // and what it started. Not yet collected, so its number is
                // still its own.
                // SAFETY: plain kill(2) of a process group.
                unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
                let _ = child.wait();
            }
        }
    }

    /// The running system, with what a test records or pretends.
    struct Watched {
        signals: RefCell<Vec<(u32, Signal)>>,
        /// When each signal of `signals` was delivered.
        delivered_at: RefCell<Vec<Instant>>,
        self_pid: Option<u32>,
        unreadable: bool,
    }

    impl Watched {
        fn new() -> Self {
            Self {
                signals: RefCell::new(Vec::new()),
                delivered_at: RefCell::new(Vec::new()),
                self_pid: None,
                unreadable: false,
            }
        }
    }

    impl Host for Watched {
        fn self_pid(&self) -> u32 {
            self.self_pid.unwrap_or_else(|| System.self_pid())
        }
        fn own_image(&self) -> Option<String> {
            System.own_image()
        }
        fn table(&self) -> Option<Vec<Row>> {
            if self.unreadable {
                None
            } else {
                System.table()
            }
        }
        fn details(&self, pids: &[u32]) -> HashMap<u32, Detail> {
            System.details(pids)
        }
        fn alive(&self, pid: u32) -> bool {
            System.alive(pid)
        }
        fn running(&self, pid: u32, start_ms: u64) -> bool {
            System.running(pid, start_ms)
        }
        fn signal(&self, pid: u32, start_ms: u64, signal: Signal) -> Sent {
            let sent = System.signal(pid, start_ms, signal);
            if sent == Sent::Delivered {
                self.signals.borrow_mut().push((pid, signal));
                self.delivered_at.borrow_mut().push(Instant::now());
            }
            sent
        }
        fn no_quit_request(&self) -> Option<&'static str> {
            System.no_quit_request()
        }
        fn sleep(&self, duration: Duration) {
            System.sleep(duration)
        }
    }

    fn stop(grace_ms: u64) -> AgentStopRequest {
        AgentStopRequest {
            agents: vec!["ag".to_string()],
            action: AgentStopAction::Stop,
            root: None,
            grace_ms,
        }
    }

    fn alive(pid: u32) -> bool {
        crate::process_control::process_is_alive(pid)
    }

    fn start_of(pid: u32) -> u64 {
        flodbadd::process_events::process_start_ms(pid).expect("the start of the test's process")
    }

    #[test]
    fn the_agents_own_process_is_stopped_with_what_it_started_and_nothing_above() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let shell = stage.program("shell", "/bin/sh");
        let agent = stage.program("agent", "/bin/sh");
        let tool = stage.sleeper("tool");
        // A shell the user would have started the agent from, the agent, and
        // a tool the agent runs.
        let script = format!(
            "{} -c '{} 300 & wait' & wait",
            agent.display(),
            tool.display()
        );
        let shell_pid = stage.start(&shell, &["-c", &script], false);
        let agent_pid = stage.child_of(shell_pid, &agent);
        let tool_pid = stage.child_of(agent_pid, &tool);
        let bystander = stage.sleeper("bystander");
        let bystander_pid = stage.start(&bystander, &["300"], false);

        let host = Watched::new();
        let rules = stage.rules(plan(vec![stage.entry(&["agent"])], Vec::new()));
        let report = run(&stop(3_000), &rules, &host);
        assert!(report.measured, "{}", report.detail);
        assert_eq!(
            rows(&report),
            vec![
                (agent_pid, ROLE_SEPARABLE, OUTCOME_STOPPED),
                (tool_pid, ROLE_DESCENDANT, OUTCOME_STOPPED),
            ],
            "{report:?}"
        );
        assert_eq!(row_of(&report, agent_pid).image, agent.to_string_lossy());
        // What the agent started was asked first.
        let asked: Vec<(u32, Signal)> = host.signals.borrow().clone();
        assert_eq!(asked.first(), Some(&(tool_pid, Signal::Quit)), "{asked:?}");
        assert!(asked.iter().all(|(_, signal)| *signal == Signal::Quit));
        assert!(!alive(agent_pid) && !alive(tool_pid));
        // The shell above the agent was sent nothing, nor was the bystander.
        assert!(asked
            .iter()
            .all(|(pid, _)| *pid != shell_pid && *pid != bystander_pid));
        assert!(alive(bystander_pid));
    }

    #[test]
    fn the_host_is_kept_while_a_separable_process_runs_and_closed_when_none_does() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let editor = stage.sleeper("editor");
        let cli = stage.sleeper("cli");
        let editor_pid = stage.start(&editor, &["300"], false);
        let cli_pid = stage.start(&cli, &["300"], false);
        let rules = stage.rules(plan(
            vec![stage.entry(&["cli"])],
            vec![stage.entry(&["editor"])],
        ));

        let host = Watched::new();
        let report = run(&stop(3_000), &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(cli_pid, ROLE_SEPARABLE, OUTCOME_STOPPED)],
            "{report:?}"
        );
        assert!(alive(editor_pid) && !alive(cli_pid));

        // No separable process runs now: the host is closed.
        let report = run(&stop(3_000), &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(editor_pid, ROLE_HOST, OUTCOME_STOPPED)],
            "{report:?}"
        );
        assert!(!alive(editor_pid));
    }

    #[test]
    fn a_root_stops_one_instance_and_a_wrong_start_or_image_none() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let cli = stage.sleeper("cli");
        let first = stage.start(&cli, &["300"], false);
        let second = stage.start(&cli, &["300"], false);
        let rules = stage.rules(plan(vec![stage.entry(&["cli"])], Vec::new()));
        let host = Watched::new();
        let image = cli.to_string_lossy().into_owned();

        // The pid with another start: the process that held it is gone.
        let mut request = stop(3_000);
        request.root = Some(ProcessRef {
            pid: first,
            start_ms: start_of(first) + 60_000,
            image: image.clone(),
        });
        let report = run(&request, &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(first, ROLE_SEPARABLE, OUTCOME_REFUSED)],
            "{report:?}"
        );
        request.root = Some(ProcessRef {
            pid: first,
            start_ms: start_of(first),
            image: "/bin/sleep".to_string(),
        });
        let report = run(&request, &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(first, ROLE_SEPARABLE, OUTCOME_REFUSED)],
            "{report:?}"
        );
        assert!(host.signals.borrow().is_empty());
        assert!(alive(first) && alive(second));

        request.root = Some(ProcessRef {
            pid: first,
            start_ms: start_of(first),
            image,
        });
        let report = run(&request, &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(first, ROLE_SEPARABLE, OUTCOME_STOPPED)],
            "{report:?}"
        );
        assert!(!alive(first));
        assert!(alive(second), "the other instance runs on");
    }

    #[test]
    fn a_process_that_ignores_the_request_is_forced_after_the_grace() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let cli = stage.sleeper("cli");
        let stubborn = stage.start(&cli, &["300"], true);
        let rules = stage.rules(plan(vec![stage.entry(&["cli"])], Vec::new()));
        let host = Watched::new();
        let started = Instant::now();
        let report = run(&stop(700), &rules, &host);
        let took = started.elapsed();
        assert_eq!(
            rows(&report),
            vec![(stubborn, ROLE_SEPARABLE, OUTCOME_FORCED)],
            "{report:?}"
        );
        assert_eq!(
            row_of(&report, stubborn).detail,
            "did not quit within 700 ms"
        );
        assert!(took >= Duration::from_millis(700), "{took:?}");
        assert!(took < agent_stop_call_budget(700), "{took:?}");
        assert_eq!(
            *host.signals.borrow(),
            vec![(stubborn, Signal::Quit), (stubborn, Signal::Force)]
        );
        assert!(!alive(stubborn));
    }

    #[test]
    fn a_signal_reaches_only_the_process_with_that_pid_and_that_start() {
        let Some(mut stage) = Stage::for_any_account() else {
            return;
        };
        let cli = stage.sleeper("cli");
        let pid = stage.start(&cli, &["300"], false);
        let start = start_of(pid);
        // The same pid with another start is another process: nothing is
        // sent, whichever signal.
        for other in [0, start - 1, start + 1, start + 60_000] {
            assert_eq!(System.signal(pid, other, Signal::Quit), Sent::Gone);
            assert_eq!(System.signal(pid, other, Signal::Force), Sent::Gone);
            assert!(!System.running(pid, other));
        }
        assert!(alive(pid) && System.running(pid, start));

        assert_eq!(System.signal(pid, start, Signal::Force), Sent::Delivered);
        let deadline = Instant::now() + Duration::from_secs(10);
        while System.running(pid, start) {
            assert!(Instant::now() < deadline, "the process never ended");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Ended and not yet collected: its pid is still its own, and it is
        // no running process any more.
        assert_eq!(System.signal(pid, start, Signal::Force), Sent::Gone);
        assert!(System
            .table()
            .expect("the table")
            .iter()
            .all(|row| row.pid != pid));
        assert!(System.details(&[pid]).is_empty());
    }

    #[test]
    fn a_probe_and_an_unreadable_table_stop_nothing() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let cli = stage.sleeper("cli");
        let pid = stage.start(&cli, &["300"], false);
        let rules = stage.rules(plan(vec![stage.entry(&["cli"])], Vec::new()));

        let host = Watched::new();
        let mut probe = stop(3_000);
        probe.action = AgentStopAction::Probe;
        let report = run(&probe, &rules, &host);
        assert!(report.measured);
        assert_eq!(
            rows(&report),
            vec![(pid, ROLE_SEPARABLE, OUTCOME_RUNNING)],
            "{report:?}"
        );
        assert_eq!(row_of(&report, pid).start_ms, start_of(pid));
        assert!(host.signals.borrow().is_empty());
        assert!(alive(pid));

        let mut blind = Watched::new();
        blind.unreadable = true;
        let report = run(&stop(3_000), &rules, &blind);
        assert!(!report.measured);
        assert!(report.processes.is_empty());
        assert!(blind.signals.borrow().is_empty());
        assert!(alive(pid));
    }

    #[test]
    fn an_ancestor_of_this_process_and_a_program_of_ours_are_refused() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let agent = stage.program("agent", "/bin/sh");
        let tool = stage.sleeper("tool");
        let script = format!("{} 300 & wait", tool.display());
        let agent_pid = stage.start(&agent, &["-c", &script], false);
        let tool_pid = stage.child_of(agent_pid, &tool);
        // A copy of `sleep` under a name of this product's, started by
        // another instance of the agent.
        let ours = stage.root.join(format!("edamame_{}", stage.label));
        std::fs::copy("/bin/sleep", &ours).expect("a copy");
        let script = format!("{} 300 & wait", ours.display());
        let other_pid = stage.start(&agent, &["-c", &script], false);
        let ours_pid = stage.child_of(other_pid, &ours);
        let rules = stage.rules(plan(vec![stage.entry(&["agent"])], Vec::new()));

        // As if this process were the tool the first agent started: that
        // agent is above it.
        let mut host = Watched::new();
        host.self_pid = Some(tool_pid);
        let report = run(&stop(500), &rules, &host);
        assert!(report.measured, "{}", report.detail);
        let mut listed = rows(&report);
        listed.sort_unstable();
        let mut expected = vec![
            (agent_pid, ROLE_SEPARABLE, OUTCOME_REFUSED),
            (other_pid, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (ours_pid, ROLE_DESCENDANT, OUTCOME_REFUSED),
        ];
        expected.sort_unstable();
        assert_eq!(listed, expected, "{report:?}");
        assert_eq!(
            row_of(&report, agent_pid).detail,
            "an ancestor of the EDAMAME process"
        );
        assert_eq!(row_of(&report, ours_pid).detail, "a program of EDAMAME");
        assert_eq!(*host.signals.borrow(), vec![(other_pid, Signal::Quit)]);
        assert!(alive(agent_pid) && alive(tool_pid) && alive(ours_pid));
        assert!(!alive(other_pid));
    }

    /// The agent's name in another program's arguments or directory, a link
    /// named like the agent that leads to another program, and the agent's
    /// program in another place than the plan asks for are not the agent.
    /// The agent's program in a directory with spaces and letters that are
    /// not ASCII is.
    #[test]
    fn only_the_program_at_the_place_the_plan_names_is_the_agents() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let name = stage.name("agent");
        let home = stage.root.join(format!("{}-home", stage.label));
        let agent = home.join("dossier \u{e9}t\u{e9} x").join(&name);
        stage.copy_to("/bin/sleep", &agent);
        let elsewhere = stage.root.join("elsewhere").join(&name);
        stage.copy_to("/bin/sleep", &elsewhere);
        let other = stage.sleeper("other");
        let link = stage.root.join("links").join(&name);
        std::fs::create_dir_all(link.parent().expect("a directory")).expect("the directory");
        std::os::unix::fs::symlink(&other, &link).expect("a link");
        let shell = stage.program("shell", "/bin/sh");
        let named_directory = stage.root.join("cwd").join(&name);
        std::fs::create_dir_all(&named_directory).expect("the directory");

        let agent_pid = stage.start(&agent, &["300"], false);
        let elsewhere_pid = stage.start(&elsewhere, &["300"], false);
        let directory = stage.root.clone();
        let link_pid = stage.start_through(&link, &other, &["300"], &directory);
        // A shell whose arguments and directory hold the agent's name.
        let script = format!("{} 300 & wait", other.display());
        let agent_path = agent.to_string_lossy().into_owned();
        let shell_pid = stage.start_through(
            &shell,
            &shell,
            &["-c", &script, &name, &agent_path],
            &named_directory,
        );
        let job_pid = stage.child_of(shell_pid, &other);

        let mut entry = stage.entry(&["agent"]);
        entry.path_needles = vec![format!("/{}-home/", stage.label)];
        let rules = stage.rules(plan(vec![entry], Vec::new()));
        assert!(rules.with_unsound_entry.is_empty());
        let host = Watched::new();
        let report = run(&stop(3_000), &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(agent_pid, ROLE_SEPARABLE, OUTCOME_STOPPED)],
            "{report:?}"
        );
        assert_eq!(*host.signals.borrow(), vec![(agent_pid, Signal::Quit)]);
        assert!(!alive(agent_pid));
        for pid in [elsewhere_pid, link_pid, shell_pid, job_pid] {
            assert!(alive(pid), "{pid}");
        }

        // Without a place, the name alone decides: the same program in
        // another directory is the agent's too, the link's target is not.
        let rules = stage.rules(plan(vec![stage.entry(&["agent"])], Vec::new()));
        let report = run(&stop(3_000), &rules, &host);
        assert_eq!(
            rows(&report),
            vec![(elsewhere_pid, ROLE_SEPARABLE, OUTCOME_STOPPED)],
            "{report:?}"
        );
        for pid in [link_pid, shell_pid, job_pid] {
            assert!(alive(pid), "{pid}");
        }
    }

    /// A runtime is the agent's by the script it runs. Another script on
    /// the same runtime is not; nor, as the plans stand, is the agent's
    /// script started through a link in another directory: its command
    /// line holds the link's path, not where the link leads.
    #[test]
    fn a_runtime_is_the_agents_by_the_script_path_on_its_command_line() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let runtime = stage.program("rt", "/bin/sh");
        let tool = stage.sleeper("tool");
        let package = stage
            .root
            .join("lib/node_modules")
            .join(format!("{}-pkg", stage.label));
        std::fs::create_dir_all(&package).expect("the directory");
        std::fs::create_dir_all(stage.root.join("bin")).expect("the directory");
        std::fs::create_dir_all(stage.root.join("work")).expect("the directory");
        let body = format!("{} 300 & wait\n", tool.display());
        let script = package.join("cli.sh");
        std::fs::write(&script, &body).expect("the script");
        let unrelated = stage.root.join("work/job.sh");
        std::fs::write(&unrelated, &body).expect("the script");
        let link = stage.root.join("bin").join(stage.name("cli"));
        std::os::unix::fs::symlink(&script, &link).expect("a link");

        let directory = stage.root.clone();
        let mut start = |script: &Path| {
            let script = script.to_string_lossy().into_owned();
            let pid = stage.start_through(&runtime, &runtime, &[&script], &directory);
            (pid, stage.child_of(pid, &tool))
        };
        let (agent_pid, agent_tool) = start(&script);
        let (unrelated_pid, unrelated_tool) = start(&unrelated);
        let (linked_pid, linked_tool) = start(&link);

        let mut entry = stage.entry(&["rt"]);
        entry.script_needles = vec![format!("node_modules/{}-pkg/", stage.label)];
        let rules = stage.rules(plan(vec![entry], Vec::new()));
        assert!(rules.with_unsound_entry.is_empty());
        let host = Watched::new();
        let report = run(&stop(3_000), &rules, &host);
        assert_eq!(
            rows(&report),
            vec![
                (agent_pid, ROLE_SEPARABLE, OUTCOME_STOPPED),
                (agent_tool, ROLE_DESCENDANT, OUTCOME_STOPPED),
            ],
            "{report:?}"
        );
        assert!(!alive(agent_pid) && !alive(agent_tool));
        for pid in [unrelated_pid, unrelated_tool, linked_pid, linked_tool] {
            assert!(alive(pid), "{pid}");
        }
    }

    /// What the agent detached from itself (its starter gone, the process
    /// handed to the system's first process) is no longer below the agent
    /// in the table: a stop does not find it.
    #[test]
    fn what_the_agent_detached_from_itself_is_not_found() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let agent = stage.program("agent", "/bin/sh");
        let tool = stage.sleeper("tool");
        let detached = stage.sleeper("detached");
        // The inner shell starts the detached program and ends at once.
        let script = format!(
            "/bin/sh -c '{} 300 &'; {} 300 & wait",
            detached.display(),
            tool.display()
        );
        let agent_pid = stage.start(&agent, &["-c", &script], false);
        let tool_pid = stage.child_of(agent_pid, &tool);
        let deadline = Instant::now() + Duration::from_secs(10);
        let detached_pid = loop {
            let table = System.table().expect("the table");
            // Its starter ended: the process above it now is neither the
            // agent nor a process of the agent's.
            let found = table.iter().find(|row| {
                row.image.as_deref().map(Path::new) == Some(detached.as_path())
                    && row.ppid != Some(agent_pid)
                    && table
                        .iter()
                        .all(|other| Some(other.pid) != row.ppid || other.ppid != Some(agent_pid))
            });
            if let Some(row) = found {
                break row.pid;
            }
            assert!(Instant::now() < deadline, "no detached process");
            std::thread::sleep(Duration::from_millis(10));
        };

        let rules = stage.rules(plan(vec![stage.entry(&["agent"])], Vec::new()));
        let host = Watched::new();
        let report = run(&stop(3_000), &rules, &host);
        assert_eq!(
            rows(&report),
            vec![
                (agent_pid, ROLE_SEPARABLE, OUTCOME_STOPPED),
                (tool_pid, ROLE_DESCENDANT, OUTCOME_STOPPED),
            ],
            "{report:?}"
        );
        assert!(!alive(agent_pid) && !alive(tool_pid));
        assert!(alive(detached_pid), "not found, so not stopped");
    }

    /// A host application of several processes whose top process does not
    /// quit: the request goes to the top process and to nothing else,
    /// nothing is forced before the grace period is over, and then the
    /// whole application is, from the top down.
    #[test]
    fn a_host_is_asked_at_its_top_and_forced_only_after_the_grace() {
        let Some(mut stage) = Stage::new() else {
            return;
        };
        let editor = stage.program("editor", "/bin/sh");
        let tool = stage.sleeper("tool");
        // The application: its top process, a second process of its own
        // under it, and a tool that one runs. `start` makes the top ignore
        // the request, and so do the processes it starts.
        let inner = format!("{} 300 & wait", tool.display());
        let script = format!("{} -c '{}' & wait", editor.display(), inner);
        let top = stage.start(&editor, &["-c", &script], true);
        let second = stage.child_of(top, &editor);
        let tool_pid = stage.child_of(second, &tool);
        let bystander = stage.sleeper("bystander");
        let bystander_pid = stage.start(&bystander, &["300"], false);

        let rules = stage.rules(plan(Vec::new(), vec![stage.entry(&["editor"])]));
        let host = Watched::new();
        let grace = Duration::from_millis(800);
        let started = Instant::now();
        let report = run(&stop(800), &rules, &host);
        let took = started.elapsed();
        assert_eq!(
            rows(&report),
            vec![
                (top, ROLE_HOST, OUTCOME_FORCED),
                (second, ROLE_HOST, OUTCOME_FORCED),
                (tool_pid, ROLE_DESCENDANT, OUTCOME_FORCED),
            ],
            "{report:?}"
        );
        assert_eq!(row_of(&report, top).detail, "did not quit within 800 ms");
        assert_eq!(
            row_of(&report, second).detail,
            "still running 800 ms after the request to quit"
        );
        assert_eq!(
            *host.signals.borrow(),
            vec![
                (top, Signal::Quit),
                (top, Signal::Force),
                (second, Signal::Force),
                (tool_pid, Signal::Force),
            ]
        );
        let at = host.delivered_at.borrow();
        for forced in &at[1..] {
            assert!(
                forced.duration_since(at[0]) >= grace,
                "forced {:?} after the request",
                forced.duration_since(at[0])
            );
        }
        assert!(took < agent_stop_call_budget(800), "{took:?}");
        assert!(!alive(top) && !alive(second) && !alive(tool_pid));
        assert!(alive(bystander_pid));
    }
}

// ---------------------------------------------------------------------------
// macOS: what is read of a process there. Not compiled or run where this was
// written (Linux); it starts one shell of its own and ends it.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos_reads {
    use super::super::engine::Host;
    use super::super::system::System;
    use std::process::{Command, Stdio};

    /// A program that replaced its command line with a title leaves empty
    /// arguments behind the title. The environment that follows the
    /// arguments is never read as more of them: a title is read whole, and
    /// no variable of the process is taken for the script it runs.
    #[test]
    fn a_command_line_ends_with_its_arguments() {
        // The shell waits for a line on a pipe nothing is written to: it
        // starts no other process.
        let mut child = Command::new("/bin/bash")
            .args(["-c", "read -r line", "stop-test-argument", "", ""])
            .env_clear()
            .env("STOP_TEST_VARIABLE", "/not/an/argument")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the test's own shell");
        let pid = child.id();
        let details = System.details(&[pid]);
        let argv = details.get(&pid).and_then(|detail| detail.argv.clone());
        // The test's own child, not yet collected: its number is its own.
        let _ = child.kill();
        let _ = child.wait();
        let argv = argv.expect("the command line of the test's own shell");
        assert_eq!(argv.first().map(String::as_str), Some("/bin/bash"));
        assert!(argv.contains(&"stop-test-argument".to_string()), "{argv:?}");
        assert!(
            argv.iter()
                .all(|argument| !argument.contains("STOP_TEST_VARIABLE")),
            "the environment was read as arguments"
        );
        assert_eq!(argv.len(), 4, "the empty arguments are not kept: {argv:?}");
    }
}
