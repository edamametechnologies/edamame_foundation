//! A file the system lets nobody change: macOS does so with the applications
//! that were opened once.

use super::*;
use crate::process_control::QUARANTINE_MACOS_REFUSES;
use program::{Call, REFUSED};

/// The calls that are refused: all of them, or the second one alone.
const REFUSED_CALLS: [&[Call]; 4] = [
    &[Call::Write, Call::Remove, Call::Mode],
    &[Call::Write],
    &[Call::Mode],
    &[Call::Remove],
];

fn while_refused<T>(calls: &'static [Call], call: impl FnOnce() -> T) -> T {
    REFUSED.set(calls);
    let answer = call();
    REFUSED.set(&[]);
    answer
}

/// The state and the detail of the rows of `file`, for each agent.
fn said(report: &AgentQuarantineReport, file: &Path) -> Vec<(String, String)> {
    let path = file.to_string_lossy();
    let of_the_file = report.files.iter().filter(|row| row.path == path);
    of_the_file
        .map(|row| (row.state.clone(), row.detail.clone()))
        .collect()
}

fn refused() -> Vec<(String, String)> {
    vec![(
        QUARANTINE_FAILED.to_string(),
        QUARANTINE_MACOS_REFUSES.to_string(),
    )]
}

/// Nothing is left of a lock that was refused: no mark, no entry.
#[test]
fn a_lock_that_is_refused_says_why_and_leaves_nothing() {
    for calls in &REFUSED_CALLS[..3] {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let report = while_refused(calls, || machine.apply());
        assert_eq!(said(&report, &program), refused(), "{report:?}");
        assert_eq!(mode(&program), 0o755);
        assert_eq!(mark(&program), None);
        assert_eq!(machine.ledger().read().0.entries, []);
        let report = machine.apply();
        assert_eq!(start(&program), DENIED, "{report:?}");
    }
}

/// The file stays locked for whom it was, and its mark names nobody else.
#[test]
fn a_lock_for_one_more_agent_that_is_refused_changes_nothing() {
    for calls in &REFUSED_CALLS[..3] {
        let machine = Machine::new();
        let shared = machine.root.join("opt/qtool/bin/qtool");
        script(&shared, 0o755);
        let place = shared.to_string_lossy().into_owned();
        for agent in ["qtool", "other"] {
            machine.add_plan(agent, vec![entry(&[&place], &[], &["/opt/qtool/bin/"])]);
        }
        let apply = |agent: &str| {
            let mut request = machine.request(AgentQuarantineAction::Apply);
            request.agents = list(&[agent]);
            machine.with(|context| run(&request, context))
        };
        apply("qtool");
        let (earlier, entries) = (mark(&shared), machine.ledger().read().0.entries);
        let report = while_refused(calls, || apply("other"));
        assert_eq!(said(&report, &shared), refused(), "{report:?}");
        assert_eq!(start(&shared), DENIED);
        assert_eq!(mark(&shared), earlier);
        assert_eq!(machine.ledger().read().0.entries, entries);
    }
}

/// A file whose release was refused is locked as it was, its release stays
/// asked for, and the upkeep makes it once the system lets it.
#[test]
fn a_release_that_is_refused_says_why_and_is_made_later() {
    for calls in [REFUSED_CALLS[0], REFUSED_CALLS[2], REFUSED_CALLS[3]] {
        for way in [Machine::revert, Machine::revert_all, Machine::upkeep] {
            let machine = Machine::new();
            let program = machine.version("1.0.0");
            machine.apply();
            let earlier = mark(&program);
            machine.now.set(START + 80 * HOUR);
            for _ in 0..2 {
                let report = while_refused(calls, || way(&machine));
                assert_eq!(said(&report, &program), refused(), "{report:?}");
                assert_eq!(start(&program), DENIED);
                assert_eq!(mark(&program), earlier);
                assert_eq!(machine.ledger().read().0.entries.len(), 1);
            }
            let report = machine.upkeep();
            assert_eq!(mode(&program), 0o755, "{report:?}");
            assert_eq!(mark(&program), None);
            assert_eq!(machine.ledger().read().0.entries, []);
        }
    }
}
