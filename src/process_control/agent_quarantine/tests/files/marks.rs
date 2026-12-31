//! A mark without an entry in the ledger: what is believed of it, and on
//! which files. Whoever may write to a file can write one.

use super::*;
use crate::process_control::agent_quarantine::engine::{MARKED, MARKED_BY_ANYBODY, NOT_RUNNABLE};

type Asked = fn(&Machine) -> AgentQuarantineReport;

/// Every order that looks for a mark.
const ORDERS: [(&str, Asked); 5] = [
    ("revert", Machine::revert),
    ("revert all", Machine::revert_all),
    ("upkeep", Machine::upkeep),
    ("verify", Machine::verify),
    ("apply", Machine::apply),
];

/// A mark like that of this account.
fn a_mark(removed: &str) -> String {
    let me = crate::secret_store::effective_uid();
    format!("v1 removed={removed} by={me} entry=7 agent=qtool")
}

/// A machine whose ledger is there, and holds nothing.
fn machine() -> Machine {
    let machine = Machine::new();
    machine.apply();
    machine.revert();
    assert!(machine.ledger().exists());
    machine
}

/// A command of the agent leads to a file that is no program of it and
/// carries a mark: no order changes that file, and the report says why.
#[test]
fn a_mark_on_a_file_no_plan_locks_is_not_believed() {
    for (what, order) in ORDERS {
        let machine = machine();
        let file = machine.root.join("srv/team/report.txt");
        script(&file, 0o664);
        attribute_written(&file, &a_mark("0111"));
        std::fs::remove_file(machine.command()).unwrap();
        symlink(&file, machine.command()).unwrap();
        let report = order(&machine);
        assert_eq!(mode(&file), 0o664, "{what}: {report:?}");
        assert!(mark(&file).is_some(), "{what}");
        let (state, detail) = only(&report, &file);
        assert_eq!(state, QUARANTINE_REFUSED, "{what}: {detail}");
        assert!(detail.ends_with(NOT_THE_AGENTS), "{what}: {detail}");
        let is_told_by_a_release = detail == format!("{MARKED}{NOT_THE_AGENTS}");
        let is_a_release = what.starts_with("revert") || what == "upkeep";
        assert_eq!(is_told_by_a_release, is_a_release, "{what}: {detail}");
    }
}

/// A program of the agent that every account may write to: the mark can be
/// anybody's, and gives nothing.
#[test]
fn a_mark_on_a_program_anybody_may_write_to_is_not_believed() {
    for (what, order) in ORDERS {
        let machine = machine();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o666);
        attribute_written(&program, &a_mark("0111"));
        let report = order(&machine);
        assert_eq!(mode(&program), 0o666, "{what}: {report:?}");
        let (state, detail) = only(&report, &program);
        let expected = (QUARANTINE_FAILED, format!("{MARKED}{MARKED_BY_ANYBODY}"));
        assert_eq!((state.as_str(), detail), expected, "{what}");
        // The entry of the ledger is believed whoever may write to the file.
        set_mode(&program, 0o777);
        attribute_removed(&program);
        machine.apply();
        assert_eq!(mode(&program), 0o666);
        machine.revert();
        assert_eq!(mode(&program), 0o777, "{what}");
    }
}

/// A program of the user that their group may write to, as most are where new
/// files are made so: the group decides already what the program does.
#[test]
fn a_mark_on_a_program_of_the_user_and_a_group_is_believed() {
    for (what, order) in &ORDERS[..3] {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o775);
        machine.apply();
        assert_eq!(mode(&program), 0o664);
        std::fs::remove_file(machine.ledger().file()).unwrap();
        if *what == "upkeep" {
            // Its holder has the time to ask for it again.
            assert!(order(&machine).files.is_empty());
            machine.now.set(START + 72 * HOUR);
        }
        let report = order(&machine);
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED),
            "{what}"
        );
        assert_eq!(mode(&program), 0o775, "{what}");
    }
}

/// A program of the system account at a place for every user, which a group
/// may write to: a mark on it is not that account's word.
#[test]
fn a_mark_a_group_can_write_on_a_file_of_the_system_account_is_not_believed() {
    if crate::secret_store::effective_uid() != 0 {
        eprintln!("skipped: not the system account");
        return;
    }
    const USER: u32 = 1_000;
    for (what, order) in ORDERS {
        for (group, is_believed) in [(USER, false), (0, true)] {
            let machine = machine();
            let shared = machine.root.join("opt/qtool/bin/qtool");
            script(&shared, 0o664);
            machine.add_plan(
                "qtool",
                vec![entry(
                    &[&shared.to_string_lossy()],
                    &[],
                    &["/opt/qtool/bin/"],
                )],
            );
            std::os::unix::fs::chown(machine.home(), Some(USER), Some(USER)).unwrap();
            std::os::unix::fs::chown(&shared, Some(0), Some(group)).unwrap();
            attribute_written(&shared, &a_mark("0111"));
            let report = order(&machine);
            let (state, detail) = only(&report, &shared);
            let about = format!("{what}, group {group}: {state} {detail}");
            let is_released = is_believed && !["verify", "apply"].contains(&what);
            let expected = if is_released { 0o775 } else { 0o664 };
            assert_eq!(mode(&shared), expected, "{about}");
            if !is_believed {
                assert_eq!(state, QUARANTINE_FAILED, "{about}");
                assert_eq!(detail, format!("{MARKED}{MARKED_BY_ANYBODY}"));
            }
        }
    }
}

/// The mark of a lock that removed nothing, on a program of the agent: the
/// lock is taken off, and nobody is told that the program runs again.
#[test]
fn a_mark_that_removed_nothing_gives_nothing() {
    for (what, order) in &ORDERS[..3] {
        let machine = machine();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o640);
        attribute_written(&program, &a_mark("0000"));
        let report = order(&machine);
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_OPEN, NOT_RUNNABLE),
            "{what}"
        );
        assert_eq!(mode(&program), 0o640, "{what}");
        assert!(mark(&program).is_none(), "{what}");
    }
}
