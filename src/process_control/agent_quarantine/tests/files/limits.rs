//! How much of what a user puts in their folders is looked at, what is said
//! of the rest, and that one user's files cost no other user anything.

use super::*;
use crate::process_control::agent_quarantine::engine::{
    release_unconfirmed, GAVE_WAY, GAVE_WAY_FOR_GOOD,
};
use crate::process_control::agent_quarantine::ledger::{Entry, Holder, Ledger, NO_ROOM};
use crate::process_control::agent_quarantine::program::Change;
use program::{MOST_NAMES, OPENED, TOO_MANY_NAMES};

const TOO_MANY: &str = "the folder has more entries than are looked at";

fn any_version(machine: &Machine) {
    machine.add_plan(
        "qtool",
        vec![entry(
            &["~/.local/share/qtool/versions/*"],
            &["qtool"],
            &["/share/qtool/versions/"],
        )],
    );
}

/// A folder with more in it than is looked at is told, with its path: some of
/// its programs may run.
#[test]
fn a_folder_that_is_not_read_whole_is_told() {
    let machine = Machine::new();
    any_version(&machine);
    let program = machine.version("1.0.0");
    let versions = program.parent().unwrap();
    for number in 0..4_096 {
        std::fs::write(versions.join(format!(".hidden-{number}")), "").unwrap();
    }
    for action in [AgentQuarantineAction::Verify, AgentQuarantineAction::Apply] {
        let report = machine.ask(action);
        let told: Vec<_> = report
            .files
            .iter()
            .filter(|file| file.state == QUARANTINE_FAILED)
            .map(|file| (file.path.as_str(), file.detail.as_str()))
            .collect();
        assert_eq!(told, [(&*versions.to_string_lossy(), TOO_MANY)]);
    }
    // The program the command names is locked all the same.
    assert_eq!(start(&program), DENIED);
    let report = machine.revert();
    assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
    assert!(report.detail.contains(TOO_MANY), "{report:?}");
    assert_eq!(start(&program), Ok(Some(7)));
}

/// So is one that cannot be read; one that is not there holds nothing.
#[test]
fn a_folder_that_cannot_be_read_is_told() {
    if crate::secret_store::effective_uid() == 0 {
        eprintln!("skipped: the system account reads every folder");
        return;
    }
    let machine = Machine::new();
    let place = "~/.local/share/qtool/versions/*";
    machine.add_plan(
        "qtool",
        vec![entry(&[place], &[], &["/share/qtool/versions/"])],
    );
    let program = machine.version("1.0.0");
    let versions = program.parent().unwrap().to_path_buf();
    set_mode(&versions, 0o000);
    let report = machine.apply();
    set_mode(&versions, 0o755);
    assert_eq!(only(&report, &versions).0, QUARANTINE_FAILED);
    std::fs::remove_dir_all(&versions).unwrap();
    let report = machine.apply();
    assert_eq!(only(&report, Path::new(place)), is(QUARANTINE_MISSING, ""));
}

/// The names of the files are looked for once for all of them: what is opened
/// grows with the number of the files, not with its square.
#[test]
fn many_files_with_two_names_are_looked_at_once_each() {
    let opened = |side: usize| {
        let machine = Machine::new();
        machine.add_plan(
            "qtool",
            vec![entry(
                &["~/.qtool/packages/*/releases/*/bin/qtool"],
                &[],
                &["/.qtool/packages/"],
            )],
        );
        let names = machine.home().join("names");
        std::fs::create_dir_all(&names).unwrap();
        for package in 0..side {
            for release in 0..side {
                let program = machine.home().join(format!(
                    ".qtool/packages/p{package}/releases/r{release}/bin/qtool"
                ));
                script(&program, 0o755);
                std::fs::hard_link(&program, names.join(format!("{package}-{release}"))).unwrap();
            }
        }
        let before = OPENED.get();
        let report = machine.verify();
        assert_eq!(report.files.len(), side * side);
        assert_eq!(report.count(QUARANTINE_REFUSED), side * side, "{report:?}");
        OPENED.get() - before
    };
    let (few, many) = (opened(10), opened(40));
    println!("100 files: {few} openings, 1,600 files: {many}");
    assert!(many < 16 * 1_600, "{many}");
    assert!(many < 20 * few, "{few} and {many}");
}

/// A file with more names than are looked for is refused, and says why.
#[test]
fn a_file_with_too_many_names_is_refused() {
    let machine = Machine::new();
    any_version(&machine);
    let program = machine.version("1.0.0");
    let name = |number: u64| machine.version(&format!("n{number:03}"));
    for number in 1..MOST_NAMES {
        std::fs::hard_link(&program, name(number)).unwrap();
    }
    let report = machine.apply();
    assert_eq!(report.files.len(), 1, "{report:?}");
    assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{report:?}");
    machine.revert();
    assert_eq!(mode(&program), 0o755);
    std::fs::hard_link(&program, name(MOST_NAMES)).unwrap();
    let report = machine.apply();
    assert_eq!(report.files.len(), 1, "{report:?}");
    assert_eq!(
        (
            report.files[0].state.as_str(),
            report.files[0].detail.as_str()
        ),
        (QUARANTINE_REFUSED, TOO_MANY_NAMES)
    );
    // Its names are opened as places of the plan, and not looked for again.
    let before = OPENED.get();
    machine.verify();
    let opened = OPENED.get() - before;
    assert!(opened < 4 * MOST_NAMES as usize, "{opened}");
    assert_eq!(mode(&program), 0o755);
    assert_eq!(machine.ledger().read().0.entries, []);
}

/// An entry with a long path, of the file `number` of `home`.
fn large(home: &str, number: u64, away_since: Option<u64>) -> Entry {
    sized(home, number, 4_000, away_since)
}

fn sized(home: &str, number: u64, length: usize, away_since: Option<u64>) -> Entry {
    Entry {
        key: 0,
        holders: vec![Holder {
            agent: "qtool".to_string(),
            confirmed_at: START,
            asked: 0,
        }],
        home: home.to_string(),
        path: format!("{home}/{number}/{}", "d".repeat(length)),
        other_names: Vec::new(),
        file_id: number,
        device: 1,
        handle: None,
        volume: None,
        born: None,
        folder: None,
        at_a_place: true,
        change: Change::ModeBits(0o111),
        applied_at: START,
        away_since,
    }
}

/// A user has a share of the ledger: past it their next program is not locked,
/// and what cannot be reached makes room first, the longest away before the
/// others. Nobody else's entry is touched.
#[test]
fn a_user_fills_their_own_share_of_the_ledger_only() {
    let mut ledger = Ledger::default();
    ledger
        .put(large("/home/bob", 9_000, Some(1)), None)
        .unwrap();
    let mut number = 0;
    while ledger.put(large("/home/ann", number, None), None).is_ok() {
        number += 1;
        assert!(number < 200);
    }
    assert!(number > 40, "{number}");
    let full = ledger.clone();
    assert_eq!(
        ledger.put(large("/home/ann", 5_000, None), None),
        Err(NO_ROOM),
        "nothing of theirs is away"
    );
    assert_eq!(ledger, full, "nothing was changed");
    // The same file again is no other one.
    ledger.put(large("/home/ann", 0, None), None).unwrap();
    assert_eq!(ledger.entries.len(), full.entries.len());
    // Bob has room.
    ledger.put(large("/home/bob", 9_001, None), None).unwrap();

    // No place of a plan leads to 7: once it is given up, no mark finds it.
    let away = [(3, START + 2), (5, START + 1), (7, START)];
    for entry in &mut ledger.entries {
        let since = away.iter().find(|(number, _)| *number == entry.file_id);
        entry.away_since = since.map(|(_, since)| *since).or(entry.away_since);
        entry.at_a_place = entry.file_id != 7;
    }
    let has = |ledger: &Ledger, number| {
        let mut entries = ledger.entries.iter();
        entries.any(|entry| entry.file_id == number)
    };
    let (_, given_up) = ledger.put(large("/home/ann", 5_000, None), None).unwrap();
    let paths = |entries: &[Entry]| -> Vec<String> {
        entries.iter().map(|entry| entry.path.clone()).collect()
    };
    assert_eq!(paths(&given_up), [large("/home/ann", 5, None).path]);
    assert!(ledger.lost_one, "a file may be locked that has no entry");
    assert!(!has(&ledger, 5) && has(&ledger, 3) && has(&ledger, 7));
    ledger.put(large("/home/ann", 5_001, None), None).unwrap();
    assert!(!has(&ledger, 3) && has(&ledger, 7));
    ledger.put(large("/home/ann", 5_002, None), None).unwrap();
    assert!(!has(&ledger, 7));
    assert_eq!(
        ledger.put(large("/home/ann", 5_003, None), None),
        Err(NO_ROOM)
    );
    assert!(has(&ledger, 9_000) && has(&ledger, 9_001));
}

/// Where the share is used up the file is not touched, and the locks there are
/// can still be released.
#[test]
fn a_lock_without_room_in_the_ledger_is_refused() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    let home = machine.home().to_string_lossy().into_owned();
    machine
        .ledger()
        .change(|ledger| {
            let first = 1 << 60;
            let mut number = first;
            for length in [4_000, 1] {
                while ledger.put(sized(&home, number, length, None), None).is_ok() {
                    number += 1;
                    assert!(number - first < 200);
                }
            }
        })
        .unwrap()
        .written
        .unwrap();
    let new = machine.install("1.1.0");
    let before = machine.ledger_text();
    let report = machine.apply();
    let row = report
        .files
        .iter()
        .find(|file| file.path == new.to_string_lossy())
        .unwrap();
    assert_eq!(
        (row.state.as_str(), row.detail.as_str()),
        (QUARANTINE_FAILED, NO_ROOM)
    );
    assert_eq!(start(&new), Ok(Some(7)));
    assert_eq!(mark(&new), None);
    assert!(machine.ledger_text().contains("versions/1.0.0"));
    assert!(before.contains("versions/1.0.0"));
    machine.revert();
    assert_eq!(start(&program), Ok(Some(7)));
}

/// What makes room in the ledger for another program is told as failed, by the
/// order that needed the room and by no later one, with what becomes of it.
#[test]
fn what_makes_room_in_the_ledger_is_told_once() {
    let machine = Machine::new();
    machine.apply();
    let home = machine.home().to_string_lossy().into_owned();
    let fill = |first: u64| {
        let changed = machine.ledger().change(|ledger| {
            for (length, first) in [(4_000, first), (1, first + 1_000)] {
                let mut number = first;
                while ledger.put(sized(&home, number, length, None), None).is_ok() {
                    number += 1;
                    assert!(number - first < 200);
                }
            }
        });
        changed.unwrap().written.unwrap();
    };
    let told = |report: &AgentQuarantineReport| -> Vec<(String, String)> {
        let rows = report.files.iter();
        rows.filter(|file| [GAVE_WAY, GAVE_WAY_FOR_GOOD].contains(&file.detail.as_str()))
            .map(|file| {
                assert_eq!(file.state, QUARANTINE_FAILED);
                (file.path.clone(), file.detail.clone())
            })
            .collect()
    };
    for (first, version, at_a_place) in [(1 << 50, "1.1.0", true), (1 << 51, "1.2.0", false)] {
        fill(first);
        let changed = machine.ledger().change(|ledger| {
            for entry in &mut ledger.entries {
                entry.at_a_place = at_a_place;
            }
        });
        changed.unwrap().written.unwrap();
        assert_eq!(told(&machine.apply()), [], "there is room for all");
        let new = machine.install(version);
        let report = machine.apply();
        let detail = if at_a_place {
            GAVE_WAY
        } else {
            GAVE_WAY_FOR_GOOD
        };
        let told_of = told(&report);
        assert_eq!(told_of.len(), 1, "{told_of:?}");
        assert_eq!(told_of[0].1, detail);
        assert!(!machine.ledger_text().contains(&told_of[0].0));
        assert_eq!(mode(&new), 0o644, "it has the room");
        assert_eq!(told(&machine.apply()), [], "it is told once");
    }
}

/// A ledger that would be longer than what is read back is not written: the
/// one there stays.
#[test]
fn a_ledger_that_could_not_be_read_back_is_not_written() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    let before = machine.ledger_text();
    let changed = machine
        .ledger()
        .change(|ledger| ledger.homes.push("h".repeat(33 * 1024 * 1024)))
        .unwrap();
    assert!(changed.written.is_err());
    assert_eq!(machine.ledger_text(), before);
    machine.now.set(START + 73 * HOUR);
    assert_eq!(
        only(&machine.with(release_unconfirmed), &program),
        is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
    );
}
