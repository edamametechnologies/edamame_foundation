//! A locked file that is no longer where it was: released where it is, told
//! as not released, or forgotten once it is no more.

use super::random::copied;
use super::*;
use crate::process_control::agent_quarantine::engine::{
    prepare, prepare_upkeep, Order, RELEASED_MEANWHILE,
};
use crate::process_control::agent_quarantine::ledger::{Entry, Ledger};
use crate::process_control::agent_quarantine::program::Volume;
use program::{Change, Numbers, NUMBERS};

/// Whether this account finds a file by its number here: root does, on a file
/// system that has handles (macOS: any account, on a volume that has them).
pub(super) fn finds_by_number(path: &Path) -> bool {
    let known = program::open(path).unwrap().known();
    let found = matches!(
        program::by_number(path, &known),
        program::ByNumber::Found(_)
    );
    if !found {
        eprintln!("skipped in part: no file is found by its number here");
    }
    found
}

/// A program of the agent that no place of the plan names: only the image of
/// its process does.
fn by_its_image(machine: &Machine) -> PathBuf {
    let image = machine
        .home()
        .join(".local/share/qtool/versions/1.0.0-native/vendor/qtool-native");
    script(&image, 0o755);
    image
}

/// The entry of `program` in the ledger, if any.
fn entry_of(machine: &Machine, program: &Path) -> Option<Entry> {
    let ledger = machine.ledger().read().0;
    let path = program.to_string_lossy();
    ledger.entries.into_iter().find(|entry| entry.path == path)
}

/// The state a release tells of a file it cannot reach.
fn state_of(numbers: Numbers) -> &'static str {
    match numbers {
        Numbers::NotAllowed => QUARANTINE_MISSING,
        _ => QUARANTINE_FAILED,
    }
}

/// The folder of the agent goes away between the lock and the release: the
/// release is told as not made, stays asked for, and is made once the folder
/// is back. When the same agent was blocked again meanwhile, it is not.
#[test]
fn a_release_that_did_not_reach_the_file_is_made_once_it_is_back() {
    for numbers in [Numbers::NotAllowed, Numbers::Unknown] {
        for with_an_image in [false, true] {
            for blocked_again in [None, Some("while it is away"), Some("once it is back")] {
                let case = format!("{} {with_an_image} {blocked_again:?}", state_of(numbers));
                let machine = Machine::new();
                let mut programs = vec![machine.version("1.0.0")];
                let mut images = Vec::new();
                if with_an_image {
                    programs.push(by_its_image(&machine));
                    images.push(programs[1].as_path());
                }
                machine.ask_with(AgentQuarantineAction::Apply, &images);
                for program in &programs {
                    assert_eq!(start(program), DENIED, "{case}");
                }
                NUMBERS.set(numbers);
                let share = machine.home().join(".local/share");
                let away = machine.root.join("away");
                std::fs::rename(&share, &away).unwrap();

                let told = |report: &AgentQuarantineReport| {
                    assert!(report.measured, "{case}");
                    assert_eq!(report.files.len(), programs.len(), "{case} {report:?}");
                    for (file, program) in report.files.iter().zip(&programs) {
                        assert_eq!(file.path, program.to_string_lossy(), "{case}");
                        assert_eq!(file.state, state_of(numbers), "{case}");
                        assert_eq!(file.detail, QUARANTINE_AWAY, "{case}");
                        let entry = entry_of(&machine, program).expect("its entry is kept");
                        assert_eq!(entry.holders[0].confirmed_at, 0, "{case}: to be released");
                        assert_eq!(entry.away_since, Some(START), "{case}");
                    }
                };
                told(&machine.revert());
                machine.now.set(START + HOUR);
                told(&machine.upkeep());
                // A check and a lock say nothing of it.
                let report = machine.verify();
                assert!(
                    report
                        .files
                        .iter()
                        .all(|file| file.detail != QUARANTINE_AWAY),
                    "{case} {report:?}"
                );

                if blocked_again == Some("while it is away") {
                    let report = machine.apply();
                    assert_eq!(report.count(QUARANTINE_FAILED), 0, "{case} {report:?}");
                }
                std::fs::rename(&away, &share).unwrap();
                if blocked_again == Some("once it is back") {
                    assert_eq!(machine.apply().count(QUARANTINE_LOCKED), programs.len());
                }
                machine.now.set(START + 2 * HOUR);
                let report = machine.upkeep();
                if blocked_again.is_some() {
                    assert!(report.files.is_empty(), "{case} {report:?}");
                    for program in &programs {
                        assert_eq!(start(program), DENIED, "{case}");
                        let entry = entry_of(&machine, program).expect("its entry");
                        assert_eq!(entry.holders[0].confirmed_at, START + HOUR, "{case}");
                    }
                    // And it is released when that is asked for.
                    machine.revert();
                } else {
                    assert_eq!(report.files.len(), programs.len(), "{case} {report:?}");
                    for file in &report.files {
                        assert_eq!(
                            (file.state.as_str(), file.detail.as_str()),
                            (QUARANTINE_OPEN, QUARANTINE_RELEASED),
                            "{case}"
                        );
                    }
                }
                for program in &programs {
                    assert_eq!(start(program), Ok(Some(7)), "{case}");
                    assert_eq!(mark(program), None, "{case}");
                    assert_eq!(entry_of(&machine, program), None, "{case}");
                }
                NUMBERS.set(Numbers::AsTheSystemCan);
            }
        }
    }
}

/// A home is moved to another disk: the files are no more, and later there are
/// copies at their paths, with their locks. A program no place of a plan leads
/// to is released like the others, when nobody asks for it any more or when
/// everything is, also when its release came first.
#[test]
fn a_home_that_is_put_back_as_a_copy_is_released() {
    for release in ["before", "after", "of everything"] {
        for is_checked_meanwhile in [false, true] {
            let case = format!("released {release}, checked meanwhile: {is_checked_meanwhile}");
            let machine = Machine::new();
            let programs = [machine.version("1.0.0"), by_its_image(&machine)];
            machine.ask_with(AgentQuarantineAction::Apply, &[&programs[1]]);
            let share = machine.home().join(".local/share");
            let copies = programs.each_ref().map(|program| {
                let copy = machine.root.join("another-disk");
                let copy = copy.join(program.strip_prefix(&share).unwrap());
                std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
                copied(program, &copy);
                std::fs::remove_file(program).unwrap();
                copy
            });
            if is_checked_meanwhile {
                for minutes in 1..4 {
                    machine.now.set(START + minutes * 60);
                    assert_eq!(machine.apply().count(QUARANTINE_FAILED), 0, "{case}");
                }
            }
            if release == "before" {
                let report = machine.revert();
                assert_eq!(report.count(QUARANTINE_FAILED), 0, "{case}: {report:?}");
                assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{case}: {report:?}");
                machine.now.set(START + 24 * HOUR);
                machine.upkeep();
            }
            for (program, copy) in programs.iter().zip(&copies) {
                std::fs::rename(copy, program).unwrap();
                assert_eq!(start(program), DENIED, "{case}");
            }
            let report = match release {
                "before" => machine.upkeep(),
                "after" => machine.revert(),
                _ => machine.revert_all(),
            };
            for program in &programs {
                assert_eq!(start(program), Ok(Some(7)), "{case}: {report:?}");
                assert_eq!(mark(program), None, "{case}");
            }
            assert_eq!(machine.ledger().read().0.entries, [], "{case}");
        }
    }
}

/// The entry of a file that is no more is kept for a copy of it for thirty
/// days, and writes nothing at each check meanwhile.
#[test]
fn a_file_that_does_not_come_back_is_forgotten() {
    for is_released in [false, true] {
        let machine = Machine::new();
        let image = by_its_image(&machine);
        machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        std::fs::remove_file(&image).unwrap();
        machine.apply();
        let written = machine.ledger_text();
        machine.apply();
        assert_eq!(machine.ledger_text(), written);
        if is_released {
            machine.revert();
        }
        for (days, is_known) in [(1, true), (29, true), (30, false)] {
            machine.now.set(START + days * 24 * HOUR);
            if !is_released {
                machine.apply();
            }
            let report = machine.upkeep();
            assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
            let entry = entry_of(&machine, &image);
            assert_eq!(entry.is_some(), is_known, "{is_released}, {days}");
        }
    }
}

/// A release names the locked files of the agent in every home, also one it
/// was not asked for.
#[test]
fn a_release_names_what_is_away_in_another_home() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    NUMBERS.set(Numbers::Unknown);
    let share = machine.home().join(".local/share");
    std::fs::rename(&share, machine.root.join("away")).unwrap();
    let mut request = machine.request(AgentQuarantineAction::Revert);
    let another = machine.root.join("homes/bob");
    std::fs::create_dir_all(&another).unwrap();
    request.home = another.to_string_lossy().into_owned();
    let report = machine.with(|context| run(&request, context));
    assert_eq!(
        only(&report, &program),
        is(QUARANTINE_FAILED, QUARANTINE_AWAY)
    );
    let entry = entry_of(&machine, &program).expect("its entry is kept");
    assert_eq!(entry.holders[0].confirmed_at, 0, "to be released");
    NUMBERS.set(Numbers::AsTheSystemCan);
}

/// A release of everything keeps the ledger while it holds a file it could
/// not reach, and names that file. When the product is then removed all the
/// same, the file says itself what was changed, and the ledger what is left to
/// do: the next installation does it, at its first upkeep or when asked.
#[test]
fn a_release_of_everything_keeps_what_it_could_not_reach() {
    for numbers in [Numbers::Unknown, Numbers::NotAllowed] {
        for by_the_upkeep in [false, true] {
            what_a_release_of_everything_leaves(numbers, by_the_upkeep);
        }
    }
}

fn what_a_release_of_everything_leaves(numbers: Numbers, by_the_upkeep: bool) {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let image = by_its_image(&machine);
    let other = machine.home().join("bin/qother.d/qother");
    script(&other, 0o755);
    machine.add_plan(
        "qother",
        vec![entry(&["~/bin/qother.d/qother"], &[], &["/qother.d/"])],
    );
    machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
    let mut request = machine.request(AgentQuarantineAction::Apply);
    request.agents = list(&["qother"]);
    machine.with(|context| run(&request, context));
    NUMBERS.set(numbers);
    let share = machine.home().join(".local/share");
    let away = machine.root.join("away");
    std::fs::rename(&share, &away).unwrap();
    let report = machine.revert_all();
    let mut left: Vec<&str> = report
        .files
        .iter()
        .filter(|file| file.state == state_of(numbers) && file.detail == QUARANTINE_AWAY)
        .map(|file| file.path.as_str())
        .collect();
    left.sort_unstable();
    assert_eq!(
        left,
        [&*program.to_string_lossy(), &*image.to_string_lossy()]
    );
    assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
    assert_eq!(start(&other), Ok(Some(7)));
    for program in [&program, &image] {
        let entry = entry_of(&machine, program).expect("its entry is kept");
        assert_eq!(
            (entry.holders[0].confirmed_at, entry.away_since),
            (0, Some(START))
        );
        let now = away.join(program.strip_prefix(&share).unwrap());
        assert_eq!(mode(&now) & 0o777, 0o644);
        let mark = mark(&now).expect("its mark stays");
        assert_eq!(mark.agents, ["qtool"]);
        assert_eq!(mark.change, Change::ModeBits(0o111));
    }
    assert_eq!(machine.ledger().read().0.entries.len(), 2);
    // The folder is back.
    std::fs::rename(&away, &share).unwrap();
    let report = if by_the_upkeep {
        machine.upkeep()
    } else {
        machine.revert_all()
    };
    assert_eq!(report.count(QUARANTINE_OPEN), 2, "{report:?}");
    assert_eq!((start(&program), start(&image)), (Ok(Some(7)), Ok(Some(7))));
    assert_eq!((mark(&program), mark(&image)), (None, None));
    assert_eq!(machine.ledger().read().0.entries, []);
    assert_eq!(machine.ledger().file().exists(), by_the_upkeep);
    NUMBERS.set(Numbers::AsTheSystemCan);
}

/// Another folder is in the place of the agent's, with a file of the same
/// name: the entry stays until the locked file is reached.
#[test]
fn a_folder_put_over_the_agents_does_not_lose_the_lock() {
    for numbers in [Numbers::NotAllowed, Numbers::Unknown] {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let image = by_its_image(&machine);
        machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        NUMBERS.set(numbers);
        let share = machine.home().join(".local/share");
        let under = machine.root.join("under");
        std::fs::rename(&share, &under).unwrap();
        script(&image, 0o755);
        machine.install("1.0.0");
        let report = machine.ask_with(AgentQuarantineAction::Revert, &[&image]);
        let away: Vec<_> = report
            .files
            .iter()
            .filter(|file| file.detail == QUARANTINE_AWAY)
            .collect();
        assert_eq!(away.len(), 2, "{report:?}");
        assert!(away.iter().all(|file| file.state == state_of(numbers)));
        std::fs::remove_dir_all(&share).unwrap();
        std::fs::rename(&under, &share).unwrap();
        assert_eq!(machine.upkeep().count(QUARANTINE_OPEN), 2);
        assert_eq!((start(&program), start(&image)), (Ok(Some(7)), Ok(Some(7))));
        NUMBERS.set(Numbers::AsTheSystemCan);
    }
}

/// Where the system finds a file by its number, a locked file is released
/// wherever it is on its file system, whatever is at its path by now.
#[test]
fn a_locked_file_is_released_where_it_is_now() {
    let machine = Machine::new();
    if !finds_by_number(&machine.version("1.0.0")) {
        return;
    }
    let image = by_its_image(&machine);
    for put_another in [false, true] {
        machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        assert_eq!(start(&image), DENIED);
        let share = machine.home().join(".local/share");
        let moved = machine.root.join("moved");
        std::fs::rename(&share, &moved).unwrap();
        if put_another {
            script(&image, 0o600);
            script(&machine.version("1.0.0"), 0o755);
        }
        let report = machine.revert();
        // What took the place was never locked: it gets no row.
        assert_eq!(report.files.len(), 2, "{report:?}");
        let released: Vec<_> = report
            .files
            .iter()
            .filter(|file| file.says(QUARANTINE_RELEASED))
            .map(|file| PathBuf::from(&file.path))
            .collect();
        assert_eq!(released.len(), 2, "{report:?}");
        for path in &released {
            assert!(path.starts_with(&moved), "{path:?}");
            assert_eq!(start(path), Ok(Some(7)));
        }
        assert_eq!(entry_of(&machine, &image), None);
        if put_another {
            assert_eq!(mode(&image), 0o600);
            std::fs::remove_dir_all(&share).unwrap();
        }
        std::fs::rename(&moved, &share).unwrap();
    }
}

/// A file that was deleted is forgotten, and a release says that it is gone,
/// also while a program still holds it open: nobody can start it any more.
#[test]
fn a_file_that_is_no_more_is_forgotten() {
    for numbers in [Numbers::AsTheSystemCan, Numbers::NotAllowed] {
        for is_held in [false, true] {
            NUMBERS.set(numbers);
            let machine = Machine::new();
            let program = machine.version("1.0.0");
            machine.apply();
            let _held = is_held.then(|| std::fs::File::open(&program).unwrap());
            std::fs::remove_file(&program).unwrap();
            assert_eq!(
                only(&machine.revert(), &program),
                is(QUARANTINE_MISSING, QUARANTINE_GONE)
            );
            assert_eq!(entry_of(&machine, &program), None);
            assert!(machine.revert().files.is_empty());
        }
    }
    NUMBERS.set(Numbers::AsTheSystemCan);
}

/// Linux lets an ordinary account find no file by its number, and that is told
/// apart from a file system that cannot.
#[cfg(target_os = "linux")]
#[test]
fn an_ordinary_account_is_not_allowed_to_ask_for_a_number() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let known = program::open(&program).unwrap().known();
    if known.handle.is_none() || crate::secret_store::effective_uid() == 0 {
        eprintln!("skipped: the system account, or a file system without handles");
        return;
    }
    assert!(matches!(
        program::by_number(&program, &known),
        program::ByNumber::NotAllowed
    ));
}

/// Only the file system a file was on says that it is gone: another one, in
/// the place of a volume that is away, does not know it.
#[test]
fn another_file_system_does_not_say_that_a_file_is_gone() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    if !finds_by_number(&program) {
        return;
    }
    let known = program::open(&program).unwrap().known();
    let Some(volume) = known.volume.clone() else {
        eprintln!("skipped: a file with another device than its folder");
        return;
    };
    std::fs::remove_file(&program).unwrap();
    let is_gone = |device: u64, volume: Volume| {
        let known = program::Known {
            device,
            volume: Some(volume),
            ..known.clone()
        };
        match program::by_number(&program, &known) {
            program::ByNumber::Gone => true,
            program::ByNumber::Unknown => false,
            _ => panic!("it was found"),
        }
    };
    assert!(is_gone(known.device, volume.clone()));
    // Another file system has another topmost folder, whatever its number.
    let another = Volume {
        number: volume.number + 1,
        ..volume.clone()
    };
    assert!(!is_gone(known.device, another));
    if let Some(born) = volume.born {
        let another = Volume {
            born: Some(born + 1),
            ..volume.clone()
        };
        assert!(!is_gone(known.device, another));
        // The machine started again: a device can have another number then.
        assert!(is_gone(known.device + 1, volume.clone()));
    }
    // Where no birth is known the number of the device has to be the same.
    let unknown = Volume {
        born: None,
        ..volume
    };
    assert!(is_gone(known.device, unknown.clone()));
    assert!(!is_gone(known.device + 1, unknown));
}

/// A file system gives the number of a file that is gone to the next one: a
/// new file at the path, made at another moment and without the mark, is not
/// the locked one, and gets no execute bits.
#[test]
fn a_new_file_with_the_old_number_gets_nothing() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    let born = program::open(&program).unwrap().born();
    if born.is_none() {
        eprintln!("skipped: this file system does not say when a file was made");
        return;
    }
    let locked = entry_of(&machine, &program).unwrap();
    assert_eq!(locked.born, born);
    std::fs::remove_file(&program).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    script(&program, 0o600);
    // As if the file system had given it the number of the locked one.
    let new = program::open(&program).unwrap().known();
    machine
        .ledger()
        .change(|ledger| {
            for entry in &mut ledger.entries {
                entry.file_id = new.file_id;
                entry.device = new.device;
                entry.handle.clone_from(&new.handle);
            }
        })
        .unwrap()
        .written
        .unwrap();
    assert_eq!(
        only(&machine.verify(), &program),
        is(
            QUARANTINE_OPEN,
            "it is not runnable, and EDAMAME did not lock it"
        )
    );
    machine.revert();
    assert_eq!(mode(&program), 0o600);
    assert_eq!(machine.ledger().read().0.entries, []);
}

/// The mark alone says that it is the file: on some systems a user changes the
/// time a file was made.
#[test]
fn a_locked_file_with_another_birth_time_is_released() {
    let machine = Machine::new();
    let image = by_its_image(&machine);
    machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
    assert_eq!(start(&image), DENIED);
    let changed = machine.ledger().change(|ledger| {
        for entry in &mut ledger.entries {
            entry.born = Some(1);
        }
    });
    changed.unwrap().written.unwrap();
    machine.revert();
    assert_eq!((start(&image), mark(&image)), (Ok(Some(7)), None));
}

/// The same with a number the file system really gave again.
#[test]
fn a_new_file_that_was_given_the_old_number_gets_nothing() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    // Another process can be given the number first.
    let was_given_again = (0..50).any(|_| {
        script(&program, 0o755);
        machine.apply();
        let locked = entry_of(&machine, &program).unwrap();
        std::fs::remove_file(&program).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        script(&program, 0o600);
        let new = program::open(&program).unwrap();
        new.identity() == (locked.device, locked.file_id) && new.born().is_some()
    });
    if !was_given_again {
        eprintln!("skipped: this file system did not give the number again");
        return;
    }
    assert_eq!(
        only(&machine.verify(), &program),
        is(
            QUARANTINE_OPEN,
            "it is not runnable, and EDAMAME did not lock it"
        )
    );
    machine.revert();
    assert_eq!(mode(&program), 0o600);
    assert_eq!(machine.ledger().read().0.entries, []);
}

/// The upkeep leaves a confirmed lock alone, whatever name of the file a
/// place of the plan leads to.
#[test]
fn the_upkeep_leaves_the_other_names_of_a_locked_file() {
    let (machine, one, two) = with_two_names();
    machine.apply();
    let report = machine.upkeep();
    assert!(report.files.is_empty(), "{report:?}");
    assert_eq!((start(&one), start(&two)), (DENIED, DENIED));
    assert!(entry_of(&machine, &one).is_some());
    assert_eq!(only(&machine.apply(), &one).0, QUARANTINE_LOCKED);
}

/// An order made ready, to be carried out later: what an order that waits
/// for a file system is.
fn ready(machine: &Machine, action: AgentQuarantineAction) -> Order {
    let request = match action {
        AgentQuarantineAction::RevertAll => everything(),
        _ => machine.request(action),
    };
    let order = machine.with(|context| prepare(&request, context, &|| Ok((context.homes)())));
    order.unwrap_or_else(|report| panic!("no order: {report:?}"))
}

fn carried_out(machine: &Machine, order: &Order) -> AgentQuarantineReport {
    machine.with(|context| order.run_all(context))
}

/// The later order holds, whichever is slower.
#[test]
fn a_lock_does_not_outlive_a_later_release_nor_the_reverse() {
    use AgentQuarantineAction::{Apply, Revert, RevertAll};
    let untouched = |machine: &Machine| {
        let program = machine.version("1.0.0");
        assert_eq!(start(&program), Ok(Some(7)));
        assert_eq!(mark(&program), None);
        assert_eq!(machine.ledger().read().0.entries, []);
    };
    for (release, locked_before) in [
        (Revert, false),
        (Revert, true),
        (RevertAll, false),
        (RevertAll, true),
    ] {
        // Asked for first, the lock comes after the release was made.
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        if locked_before {
            machine.apply();
        }
        let lock = ready(&machine, Apply);
        match release {
            Revert => machine.revert(),
            _ => machine.revert_all(),
        };
        assert_eq!(
            only(&carried_out(&machine, &lock), &program),
            is(QUARANTINE_FAILED, RELEASED_MEANWHILE)
        );
        untouched(&machine);

        // The release was asked for later, and is made after the lock.
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        let release = ready(&machine, release);
        assert_eq!(only(&machine.apply(), &program), is(QUARANTINE_LOCKED, ""));
        assert_eq!(
            only(&carried_out(&machine, &release), &program),
            is(QUARANTINE_LOCKED, "it was locked again by a later order")
        );
        assert_eq!(start(&program), DENIED);
        machine.revert();
        untouched(&machine);
    }
    // A release of everything finds the mark of a lock that came later.
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    machine.revert();
    let release = ready(&machine, RevertAll);
    machine.apply();
    let report = carried_out(&machine, &release);
    assert!(report.files.is_empty(), "{report:?}");
    assert_eq!(start(&program), DENIED);
    // The upkeep picked an entry, which is confirmed before it gets there.
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    machine.now.set(START + 73 * HOUR);
    let upkeep = machine
        .with(|context| prepare_upkeep(context, &|| Ok((context.homes)())))
        .ok()
        .flatten()
        .expect("an order");
    machine.apply();
    let report = carried_out(&machine, &upkeep);
    assert!(report.files.is_empty(), "{report:?}");
    assert_eq!(start(&program), DENIED);
}

/// Also when the clock was set back since, so that the ledger made after the
/// release counts from an earlier time than the one before.
#[test]
fn a_lock_does_not_outlive_a_release_of_everything_when_the_clock_was_set_back() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    machine.apply();
    let an_hour_ahead = |ledger: &mut Ledger| ledger.releases.last += 3_600_000_000;
    let changed = machine.ledger().change(an_hour_ahead);
    assert!(changed.is_ok_and(|changed| changed.written.is_ok()));
    let lock = ready(&machine, AgentQuarantineAction::Apply);
    machine.revert_all();
    assert!(!machine.ledger().file().exists(), "the ledger was kept");
    assert_eq!(
        only(&carried_out(&machine, &lock), &program),
        is(QUARANTINE_FAILED, RELEASED_MEANWHILE)
    );
    assert_eq!((start(&program), mark(&program)), (Ok(Some(7)), None));
}

/// A release that is carried out between the ledger's entry and the change of
/// the file holds.
#[test]
fn a_release_in_the_middle_of_a_lock_holds() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let seen = Cell::new(0);
    let released = RefCell::new(None);
    let release = |path: &Path| {
        assert_eq!(path, program);
        assert_eq!(start(&program), Ok(Some(7)), "changed before");
        let entries = || machine.ledger().read().0.entries;
        seen.set(entries().len());
        let (setting, request) = (
            machine.setting(),
            machine.request(AgentQuarantineAction::Revert),
        );
        // It waits for the step on the file, once the ledger has it.
        released.replace(Some(std::thread::spawn(move || {
            setting.with(&AtomicBool::new(false), &|_| {}, |context| {
                run(&request, context)
            })
        })));
        while entries()[0].holders[0].confirmed_at != 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let request = machine.request(AgentQuarantineAction::Apply);
    let report = machine.with(|context| {
        let context = Context {
            before_change: &release,
            ..context.clone()
        };
        run(&request, &context)
    });
    assert_eq!(seen.get(), 1, "the ledger comes first");
    let released = released.take().unwrap().join().unwrap();
    assert_eq!(
        only(&released, &program),
        is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
    );
    assert_eq!(
        only(&report, &program),
        is(QUARANTINE_FAILED, RELEASED_MEANWHILE)
    );
    assert_eq!((start(&program), mark(&program)), (Ok(Some(7)), None));
    assert_eq!(machine.ledger().read().0.entries, []);
}
