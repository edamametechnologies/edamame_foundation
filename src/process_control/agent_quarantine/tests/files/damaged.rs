//! A ledger that was damaged: what can be read of it goes on, and what it
//! named is told until somebody knows that it is free.

use super::random::copied;
use super::*;
use crate::process_control::agent_quarantine::engine::{prepare_upkeep, DAMAGED_LEDGER};

/// Two programs that are locked, the second by the image of its process: no
/// place of a plan leads to it.
fn locked() -> (Machine, PathBuf, PathBuf) {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let image = machine
        .home()
        .join(".local/share/qtool/versions/1.0.0-native/vendor/qtool-native");
    script(&image, 0o711);
    let report = machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
    assert_eq!(report.count(QUARANTINE_LOCKED), 2, "{report:?}");
    (machine, program, image)
}

fn copy_of(machine: &Machine, name: &str) -> PathBuf {
    machine.ledger().file().with_file_name(name)
}

/// The rows of a report without those of the file at `path`.
fn others(report: &AgentQuarantineReport, path: &Path) -> Vec<(String, String)> {
    let path = path.to_string_lossy();
    let others = report.files.iter().filter(|file| file.path != path);
    others
        .map(|file| (file.path.clone(), file.state.clone()))
        .collect()
}

/// Nothing can be read of it: the marks at the places of the plans are
/// released, and the copy of the ledger is told as failed as long as it is
/// there.
#[test]
fn a_release_of_everything_says_what_a_damaged_ledger_may_still_name() {
    for damage in ["{ not json", "{\"version\": 9}", ""] {
        let (machine, program, image) = locked();
        machine.ledger().lose(Some(damage));
        let copy = copy_of(&machine, "ledger.json.unreadable");
        for round in 0..3 {
            let report = machine.revert_all();
            assert_eq!(mode(&program), 0o755, "{damage:?} {round}");
            assert_eq!(mode(&image), 0o600, "nothing names it: {report:?}");
            let told = report
                .files
                .iter()
                .find(|file| file.path == copy.to_string_lossy())
                .unwrap_or_else(|| panic!("{damage:?} {round}: {report:?}"));
            assert_eq!(
                (told.state.as_str(), told.detail.as_str()),
                (QUARANTINE_FAILED, DAMAGED_LEDGER)
            );
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), damage, "kept");
        }
        // A release of one agent has no row for it, and says so.
        let report = machine.revert();
        assert!(report.detail.contains(DAMAGED_LEDGER), "{report:?}");
        assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
        std::fs::remove_file(&copy).unwrap();
        let report = machine.revert_all();
        assert!(report.files.is_empty(), "{report:?}");
    }
}

/// One entry can be read and another cannot: the first is used like any
/// other, by every order.
#[test]
fn what_can_be_read_of_a_damaged_ledger_is_used() {
    type Order = fn(&Machine) -> AgentQuarantineReport;
    let orders: [Order; 3] = [Machine::revert, Machine::revert_all, |machine| {
        machine.now.set(START + 100 * HOUR);
        machine.upkeep()
    }];
    for order in orders {
        // Cut off at the end, one field of an entry no number, another
        // version of the ledger.
        let cut = |text: &str| text[..text.rfind("\"file_id\"").unwrap()].to_string();
        let wrong = |text: &str| {
            let at = text.rfind("\"file_id\": ").unwrap() + "\"file_id\": ".len();
            format!("{}\"{}", &text[..at], text[at..].replacen(',', "\",", 1))
        };
        let another = |text: &str| text.replacen("\"version\": 1", "\"version\": 9", 1);
        type Damage<'a> = &'a dyn Fn(&str) -> String;
        let damages: [(&str, Damage); 4] = [
            ("cut", &cut),
            ("cut, and the first file gone", &cut),
            ("a wrong entry", &wrong),
            ("another version", &another),
        ];
        for (what, damage) in damages {
            let (machine, program, image) = locked();
            // The image is first in the ledger: it is the one that is read.
            machine
                .ledger()
                .change(|ledger| ledger.entries.reverse())
                .unwrap()
                .written
                .unwrap();
            let text = machine.ledger_text();
            assert!(text.find("qtool-native").unwrap() < text.rfind("\"file_id\"").unwrap());
            machine.ledger().lose(Some(&damage(&text)));
            if what.ends_with("gone") {
                std::fs::remove_file(machine.ledger().file()).unwrap();
            }
            let report = order(&machine);
            assert_eq!(mode(&image), 0o711, "{what}: {report:?}");
            let released = report
                .files
                .iter()
                .find(|file| file.path == image.to_string_lossy())
                .unwrap();
            assert_eq!(released.detail, QUARANTINE_RELEASED, "{what}");
            // The other one by its mark, at a place of the plan. The upkeep
            // gives its holder the time to ask for it again.
            if machine.now.get() != START && what != "another version" {
                assert_eq!(mode(&program), 0o644, "{what}: {report:?}");
                machine.now.set(machine.now.get() + 72 * HOUR);
                machine.upkeep();
            }
            assert_eq!(mode(&program), 0o755, "{what}: {report:?}");
        }
    }
}

/// Where every entry of a ledger of an earlier version could be read, nothing
/// of the damaged one is missing: no row is left once they are released, and
/// the copy goes. One with a sum may have an entry that is not what was
/// written: its copy is told until somebody removes it.
#[test]
fn a_damaged_ledger_all_of_which_was_read_leaves_nothing() {
    for has_a_sum in [false, true] {
        let (machine, program, image) = locked();
        let mut text = machine.ledger_text();
        if !has_a_sum {
            text = without_its_sum(&text);
        }
        machine
            .ledger()
            .lose(Some(&text.replacen("\"homes\": [", "\"homes\": [7, ", 1)));
        // A lock first: it goes on with what was read.
        let report = machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        assert_eq!(report.count(QUARANTINE_LOCKED), 2, "{report:?}");
        assert!(report.detail.contains("was put aside"), "{report:?}");
        let copy = copy_of(&machine, "ledger.json.unreadable");
        assert!(copy.exists());
        let report = machine.revert_all();
        let left = usize::from(has_a_sum);
        assert_eq!(report.count(QUARANTINE_FAILED), left, "{report:?}");
        assert_eq!(report.count(QUARANTINE_OPEN), 2, "{report:?}");
        assert_eq!((mode(&program), mode(&image)), (0o755, 0o711));
        assert_eq!(copy.exists(), has_a_sum);
        assert!(!machine.ledger().files().iter().any(|file| file.exists()));
    }
}

/// The text an earlier version writes.
fn without_its_sum(text: &str) -> String {
    let (text, _) = text.split_once(",\n  \"sum\": ").expect("its sum");
    format!("{text}\n}}")
}

/// A second ledger that is damaged takes the place of no copy, and the same
/// one is kept once.
#[test]
fn each_damaged_ledger_has_a_copy_of_its_own() {
    let machine = Machine::new();
    machine.apply();
    let damages = ["{ one", "{ two", "{ one"];
    for damage in damages {
        machine.ledger().lose(Some(damage));
        machine.apply();
    }
    let read = |name: &str| std::fs::read_to_string(copy_of(&machine, name));
    assert_eq!(read("ledger.json.unreadable").unwrap(), "{ one");
    assert_eq!(read("ledger.json.unreadable.1").unwrap(), "{ two");
    assert!(read("ledger.json.unreadable.2").is_err());
    let report = machine.revert_all();
    assert_eq!(report.count(QUARANTINE_FAILED), 2, "{report:?}");
    let program = machine.version("1.0.0");
    assert_eq!(others(&report, &program).len(), 2, "{report:?}");
    assert_eq!(mode(&program), 0o755);
}

/// The upkeep of a machine with these homes; an error: they could not be
/// listed. Whether it asked for them.
fn upkeep_of(machine: &Machine, homes: Result<Vec<PathBuf>, String>) -> bool {
    let was_asked = Cell::new(false);
    machine.with(|context| {
        let list = || {
            was_asked.set(true);
            homes.clone()
        };
        let order = prepare_upkeep(context, &list).ok().flatten();
        order.expect("an order").run_all(context)
    });
    was_asked.get()
}

/// The entry of one user is lost with the end of the ledger, and with it the
/// only word of that home. The upkeep looks in the home of every user until
/// nothing kept it from looking anywhere, and not again.
#[test]
fn after_a_loss_the_upkeep_looks_in_every_home() {
    for asks_again in [false, true] {
        let machine = Machine::new();
        let anns = machine.version("1.0.0");
        let bobs_home = machine.root.join("homes/bob");
        let bobs = bobs_home.join(".local/share/qtool/versions/1.0.0");
        script(&bobs, 0o755);
        let command = bobs_home.join(".local/bin/qtool");
        std::fs::create_dir_all(command.parent().unwrap()).unwrap();
        symlink(&bobs, &command).unwrap();
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.home = bobs_home.to_string_lossy().into_owned();
        machine.with(|context| run(&request, context));
        machine.apply();
        assert_eq!((mode(&anns), mode(&bobs)), (0o644, 0o644));
        let text = machine.ledger_text();
        let left = &text[..text.rfind("\"key\"").unwrap()];
        machine.ledger().lose(Some(left));
        let loss = || machine.ledger().read().0.loss;
        let at = |hours: u64| machine.now.set(START + hours * HOUR);
        let homes = vec![machine.home(), bobs_home.clone()];
        // It finds the loss, and gives the holders their time.
        at(1);
        assert!(!upkeep_of(&machine, Ok(homes.clone())));
        assert_eq!(loss().unwrap().found_at, Some(START + HOUR));
        assert!(!machine
            .ledger()
            .read()
            .0
            .homes
            .contains(&homes[0].display().to_string()));
        if asks_again {
            at(72);
            machine.apply();
        }
        at(72);
        assert!(!upkeep_of(&machine, Ok(homes.clone())));
        // Who asks for an agent asks for all it has in the ledger.
        let of_the_ledger = if asks_again { 0o644 } else { 0o755 };
        assert_eq!((mode(&anns), mode(&bobs)), (0o644, of_the_ledger));
        // The homes cannot be listed, or one of them is not there.
        at(73);
        assert!(upkeep_of(&machine, Err("not now".to_string())));
        assert!(loss().is_some());
        let away = machine.root.join("away");
        std::fs::rename(machine.home(), &away).unwrap();
        assert!(upkeep_of(&machine, Ok(homes.clone())));
        assert!(loss().is_some());
        // Nothing is mounted there.
        std::fs::create_dir(machine.home()).unwrap();
        assert!(upkeep_of(&machine, Ok(homes.clone())));
        assert!(loss().is_some());
        std::fs::remove_dir(machine.home()).unwrap();
        std::fs::rename(&away, machine.home()).unwrap();
        assert!(upkeep_of(&machine, Ok(homes.clone())));
        assert_eq!(mode(&anns), if asks_again { 0o644 } else { 0o755 });
        assert_eq!(loss(), None);
        assert!(!upkeep_of(&machine, Ok(homes.clone())), "once is enough");
    }
}

/// A ledger that is lost while the upkeep is at work, and written again by an
/// order of another agent: the upkeep began with a whole one, and what it
/// finds in no entry now was not given its time. The next one gives it, and
/// releases what nobody asked for since.
#[test]
fn a_ledger_lost_and_written_again_during_an_upkeep_opens_nothing() {
    for damage in [None, Some("{ not json")] {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        let upkeep = machine.with(|context| {
            let order = prepare_upkeep(context, &|| Ok((context.homes)()));
            order.ok().flatten().expect("an order")
        });
        machine.ledger().lose(damage);
        let mut another = machine.request(AgentQuarantineAction::Revert);
        another.agents = list(&["other"]);
        machine.with(|context| run(&another, context));
        assert!(machine.ledger().read().0.loss.is_some(), "{damage:?}");
        let report = machine.with(|context| upkeep.run_all(context));
        assert_eq!(mode(&program), 0o644, "{damage:?}: {report:?}");
        for (hours, expected) in [(1, 0o644), (72, 0o644), (73, 0o755)] {
            machine.now.set(START + hours * HOUR);
            let report = machine.upkeep();
            assert_eq!(mode(&program), expected, "{damage:?}, {hours}: {report:?}");
        }
    }
}

/// A ledger that is lost again while the upkeep waits: those who asked again
/// since the first loss have their time, and all of it ends. A loss after
/// that has a time of its own.
#[test]
fn losses_without_end_keep_no_lock_for_good() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let homes = vec![machine.home()];
    machine.apply();
    let upkeep_at = |hours: u64| {
        machine.now.set(START + hours * HOUR);
        if hours.is_multiple_of(60) {
            machine.ledger().lose(None);
        }
        upkeep_of(&machine, Ok(homes.clone()))
    };
    for hours in (0..144).step_by(20) {
        assert!(!upkeep_at(hours), "{hours}");
        assert_eq!(mode(&program), 0o644, "{hours}");
    }
    assert!(upkeep_at(145));
    assert_eq!(mode(&program), 0o755);
    assert_eq!(machine.ledger().waits_since(), None);
    machine.apply();
    for hours in [180, 200, 251] {
        assert!(!upkeep_at(hours), "{hours}");
        assert_eq!(mode(&program), 0o644, "{hours}");
    }
    assert!(upkeep_at(253));
    assert_eq!(mode(&program), 0o755);
}

/// Two records say what a locked file had: the ledger, and the mark on the
/// file. Each of them alone gives it back, to the file and to a copy a user
/// made of it. With both gone the file is told as not runnable, and nothing
/// is made up.
#[test]
fn a_file_is_given_back_what_it_had_while_one_of_two_records_is_left() {
    for (loses_the_ledger, loses_the_mark) in [(true, false), (false, true), (true, true)] {
        let about = format!("the ledger lost: {loses_the_ledger}, the mark: {loses_the_mark}");
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let places = entry(
            &["~/.local/share/qtool/versions/*"],
            &["qtool"],
            &["/share/qtool/versions/"],
        );
        machine.add_plan("qtool", vec![places]);
        machine.apply();
        if loses_the_ledger {
            machine.ledger().lose(None);
        }
        if loses_the_mark {
            attribute_removed(&program);
        }
        machine.apply();
        let copy = program.with_file_name("copy");
        copied(&program, &copy);
        let report = machine.revert_all();
        let had = if loses_the_ledger && loses_the_mark {
            0o644
        } else {
            0o755
        };
        let modes = (mode(&program), mode(&copy));
        assert_eq!(modes, (had, had), "{about}: {report:?}");
        assert_eq!((mark(&program), mark(&copy)), (None, None), "{about}");
    }
}
