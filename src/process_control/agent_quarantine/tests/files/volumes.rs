//! File systems that come and go: another one with the same numbers, one
//! that has another number after a start of the machine, and one that comes
//! back as a copy.

use super::*;
use crate::process_control::agent_quarantine::engine::NOT_RUNNABLE;
use crate::process_control::agent_quarantine::ledger::Entry;

/// A program no place of the plan leads to, only the image of its process.
fn by_its_image(home: &Path) -> PathBuf {
    let image = home.join(".local/share/qtool/versions/1.0.0-native/vendor/qtool-native");
    script(&image, 0o755);
    image
}

fn change_entries(machine: &Machine, change: impl Fn(&mut Entry)) {
    let changed = machine
        .ledger()
        .change(|ledger| ledger.entries.iter_mut().for_each(&change));
    changed.unwrap().written.unwrap();
}

fn finds_by_number(path: &Path) -> bool {
    let known = program::open(path).unwrap().known();
    let found = matches!(
        program::by_number(path, &known),
        program::ByNumber::Found(_)
    );
    if !found {
        eprintln!("skipped: no file is found by its number here");
    }
    found
}

fn apply_for(machine: &Machine, home: &Path, image: &Path) -> AgentQuarantineReport {
    let mut request = machine.request(AgentQuarantineAction::Apply);
    request.home = home.to_string_lossy().into_owned();
    request.images = vec![image.to_string_lossy().into_owned()];
    machine.with(|context| run(&request, context))
}

/// The file system of a locked program is not there, and the one that is has
/// its number for another file: that says nothing of the program. Once it is
/// back it is released.
#[test]
fn another_file_with_the_number_does_not_say_that_the_locked_one_is_gone() {
    let machine = Machine::new();
    let image = by_its_image(&machine.home());
    // Made at another time: a clock of files moves in steps.
    std::thread::sleep(Duration::from_millis(30));
    let other = machine.root.join("srv/other");
    script(&other, 0o644);
    if !finds_by_number(&other) {
        return;
    }
    machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
    let share = machine.home().join(".local/share");
    let away = machine.root.join("away");
    std::fs::rename(&share, &away).unwrap();
    // As if the program had been on another file system, with the number that
    // the other file has on this one.
    let was = machine.ledger().read().0.entries;
    let known = program::open(&other).unwrap().known();
    change_entries(&machine, |entry| {
        entry.file_id = known.file_id;
        entry.handle.clone_from(&known.handle);
        entry.device = known.device;
        if let Some(volume) = &mut entry.volume {
            volume.number += 1;
        }
    });
    for report in [machine.revert(), machine.verify(), machine.upkeep()] {
        assert_eq!(report.count(QUARANTINE_OPEN), 0, "{report:?}");
    }
    let ledger = machine.ledger().read().0;
    assert_eq!(ledger.entries.len(), was.len(), "nothing is forgotten");
    assert_eq!(mode(&other), 0o644);
    // The file system is back.
    std::fs::rename(&away, &share).unwrap();
    change_entries(&machine, |entry| {
        let then = was.iter().find(|then| then.key == entry.key).unwrap();
        entry.file_id = then.file_id;
        entry.handle.clone_from(&then.handle);
        entry.device = then.device;
        entry.volume.clone_from(&then.volume);
    });
    machine.revert();
    assert_eq!(mode(&image), 0o755);
    assert_eq!(machine.ledger().read().0.entries, []);
}

/// The machine started again, the device has another number, and an update
/// removed the version that was locked: it is told as gone, and forgotten.
#[test]
fn a_program_that_is_no_more_is_forgotten_when_its_device_has_another_number() {
    let machine = Machine::new();
    let program = machine.home().join(".qtool/packages/1.0.0/bin/qtool");
    script(&program, 0o755);
    let place = "~/.qtool/packages/*/bin/qtool";
    machine.add_plan("qtool", vec![entry(&[place], &[], &["/.qtool/packages/"])]);
    let has_a_birth = program::open(&program)
        .unwrap()
        .known()
        .volume
        .is_some_and(|volume| volume.born.is_some());
    if !finds_by_number(&program) || !has_a_birth {
        return;
    }
    machine.apply();
    change_entries(&machine, |entry| entry.device += 1);
    // It is still found, and told as it is.
    assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
    std::fs::remove_dir_all(machine.home().join(".qtool/packages/1.0.0")).unwrap();
    script(
        &machine.home().join(".qtool/packages/2.0.0/bin/qtool"),
        0o755,
    );
    let report = machine.revert_all();
    assert_eq!(
        only(&report, &program),
        is(QUARANTINE_MISSING, QUARANTINE_GONE)
    );
    assert!(machine.revert_all().files.is_empty());
}

/// Two homes that have one device number one after the other (they are put in
/// place at a login), each with a file of the same number: each keeps its own
/// entry.
#[test]
fn two_files_with_the_same_numbers_keep_an_entry_each() {
    let machine = Machine::new();
    let (ann, bob) = (machine.home(), machine.root.join("homes/bob"));
    std::fs::create_dir_all(bob.join(".local/bin")).unwrap();
    let (first, second) = (by_its_image(&ann), by_its_image(&bob));
    machine.revert();
    apply_for(&machine, &ann, &first);
    // Ann's home goes, and bob's comes with its numbers.
    let away = machine.root.join("away");
    std::fs::rename(&ann, &away).unwrap();
    let known = program::open(&second).unwrap().known();
    let was = machine.ledger().read().0.entries;
    change_entries(&machine, |entry| {
        entry.file_id = known.file_id;
        entry.device = known.device;
        entry.born = entry.born.map(|born| born + 1);
        if let Some(volume) = &mut entry.volume {
            volume.number += 1;
        }
    });
    let report = apply_for(&machine, &bob, &second);
    assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{report:?}");
    let ledger = machine.ledger().read().0;
    let paths: Vec<&str> = ledger.entries.iter().map(|e| e.path.as_str()).collect();
    let first_path = first.to_string_lossy();
    assert!(paths.contains(&&*first_path), "{paths:?}");
    assert!(paths.contains(&&*second.to_string_lossy()), "{paths:?}");
    // A release of bob's leaves ann's in the ledger, and ann's comes back.
    machine.with(|context| {
        let mut request = machine.request(AgentQuarantineAction::Revert);
        request.home = bob.to_string_lossy().into_owned();
        run(&request, context)
    });
    assert_eq!(mode(&second), 0o755);
    std::fs::rename(&away, &ann).unwrap();
    change_entries(&machine, |entry| {
        if let Some(then) = was.iter().find(|then| then.key == entry.key) {
            entry.file_id = then.file_id;
            entry.device = then.device;
            entry.born = then.born;
            entry.volume.clone_from(&then.volume);
        }
    });
    machine.revert_all();
    assert_eq!(mode(&first), 0o755);
}

/// Whether the `cp` of this machine takes the options used here and copies the
/// marks: the one of BusyBox does not.
fn copies_marks() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    let told = std::process::Command::new("cp").arg("--version").output();
    let is_it = told.is_ok_and(|told| String::from_utf8_lossy(&told.stdout).contains("GNU"));
    if !is_it {
        eprintln!("skipped: the cp of this machine copies no marks");
    }
    is_it
}

/// Puts a copy of the folder at `folder` in its place, and removes the
/// folder: a home that was put back from a copy, on another disk.
fn put_a_copy_back(folder: &Path, with_marks: bool) {
    let copy = folder.with_file_name("a copy");
    let how: &[&str] = match (with_marks, cfg!(target_os = "macos")) {
        (true, true) => &["-Rp"],
        (true, false) => &["-a"],
        (false, true) => &["-RX"],
        (false, false) => &["-r", "--preserve=mode"],
    };
    let done = std::process::Command::new("cp")
        .args(how)
        .args([folder, &copy])
        .status()
        .unwrap();
    assert!(done.success());
    std::fs::remove_dir_all(folder).unwrap();
    std::fs::rename(&copy, folder).unwrap();
}

/// A home that comes back as a copy, with the marks: what is locked there is
/// released, also what only the ledger leads to.
#[test]
fn a_home_that_comes_back_as_a_copy_is_released() {
    if !copies_marks() {
        return;
    }
    for locked_again in [false, true] {
        for of_all in [false, true] {
            let case = format!("locked again {locked_again}, of all {of_all}");
            let machine = Machine::new();
            let program = machine.version("1.0.0");
            let image = by_its_image(&machine.home());
            machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
            put_a_copy_back(&machine.home().join(".local/share"), true);
            assert_eq!((mode(&program), mode(&image)), (0o644, 0o644));
            assert_eq!(mark(&image).unwrap().agents, ["qtool"], "{case}");
            if locked_again {
                let report = machine.apply();
                assert_eq!(report.count(QUARANTINE_FAILED), 0, "{case} {report:?}");
                let entries = machine.ledger().read().0.entries;
                assert_eq!(entries.len(), 2, "{case} {entries:?}");
            }
            let report = if of_all {
                machine.revert_all()
            } else {
                machine.revert()
            };
            assert_eq!(report.count(QUARANTINE_FAILED), 0, "{case} {report:?}");
            for file in [&program, &image] {
                assert_eq!(mode(file), 0o755, "{case} {report:?}");
                assert_eq!(mark(file), None, "{case}");
            }
            assert_eq!(machine.ledger().read().0.entries, [], "{case}");
        }
    }
}

/// A file in the place of a locked one that is no copy of it: a mark with
/// another number, one every account can write, or one on a file of another
/// account. Nothing is given to it on the word of the entry.
#[test]
fn a_file_that_only_looks_like_the_copy_gets_nothing() {
    let is_root = crate::secret_store::effective_uid() == 0;
    for what in ["another number", "writable by all", "of another account"] {
        if what == "of another account" && !is_root {
            eprintln!("skipped in part: not the system account");
            continue;
        }
        let machine = Machine::new();
        let image = by_its_image(&machine.home());
        machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        let key = mark(&image).unwrap().entry;
        std::fs::remove_file(&image).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        script(&image, 0o600);
        let key = if what == "another number" {
            key + 1
        } else {
            key
        };
        let me = crate::secret_store::effective_uid();
        attribute_written(
            &image,
            &format!("v1 removed=0111 by={me} entry={key} agent=qtool"),
        );
        match what {
            "writable by all" => set_mode(&image, 0o666),
            "of another account" => {
                std::os::unix::fs::chown(&image, Some(4_321), None).unwrap();
            }
            _ => {}
        }
        let was = mode(&image);
        let report = machine.revert_all();
        // One with another number is a mark without an entry, on a file that
        // is locked like any other: it is believed as such.
        let expected = if what == "another number" {
            was | 0o111
        } else {
            was
        };
        assert_eq!(mode(&image), expected, "{what}: {report:?}");
    }
}

/// The same without the marks: nothing says that the lock is ours, and no
/// report says "released" of a program that does not run.
#[test]
fn a_copy_without_the_marks_is_never_told_as_released() {
    if !copies_marks() {
        return;
    }
    for locked_again in [false, true] {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let image = by_its_image(&machine.home());
        machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        put_a_copy_back(&machine.home().join(".local/share"), false);
        assert_eq!((mark(&program), mark(&image)), (None, None));
        if locked_again {
            machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
        }
        for report in [
            machine.ask_with(AgentQuarantineAction::Revert, &[&image]),
            machine.revert_all(),
        ] {
            assert!(
                !report.files.iter().any(|f| f.says(QUARANTINE_RELEASED)),
                "{report:?}"
            );
        }
        assert_eq!((mode(&program), mode(&image)), (0o644, 0o644));
        let report = machine.verify();
        assert!(!report.files.is_empty());
        for file in &report.files {
            let told = (file.state.as_str(), file.detail.as_str());
            assert_eq!(told, (QUARANTINE_OPEN, NOT_RUNNABLE), "{report:?}");
        }
        // Its owner makes it runnable, and it is locked and released as any.
        set_mode(&program, 0o755);
        machine.apply();
        assert_eq!(mode(&program), 0o644);
        machine.revert();
        assert_eq!(mode(&program), 0o755);
    }
}

/// A file system on a folder of the test, taken off when the test ends,
/// however it ends.
#[cfg(target_os = "linux")]
struct Mounted(PathBuf);

#[cfg(target_os = "linux")]
impl Mounted {
    fn on(folder: &Path, what: &[&str]) -> Option<Self> {
        std::fs::create_dir_all(folder).unwrap();
        let done = std::process::Command::new("mount")
            .args(what)
            .arg(folder)
            .stderr(std::process::Stdio::null())
            .status();
        if !done.is_ok_and(|status| status.success()) {
            eprintln!("skipped: this account cannot mount a file system");
            return None;
        }
        Some(Self(folder.to_path_buf()))
    }
}

#[cfg(target_os = "linux")]
impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount").arg(&self.0).status();
    }
}

#[cfg(target_os = "linux")]
const IN_MEMORY: [&str; 3] = ["-t", "tmpfs", "none"];

/// A file system in layers, where a program that comes with the lower one is
/// copied when it is changed: the entry is the copy's, which is found and
/// released also after it got another name.
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_is_copied_by_its_lock_is_followed() {
    let machine = Machine::new();
    let layers = machine.root.join("layers");
    let Some(_memory) = Mounted::on(&layers, &IN_MEMORY) else {
        return;
    };
    let share = machine.home().join(".local/share");
    let [lower, upper, work] = ["lower", "upper", "work"].map(|name| layers.join(name));
    for folder in [&upper, &work] {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::rename(&share, machine.root.join("unused")).unwrap();
    script(&lower.join("qtool/versions/1.0.0"), 0o754);
    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    );
    let Some(_mounted) = Mounted::on(&share, &["-t", "overlay", "none", "-o", &options]) else {
        return;
    };
    let program = machine.version("1.0.0");
    std::thread::sleep(Duration::from_millis(30));
    let report = machine.apply();
    assert_eq!(
        only(&report, &program),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
    );
    assert!(upper.join("qtool/versions/1.0.0").exists(), "it was copied");
    let entries = machine.ledger().read().0.entries;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let now = program::open(&program).unwrap();
    assert!(entries[0].is_the_file(&now), "{entries:?}");
    assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
    let renamed = program.with_file_name("renamed");
    std::fs::rename(&program, &renamed).unwrap();
    assert_eq!(
        only(&machine.revert(), &renamed),
        is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
    );
    assert_eq!(mode(&renamed), 0o754);
    assert_eq!(machine.ledger().read().0.entries, []);
}

/// Two file systems that really have one number, one after the other.
#[cfg(target_os = "linux")]
#[test]
fn two_mounted_homes_with_one_number_keep_an_entry_each() {
    let machine = Machine::new();
    let (ann, bob) = (machine.home(), machine.root.join("homes/bob"));
    std::fs::remove_dir_all(&ann).unwrap();
    let Some(mounted) = Mounted::on(&ann, &IN_MEMORY) else {
        return;
    };
    let numbers = |path: &Path| {
        let found = std::fs::metadata(path).unwrap();
        (found.dev(), found.ino())
    };
    let first = by_its_image(&ann);
    std::fs::create_dir_all(ann.join(".local/bin")).unwrap();
    apply_for(&machine, &ann, &first);
    let of_first = numbers(&first);
    drop(mounted);
    let mounted = Mounted::on(&bob, &IN_MEMORY).unwrap();
    let second = by_its_image(&bob);
    std::fs::create_dir_all(bob.join(".local/bin")).unwrap();
    apply_for(&machine, &bob, &second);
    if of_first != numbers(&second) {
        eprintln!(
            "the numbers differ here: {of_first:?}, {:?}",
            numbers(&second)
        );
    }
    let text = machine.ledger_text();
    assert!(text.contains("homes/ann/.local/share"), "{text}");
    assert!(text.contains("homes/bob/.local/share"), "{text}");
    machine.revert_all();
    assert_eq!(mode(&second), 0o755);
    assert!(machine.ledger_text().contains("homes/ann/.local/share"));
    drop(mounted);
}

/// A folder with the number of the one of a locked file is that one on the
/// file's own file system only.
#[test]
fn a_folder_is_the_same_on_its_own_file_system_only() {
    let machine = Machine::new();
    machine.apply();
    let entry = machine.ledger().read().0.entries.remove(0);
    let folder = Path::new(&entry.path).parent().unwrap();
    let is_it = |known| program::folder_is_the_same(folder, entry.folder, &known);
    assert_eq!(is_it(entry.known()), Some(true));
    let mut elsewhere = entry.known();
    elsewhere.volume.as_mut().unwrap().number += 1;
    assert_eq!(is_it(elsewhere), Some(false));
}
