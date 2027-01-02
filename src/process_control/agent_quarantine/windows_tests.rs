//! Tests of the lock on Windows: real programs, started before, during and
//! after it. Each test works on files it creates in a temporary directory of
//! its own.

use super::engine::{release_unconfirmed, run, Context, NOT_IN_FORCE};
use super::ledger::LedgerPlace;
use super::*;
use crate::agent_visibility_params::{
    AgentQuarantineEntryJSON, AgentQuarantinePlanJSON, DesktopPlatform,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;

const START: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
/// Everyone, whatever the language of the system.
const EVERYONE: &str = "*S-1-1-0";

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn plan(paths: &[&str], commands: &[&str], needles: &[&str]) -> AgentQuarantinePlanJSON {
    AgentQuarantinePlanJSON {
        entries: vec![AgentQuarantineEntryJSON {
            platforms: list(&["windows"]),
            paths: list(paths),
            commands: list(commands),
            needles: list(needles),
        }],
        lock_images: true,
        validated_platforms: Vec::new(),
        to_measure: Vec::new(),
    }
}

fn system_program(name: &str) -> PathBuf {
    crate::account_session::windows_dir()
        .join("System32")
        .join(name)
}

/// Runs a tool of the system, which must succeed.
fn tool(name: &str, args: &[&str]) {
    let output = Command::new(system_program(name))
        .args(args)
        .output()
        .expect("a tool of the system starts");
    assert!(output.status.success(), "{name} {args:?}: {output:?}");
}

/// The access list of a file or a folder, as the system writes it down.
fn access_list_of(path: &Path) -> Vec<u8> {
    let folder = tempfile::tempdir().expect("a directory");
    let saved = folder.path().join("list.txt");
    tool(
        "icacls.exe",
        &[
            &path.to_string_lossy(),
            "/save",
            &saved.to_string_lossy(),
            "/q",
        ],
    );
    std::fs::read(saved).expect("the saved list")
}

/// Starts the program: its exit code, or why it did not start.
fn start(path: &Path) -> Result<Option<i32>, ErrorKind> {
    Command::new(path)
        .args(["/d", "/c", "exit 7"])
        .status()
        .map(|status| status.code())
        .map_err(|error| error.kind())
}

const RUNS: Result<Option<i32>, ErrorKind> = Ok(Some(7));
const DENIED: Result<Option<i32>, ErrorKind> = Err(ErrorKind::PermissionDenied);

/// A home with an agent `qtool` whose program is `~/.local/bin/qtool.exe`,
/// the way a native release for Windows puts it there: a file, not a link.
struct Machine {
    _temporary: tempfile::TempDir,
    root: PathBuf,
    now: Cell<u64>,
    plans: RefCell<BTreeMap<String, AgentQuarantinePlanJSON>>,
}

impl Machine {
    fn new() -> Self {
        let temporary = tempfile::tempdir().expect("a directory");
        let root = temporary.path().canonicalize().expect("its real path");
        // As the engine reports a path: by its drive.
        let root = PathBuf::from(root.to_string_lossy().trim_start_matches(r"\\?\"));
        let machine = Self {
            _temporary: temporary,
            root,
            now: Cell::new(START),
            plans: RefCell::new(BTreeMap::new()),
        };
        machine.set_plan(plan(&[], &["qtool"], &["/.local/bin/qtool.exe"]));
        machine.install(&machine.program());
        machine
    }

    fn set_plan(&self, plan: AgentQuarantinePlanJSON) {
        self.plans.borrow_mut().insert("qtool".to_string(), plan);
    }

    fn home(&self) -> PathBuf {
        self.root.join("homes").join("ann")
    }

    fn program(&self) -> PathBuf {
        self.home().join(".local").join("bin").join("qtool.exe")
    }

    /// Puts a program at `path`: the content of the system's command
    /// interpreter, in a new file.
    fn install(&self, path: &Path) {
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("the folder");
        let _ = std::fs::remove_file(path);
        std::fs::copy(system_program("cmd.exe"), path).expect("the program");
    }

    fn ledger(&self) -> LedgerPlace {
        LedgerPlace::at(&self.root.join("private").join("agent-quarantine"))
    }

    fn with<T>(&self, call: impl FnOnce(&Context) -> T) -> T {
        self.with_hook(&|_| {}, call)
    }

    fn with_hook<T>(&self, hook: &dyn Fn(&Path), call: impl FnOnce(&Context) -> T) -> T {
        let homes = || vec![self.home()];
        call(&Context {
            platform: DesktopPlatform::Windows,
            plans: self.plans.borrow().clone(),
            own_names: &|_| Vec::new(),
            folders: list(&["~/.local/bin", "~/bin"]),
            ledger: Some(self.ledger()),
            last_read: Default::default(),
            now: self.now.get(),
            own_image: None,
            homes: &homes,
            only_validated: false,
            given_up: &AtomicBool::new(false),
            before_open: hook,
            before_change: &|_| {},
        })
    }

    fn request(&self, action: AgentQuarantineAction) -> AgentQuarantineRequest {
        let all = action == AgentQuarantineAction::RevertAll;
        AgentQuarantineRequest {
            agents: if all { Vec::new() } else { list(&["qtool"]) },
            action,
            home: if all {
                String::new()
            } else {
                self.home().to_string_lossy().into_owned()
            },
            images: Vec::new(),
        }
    }

    fn ask(&self, action: AgentQuarantineAction) -> AgentQuarantineReport {
        self.with(|context| run(&self.request(action), context))
    }

    fn verify(&self) -> AgentQuarantineReport {
        self.ask(AgentQuarantineAction::Verify)
    }

    fn apply(&self) -> AgentQuarantineReport {
        self.ask(AgentQuarantineAction::Apply)
    }

    fn revert(&self) -> AgentQuarantineReport {
        self.ask(AgentQuarantineAction::Revert)
    }

    fn revert_all(&self) -> AgentQuarantineReport {
        self.ask(AgentQuarantineAction::RevertAll)
    }
}

/// The state and the detail of the only file of a report, which must be
/// `path`.
fn only(report: &AgentQuarantineReport, path: &Path) -> (String, String) {
    assert!(report.measured, "{report:?}");
    assert_eq!(report.files.len(), 1, "{report:?}");
    assert_eq!(report.files[0].path, path.to_string_lossy(), "{report:?}");
    (
        report.files[0].state.clone(),
        report.files[0].detail.clone(),
    )
}

fn is(state: &str, detail: &str) -> (String, String) {
    (state.to_string(), detail.to_string())
}

/// Removes a file a program was just started from: a virus scanner may still
/// hold it, which Windows refuses a removal for.
fn remove(path: &Path) {
    let end = std::time::Instant::now() + Duration::from_secs(30);
    while let Err(e) = std::fs::remove_file(path) {
        assert!(std::time::Instant::now() < end, "{path:?}: {e}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The whole life of a lock: the program runs, is locked, is unlocked by the
/// user, locked again, released, and runs again with the list it had.
#[test]
fn a_program_is_locked_checked_locked_again_and_released_exactly() {
    let machine = Machine::new();
    let program = machine.program();
    let before = access_list_of(&program);
    assert_eq!(start(&program), RUNS);
    assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_OPEN, ""));
    assert_eq!(access_list_of(&program), before, "a check changes nothing");
    assert!(!machine.ledger().exists(), "a check creates nothing");

    assert_eq!(
        only(&machine.apply(), &program),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
    );
    assert_eq!(start(&program), DENIED);
    // Only starting it is denied.
    assert!(std::fs::read(&program).is_ok(), "it can still be read");
    // Twice is once.
    let locked = access_list_of(&program);
    assert_ne!(locked, before);
    assert_eq!(only(&machine.apply(), &program), is(QUARANTINE_LOCKED, ""));
    assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
    assert_eq!(access_list_of(&program), locked);

    // The user takes the entry out.
    tool(
        "icacls.exe",
        &[&program.to_string_lossy(), "/remove:d", EVERYONE, "/q"],
    );
    assert_eq!(start(&program), RUNS);
    assert_eq!(
        only(&machine.verify(), &program),
        is(QUARANTINE_OPEN, NOT_IN_FORCE)
    );
    assert_eq!(
        only(&machine.apply(), &program),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN)
    );
    assert_eq!(start(&program), DENIED);
    // Or puts the folder's permissions back on the file.
    tool("icacls.exe", &[&program.to_string_lossy(), "/reset", "/q"]);
    assert_eq!(start(&program), RUNS);
    let reset = access_list_of(&program);
    assert_eq!(
        only(&machine.apply(), &program),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN)
    );
    assert_eq!(start(&program), DENIED);

    assert_eq!(
        only(&machine.revert(), &program),
        is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
    );
    assert_eq!(access_list_of(&program), reset, "exactly the list it had");
    assert_eq!(start(&program), RUNS);
    // Releasing again changes nothing.
    assert_eq!(
        only(&machine.revert(), &program),
        is(QUARANTINE_OPEN, "it was not locked")
    );
    assert_eq!(access_list_of(&program), reset);
}

/// The list of a new file, which inherits all it has, and of one that stopped
/// to inherit, are given back as they were.
#[test]
fn the_list_is_given_back_with_its_inheritance() {
    for stop_inheriting in [false, true] {
        let machine = Machine::new();
        let program = machine.program();
        if stop_inheriting {
            tool(
                "icacls.exe",
                &[&program.to_string_lossy(), "/inheritance:d", "/q"],
            );
        }
        let before = access_list_of(&program);
        machine.apply();
        assert_eq!(start(&program), DENIED);
        machine.revert();
        assert_eq!(
            access_list_of(&program),
            before,
            "stop_inheriting: {stop_inheriting}"
        );
        assert_eq!(start(&program), RUNS);
    }
}

/// What the folder is given later still reaches the file, locked or released.
#[test]
fn a_locked_file_still_inherits_from_its_folder() {
    let machine = Machine::new();
    let program = machine.program();
    let folder = program.parent().expect("a folder").to_path_buf();
    machine.apply();
    // The Guests group: in no list of a new folder.
    tool(
        "icacls.exe",
        &[
            &folder.to_string_lossy(),
            "/grant",
            "*S-1-5-32-546:(OI)(CI)R",
            "/q",
        ],
    );
    let guests = |path: &Path| {
        let list = access_list_of(path);
        let units: Vec<u16> = list
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units).contains(";;;BG)")
    };
    assert!(guests(&program), "the folder's change reached the file");
    assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
    assert_eq!(start(&program), DENIED);
    machine.revert();
    assert!(guests(&program));
    assert_eq!(start(&program), RUNS);
}

/// A running program goes on, and no second one starts: the stop ends the
/// first.
#[test]
fn a_running_program_is_locked_too() {
    let machine = Machine::new();
    let program = machine.program();
    let mut running = Command::new(&program)
        .args(["/d", "/c", "ping -n 30 127.0.0.1 >nul"])
        .spawn()
        .expect("it starts");
    assert_eq!(
        only(&machine.apply(), &program),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
    );
    assert_eq!(running.try_wait().expect("its state"), None);
    assert_eq!(start(&program), DENIED);
    running.kill().expect("it is stopped");
    running.wait().expect("it ended");
    machine.revert();
    assert_eq!(start(&program), RUNS);
}

/// An update puts another file in the place: it is locked too, and a release
/// frees it.
#[test]
fn an_updated_agent_is_locked_again() {
    let machine = Machine::new();
    let program = machine.program();
    machine.apply();
    machine.install(&program);
    assert_eq!(start(&program), RUNS);
    assert_eq!(
        only(&machine.verify(), &program),
        is(QUARANTINE_OPEN, QUARANTINE_REPLACED)
    );
    assert_eq!(
        only(&machine.apply(), &program),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN)
    );
    assert_eq!(start(&program), DENIED);
    machine.revert();
    assert_eq!(start(&program), RUNS);
}

/// A folder that leads elsewhere (a junction) is followed, and the real file
/// is what is judged and locked.
#[test]
fn a_program_behind_a_junction_is_locked_at_its_real_path() {
    let machine = Machine::new();
    let versions = machine.home().join("qtool").join("versions");
    let real = versions.join("1.0.0").join("qtool.exe");
    machine.install(&real);
    let current = versions.join("current");
    tool(
        "cmd.exe",
        &[
            "/d",
            "/c",
            "mklink",
            "/J",
            &current.to_string_lossy(),
            &versions.join("1.0.0").to_string_lossy(),
        ],
    );
    machine.set_plan(plan(
        &["~/qtool/versions/current/qtool.exe"],
        &[],
        &["/qtool/versions/"],
    ));
    assert_eq!(
        only(&machine.apply(), &real),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
    );
    assert_eq!(start(&current.join("qtool.exe")), DENIED);
    assert_eq!(start(&real), DENIED);
    machine.revert();
    assert_eq!(start(&current.join("qtool.exe")), RUNS);
}

/// What cannot be the agent's program alone is refused, and left as it was.
#[test]
fn a_file_that_is_not_the_agents_alone_is_refused() {
    // Two names for one file.
    let machine = Machine::new();
    let program = machine.program();
    let before = access_list_of(&program);
    std::fs::hard_link(&program, machine.home().join("other.exe")).expect("a second name");
    assert_eq!(only(&machine.apply(), &program).0, QUARANTINE_REFUSED);
    assert_eq!(access_list_of(&program), before);
    assert_eq!(start(&program), RUNS);

    // A folder where the program should be.
    let machine = Machine::new();
    let program = machine.program();
    remove(&program);
    std::fs::create_dir(&program).expect("a folder");
    let report = machine.apply();
    assert_eq!(report.count(QUARANTINE_REFUSED), 1, "{report:?}");
    assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{report:?}");

    // A program of the system, by a plan that names it: read only.
    let machine = Machine::new();
    let system = system_program("hostname.exe");
    machine.set_plan(plan(
        &[&system.to_string_lossy().replace('\\', "/")],
        &[],
        &["/system32/hostname.exe"],
    ));
    let report = machine.verify();
    assert_eq!(report.count(QUARANTINE_REFUSED), 1, "{report:?}");
}

/// A program that a release or a package gave two names, both named by the
/// plan, is one lock; a third name anywhere else refuses it.
#[test]
fn a_file_with_two_names_of_the_agent_is_one_lock() {
    for removed in 0..3 {
        let machine = Machine::new();
        let one = machine.program();
        let two = machine.home().join("qtool").join("app").join("qtool.exe");
        std::fs::create_dir_all(two.parent().expect("a folder")).expect("the folder");
        std::fs::hard_link(&one, &two).expect("a second name");
        machine.set_plan(plan(
            &["~/qtool/app/qtool.exe"],
            &["qtool"],
            &["/.local/bin/qtool.exe", "/qtool/app/"],
        ));
        let third = machine.root.join("elsewhere.exe");
        std::fs::hard_link(&one, &third).expect("a third name");
        let report = machine.apply();
        assert_eq!(report.count(QUARANTINE_REFUSED), 1, "{report:?}");
        assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{report:?}");
        assert_eq!(start(&third), RUNS);
        remove(&third);

        let before = access_list_of(&one);
        // The system counts a removed name until the last program that reads
        // the file (a virus scanner) has closed it: refused until then.
        let end = std::time::Instant::now() + Duration::from_secs(30);
        let report = loop {
            let report = machine.apply();
            if report.count(QUARANTINE_REFUSED) == 0 || std::time::Instant::now() > end {
                break report;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        assert_eq!(report.files.len(), 1, "{report:?}");
        assert!(report.files[0].says(QUARANTINE_LOCKED_NOW), "{report:?}");
        assert_eq!((start(&one), start(&two)), (DENIED, DENIED));
        // A name added after the lock keeps no file locked.
        std::fs::hard_link(&one, &third).expect("a third name");
        let left = match removed {
            0 => &two,
            _ => &one,
        };
        match removed {
            0 => remove(&one),
            1 => remove(&two),
            _ => {}
        }
        let report = machine.revert();
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
        assert_eq!(start(left), RUNS);
        // As the system writes it: the name of the file, then the list.
        let list = |saved: &[u8]| {
            let end = saved.windows(4).position(|w| w == [13, 0, 10, 0]);
            saved[end.expect("a line")..].to_vec()
        };
        assert_eq!(list(&access_list_of(left)), list(&before));
    }
}

/// Every lock is released at the removal of the product, with the ledger and
/// without it.
#[test]
fn revert_all_releases_with_and_without_the_ledger() {
    for lose_the_ledger in [false, true] {
        let machine = Machine::new();
        let program = machine.program();
        let before = access_list_of(&program);
        machine.apply();
        assert_eq!(start(&program), DENIED);
        if lose_the_ledger {
            machine.ledger().lose(None);
        }
        let report = machine.revert_all();
        assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
        assert_eq!(access_list_of(&program), before);
        assert_eq!(start(&program), RUNS);
    }
}

/// A lock nobody confirms for 72 hours is released, and not before.
#[test]
fn a_lock_nobody_confirms_is_released() {
    let machine = Machine::new();
    let program = machine.program();
    machine.apply();
    machine.now.set(START + 71 * HOUR);
    machine.with(release_unconfirmed);
    assert_eq!(start(&program), DENIED);
    machine.now.set(START + 72 * HOUR);
    let report = machine.with(release_unconfirmed);
    assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
    assert_eq!(start(&program), RUNS);
}

/// A folder that leads elsewhere, made by the tool of the system.
fn junction(at: &Path, to: &Path) {
    tool(
        "cmd.exe",
        &[
            "/d",
            "/c",
            "mklink",
            "/J",
            &at.to_string_lossy(),
            &to.to_string_lossy(),
        ],
    );
}

/// The path the ledger holds is opened like any other: where a folder on it
/// was replaced by a junction, what it leads to is left as it is.
#[test]
fn a_junction_on_a_path_of_the_ledger_is_not_followed() {
    let machine = Machine::new();
    let program = machine.program();
    machine.apply();
    let elsewhere = machine.root.join("elsewhere");
    let other = elsewhere.join("bin").join("qtool.exe");
    machine.install(&other);
    let before = access_list_of(&other);
    let folder = machine.home().join(".local");
    let kept = machine.root.join("kept");
    std::fs::rename(&folder, &kept).expect("moved");
    junction(&folder, &elsewhere);
    assert_eq!(start(&program), RUNS, "the path leads to the other program");
    for action in [
        AgentQuarantineAction::Verify,
        AgentQuarantineAction::Apply,
        AgentQuarantineAction::Revert,
        AgentQuarantineAction::RevertAll,
    ] {
        machine.ask(action);
        assert_eq!(access_list_of(&other), before, "{action:?}");
    }
    // The agent's own was found by its number, and released there.
    let moved = kept.join("bin").join("qtool.exe");
    assert_eq!(start(&moved), RUNS);
    std::fs::remove_dir(&folder).expect("the junction");
}

/// A junction that comes once the path was resolved and before it is opened.
#[test]
fn a_junction_that_comes_after_the_resolution_is_not_followed() {
    let machine = Machine::new();
    let elsewhere = machine.root.join("elsewhere").join(".local");
    let other = elsewhere.join("bin").join("qtool.exe");
    machine.install(&other);
    let before = access_list_of(&other);
    let folder = machine.home().join(".local");
    let swapped = Cell::new(false);
    let swap = |_: &Path| {
        if !swapped.replace(true) {
            std::fs::rename(&folder, machine.root.join("kept")).expect("moved");
            junction(&folder, &elsewhere);
        }
    };
    let request = machine.request(AgentQuarantineAction::Apply);
    let report = machine.with_hook(&swap, |context| run(&request, context));
    assert!(swapped.get());
    assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{report:?}");
    assert_eq!(report.count(QUARANTINE_FAILED), 1, "{report:?}");
    assert_eq!(report.files[0].detail, super::program::LINK_ON_THE_WAY);
    assert_eq!(access_list_of(&other), before);
    std::fs::remove_dir(&folder).expect("the junction");
}

/// A locked file whose folder was moved is released where it is now.
#[test]
fn a_locked_file_is_released_where_it_is_now() {
    let machine = Machine::new();
    let program = machine.program();
    machine.apply();
    let folder = machine.home().join(".local");
    let moved = machine.root.join("moved");
    std::fs::rename(&folder, &moved).expect("moved");
    let there = moved.join("bin").join("qtool.exe");
    assert_eq!(start(&there), DENIED);
    // Another program at its path by now.
    machine.install(&program);
    let before = access_list_of(&program);
    let report = machine.revert();
    assert_eq!(
        only(&report, &there),
        is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
    );
    // That one was never locked: it is left alone, and gets no row.
    assert_eq!(report.files.len(), 1, "{report:?}");
    assert_eq!(access_list_of(&program), before);
    assert_eq!((start(&there), start(&program)), (RUNS, RUNS));
    // One that was deleted is no more.
    machine.apply();
    remove(&program);
    assert_eq!(
        only(&machine.revert(), &program),
        is(QUARANTINE_MISSING, QUARANTINE_GONE)
    );
}

/// An access list that had the very entry of a lock before is left as it was:
/// somebody else denied the program.
#[test]
fn a_program_that_was_denied_before_stays_so() {
    let machine = Machine::new();
    let program = machine.program();
    // An entry like ours that no ledger knows of.
    machine.apply();
    std::fs::remove_dir_all(machine.ledger().file().parent().expect("its folder"))
        .expect("the ledger");
    let before = access_list_of(&program);
    assert_eq!(start(&program), DENIED);
    assert_eq!(
        only(&machine.verify(), &program),
        is(
            QUARANTINE_OPEN,
            "it is not runnable, and EDAMAME did not lock it"
        )
    );
    assert_eq!(only(&machine.apply(), &program).0, QUARANTINE_LOCKED);
    assert_eq!(access_list_of(&program), before);
    assert_eq!(
        only(&machine.revert(), &program),
        is(
            QUARANTINE_OPEN,
            "it is not runnable, and EDAMAME did not lock it"
        )
    );
    assert_eq!(access_list_of(&program), before);
    assert_eq!(machine.revert_all().count(QUARANTINE_FAILED), 0);
    assert_eq!(access_list_of(&program), before);
}

/// The upkeep leaves a confirmed lock alone, whatever name of the file a
/// place of the plan leads to.
#[test]
fn the_upkeep_leaves_the_other_names_of_a_locked_file() {
    let machine = Machine::new();
    let one = machine.program();
    let two = machine.home().join("qtool").join("app").join("qtool.exe");
    std::fs::create_dir_all(two.parent().expect("a folder")).expect("the folder");
    std::fs::hard_link(&one, &two).expect("a second name");
    machine.set_plan(plan(
        &["~/qtool/app/qtool.exe"],
        &["qtool"],
        &["/.local/bin/qtool.exe", "/qtool/app/"],
    ));
    machine.apply();
    let report = machine.with(release_unconfirmed);
    assert!(report.files.is_empty(), "{report:?}");
    assert_eq!((start(&one), start(&two)), (DENIED, DENIED));
    machine.revert();
    assert_eq!((start(&one), start(&two)), (RUNS, RUNS));
}

/// A link that leads to another machine, or an error that says why this
/// account cannot make one.
fn far_link(at: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(r"\\edamame-test.invalid\share", at)
}

const ACTIONS: [AgentQuarantineAction; 4] = [
    AgentQuarantineAction::Verify,
    AgentQuarantineAction::Apply,
    AgentQuarantineAction::Revert,
    AgentQuarantineAction::RevertAll,
];

/// A place of the plan that leads to another machine is not followed there:
/// what is opened there is asked for in the name of this account. By a link in
/// the home, by one a wildcard is looked up in, by a link to such a link, and
/// where the home itself is one.
#[test]
fn a_link_to_another_machine_is_not_followed() {
    use super::engine::HOME_UNREADABLE;
    use super::program::ANOTHER_MACHINE;
    let machine = Machine::new();
    let far = machine.home().join(".qtool");
    if let Err(error) = far_link(&far) {
        eprintln!("skipped: this account makes no link: {error}");
        return;
    }
    let near = machine.home().join("near");
    std::os::windows::fs::symlink_dir(&far, &near).expect("a link");
    for place in [
        "~/.qtool/bin/qtool.exe",
        "~/.qtool/*/qtool.exe",
        "~/near/bin/qtool.exe",
    ] {
        machine.set_plan(plan(&[place], &[], &["/.qtool/bin/"]));
        for action in ACTIONS {
            let started = std::time::Instant::now();
            let report = machine.ask(action);
            // Nobody was asked for a machine of that name.
            let took = started.elapsed();
            assert!(took < Duration::from_secs(2), "{place} {action:?} {took:?}");
            assert!(report.measured, "{report:?}");
            let is_told = |text: &str| text.contains(ANOTHER_MACHINE);
            match action {
                AgentQuarantineAction::Verify | AgentQuarantineAction::Apply => {
                    assert_eq!(report.count(QUARANTINE_FAILED), 1, "{place} {report:?}");
                    assert!(is_told(&report.files[0].detail), "{place} {report:?}");
                }
                AgentQuarantineAction::Revert => {
                    assert!(is_told(&report.detail), "{place} {report:?}")
                }
                AgentQuarantineAction::RevertAll => {}
            }
        }
    }
    let mut request = machine.request(AgentQuarantineAction::Apply);
    request.home = far.to_string_lossy().into_owned();
    let report = machine.with(|context| run(&request, context));
    assert!(!report.measured, "{report:?}");
    assert_eq!(report.detail, HOME_UNREADABLE);
    std::fs::remove_dir(&near).expect("the link");
    std::fs::remove_dir(&far).expect("the link");
}

/// The same where such a link takes the place of a folder on the way to a
/// locked file: that one is found by its number, and released.
#[test]
fn a_link_to_another_machine_on_a_path_of_the_ledger_is_not_followed() {
    let machine = Machine::new();
    machine.apply();
    let folder = machine.home().join(".local");
    let kept = machine.root.join("kept");
    std::fs::rename(&folder, &kept).expect("moved");
    if let Err(error) = far_link(&folder) {
        eprintln!("skipped: this account makes no link: {error}");
        return;
    }
    for action in [AgentQuarantineAction::Verify, AgentQuarantineAction::Revert] {
        let started = std::time::Instant::now();
        machine.ask(action);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "{action:?} {took:?}");
    }
    assert_eq!(start(&kept.join("bin").join("qtool.exe")), RUNS);
    std::fs::remove_dir(&folder).expect("the link");
}

/// A path that starts on another machine is no place of this one.
#[test]
fn a_path_of_another_machine_is_not_opened() {
    use super::program::{open, resolve, NotOpened, ANOTHER_MACHINE};
    for path in [
        r"\\edamame-test.invalid\share\qtool.exe",
        r"\\?\UNC\edamame-test.invalid\share\qtool.exe",
        r"\\.\pipe\qtool",
    ] {
        let path = Path::new(path);
        let error = resolve(path).expect_err("it is not resolved");
        assert_eq!(error.to_string(), ANOTHER_MACHINE, "{path:?}");
        match open(path) {
            Err(NotOpened::Unreadable(error)) => assert_eq!(error, ANOTHER_MACHINE),
            other => panic!("{path:?}: {:?}", other.err()),
        }
    }
    // Those of this machine are, however they are written, and through links.
    let machine = Machine::new();
    let program = machine.program();
    let text = program.to_string_lossy();
    let long = PathBuf::from(format!(r"\\?\{text}"));
    let by_dots = machine
        .home()
        .join("x")
        .join("..")
        .join(".local/bin/qtool.exe");
    std::fs::create_dir_all(machine.home().join("x")).expect("a folder");
    let through = machine.root.join("through");
    junction(&through, &machine.home());
    for path in [
        &program,
        &long,
        &by_dots,
        &through.join(".local/bin/qtool.exe"),
    ] {
        let real = resolve(path).unwrap_or_else(|error| panic!("{path:?}: {error}"));
        assert_eq!(open(&real).expect("it is opened").path, text, "{path:?}");
    }
    std::fs::remove_dir(&through).expect("the junction");
}

/// Puts a new program in the place of `file` as `File.Replace` of .NET and
/// many updaters do: the system gives it the access list of the first one.
/// `keeps`: that one stays beside it, under another name.
fn replaced_by_the_system(file: &Path, keeps: bool) -> PathBuf {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::{ReplaceFileW, REPLACE_FILE_FLAGS};
    let (new, first) = (
        file.with_file_name("new.exe"),
        file.with_file_name("first.exe"),
    );
    std::fs::copy(system_program("cmd.exe"), &new).expect("the new program");
    let text = |path: &Path| HSTRING::from(path.to_string_lossy().as_ref());
    let (at, by, kept) = (text(file), text(&new), text(&first));
    let kept = match keeps {
        true => PCWSTR(kept.as_ptr()),
        false => PCWSTR::null(),
    };
    // SAFETY: three texts that outlive the call, or none for the last.
    unsafe { ReplaceFileW(&at, &by, kept, REPLACE_FILE_FLAGS(0), None, None) }.expect("replaced");
    first
}

/// The access list alone, without the name of the file the system writes
/// before it.
fn rights_of(path: &Path) -> Vec<u8> {
    let saved = access_list_of(path);
    let end = saved.windows(4).position(|w| w == [13, 0, 10, 0]);
    saved[end.expect("a line")..].to_vec()
}

/// A new file that has the lock of the one it replaced is locked for the same
/// agents, and every release takes our entry out of it: at a place of the
/// plan and for the image of a process, after a new lock and without one.
#[test]
fn a_program_the_system_put_in_the_place_of_a_locked_one_is_released() {
    use AgentQuarantineAction::{Apply, Revert, RevertAll};
    let ways: [(&str, &[AgentQuarantineAction]); 5] = [
        ("revert", &[Revert]),
        ("revert all", &[RevertAll]),
        ("apply and revert", &[Apply, Revert]),
        ("apply and revert all", &[Apply, RevertAll]),
        ("upkeep", &[]),
    ];
    for keeps in [false, true] {
        for by_image in [false, true] {
            for (way, orders) in ways {
                let about = format!("{way}, first kept: {keeps}, by its image: {by_image}");
                let machine = Machine::new();
                let program = match by_image {
                    true => machine.home().join("qtool").join("app").join("native.exe"),
                    false => machine.program(),
                };
                machine.install(&program);
                machine.set_plan(plan(
                    &[],
                    &["qtool"],
                    &["/.local/bin/qtool.exe", "/qtool/app/"],
                ));
                let before = rights_of(&program);
                // What the system makes of the list by itself.
                replaced_by_the_system(&program, false);
                let replaced = rights_of(&program);
                if replaced != before {
                    eprintln!("the system gives a new file another list than the first had");
                }
                let ask = |action| {
                    let mut request = machine.request(action);
                    if by_image && action != RevertAll {
                        request.images = vec![program.to_string_lossy().into_owned()];
                    }
                    machine.with(|context| run(&request, context))
                };
                let row_of = |report: &AgentQuarantineReport| {
                    let path = program.to_string_lossy();
                    let mut rows = report.files.iter().filter(|file| file.path == path);
                    rows.next().map(|file| file.state.clone())
                };
                ask(Apply);
                assert_eq!(start(&program), DENIED, "{about}");
                let first = replaced_by_the_system(&program, keeps);
                assert_eq!(start(&program), DENIED, "{about}: it has the list");
                let report = ask(AgentQuarantineAction::Verify);
                assert_eq!(
                    row_of(&report).as_deref(),
                    Some(QUARANTINE_LOCKED),
                    "{about}: {report:?}"
                );
                let mut last = report;
                for order in orders {
                    last = ask(*order);
                    assert_eq!(last.count(QUARANTINE_FAILED), 0, "{about}: {last:?}");
                }
                if orders.is_empty() {
                    machine.now.set(START + 80 * HOUR);
                    last = machine.with(release_unconfirmed);
                }
                assert_eq!(
                    row_of(&last).as_deref(),
                    Some(QUARANTINE_OPEN),
                    "{about}: {last:?}"
                );
                let has_its_list = |file: &Path| [&before, &replaced].contains(&&rights_of(file));
                assert!(has_its_list(&program), "{about}: not the list it had");
                assert_eq!(start(&program), RUNS, "{about}");
                if keeps {
                    assert!(has_its_list(&first), "{about}: the first one");
                    assert_eq!(start(&first), RUNS, "{about}");
                }
                assert_eq!(machine.ledger().read().0.entries, [], "{about}");
            }
        }
    }
}
