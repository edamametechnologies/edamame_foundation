//! Tests of orders that are about one file at the same time, in threads and in
//! processes, on every platform. Each test works on files it creates in a
//! temporary directory of its own.
//!
//! What holds after each round, whatever the order in which they came: the
//! file is locked, and one entry says so and says what the file had before
//! any lock, or it is as it was, and no entry is left.

use super::engine::{
    prepare_upkeep, release_unconfirmed, run, Context, BUSY, FOR_WHOM_IS_NOT_KNOWN,
    RELEASED_MEANWHILE,
};
use super::ledger::{text_of, Entry, Fault, Ledger, LedgerPlace, Told, NOT_KEPT};
use super::program::{self, Change, State};
use super::*;
use crate::agent_visibility_params::{
    AgentQuarantineEntryJSON, AgentQuarantinePlanJSON, DesktopPlatform,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::time::Instant;

const START: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
const AGENTS: [&str; 3] = ["qtool", "qother", "qthird"];
const USERS: [&str; 2] = ["ann", "bob"];

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

/// A generator of numbers that gives the same ones for the same seed.
pub(super) struct Random(u64);

impl Random {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub(super) fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) % most as u64) as usize
    }
}

/// Two users, and a program every user shares: three agents may be locked by
/// it. What an order works with is made from the folder alone, so another
/// thread or another process works with the same.
#[derive(Clone)]
struct Place {
    root: PathBuf,
    now: u64,
    /// Whether the plans name the place of the program, or it is found as the
    /// image of a process only.
    by_image: bool,
    /// What cannot be done with the ledger, and what the log has of it.
    fault: Fault,
    told: Arc<Told>,
}

/// What runs on the path of a program before its file is changed, and
/// whether the caller stopped waiting.
struct Hooks<'a> {
    before_open: &'a dyn Fn(&Path),
    before_change: &'a dyn Fn(&Path),
    given_up: &'a AtomicBool,
}

impl Place {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            now: START,
            by_image: false,
            fault: |_| None,
            told: Arc::default(),
        }
    }

    /// The program number `number`.
    fn program(&self, number: usize) -> PathBuf {
        let name = match cfg!(windows) {
            true => format!("qtool-{number}.exe"),
            false => format!("qtool-{number}"),
        };
        self.root.join("opt").join("qtool").join("bin").join(name)
    }

    /// Makes the programs, and gives what the first says of itself.
    fn install(&self, count: usize) -> State {
        for user in USERS {
            std::fs::create_dir_all(self.home(user)).expect("a home");
        }
        for number in 0..count {
            let program = self.program(number);
            std::fs::create_dir_all(program.parent().expect("a folder")).expect("the folder");
            self.write(&program);
        }
        self.state(0)
    }

    fn write(&self, program: &Path) {
        std::fs::write(program, "a program of this test").expect("the program");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o754);
            std::fs::set_permissions(program, mode).expect("its mode");
        }
    }

    /// Puts a new file in the place of the program number `number`.
    fn updated(&self, number: usize) {
        let program = self.program(number);
        let new = program.with_file_name("new");
        self.write(&new);
        std::fs::rename(&new, &program).expect("in its place");
    }

    fn state(&self, number: usize) -> State {
        let program = program::open(&self.program(number)).expect("the program");
        program.state().expect("its state")
    }

    fn home(&self, user: &str) -> PathBuf {
        self.root.join("homes").join(user)
    }

    fn ledger(&self) -> LedgerPlace {
        LedgerPlace::at(&self.root.join("private").join("agent-quarantine"))
            .with(&self.told, self.fault)
    }

    fn entries(&self) -> Vec<Entry> {
        let (ledger, error) = self.ledger().read();
        assert_eq!(error, None);
        ledger.entries
    }

    fn with<T>(&self, hooks: &Hooks, call: impl FnOnce(&Context) -> T) -> T {
        let platform = DesktopPlatform::current().expect("a desktop");
        let folder = self.program(0);
        let folder = folder.parent().expect("a folder").to_string_lossy();
        let place = match self.by_image {
            true => "~/none/qtool-0".to_string(),
            false => format!("{}/qtool-*", folder.replace('\\', "/")),
        };
        let plan = AgentQuarantinePlanJSON {
            entries: vec![AgentQuarantineEntryJSON {
                platforms: list(&["macos", "linux", "windows"]),
                paths: vec![place],
                commands: Vec::new(),
                needles: list(&["/opt/qtool/bin/"]),
            }],
            lock_images: true,
            validated_platforms: Vec::new(),
            to_measure: Vec::new(),
        };
        let homes = || USERS.map(|user| self.home(user)).to_vec();
        call(&Context {
            platform,
            plans: AGENTS
                .iter()
                .map(|agent| (agent.to_string(), plan.clone()))
                .collect(),
            own_names: &|_| Vec::new(),
            folders: Vec::new(),
            ledger: Some(self.ledger()),
            last_read: Default::default(),
            now: self.now,
            own_image: None,
            homes: &homes,
            only_validated: false,
            given_up: hooks.given_up,
            before_open: hooks.before_open,
            before_change: hooks.before_change,
        })
    }

    fn plainly<T>(&self, call: impl FnOnce(&Context) -> T) -> T {
        let hooks = Hooks {
            before_open: &|_| {},
            before_change: &|_| {},
            given_up: &AtomicBool::new(false),
        };
        self.with(&hooks, call)
    }

    fn request(
        &self,
        user: &str,
        action: AgentQuarantineAction,
        agents: &[&str],
    ) -> AgentQuarantineRequest {
        let image = self.program(0).to_string_lossy().into_owned();
        AgentQuarantineRequest {
            agents: list(agents),
            action,
            home: self.home(user).to_string_lossy().into_owned(),
            images: self.by_image.then_some(image).into_iter().collect(),
        }
    }

    fn ask(
        &self,
        user: &str,
        action: AgentQuarantineAction,
        agents: &[&str],
    ) -> AgentQuarantineReport {
        let request = self.request(user, action, agents);
        self.plainly(|context| run(&request, context))
    }

    fn apply(&self, user: &str, agents: &[&str]) -> AgentQuarantineReport {
        self.ask(user, AgentQuarantineAction::Apply, agents)
    }

    fn revert(&self, user: &str, agents: &[&str]) -> AgentQuarantineReport {
        self.ask(user, AgentQuarantineAction::Revert, agents)
    }

    fn revert_all(&self) -> AgentQuarantineReport {
        self.ask("ann", AgentQuarantineAction::RevertAll, &[])
    }

    /// What has to hold once no order is under way: the agents the program is
    /// locked for, none when it is as it was.
    fn settled(&self, was: &State, about: &str) -> Vec<String> {
        let (now, entries) = (self.state(0), self.entries());
        if entries.is_empty() {
            assert_eq!(
                &now, was,
                "{about}: it is as it was, or an entry says why not"
            );
            return Vec::new();
        }
        assert_eq!(entries.len(), 1, "{about}: {entries:?}");
        let had = match cfg!(windows) {
            true => Change::DenyExecute,
            false => Change::ModeBits(was.bits),
        };
        assert_eq!(entries[0].change, had, "{about}: what it had is known");
        assert!(now.is_locked, "{about}: {now:?} {entries:?}");
        entries[0].agents()
    }

    /// Any order, as the numbers fall: most of them lock.
    fn any_order(&self, random: &mut Random) -> AgentQuarantineReport {
        let user = USERS[random.below(USERS.len())];
        let first = random.below(AGENTS.len());
        let count = 1 + random.below(AGENTS.len() - first);
        let agents = &AGENTS[first..first + count];
        match random.below(12) {
            0..=6 => self.apply(user, agents),
            7 => self.ask(user, AgentQuarantineAction::Verify, agents),
            8 | 9 => self.revert(user, agents),
            10 => {
                let later = Place {
                    now: self.now + 100 * HOUR,
                    ..self.clone()
                };
                later.plainly(release_unconfirmed)
            }
            _ => self.revert_all(),
        }
    }
}

struct Bench {
    _temporary: tempfile::TempDir,
    place: Place,
    was: State,
}

impl Bench {
    fn new() -> Self {
        Self::of(1)
    }

    fn of(programs: usize) -> Self {
        let temporary = tempfile::tempdir().expect("a directory");
        let root = temporary.path().canonicalize().expect("its real path");
        // As the engine reports a path: by its drive.
        let root = PathBuf::from(root.to_string_lossy().trim_start_matches(r"\\?\"));
        let place = Place::new(&root);
        let was = place.install(programs);
        assert!(!was.is_locked);
        Self {
            _temporary: temporary,
            place,
            was,
        }
    }

    /// Everything released, the program is as it was before the first lock.
    fn ends_as_it_was(&self) {
        let report = self.place.revert_all();
        assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
        assert_eq!(self.place.state(0), self.was);
        assert!(!self.place.ledger().file().exists() || self.place.entries().is_empty());
    }
}

/// The rows of the files that are there.
fn states(report: &AgentQuarantineReport) -> Vec<(&str, &str)> {
    report
        .files
        .iter()
        .filter(|file| file.state != QUARANTINE_MISSING)
        .map(|file| (file.agent.as_str(), file.state.as_str()))
        .collect()
}

/// No row says that something went wrong. That a release was asked for while
/// a lock was made is none: the later order holds.
fn went_well(report: &AgentQuarantineReport) {
    let is_wrong = |file: &&AgentQuarantineFile| {
        file.state == QUARANTINE_FAILED && file.detail != RELEASED_MEANWHILE
    };
    assert!(report.measured, "{report:?}");
    assert_eq!(
        report.files.iter().filter(is_wrong).count(),
        0,
        "{report:?}"
    );
}

/// How often a test of chance is run; `QUARANTINE_TEST_ROUNDS` times as often
/// when it is set.
fn rounds(count: usize) -> usize {
    let times = std::env::var("QUARANTINE_TEST_ROUNDS").ok();
    count * times.and_then(|text| text.parse().ok()).unwrap_or(1)
}

/// Two users lock one program at the same moment: what it had is known
/// afterwards, whichever was first, and a release gives it back.
#[test]
fn two_locks_at_once_know_what_the_file_had() {
    for by_image in [false, true] {
        let mut bench = Bench::new();
        bench.place.by_image = by_image;
        let place = &bench.place;
        for round in 0..rounds(25) {
            let gate = Barrier::new(2);
            std::thread::scope(|scope| {
                for (user, agent) in USERS.iter().zip(AGENTS) {
                    let gate = &gate;
                    scope.spawn(move || {
                        gate.wait();
                        let report = place.apply(user, &[agent]);
                        assert_eq!(states(&report), [(agent, QUARANTINE_LOCKED)], "{report:?}");
                    });
                }
            });
            let about = format!("round {round}, by image {by_image}");
            let mut agents = place.settled(&bench.was, &about);
            agents.sort();
            assert_eq!(agents, ["qother", "qtool"], "{about}");
            place.revert("ann", &["qtool"]);
            assert_eq!(place.settled(&bench.was, &about), ["qother"]);
            place.revert("bob", &["qother"]);
            assert_eq!(place.settled(&bench.was, &about), list(&[]));
        }
        bench.ends_as_it_was();
    }
}

/// An order read the ledger, and another one locks the program before the
/// first one looks at it: that lock is one of ours, and is released.
#[test]
fn a_lock_that_was_made_since_the_order_began_is_ours() {
    for agent in ["qtool", "qother"] {
        let bench = Bench::new();
        let place = &bench.place;
        // The ledger is there, and whole.
        place.apply("ann", &["qthird"]);
        place.revert("ann", &["qthird"]);
        let is_done = AtomicBool::new(false);
        let another = |_: &Path| {
            if !is_done.swap(true, Ordering::SeqCst) {
                place.apply("bob", &["qtool"]);
            }
        };
        let hooks = Hooks {
            before_open: &another,
            before_change: &|_| {},
            given_up: &AtomicBool::new(false),
        };
        let request = place.request("ann", AgentQuarantineAction::Apply, &[agent]);
        let report = place.with(&hooks, |context| run(&request, context));
        assert!(is_done.load(Ordering::SeqCst));
        assert_eq!(states(&report), [(agent, QUARANTINE_LOCKED)], "{report:?}");
        place.settled(&bench.was, agent);
        place.revert("ann", &[agent]);
        place.revert("bob", &["qtool"]);
        assert_eq!(place.settled(&bench.was, agent), list(&[]));
    }
}

/// One request for two agents of one program: locked for both, and released
/// with the last of them, by a place of the plans and by its image.
#[test]
fn one_request_for_two_agents_of_one_program() {
    for by_image in [false, true] {
        let mut bench = Bench::new();
        bench.place.by_image = by_image;
        let place = &bench.place;
        let two = ["qtool", "qother"];
        for _ in 0..2 {
            let report = place.apply("ann", &two);
            let locked = two.map(|agent| (agent, QUARANTINE_LOCKED));
            assert_eq!(states(&report), locked, "{report:?}");
            assert_eq!(place.settled(&bench.was, "locked"), two);
        }
        let report = place.revert("ann", &two[..1]);
        assert!(report.files.is_empty(), "{report:?}");
        assert_eq!(
            report.detail,
            "a file of qtool stays locked for qother, which was not released"
        );
        assert_eq!(place.settled(&bench.was, "one left"), ["qother"]);
        let report = place.revert("ann", &two[1..]);
        assert_eq!(states(&report), [("qother", QUARANTINE_OPEN)], "{report:?}");
        assert_eq!(report.files[0].detail, QUARANTINE_RELEASED);
        assert_eq!(place.settled(&bench.was, "none left"), list(&[]));
        // Both in one release.
        place.apply("ann", &two);
        let report = place.revert("ann", &two);
        assert_eq!(report.count(QUARANTINE_OPEN), 2, "{report:?}");
        assert_eq!(place.settled(&bench.was, "both"), list(&[]));
        bench.ends_as_it_was();
    }
}

/// Three agents hold one file: it is released with the last of them, in any
/// order, by the user who locked it or by another.
#[test]
fn a_file_of_three_agents_is_released_with_the_last() {
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let bench = Bench::new();
        let place = &bench.place;
        for (at, agent) in AGENTS.iter().enumerate() {
            place.apply(USERS[at % 2], &[agent]);
            assert_eq!(place.settled(&bench.was, agent), AGENTS[..=at]);
        }
        let mut left = AGENTS.to_vec();
        for (at, agent) in order.map(|at| AGENTS[at]).iter().enumerate() {
            left.retain(|other| other != agent);
            let report = place.revert(USERS[at % 2], &[agent]);
            assert_eq!(
                report.files.len(),
                usize::from(left.is_empty()),
                "{report:?}"
            );
            assert_eq!(place.settled(&bench.was, agent), left);
        }
    }
}

/// An order whose caller stopped waiting takes back its own lock and nothing
/// else: another order that locks at the same moment, for the same agent and
/// in the same second, keeps its own.
#[test]
fn an_order_that_gives_up_takes_back_its_own_lock_only() {
    let mut bench = Bench::new();
    bench.place.by_image = true;
    let place = &bench.place;
    for round in 0..rounds(25) {
        let gate = Barrier::new(2);
        std::thread::scope(|scope| {
            let gate = &gate;
            scope.spawn(move || {
                let given_up = AtomicBool::new(false);
                let hooks = Hooks {
                    before_open: &|_| {},
                    before_change: &|_| given_up.store(true, Ordering::SeqCst),
                    given_up: &given_up,
                };
                let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
                gate.wait();
                place.with(&hooks, |context| run(&request, context));
            });
            scope.spawn(move || {
                gate.wait();
                let report = place.apply("ann", &["qtool"]);
                assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{report:?}");
            });
        });
        let about = format!("round {round}");
        assert_eq!(place.settled(&bench.was, &about), ["qtool"], "{about}");
        place.revert_all();
        assert_eq!(place.settled(&bench.was, &about), list(&[]));
    }
}

/// The same where the later order confirmed the lock between the entry and
/// the change of the file: the agent has the hold by that order from then on.
#[test]
fn a_lock_that_was_asked_for_again_is_not_taken_back() {
    let bench = Bench::new();
    let place = &bench.place;
    let given_up = AtomicBool::new(false);
    let ask_again = |_: &Path| {
        place
            .ledger()
            .change(|ledger| {
                let number = ledger.releases.next();
                ledger.entries[0].holders[0].asked = number;
            })
            .expect("the ledger")
            .written
            .expect("on the disk");
        given_up.store(true, Ordering::SeqCst);
    };
    let hooks = Hooks {
        before_open: &|_| {},
        before_change: &ask_again,
        given_up: &given_up,
    };
    let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
    place.with(&hooks, |context| run(&request, context));
    assert_eq!(place.entries().len(), 1, "it is the later order's");
    // Which comes to the file, and locks it.
    place.apply("ann", &["qtool"]);
    assert_eq!(place.settled(&bench.was, "asked again"), ["qtool"]);
    bench.ends_as_it_was();
}

/// An order that gives up on a file its agent held before: the hold stays.
/// Only a mark that names the agents (not on Windows) can differ from it.
#[cfg(unix)]
#[test]
fn an_order_that_gives_up_leaves_a_lock_that_was_there() {
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    let entry = place.entries().remove(0);
    // Its mark names another agent, and is to be written again.
    let file = program::open(&place.program(0)).expect("the program");
    let anothers = entry.trace(list(&["qother"]));
    file.mark(&anothers).expect("another mark");
    let given_up = AtomicBool::new(false);
    let hooks = Hooks {
        before_open: &|_| {},
        before_change: &|_| given_up.store(true, Ordering::SeqCst),
        given_up: &given_up,
    };
    let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
    place.with(&hooks, |context| run(&request, context));
    assert!(given_up.load(Ordering::SeqCst), "it came to the file");
    assert!(place.state(0).is_locked);
    assert_eq!(place.entries().len(), 1);
    place.apply("ann", &["qtool"]);
    assert_eq!(place.settled(&bench.was, "as before"), ["qtool"]);
    bench.ends_as_it_was();
}

/// A file whose permissions somebody changes when it was read already, and is
/// not locked yet: it is left as it is by then, and the order says so.
#[cfg(unix)]
#[test]
fn a_file_that_changes_right_before_its_lock_is_left() {
    use std::os::unix::fs::PermissionsExt;
    let bench = Bench::new();
    let place = &bench.place;
    let mode = |bits: u32| {
        let mode = std::fs::Permissions::from_mode(bits);
        std::fs::set_permissions(place.program(0), mode).expect("its mode");
    };
    let hooks = Hooks {
        before_open: &|_| {},
        before_change: &|_| mode(0o700),
        given_up: &AtomicBool::new(false),
    };
    let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
    let report = place.with(&hooks, |context| run(&request, context));
    assert_eq!(states(&report), [("qtool", QUARANTINE_FAILED)]);
    assert_eq!(
        report.files[0].detail,
        "its permissions changed while it was read"
    );
    let now = place.state(0);
    assert_eq!((now.is_locked, now.bits, now.trace), (false, 0o100, None));
    assert_eq!(place.entries(), []);
    mode(0o754);
    bench.ends_as_it_was();
}

/// The mark of a file can be older than the ledger: an agent that was
/// released since does not hold the file again by it.
#[cfg(unix)]
#[test]
fn an_agent_that_was_released_does_not_come_back_by_an_old_mark() {
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool", "qother"]);
    let entry = place.entries().remove(0);
    assert_eq!(entry.agents(), ["qtool", "qother"]);
    place.revert("ann", &["qother"]);
    let file = program::open(&place.program(0)).expect("the program");
    file.mark(&entry.trace(entry.agents()))
        .expect("the old mark");
    let lost = place.ledger().change(|ledger| ledger.entries.clear());
    lost.expect("the ledger").written.expect("on the disk");
    place.apply("ann", &["qtool"]);
    assert_eq!(place.settled(&bench.was, "an old mark"), ["qtool"]);
    bench.ends_as_it_was();
}

/// An entry that is written again never says that less was changed.
#[cfg(unix)]
#[test]
fn an_entry_never_says_less_than_before() {
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    let before = place.entries().remove(0);
    assert_eq!(before.change, Change::ModeBits(0o110));
    let less = Entry {
        change: Change::ModeBits(0),
        ..before.clone()
    };
    let put = place
        .ledger()
        .change(|ledger| ledger.put(less, Some(before.key)).map(|_| ()))
        .expect("the ledger");
    put.written.expect("on the disk");
    assert_eq!(put.value, Ok(()));
    assert_eq!(place.entries()[0].change, before.change);
    bench.ends_as_it_was();
}

/// Orders of every kind on one file, a few at a time: after each round the
/// file and the ledger say the same, and at the end nothing is left of it.
#[test]
fn orders_of_every_kind_on_one_file() {
    let bench = Bench::new();
    let place = &bench.place;
    for round in 0..rounds(25) {
        let count = 2 + round % 4;
        let gate = Barrier::new(count);
        std::thread::scope(|scope| {
            for order in 0..count {
                let gate = &gate;
                scope.spawn(move || {
                    let mut random = Random::new((round * 10 + order + 1) as u64);
                    gate.wait();
                    went_well(&place.any_order(&mut random));
                });
            }
        });
        place.settled(&bench.was, &format!("round {round}"));
    }
    bench.ends_as_it_was();
}

// ---------------------------------------------------------------------------
// Other processes: this test program, started again for one test
// ---------------------------------------------------------------------------

const ROOT: &str = "QUARANTINE_TEST_ROOT";
const TASK: &str = "QUARANTINE_TEST_TASK";
const SEED: &str = "QUARANTINE_TEST_SEED";

/// The other process: does what the variables of its environment say, and
/// nothing in a run of all the tests.
#[test]
fn another_process() {
    let (Ok(root), Ok(task)) = (std::env::var(ROOT), std::env::var(TASK)) else {
        return;
    };
    let seed: u64 = std::env::var(SEED).unwrap().parse().unwrap();
    let place = Place::new(Path::new(&root));
    match task.as_str() {
        "orders" => {
            let mut random = Random::new(seed);
            for _ in 0..rounds(30) {
                went_well(&place.any_order(&mut random));
            }
        }
        // Ends between the entry and the change of the file.
        "ends" => {
            let hooks = Hooks {
                before_open: &|_| {},
                before_change: &|_| std::process::exit(9),
                given_up: &AtomicBool::new(false),
            };
            let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
            place.with(&hooks, |context| run(&request, context));
        }
        // Stops as a whole once it is in the step on each of the programs.
        #[cfg(unix)]
        "stops" => {
            let count = seed as usize;
            let there = AtomicUsize::new(0);
            let went_on = AtomicBool::new(false);
            std::thread::scope(|scope| {
                for number in 0..count {
                    let (place, there, went_on) = (&place, &there, &went_on);
                    scope.spawn(move || {
                        let got_there = AtomicBool::new(false);
                        let stop = |_: &Path| {
                            got_there.store(true, Ordering::SeqCst);
                            if there.fetch_add(1, Ordering::SeqCst) + 1 == count {
                                // SAFETY: stops this very process.
                                unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
                                // The signal may take another thread first,
                                // and stops this one in here.
                                std::thread::sleep(Duration::from_millis(500));
                                went_on.store(true, Ordering::SeqCst);
                            }
                            while !went_on.load(Ordering::SeqCst) {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        };
                        let hooks = Hooks {
                            before_open: &|_| {},
                            before_change: &stop,
                            given_up: &AtomicBool::new(false),
                        };
                        let place = Place {
                            by_image: true,
                            ..place.clone()
                        };
                        let mut request =
                            place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
                        request.images = vec![place.program(number).to_string_lossy().into_owned()];
                        // On a busy machine a wait for the ledger can end
                        // before the step: without this one the others
                        // would wait for ever.
                        for _ in 0..50 {
                            place.with(&hooks, |context| run(&request, context));
                            if got_there.load(Ordering::SeqCst) {
                                return;
                            }
                        }
                        // The test that waits for the stop fails then.
                        std::process::exit(9);
                    });
                }
            });
        }
        _ => panic!("no such task: {task}"),
    }
}

fn start_another(place: &Place, task: &str, seed: u64) -> Child {
    Command::new(std::env::current_exe().expect("this program"))
        .args([
            "--exact",
            "process_control::agent_quarantine::at_once_tests::another_process",
            "--nocapture",
        ])
        .env(ROOT, &place.root)
        .env(TASK, task)
        .env(SEED, seed.to_string())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("another process")
}

/// The upkeep picked a file, and another order releases it before its turn,
/// and with it the last lock: the ledger is no more. Nothing went wrong.
#[test]
fn the_upkeep_finds_a_file_that_was_released_with_the_last_lock() {
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    let later = Place {
        now: START + 100 * HOUR,
        ..place.clone()
    };
    let report = later.plainly(|context| {
        let order = prepare_upkeep(context, &|| Ok(Vec::new())).expect("it can be read");
        place.revert_all();
        order.expect("a file was locked").run_all(context)
    });
    went_well(&report);
    assert_eq!(place.settled(&bench.was, "after it"), list(&[]));
    // Where the ledger went, none that tells of a loss takes its place.
    assert_eq!(place.ledger().file().exists(), cfg!(windows));
    bench.ends_as_it_was();
}

/// A file that was elsewhere for a time, where the ledger followed it, and
/// came back with its lock taken off: it has one entry all the same, and a
/// release for one agent does not open it to the other.
#[test]
fn a_file_that_comes_back_has_one_entry() {
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    let folder = place.program(0).parent().expect("a folder").to_path_buf();
    let elsewhere = folder.with_file_name("moved");
    std::fs::rename(&folder, &elsewhere).expect("moved");
    place.apply("ann", &["qtool"]);
    std::fs::rename(&elsewhere, &folder).expect("back");
    let program = program::open(&place.program(0)).expect("the program");
    let change = place.entries()[0].change;
    program
        .release(change)
        .expect("its user takes the lock off");
    drop(program);
    place.apply("bob", &["qother"]);
    assert_eq!(
        place.settled(&bench.was, "locked again"),
        ["qtool", "qother"]
    );
    place.revert("bob", &["qother"]);
    assert_eq!(place.settled(&bench.was, "for one"), ["qtool"]);
    bench.ends_as_it_was();
}

/// Orders of every kind on one file from three processes.
#[test]
fn processes_that_lock_and_release_one_file() {
    let bench = Bench::new();
    let place = &bench.place;
    for round in 0..rounds(2) as u64 {
        let others: Vec<Child> = (1..=3)
            .map(|seed| start_another(place, "orders", round * 10 + seed))
            .collect();
        for mut other in others {
            assert!(other.wait().expect("it ends").success());
        }
        place.settled(&bench.was, "three processes");
    }
    bench.ends_as_it_was();
}

/// A process that ends inside the step leaves an entry without a lock: the
/// next order waits for nothing, locks the file or releases it.
#[test]
fn a_process_that_ends_inside_the_step_leaves_what_the_next_one_finishes() {
    let bench = Bench::new();
    let place = &bench.place;
    for next in ["lock", "release", "release of everything", "upkeep"] {
        let ended = start_another(place, "ends", 0).wait().expect("it ends");
        assert_eq!(ended.code(), Some(9));
        assert_eq!(place.entries().len(), 1, "its entry was written");
        assert_eq!(place.state(0), bench.was, "and the file not changed");
        let started = Instant::now();
        match next {
            "lock" => {
                place.apply("bob", &["qother"]);
                assert_eq!(place.settled(&bench.was, next), ["qtool", "qother"]);
                place.revert("bob", &["qtool", "qother"]);
            }
            "release" => {
                place.revert("ann", &["qtool"]);
            }
            "upkeep" => {
                let later = Place {
                    now: START + 100 * HOUR,
                    ..place.clone()
                };
                later.plainly(release_unconfirmed);
            }
            _ => {
                place.revert_all();
            }
        }
        assert!(started.elapsed() < Duration::from_secs(4), "{next}");
        assert_eq!(place.settled(&bench.was, next), list(&[]));
    }
}

/// An order that stays in the step on one file: the others are told so for
/// that file after a while, and get on with every other one at once.
#[test]
fn a_file_that_is_being_changed_keeps_no_other_waiting() {
    let bench = Bench::of(2);
    let place = &bench.place;
    let one = Place {
        by_image: true,
        ..place.clone()
    };
    let another = one.request("bob", AgentQuarantineAction::Apply, &["qother"]);
    let another = AgentQuarantineRequest {
        images: vec![place.program(1).to_string_lossy().into_owned()],
        ..another
    };
    let (enter, entered) = mpsc::channel();
    let (go_on, wait) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        // Dropped, and so let go on, when the test fails as well.
        let go_on = go_on;
        let first = &one;
        scope.spawn(move || {
            let stay = |_: &Path| {
                enter.send(()).expect("the test waits");
                let _ = wait.recv();
            };
            let hooks = Hooks {
                before_open: &|_| {},
                before_change: &stay,
                given_up: &AtomicBool::new(false),
            };
            let request = first.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
            first.with(&hooks, |context| run(&request, context));
        });
        entered.recv().expect("it is in the step");
        let started = Instant::now();
        let report = one.plainly(|context| run(&another, context));
        assert_eq!(states(&report), [("qother", QUARANTINE_LOCKED)]);
        assert!(started.elapsed() < Duration::from_secs(3), "at once");
        // Both files, in one order: one is told, the other is locked.
        let report = place.apply("bob", &["qthird"]);
        let of = |number: usize| {
            let path = place.program(number).to_string_lossy().into_owned();
            let mut files = report.files.iter().filter(|file| file.path == path);
            let file = files.next().expect("a row");
            (file.state.as_str(), file.detail.as_str())
        };
        assert_eq!(of(0), (QUARANTINE_FAILED, BUSY));
        assert_eq!(of(1), (QUARANTINE_LOCKED, ""));
        let waited = started.elapsed();
        assert!(waited > Duration::from_secs(4) && waited < Duration::from_secs(9));
        // A release says that it could not, and the lock is undone by the
        // order that made it, once it goes on.
        let report = place.revert_all();
        assert_eq!(report.count(QUARANTINE_FAILED), 1, "{report:?}");
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
        go_on.send(()).expect("it waits");
    });
    assert_eq!(place.state(0), bench.was);
    assert_eq!(place.state(1), bench.was);
    bench.ends_as_it_was();
}

/// A process that is stopped, and not ended, in the step on many files: a
/// release of everything says so of each, in time, and all is as it was once
/// the process went on.
#[cfg(unix)]
#[test]
fn a_stopped_process_keeps_a_release_waiting_for_a_limited_time() {
    const FILES: usize = 40;
    let bench = Bench::of(FILES);
    let place = &bench.place;
    let mut other = start_another(place, "stops", FILES as u64);
    let id = other.id() as libc::pid_t;
    let mut status = 0;
    // SAFETY: waits until this child, which nothing else waits for, stopped.
    let stopped = unsafe { libc::waitpid(id, &mut status, libc::WUNTRACED) };
    assert_eq!(stopped, id);
    assert!(libc::WIFSTOPPED(status), "{status}");
    let going_on = Going(id);
    let started = Instant::now();
    let report = place.revert_all();
    let took = started.elapsed();
    println!("{FILES} files that are being changed: {took:?}");
    assert!(took < Duration::from_secs(30), "{took:?}");
    assert_eq!(report.count(QUARANTINE_FAILED), FILES, "{report:?}");
    assert!(report.files.iter().all(|file| file.detail == BUSY));
    // A lock says the same, and answers in the time of a call.
    let started = Instant::now();
    let report = place.apply("bob", &["qother"]);
    assert_eq!(report.count(QUARANTINE_FAILED), FILES, "{report:?}");
    assert!(started.elapsed() < AGENT_QUARANTINE_CALL_BUDGET);
    drop(going_on);
    assert!(other.wait().expect("it ends").success());
    // Its locks were released before it made them.
    for number in 0..FILES {
        assert_eq!(place.state(number), bench.was, "{number}");
    }
    let report = place.apply("bob", &["qother"]);
    assert_eq!(report.count(QUARANTINE_LOCKED), FILES, "{report:?}");
    let report = place.revert_all();
    assert_eq!(report.count(QUARANTINE_OPEN), FILES, "{report:?}");
    for number in 0..FILES {
        assert_eq!(place.state(number), bench.was, "{number}");
    }
}

/// Lets a stopped process go on, also when the test fails.
#[cfg(unix)]
struct Going(libc::pid_t);

#[cfg(unix)]
impl Drop for Going {
    fn drop(&mut self) {
        // SAFETY: a child of this test that was not waited for yet.
        unsafe { libc::kill(self.0, libc::SIGCONT) };
    }
}

// ---------------------------------------------------------------------------
// A program that is updated
// ---------------------------------------------------------------------------

/// A program two agents hold is updated: a new file is in its place, which is
/// locked again for the one agent, while its process is there, and then for
/// both by what the ledger says, or not. The release of one of them leaves it
/// locked for the other, and says of no lock that somebody else made it or
/// took it off.
#[test]
fn an_updated_program_stays_locked_for_the_agent_that_was_not_released() {
    let two = ["qtool", "qother"];
    for case in 0..32 {
        let is = |bit: usize| case & bit != 0;
        let (by_image, both_before, both_after) = (is(1), is(2), is(4));
        let again = two[usize::from(is(8))];
        let (released, stays) = match is(16) {
            true => (two[0], two[1]),
            false => (two[1], two[0]),
        };
        let about = format!(
            "by image {by_image}, both before {both_before}, locked again for {again}, \
             both after {both_after}, {released} released"
        );
        let mut bench = Bench::new();
        bench.place.by_image = by_image;
        let place = &bench.place;
        place.apply("ann", if both_before { &two } else { &two[..1] });
        place.updated(0);
        place.apply("ann", &[again]);
        if both_after {
            let mut request = place.request("ann", AgentQuarantineAction::Apply, &two);
            request.images.clear();
            place.plainly(|context| run(&request, context));
        }
        let program = program::open(&place.program(0)).expect("the program");
        let holders = || {
            let entries = place.entries().into_iter();
            let of_the_file = entries.filter(|entry| entry.is_the_file(&program));
            let agents = of_the_file.flat_map(|entry| entry.agents());
            agents.collect::<std::collections::BTreeSet<String>>()
        };
        let is_held = holders().contains(stays);
        let report = place.revert("ann", &[released]);
        assert_eq!(place.state(0).is_locked, is_held, "{about}: {report:?}");
        let blames = |file: &AgentQuarantineFile| file.detail.contains("EDAMAME");
        assert!(!report.files.iter().any(blames), "{about}: {report:?}");
        if is_held {
            assert!(holders().iter().eq([stays]), "{about}: {report:?}");
            let report = place.ask("ann", AgentQuarantineAction::Verify, &[stays]);
            assert_eq!(states(&report), [(stays, QUARANTINE_LOCKED)], "{about}");
        }
        place.revert("ann", &[stays]);
        assert_eq!(place.state(0), bench.was, "{about}");
        assert_eq!(place.entries(), [], "{about}");
    }
}

/// A check says of a program that was updated that another file is there, and
/// the lock after it that it was made again: no lock was removed by anybody.
#[test]
fn a_check_tells_an_update_from_a_lock_that_was_removed() {
    let bench = Bench::of(2);
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    place.updated(0);
    let report = place.ask("ann", AgentQuarantineAction::Verify, &["qtool"]);
    let is_open = |file: &&AgentQuarantineFile| file.state == QUARANTINE_OPEN;
    let open: Vec<_> = report.files.iter().filter(is_open).collect();
    assert_eq!(open.len(), 1, "{report:?}");
    assert!(open[0].says(QUARANTINE_REPLACED), "{report:?}");
    assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{report:?}");
    let report = place.apply("ann", &["qtool"]);
    let again = |file: &&AgentQuarantineFile| file.says(QUARANTINE_LOCKED_AGAIN);
    assert_eq!(report.files.iter().filter(again).count(), 1, "{report:?}");
    place.revert_all();
    assert_eq!(place.state(0), bench.was);
}

// ---------------------------------------------------------------------------
// The file of the steps
// ---------------------------------------------------------------------------

/// Where the file of the steps cannot be opened, nothing is locked and the
/// report says why; what is locked is still released.
#[test]
fn without_the_file_of_the_steps_nothing_is_locked_and_all_is_released() {
    let bench = Bench::of(2);
    let place = &bench.place;
    let one = Place {
        by_image: true,
        ..place.clone()
    };
    one.apply("ann", &["qtool"]);
    let folder = place
        .ledger()
        .file()
        .parent()
        .expect("its folder")
        .to_path_buf();
    let steps = folder.join("steps.lock");
    assert!(steps.is_file());
    std::fs::remove_file(&steps).expect("removed");
    std::fs::create_dir(&steps).expect("a folder in its place");
    let report = place.apply("bob", &["qother"]);
    assert_eq!(report.count(QUARANTINE_FAILED), 2, "{report:?}");
    for file in &report.files {
        assert!(file.detail.starts_with(NOT_KEPT), "{file:?}");
        assert!(!file.detail.contains(['/', '\\']), "{file:?}");
    }
    assert_eq!(place.state(1), bench.was);
    assert_eq!(place.settled(&bench.was, "as it was"), ["qtool"]);
    let report = place.revert("ann", &["qtool"]);
    assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
    assert_eq!(place.settled(&bench.was, "released"), list(&[]));
    std::fs::remove_dir(&steps).expect("removed");
    one.apply("ann", &["qtool"]);
    std::fs::remove_file(&steps).expect("removed");
    std::fs::create_dir(&steps).expect("a folder in its place");
    bench.ends_as_it_was();
}

/// It is a file of this account alone, in the folder of the ledger, and no
/// link is followed to it.
#[cfg(unix)]
#[test]
fn the_file_of_the_steps_is_this_accounts_alone() {
    use std::os::unix::fs::MetadataExt;
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    let folder = place
        .ledger()
        .file()
        .parent()
        .expect("its folder")
        .to_path_buf();
    let steps = folder.join("steps.lock");
    let mode = |path: &Path| {
        let found = std::fs::symlink_metadata(path).expect("it is there");
        assert_eq!(found.uid(), crate::secret_store::effective_uid());
        found.mode() & 0o777
    };
    assert_eq!((mode(&folder), mode(&steps)), (0o700, 0o600));
    assert_eq!(mode(&steps), mode(&place.ledger().file()));
    if crate::secret_store::effective_uid() == 0 {
        use std::os::unix::process::CommandExt;
        // Another account does not get as far as the file, whatever it asks.
        for how in ["<", ">>"] {
            let opened = Command::new("sh")
                .args(["-c", &format!("exec 3{how}'{}'", steps.display())])
                .uid(65_534)
                .gid(65_534)
                .stderr(std::process::Stdio::null())
                .status()
                .expect("a shell");
            assert!(!opened.success(), "{how}");
        }
    } else {
        eprintln!("skipped in part: not the system account");
    }
    place.revert_all();
    // A link in its place, to a file of the same account.
    let elsewhere = place.root.join("elsewhere");
    std::fs::write(&elsewhere, "as it was").expect("a file");
    std::fs::remove_file(&steps).expect("removed");
    std::os::unix::fs::symlink(&elsewhere, &steps).expect("a link");
    let report = place.apply("ann", &["qtool"]);
    assert_eq!(
        states(&report),
        [("qtool", QUARANTINE_FAILED)],
        "{report:?}"
    );
    assert_eq!(place.settled(&bench.was, "not locked"), list(&[]));
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "as it was");
}

// ---------------------------------------------------------------------------
// A ledger that cannot be kept
// ---------------------------------------------------------------------------

#[cfg(unix)]
const IS_DENIED: (i32, &str) = (libc::EACCES, "permission denied (os error 13)");
#[cfg(windows)]
const IS_DENIED: (i32, &str) = (5, "permission denied (os error 5)");
#[cfg(unix)]
const IS_FULL: i32 = libc::ENOSPC;
#[cfg(windows)]
const IS_FULL: i32 = 112;

/// What can go wrong, and what a row says of it. Each error names a path, as
/// the real ones do.
const FAULTS: [(Fault, &str); 7] = [
    (
        |at| (at == "folder").then(|| refused(std::io::ErrorKind::PermissionDenied)),
        "another account can change its folder",
    ),
    (
        |at| (at == "folder").then(|| refused(std::io::ErrorKind::Other)),
        "its folder cannot be made private",
    ),
    (
        |at| (at == "open").then(|| refused(std::io::ErrorKind::AlreadyExists)),
        "something else is at its place",
    ),
    (
        |at| (at == "open").then(|| std::io::Error::from_raw_os_error(IS_DENIED.0)),
        IS_DENIED.1,
    ),
    (
        |at| (at == "open").then(|| refused(std::io::ErrorKind::ReadOnlyFilesystem)),
        "the disk is read-only",
    ),
    (
        |at| (at == "write").then(|| std::io::Error::from_raw_os_error(IS_FULL)),
        "the disk is full",
    ),
    (
        |at| (at == "write").then(|| refused(std::io::ErrorKind::FileTooLarge)),
        "it has no room left",
    ),
];

fn refused(kind: std::io::ErrorKind) -> std::io::Error {
    std::io::Error::new(
        kind,
        r"/a/folder and C:\a\folder are not this account's alone",
    )
}

/// Nothing is locked, for a plan or for an image, and each row begins with
/// the reason, which names no path. What was locked before stays locked, and
/// is released all the same by the release of everything.
#[test]
fn a_ledger_that_cannot_be_kept_locks_nothing_and_says_why() {
    for (fault, reason) in FAULTS {
        // On Windows a file does not say for whom it is locked, and in a
        // folder that is not private no ledger is read.
        let is_known = cfg!(unix) || fault("folder").is_none();
        let reason = format!("{NOT_KEPT}{reason}");
        let says_so = |report: &AgentQuarantineReport, rows: usize| {
            assert_eq!(report.count(QUARANTINE_FAILED), rows, "{report:?}");
            // The place a plan names has its row when it leads nowhere.
            let there = |file: &&AgentQuarantineFile| file.state != QUARANTINE_MISSING;
            for file in report.files.iter().filter(there) {
                assert_eq!(file.detail, reason);
            }
            assert!(!reason.contains(['/', '\\']), "{reason}");
        };
        let bench = Bench::of(2);
        let without = Place {
            fault,
            ..bench.place.clone()
        };
        says_so(&without.apply("ann", &["qtool", "qother"]), 4);
        let by_image = Place {
            by_image: true,
            ..without.clone()
        };
        says_so(&by_image.apply("ann", &["qtool"]), 1);
        for number in 0..2 {
            assert_eq!(without.state(number), bench.was, "{reason}");
        }
        assert_eq!(bench.place.entries(), [], "{reason}");
        // One file is locked already, and is not for the other agent.
        let image = Place {
            by_image: true,
            ..bench.place.clone()
        };
        image.apply("ann", &["qtool"]);
        let report = without.apply("ann", &["qtool"]);
        assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{report:?}");
        assert_eq!(report.count(QUARANTINE_FAILED), 1, "{report:?}");
        let report = without.apply("bob", &["qother"]);
        assert_eq!(report.count(QUARANTINE_FAILED), 1, "{report:?}");
        let mut locked = report.files.iter().filter(|f| f.state == QUARANTINE_LOCKED);
        assert_eq!(
            locked.next().expect("the row of the other file").detail,
            match is_known {
                true => format!("locked for qtool, not for qother: {reason}"),
                false => format!("{FOR_WHOM_IS_NOT_KNOWN}: {reason}"),
            }
        );
        assert_eq!(bench.place.settled(&bench.was, &reason), ["qtool"]);
        assert_eq!(without.state(1), bench.was, "{reason}");
        let report = without.revert_all();
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
        assert_eq!(without.state(0), bench.was, "{reason}");
        bench.place.revert_all();
        assert_eq!(bench.place.settled(&bench.was, &reason), list(&[]));
    }
}

/// In a folder another account can change, what is there is not believed, and
/// no file is made: no order gets as far as the ledger or the steps.
#[test]
fn nothing_is_read_or_made_in_a_folder_of_another_account() {
    let bench = Bench::new();
    let place = &bench.place;
    place.apply("ann", &["qtool"]);
    assert_eq!(place.entries().len(), 1);
    let anothers = Place {
        fault: FAULTS[0].0,
        ..place.clone()
    };
    let (ledger, error) = anothers.ledger().read();
    assert_eq!(ledger.entries, []);
    assert!(ledger.lost_one, "a file may hold a lock that is not known");
    let error = error.expect("it says why");
    assert!(error.ends_with(": another account can change its folder"));
    assert!(!error.contains(['/', '\\']), "{error}");
    let ledger = place.ledger().file();
    let steps = ledger.with_file_name("steps.lock");
    std::fs::remove_file(&steps).expect("it is there");
    for action in [
        AgentQuarantineAction::Verify,
        AgentQuarantineAction::Apply,
        AgentQuarantineAction::Revert,
    ] {
        anothers.ask("ann", action, &["qtool"]);
        assert!(!steps.exists(), "{action:?}");
        assert_eq!(place.settled(&bench.was, "as it was"), ["qtool"]);
    }
    // The last release there is takes the lock off all the same.
    anothers.revert_all();
    assert!(!steps.exists());
    assert_eq!(place.state(0), bench.was);
    bench.ends_as_it_was();
}

// ---------------------------------------------------------------------------
// A ledger that is lost while an order is at work
// ---------------------------------------------------------------------------

/// What becomes of the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loss {
    AFolderInItsPlace,
    /// It cannot be opened.
    NotAllowed,
    Damaged,
    Gone,
}

const LOSSES: [Loss; 4] = [
    Loss::AFolderInItsPlace,
    Loss::NotAllowed,
    Loss::Damaged,
    Loss::Gone,
];

impl Loss {
    /// Whether this platform has it: whoever is root may open every file.
    fn is_here(self) -> bool {
        #[cfg(unix)]
        let may_open_any = crate::secret_store::effective_uid() == 0;
        #[cfg(not(unix))]
        let may_open_any = true;
        self != Loss::NotAllowed || !may_open_any
    }

    /// Both files of the ledger.
    fn strike(self, place: &Place) {
        let files = place.ledger().files();
        std::fs::copy(&files[0], place.root.join("aside")).expect("a copy");
        files.iter().for_each(|file| self.strike_one(file));
    }

    fn strike_one(self, file: &Path) {
        match self {
            Loss::Damaged => std::fs::write(file, "{ \"version\": 1, \"lost").expect("damaged"),
            #[cfg(unix)]
            Loss::NotAllowed => {
                use std::os::unix::fs::PermissionsExt;
                let nobody = std::fs::Permissions::from_mode(0o000);
                std::fs::set_permissions(file, nobody).expect("closed");
            }
            _ => std::fs::remove_file(file).expect("removed"),
        }
        if self == Loss::AFolderInItsPlace {
            std::fs::create_dir(file).expect("a folder");
        }
    }

    /// The ledger is there again, as it was.
    fn mend(self, place: &Place) {
        for file in place.ledger().files() {
            let _ = match self {
                Loss::AFolderInItsPlace => std::fs::remove_dir(&file),
                _ => std::fs::remove_file(&file),
            };
        }
        let ledger = place.ledger().file();
        let copy = ledger.with_file_name("ledger.json.unreadable");
        if copy.exists() {
            std::fs::remove_file(copy).expect("the copy");
        }
        std::fs::rename(place.root.join("aside"), &ledger).expect("as it was");
    }
}

/// The report of `order`, for which the ledger is lost once it has marked
/// what it releases, and before it comes to the program.
fn that_loses_it(
    place: &Place,
    loss: Loss,
    order: impl FnOnce() -> AgentQuarantineReport + Send,
) -> AgentQuarantineReport {
    let program = program::open(&place.program(0)).expect("the program");
    let step = place.ledger().step(program.identity(), &|| false);
    drop(program);
    std::thread::scope(|scope| {
        let order = scope.spawn(order);
        let started = Instant::now();
        let is_marked = || {
            let entries = place.ledger().read().0.entries;
            let mut holders = entries.iter().flat_map(|entry| &entry.holders);
            // The second file is written last.
            holders.any(|holder| holder.confirmed_at == 0) && {
                let [first, second] = place.ledger().files().map(|file| std::fs::read(file).ok());
                first == second
            }
        };
        while !is_marked() {
            assert!(started.elapsed().as_secs() < 20, "it marks nothing");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        loss.strike(place);
        drop(step.expect("the step"));
        order.join().expect("its report")
    })
}

/// The release of one of two agents, and the upkeep that finds one of two not
/// confirmed, marked what they release, and then the ledger cannot be read:
/// the program stays locked. Where the ledger is gone, the file says to a
/// release for whom it is locked, or, when it does not, stays locked too.
#[test]
fn a_ledger_that_is_lost_before_the_step_opens_no_file_of_another_agent() {
    for loss in LOSSES.into_iter().filter(|loss| loss.is_here()) {
        for by_the_upkeep in [false, true] {
            let about = format!("{loss:?}, by the upkeep: {by_the_upkeep}");
            let bench = Bench::new();
            let place = &bench.place;
            place.apply("ann", &["qtool", "qother"]);
            let names_nobody = place.state(0).trace.expect("a trace").names_nobody();
            let at = |hours: u64| Place {
                now: START + hours * HOUR,
                ..place.clone()
            };
            at(99).apply("ann", &["qother"]);
            let report = that_loses_it(place, loss, || match by_the_upkeep {
                true => at(100).plainly(release_unconfirmed),
                false => at(100).revert("ann", &["qtool"]),
            });
            assert!(place.state(0).is_locked, "{about}: {report:?}");
            assert_eq!(report.count(QUARANTINE_OPEN), 0, "{about}: {report:?}");
            if loss == Loss::Gone && !names_nobody && !by_the_upkeep {
                assert_eq!(states(&report), [], "{about}: {report:?}");
                assert_eq!(
                    report.detail,
                    "a file of qtool stays locked for qother, which was not released"
                );
                assert_eq!(place.settled(&bench.was, &about), ["qother"]);
            } else {
                assert_eq!(states(&report), [("qtool", QUARANTINE_FAILED)], "{about}");
                let lost = "the record of the locks was lost";
                let why = match (loss, by_the_upkeep) {
                    (Loss::Gone, true) => lost.to_string(),
                    (Loss::Gone, false) => format!("{FOR_WHOM_IS_NOT_KNOWN}: {lost}"),
                    _ => "the record of the locks could not be read: ".to_string(),
                };
                assert!(
                    report.files[0].detail.starts_with(&why),
                    "{about}: {report:?}"
                );
                assert!(!report.files[0].detail.contains(['/', '\\']), "{report:?}");
                loss.mend(place);
                assert_eq!(place.settled(&bench.was, &about), ["qtool", "qother"]);
            }
            let report = place.revert("ann", &["qtool"]);
            assert_eq!(report.count(QUARANTINE_FAILED), 0, "{about}: {report:?}");
            assert_eq!(place.settled(&bench.was, &about), ["qother"]);
            bench.ends_as_it_was();
        }
    }
}

/// The same for orders that come to the file by a place of the plans: none of
/// them changes it, and each says why.
#[test]
fn a_ledger_that_cannot_be_read_in_the_step_is_not_one_without_entries() {
    let why = "the record of the locks could not be read: ";
    for loss in LOSSES.into_iter().filter(|loss| loss.is_here()) {
        for order in ["upkeep", "revert", "apply", "verify"] {
            let about = format!("{loss:?}, {order}");
            let bench = Bench::new();
            let place = &bench.place;
            place.apply("ann", &["qtool", "qother"]);
            let is_done = AtomicBool::new(false);
            let lose = |_: &Path| {
                if !is_done.swap(true, Ordering::SeqCst) {
                    loss.strike(place);
                }
            };
            let hooks = Hooks {
                before_open: &lose,
                before_change: &|_| {},
                given_up: &AtomicBool::new(false),
            };
            let ask = |action| {
                let request = place.request("ann", action, &["qthird"]);
                place.with(&hooks, |context| run(&request, context))
            };
            let report = match order {
                "upkeep" => place.with(&hooks, release_unconfirmed),
                "revert" => ask(AgentQuarantineAction::Revert),
                "apply" => ask(AgentQuarantineAction::Apply),
                _ => ask(AgentQuarantineAction::Verify),
            };
            assert!(is_done.load(Ordering::SeqCst), "{about}");
            assert!(place.state(0).is_locked, "{about}: {report:?}");
            if loss == Loss::Gone {
                continue;
            }
            let said = format!("{report:?}");
            assert!(order == "verify" || said.contains(why), "{about}: {said}");
            loss.mend(place);
            assert_eq!(place.settled(&bench.was, &about), ["qtool", "qother"]);
            bench.ends_as_it_was();
        }
    }
}

/// The release of everything is for all who hold a file: it needs no ledger.
#[test]
fn a_release_of_everything_goes_on_without_the_ledger() {
    for loss in LOSSES.into_iter().filter(|loss| loss.is_here()) {
        let bench = Bench::new();
        let place = &bench.place;
        place.apply("ann", &["qtool", "qother"]);
        let report = that_loses_it(place, loss, || place.revert_all());
        assert_eq!(place.state(0), bench.was, "{loss:?}: {report:?}");
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{loss:?}: {report:?}");
        loss.mend(place);
        bench.ends_as_it_was();
    }
}

/// The entry of a lock was written, and then the ledger cannot be read: that
/// is no word of a release. The lock and its entry stay.
#[test]
fn a_lock_whose_ledger_cannot_be_read_again_stays() {
    for loss in LOSSES.into_iter().filter(|loss| loss.is_here()) {
        for before in [&[][..], &["qother"]] {
            let about = format!("{loss:?}, locked before for {before:?}");
            let bench = Bench::new();
            let place = &bench.place;
            place.apply("bob", before);
            let hooks = Hooks {
                before_open: &|_| {},
                before_change: &|_| loss.strike(place),
                given_up: &AtomicBool::new(false),
            };
            let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool"]);
            let report = place.with(&hooks, |context| run(&request, context));
            if loss == Loss::Gone {
                // Without an entry only what was locked before stays so.
                assert_eq!(place.state(0).is_locked, !before.is_empty(), "{about}");
                loss.mend(place);
                continue;
            }
            assert_eq!(
                states(&report),
                [("qtool", QUARANTINE_LOCKED)],
                "{report:?}"
            );
            loss.mend(place);
            let mut agents = before.to_vec();
            agents.push("qtool");
            assert_eq!(place.settled(&bench.was, &about), agents);
            bench.ends_as_it_was();
        }
    }
}

/// One of the two files of the ledger is lost: nobody notices, no copy is kept
/// of it, and the next order writes it again.
#[test]
fn a_ledger_with_one_file_left_is_whole() {
    for loss in LOSSES.into_iter().filter(|loss| loss.is_here()) {
        for number in 0..2 {
            let about = format!("{loss:?}, file {number}");
            let bench = Bench::new();
            let place = &bench.place;
            place.apply("ann", &["qtool", "qother"]);
            let files = place.ledger().files();
            let written = std::fs::read(&files[0]).expect("the ledger");
            loss.strike_one(&files[number]);
            let (ledger, error) = place.ledger().read();
            assert_eq!((ledger.lost_one, error), (false, None), "{about}");
            let report = place.ask("ann", AgentQuarantineAction::Verify, &["qtool"]);
            assert_eq!(states(&report), [("qtool", QUARANTINE_LOCKED)], "{about}");
            assert_eq!(report.detail, "", "{about}");
            if loss != Loss::AFolderInItsPlace {
                // Nothing is new, and both have it again.
                let report = place.apply("ann", &["qtool", "qother"]);
                assert_eq!(report.detail, "", "{about}");
                for file in &files {
                    assert_eq!(std::fs::read(file).ok().as_ref(), Some(&written), "{about}");
                }
                loss.strike_one(&files[number]);
            }
            let report = place.revert("ann", &["qtool"]);
            let not_kept = loss == Loss::AFolderInItsPlace && number == 0;
            assert_eq!(
                report.detail.contains(NOT_KEPT),
                not_kept,
                "{about}: {report:?}"
            );
            assert!(place.state(0).is_locked, "{about}: {report:?}");
            let report = place.revert_all();
            assert_eq!(report.count(QUARANTINE_OPEN), 1, "{about}: {report:?}");
            assert_eq!(place.state(0), bench.was, "{about}");
            let folder = files[0].parent().expect("its folder");
            let entries = std::fs::read_dir(folder).expect("its entries");
            let names = entries.map(|entry| entry.expect("an entry").file_name());
            let is_a_copy = |name: &std::ffi::OsString| {
                let name = name.to_string_lossy();
                name.contains("unreadable") && !files[1].ends_with(&*name)
            };
            assert_eq!(names.filter(is_a_copy).count(), 0, "{about}");
        }
    }
}

/// Whatever byte of its text is changed, it is not believed, or it says what
/// it said. An earlier version reads the same text, and one that version wrote
/// is read.
#[test]
fn a_ledger_with_a_changed_byte_is_not_believed() {
    let bench = Bench::of(2);
    let place = &bench.place;
    place.apply("ann", &["qtool", "qother"]);
    let (ledger, _) = place.ledger().read();
    assert_eq!(ledger.entries.len(), 2);
    let text = text_of(&ledger).expect("its text");
    assert_eq!(std::fs::read(place.ledger().file()).expect("it"), text);
    assert_eq!(Ledger::parsed(&text).as_ref(), Ok(&ledger));
    let mut refused = 0;
    for at in 0..text.len() {
        for byte in [text[at] ^ 1, text[at] ^ 0x20, b'7', b' ', 0] {
            let mut damaged = text.clone();
            damaged[at] = byte;
            match Ledger::parsed(&damaged) {
                Ok(read) => assert_eq!(read, ledger, "{at}: {byte}"),
                Err(_) => refused += 1,
            }
        }
        assert!(Ledger::parsed(&text[..at]).is_err(), "cut at {at}");
    }
    assert!(refused > 4 * text.len(), "{refused} of {}", text.len());
    let of_an_earlier_version = serde_json::to_vec_pretty(&ledger).expect("a text");
    assert_eq!(Ledger::parsed(&of_an_earlier_version), Ok(ledger.clone()));
    let as_it_reads = serde_json::from_slice::<Ledger>(&text);
    assert_eq!(as_it_reads.expect("it is read"), ledger);
}

/// The second file cannot be written, or the first, or neither can: the second
/// says what the first does or is not there, and what is there is not lost
/// for it.
#[test]
fn the_second_file_of_the_ledger_says_what_the_first_does() {
    const NO_SECOND: Fault = |at| {
        let is_it = at == "ledger.json.unreadable.second";
        is_it.then(|| std::io::Error::from_raw_os_error(IS_FULL))
    };
    const NO_FIRST: Fault =
        |at| (at == "ledger.json").then(|| std::io::Error::from_raw_os_error(IS_FULL));
    const NEITHER: Fault = |at| (at == "write").then(|| std::io::Error::from_raw_os_error(IS_FULL));
    for (what, fault) in [
        ("second", NO_SECOND),
        ("first", NO_FIRST),
        ("either", NEITHER),
    ] {
        for is_lost_afterwards in [false, true] {
            let about = format!("{what} not written, the first lost: {is_lost_afterwards}");
            let bench = Bench::of(2);
            let place = &bench.place;
            let image = Place {
                by_image: true,
                ..place.clone()
            };
            image.apply("ann", &["qtool"]);
            let faulty = Place {
                fault,
                ..place.clone()
            };
            let report = faulty.apply("ann", &["qtool"]);
            let is_written = what == "second";
            assert_eq!(place.state(1).is_locked, is_written, "{about}: {report:?}");
            let files = place.ledger().files();
            let texts = files.each_ref().map(|file| std::fs::read(file).ok());
            let second = texts[0].clone().filter(|_| !is_written);
            assert!(
                texts[0].is_some() && texts[1] == second,
                "{about}: {report:?}"
            );
            if is_lost_afterwards {
                std::fs::remove_file(&files[0]).expect("lost");
            }
            assert_eq!(place.ledger().is_lost(), is_lost_afterwards && is_written);
            for number in 0..2 {
                assert!(place.state(number).is_locked || !is_written, "{about}");
            }
            let report = place.revert_all();
            assert_eq!(report.count(QUARANTINE_FAILED), 0, "{about}: {report:?}");
            for number in 0..2 {
                assert_eq!(place.state(number), bench.was, "{about}: {report:?}");
            }
        }
    }
}

/// The first file can be neither read nor replaced while orders are at work,
/// and is there again afterwards: nothing was locked meanwhile, neither file
/// says otherwise, and the ledger is not taken for lost, whether the second
/// was whole or not.
#[test]
fn a_ledger_that_was_out_of_reach_for_a_while_is_what_it_was() {
    for is_whole in [true, false] {
        let about = format!("the second file whole: {is_whole}");
        let bench = Bench::of(2);
        let place = &bench.place;
        let image = Place {
            by_image: true,
            ..place.clone()
        };
        image.apply("ann", &["qtool"]);
        let [first, second] = place.ledger().files();
        let written = std::fs::read(&first).expect("the ledger");
        let aside = place.root.join("aside");
        // The first order has read it by then.
        let hidden = |_: &Path| {
            if aside.exists() {
                return;
            }
            std::fs::rename(&first, &aside).expect("out of reach");
            std::fs::create_dir(&first).expect("a folder");
            if !is_whole {
                std::fs::write(&second, "{ not json").expect("damaged");
            }
        };
        let hooks = Hooks {
            before_open: &hidden,
            before_change: &|_| {},
            given_up: &AtomicBool::new(false),
        };
        let request = place.request("ann", AgentQuarantineAction::Apply, &["qtool", "qother"]);
        for _ in 0..2 {
            let report = place.with(&hooks, |context| run(&request, context));
            assert_eq!(place.state(1), bench.was, "{about}: {report:?}");
        }
        assert!(aside.exists(), "{about}");
        std::fs::remove_dir(&first).expect("no folder");
        std::fs::rename(&aside, &first).expect("in reach again");
        if is_whole {
            assert_eq!(std::fs::read(&second).expect("it"), written, "{about}");
        }
        let copy = first.with_file_name("ledger.json.unreadable");
        assert!(!copy.exists(), "{about}: no copy is kept");
        let report = place.ask("ann", AgentQuarantineAction::Verify, &["qtool"]);
        assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{about}: {report:?}");
        let report = place.revert_all();
        assert_eq!(report.count(QUARANTINE_FAILED), 0, "{about}: {report:?}");
        for number in 0..2 {
            assert_eq!(place.state(number), bench.was, "{about}: {report:?}");
        }
    }
}

/// The lines of the log of this thread.
#[derive(Clone, Default)]
struct Lines(Arc<undeadlock::CustomDashMap<usize, String>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(bytes).into_owned();
        self.0.insert(self.0.len(), line);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log has the whole error, with the folder, once: again only after the
/// ledger was written, or when it is another error.
#[test]
fn the_log_has_an_error_of_the_ledger_once() {
    let bench = Bench::of(2);
    // A second one alive: tracing then asks each subscriber about a line
    // that another thread reaches first, not that thread alone.
    let _second = tracing::Dispatch::new(tracing_subscriber::registry());
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let with = |fault: Fault| Place {
            fault,
            ..bench.place.clone()
        };
        let (another_account, is_full) = (with(FAULTS[0].0), with(FAULTS[5].0));
        for _ in 0..3 {
            another_account.apply("ann", &["qtool"]);
            another_account.ask("ann", AgentQuarantineAction::Verify, &["qtool"]);
        }
        let folder = bench.place.ledger().file();
        let folder = folder.parent().expect("its folder").to_string_lossy();
        assert_eq!(lines.0.len(), 1);
        let line = lines.0.get(&0).expect("a line").value().clone();
        assert!(line.contains(" WARN "), "{line}");
        assert!(line.contains(&*folder), "{line}");
        assert!(line.contains("are not this account's alone"), "{line}");
        for _ in 0..3 {
            is_full.apply("ann", &["qtool"]);
            another_account.apply("ann", &["qtool"]);
        }
        assert_eq!(lines.0.len(), 2, "one for each error");
        bench.place.apply("ann", &["qtool"]);
        assert_eq!(lines.0.len(), 2, "none when it is well");
        for _ in 0..3 {
            another_account.apply("ann", &["qtool"]);
        }
        assert_eq!(lines.0.len(), 3, "it was written since");
    });
    bench.ends_as_it_was();
}
