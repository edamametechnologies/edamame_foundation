//! Random orders and random acts of the users, on files this test creates.
//! After each release the files are compared with what the report says. At
//! the end, once everything is back and released, every program of the agents
//! runs as before the first lock, and no other file ever changed.
//!
//! `QUARANTINE_TEST_SEEDS` (how many sequences), `QUARANTINE_TEST_SEED` (this
//! one, with every step told), `QUARANTINE_TEST_FIRST`, `QUARANTINE_TEST_STEPS`,
//! `QUARANTINE_TEST_ACTS` (which acts beside the common ones, see
//! [`World::act_more`]), `QUARANTINE_TEST_ALONE` (no two orders at once).

use super::*;
use crate::process_control::agent_quarantine::at_once_tests::Random;
use std::fs::File;
use std::sync::atomic::Ordering;

/// A file the test made, followed by an open descriptor wherever it goes.
struct Followed {
    file: File,
    made_at: PathBuf,
    bits: u32,
    of: Of,
    is_copy: bool,
    /// A copy of a locked file without the mark: nothing says that it is
    /// locked.
    is_lost: bool,
    /// Its owner took the mark off while it was locked: only the ledger says
    /// that it is.
    has_no_mark: bool,
}

/// Whose program a file is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Of {
    Qtool,
    Other,
    /// Both agents may be locked by it.
    Both,
    Nobody,
}

impl Followed {
    fn bits(&self) -> u32 {
        self.file.metadata().unwrap().mode() & 0o111
    }

    fn is_there(&self) -> bool {
        self.file.metadata().unwrap().nlink() > 0
    }

    /// Whether it still is where the test put it.
    fn is_at_its_path(&self) -> bool {
        let number = self.file.metadata().unwrap().ino();
        std::fs::symlink_metadata(&self.made_at).is_ok_and(|now| now.ino() == number)
    }
}

struct World {
    machine: Machine,
    homes: Vec<PathBuf>,
    files: Vec<Followed>,
    /// Folders moved away, and where they belong.
    away: Vec<(PathBuf, PathBuf)>,
    random: Random,
    says: bool,
    made: usize,
    acts: String,
    at_once: bool,
    /// The order after this many changes ends with its process.
    ends_after: Cell<Option<usize>>,
    /// The ledger is lost inside the next order.
    loss: Cell<Option<Loss>>,
    /// It was lost once: a file is found by its mark then, or by nothing.
    has_lost: Cell<bool>,
    /// Without it, a file that left its folder is not found.
    finds_by_number: bool,
}

/// How the ledger is lost, and when.
#[derive(Clone, Copy, Debug)]
struct Loss {
    /// It is removed, cut, or made unreadable.
    how: usize,
    /// How much is left of it, in hundredths.
    left: usize,
    /// Before this change of a file, or before this file is opened.
    after: usize,
    on_a_change: bool,
    /// Which of its two files; both when there is no such one.
    file: usize,
}

impl Loss {
    /// Whether there was one to lose, and no file of it is whole now.
    fn comes(&self, place: &LedgerPlace) -> bool {
        let mut had_one = false;
        for (number, file) in place.files().iter().enumerate() {
            let Ok(mut text) = std::fs::read(file) else {
                continue;
            };
            had_one = true;
            if self.file < 2 && self.file != number {
                continue;
            }
            match self.how {
                0 => drop(std::fs::remove_file(file)),
                1 => {
                    text.truncate(text.len() * self.left / 100);
                    std::fs::write(file, text).unwrap();
                }
                _ => std::fs::write(file, [0; 40]).unwrap(),
            }
        }
        had_one && place.is_lost()
    }
}

impl World {
    fn new(seed: u64, says: bool) -> Self {
        let machine = Machine::new();
        let homes = vec![machine.home(), machine.root.join("homes/bob")];
        std::fs::remove_dir_all(machine.root.join("homes")).unwrap();
        let shared = machine.root.join("opt/qtool/bin");
        let for_all = || {
            let place = format!("{}/*", shared.display());
            entry(&[&place], &[], &["/opt/qtool/bin/"])
        };
        machine.add_plan(
            "qtool",
            vec![
                entry(
                    &[
                        "~/.qtool/packages/*/bin/qtool",
                        "~/.local/share/qtool/versions/*",
                    ],
                    &["qtool"],
                    &["/.qtool/packages/", "/share/qtool/versions/"],
                ),
                for_all(),
            ],
        );
        machine.add_plan(
            "other",
            vec![
                entry(&["~/.other/bin/*"], &["other"], &["/.other/bin/"]),
                for_all(),
            ],
        );
        let mut world = Self {
            machine,
            homes,
            files: Vec::new(),
            away: Vec::new(),
            random: Random::new(seed),
            says,
            made: 0,
            acts: std::env::var("QUARANTINE_TEST_ACTS").unwrap_or("omwkcbl".to_string()),
            at_once: std::env::var("QUARANTINE_TEST_ALONE").is_err(),
            ends_after: Cell::new(None),
            loss: Cell::new(None),
            has_lost: Cell::new(false),
            finds_by_number: false,
        };
        for home in world.homes.clone() {
            std::fs::create_dir_all(home.join(".local/bin")).unwrap();
            for (place, of) in [
                (".local/share/qtool/versions/1.0.0", Of::Qtool),
                (
                    ".local/share/qtool/versions/native/vendor/qtool-native",
                    Of::Qtool,
                ),
                (".qtool/packages/1/bin/qtool", Of::Qtool),
                (".other/bin/other", Of::Other),
            ] {
                world.make(&home.join(place), 0o755, of);
            }
            world.make(&home.join(".local/bin/hello"), 0o755, Of::Nobody);
            world.make(&home.join("work/build.sh"), 0o750, Of::Nobody);
            symlink(
                home.join(".local/share/qtool/versions/1.0.0"),
                home.join(".local/bin/qtool"),
            )
            .unwrap();
        }
        world.make(&shared.join("qtool"), 0o755, Of::Both);
        world.make(&shared.join("qtool-helper"), 0o711, Of::Both);
        let third = world.machine.root.join("opt/third/bin/third");
        world.make(&third, 0o755, Of::Nobody);
        world.finds_by_number = super::away::finds_by_number(&third);
        world
    }

    fn make(&mut self, at: &Path, mode: u32, of: Of) {
        // Another file than the one that is there, as an updater does.
        self.made += 1;
        let new = at.with_file_name(format!(".new-{}", self.made));
        script(&new, mode);
        std::fs::rename(&new, at).unwrap();
        self.files.push(Followed {
            file: File::open(at).unwrap(),
            made_at: at.to_path_buf(),
            bits: mode & 0o111,
            of,
            is_copy: false,
            is_lost: false,
            has_no_mark: false,
        });
    }

    fn say(&self, what: impl FnOnce() -> String) {
        if self.says {
            println!("  - {}", what());
        }
    }

    /// A program of an agent that is where it was put.
    fn some_program(&mut self) -> Option<(usize, PathBuf)> {
        let is_one =
            |file: &Followed| file.of != Of::Nobody && file.is_there() && file.is_at_its_path();
        let there: Vec<usize> = (0..self.files.len())
            .filter(|at| is_one(&self.files[*at]))
            .collect();
        let at = *there.get(self.random.below(there.len().max(1)))?;
        Some((at, self.files[at].made_at.clone()))
    }

    /// Further acts: `o` a file is moved out of its folder, `m` its owner
    /// takes the mark off, `d` the ledger has other device numbers, as after a
    /// start of the machine, `w` the ledger cannot be written for a time, `k`
    /// a process ends between its ledger and the file, `c` a copy with its
    /// mark, `b` the clock goes back, `l` the ledger is lost inside the next
    /// order.
    fn act_more(&mut self) {
        let which = self.random.below(self.acts.len());
        match self.acts.as_bytes()[which] {
            b'o' => {
                if let Some((at, path)) = self.some_program() {
                    self.made += 1;
                    let home = self.homes.iter().find(|home| path.starts_with(home));
                    let Some(home) = home.cloned() else { return };
                    let to = home.join(format!("old/file-{}", self.made));
                    self.say(|| format!("move out {} to {}", path.display(), to.display()));
                    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                    std::fs::rename(&path, &to).unwrap();
                    self.files[at].made_at = to;
                }
            }
            b'm' => {
                if let Some((at, path)) = self.some_program() {
                    self.say(|| format!("no mark {}", path.display()));
                    self.files[at].is_lost = self.files[at].is_copy;
                    self.files[at].has_no_mark = self.files[at].bits() == 0;
                    if mark(&path).is_some() {
                        attribute_removed(&path);
                    }
                }
            }
            b'd' => {
                let file = self.machine.ledger().file();
                let Ok(text) = std::fs::read_to_string(&file) else {
                    return;
                };
                let Ok(mut ledger) = serde_json::from_str::<serde_json::Value>(&text) else {
                    return;
                };
                self.say(|| "other device numbers".to_string());
                // As an earlier version wrote it.
                ledger.as_object_mut().unwrap().remove("sum");
                for entry in ledger["entries"].as_array_mut().unwrap() {
                    entry["device"] = (entry["device"].as_u64().unwrap() + 1_000).into();
                }
                std::fs::write(&file, serde_json::to_vec_pretty(&ledger).unwrap()).unwrap();
            }
            b'w' => {
                let folder = self.machine.root.join("private/agent-quarantine");
                let new = folder.join("ledger.json.new");
                if new.join("x").is_dir() {
                    self.say(|| "the ledger can be written again".to_string());
                    std::fs::remove_dir_all(&new).unwrap();
                } else if folder.is_dir() {
                    self.say(|| "the ledger cannot be written".to_string());
                    let _ = std::fs::remove_file(&new);
                    std::fs::create_dir_all(new.join("x")).unwrap();
                }
            }
            b'k' => {
                let after = self.random.below(4);
                self.say(|| format!("the next order ends at its change {after}"));
                self.ends_after.set(Some(after));
            }
            b'c' => {
                if let Some((at, path)) = self.some_program() {
                    self.made += 1;
                    let to = path.with_file_name(format!("copy-{}", self.made));
                    self.say(|| format!("copy {} to {}", path.display(), to.display()));
                    copied(&path, &to);
                    self.say(|| format!("the copy has {:?}", mark(&to)));
                    let (bits, of) = (self.files[at].bits, self.files[at].of);
                    // What the file had is in no record once the ledger was
                    // lost and its owner took the mark off: a mark that is
                    // written after that says that it had nothing.
                    let source = &self.files[at];
                    let has_no_record =
                        source.is_lost || (self.has_lost.get() && source.has_no_mark);
                    let is_lost = mode(&to) & 0o111 == 0 && (mark(&to).is_none() || has_no_record);
                    self.files.push(Followed {
                        file: File::open(&to).unwrap(),
                        made_at: to,
                        bits,
                        of,
                        is_copy: true,
                        is_lost,
                        has_no_mark: false,
                    });
                }
            }
            b'l' => {
                let loss = Loss {
                    how: self.random.below(3),
                    left: self.random.below(100),
                    after: self.random.below(4),
                    on_a_change: self.random.below(2) == 0,
                    file: self.random.below(4),
                };
                self.say(|| format!("the ledger will be lost: {loss:?}"));
                self.loss.set(Some(loss));
            }
            _ => {
                self.say(|| "the clock goes back 60 hours".to_string());
                self.machine.now.set(self.machine.now.get() - 60 * HOUR);
            }
        }
    }

    /// The images of the programs a home has.
    fn images(&self, home: &Path) -> Vec<String> {
        self.files
            .iter()
            .filter(|file| file.made_at.starts_with(home) && file.made_at.exists())
            .map(|file| file.made_at.display().to_string())
            .take(64)
            .collect()
    }

    /// Several orders at the same time; one time in two their callers stop
    /// waiting on the way.
    fn orders_at_once(&mut self) {
        let count = 2 + self.random.below(3);
        let orders: Vec<(usize, AgentQuarantineRequest)> = (0..count)
            .map(|_| {
                let which = self.random.below(10);
                let home = self.homes[self.random.below(2)].clone();
                let agents = match self.random.below(3) {
                    0 => list(&["qtool"]),
                    1 => list(&["other"]),
                    _ => list(&["qtool", "other"]),
                };
                let request = AgentQuarantineRequest {
                    agents,
                    action: match which {
                        0..=5 => AgentQuarantineAction::Apply,
                        6 => AgentQuarantineAction::Verify,
                        _ => AgentQuarantineAction::Revert,
                    },
                    home: home.to_string_lossy().into_owned(),
                    images: self.images(&home),
                };
                let of_all = which == 9;
                (which, if of_all { everything() } else { request })
            })
            .collect();
        let leaves = (self.random.below(2) == 0).then(|| self.random.below(3_000) as u64);
        let loss = self.loss.take();
        let loss = loss.map(|loss| (loss, self.random.below(6_000) as u64));
        let has_lost = AtomicBool::new(self.has_lost.get());
        self.say(|| {
            let orders = orders
                .iter()
                .map(|(which, request)| (*which, request.action, request.agents.join("+")));
            let orders: Vec<_> = orders.collect();
            format!("at once: {orders:?}, {leaves:?}, {loss:?}")
        });
        let given_up = AtomicBool::new(false);
        let gate = std::sync::Barrier::new(count);
        let (setting, homes) = (self.machine.setting(), &self.homes);
        std::thread::scope(|scope| {
            if let Some(after) = leaves {
                let given_up = &given_up;
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_micros(after));
                    given_up.store(true, Ordering::SeqCst);
                });
            }
            if let Some((loss, after)) = loss {
                let (ledger, has_lost) = (self.machine.ledger(), &has_lost);
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_micros(after));
                    has_lost.fetch_or(loss.comes(&ledger), Ordering::SeqCst);
                });
            }
            for (which, request) in &orders {
                let (setting, given_up, gate) = (setting.clone(), &given_up, &gate);
                scope.spawn(move || {
                    gate.wait();
                    let homes = || homes.clone();
                    let context = context_of(&setting, &homes, given_up, &|_| {}, &|_| {});
                    if *which == 8 {
                        release_unconfirmed(&context)
                    } else {
                        run(request, &context)
                    }
                });
            }
        });
        self.has_lost.set(has_lost.into_inner());
    }

    fn act(&mut self) {
        if !self.acts.is_empty() && self.random.below(4) == 0 {
            return self.act_more();
        }
        match self.random.below(9) {
            // An update: another file at the path.
            0 => {
                if let Some((at, path)) = self.some_program() {
                    self.say(|| format!("update {}", path.display()));
                    let of = self.files[at].of;
                    self.make(&path, 0o755, of);
                }
            }
            1 => {
                if let Some((_, path)) = self.some_program() {
                    self.say(|| format!("remove {}", path.display()));
                    std::fs::remove_file(&path).unwrap();
                }
            }
            // The file gets another name in its folder.
            2 => {
                if let Some((at, path)) = self.some_program() {
                    self.made += 1;
                    let to = path.with_file_name(format!("moved-{}", self.made));
                    self.say(|| format!("move {} to {}", path.display(), to.display()));
                    std::fs::rename(&path, &to).unwrap();
                    self.files[at].made_at = to;
                }
            }
            3 => {
                if let Some((at, path)) = self.some_program() {
                    self.say(|| format!("chmod +x {}", path.display()));
                    set_mode(&path, 0o644 | self.files[at].bits);
                }
            }
            4 => {
                if let Some((_, path)) = self.some_program() {
                    self.made += 1;
                    let to = path.with_file_name(format!("name-{}", self.made));
                    self.say(|| format!("second name {} {}", path.display(), to.display()));
                    std::fs::hard_link(&path, &to).unwrap();
                }
            }
            // A folder goes away, and may be replaced by another.
            5 | 6 => self.goes_away(),
            7 => {
                if !self.away.is_empty() {
                    let at = self.random.below(self.away.len());
                    self.back(at);
                }
            }
            _ => {
                let hours = [1u64, 1, 30, 100][self.random.below(4)];
                self.say(|| format!("{hours} hours"));
                self.machine.now.set(self.machine.now.get() + hours * HOUR);
            }
        }
    }

    fn goes_away(&mut self) {
        if self.away.len() >= 2 {
            return;
        }
        let home = self.homes[self.random.below(2)].clone();
        let folder = match self.random.below(4) {
            0 => home,
            1 => home.join(".local/share"),
            2 => home.join(".qtool/packages/1"),
            _ => self.machine.root.join("opt/qtool"),
        };
        let is_near =
            |other: &PathBuf| other.starts_with(&folder) || folder.starts_with(other.as_path());
        if folder.is_dir() && !self.away.iter().any(|(_, from)| is_near(from)) {
            self.made += 1;
            let to = self.machine.root.join(format!("away-{}", self.made));
            self.say(|| format!("{} goes away", folder.display()));
            std::fs::rename(&folder, &to).unwrap();
            self.away.push((to, folder));
        }
    }

    fn back(&mut self, at: usize) {
        let (from, to) = self.away.remove(at);
        self.say(|| format!("{} is back", to.display()));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::rename(from, to).unwrap();
    }

    fn order(&mut self) -> Result<(), String> {
        if self.at_once && self.random.below(3) > 0 {
            self.orders_at_once();
            return Ok(());
        }
        let which = self.random.below(10);
        let agent = ["qtool", "qtool", "other"][self.random.below(3)];
        let home = self.homes[self.random.below(2)].clone();
        let images = if which.is_multiple_of(2) {
            self.images(&home)
        } else {
            Vec::new()
        };
        let request = |action| AgentQuarantineRequest {
            agents: list(&[agent]),
            action,
            home: home.to_string_lossy().into_owned(),
            images: images.clone(),
        };
        if self.ends_after.get().is_some() {
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.ask(&request(AgentQuarantineAction::Apply))
            }));
            self.ends_after.set(None);
            self.say(|| format!("an order for {agent} ended by itself: {}", ended.is_err()));
            return Ok(());
        }
        let (what, report) = match which {
            0..=4 => ("apply", self.ask(&request(AgentQuarantineAction::Apply))),
            5 => ("verify", self.ask(&request(AgentQuarantineAction::Verify))),
            6 | 7 => ("revert", self.ask(&request(AgentQuarantineAction::Revert))),
            8 => ("upkeep", self.with(release_unconfirmed)),
            _ => ("revert_all", self.ask(&everything())),
        };
        self.say(|| {
            let rows = report
                .files
                .iter()
                .map(|file| format!("\n      {} {} {:?}", file.state, file.path, file.detail));
            let rows: String = rows.collect();
            let (home, images) = (home.display(), images.len());
            format!(
                "{what} {agent} {home} images {images}: {}{rows}",
                report.detail
            )
        });
        self.is_what_was_told(what, agent, &home, &report)
    }

    /// What a row says of a file is so, and where a release says that nothing
    /// is left, nothing of the agent is locked.
    fn is_what_was_told(
        &self,
        what: &str,
        agent: &str,
        home: &Path,
        report: &AgentQuarantineReport,
    ) -> Result<(), String> {
        for file in &report.files {
            let Ok(now) = std::fs::metadata(&file.path) else {
                continue;
            };
            let bits = now.mode() & 0o111;
            if file.state == QUARANTINE_LOCKED && bits != 0 {
                return Err(format!("{what}: told as locked, and runs: {}", file.path));
            }
            if file.says(QUARANTINE_RELEASED) && bits == 0 {
                return Err(format!(
                    "{what}: told as released, and does not run: {}",
                    file.path
                ));
            }
        }
        let is_left = report.files.iter().any(|file| {
            [QUARANTINE_FAILED, QUARANTINE_LOCKED].contains(&file.state.as_str())
                || file.says(QUARANTINE_AWAY)
        });
        if !matches!(what, "revert" | "revert_all") || !report.measured || is_left {
            return Ok(());
        }
        let asked = if agent == "other" {
            Of::Other
        } else {
            Of::Qtool
        };
        for file in &self.files {
            let is_asked = file.of != Of::Nobody
                && !file.is_copy
                && self.is_followed(file)
                && (what == "revert_all" || file.of == asked)
                // Without a word in the ledger, another home is not looked at.
                && (!self.has_lost.get()
                    || (self.is_found_by_its_mark(file)
                        && file.is_at_its_path()
                        && (what == "revert_all" || file.made_at.starts_with(home))));
            if is_asked && file.is_there() && file.bits() == 0 {
                return Err(format!(
                    "{what}: nothing is left, says the report ({:?}), and {} is locked",
                    report.detail,
                    file.made_at.display()
                ));
            }
        }
        Ok(())
    }

    fn is_followed(&self, file: &Followed) -> bool {
        self.finds_by_number || !file.made_at.to_string_lossy().contains("/old/")
    }

    /// Whether a mark is on the file, where the plans of the agents lead to.
    fn is_found_by_its_mark(&self, file: &Followed) -> bool {
        let at = file.made_at.to_string_lossy();
        let is_nowhere = ["/vendor/", "/old/"]
            .iter()
            .any(|folder| at.contains(folder))
            || (at.contains("/.qtool/") && !(at.ends_with("/qtool") && file.is_at_its_path()));
        !is_nowhere && !file.has_no_mark
    }

    fn with<T>(&self, call: impl FnOnce(&Context) -> T) -> T {
        let ledger = self.machine.ledger();
        let loses = |on_a_change: bool| match self.loss.get() {
            Some(loss) if loss.on_a_change != on_a_change => {}
            Some(Loss { after: 0, .. }) => {
                let came = self.loss.take().unwrap().comes(&ledger);
                self.has_lost.set(self.has_lost.get() || came);
            }
            Some(loss) => self.loss.set(Some(Loss {
                after: loss.after - 1,
                ..loss
            })),
            None => {}
        };
        let ends = |_: &Path| {
            loses(true);
            match self.ends_after.get() {
                Some(0) => std::panic::resume_unwind(Box::new(())),
                Some(left) => self.ends_after.set(Some(left - 1)),
                None => {}
            }
        };
        let given_up = AtomicBool::new(false);
        let setting = self.machine.setting();
        let homes = || self.homes.clone();
        call(&context_of(
            &setting,
            &homes,
            &given_up,
            &|_| loses(false),
            &ends,
        ))
    }

    fn ask(&self, request: &AgentQuarantineRequest) -> AgentQuarantineReport {
        self.with(|context| run(request, context))
    }

    fn others_are_as_they_were(&self) -> Result<(), String> {
        for file in self.files.iter().filter(|file| file.of == Of::Nobody) {
            if file.bits() != file.bits {
                return Err(format!("{} changed", file.made_at.display()));
            }
        }
        Ok(())
    }

    /// The programs that do not run, and what the ledger has.
    fn what_is_locked(&self) -> String {
        let short = |path: &Path| {
            let below = path.strip_prefix(&self.machine.root).unwrap_or(path);
            below.display().to_string()
        };
        let locked = self.files.iter().filter(|file| file.bits() == 0);
        let locked: Vec<String> = locked.map(|file| short(&file.made_at)).collect();
        let ledger = self.machine.ledger().read().0;
        let of = |entry: &super::super::super::ledger::Entry| {
            format!(
                "{} for {}",
                short(Path::new(&entry.path)),
                entry.agents().join("+")
            )
        };
        let entries: Vec<String> = ledger.entries.iter().map(of).collect();
        let homes: Vec<String> = ledger
            .homes
            .iter()
            .map(|home| short(Path::new(home)))
            .collect();
        format!("    locked {locked:?}; the ledger has {entries:?}, homes {homes:?}")
    }

    fn run(&mut self, steps: usize) -> Result<(), String> {
        for _ in 0..steps {
            if self.random.below(5) < 3 {
                self.act();
            } else {
                self.order()?;
            }
            self.others_are_as_they_were()?;
            self.say(|| self.what_is_locked());
            for file in &mut self.files {
                file.has_no_mark &= file.bits() == 0;
            }
        }
        // Everything is back, and nobody locks any more.
        while !self.away.is_empty() {
            self.back(0);
        }
        self.ends_after.set(None);
        self.loss.set(None);
        let new = self
            .machine
            .root
            .join("private/agent-quarantine/ledger.json.new");
        if new.is_dir() {
            std::fs::remove_dir_all(&new).unwrap();
        }
        if self.random.below(2) == 0 {
            self.say(|| "the upkeep, 200 hours later".to_string());
            // One written under a clock that ran ahead counts from now, and
            // so does the wait after a loss.
            for _ in 0..2 {
                self.machine.now.set(self.machine.now.get() + 200 * HOUR);
                self.with(release_unconfirmed);
            }
        } else {
            self.say(|| "a release of everything at the end".to_string());
            self.ask(&everything());
        }
        self.others_are_as_they_were()?;
        // The upkeep looks for marks in the homes its ledger knows. One that
        // was away when everything was released is not among them, and a copy
        // a user made there is for the next release of everything.
        let homes = self.machine.ledger().read().0.homes;
        let is_known = |path: &Path| homes.iter().any(|home| path.starts_with(home));
        let is_left = |file: &Followed| {
            file.is_copy && file.is_there() && file.bits() == 0 && !is_known(&file.made_at)
        };
        if self.files.iter().any(is_left) {
            self.say(|| "a release of everything after it".to_string());
            self.ask(&everything());
        }
        for file in self.files.iter().filter(|file| file.bits() == 0) {
            let (at, ledger) = (&file.made_at, self.machine.ledger().file());
            self.say(|| {
                let has_ledger = ledger.exists();
                format!(
                    "at the end locked: {} {:?}, a ledger: {has_ledger}",
                    at.display(),
                    mark(at)
                )
            });
        }
        for file in &self.files {
            // A copy with its mark is found at the places of the plans only.
            let at = file.made_at.to_string_lossy();
            let is_nowhere = ["/vendor/", "/.qtool/", "/old/"]
                .iter()
                .any(|folder| at.contains(folder));
            let is_judged = file.of != Of::Nobody
                && file.is_there()
                && !file.is_lost
                && self.is_followed(file)
                && (!self.has_lost.get() || self.is_found_by_its_mark(file));
            if is_judged && !(file.is_copy && is_nowhere) && file.bits() != file.bits {
                return Err(format!(
                    "at the end {} has {:03o} and had {:03o}, its mark is {:?}; the ledger: {}",
                    file.made_at.display(),
                    file.bits(),
                    file.bits,
                    mark(&file.made_at),
                    self.machine.ledger_text()
                ));
            }
        }
        Ok(())
    }
}

/// A copy of a file with its mode and its mark.
pub(super) fn copied(from: &Path, to: &Path) {
    let keep_all = if cfg!(target_os = "macos") {
        "-p"
    } else {
        "-a"
    };
    let done = std::process::Command::new("cp")
        .arg(keep_all)
        .args([from, to])
        .status()
        .unwrap();
    assert!(done.success());
    // The `cp` of BusyBox copies the mode and leaves the mark out.
    #[cfg(target_os = "linux")]
    if let (Some(text), None) = (attribute_read(from), attribute_read(to)) {
        attribute_written(to, &text);
    }
}

/// What an order works with here: the homes of both users are listed.
fn context_of<'a>(
    setting: &Setting,
    homes: &'a dyn Fn() -> Vec<PathBuf>,
    given_up: &'a AtomicBool,
    before_open: &'a dyn Fn(&Path),
    before_change: &'a dyn Fn(&Path),
) -> Context<'a> {
    Context {
        platform: DesktopPlatform::current().unwrap(),
        plans: setting.plans.clone(),
        own_names: &|_| Vec::new(),
        folders: list(&["~/.local/bin"]),
        ledger: Some(setting.ledger.clone()),
        last_read: Default::default(),
        now: setting.now,
        own_image: None,
        homes,
        only_validated: false,
        given_up,
        before_open,
        before_change,
    }
}

#[test]
fn random_orders_and_acts_leave_every_program_as_it_was() {
    let number = |name: &str| {
        let text = std::env::var(name).ok()?;
        text.parse::<u64>().ok()
    };
    let steps = number("QUARANTINE_TEST_STEPS").unwrap_or(40) as usize;
    let one = number("QUARANTINE_TEST_SEED");
    let first = number("QUARANTINE_TEST_FIRST").unwrap_or(1);
    let seeds = match one {
        Some(seed) => seed..seed + 1,
        None => first..first + number("QUARANTINE_TEST_SEEDS").unwrap_or(15),
    };
    let count = seeds.end - seeds.start;
    let (mut wrong, mut lost) = (Vec::new(), 0);
    for seed in seeds {
        let mut world = World::new(seed, one.is_some());
        let result = world.run(steps);
        lost += usize::from(world.has_lost.get());
        if let Err(error) = result {
            println!("seed {seed}: {error:.900}");
            wrong.push(seed);
            if wrong.len() >= 12 {
                break;
            }
        }
    }
    println!(
        "{count} sequences, {lost} with a lost ledger, {} wrong: {wrong:?}",
        wrong.len()
    );
    assert!(wrong.is_empty());
}
