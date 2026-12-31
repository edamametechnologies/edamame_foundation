//! No link is followed on the way to a file that is checked, changed or
//! released: what a place names is resolved once, and opened as itself.

use super::*;
use program::{Way, OPENED, WAY};

/// Runs `test` with each way a folder is opened: by the one call, and walked
/// as on a system that does not have it.
fn each_way(test: impl Fn(Way)) {
    for way in [Way::AtOnce, Way::Walked] {
        WAY.set(way);
        test(way);
    }
    WAY.set(Way::AtOnce);
}

/// The lock, the check and the release are the same whichever way the folders
/// are opened.
#[test]
fn a_lock_is_the_same_whichever_way_its_folders_are_opened() {
    each_way(|_| {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        assert_eq!(
            only(&machine.apply(), &program),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
        );
        assert_eq!(start(&machine.command()), DENIED);
        assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
        assert_eq!(
            only(&machine.revert(), &program),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!(start(&machine.command()), Ok(Some(7)));
        assert!(matches!(
            program::open(&machine.version("none")),
            Err(NotOpened::Missing)
        ));
        assert!(matches!(
            program::open(&program.join("below a file")),
            Err(NotOpened::Missing)
        ));
    });
}

#[test]
fn a_path_with_a_link_on_the_way_is_not_opened() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let linked = machine.root.join("linked");
    symlink(machine.home(), &linked).unwrap();
    let below = linked.join(program.strip_prefix(machine.home()).unwrap());
    let versions = below.parent().unwrap().to_path_buf();
    let known = program::open(&program).unwrap().known();
    each_way(|way| {
        assert!(program::open(&program).is_ok());
        assert!(
            matches!(program::open(&below), Err(NotOpened::LinkOnTheWay)),
            "{:?}",
            way == Way::Walked
        );
        // The last folder is the link itself.
        assert!(matches!(
            program::open(&linked.join("x")),
            Err(NotOpened::LinkOnTheWay)
        ));
        assert!(program::names(&versions, 10).is_err());
        assert!(program::list(&versions, 10).is_empty());
        assert_eq!(program::folder_is_the_same(&versions, None, &known), None);
        assert!(!program::open(&program)
            .unwrap()
            .is_at(&below.to_string_lossy()));
        // The links of the system lead anywhere too.
        #[cfg(target_os = "linux")]
        assert!(matches!(
            program::open(&PathBuf::from(format!(
                "/proc/self/root{}",
                program.display()
            ))),
            Err(NotOpened::LinkOnTheWay)
        ));
    });
    // Without the refusal the link leads to the file.
    WAY.set(Way::Followed);
    assert!(program::open(&below).is_ok());
    WAY.set(Way::AtOnce);
}

/// The path the ledger holds is opened like any other: where a folder on it
/// was replaced by a link, what the link leads to is left as it is.
#[test]
fn a_link_on_a_path_of_the_ledger_is_not_followed() {
    use AgentQuarantineAction::{Apply, Revert, Verify};
    each_way(|_| {
        for (replaced, inside) in [
            (".local/share", "qtool/versions/1.0.0"),
            (".local/share/qtool", "versions/1.0.0"),
            (".local/share/qtool/versions", "1.0.0"),
        ] {
            let machine = Machine::new();
            let program = machine.version("1.0.0");
            machine.apply();
            let elsewhere = machine.root.join("elsewhere");
            let other = elsewhere.join(inside);
            script(&other, 0o755);
            let folder = machine.home().join(replaced);
            std::fs::rename(&folder, machine.root.join("kept")).unwrap();
            symlink(&elsewhere, &folder).unwrap();
            assert!(program.exists(), "the link leads to another file");
            for action in [Verify, Apply, Revert] {
                let report = machine.ask(action);
                assert_eq!(mode(&other), 0o755, "{action:?} {report:?}");
                assert_eq!(mark(&other), None);
                assert_eq!(report.count(QUARANTINE_OPEN) > 0, {
                    // The locked file itself, where the system finds it.
                    action == Revert && mode(&machine.root.join("kept").join(inside)) == 0o755
                });
            }
            script(&other, 0o600);
            machine.apply();
            machine.revert_all();
            assert_eq!(mode(&other), 0o600);
        }
    });
}

/// The link comes once the path was resolved and before it is opened, also
/// with the evidence of the agent in the path it leads to.
#[test]
fn a_link_that_comes_after_the_resolution_is_not_followed() {
    each_way(|_| {
        let machine = Machine::new();
        let folder = machine.home().join(".local/share/qtool");
        let elsewhere = machine.root.join("elsewhere/share/qtool");
        let other = elsewhere.join("versions/1.0.0");
        script(&other, 0o755);
        let swap = |_: &Path| {
            if !folder.is_symlink() {
                std::fs::rename(&folder, machine.root.join("kept")).unwrap();
                symlink(&elsewhere, &folder).unwrap();
            }
        };
        let request = machine.request(AgentQuarantineAction::Apply);
        let report = machine.with_hook(&swap, |context| run(&request, context));
        assert!(folder.is_symlink(), "the swap happened");
        assert_eq!(
            only(&report, &machine.command()),
            is(QUARANTINE_FAILED, program::LINK_ON_THE_WAY)
        );
        assert_eq!(mode(&other), 0o755);
        assert_eq!(mark(&other), None);
        assert_eq!(mode(&machine.root.join("kept/versions/1.0.0")), 0o755);
    });
}

/// Right before a lock each name still has to be the file's: what was judged
/// is a path.
#[test]
fn a_file_that_left_its_path_is_not_locked() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let open = program::open(&program).unwrap();
    let names = [open.path.clone()];
    let seen = open.state().unwrap();
    let lock = for_qtool(program::Program::change_for(&seen, None));
    let elsewhere = machine.root.join("elsewhere");
    std::fs::rename(&program, &elsewhere).unwrap();
    script(&program, 0o755);
    assert_eq!(
        open.lock(&lock, &names, &seen),
        Err(program::NOT_AT_ITS_PATH.to_string())
    );
    assert_eq!((mode(&elsewhere), mode(&program)), (0o755, 0o755));
    assert_eq!(mark(&elsewhere), None);
    std::fs::rename(&elsewhere, &program).unwrap();
    assert_eq!(open.lock(&lock, &names, &seen), Ok(()));
}

/// The folder a wildcard is looked up in is resolved, then read as itself.
#[test]
fn a_folder_of_versions_that_is_a_link_is_read_where_it_is() {
    let machine = Machine::new();
    machine.add_plan(
        "qtool",
        vec![entry(
            &["~/.local/share/qtool/versions/*"],
            &[],
            &["/share/qtool/versions/"],
        )],
    );
    let versions = machine.home().join(".local/share/qtool/versions");
    let real = machine.root.join("large-disk/share/qtool/versions");
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::rename(&versions, &real).unwrap();
    symlink(&real, &versions).unwrap();
    each_way(|_| {
        assert_eq!(
            only(&machine.apply(), &real.join("1.0.0")).0,
            QUARANTINE_LOCKED
        );
        machine.revert();
        assert_eq!(mode(&real.join("1.0.0")), 0o755);
    });
}

/// A pipe, a device or a socket at a place of the plan is told, and never
/// opened: a pipe would keep the call waiting.
#[test]
fn what_is_no_file_is_never_opened() {
    use std::os::unix::ffi::OsStrExt;
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    std::fs::remove_file(&program).unwrap();
    let path = std::ffi::CString::new(program.as_os_str().as_bytes()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o755) }, 0);
    // Whoever opens it to write waits until somebody opens it to read.
    let (opened, told) = std::sync::mpsc::channel();
    let pipe = program.clone();
    let writer = std::thread::spawn(move || {
        let _held = std::fs::OpenOptions::new().write(true).open(pipe).unwrap();
        opened.send(()).unwrap();
    });
    for action in [AgentQuarantineAction::Verify, AgentQuarantineAction::Apply] {
        let report = machine.ask_with(action, &[&program]);
        assert_eq!(
            only(&report, &machine.command()),
            is(QUARANTINE_REFUSED, "not a regular file")
        );
    }
    let report = machine.ask_with(AgentQuarantineAction::Revert, &[&program]);
    assert!(report.files.is_empty(), "{report:?}");
    let waited = told.recv_timeout(Duration::from_millis(200));
    assert!(waited.is_err(), "nobody opened it");
    let _reader = std::fs::File::open(&program).unwrap();
    writer.join().unwrap();
    // The same where the ledger looks for a file.
    std::fs::remove_file(&program).unwrap();
    script(&program, 0o755);
    machine.apply();
    std::fs::remove_file(&program).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o755) }, 0);
    assert_eq!(machine.revert_all().count(QUARANTINE_FAILED), 0);
}

/// A program of another account than the user's is locked only where the plan
/// names programs installed for everybody. Needs the system account: skipped
/// without it.
#[test]
fn a_program_of_the_system_account_is_locked_where_the_plan_names_it_only() {
    if crate::secret_store::effective_uid() != 0 {
        eprintln!("skipped: not the system account");
        return;
    }
    let machine = Machine::new();
    let in_the_home = machine.version("1.0.0");
    let for_everybody = machine.root.join("opt/share/qtool/versions/1.0.0");
    let beside = machine.root.join("srv/share/qtool/versions/1.0.0");
    for path in [&for_everybody, &beside] {
        script(path, 0o755);
    }
    let named = for_everybody.parent().unwrap().join("*");
    machine.add_plan(
        "qtool",
        vec![entry(
            &[&named.to_string_lossy()],
            &["qtool"],
            &["/share/qtool/versions/"],
        )],
    );
    std::os::unix::fs::chown(machine.home(), Some(1000), Some(1000)).unwrap();
    let report = machine.ask_with(AgentQuarantineAction::Apply, &[&beside]);
    let row = |path: &Path| {
        let path = path.to_string_lossy();
        let file = report.files.iter().find(|file| file.path == path);
        let file = file.unwrap_or_else(|| panic!("{path} in {report:?}"));
        (file.state.clone(), file.detail.clone())
    };
    let not_there = is(
        QUARANTINE_REFUSED,
        super::super::super::engine::NOT_FOR_EVERYBODY,
    );
    assert_eq!(
        row(&for_everybody),
        is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
    );
    assert_eq!(row(&in_the_home), not_there);
    assert_eq!(row(&beside), not_there);
    assert_eq!((mode(&in_the_home), mode(&beside)), (0o755, 0o755));
    // The user's own program is, wherever it is.
    std::os::unix::fs::chown(&beside, Some(1000), Some(1000)).unwrap();
    let report = machine.ask_with(AgentQuarantineAction::Apply, &[&beside]);
    assert_eq!(report.count(QUARANTINE_LOCKED), 2, "{report:?}");
}

/// Files another process sees at other paths than this one.
#[cfg(target_os = "linux")]
mod another_view {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    /// A process with mounts of its own, where a file of this machine is at
    /// `<stage>/share/qtool/versions/1.0.0`; ended when this is dropped.
    struct View {
        process: Child,
        stage: PathBuf,
    }

    impl View {
        /// `None`, and a word, where this account cannot make one.
        fn of(machine: &Machine, file: &Path) -> Option<Self> {
            let stage = machine.root.join("stage");
            std::fs::create_dir_all(&stage).unwrap();
            let script = format!(
                "mount -t tmpfs none '{0}' && mkdir -p '{0}/share/qtool/versions' && \
                 : > '{0}/share/qtool/versions/1.0.0' && \
                 mount --bind '{1}' '{0}/share/qtool/versions/1.0.0' && \
                 echo ready && exec sleep 600",
                stage.display(),
                file.display()
            );
            let mut process = Command::new("unshare")
                .args(["-Urm", "sh", "-c", &script])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let mut line = String::new();
            let read = BufReader::new(process.stdout.take()?).read_line(&mut line);
            let view = Self { process, stage };
            if read.is_ok() && line.trim() == "ready" {
                return Some(view);
            }
            eprintln!("skipped: this account cannot make a mount namespace here");
            None
        }

        /// The folder of the agent, as this process reaches it.
        fn agents_folder(&self) -> PathBuf {
            PathBuf::from(format!(
                "/proc/{}/root{}/share/qtool",
                self.process.id(),
                self.stage.display()
            ))
        }
    }

    impl Drop for View {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    /// With every way, and as if the folders were opened links and all: the
    /// look at the path of the open file refuses it alone too.
    const WAYS: [Way; 3] = [Way::AtOnce, Way::Walked, Way::Followed];

    /// The system names a file of another view by its path there. That path is
    /// no path of this machine: the file is not locked by it.
    #[test]
    fn a_path_of_another_view_is_no_path_of_this_machine() {
        for way in WAYS {
            let machine = Machine::new();
            let other = machine.root.join("system/other-program");
            script(&other, 0o755);
            let Some(view) = View::of(&machine, &other) else {
                return;
            };
            let there = view.agents_folder().join("versions/1.0.0");
            assert_eq!(
                std::fs::metadata(&there).unwrap().ino(),
                std::fs::metadata(&other).unwrap().ino(),
                "the other view shows the file"
            );
            WAY.set(way);
            assert!(program::open(&there).is_err());

            // Locked first, then its folder is replaced.
            let program = machine.version("1.0.0");
            machine.apply();
            assert_eq!(start(&program), DENIED);
            let folder = machine.home().join(".local/share/qtool");
            let kept = folder.with_file_name("kept");
            std::fs::rename(&folder, &kept).unwrap();
            symlink(view.agents_folder(), &folder).unwrap();
            let report = machine.apply();
            assert_eq!(mode(&other), 0o755, "{report:?}");
            assert_eq!(mark(&other), None);
            // The agent's own, where the system finds it, and nothing else.
            for file in machine.verify().files {
                assert!(
                    file.state != QUARANTINE_LOCKED || Path::new(&file.path).starts_with(&kept),
                    "{file:?}"
                );
            }
            // Back in its place, the agent's own is released.
            std::fs::remove_file(&folder).unwrap();
            std::fs::rename(&kept, &folder).unwrap();
            assert_eq!(
                only(&machine.revert(), &program),
                is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
            );
            assert_eq!(start(&program), Ok(Some(7)));
            assert_eq!(mode(&other), 0o755);
            WAY.set(Way::AtOnce);
        }
    }

    /// The same without a lock before: the folder is replaced once its path
    /// was resolved.
    #[test]
    fn a_folder_replaced_after_the_resolution_leads_to_no_other_view() {
        for way in WAYS {
            let machine = Machine::new();
            let other = machine.root.join("system/other-program");
            script(&other, 0o755);
            let Some(view) = View::of(&machine, &other) else {
                return;
            };
            let folder = machine.home().join(".local/share/qtool");
            let swap = |_: &Path| {
                if !folder.is_symlink() {
                    std::fs::rename(&folder, folder.with_file_name("kept")).unwrap();
                    symlink(view.agents_folder(), &folder).unwrap();
                }
            };
            WAY.set(way);
            let request = machine.request(AgentQuarantineAction::Apply);
            let report = machine.with_hook(&swap, |context| run(&request, context));
            WAY.set(Way::AtOnce);
            assert!(folder.is_symlink(), "the swap happened");
            assert_eq!(report.count(QUARANTINE_FAILED), 1, "{report:?}");
            assert_eq!(report.files.len(), 1, "{report:?}");
            assert_eq!(mode(&other), 0o755);
            assert_eq!(mark(&other), None);
        }
    }
}

/// The count the tests of the limits read is there.
#[test]
fn every_opening_is_counted() {
    let machine = Machine::new();
    let before = OPENED.get();
    program::open(&machine.version("1.0.0")).unwrap();
    // Its folder, the file, and the folder again to look the path up.
    assert_eq!(OPENED.get() - before, 3);
}
