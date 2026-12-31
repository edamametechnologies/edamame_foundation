//! An order on a file system that does not answer: the caller gets an answer
//! all the same, the other homes go on, and nothing is locked afterwards.

use super::*;
use crate::process_control::agent_quarantine::engine::{prepare, Order, GIVEN_UP};
use crate::process_control::agent_quarantine::orders::{carry_out, EARLIER_ORDER, NOT_IN_TIME};
use std::sync::Arc;
use std::time::Instant;

const SHORT: Duration = Duration::from_millis(400);
const LONG: Duration = Duration::from_secs(30);

/// A file system that does not answer until it is told to.
#[derive(Clone, Default)]
struct Silent {
    answers: Arc<AtomicBool>,
}

impl Silent {
    fn wait(&self) {
        while !self.answers.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn answer(&self) {
        self.answers.store(true, Ordering::SeqCst);
    }
}

/// Carries out a request as the product does, where the files of the homes
/// `silent` names do not answer.
fn ask(
    machine: &Machine,
    request: &AgentQuarantineRequest,
    limit: Duration,
    silent: Option<(&Silent, usize)>,
) -> AgentQuarantineReport {
    let setting = machine.setting();
    let silent = silent.map(|(silent, part)| (silent.clone(), part));
    machine.with(|context| {
        let order = prepare(request, context, &|| Ok((context.homes)()))
            .unwrap_or_else(|report| panic!("no order: {report:?}"));
        let part = move |order: &Order, at: usize, given_up: &AtomicBool| {
            let hook = |_: &Path| {
                if let Some((silent, _)) = silent.as_ref().filter(|(_, part)| *part == at) {
                    silent.wait();
                }
            };
            if order.keys().len() > 1 {
                // A release of the ledger's files opens them without the hook.
                hook(Path::new(""));
            }
            setting.with(given_up, &hook, |context| order.run(at, context))
        };
        carry_out(order, limit, context, part)
    })
}

/// Waits until `is_done`: what a thread that was left behind does.
fn until(is_done: impl Fn() -> bool) {
    let begun = Instant::now();
    while !is_done() {
        assert!(begun.elapsed() < LONG, "it is not done");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_order_that_does_not_finish_locks_nothing_and_keeps_nobody_waiting() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let silent = Silent::default();
    let apply = machine.request(AgentQuarantineAction::Apply);
    let begun = Instant::now();
    let report = ask(&machine, &apply, SHORT, Some((&silent, 0)));
    assert!(begun.elapsed() >= SHORT);
    assert!(!report.measured && report.files.is_empty(), "{report:?}");
    assert_eq!(report.detail, NOT_IN_TIME);

    // The ledger is free, and another home is served.
    let begun = Instant::now();
    machine.ledger().change(|_| ()).unwrap();
    let other = Machine::new();
    let theirs = other.request(AgentQuarantineAction::Apply);
    assert_eq!(
        only(&ask(&other, &theirs, LONG, None), &other.version("1.0.0")).0,
        QUARANTINE_LOCKED
    );
    // For the same home each order is answered at once.
    for action in [
        AgentQuarantineAction::Verify,
        AgentQuarantineAction::Apply,
        AgentQuarantineAction::Revert,
    ] {
        let report = ask(&machine, &machine.request(action), LONG, None);
        assert!(!report.measured && report.files.is_empty(), "{report:?}");
        assert_eq!(report.detail, EARLIER_ORDER);
    }
    // A release of everything does not wait for it either.
    let report = ask(&machine, &everything(), LONG, None);
    assert!(report.measured, "{report:?}");
    assert!(begun.elapsed() < Duration::from_secs(10));

    // The file system answers: the order that was given up locks nothing.
    silent.answer();
    until(|| {
        ask(
            &machine,
            &machine.request(AgentQuarantineAction::Verify),
            LONG,
            None,
        )
        .measured
    });
    assert_eq!(start(&program), Ok(Some(7)));
    assert_eq!(mark(&program), None);
    assert_eq!(machine.ledger().read().0.entries, []);
    assert_eq!(
        only(&ask(&machine, &apply, LONG, None), &program).0,
        QUARANTINE_LOCKED
    );
}

/// Two orders for one home run one after the other.
#[test]
fn an_order_waits_for_the_one_before_it() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let silent = Silent::default();
    let answering = silent.clone();
    let later = std::thread::spawn(move || {
        std::thread::sleep(SHORT);
        answering.answer();
    });
    let setting = machine.setting();
    let request = machine.request(AgentQuarantineAction::Verify);
    let (begin, begun) = std::sync::mpsc::channel();
    let first = std::thread::spawn({
        let silent = silent.clone();
        move || {
            setting
                .clone()
                .with(&AtomicBool::new(false), &|_| {}, |context| {
                    let order = prepare(&request, context, &|| Ok(Vec::new())).ok().unwrap();
                    carry_out(order, LONG, context, move |order, at, given_up| {
                        begin.send(()).unwrap();
                        setting.with(given_up, &|_| silent.wait(), |context| {
                            order.run(at, context)
                        })
                    })
                })
        }
    });
    begun.recv().unwrap();
    let begun = Instant::now();
    let apply = machine.request(AgentQuarantineAction::Apply);
    let report = ask(&machine, &apply, LONG, None);
    assert_eq!(only(&report, &program).0, QUARANTINE_LOCKED);
    assert!(begun.elapsed() >= SHORT / 2, "it waited");
    let report = first.join().unwrap();
    assert_eq!(only(&report, &program), is(QUARANTINE_OPEN, ""));
    later.join().unwrap();
}

/// A release of everything goes on in the homes that answer, and tells the
/// locks of the one that does not as not released. That one is released once
/// it answers.
#[test]
fn a_silent_home_keeps_no_other_home_locked() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let homes: Vec<PathBuf> = (0..30)
        .map(|number| machine.root.join(format!("homes/u{number}")))
        .collect();
    let programs: Vec<PathBuf> = homes
        .iter()
        .map(|home| home.join(".local/share/qtool/versions/1.0.0"))
        .collect();
    machine.apply();
    for (home, program) in homes.iter().zip(&programs) {
        script(program, 0o755);
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        symlink(program, home.join(".local/bin/qtool")).unwrap();
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.home = home.to_string_lossy().into_owned();
        machine.with(|context| run(&request, context));
        assert_eq!(start(program), DENIED);
    }
    let silent = Silent::default();
    // The parts are the homes in the order of their entries.
    let report = ask(
        &machine,
        &everything(),
        Duration::from_secs(5),
        Some((&silent, 0)),
    );
    assert!(report.measured);
    assert_eq!(report.count(QUARANTINE_OPEN), programs.len(), "{report:?}");
    let left: Vec<_> = report
        .files
        .iter()
        .filter(|file| file.state == QUARANTINE_FAILED)
        .collect();
    assert_eq!(left.len(), 1, "{report:?}");
    assert_eq!(
        (left[0].path.as_str(), left[0].detail.as_str()),
        (&*program.to_string_lossy(), NOT_IN_TIME)
    );
    assert_eq!(start(&program), DENIED);
    for program in &programs {
        assert_eq!(start(program), Ok(Some(7)));
    }
    let left = machine.ledger().read().0.entries;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].holders[0].confirmed_at, 0, "to be released");
    silent.answer();
    until(|| machine.ledger().read().0.entries.is_empty());
    assert_eq!(start(&program), Ok(Some(7)));
}

/// A lock that is asked for by a caller who is not there any more once
/// `given_up` is set.
fn apply_until(
    machine: &Machine,
    given_up: &AtomicBool,
    before_open: &dyn Fn(&Path),
    before_change: &dyn Fn(&Path),
) -> AgentQuarantineReport {
    let request = machine.request(AgentQuarantineAction::Apply);
    machine.setting().with(given_up, before_open, |context| {
        let context = Context {
            before_change,
            ..context.clone()
        };
        run(&request, &context)
    })
}

/// Once the caller of an order no longer waits nothing is locked, and what
/// the order locked before stays as its entry says.
#[test]
fn an_order_nobody_waits_for_locks_nothing() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    // When anything of the file was last changed, and changed back.
    let changed_at = || {
        let metadata = std::fs::metadata(&program).unwrap();
        (metadata.ctime(), metadata.ctime_nsec())
    };
    let untouched = changed_at();
    std::thread::sleep(Duration::from_millis(50));
    let in_ledger = Cell::new(false);
    for given_up_before in [true, false] {
        // Given up before the file is opened, or while it is.
        let given_up = AtomicBool::new(given_up_before);
        let open = |_: &Path| given_up.store(true, Ordering::SeqCst);
        let report = apply_until(&machine, &given_up, &open, &|_| in_ledger.set(true));
        assert_eq!(only(&report, &program), is(QUARANTINE_FAILED, GIVEN_UP));
        assert!(!in_ledger.get(), "the file was put in the ledger");
    }
    // Given up while the ledger is written.
    let given_up = AtomicBool::new(false);
    let leave = |_: &Path| given_up.store(true, Ordering::SeqCst);
    let report = apply_until(&machine, &given_up, &|_| {}, &leave);
    assert_eq!(only(&report, &program), is(QUARANTINE_FAILED, GIVEN_UP));
    assert_eq!(changed_at(), untouched, "the file was changed");
    assert_eq!((start(&program), mark(&program)), (Ok(Some(7)), None));
    assert_eq!(machine.ledger().read().0.entries, []);

    // A lock that was in force stays as it is, and a release goes on.
    machine.apply();
    attribute_removed(&program);
    let given_up = AtomicBool::new(true);
    let report = apply_until(&machine, &given_up, &|_| {}, &|_| {});
    assert_eq!(only(&report, &program), is(QUARANTINE_LOCKED, ""));
    assert_eq!(mark(&program), None, "the mark was put back");
    machine.apply();
    assert!(mark(&program).is_some());
    let renamed = machine.version("1.0.0.old");
    std::fs::rename(&program, &renamed).unwrap();
    let before = machine.ledger_text();
    apply_until(&machine, &given_up, &|_| {}, &|_| {});
    assert_eq!(machine.ledger_text(), before);
    let request = machine.request(AgentQuarantineAction::Revert);
    machine
        .setting()
        .with(&given_up, &|_| {}, |context| run(&request, context));
    assert_eq!(start(&renamed), Ok(Some(7)));
}

/// An order that is given up at the very moment the file is changed changes
/// it back.
#[test]
fn an_order_given_up_as_it_locks_undoes_the_lock() {
    let machine = Machine::new();
    let program = machine.version("1.0.0");
    let is_undone = || {
        let given_up = AtomicBool::new(false);
        let report = std::thread::scope(|scope| {
            scope.spawn(|| {
                let begun = Instant::now();
                while mode(&program) != 0o644 && begun.elapsed() < LONG {}
                given_up.store(true, Ordering::SeqCst);
            });
            apply_until(&machine, &given_up, &|_| {}, &|_| {})
        });
        let row = only(&report, &program);
        if row == is(QUARANTINE_FAILED, GIVEN_UP) {
            return true;
        }
        // The order was done before.
        assert_eq!(row.0, QUARANTINE_LOCKED);
        machine.revert();
        false
    };
    assert!((0..200).any(|_| is_undone()), "no lock was undone");
    assert_eq!((start(&program), mark(&program)), (Ok(Some(7)), None));
    assert_eq!(machine.ledger().read().0.entries, []);
}
