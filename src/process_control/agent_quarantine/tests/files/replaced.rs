//! A new file that took the place of a locked one and has its lock: what some
//! programs leave that replace a file, and what a copy that is put back has.

use super::random::copied;
use super::*;

/// Puts a new file with the lock of `file` in its place. `keeps`: the first
/// one stays beside it, under another name.
fn replaced(file: &Path, keeps: bool) -> PathBuf {
    let (new, first) = (file.with_extension("new"), file.with_extension("first"));
    copied(file, &new);
    if keeps {
        std::fs::rename(file, &first).unwrap();
    }
    std::fs::rename(&new, file).unwrap();
    first
}

/// It is locked for whom the first one was, and every release takes the lock
/// off again, whether a lock was asked for before or not, for a place of the
/// plan and for the image of a process.
#[test]
fn a_new_file_with_the_lock_of_the_first_is_released_like_it() {
    for keeps in [false, true] {
        for way in ["revert", "revert all", "upkeep"] {
            for applies in [false, true] {
                let about = format!("{way}, first kept: {keeps}, locked again: {applies}");
                let machine = Machine::new();
                let program = machine.version("1.0.0");
                let image = machine
                    .home()
                    .join(".local/share/qtool/versions/1.0.0-native/vendor/qtool-native");
                script(&image, 0o755);
                machine.ask_with(AgentQuarantineAction::Apply, &[&image]);
                let files = [&program, &image];
                let firsts = files.map(|file| {
                    assert_eq!(start(file), DENIED, "{about}");
                    replaced(file, keeps)
                });
                let report = machine.ask_with(AgentQuarantineAction::Verify, &[&image]);
                let says = |file: &Path| {
                    let path = file.to_string_lossy();
                    let mut rows = report.files.iter().filter(|row| row.path == path);
                    rows.next().map(|row| row.state.as_str())
                };
                for file in files {
                    assert_eq!(says(file), Some(QUARANTINE_LOCKED), "{about}: {report:?}");
                }
                if applies {
                    let report = machine.apply();
                    assert_eq!(report.count(QUARANTINE_FAILED), 0, "{about}: {report:?}");
                    assert!(!machine.ledger_text().contains("denied_before"), "{about}");
                }
                let report = match way {
                    "revert" => machine.revert(),
                    "revert all" => machine.revert_all(),
                    _ => {
                        machine.now.set(START + 80 * HOUR);
                        machine.upkeep()
                    }
                };
                assert_eq!(report.count(QUARANTINE_FAILED), 0, "{about}: {report:?}");
                for file in files.into_iter().chain(firsts.iter().filter(|_| keeps)) {
                    let about = format!("{about}: {} {report:?}", file.display());
                    assert_eq!(mode(file), 0o755, "{about}");
                }
                assert_eq!(machine.ledger().read().0.entries, [], "{about}");
            }
        }
    }
}

/// It stays locked while another agent holds the lock of the first.
#[test]
fn a_new_file_with_the_lock_of_two_agents_is_released_with_the_last() {
    for keeps in [false, true] {
        for applies in [false, true] {
            let about = format!("first kept: {keeps}, locked again: {applies}");
            let machine = Machine::new();
            let shared = machine.root.join("opt/qtool/bin/qtool");
            script(&shared, 0o755);
            let place = shared.to_string_lossy().into_owned();
            for agent in ["qtool", "other"] {
                machine.add_plan(agent, vec![entry(&[&place], &[], &["/opt/qtool/bin/"])]);
            }
            let ask = |action, agents: &[&str]| {
                let mut request = machine.request(action);
                request.agents = list(agents);
                machine.with(|context| run(&request, context))
            };
            ask(AgentQuarantineAction::Apply, &["qtool", "other"]);
            let first = replaced(&shared, keeps);
            if applies {
                ask(AgentQuarantineAction::Apply, &["other"]);
            }
            let report = ask(AgentQuarantineAction::Revert, &["qtool"]);
            assert_eq!(start(&shared), DENIED, "{about}: {report:?}");
            assert_eq!(report.count(QUARANTINE_OPEN), 0, "{about}: {report:?}");
            let report = ask(AgentQuarantineAction::Revert, &["other"]);
            assert_eq!(mode(&shared), 0o755, "{about}: {report:?}");
            if keeps {
                assert_eq!(mode(&first), 0o755, "{about}: {report:?}");
            }
            assert_eq!(machine.ledger().read().0.entries, [], "{about}");
        }
    }
}
