//! An agent nobody coded for, end to end, from the published files alone: a
//! file that names it is put in force, and it is found in a home, listed with
//! its published name, and its running process stopped, while the agents the
//! code knows stay what they were.
//!
//! A test binary of its own, so a process of its own: the params in force are
//! once per process, and every other test reads the embedded ones. The agent
//! is invented, its home is a temporary directory, and the one program that
//! is stopped is a copy of `sleep` the test started there.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::agent_transcripts::{collect, CollectOptions};
use edamame_foundation::agent_visibility::build_visibility_bundle;
use edamame_foundation::agent_visibility_params::install_params_snapshot_from_json;
use edamame_foundation::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB;
use edamame_foundation::published_agents::{is_withdrawn, known_only_from_published_files};
use edamame_foundation::supported_agents::{ordered_supported_agents, SupportedAgentDefinition};
use serde_json::{json, Value};
use std::path::Path;

const AGENT: &str = "invented_agent";
const MARKER: &str = ".inventedagent/state.json";

fn embedded() -> Value {
    serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params")
}

fn put_in_force(published: &Value) {
    install_params_snapshot_from_json(&published.to_string()).expect("the file is taken");
}

fn everywhere(common: &[&str]) -> Value {
    json!({"common": common, "macos": [], "linux": [], "windows": []})
}

/// What the lists of agents are made of, to compare them whole.
fn listed() -> Value {
    serde_json::to_value(ordered_supported_agents()).expect("a list")
}

fn listed_agent(agent_type: &str) -> Option<SupportedAgentDefinition> {
    ordered_supported_agents()
        .into_iter()
        .find(|agent| agent.agent_type == agent_type)
}

fn is_there(agent_type: &str, home: &Path) -> bool {
    let read = collect(agent_type, home, &CollectOptions::default()).expect("a collection");
    assert!(read.payload.sessions.is_empty(), "{agent_type}");
    read.diagnostics.transcripts_root_accessible
}

/// The params are the process's: the steps run one after the other.
#[test]
#[serial_test::serial]
fn an_agent_of_the_published_files_is_found_and_listed() {
    // The registry of this checkout, not a downloaded one.
    let as_built = listed();
    let home = tempfile::tempdir().expect("a home");
    let home = home.path();
    assert!(known_only_from_published_files(AGENT));
    assert!(
        listed_agent(AGENT).is_none(),
        "nothing in the code names it"
    );
    std::fs::create_dir_all(home.join(".inventedagent")).unwrap();
    std::fs::write(home.join(MARKER), "{}").unwrap();
    assert!(!is_there(AGENT, home), "nor does the embedded copy");
    assert!(!is_withdrawn(AGENT), "which says nothing of it");

    // Published: listed after the others, by its published name.
    let mut published = embedded();
    published["agent_install_markers"][AGENT] = everywhere(&[MARKER]);
    published["workspace_attribution"]["agent_labels"][AGENT] = json!("Invented Agent CLI");
    put_in_force(&published);
    let mut now = listed();
    let known_before = as_built.as_array().unwrap().len();
    assert_eq!(now.as_array().unwrap().len(), known_before + 1);
    now.as_array_mut()
        .unwrap()
        .retain(|agent| agent["agent_type"] != AGENT);
    assert_eq!(now, as_built, "the others, as they were");
    let agent = listed_agent(AGENT).expect("listed");
    assert_eq!(agent.display_name, "Invented Agent CLI");
    assert_eq!(agent.strategy_kind, "observer_only");
    assert!(agent.repo_name.is_empty() && agent.mcp.is_none());

    // Present: the marker has content.
    assert!(is_there(AGENT, home));
    let bundle = build_visibility_bundle(home);
    assert!(bundle.host_installed_agents.contains(&AGENT.to_string()));
    // An empty file or directory is no sign, nor is a home without it.
    std::fs::write(home.join(MARKER), "").unwrap();
    assert!(!is_there(AGENT, home));
    std::fs::remove_file(home.join(MARKER)).unwrap();
    std::fs::create_dir(home.join(MARKER)).unwrap();
    assert!(!is_there(AGENT, home));
    std::fs::remove_dir(home.join(MARKER)).unwrap();
    assert!(!is_there(AGENT, home));
    assert!(!build_visibility_bundle(home)
        .host_installed_agents
        .contains(&AGENT.to_string()));

    // Without a published name, the slug in words.
    published["workspace_attribution"]["agent_labels"]
        .as_object_mut()
        .unwrap()
        .remove(AGENT);
    put_in_force(&published);
    assert_eq!(
        listed_agent(AGENT).expect("listed").display_name,
        "Invented Agent"
    );

    // An agent with no marker on this platform cannot be here: not listed.
    let elsewhere = if cfg!(windows) { "linux" } else { "windows" };
    let mut entry = everywhere(&[]);
    entry[elsewhere] = json!([MARKER]);
    published["agent_install_markers"][AGENT] = entry;
    put_in_force(&published);
    assert_eq!(listed(), as_built);

    // A file that names many agents adds sixteen at most.
    for index in 0..40 {
        published["agent_install_markers"][format!("many_{index:02}")] =
            everywhere(&[&format!(".manyagents{index:02}x/state.json")]);
    }
    put_in_force(&published);
    let taken = ordered_supported_agents()
        .iter()
        .filter(|agent| known_only_from_published_files(&agent.agent_type))
        .count();
    assert_eq!(taken, 16);

    // Withdrawn: a later file that does not name it. The agents the code
    // knows are never withdrawn by one.
    let mut later = embedded();
    later["signature"] = json!("a later file");
    later["agent_install_markers"][AGENT] = everywhere(&[MARKER]);
    put_in_force(&later);
    assert!(!is_withdrawn(AGENT));
    later["agent_install_markers"] = json!({});
    put_in_force(&later);
    assert!(is_withdrawn(AGENT) && !is_withdrawn("cursor"));
    put_in_force(&embedded());
    assert!(!is_withdrawn(AGENT));
    assert_eq!(listed(), as_built);
}

/// Markers and a name published for an agent the code knows change nothing.
#[test]
#[serial_test::serial]
fn an_agent_the_code_knows_is_what_it_was() {
    put_in_force(&embedded());
    let as_built = listed();
    let home = tempfile::tempdir().expect("a home");
    let home = home.path();
    // The embedded copy names agents nobody coded for too: those are what it
    // says of them.
    let known: Vec<String> = ordered_supported_agents()
        .into_iter()
        .map(|agent| agent.agent_type)
        .filter(|agent| !known_only_from_published_files(agent))
        .collect();
    assert!(known.len() >= 9, "{known:?}");
    let markers = |home: &Path| -> Vec<_> {
        ordered_supported_agents()
            .iter()
            .map(|agent| agent.host_install_markers(home))
            .collect()
    };
    // What is told of each of them in this home (an environment variable may
    // name a place outside it).
    let present = |home: &Path| -> Vec<(String, bool)> {
        known
            .iter()
            .map(|agent| (agent.clone(), is_there(agent, home)))
            .collect()
    };
    let installed = |home: &Path| build_visibility_bundle(home).host_installed_agents;
    let before = (markers(home), present(home), installed(home));

    let mut published = embedded();
    for agent_type in &known {
        published["agent_install_markers"][agent_type] = everywhere(&[MARKER]);
        published["workspace_attribution"]["agent_labels"][agent_type] = json!("Another Name");
    }
    put_in_force(&published);
    std::fs::create_dir_all(home.join(".inventedagent")).unwrap();
    std::fs::write(home.join(MARKER), "{}").unwrap();
    assert_eq!(listed(), as_built);
    assert_eq!((markers(home), present(home), installed(home)), before);
    put_in_force(&embedded());
}

/// The running process of the invented agent is stopped through the function
/// the helper and a standalone core call, on the evidence of its published
/// plan; without that evidence, it is not. Linux: the test starts a copy of
/// `/bin/sleep`, where that is a program of its own.
#[cfg(target_os = "linux")]
#[test]
#[serial_test::serial]
fn a_running_process_of_it_is_stopped_on_evidence_only() {
    use edamame_foundation::process_control::{
        stop_agent_processes, AgentStopAction, AgentStopRequest,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let home = tempfile::tempdir().expect("a home");
    // SAFETY: geteuid(2) takes nothing and cannot fail.
    let as_root = unsafe { libc::geteuid() } == 0;
    let folder = home.path().join(".inventedagent/bin");
    std::fs::create_dir_all(&folder).unwrap();
    let name = format!("ivag{}", std::process::id());
    let program = folder.join(&name);
    std::fs::copy("/bin/sleep", &program).unwrap();
    let mut command = Command::new(&program);
    command
        .arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Run as root (a container of a CI): a process of the system account is
    // never stopped for such an agent, so its program runs as nobody.
    let mut privileged = as_root.then(|| command.spawn().expect("the test's own process"));
    if as_root {
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        command.uid(65_534).gid(65_534);
    }
    let mut child = command.spawn().expect("the test's own process");
    std::thread::sleep(std::time::Duration::from_millis(200));
    if child.try_wait().expect("a child").is_some() {
        eprintln!("not run: a copy of /bin/sleep under another name is not that program here");
        return;
    }
    // Root in a container without the right to trace reads no image of
    // another account's process, and then nothing is stopped.
    if std::fs::read_link(format!("/proc/{}/exe", child.id())).is_err() {
        eprintln!("not run: the image of another account's process cannot be read here");
        for mut child in privileged.into_iter().chain([child]) {
            child.kill().expect("the test's own process");
            child.wait().expect("it ended");
        }
        return;
    }

    let stop = |path_needles: &[&str], include_privileged: bool| {
        let mut published = embedded();
        published["agent_install_markers"][AGENT] = everywhere(&[MARKER]);
        published["agent_stop_plans"][AGENT] = json!({
            "separable": [{
                "platforms": ["linux"], "names": [name.as_str()], "path_needles": path_needles,
                "path_excludes": [], "script_needles": [], "titles": [],
            }],
            "host": [], "signers": [], "include_privileged": include_privileged,
            "validated_platforms": ["linux"], "to_measure": [],
        });
        put_in_force(&published);
        let report = stop_agent_processes(&AgentStopRequest {
            agents: vec![AGENT.to_string()],
            action: AgentStopAction::Stop,
            root: None,
            grace_ms: 3_000,
            services: None,
        });
        assert!(report.measured, "{}", report.detail);
        report
    };
    // A name alone, or a place every program is in, is no evidence.
    for needles in [
        &[][..],
        &["/bin/"][..],
        &["/.inventedagent/bin/", "/usr/bin/"][..],
    ] {
        let report = stop(needles, true);
        assert!(report.processes.is_empty(), "{needles:?}: {report:?}");
        assert!(
            report.detail.contains("was left out: invented_agent"),
            "{}",
            report.detail
        );
        assert!(child.try_wait().unwrap().is_none(), "{needles:?}");
    }
    let report = stop(&["/.inventedagent/bin/"], true);
    // The one of the system account is seen, and left alone though the plan
    // asks for it.
    let mut told: Vec<(u32, &str)> = report
        .processes
        .iter()
        .map(|process| (process.pid, process.outcome.as_str()))
        .collect();
    let mut expected = vec![(child.id(), "stopped")];
    expected.extend(privileged.as_ref().map(|child| (child.id(), "refused")));
    told.sort_unstable();
    expected.sort_unstable();
    assert_eq!(told, expected, "{report:?}");
    child.wait().expect("it ended");
    if let Some(privileged) = &mut privileged {
        let left = privileged.try_wait().expect("a child").is_none();
        privileged.kill().expect("the test's own process");
        privileged.wait().expect("it ended");
        assert!(left, "a process of the system account is left alone");
    }
    put_in_force(&embedded());
}
