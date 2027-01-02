//! Tests of a stop of what runs as the system account: an agent that is
//! known by more than its name, and everything a stop must leave alone.

use super::super::engine::{INSTALLS_THE_SYSTEM, KNOWN_BY_NAME_ONLY};
use super::*;

const SYSTEM: Owner = Owner::Privileged;
const OF_THE_SYSTEM: &str = "runs as the system account";

/// The rules of an agent `ag` whose program `agent-cli` is known by its name
/// alone, with the places of its launch programs.
fn rules_with_places(places: &[&str]) -> Rules {
    Rules {
        places: HashMap::from([("ag".to_string(), list(places))]),
        ..rules(&["ag"], &cli_and_editor())
    }
}

fn stop_all(rules: &Rules, machine: &Machine) -> AgentStopReport {
    run(&request(&["ag"], AgentStopAction::Stop), rules, machine)
}

/// `(pid, outcome, detail)` of every refused row.
fn refused(report: &AgentStopReport) -> Vec<(u32, &str)> {
    report
        .processes
        .iter()
        .filter(|row| row.outcome == OUTCOME_REFUSED)
        .map(|row| (row.pid, row.detail.as_str()))
        .collect()
}

fn stopped(report: &AgentStopReport) -> Vec<u32> {
    report
        .processes
        .iter()
        .filter(|row| row.outcome == OUTCOME_STOPPED)
        .map(|row| row.pid)
        .collect()
}

#[test]
fn an_agent_of_the_system_account_is_stopped_at_its_place_with_what_it_started() {
    let machine = Machine::new(vec![
        process(5_000_300, 1, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
        process(5_000_310, 5_000_300, "/usr/bin/bash").owned_by(SYSTEM),
        process(5_000_320, 5_000_310, "/usr/bin/curl").owned_by(SYSTEM),
        // What it started as a user is its work as well.
        process(5_000_330, 5_000_310, "/usr/bin/make"),
        // Nothing it started.
        process(5_000_400, 1, "/usr/sbin/cron").owned_by(SYSTEM),
    ]);
    let report = stop_all(&rules_with_places(&["/.agent/versions/"]), &machine);
    assert_eq!(
        rows(&report),
        vec![
            (5_000_300, ROLE_SEPARABLE, OUTCOME_STOPPED),
            (5_000_310, ROLE_DESCENDANT, OUTCOME_STOPPED),
            (5_000_320, ROLE_DESCENDANT, OUTCOME_STOPPED),
            (5_000_330, ROLE_DESCENDANT, OUTCOME_STOPPED),
        ]
    );
    assert!(machine.is_running(5_000_400));
}

/// The evidence of the stop plan itself counts as the places do: where the
/// image is, or the script a runtime runs. The title does not.
#[test]
fn the_evidence_of_the_stop_plan_knows_an_agent_of_the_system_account() {
    let mut at_its_place = entry(&["agent-cli"]);
    at_its_place.path_needles = list(&["/.agent/versions/"]);
    let mut on_a_runtime = entry(&["node"]);
    on_a_runtime.script_needles = list(&["node_modules/agent-cli/"]);
    on_a_runtime.titles = list(&["agent-cli"]);
    let plans = [(
        "ag",
        plan(vec![at_its_place, on_a_runtime], vec![entry(&["editor"])]),
    )];
    let machine = Machine::new(vec![
        process(5_000_300, 1, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
        process(5_000_310, 1, "/usr/bin/node")
            .argv(&["node", "/usr/lib/node_modules/agent-cli/cli.js", "serve"])
            .owned_by(SYSTEM),
        // Named so by itself.
        process(5_000_320, 1, "/usr/bin/node")
            .argv(&["agent-cli"])
            .owned_by(SYSTEM),
        // The same program, for something else.
        process(5_000_330, 1, "/usr/bin/node")
            .argv(&["node", "/srv/billing/server.js"])
            .owned_by(SYSTEM),
        // Of a user, the title is enough, as before.
        process(5_000_340, 1, "/usr/bin/node").argv(&["agent-cli"]),
    ]);
    let report = stop_all(&rules(&["ag"], &plans), &machine);
    assert_eq!(stopped(&report), vec![5_000_300, 5_000_310, 5_000_340]);
    assert_eq!(refused(&report), vec![(5_000_320, KNOWN_BY_NAME_ONLY)]);
    assert!(machine.is_running(5_000_330));
}

#[test]
fn a_name_alone_never_ends_a_program_of_the_system_account() {
    for image in [
        "/usr/local/bin/agent-cli",
        "/usr/bin/agent-cli",
        "/usr/sbin/agent-cli",
        "/opt/other-product/agent-cli",
        r"C:\Windows\System32\agent-cli.exe",
        r"C:\Program Files\Other\agent-cli.exe",
    ] {
        let machine = Machine::new(vec![
            process(5_000_300, 1, image).owned_by(SYSTEM),
            process(5_000_310, 5_000_300, "/usr/bin/bash").owned_by(SYSTEM),
        ]);
        let report = stop_all(&rules_with_places(&["/.agent/versions/"]), &machine);
        assert_eq!(
            refused(&report),
            vec![(5_000_300, KNOWN_BY_NAME_ONLY)],
            "{image}"
        );
        // Nothing below it is touched either.
        assert_eq!(report.processes.len(), 1, "{image}");
        assert!(machine.delivered().is_empty(), "{image}");
    }
}

/// In a folder of the system's own programs only the whole path of a program
/// is evidence. The home of a Windows system account is in such a folder and
/// is a home.
#[test]
fn a_program_among_those_of_the_system_is_known_by_its_whole_path() {
    let places = [
        "/usr/bin/agent-cli",
        "/agent-cli",
        "/system/library/",
        "/appdata/roaming/npm/",
        "/windows/system32/",
    ];
    for (image, known) in [
        ("/usr/bin/agent-cli", true),
        ("/root/bin/agent-cli", true),
        ("/usr/sbin/agent-cli", false),
        ("/usr/libexec/agent-cli", false),
        ("/bin/agent-cli", false),
        ("/System/Library/CoreServices/agent-cli", false),
        ("/System/Volumes/Data/opt/x/agent-cli", true),
        (r"C:\Windows\System32\agent-cli.exe", false),
        (r"\\?\C:\Windows\System32\agent-cli.exe", false),
        (
            r"C:\Windows\System32\config\systemprofile\AppData\Roaming\npm\agent-cli.exe",
            true,
        ),
        (
            r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\npm\agent-cli.exe",
            true,
        ),
    ] {
        let machine = Machine::new(vec![process(5_000_300, 1, image).owned_by(SYSTEM)]);
        let report = stop_all(&rules_with_places(&places), &machine);
        assert_eq!(!machine.is_running(5_000_300), known, "{image}: {report:?}");
        if !known {
            assert_eq!(
                refused(&report),
                vec![(5_000_300, KNOWN_BY_NAME_ONLY)],
                "{image}"
            );
        }
    }
}

/// `sudo` below a user's agent: what it starts is not the agent, and an
/// agent it starts is one itself.
#[test]
fn what_a_users_agent_started_as_the_system_account_is_left_alone() {
    let machine = Machine::new(vec![
        process(5_000_300, 5_000_200, "/home/u/.agent/versions/agent-cli"),
        process(5_000_310, 5_000_300, "/usr/bin/sudo").owned_by(SYSTEM),
        process(5_000_320, 5_000_310, "/usr/bin/apt-get").owned_by(SYSTEM),
        process(5_000_330, 5_000_300, "/usr/bin/sudo").owned_by(SYSTEM),
        process(5_000_340, 5_000_330, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
        process(5_000_350, 5_000_340, "/usr/bin/curl").owned_by(SYSTEM),
    ]);
    let report = stop_all(&rules_with_places(&["/.agent/versions/"]), &machine);
    assert_eq!(stopped(&report), vec![5_000_300, 5_000_340, 5_000_350]);
    assert_eq!(
        refused(&report),
        vec![(5_000_310, OF_THE_SYSTEM), (5_000_330, OF_THE_SYSTEM)]
    );
    assert!(machine.is_running(5_000_320));
}

/// Everything that is never stopped for a user's agent is not for one of the
/// system account either, wherever it stands: beside the agent under its
/// name and at its place, or below it.
#[test]
fn what_is_never_stopped_is_not_for_an_agent_of_the_system_account() {
    const PLACE: &str = "/.agent/versions/";
    let machine = Machine::new(vec![
        process(5_000_300, 1, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
        process(5_000_310, 5_000_300, "/usr/bin/edamame_posture").owned_by(SYSTEM),
        process(5_000_311, 5_000_310, "/usr/bin/bash").owned_by(SYSTEM),
        process(5_000_320, 5_000_300, "/opt/edamame/watch").owned_by(SYSTEM),
        process(5_000_330, 5_000_300, "/usr/lib/systemd/systemd").owned_by(SYSTEM),
        process(5_000_340, 5_000_300, r"C:\Windows\System32\svchost.exe").owned_by(SYSTEM),
        process(5_000_350, 5_000_300, r"C:\Windows\System32\lsass.exe").owned_by(SYSTEM),
        process(5_000_360, 5_000_300, "/sbin/launchd").owned_by(SYSTEM),
        process(5_000_370, 5_000_300, "/usr/bin/tool").owned_by(Owner::Unknown),
        process(5_000_380, 5_000_300, "/usr/bin/tool")
            .no_image()
            .owned_by(SYSTEM),
        process(5_000_390, 5_000_300, "/usr/bin/tool").unread(),
        // At the agent's place under a name of ours.
        process(5_000_400, 1, "/root/.agent/versions/edamame_agent-cli").owned_by(SYSTEM),
    ]);
    let report = stop_all(&rules_with_places(&[PLACE]), &machine);
    assert_eq!(stopped(&report), vec![5_000_300]);
    let kept: Vec<u32> = refused(&report).iter().map(|(pid, _)| *pid).collect();
    assert_eq!(
        kept,
        vec![
            5_000_310, 5_000_320, 5_000_330, 5_000_340, 5_000_350, 5_000_360, 5_000_370, 5_000_380,
            5_000_390
        ]
    );
    assert_eq!(machine.delivered(), vec![(5_000_300, Signal::Quit)]);

    // The agent this process runs below, and this process itself.
    let mut machine = Machine::new(vec![
        process(5_000_500, 1, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
        process(5_000_510, 5_000_500, "/usr/bin/bash").owned_by(SYSTEM),
        process(5_000_520, 5_000_510, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
    ]);
    machine.self_pid = 5_000_520;
    let report = stop_all(&rules_with_places(&[PLACE]), &machine);
    assert_eq!(
        refused(&report),
        vec![
            (5_000_500, "an ancestor of the EDAMAME process"),
            (
                5_000_520,
                "refusing to terminate the EDAMAME process itself"
            ),
        ]
    );
    assert!(machine.delivered().is_empty());

    // Its owner could not be read: refused, evidence or not.
    let machine = Machine::new(vec![process(
        5_000_300,
        1,
        "/root/.agent/versions/agent-cli",
    )
    .owned_by(Owner::Unknown)]);
    let report = stop_all(&rules_with_places(&[PLACE]), &machine);
    assert_eq!(
        refused(&report),
        vec![(5_000_300, "its owner could not be read")]
    );
    assert!(machine.delivered().is_empty());
}

/// A package manager ended at work can leave the system broken: what an
/// agent of the system account installs is left to finish, with everything
/// that does it. A program that only has its name is not one.
#[test]
fn what_installs_the_system_is_left_to_finish() {
    let machine = Machine::new(vec![
        process(5_000_300, 1, "/root/.agent/versions/agent-cli").owned_by(SYSTEM),
        process(5_000_310, 5_000_300, "/usr/bin/apt-get").owned_by(SYSTEM),
        process(5_000_311, 5_000_310, "/usr/bin/dpkg").owned_by(SYSTEM),
        process(5_000_312, 5_000_311, "/usr/bin/sh").owned_by(SYSTEM),
        // Run by the runtime of the system.
        process(5_000_320, 5_000_300, "/usr/bin/python3.12")
            .named("dnf")
            .owned_by(SYSTEM),
        process(5_000_330, 5_000_300, r"C:\Windows\System32\msiexec.exe").owned_by(SYSTEM),
        process(5_000_340, 5_000_300, "/usr/sbin/softwareupdate").owned_by(SYSTEM),
        process(5_000_350, 5_000_300, "/tmp/dpkg").owned_by(SYSTEM),
        process(5_000_360, 5_000_300, "/usr/bin/python3.12").owned_by(SYSTEM),
    ]);
    let report = stop_all(&rules_with_places(&["/.agent/versions/"]), &machine);
    assert_eq!(stopped(&report), vec![5_000_300, 5_000_350, 5_000_360]);
    assert_eq!(
        refused(&report),
        vec![
            (5_000_310, INSTALLS_THE_SYSTEM),
            (5_000_320, INSTALLS_THE_SYSTEM),
            (5_000_330, INSTALLS_THE_SYSTEM),
            (5_000_340, INSTALLS_THE_SYSTEM),
        ]
    );
    assert!(machine.is_running(5_000_311) && machine.is_running(5_000_312));
}

/// What an agent that does not quit started meanwhile is held to the same
/// rule as what it had started.
#[test]
fn what_is_started_during_the_stop_follows_the_agent_that_started_it() {
    for (agent_owner, ended) in [(SYSTEM, true), (Owner::User, false)] {
        let machine = Machine::new(vec![process(
            5_000_300,
            1,
            "/root/.agent/versions/agent-cli",
        )
        .owned_by(agent_owner)
        .on_quit(Reaction::Ignores)]);
        machine.after_signal.borrow_mut().push((
            5_000_300,
            Box::new(|processes: &mut Vec<Process>| {
                if !processes.iter().any(|process| process.row.pid == 5_000_600) {
                    processes.push(process(5_000_600, 5_000_300, "/usr/bin/tool").owned_by(SYSTEM));
                }
            }),
        ));
        let report = stop_all(&rules_with_places(&["/.agent/versions/"]), &machine);
        assert_eq!(row_of(&report, 5_000_300).outcome, OUTCOME_FORCED);
        assert_eq!(
            !machine.is_running(5_000_600),
            ended,
            "{agent_owner:?}: {report:?}"
        );
    }
}

/// The instance a finding names is held to the same rule.
#[test]
fn a_root_of_the_system_account_is_stopped_on_the_same_evidence() {
    for (image, outcome) in [
        ("/root/.agent/versions/agent-cli", OUTCOME_STOPPED),
        ("/usr/local/bin/agent-cli", OUTCOME_REFUSED),
    ] {
        let machine = Machine::new(vec![
            process(5_000_300, 1, image).owned_by(SYSTEM),
            process(5_000_310, 5_000_300, "/usr/bin/curl").owned_by(SYSTEM),
        ]);
        let mut stop = request(&["ag"], AgentStopAction::Stop);
        stop.root = root_of(5_000_310, "/usr/bin/curl");
        let report = run(&stop, &rules_with_places(&["/.agent/versions/"]), &machine);
        assert_eq!(row_of(&report, 5_000_300).outcome, outcome, "{image}");
        assert_eq!(
            machine.is_running(5_000_310),
            outcome == OUTCOME_REFUSED,
            "{image}"
        );
    }
}

/// The published rules of every agent the code knows, on `platform`.
fn published(platform: &str) -> Rules {
    let agents: Vec<String> = crate::agent_visibility_params::agent_stop_plans()
        .into_keys()
        .collect();
    Rules::published_on(&agents, platform)
}

fn probe_all(rules: &Rules, machine: &Machine) -> AgentStopReport {
    let agents: Vec<&str> = rules
        .plans
        .iter()
        .map(|(agent, _)| agent.as_str())
        .collect();
    run(&request(&agents, AgentStopAction::Stop), rules, machine)
}

/// Each published agent, where it is installed for the system account.
#[test]
fn the_published_plans_know_an_agent_of_the_system_account_where_it_is_installed() {
    let node = "/usr/bin/node";
    let cases: &[(&str, &str, &str, &[&str])] = &[
        (
            "linux",
            "claude_code",
            "/root/.local/share/claude/versions/2.1.251",
            &[],
        ),
        ("linux", "claude_code", "/usr/bin/claude", &[]),
        (
            "linux",
            "claude_code",
            "/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude",
            &[],
        ),
        (
            "linux",
            "claude_code",
            node,
            &[
                "node",
                "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ],
        ),
        (
            "macos",
            "claude_code",
            "/private/var/root/.local/share/claude/versions/2.1.251",
            &[],
        ),
        (
            "windows",
            "claude_code",
            r"C:\Windows\System32\config\systemprofile\.local\bin\claude.exe",
            &[],
        ),
        (
            "linux",
            "claude_desktop",
            "/usr/lib/claude-desktop/claude-desktop",
            &[],
        ),
        (
            "macos",
            "claude_desktop",
            "/Applications/Claude.app/Contents/MacOS/Claude",
            &[],
        ),
        (
            "linux",
            "cline",
            "/usr/lib/node_modules/cline/bin/.cline",
            &[],
        ),
        ("linux", "cline", "/usr/bin/cline-app", &[]),
        (
            "linux",
            "codex",
            "/root/.codex/packages/x/releases/1/bin/codex",
            &[],
        ),
        (
            "linux",
            "codex",
            node,
            &["node", "/usr/lib/node_modules/@openai/codex/bin/codex.js"],
        ),
        (
            "windows",
            "codex",
            r"C:\Program Files\WinGet\Packages\OpenAI.Codex_1\codex-x86_64-pc-windows-msvc.exe",
            &[],
        ),
        ("linux", "cursor", "/usr/share/cursor/cursor", &[]),
        (
            "macos",
            "cursor",
            "/Applications/Cursor.app/Contents/MacOS/Cursor",
            &[],
        ),
        (
            "linux",
            "hermes",
            "/root/.hermes/hermes-agent/venv/bin/hermes",
            &[],
        ),
        (
            "linux",
            "openclaw",
            node,
            &[
                "node",
                "/usr/lib/node_modules/openclaw/dist/index.js",
                "gateway",
            ],
        ),
        ("linux", "openclaw", "/usr/bin/openclaw-desktop", &[]),
        ("linux", "paseo", "/opt/Paseo/Paseo.bin", &[]),
        (
            "linux",
            "pi",
            node,
            &[
                "node",
                "/usr/lib/node_modules/@mariozechner/pi-coding-agent/dist/cli.js",
            ],
        ),
    ];
    for (platform, agent, image, argv) in cases {
        let mut agents_own = process(5_000_300, 1, image).owned_by(SYSTEM);
        if !argv.is_empty() {
            agents_own = agents_own.argv(argv);
        }
        let machine = Machine::new(vec![agents_own]);
        let report = probe_all(&published(platform), &machine);
        assert_eq!(
            stopped(&report),
            vec![5_000_300],
            "{platform} {image}: {report:?}"
        );
        assert_eq!(report.processes[0].agent, *agent, "{platform} {image}");
    }
}

/// Programs of the operating system, services and other products that run as
/// the system account, some of them under the very name of an agent: no
/// published plan, on any platform, ends one.
#[test]
fn no_published_plan_ends_a_program_of_the_system_or_of_another_product() {
    let names_of_agents: Vec<String> = crate::agent_visibility_params::agent_stop_plans()
        .values()
        .flat_map(|plan| plan.separable.iter().chain(&plan.host))
        .flat_map(|entry| entry.names.clone())
        .collect();
    let mut images: Vec<String> = list(&[
        "/usr/lib/systemd/systemd-journald",
        "/usr/sbin/sshd",
        "/usr/sbin/cron",
        "/usr/bin/dbus-daemon",
        "/usr/bin/dockerd",
        "/usr/bin/containerd-shim-runc-v2",
        "/usr/bin/python3.12",
        "/usr/bin/node",
        "/usr/libexec/packagekitd",
        "/usr/lib/snapd/snapd",
        "/usr/libexec/trustd",
        "/usr/sbin/mDNSResponder",
        "/System/Library/CoreServices/launchservicesd",
        "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect",
        r"C:\Windows\System32\spoolsv.exe",
        r"C:\Windows\System32\taskhostw.exe",
        r"C:\Windows\servicing\TrustedInstaller.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
        "/usr/bin/edamame_posture",
        "/Library/Application Support/EDAMAME/edamame_helper",
        r"C:\Program Files\EDAMAME\edamame_helper.exe",
    ]);
    // Each name of an agent, among the programs of the system and in a
    // folder of another product.
    for name in &names_of_agents {
        images.push(format!("/usr/sbin/{name}"));
        images.push(format!("/usr/libexec/{name}"));
        images.push(format!("/usr/lib/systemd/{name}"));
        images.push(format!(
            "/System/Library/PrivateFrameworks/X.framework/{name}"
        ));
        images.push(format!("/opt/another-product/{name}"));
        images.push(format!("C:\\Windows\\System32\\{name}.exe"));
        images.push(format!("C:\\Program Files\\Another Product\\{name}.exe"));
    }
    let processes: Vec<Process> = images
        .iter()
        .enumerate()
        .map(|(index, image)| process(5_001_000 + index as u32, 1, image).owned_by(SYSTEM))
        .collect();
    for platform in EVERYWHERE {
        let machine = Machine::new(processes.clone());
        let report = probe_all(&published(platform), &machine);
        assert!(report.measured, "{platform}");
        assert!(
            machine.delivered().is_empty(),
            "{platform}: {:?}",
            report
                .processes
                .iter()
                .filter(|row| row.outcome != OUTCOME_REFUSED)
                .collect::<Vec<_>>()
        );
        // The same programs of a user, under an agent's name: the check has
        // something to keep.
        assert!(!report.processes.is_empty(), "{platform}");
    }
}
