//! Tests of the quarantine of an agent's launch programs: what a plan may
//! name, and, on macOS and Linux, the lock itself, of files each test
//! creates in a temporary directory of its own.

use super::engine::{run, Context};
use super::ledger::LedgerPlace;
use super::places::{
    command_file, comparable, entry_is_sound, expand, holds_evidence, is_in_another_home,
    is_system_place, own_names, program_name, refusal,
};
use super::*;
use crate::agent_visibility_params::{
    AgentQuarantineEntryJSON, AgentQuarantinePlanJSON, DesktopPlatform,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn entry(paths: &[&str], commands: &[&str], needles: &[&str]) -> AgentQuarantineEntryJSON {
    AgentQuarantineEntryJSON {
        platforms: list(&["linux", "macos", "windows"]),
        paths: list(paths),
        commands: list(commands),
        needles: list(needles),
    }
}

#[test]
fn a_command_is_the_program_itself_and_no_script_beside_it() {
    for (command, platform, file) in [
        ("claude", DesktopPlatform::Windows, "claude.exe"),
        ("Claude.EXE", DesktopPlatform::Windows, "Claude.EXE"),
        ("claude", DesktopPlatform::Macos, "claude"),
        ("claude", DesktopPlatform::Linux, "claude"),
    ] {
        assert_eq!(command_file(command, platform), file);
    }
}

#[test]
fn the_names_on_the_wire_are_fixed() {
    let request = AgentQuarantineRequest {
        agents: list(&["claude_code"]),
        action: AgentQuarantineAction::RevertAll,
        home: "/home/u".to_string(),
        images: list(&["/x/claude"]),
    };
    assert_eq!(
        serde_json::to_string(&request).unwrap(),
        r#"{"agents":["claude_code"],"action":"revert_all","home":"/home/u","images":["/x/claude"]}"#
    );
    for (text, action) in [
        ("verify", AgentQuarantineAction::Verify),
        ("apply", AgentQuarantineAction::Apply),
        ("revert", AgentQuarantineAction::Revert),
        ("revert_all", AgentQuarantineAction::RevertAll),
    ] {
        assert_eq!(
            serde_json::from_str::<AgentQuarantineAction>(&format!("\"{text}\"")).unwrap(),
            action
        );
    }
    // Every field is needed: nothing is guessed for a request read in part.
    for incomplete in [
        r#"{"action":"apply","home":"/home/u","images":[]}"#,
        r#"{"agents":[],"home":"/home/u","images":[]}"#,
        r#"{"agents":[],"action":"apply","images":[]}"#,
        r#"{"agents":[],"action":"apply","home":"/home/u"}"#,
    ] {
        assert!(serde_json::from_str::<AgentQuarantineRequest>(incomplete).is_err());
    }
    let report = AgentQuarantineReport {
        measured: true,
        detail: String::new(),
        files: vec![AgentQuarantineFile {
            agent: "claude_code".to_string(),
            path: "/x/claude".to_string(),
            state: QUARANTINE_LOCKED.to_string(),
            detail: QUARANTINE_LOCKED_NOW.to_string(),
        }],
    };
    assert_eq!(
        serde_json::to_string(&report).unwrap(),
        r#"{"measured":true,"detail":"","files":[{"agent":"claude_code","path":"/x/claude","state":"locked","detail":"locked now"}]}"#
    );
    assert_eq!(report.count(QUARANTINE_LOCKED), 1);
    assert_eq!(report.count(QUARANTINE_OPEN), 0);
}

// ---------------------------------------------------------------------------
// What a plan may name, and what is never locked
// ---------------------------------------------------------------------------

#[test]
fn a_plan_entry_that_could_name_another_program_is_not_used() {
    let good = [
        entry(
            &["~/.local/bin/claude"],
            &["claude"],
            &["/claude/versions/"],
        ),
        entry(
            &["/Applications/Cursor.app/Contents/MacOS/Cursor"],
            &[],
            &["/cursor.app/contents/macos/"],
        ),
        entry(
            &["C:/Program Files/Paseo/Paseo.exe"],
            &["paseo.exe"],
            &["/program files/paseo/"],
        ),
        entry(
            &["~/AppData/Local/AnthropicClaude/app-*/claude.exe"],
            &[],
            &["/anthropicclaude/app-"],
        ),
        entry(&[], &["codex"], &["/node_modules/@openai/codex/"]),
        entry(&["~/.pi/versions/*"], &[], &["/.pi/versions/"]),
    ];
    for entry in &good {
        assert!(entry_is_sound(entry), "{entry:?}");
    }
    let commands: &[&str] = &[
        "node",
        "node22",
        "Python3.12",
        "bun",
        "deno",
        "ruby",
        "java",
        "sh",
        "bash",
        "zsh",
        "powershell.exe",
        "cmd",
        "sudo",
        "tmux",
        "npm",
        "npx",
        "uv",
        "git",
        "code",
        "electron",
        "edamame_posture",
        "edamame",
        "systemd",
        "a",
        "",
        "../claude",
        "bin/claude",
        "cla*de",
    ];
    for command in commands {
        assert!(
            !entry_is_sound(&entry(&[], &[command], &["/claude/versions/"])),
            "command {command:?}"
        );
    }
    let places: &[&str] = &[
        "~/.local/bin/node",
        "/usr/local/bin/python3",
        "/opt/x/bash",
        "claude",
        "bin/claude",
        "~claude",
        "~/",
        "~/a/../claude",
        "/opt//claude",
        "/opt/./claude",
        "/*/bin/claude",
        "~/*/claude",
        "/a/*/b/*/c/*/claude",
        "C:\\Users\\u\\claude.exe",
        "/opt/claude/node.exe",
        "",
    ];
    for place in places {
        assert!(
            !entry_is_sound(&entry(&[place], &[], &["/claude/versions/"])),
            "place {place:?}"
        );
    }
    // What a Linux package installs is named in full: the product's own
    // folder up to its end, or the one program in /usr/bin.
    for needle in [
        "/usr/share/qtool/",
        "/usr/lib/qtool/bin/",
        "/usr/lib64/qtool/",
        "/usr/libexec/qtool/",
        "/usr/bin/qtool",
        "/usr/lib/node_modules/@x/qtool/",
        "/usr/local/lib/qtool/",
    ] {
        assert!(
            entry_is_sound(&entry(&["/usr/bin/qtool"], &[], &[needle])),
            "needle {needle:?}"
        );
    }
    let needles: &[&str] = &[
        "/usr/share/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/libexec/",
        "/usr/bin/",
        "/usr/share/qtool",
        "/usr/lib/qtool",
        "/usr/lib/node/",
        "/usr/lib/python3/qtool/",
        "/usr/lib/python3.12/qtool/",
        "/usr/lib/x86_64-linux-gnu/qtool/",
        "/usr/lib/systemd/qtool/",
        "/usr/lib/jvm/qtool/",
        "/usr/lib/git-core/",
        "/usr/lib/1.2.3/qtool/",
        "/usr/lib/bin/qtool/",
        "/usr/bin/python3",
        "/usr/bin/bash",
        "/usr/bin/qtool/",
        "/usr/bin/qtool/tool",
        "/usr/sbin/qtool",
        "/usr/include/qtool/",
        "/usr/qtool/",
        "",
        "/",
        "/bin/",
        "/usr/local/bin/",
        "/node_modules/",
        "/node_modules/.bin/",
        "/versions/",
        "/versions/1.2.3/",
        "/applications/",
        "/contents/macos/",
        "/app/",
        "claude",
        "claude/versions/",
        "/cla*de/",
        "/pi/",
    ];
    for needle in needles {
        assert!(
            !entry_is_sound(&entry(&["~/.local/bin/claude"], &[], &[needle])),
            "needle {needle:?}"
        );
        // One weak piece of evidence spoils the entry.
        assert!(!entry_is_sound(&entry(
            &["~/.local/bin/claude"],
            &[],
            &["/claude/versions/", needle]
        )));
    }
    assert!(!entry_is_sound(&entry(&[], &[], &["/claude/versions/"])));
    assert!(!entry_is_sound(&entry(&["~/.local/bin/claude"], &[], &[])));
}

#[test]
fn a_shared_program_a_system_program_and_ours_are_refused_whatever_the_plan() {
    let needles = list(&["/claude/versions/", "/claude/", "/edamame/", "/x/"]);
    let on =
        |path: &str, platform| refusal(path, platform, &needles, &[], Some("/opt/x/own-image"));
    // The evidence is there each time: the name or the place refuses.
    for path in [
        "/home/u/.local/share/claude/versions/node",
        "/home/u/claude/versions/python3.12",
        "/home/u/claude/versions/bash",
        "/home/u/claude/versions/bun",
        "/home/u/claude/versions/ruby3.2",
        "/home/u/claude/versions/java-17",
        "/home/u/claude/versions/node-v22.1.0",
        "/home/u/claude/versions/busybox",
        "/home/u/claude/versions/sudo",
        "/home/u/claude/versions/git",
    ] {
        assert_eq!(
            on(path, DesktopPlatform::Linux),
            Some("a runtime, a shell or a tool other programs share"),
            "{path}"
        );
    }
    assert_eq!(
        on(
            "C:\\Users\\u\\claude\\versions\\Node.EXE",
            DesktopPlatform::Windows
        ),
        Some("a runtime, a shell or a tool other programs share")
    );
    for path in [
        "/home/u/claude/versions/edamame_posture",
        "/Applications/EDAMAME Security.app/Contents/MacOS/claude/versions/x",
        "/opt/edamame/claude/versions/tool",
        "/opt/x/own-image",
    ] {
        assert_eq!(
            on(path, DesktopPlatform::Macos),
            Some("a program of EDAMAME"),
            "{path}"
        );
    }
    let system = Some("a program of the operating system");
    for path in [
        "/usr/bin/claude/versions/x",
        "/bin/claude/versions/x",
        "/usr/share/claude/versions/x",
        "/usr/lib/claude/versions/x",
        "/lib/claude/versions/x",
        "/etc/claude/versions/x",
        "/proc/1/claude/versions/x",
    ] {
        assert_eq!(on(path, DesktopPlatform::Linux), system, "{path}");
    }
    for path in [
        "/System/Applications/claude/versions/x",
        "/System/Volumes/Data/usr/bin/claude/versions/x",
        "/usr/bin/claude/versions/x",
        "/sbin/claude/versions/x",
        "/private/etc/claude/versions/x",
    ] {
        assert_eq!(on(path, DesktopPlatform::Macos), system, "{path}");
    }
    for path in [
        "C:\\Windows\\System32\\claude\\versions\\x.exe",
        "\\\\?\\C:\\WINDOWS\\claude\\versions\\x.exe",
        "\\\\?\\UNC\\server\\share\\claude\\versions\\x.exe",
        "\\\\server\\share\\claude\\versions\\x.exe",
    ] {
        assert_eq!(on(path, DesktopPlatform::Windows), system, "{path}");
    }
    // What is installed beside the system is not the system's.
    for (path, platform) in [
        ("/usr/local/lib/claude/versions/x", DesktopPlatform::Linux),
        (
            "/usr/lib/node_modules/@x/claude/versions/x",
            DesktopPlatform::Linux,
        ),
        ("/usr/local/claude/versions/x", DesktopPlatform::Macos),
        ("/opt/claude/versions/2.1.251", DesktopPlatform::Linux),
        (
            "/Users/u/.local/share/claude/versions/2.1.251",
            DesktopPlatform::Macos,
        ),
        (
            "\\\\?\\C:\\Users\\u\\claude\\versions\\2.1.251",
            DesktopPlatform::Windows,
        ),
    ] {
        assert_eq!(on(path, platform), None, "{path}");
    }
    // And without the evidence nothing is the agent's.
    assert_eq!(
        on("/home/u/bin/claude", DesktopPlatform::Linux),
        Some(super::places::NOT_THE_AGENTS)
    );
    assert!(!is_system_place(
        "/home/usr/bin/x",
        DesktopPlatform::Linux,
        &needles
    ));
    assert!(holds_evidence(
        "/Users/U/.local/share/Claude/Versions/1",
        &needles
    ));
    assert_eq!(program_name("C:\\x\\Claude.EXE"), "claude");
    assert_eq!(
        comparable("/System/Volumes/Data/Users/u/X"),
        "/users/u/x".to_string()
    );
}

/// An agent installed from a Linux package is below `/usr`, among the
/// programs of the system. Only what the plan names there in full is the
/// agent's.
#[test]
fn a_linux_package_is_the_agents_only_where_the_plan_names_it_in_full() {
    let system = Some("a program of the operating system");
    let shared = Some("a runtime, a shell or a tool other programs share");
    let own = list(&["qtool"]);
    let on = |platform, needles: &[&str], path: &str| {
        refusal(path, platform, &list(needles), &own, None)
    };
    let linux = |needles: &[&str], path: &str| on(DesktopPlatform::Linux, needles, path);
    for (needle, path) in [
        ("/usr/share/qtool/", "/usr/share/qtool/qtool"),
        ("/usr/share/qtool/", "/usr/share/qtool/bin/qtool"),
        ("/usr/lib/qtool/", "/usr/lib/qtool/qtool"),
        ("/usr/lib64/qtool/", "/usr/lib64/qtool/qtool"),
        ("/usr/libexec/qtool/", "/usr/libexec/qtool/qtool"),
        ("/usr/bin/qtool", "/usr/bin/qtool"),
    ] {
        assert_eq!(linux(&[needle], path), None, "{path}");
        // The same text further in is not that place.
        assert_eq!(
            linux(&[needle], &format!("/usr/lib/other{path}")),
            system,
            "{path}"
        );
        assert_eq!(
            linux(&[needle], &format!("/home/u{path}")),
            Some(super::places::NOT_THE_AGENTS),
            "{path}"
        );
        // Nor is it the agent's on macOS.
        assert_eq!(
            on(DesktopPlatform::Macos, &[needle], path),
            system,
            "{path}"
        );
    }
    // A program in /usr/bin is named whole.
    for path in [
        "/usr/bin/qtool-other",
        "/usr/bin/qtool2",
        "/usr/bin/qtool/qtool",
        "/usr/sbin/qtool",
        "/bin/qtool",
    ] {
        assert_eq!(linux(&["/usr/bin/qtool"], path), system, "{path}");
    }
    // Another product's folder, and a needle that is no full place.
    assert_eq!(
        linux(&["/usr/share/qtool/"], "/usr/share/qtool-other/qtool"),
        system
    );
    for needle in ["/usr/share/", "/usr/lib/", "/qtool/", "/share/qtool/"] {
        assert_eq!(linux(&[needle], "/usr/share/qtool/qtool"), system);
        assert_eq!(linux(&[needle], "/usr/lib/qtool/qtool"), system);
    }
    // What other programs share stays so inside the product's folder.
    for path in [
        "/usr/lib/qtool/node",
        "/usr/lib/qtool/bin/python3.12",
        "/usr/lib/qtool/bash",
    ] {
        assert_eq!(linux(&["/usr/lib/qtool/"], path), shared, "{path}");
    }
    assert_eq!(linux(&["/usr/bin/python3"], "/usr/bin/python3"), shared);
    assert_eq!(
        linux(&["/usr/lib/qtool/"], "/usr/lib/qtool/edamame_posture"),
        Some("a program of EDAMAME")
    );
}

/// The commands of everybody share a few folders: one of them is an agent's
/// only when its stop plan knows it by its own name, whatever the evidence
/// says of its path.
#[test]
fn a_command_beside_those_of_the_system_is_the_agents_by_its_name_only() {
    use super::places::ANOTHER_COMMAND;
    use DesktopPlatform::{Linux, Macos};
    let own = list(&["qtool", "qtool-desktop"]);
    for needle in ["/local/bin/cat", "/bin/cat", "/cat", "/usr/bin/cat"] {
        for path in [
            "/usr/bin/cat",
            "/usr/local/bin/cat",
            "/bin/cat",
            "/sbin/cat",
            "/usr/sbin/cat",
            "/usr/local/sbin/cat",
        ] {
            for platform in [Linux, Macos] {
                let said = refusal(path, platform, &list(&[needle]), &own, None);
                assert!(said.is_some(), "{needle} {path}");
            }
        }
        let local = refusal(
            "/usr/local/bin/cat",
            Linux,
            &list(&[needle, "/local/bin/cat"]),
            &own,
            None,
        );
        assert_eq!(local, Some(ANOTHER_COMMAND), "{needle}");
    }
    let on = |path: &str, own: &[String]| {
        let needles = [path.to_string()];
        refusal(path, Linux, &needles, own, None)
    };
    assert_eq!(on("/usr/bin/cat", &own), Some(ANOTHER_COMMAND));
    assert_eq!(on("/usr/bin/qtool", &own), None);
    assert_eq!(on("/usr/bin/qtool-desktop", &own), None);
    assert_eq!(on("/usr/local/bin/qtool", &own), None);
    assert_eq!(on("/usr/bin/qtool", &[]), Some(ANOTHER_COMMAND));
    // Below those folders, and in the others, the evidence tells.
    assert_eq!(on("/usr/local/bin/qtool.d/run", &[]), None);
    assert_eq!(on("/opt/qtool/bin/run", &[]), None);

    // A runtime is nobody's, also where a stop plan names it.
    let embedded: crate::agent_visibility_params::AgentVisibilityParamsJSON =
        serde_json::from_str(&crate::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB)
            .expect("the embedded params");
    for (agent, plan) in &embedded.agent_stop_plans {
        for platform in [Linux, Macos] {
            let own = own_names(plan, platform);
            for runtime in ["node", "bun", "deno", "python3", "python3.12", "ruby"] {
                assert!(!own.contains(&runtime.to_string()), "{agent}: {runtime}");
                for folder in ["/usr/bin", "/usr/local/bin"] {
                    let path = format!("{folder}/{runtime}");
                    let needles = [path.clone()];
                    assert!(
                        refusal(&path, platform, &needles, &own, None).is_some(),
                        "{agent}: {path}"
                    );
                    // Not by the list of the shared programs alone.
                    assert!(super::places::is_another_command(&path, &own));
                }
            }
        }
    }
    let of = |agent: &str| own_names(&embedded.agent_stop_plans[agent], Linux);
    let openclaw = &embedded.agent_stop_plans["openclaw"];
    assert!(
        openclaw
            .separable
            .iter()
            .chain(&openclaw.host)
            .any(|entry| entry.names.iter().any(|name| name == "node")),
        "its stop plan names the runtime, with the script it runs"
    );
    assert_eq!(on("/usr/bin/openclaw-desktop", &of("openclaw")), None);
    assert_eq!(on("/usr/bin/claude", &of("claude_code")), None);
    assert_eq!(on("/usr/bin/claude", &of("codex")), Some(ANOTHER_COMMAND));
}

#[test]
fn a_program_in_the_home_of_another_user_is_known_as_one() {
    let home = Path::new("/home/ann");
    let other = Some(Path::new("/srv/homes/bob"));
    let case = |path: &str, owner, owners_home| {
        is_in_another_home(Path::new(path), owner, home, 1000, owners_home)
    };
    // Another account's file, in its own home wherever that is, or beside
    // this one.
    assert!(case("/srv/homes/bob/claude", 1001, other));
    assert!(case("/home/bob/claude", 1001, None));
    assert!(case("/home/bob/claude", 0, Some(Path::new("/root"))));
    // This user's file, a file in this home, a shared installation.
    assert!(!case("/home/bob/claude", 1000, None));
    assert!(!case("/home/ann/claude", 0, Some(Path::new("/root"))));
    assert!(!case("/home/ann/claude", 1001, other));
    assert!(!case("/opt/claude/claude", 0, Some(Path::new("/root"))));
    assert!(!case("/opt/homebrew/claude", 1001, other));
    // Root's home has no home beside it.
    assert!(!is_in_another_home(
        Path::new("/opt/claude"),
        1001,
        Path::new("/root"),
        0,
        None
    ));
}

/// Whose a file with several names may be, as decisions over values: only
/// the system account can make most of these files.
#[test]
fn a_file_with_several_names_belongs_to_one_owner() {
    use super::places::{any_in_a_home, are_in_one_profile, evidence_folders, is_one_owners};
    // The user's own file, wherever its names are.
    assert!(is_one_owners(1000, 1000, true));
    assert!(is_one_owners(1000, 1000, false));
    // The system account's, only when no user could have made the name.
    assert!(is_one_owners(0, 1000, false));
    assert!(!is_one_owners(0, 1000, true));
    // Any other account's: never.
    assert!(!is_one_owners(1001, 1000, false));
    assert!(!is_one_owners(1001, 1000, true));

    let homes = [
        PathBuf::from("/home/ann"),
        PathBuf::from("/srv/bob"),
        PathBuf::from("/"),
    ];
    let shared = "/usr/local/lib/node_modules/@x/qtool/bin/qtool";
    assert!(!any_in_a_home(&list(&[shared, "/opt/qtool"]), &homes));
    assert!(any_in_a_home(&list(&[shared, "/srv/bob/qtool"]), &homes));
    assert!(!any_in_a_home(&list(&["/srv/bobby/qtool"]), &homes));

    // Where the other names are looked for: the folders of the evidence.
    assert_eq!(
        evidence_folders(
            r"\\?\C:\Users\U\npm\node_modules\@X\qtool\bin\qtool.exe",
            &list(&["/node_modules/@x/qtool/", "/@x/qtool/bin/qtool", "/other/"])
        ),
        [PathBuf::from(r"\\?\C:\Users\U\npm\node_modules\@X\qtool\")]
    );

    let ann = Path::new(r"C:\Users\Ann");
    for (names, one) in [
        (
            [r"C:\Users\Ann\a\qtool.exe", r"c:\users\ann\b\qtool.exe"],
            true,
        ),
        (
            [r"C:\Program Files\a\qtool.exe", r"C:\tools\qtool.exe"],
            true,
        ),
        ([r"C:\Users\Ann\a\qtool.exe", r"C:\tools\qtool.exe"], false),
        (
            [r"C:\Users\Ann\a\qtool.exe", r"C:\Users\Annie\qtool.exe"],
            false,
        ),
        (
            [r"C:\Users\Bob\a\qtool.exe", r"C:\Users\Bob\b\qtool.exe"],
            false,
        ),
    ] {
        assert_eq!(are_in_one_profile(&list(&names), ann), one, "{names:?}");
    }
}

/// Every published plan of this build is usable as it is: no entry is left
/// out, no plan names a platform by another name, and none is marked as
/// measured in the embedded copy.
#[test]
fn every_embedded_plan_is_sound_and_none_is_marked_measured() {
    let embedded: crate::agent_visibility_params::AgentVisibilityParamsJSON =
        serde_json::from_str(&crate::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB)
            .expect("the embedded params");
    assert_eq!(embedded.agent_quarantine_plans.len(), 9);
    for (agent, plan) in &embedded.agent_quarantine_plans {
        for entry in &plan.entries {
            assert!(entry_is_sound(entry), "{agent}: {entry:?}");
            for platform in &entry.platforms {
                assert!(["linux", "macos", "windows"].contains(&platform.as_str()));
            }
        }
        assert!(plan.validated_platforms.is_empty(), "{agent}");
    }
}

/// Real paths of the agents' programs, as an installation or the vendor's
/// package has them, are taken with the published evidence of that agent and
/// of no other.
#[test]
fn the_published_evidence_takes_the_programs_of_one_agent_only() {
    use DesktopPlatform::{Linux, Macos, Windows};
    let embedded: crate::agent_visibility_params::AgentVisibilityParamsJSON =
        serde_json::from_str(&crate::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB)
            .expect("the embedded params");
    let plans = &embedded.agent_quarantine_plans;
    let own = |agent: &str, platform| {
        embedded
            .agent_stop_plans
            .get(agent)
            .map(|plan| own_names(plan, platform))
            .unwrap_or_default()
    };
    for (agent, platform, path) in [
        (
            "claude_code",
            Macos,
            "/Users/u/.local/share/claude/versions/2.1.332",
        ),
        (
            "claude_code",
            Macos,
            "/Users/u/.local/share/claude/ClaudeCode.app/Contents/MacOS/claude",
        ),
        (
            "claude_code",
            Macos,
            "/opt/homebrew/Caskroom/claude-code/2.1.358/claude",
        ),
        ("claude_code", Linux, "/usr/bin/claude"),
        (
            "claude_code",
            Linux,
            "/usr/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        ),
        ("claude_code", Windows, r"C:\Users\u\.local\bin\claude.exe"),
        (
            "claude_code",
            Windows,
            r"\\?\C:\Users\u\.local\share\claude\versions\2.1.358",
        ),
        (
            "claude_code",
            Windows,
            r"C:\Users\u\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe",
        ),
        (
            "claude_code",
            Windows,
            r"C:\Users\u\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe",
        ),
        // From bun: the installed file, and its name in bun's cache.
        (
            "claude_code",
            Linux,
            "/home/u/.bun/install/global/node_modules/@anthropic-ai/claude-code-linux-x64/claude",
        ),
        (
            "claude_code",
            Linux,
            "/home/u/.bun/install/cache/@anthropic-ai/claude-code-linux-x64@2.1.357@@@1/claude",
        ),
        (
            "claude_code",
            Macos,
            "/Users/u/.bun/install/global/node_modules/@anthropic-ai/claude-code-darwin-arm64/claude",
        ),
        (
            "claude_code",
            Windows,
            r"C:\Users\u\.bun\install\global\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe",
        ),
        (
            "claude_code",
            Windows,
            r"C:\Users\u\.bun\install\cache\@anthropic-ai\claude-code-win32-x64@2.1.357@@@1\claude.exe",
        ),
        (
            "claude_desktop",
            Macos,
            "/Applications/Claude.app/Contents/MacOS/Claude",
        ),
        (
            "claude_desktop",
            Linux,
            "/usr/lib/claude-desktop/claude-desktop",
        ),
        (
            "claude_desktop",
            Windows,
            r"C:\Users\u\AppData\Local\AnthropicClaude\app-1.2.3\claude.exe",
        ),
        (
            "cline",
            Linux,
            "/home/u/.nvm/versions/node/v24.1.0/lib/node_modules/cline/bin/cline",
        ),
        ("cline", Linux, "/usr/bin/cline-app"),
        ("cline", Linux, "/usr/bin/cline-cli"),
        (
            "cline",
            Macos,
            "/Applications/Cline.app/Contents/MacOS/cline-app",
        ),
        (
            "cline",
            Macos,
            "/Users/u/Applications/Cline.app/Contents/MacOS/cline-cli",
        ),
        (
            "cline",
            Windows,
            r"C:\Users\u\AppData\Local\Cline\cline-app.exe",
        ),
        (
            "cline",
            Windows,
            r"C:\Users\u\AppData\Local\Cline\cline-cli.exe",
        ),
        (
            "codex",
            Linux,
            "/home/u/.codex/packages/standalone/releases/0.180.0/bin/codex",
        ),
        (
            "codex",
            Linux,
            "/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
        ),
        (
            "codex",
            Linux,
            "/home/u/.bun/install/global/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
        ),
        (
            "codex",
            Linux,
            "/home/u/.bun/install/cache/@openai/codex@0.179.0@@@1/bin/codex.js",
        ),
        (
            "codex",
            Linux,
            "/home/linuxbrew/.linuxbrew/Caskroom/codex/0.180.0/bin/codex",
        ),
        (
            "codex",
            Linux,
            "/home/u/.vscode/extensions/openai.chatgpt-26.1218.102019-linux-x64/bin/linux-x86_64/codex",
        ),
        (
            "codex",
            Macos,
            "/opt/homebrew/Caskroom/codex/0.180.0/bin/codex",
        ),
        (
            "codex",
            Macos,
            "/Users/u/.bun/install/global/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex",
        ),
        (
            "codex",
            Windows,
            r"C:\Users\u\.cursor\extensions\openai.chatgpt-26.1218.102019-win32-x64\bin\windows-x86_64\codex.exe",
        ),
        (
            "codex",
            Windows,
            r"C:\Users\u\.bun\install\cache\@openai\codex@0.179.0-1f@@@1\vendor\x86_64-pc-windows-msvc\bin\codex.exe",
        ),
        (
            "codex",
            Macos,
            "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
        ),
        (
            "codex",
            Windows,
            r"C:\Users\u\AppData\Roaming\npm\node_modules\@openai\codex\node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\bin\codex.exe",
        ),
        (
            "cursor",
            Macos,
            "/Applications/Cursor.app/Contents/MacOS/Cursor",
        ),
        ("cursor", Linux, "/usr/share/cursor/cursor"),
        (
            "cursor",
            Linux,
            "/home/u/.local/share/cursor-agent/versions/2026.12.20/cursor-agent",
        ),
        (
            "cursor",
            Windows,
            r"C:\Users\u\AppData\Local\Programs\cursor\Cursor.exe",
        ),
        ("cursor", Windows, r"C:\Program Files\cursor\Cursor.exe"),
        (
            "hermes",
            Linux,
            "/home/u/.hermes/hermes-agent/venv/bin/hermes",
        ),
        (
            "openclaw",
            Macos,
            "/opt/homebrew/lib/node_modules/openclaw/openclaw.mjs",
        ),
        ("openclaw", Linux, "/usr/bin/openclaw-desktop"),
        ("paseo", Linux, "/opt/Paseo/Paseo.bin"),
        ("pi", Linux, "/home/u/.pi/agent/bin/pi"),
    ] {
        for (other, plan) in plans {
            let said = refusal(
                path,
                platform,
                &plan.needles_on(platform),
                &own(other, platform),
                None,
            );
            assert_eq!(
                said.is_none(),
                other == agent,
                "{path} for {other}: {said:?}"
            );
        }
    }
    // Beside them, what is not an agent's: another program of that name, a
    // program of the system, the runtime an agent carries.
    for (platform, path) in [
        (Macos, "/usr/local/bin/claude"),
        (Linux, "/home/u/bin/codex"),
        (Linux, "/usr/bin/claude-other"),
        (Linux, "/usr/bin/cline-app-notes"),
        (
            Macos,
            "/Applications/Not Cline.app/Contents/MacOS/cline-app",
        ),
        // The commands of pnpm are scripts, the ones of bun on Windows
        // launchers: nothing in their path says whose they are.
        (Linux, "/home/u/.local/share/pnpm/bin/claude"),
        (Linux, "/home/u/.local/share/pnpm/bin/codex"),
        (Windows, r"C:\Users\u\.bun\bin\claude.exe"),
        // The runtime the terminal agent of Cursor carries.
        (
            Linux,
            "/home/u/.local/share/cursor-agent/versions/2026.12.20/node",
        ),
        (
            Windows,
            r"C:\Users\u\AppData\Local\cursor-agent\versions\2026.12.20\node.exe",
        ),
        (Linux, "/usr/share/cursor-theme/cursor"),
        (Linux, "/home/u/.hermes/hermes-agent/venv/bin/python3.12"),
        (Windows, r"C:\Users\u\AppData\Local\hermes\git\bin\bash.exe"),
        (Windows, r"C:\Users\u\bin\claude.exe"),
        (Windows, r"C:\Users\u\bin\cline-app.exe"),
        (
            Windows,
            r"C:\Users\u\AppData\Local\Cline Notes\cline-app.exe",
        ),
        (
            Windows,
            r"C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        ),
    ] {
        for (agent, plan) in plans {
            assert!(
                refusal(
                    path,
                    platform,
                    &plan.needles_on(platform),
                    &own(agent, platform),
                    None
                )
                .is_some(),
                "{path} for {agent}"
            );
        }
    }
}

#[test]
fn a_wildcard_names_the_folders_that_match_and_no_hidden_one() {
    let temporary = tempfile::tempdir().unwrap();
    let home = temporary.path();
    for folder in ["app-1.2", "app-1.10", "app", ".app-9", "other"] {
        std::fs::create_dir_all(home.join("Local/Tool").join(folder)).unwrap();
    }
    let found = |place: &str| -> Vec<String> {
        let found = expand(place, home);
        assert!(found.unread.is_empty(), "{found:?}");
        found
            .paths
            .iter()
            .map(|path| {
                path.strip_prefix(home)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    };
    assert_eq!(
        found("~/Local/Tool/app-*/tool"),
        ["Local/Tool/app-1.10/tool", "Local/Tool/app-1.2/tool"]
    );
    assert_eq!(found("~/Local/Tool/*.2"), ["Local/Tool/app-1.2"]);
    assert_eq!(found("~/Local/None/*/tool"), [""; 0]);
    // Without a wildcard the place is given whether it is there or not.
    assert_eq!(found("~/Local/None/tool"), ["Local/None/tool"]);
    assert_eq!(
        expand("/opt/x/tool", home).paths,
        [PathBuf::from("/opt/x/tool")]
    );
}

/// A ledger that was there once and is no more, or cannot be read, says so,
/// to who reads it and to who changes it, and once made anew as well: a lock
/// that is in no ledger may be one of ours then.
#[test]
fn a_ledger_that_was_lost_says_so() {
    let temporary = tempfile::tempdir().unwrap();
    let place = LedgerPlace::at(&temporary.path().join("private"));
    let read = || place.read().0.lost_one;
    let changed = || {
        let changed = place.change(|ledger| ledger.lost_one).unwrap();
        changed.written.unwrap();
        changed.value
    };
    assert!(!read(), "there was none");
    assert!(!changed(), "the first one is made");
    assert!(!read());
    std::fs::remove_file(place.file()).unwrap();
    assert!(read(), "it was removed");
    assert!(changed());
    assert!(read(), "it was made anew");

    let place = LedgerPlace::at(&temporary.path().join("another"));
    let changed = || place.change(|ledger| ledger.lost_one).unwrap();
    assert!(!changed().value);
    std::fs::write(place.file(), "{").unwrap();
    assert!(place.read().0.lost_one, "it cannot be read");
    assert!(changed().value);
    assert!(place.read().0.lost_one, "it was put aside and made anew");
}

// ---------------------------------------------------------------------------
// The time an order takes, on every platform
// ---------------------------------------------------------------------------

/// Keys no other test has.
fn keys(test: &str, count: usize) -> Vec<super::orders::Key> {
    (0..count)
        .map(|number| (super::engine::Kind::Agents, format!("{test} {number}")))
        .collect()
}

#[test]
fn work_that_does_not_end_is_left_and_tells_the_next_order() {
    use super::orders::{in_time, EARLIER_ORDER, NOT_IN_TIME};
    let keys = keys("not ending", 2);
    let ends = std::sync::Arc::new(AtomicBool::new(false));
    let is_over = ends.clone();
    let (saw, seen) = std::sync::mpsc::channel();
    let begun = std::time::Instant::now();
    let answers = in_time(&keys, Duration::from_millis(200), move |at, given_up| {
        if at == 0 {
            while !is_over.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            saw.send(given_up.load(Ordering::SeqCst)).unwrap();
        }
        at
    });
    assert_eq!(answers, [Err(NOT_IN_TIME.to_string()), Ok(1)]);
    let begun_again = std::time::Instant::now();
    assert!(begun_again - begun >= Duration::from_millis(200));
    let answers = in_time(&keys, Duration::from_secs(30), |at, _| at);
    assert_eq!(answers, [Err(EARLIER_ORDER.to_string()), Ok(1)]);
    assert!(begun_again.elapsed() < Duration::from_secs(10), "at once");
    // The work goes on, knows that nobody waits, and frees the home.
    ends.store(true, Ordering::SeqCst);
    assert!(seen.recv().unwrap(), "it was told");
    let begun = std::time::Instant::now();
    while in_time(&keys, Duration::from_secs(30), |at, _| at)[0].is_err() {
        assert!(begun.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// An order that ends while it waits for the one before says nothing of that
/// one: somebody still waits for it.
#[test]
fn an_order_that_only_waited_leaves_the_one_before_as_it_is() {
    use super::orders::{in_time, NOT_IN_TIME};
    let keys = keys("only waited", 1);
    let ends = std::sync::Arc::new(AtomicBool::new(false));
    let is_over = ends.clone();
    let (began, begun) = std::sync::mpsc::channel();
    let the_same = keys.clone();
    let first = std::thread::spawn(move || {
        in_time(&the_same, Duration::from_secs(60), move |at, _| {
            began.send(()).unwrap();
            while !is_over.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            at
        })
    });
    begun.recv().unwrap();
    for _ in 0..2 {
        let answers = in_time(&keys, Duration::from_millis(100), |at, _| at);
        assert_eq!(answers, [Err(NOT_IN_TIME.to_string())]);
    }
    ends.store(true, Ordering::SeqCst);
    assert_eq!(first.join().unwrap(), [Ok(0)]);
}

/// A machine with many users is not asked about all of them at the same time.
#[test]
fn a_few_parts_of_an_order_run_at_once() {
    use super::orders::{in_time, AT_ONCE};
    use std::sync::atomic::AtomicUsize;
    let keys = keys("at once", 40);
    let running = AtomicUsize::new(0);
    let answers = in_time(&keys, Duration::from_secs(60), move |_, _| {
        let begun = std::time::Instant::now();
        let at_once = running.fetch_add(1, Ordering::SeqCst) + 1;
        std::thread::sleep(Duration::from_millis(30));
        running.fetch_sub(1, Ordering::SeqCst);
        (at_once, begun.elapsed())
    });
    let answers: Vec<_> = answers.into_iter().map(Result::unwrap).collect();
    // On a machine that is this busy others start beside a slow one.
    if answers
        .iter()
        .all(|(_, took)| *took < Duration::from_millis(500))
    {
        assert!(answers.iter().all(|(at_once, _)| *at_once <= AT_ONCE));
    }
}

/// Homes that do not answer, more of them than run at once, keep no other one
/// from being served; and one that fails is an error of its own.
#[test]
fn work_that_does_not_end_keeps_no_other_waiting() {
    use super::orders::{in_time, NOT_IN_TIME};
    let keys = keys("many", 60);
    let ends = std::sync::Arc::new(AtomicBool::new(false));
    let is_over = ends.clone();
    let answers = in_time(&keys, Duration::from_secs(12), move |at, _| {
        while at < 20 && !is_over.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_ne!(at, 40, "this one fails, as the test wants");
        at
    });
    ends.store(true, Ordering::SeqCst);
    for (at, answer) in answers.into_iter().enumerate() {
        match at {
            0..20 => assert_eq!(answer, Err(NOT_IN_TIME.to_string())),
            40 => assert!(answer.is_err_and(|error| error != NOT_IN_TIME)),
            _ => assert_eq!(answer, Ok(at)),
        }
    }
    // The one that failed is not taken for one that still runs.
    let again = in_time(&keys[40..41], Duration::from_secs(5), |at, _| at);
    assert_eq!(again, [Ok(0)]);
}

// ---------------------------------------------------------------------------
// The lock, on files of the test
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod files {
    use super::*;
    use crate::process_control::agent_quarantine::engine::{
        release_unconfirmed, HOME_UNREADABLE, NO_HOME,
    };
    use crate::process_control::agent_quarantine::places::NOT_THE_AGENTS;
    use crate::process_control::agent_quarantine::program::{self, NotOpened};
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    mod away;
    mod damaged;
    mod in_time;
    mod limits;
    mod links;
    mod marks;
    mod random;
    mod refused;
    mod replaced;
    mod volumes;

    const START: u64 = 1_800_000_000;
    const HOUR: u64 = 3_600;

    /// A home with an agent `qtool` installed the way a native release is:
    /// `~/.local/bin/qtool` is a link to a file under its versions folder.
    struct Machine {
        _temporary: tempfile::TempDir,
        root: PathBuf,
        now: Cell<u64>,
        plans: RefCell<BTreeMap<String, AgentQuarantinePlanJSON>>,
        /// The programs the stop plan of every agent knows by their name.
        own_names: Vec<String>,
        only_validated: bool,
    }

    /// What an order on a [`Machine`] works with, also in another thread.
    #[derive(Clone)]
    struct Setting {
        home: PathBuf,
        ledger: LedgerPlace,
        now: u64,
        plans: BTreeMap<String, AgentQuarantinePlanJSON>,
        own_names: Vec<String>,
        only_validated: bool,
    }

    impl Setting {
        fn with<T>(
            &self,
            given_up: &AtomicBool,
            hook: &dyn Fn(&Path),
            call: impl FnOnce(&Context) -> T,
        ) -> T {
            call(&Context {
                platform: DesktopPlatform::current().expect("a desktop"),
                plans: self.plans.clone(),
                own_names: &|_| self.own_names.clone(),
                folders: list(&["~/.local/bin", "~/bin"]),
                ledger: Some(self.ledger.clone()),
                last_read: Default::default(),
                now: self.now,
                own_image: None,
                homes: &|| vec![self.home.clone()],
                only_validated: self.only_validated,
                given_up,
                before_open: hook,
                before_change: &|_| {},
            })
        }
    }

    fn plan(entries: Vec<AgentQuarantineEntryJSON>) -> AgentQuarantinePlanJSON {
        AgentQuarantinePlanJSON {
            entries,
            lock_images: true,
            validated_platforms: Vec::new(),
            to_measure: Vec::new(),
        }
    }

    impl Machine {
        fn new() -> Self {
            let temporary = tempfile::tempdir().expect("a directory");
            let root = temporary.path().canonicalize().expect("its real path");
            let machine = Self {
                _temporary: temporary,
                root,
                now: Cell::new(START),
                plans: RefCell::new(BTreeMap::new()),
                own_names: Vec::new(),
                only_validated: false,
            };
            machine.plans.borrow_mut().insert(
                "qtool".to_string(),
                plan(vec![entry(&[], &["qtool"], &["/share/qtool/versions/"])]),
            );
            std::fs::create_dir_all(machine.home().join(".local/bin")).unwrap();
            machine.install("1.0.0");
            machine
        }

        fn home(&self) -> PathBuf {
            self.root.join("homes/ann")
        }

        fn command(&self) -> PathBuf {
            self.home().join(".local/bin/qtool")
        }

        fn version(&self, version: &str) -> PathBuf {
            self.home()
                .join(".local/share/qtool/versions")
                .join(version)
        }

        fn ledger(&self) -> LedgerPlace {
            LedgerPlace::at(&self.root.join("private/agent-quarantine"))
        }

        /// Installs a version and makes the command name it.
        fn install(&self, version: &str) -> PathBuf {
            let program = self.version(version);
            script(&program, 0o755);
            let _ = std::fs::remove_file(self.command());
            symlink(&program, self.command()).unwrap();
            program
        }

        fn with<T>(&self, call: impl FnOnce(&Context) -> T) -> T {
            self.with_hook(&|_| {}, call)
        }

        fn with_hook<T>(&self, hook: &dyn Fn(&Path), call: impl FnOnce(&Context) -> T) -> T {
            self.setting().with(&AtomicBool::new(false), hook, call)
        }

        fn setting(&self) -> Setting {
            Setting {
                home: self.home(),
                ledger: self.ledger(),
                now: self.now.get(),
                plans: self.plans.borrow().clone(),
                own_names: self.own_names.clone(),
                only_validated: self.only_validated,
            }
        }

        fn request(&self, action: AgentQuarantineAction) -> AgentQuarantineRequest {
            AgentQuarantineRequest {
                agents: list(&["qtool"]),
                action,
                home: self.home().to_string_lossy().into_owned(),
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

        /// The same with the images of processes.
        fn ask_with(
            &self,
            action: AgentQuarantineAction,
            images: &[&Path],
        ) -> AgentQuarantineReport {
            let mut request = self.request(action);
            request.images = images
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            self.with(|context| run(&request, context))
        }

        fn revert_all(&self) -> AgentQuarantineReport {
            self.with(|context| run(&everything(), context))
        }

        fn upkeep(&self) -> AgentQuarantineReport {
            self.with(release_unconfirmed)
        }

        fn ledger_text(&self) -> String {
            std::fs::read_to_string(self.ledger().file()).unwrap_or_default()
        }

        fn add_plan(&self, agent: &str, entries: Vec<AgentQuarantineEntryJSON>) {
            self.plans
                .borrow_mut()
                .insert(agent.to_string(), plan(entries));
        }
    }

    /// The request to release everything.
    fn everything() -> AgentQuarantineRequest {
        AgentQuarantineRequest {
            agents: Vec::new(),
            action: AgentQuarantineAction::RevertAll,
            home: String::new(),
            images: Vec::new(),
        }
    }

    /// A program that ends with 7, at `path`.
    fn script(path: &Path, mode: u32) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\nexit 7\n").unwrap();
        set_mode(path, mode);
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    /// Starts the program: its exit code, or why it did not start.
    fn start(path: &Path) -> Result<Option<i32>, std::io::ErrorKind> {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match std::process::Command::new(path).status() {
                Ok(status) => return Ok(status.code()),
                // A child another test thread forked while this file was
                // written still holds it.
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && std::time::Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) => return Err(error.kind()),
            }
        }
    }

    const DENIED: Result<Option<i32>, std::io::ErrorKind> =
        Err(std::io::ErrorKind::PermissionDenied);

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

    /// What a lock for `qtool` writes on its file.
    fn for_qtool(change: program::Change) -> program::Trace {
        program::Trace {
            entry: 7,
            agents: list(&["qtool"]),
            by: None,
            change,
        }
    }

    fn mark(path: &Path) -> Option<program::Trace> {
        program::open(path).ok()?.trace()
    }

    /// The whole life of a lock: the program runs, is locked, is unlocked by
    /// the user, locked again, released, and runs again.
    #[test]
    fn a_program_is_locked_checked_locked_again_and_released_exactly() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o754);
        assert_eq!(start(&machine.command()), Ok(Some(7)));
        assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_OPEN, ""));
        assert_eq!(mode(&program), 0o754, "a check changes nothing");
        assert!(!machine.ledger().exists(), "a check creates nothing");

        let first = machine.apply();
        assert_eq!(
            only(&first, &program),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
        );
        assert_eq!(first.detail, "");
        assert_eq!(mode(&program), 0o644);
        assert_eq!(start(&machine.command()), DENIED);
        // Twice is once.
        let written = machine.ledger_text();
        assert_eq!(only(&machine.apply(), &program), is(QUARANTINE_LOCKED, ""));
        assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
        assert_eq!(machine.ledger_text(), written);

        // The user gives the bits back, one of them only.
        set_mode(&program, 0o744);
        assert_eq!(start(&machine.command()), Ok(Some(7)));
        assert_eq!(
            only(&machine.verify(), &program),
            is(QUARANTINE_OPEN, "the lock was removed outside EDAMAME")
        );
        assert_eq!(
            only(&machine.apply(), &program),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN)
        );
        assert_eq!(start(&machine.command()), DENIED);

        assert_eq!(
            only(&machine.revert(), &program),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!(mode(&program), 0o754, "exactly the bits it had");
        assert_eq!(mark(&program), None);
        assert_eq!(start(&machine.command()), Ok(Some(7)));
        // Releasing again changes nothing.
        assert_eq!(
            only(&machine.revert(), &program),
            is(QUARANTINE_OPEN, "it was not locked")
        );
        assert_eq!(mode(&program), 0o754);
        assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_OPEN, ""));
    }

    /// A release gives back what was removed and leaves what the user
    /// changed meanwhile.
    #[test]
    fn a_release_keeps_what_the_user_changed_meanwhile() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o750);
        machine.apply();
        assert_eq!(mode(&program), 0o640);
        set_mode(&program, 0o606);
        assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
        machine.revert();
        assert_eq!(mode(&program), 0o716, "0110 given back, 0606 kept");
    }

    /// The mark alone is enough for an exact release, and the ledger alone
    /// is too.
    #[test]
    fn a_lock_is_released_without_the_ledger_and_without_the_mark() {
        for revert_all in [false, true] {
            let release = |machine: &Machine| {
                if revert_all {
                    machine.revert_all()
                } else {
                    machine.revert()
                }
            };
            // Without the ledger.
            let machine = Machine::new();
            let program = machine.version("1.0.0");
            set_mode(&program, 0o751);
            machine.apply();
            std::fs::remove_dir_all(machine.root.join("private")).unwrap();
            assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
            let report = release(&machine);
            assert_eq!(
                only(&report, &program),
                is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
            );
            assert_eq!(report.count(QUARANTINE_OPEN), 1);
            assert_eq!(mode(&program), 0o751);

            // Without the mark.
            machine.apply();
            attribute_removed(&program);
            assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
            assert_eq!(
                only(&release(&machine), &program),
                is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
            );
            assert_eq!(mode(&program), 0o751);

            // Without either there is nothing of ours: nothing is changed.
            machine.apply();
            attribute_removed(&program);
            let _ = std::fs::remove_dir_all(machine.root.join("private"));
            release(&machine);
            assert_eq!(mode(&program), 0o640);
        }
    }

    /// Removes the mark as the owner of the file can.
    fn attribute_removed(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        #[cfg(target_os = "macos")]
        // SAFETY: two NUL-terminated strings.
        let rc = unsafe {
            libc::removexattr(
                path.as_ptr(),
                c"com.edamametechnologies.agent-quarantine".as_ptr(),
                0,
            )
        };
        #[cfg(not(target_os = "macos"))]
        // SAFETY: two NUL-terminated strings.
        let rc =
            unsafe { libc::removexattr(path.as_ptr(), c"user.edamame.agent-quarantine".as_ptr()) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    }

    /// Writes any text as the mark, as the owner of the file can.
    fn attribute_written(path: &Path, text: &str) {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        #[cfg(target_os = "macos")]
        // SAFETY: two NUL-terminated strings and a value of the length given.
        let rc = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"com.edamametechnologies.agent-quarantine".as_ptr(),
                text.as_ptr().cast(),
                text.len(),
                0,
                0,
            )
        };
        #[cfg(not(target_os = "macos"))]
        // SAFETY: two NUL-terminated strings and a value of the length given.
        let rc = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"user.edamame.agent-quarantine".as_ptr(),
                text.as_ptr().cast(),
                text.len(),
                0,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    }

    /// The text of the mark, whatever it says.
    #[cfg(target_os = "linux")]
    fn attribute_read(path: &Path) -> Option<String> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut text = vec![0u8; 4096];
        // SAFETY: two NUL-terminated strings and a buffer of the length given.
        let read = unsafe {
            libc::getxattr(
                path.as_ptr(),
                c"user.edamame.agent-quarantine".as_ptr(),
                text.as_mut_ptr().cast(),
                text.len(),
            )
        };
        text.truncate(usize::try_from(read).ok()?);
        String::from_utf8(text).ok()
    }

    /// A lock in force gets its mark and its entry back when one is lost.
    #[test]
    fn a_lost_mark_and_a_lost_entry_are_put_back() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        let marked = mark(&program);
        assert!(marked.is_some());
        attribute_removed(&program);
        assert_eq!(only(&machine.apply(), &program), is(QUARANTINE_LOCKED, ""));
        assert_eq!(mark(&program), marked);
        std::fs::remove_file(machine.ledger().file()).unwrap();
        assert_eq!(only(&machine.apply(), &program), is(QUARANTINE_LOCKED, ""));
        assert!(machine.ledger_text().contains("qtool/versions/1.0.0"));
        assert_eq!(mode(&program), 0o644);
        machine.revert();
        assert_eq!(mode(&program), 0o755);
    }

    /// A mark is written by whoever owns the file: one that names other bits
    /// than the execute bits, or no agent, is none.
    #[test]
    fn a_mark_gives_back_execute_bits_and_nothing_else() {
        use crate::process_control::agent_quarantine::program::Change;
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o600);
        for forged in [
            "v1 removed=4111 by=0 agent=qtool",
            "v1 removed=0777 by=0 entry=7 agent=qtool",
            "v1 removed=0111 by=0 entry=7 agent=",
            "v1 removed=0111 by=0 entry=7 agent=q tool",
            "v1 removed=0111 by=x entry=7 agent=qtool",
            "v1 removed=0111 by=0 entry=x agent=qtool",
            "v1 removed=0111 by=0 agent=qtool",
            "v2 removed=0111 by=0 entry=7 agent=qtool",
            "removed=0111",
            "",
        ] {
            attribute_written(&program, forged);
            assert_eq!(mark(&program), None, "{forged:?}");
            machine.revert();
            machine.revert_all();
            assert_eq!(mode(&program), 0o600, "{forged:?}");
        }
        attribute_written(&program, "v1 removed=0101 by=0 entry=7 agent=qtool");
        assert_eq!(
            mark(&program).map(|mark| mark.change),
            Some(Change::ModeBits(0o101))
        );
        machine.revert();
        assert_eq!(mode(&program), 0o701);
    }

    /// The agent updates itself: the new program is locked, and the old one
    /// stays locked and is released with it.
    #[test]
    fn an_updated_agent_is_locked_again_and_every_version_is_released() {
        let machine = Machine::new();
        let old = machine.version("1.0.0");
        machine.apply();
        // A new version beside the old one.
        let new = machine.install("1.1.0");
        let report = machine.verify();
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
        assert_eq!(report.count(QUARANTINE_LOCKED), 1, "{report:?}");
        assert_eq!(machine.apply().count(QUARANTINE_LOCKED), 2);
        assert_eq!((mode(&old), mode(&new)), (0o644, 0o644));
        // The same path, written again: another file.
        std::fs::remove_file(&new).unwrap();
        script(&machine.version("other"), 0o755);
        std::fs::rename(machine.version("other"), &new).unwrap();
        let report = machine.apply();
        let again = report
            .files
            .iter()
            .find(|file| file.path == new.to_string_lossy())
            .unwrap();
        assert_eq!(
            (again.state.as_str(), again.detail.as_str()),
            (QUARANTINE_LOCKED, QUARANTINE_LOCKED_AGAIN)
        );
        assert_eq!(start(&machine.command()), DENIED);
        let report = machine.revert();
        assert_eq!(report.count(QUARANTINE_OPEN), 2, "{report:?}");
        assert_eq!((mode(&old), mode(&new)), (0o755, 0o755));
    }

    /// The commands of the system, at a place of the plan and as the image of
    /// a process. Read only: these files are not the test's.
    #[test]
    fn a_command_of_the_system_is_refused_at_a_place_and_as_an_image() {
        let folder = Path::new("/usr/bin").canonicalize().unwrap();
        // The path of a name with less than three letters is no evidence.
        let Some(command) = ["cat", "uname"]
            .iter()
            .map(|name| folder.join(name))
            .find(|path| std::fs::symlink_metadata(path).is_ok_and(|found| found.is_file()))
        else {
            eprintln!("skipped: the commands of this system are links");
            return;
        };
        let name = command.file_name().unwrap().to_string_lossy().into_owned();
        let place = command.to_string_lossy().into_owned();
        let machine = Machine::new();
        for needle in [format!("/bin/{name}"), place.clone()] {
            for (paths, images) in [
                (vec![place.as_str()], vec![]),
                (vec!["/opt/none/qtool"], vec![command.as_path()]),
            ] {
                machine.add_plan("qtool", vec![entry(&paths, &[], &[&needle])]);
                let report = machine.ask_with(AgentQuarantineAction::Verify, &images);
                let refused: Vec<_> = report
                    .files
                    .iter()
                    .filter(|file| file.state == QUARANTINE_REFUSED)
                    .map(|file| file.path.as_str())
                    .collect();
                assert_eq!(refused, [place.as_str()], "{needle} {images:?} {report:?}");
            }
        }
    }

    /// Between the check and the change nothing can be put in the place of
    /// the file: a link swapped to another program after it was resolved, a
    /// folder on the way replaced by a link, another file at the path.
    #[test]
    fn a_link_swapped_to_another_program_locks_neither() {
        // The command names another program: its real path has no evidence.
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let other = machine.root.join("elsewhere/other-program");
        script(&other, 0o755);
        std::fs::remove_file(machine.command()).unwrap();
        symlink(&other, machine.command()).unwrap();
        assert_eq!(
            only(&machine.apply(), &other),
            is(QUARANTINE_REFUSED, NOT_THE_AGENTS)
        );
        assert_eq!((mode(&other), mode(&program)), (0o755, 0o755));

        // The file itself becomes a link once its path was resolved.
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let other = machine.root.join("elsewhere/other-program");
        script(&other, 0o755);
        let swap = |path: &Path| {
            if std::fs::symlink_metadata(path).is_ok_and(|found| found.is_file()) {
                std::fs::remove_file(path).unwrap();
                symlink(&other, path).unwrap();
            }
        };
        let request = machine.request(AgentQuarantineAction::Apply);
        let report = machine.with_hook(&swap, |context| run(&request, context));
        assert!(program.is_symlink(), "the swap happened");
        assert_eq!(report.count(QUARANTINE_REFUSED), 1, "{report:?}");
        assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{report:?}");
        assert_eq!(mode(&other), 0o755);

        // The folder it is in becomes a link to another program's folder: the
        // link is not followed, and what is behind it is not looked at.
        let machine = Machine::new();
        let versions = machine.home().join(".local/share/qtool/versions");
        let elsewhere = machine.root.join("elsewhere");
        let other = elsewhere.join("1.0.0");
        script(&other, 0o755);
        let swap = |_: &Path| {
            if !versions.is_symlink() {
                std::fs::rename(&versions, machine.root.join("kept")).unwrap();
                symlink(&elsewhere, &versions).unwrap();
            }
        };
        let request = machine.request(AgentQuarantineAction::Apply);
        let report = machine.with_hook(&swap, |context| run(&request, context));
        assert_eq!(
            only(&report, &machine.command()),
            is(QUARANTINE_FAILED, program::LINK_ON_THE_WAY)
        );
        assert_eq!(mode(&other), 0o755);
        assert_eq!(mode(&machine.root.join("kept/1.0.0")), 0o755);
    }

    /// A file that took the place of a locked one is never given bits it did
    /// not have.
    #[test]
    fn a_release_does_not_touch_the_file_that_took_the_place() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        std::fs::remove_file(&program).unwrap();
        let other = machine.root.join("elsewhere/private-notes");
        script(&other, 0o600);
        // A link at the path: what it names is left alone.
        symlink(&other, &program).unwrap();
        let report = machine.revert_all();
        assert_eq!(report.count(QUARANTINE_FAILED), 0, "{report:?}");
        assert_eq!(mode(&other), 0o600);
        // Another file at the path.
        std::fs::remove_file(&program).unwrap();
        script(&program, 0o755);
        machine.apply();
        let kept = machine.root.join("kept");
        std::fs::rename(&program, &kept).unwrap();
        script(&program, 0o600);
        machine.revert();
        assert_eq!(mode(&program), 0o600);
        assert!(!machine.ledger_text().contains("versions/1.0.0"));
    }

    #[test]
    fn a_file_that_cannot_be_the_agents_program_alone_is_refused() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let refused = |what: &str| {
            let report = machine.apply();
            assert_eq!(report.count(QUARANTINE_REFUSED), 1, "{what}: {report:?}");
            assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{what}: {report:?}");
            let verified = machine.verify();
            assert_eq!(verified.files, report.files, "{what}");
            report.files[0].detail.clone()
        };
        // Runs as its owner, or as its group.
        for special in [0o4755, 0o2755] {
            set_mode(&program, special);
            assert_eq!(refused("special"), program::SPECIAL_FILE);
            assert_eq!(mode(&program), special);
        }
        set_mode(&program, 0o755);
        // More than one name.
        let second = machine.root.join("second-name");
        std::fs::hard_link(&program, &second).unwrap();
        assert_eq!(refused("two names"), program::HARD_LINKED);
        assert_eq!(mode(&second), 0o755);
        std::fs::remove_file(&second).unwrap();
        // A runtime at a place of the agent.
        let runtime = machine.version("node");
        script(&runtime, 0o755);
        std::fs::remove_file(machine.command()).unwrap();
        symlink(&runtime, machine.command()).unwrap();
        assert_eq!(
            refused("a runtime"),
            "a runtime, a shell or a tool other programs share"
        );
        assert_eq!(mode(&runtime), 0o755);
        // A program of ours.
        let ours = machine.version("edamame_posture");
        script(&ours, 0o755);
        std::fs::remove_file(machine.command()).unwrap();
        symlink(&ours, machine.command()).unwrap();
        assert_eq!(refused("ours"), "a program of EDAMAME");
        assert_eq!(mode(&ours), 0o755);
        // A program of the system.
        std::fs::remove_file(machine.command()).unwrap();
        symlink("/bin/ls", machine.command()).unwrap();
        assert!(!refused("the system's").is_empty());
        // A directory, and a pipe: it is not opened.
        std::fs::remove_file(machine.command()).unwrap();
        std::fs::create_dir(machine.command()).unwrap();
        assert_eq!(refused("a directory"), "not a regular file");
        std::fs::remove_dir(machine.command()).unwrap();
        crate::regular_file::testing::put_a_pipe_at(&machine.command());
        assert_eq!(refused("a pipe"), "not a regular file");
        assert!(matches!(
            program::open(&machine.command()),
            Err(NotOpened::NotAFile(_))
        ));
        assert!(machine.ledger_text().is_empty() || !machine.ledger_text().contains("path"));
    }

    /// The images of the agent's processes: one that holds the evidence is
    /// locked, a runtime elsewhere is no launch program of the agent, and a
    /// plan can leave images alone.
    #[test]
    fn an_image_is_locked_only_with_the_evidence_and_when_the_plan_says_so() {
        let machine = Machine::new();
        let by_link = machine.version("1.0.0");
        let running = machine.version("0.9.0");
        script(&running, 0o755);
        let runtime = machine.root.join("runtime/node");
        script(&runtime, 0o755);
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.images = vec![
            running.to_string_lossy().into_owned(),
            runtime.to_string_lossy().into_owned(),
            machine.version("gone").to_string_lossy().into_owned(),
            "relative/qtool".to_string(),
            String::new(),
        ];
        machine
            .plans
            .borrow_mut()
            .get_mut("qtool")
            .unwrap()
            .lock_images = false;
        let report = machine.with(|context| run(&request, context));
        assert_eq!(report.files.len(), 1, "{report:?}");
        assert_eq!((mode(&by_link), mode(&running)), (0o644, 0o755));
        machine
            .plans
            .borrow_mut()
            .get_mut("qtool")
            .unwrap()
            .lock_images = true;
        let report = machine.with(|context| run(&request, context));
        assert_eq!(report.files.len(), 2, "{report:?}");
        assert_eq!(report.count(QUARANTINE_LOCKED), 2);
        assert_eq!((mode(&running), mode(&runtime)), (0o644, 0o755));
        // Known by the ledger from then on, without the image in the request.
        assert_eq!(machine.verify().count(QUARANTINE_LOCKED), 2);
        assert_eq!(machine.revert().count(QUARANTINE_OPEN), 2);
        assert_eq!((mode(&by_link), mode(&running)), (0o755, 0o755));
    }

    /// An image named by a link is the file the link leads to: that file is
    /// locked, and the link is left as it is. A path that is relative to
    /// some directory names nothing.
    #[test]
    fn an_image_named_by_a_link_is_the_file_it_leads_to() {
        let machine = Machine::new();
        machine.version("1.0.0");
        let running = machine.version("0.9.0");
        script(&running, 0o755);
        let shortcut = machine.root.join("shortcut");
        symlink(&running, &shortcut).unwrap();
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.images = list(&["shortcut", "./shortcut", "../shortcut"]);
        let report = machine.with(|context| run(&request, context));
        assert_eq!(report.files.len(), 1, "{report:?}");
        assert_eq!(mode(&running), 0o755);

        request.images = vec![shortcut.to_string_lossy().into_owned()];
        let report = machine.with(|context| run(&request, context));
        assert!(
            report.files.iter().any(|file| {
                file.path == running.to_string_lossy() && file.state == QUARANTINE_LOCKED
            }),
            "{report:?}"
        );
        assert!(report
            .files
            .iter()
            .all(|file| file.path != shortcut.to_string_lossy()));
        assert_eq!(mode(&running), 0o644);
        assert_eq!(std::fs::read_link(&shortcut).unwrap(), running);
        assert_eq!(machine.revert().count(QUARANTINE_OPEN), 2);
        assert_eq!(mode(&running), 0o755);
    }

    #[test]
    fn an_agent_without_a_plan_and_a_request_without_a_home_change_nothing() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.agents = list(&["unknown", "qtool", "QTool ", ""]);
        let report = machine.with(|context| run(&request, context));
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
        );
        assert_eq!(
            report.detail,
            "no quarantine plan on this platform: unknown"
        );
        machine.revert();
        // A plan for another platform only is none here.
        let elsewhere = if cfg!(target_os = "linux") {
            "macos"
        } else {
            "linux"
        };
        machine.plans.borrow_mut().get_mut("qtool").unwrap().entries[0].platforms =
            list(&[elsewhere]);
        let report = machine.apply();
        assert!(report.measured && report.files.is_empty(), "{report:?}");
        assert_eq!(report.detail, "no quarantine plan on this platform: qtool");
        assert_eq!(mode(&program), 0o755);

        for (home, detail) in [
            ("", NO_HOME),
            ("  ", NO_HOME),
            ("home/ann", NO_HOME),
            ("/no/such/home", HOME_UNREADABLE),
        ] {
            for action in [
                AgentQuarantineAction::Verify,
                AgentQuarantineAction::Apply,
                AgentQuarantineAction::Revert,
            ] {
                let mut request = machine.request(action);
                request.home = home.to_string();
                let report = machine.with(|context| run(&request, context));
                assert!(!report.measured, "{home:?} {action:?}");
                assert_eq!(report.detail, detail, "{home:?} {action:?}");
                assert!(report.files.is_empty());
            }
        }
    }

    /// An entry that could name another program is left out whole, and the
    /// rest of the plan stands.
    #[test]
    fn an_unsound_entry_locks_nothing_and_is_said() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let node = machine.home().join("bin/node");
        script(&node, 0o755);
        machine.add_plan(
            "qtool",
            vec![
                entry(&["~/bin/node"], &["qtool"], &["/homes/ann/"]),
                entry(&[], &["qtool"], &["/share/qtool/versions/"]),
            ],
        );
        let report = machine.apply();
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
        );
        assert_eq!(
            report.detail,
            "a quarantine plan entry that could name another program was left out: qtool"
        );
        assert_eq!(mode(&node), 0o755);
    }

    /// For an agent this build has no code for, an entry that names a
    /// program of everyday use is left out too. The plan of an agent the
    /// code knows is read as before.
    #[test]
    fn an_agent_without_code_locks_no_program_of_everyday_use() {
        use crate::published_agents::known_only_from_published_files;
        assert!(known_only_from_published_files("qtool"));
        assert!(!known_only_from_published_files("pi"));
        let machine = Machine::new();
        let browser = machine.home().join(".qtool/bin/firefox");
        script(&browser, 0o755);
        let entries = || vec![entry(&["~/.qtool/bin/firefox"], &[], &["/.qtool/bin/"])];
        machine.add_plan("qtool", entries());
        let report = machine.apply();
        assert!(report.files.is_empty(), "{report:?}");
        assert_eq!(
            report.detail,
            "a quarantine plan entry that could name another program was left out: qtool; \
             no quarantine plan on this platform: qtool"
        );
        assert_eq!(mode(&browser), 0o755);

        machine.add_plan("pi", entries());
        let request = AgentQuarantineRequest {
            agents: list(&["pi"]),
            ..machine.request(AgentQuarantineAction::Apply)
        };
        let report = machine.with(|context| run(&request, context));
        assert_eq!(
            only(&report, &browser),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
        );
    }

    #[test]
    fn a_place_without_a_file_is_missing() {
        let machine = Machine::new();
        std::fs::remove_file(machine.command()).unwrap();
        machine.add_plan(
            "qtool",
            vec![entry(
                &["~/none/qtool", "~/none/*/qtool"],
                &["qtool"],
                &["/share/qtool/versions/"],
            )],
        );
        // A link to nothing is nothing.
        symlink(machine.root.join("nowhere"), machine.command()).unwrap();
        let report = machine.apply();
        let rows: Vec<(&str, &str)> = report
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.state.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("~/none/qtool", QUARANTINE_MISSING),
                ("~/none/*/qtool", QUARANTINE_MISSING),
                ("qtool", QUARANTINE_MISSING),
            ]
        );
    }

    /// A file is opened as itself: not what a link at its name leads to, and
    /// nothing that is no file.
    #[test]
    fn only_a_file_is_opened_and_no_link_followed() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        assert!(program::open(&program).is_ok());
        for (path, why) in [
            (machine.command(), "a link, not a program file"),
            (machine.home(), "not a regular file"),
            (PathBuf::from("/dev/null"), "not a regular file"),
        ] {
            assert!(
                matches!(program::open(&path), Err(program::NotOpened::NotAFile(what)) if what == why),
                "{path:?}"
            );
        }
        assert!(matches!(
            program::open(&machine.version("none")),
            Err(program::NotOpened::Missing)
        ));
    }

    /// A request for one user never locks a program in the home of another. A
    /// folder of the system is that user's home here: the program is beside
    /// it and belongs to the account that runs the test.
    #[test]
    fn a_program_in_the_home_of_another_user_is_refused() {
        if crate::secret_store::effective_uid() == 0 {
            // A file of the system account is in nobody's home.
            return;
        }
        let machine = Machine::new();
        let beside = tempfile::tempdir_in("/var/tmp").unwrap();
        let program = beside
            .path()
            .canonicalize()
            .unwrap()
            .join("qtool/versions/1.0.0");
        script(&program, 0o755);
        machine.add_plan(
            "qtool",
            vec![entry(
                &[&program.to_string_lossy()],
                &[],
                &["/qtool/versions/"],
            )],
        );
        let mut request = machine.request(AgentQuarantineAction::Apply);
        assert_eq!(
            only(&machine.verify(), &program),
            is(QUARANTINE_OPEN, ""),
            "it is no other user's for the account that owns it"
        );
        request.home = if cfg!(target_os = "macos") {
            "/var/db".to_string()
        } else {
            "/var/lib".to_string()
        };
        let report = machine.with(|context| run(&request, context));
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_REFUSED, super::super::engine::ANOTHER_HOME)
        );
        assert_eq!(mode(&program), 0o755);
    }

    /// The entry of the ledger is of one file, not of its path: another one
    /// there that is not runnable either is not locked by us.
    #[test]
    fn a_file_that_took_the_place_is_not_taken_for_the_locked_one() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        // Beside it first, so that it has a number of its own.
        let other = machine.version("other");
        script(&other, 0o644);
        std::fs::rename(&other, &program).unwrap();
        assert_eq!(
            only(&machine.verify(), &program),
            is(
                QUARANTINE_OPEN,
                "it is not runnable, and EDAMAME did not lock it"
            )
        );
    }

    /// The owner of a file can write a mark: on one that runs as its owner it
    /// gives nothing back, and the release says so.
    #[test]
    fn a_mark_on_a_file_that_runs_as_its_owner_gives_nothing_back() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o4644);
        attribute_written(&program, "v1 removed=0111 by=0 entry=7 agent=qtool");
        for report in [machine.revert(), machine.revert_all()] {
            assert_eq!(
                only(&report, &program),
                is(QUARANTINE_FAILED, program::SPECIAL_FILE)
            );
            assert_eq!(mode(&program), 0o4644);
        }
    }

    /// Where a plan takes any name in a folder, a folder there and a runtime
    /// the agent carries are not its launch programs: they are neither locked
    /// nor said to be left, and alone they are no installation.
    #[test]
    fn beside_the_programs_of_a_folder_nothing_else_is_told() {
        let machine = Machine::new();
        let place = "~/.local/share/qtool/versions/*";
        machine.add_plan(
            "qtool",
            vec![entry(&[place], &[], &["/share/qtool/versions/"])],
        );
        let program = machine.version("1.0.0");
        std::fs::create_dir(machine.version("staging")).unwrap();
        let node = machine.version("node");
        script(&node, 0o755);
        let report = machine.apply();
        assert_eq!(report.files.len(), 1, "{report:?}");
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_LOCKED, QUARANTINE_LOCKED_NOW)
        );
        assert_eq!(mode(&node), 0o755);
        machine.revert();
        std::fs::remove_file(&program).unwrap();
        let report = machine.apply();
        assert_eq!(only(&report, Path::new(place)), is(QUARANTINE_MISSING, ""));
    }

    /// Where the plan was not measured nothing is locked, and the report
    /// says so.
    #[test]
    fn a_plan_that_is_not_validated_here_locks_nothing() {
        let mut machine = Machine::new();
        machine.only_validated = true;
        let program = machine.version("1.0.0");
        let report = machine.apply();
        assert_eq!(only(&report, &program), is(QUARANTINE_OPEN, ""));
        assert_eq!(
            report.detail,
            "the quarantine plan is not validated on this platform, nothing is locked: qtool"
        );
        assert_eq!(mode(&program), 0o755);
        machine
            .plans
            .borrow_mut()
            .get_mut("qtool")
            .unwrap()
            .validated_platforms = vec![DesktopPlatform::current().unwrap().as_str().to_string()];
        assert_eq!(machine.apply().count(QUARANTINE_LOCKED), 1);
        // A release never depends on it.
        machine
            .plans
            .borrow_mut()
            .get_mut("qtool")
            .unwrap()
            .validated_platforms
            .clear();
        assert_eq!(machine.revert().count(QUARANTINE_OPEN), 1);
        assert_eq!(mode(&program), 0o755);
    }

    /// `RevertAll` releases every agent's files, says how many, and leaves
    /// no ledger behind.
    #[test]
    fn revert_all_releases_every_lock_and_counts_them() {
        let machine = Machine::new();
        let first = machine.version("1.0.0");
        let second = machine.home().join("bin/qother.d/qother");
        script(&second, 0o711);
        machine.add_plan(
            "qother",
            vec![entry(&["~/bin/qother.d/qother"], &[], &["/qother.d/"])],
        );
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.agents = list(&["qtool", "qother"]);
        machine.with(|context| run(&request, context));
        assert_eq!((mode(&first), mode(&second)), (0o644, 0o600));
        let report = machine.revert_all();
        assert!(report.measured);
        assert_eq!(report.count(QUARANTINE_OPEN), 2, "{report:?}");
        assert_eq!(report.count(QUARANTINE_FAILED), 0);
        assert_eq!((mode(&first), mode(&second)), (0o755, 0o711));
        assert!(!machine.ledger().file().exists());
        // Again, and on a machine that never locked anything: nothing.
        assert!(machine.revert_all().files.is_empty());
        let untouched = Machine::new();
        let report = untouched.revert_all();
        assert!(report.measured && report.files.is_empty(), "{report:?}");
        assert!(!untouched.ledger().exists(), "nothing is created");
    }

    /// The locks of one agent are not released with another's.
    #[test]
    fn a_revert_releases_the_agents_named_only() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.add_plan(
            "qother",
            vec![entry(&[], &["qtool"], &["/share/qtool/versions/"])],
        );
        machine.apply();
        let mut request = machine.request(AgentQuarantineAction::Apply);
        request.agents = list(&["qother"]);
        // Once with its ledger, once by the mark on the file alone, and then
        // for one that never asked.
        for without_ledger in [false, true, true] {
            if !without_ledger {
                let report = machine.with(|context| run(&request, context));
                assert_eq!(only(&report, &program), is(QUARANTINE_LOCKED, ""));
                assert_eq!(
                    mark(&program).unwrap().agents,
                    ["qtool", "qother"],
                    "it is locked for both"
                );
            }
            let applied = request.clone();
            request.action = AgentQuarantineAction::Revert;
            if without_ledger {
                let _ = std::fs::remove_file(machine.ledger().file());
            }
            let report = machine.with(|context| run(&request, context));
            assert!(report.files.is_empty(), "{report:?}");
            assert_eq!(
                report.detail,
                "a file of qother stays locked for qtool, which was not released"
            );
            assert_eq!(mode(&program), 0o644);
            assert_eq!(mark(&program).unwrap().agents, ["qtool"]);
            if !without_ledger {
                assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
                request = applied;
                machine.with(|context| run(&request, context));
            }
        }
        assert_eq!(
            only(&machine.revert(), &program),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!(mode(&program), 0o755);
    }

    /// A lock nobody confirms for 72 hours is released; an `Apply` that finds
    /// it in force confirms it, and a check does not.
    #[test]
    fn a_lock_nobody_confirms_for_72_hours_is_released() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        machine.now.set(START + 71 * HOUR);
        assert!(machine.upkeep().files.is_empty());
        // A check is no confirmation.
        machine.verify();
        machine.now.set(START + 72 * HOUR);
        let report = machine.upkeep();
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!(mode(&program), 0o755);
        assert_eq!(mark(&program), None);
        assert!(machine.upkeep().files.is_empty());

        // Confirmed at 71 hours, it holds for 72 more.
        machine.apply();
        let applied = machine.now.get();
        machine.now.set(applied + 71 * HOUR);
        machine.apply();
        machine.now.set(applied + 142 * HOUR);
        assert!(machine.upkeep().files.is_empty());
        assert_eq!(mode(&program), 0o644);
        machine.now.set(applied + 143 * HOUR);
        assert_eq!(machine.upkeep().count(QUARANTINE_OPEN), 1);
        assert_eq!(mode(&program), 0o755);
    }

    /// A confirmation is written once in ten minutes at most.
    #[test]
    fn a_confirmation_is_written_once_in_ten_minutes() {
        let machine = Machine::new();
        machine.apply();
        let written = machine.ledger_text();
        machine.now.set(START + 599);
        machine.apply();
        assert_eq!(machine.ledger_text(), written);
        machine.now.set(START + 600);
        machine.apply();
        assert!(machine
            .ledger_text()
            .contains(&format!("\"confirmed_at\": {}", START + 600)));
        assert!(machine
            .ledger_text()
            .contains(&format!("\"applied_at\": {START}")));
    }

    /// A clock that ran ahead when the lock was confirmed does not keep it.
    #[test]
    fn a_confirmation_from_a_wrong_clock_counts_from_now() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.now.set(START + 10_000 * HOUR);
        machine.apply();
        machine.now.set(START);
        assert!(machine.upkeep().files.is_empty());
        assert_eq!(mode(&program), 0o644);
        machine.now.set(START + 72 * HOUR);
        assert_eq!(machine.upkeep().count(QUARANTINE_OPEN), 1);
        assert_eq!(mode(&program), 0o755);
    }

    /// The upkeep releases a file that carries this account's mark and is in
    /// no entry once nobody asked for it for as long as for any other lock,
    /// and leaves the mark of another account alone.
    #[test]
    fn a_mark_without_an_entry_is_released_by_the_upkeep() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        std::fs::remove_file(machine.ledger().file()).unwrap();
        for hours in [1, 72] {
            machine.now.set(START + hours * HOUR);
            assert!(machine.upkeep().files.is_empty());
            assert_eq!(mode(&program), 0o644, "its holder may ask again");
        }
        machine.now.set(START + 73 * HOUR);
        assert_eq!(
            only(&machine.upkeep(), &program),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!(mode(&program), 0o755);
        set_mode(&program, 0o644);
        let me = crate::secret_store::effective_uid();
        attribute_written(
            &program,
            &format!("v1 removed=0111 by={} entry=7 agent=qtool", me + 1),
        );
        assert!(machine.upkeep().files.is_empty());
        assert_eq!(mode(&program), 0o644);
        // Nor does it release that one for a file that was there before.
        std::fs::remove_file(&program).unwrap();
        script(&program, 0o755);
        machine.apply();
        std::fs::remove_file(&program).unwrap();
        script(&program, 0o644);
        attribute_written(
            &program,
            &format!("v1 removed=0111 by={} entry=7 agent=qtool", me + 1),
        );
        machine.now.set(START + 160 * HOUR);
        let report = machine.upkeep();
        assert_eq!(
            only(&report, &program),
            is(QUARANTINE_MISSING, QUARANTINE_GONE)
        );
        assert_eq!(mode(&program), 0o644);
        assert_eq!(machine.ledger().read().0.entries, []);
    }

    /// `qtool` as a release that gives its program a second name (a hard
    /// link) inside an application folder, both named by the plan.
    fn with_two_names() -> (Machine, PathBuf, PathBuf) {
        let machine = Machine::new();
        machine.add_plan(
            "qtool",
            vec![entry(
                &[
                    "~/.local/share/qtool/versions/*",
                    "~/.local/share/qtool/QTool.app/run/qtool",
                ],
                &["qtool"],
                &["/share/qtool/versions/", "/share/qtool/qtool.app/"],
            )],
        );
        let one = machine.version("1.0.0");
        let two = machine
            .home()
            .join(".local/share/qtool/QTool.app/run/qtool");
        std::fs::create_dir_all(two.parent().unwrap()).unwrap();
        std::fs::hard_link(&one, &two).unwrap();
        (machine, one, two)
    }

    #[test]
    fn a_file_with_two_names_of_the_agent_is_one_lock() {
        for removed in 0..3 {
            let (machine, one, two) = with_two_names();
            let also = format!("{QUARANTINE_ALSO_NAMED}{}", two.display());
            assert_eq!(only(&machine.verify(), &one), is(QUARANTINE_OPEN, &also));
            let report = machine.apply();
            assert_eq!(
                only(&report, &one),
                is(
                    QUARANTINE_LOCKED,
                    &format!("{QUARANTINE_LOCKED_NOW}; {also}")
                )
            );
            assert!(report.files[0].says(QUARANTINE_LOCKED_NOW));
            assert!(!report.files[0].says(QUARANTINE_LOCKED_AGAIN));
            assert_eq!((start(&one), start(&two)), (DENIED, DENIED));
            assert_eq!(only(&machine.apply(), &one), is(QUARANTINE_LOCKED, &also));
            assert_eq!(only(&machine.verify(), &one), is(QUARANTINE_LOCKED, &also));
            // Released from either name, also when the other is gone.
            let left = match removed {
                0 => &two,
                _ => &one,
            };
            match removed {
                0 => std::fs::remove_file(&one).unwrap(),
                1 => std::fs::remove_file(&two).unwrap(),
                _ => {}
            }
            let report = machine.revert();
            assert_eq!(only(&report, left).0, QUARANTINE_OPEN);
            assert!(report.files[0].says(QUARANTINE_RELEASED), "{report:?}");
            assert_eq!(mode(left), 0o755);
            assert_eq!(start(left), Ok(Some(7)));
            assert!(mark(left).is_none());
            assert!(!machine.ledger_text().contains("1.0.0"));
        }
        // Without the ledger, by the mark.
        let (machine, one, two) = with_two_names();
        machine.apply();
        std::fs::remove_file(machine.ledger().file()).unwrap();
        assert_eq!(
            only(&machine.revert(), &one),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!((mode(&one), mode(&two)), (0o755, 0o755));
    }

    #[test]
    fn a_file_with_a_name_elsewhere_is_refused() {
        let (machine, one, two) = with_two_names();
        let third = machine.root.join("elsewhere");
        std::fs::hard_link(&one, &third).unwrap();
        let refused = is(QUARANTINE_REFUSED, program::HARD_LINKED);
        assert_eq!(only(&machine.verify(), &one), refused);
        assert_eq!(only(&machine.apply(), &one), refused);
        assert_eq!(mode(&third), 0o755);
        assert!(mark(&third).is_none());
        std::fs::remove_file(&third).unwrap();

        // A name added while the names are looked for.
        let add = |path: &Path| {
            if path == two && !third.exists() {
                std::fs::hard_link(&one, &third).unwrap();
            }
        };
        let request = machine.request(AgentQuarantineAction::Apply);
        let report = machine.with_hook(&add, |context| run(&request, context));
        assert!(third.exists());
        assert_eq!(only(&report, &one), refused);
        assert_eq!(mode(&third), 0o755);

        // And one added right before the change: the open file says so.
        let names = |paths: &[&PathBuf]| -> Vec<String> {
            paths.iter().map(|p| p.display().to_string()).collect()
        };
        let opened = program::open(&one).unwrap();
        let seen = opened.state().unwrap();
        let change = program::Program::change_for(&seen, None);
        for names in [names(&[&one]), names(&[&one, &two])] {
            assert_eq!(
                opened.lock(&for_qtool(change), &names, &seen),
                Err(program::HARD_LINKED.to_string())
            );
        }
        assert_eq!(mode(&one), 0o755);
        assert!(mark(&one).is_none());
    }

    /// A name at a place of the plan counts when it holds the evidence, like
    /// the first one: a link the user made there is not the agent's.
    #[test]
    fn a_name_without_the_evidence_is_not_the_agents() {
        let machine = Machine::new();
        machine.add_plan(
            "qtool",
            vec![entry(
                &["~/.local/share/qtool/versions/*", "~/tools/qtool"],
                &[],
                &["/share/qtool/versions/"],
            )],
        );
        let one = machine.version("1.0.0");
        let two = machine.home().join("tools/qtool");
        std::fs::create_dir_all(two.parent().unwrap()).unwrap();
        std::fs::hard_link(&one, &two).unwrap();
        assert_eq!(
            only(&machine.apply(), &one),
            is(QUARANTINE_REFUSED, program::HARD_LINKED)
        );
        assert_eq!(mode(&one), 0o755);
    }

    /// A package gives its program a second name inside its own folder, which
    /// no place of the plan can name: the folder depends on where packages
    /// are installed.
    #[test]
    fn a_second_name_inside_the_package_is_the_agents() {
        let machine = Machine::new();
        machine.add_plan(
            "qtool",
            vec![entry(&[], &["qtool"], &["/node_modules/@x/qtool/"])],
        );
        let package = machine.root.join("tools/v9/lib/node_modules/@x/qtool");
        let one = package.join("bin/qtool.exe");
        let two = package.join("node_modules/@x/qtool-linux-x64/qtool");
        script(&one, 0o755);
        std::fs::create_dir_all(two.parent().unwrap()).unwrap();
        std::fs::hard_link(&one, &two).unwrap();
        // Another file as long as it is not a name of it, and a link leads
        // nowhere.
        script(&package.join("bin/other"), 0o755);
        symlink(&machine.root, package.join("up")).unwrap();
        std::fs::remove_file(machine.command()).unwrap();
        symlink(&one, machine.command()).unwrap();
        let report = machine.apply();
        assert_eq!(only(&report, &one).0, QUARANTINE_LOCKED, "{report:?}");
        assert!(
            report.files[0].detail.ends_with(&two.display().to_string()),
            "{report:?}"
        );
        assert_eq!((start(&one), start(&two)), (DENIED, DENIED));
        assert_eq!(mode(&package.join("bin/other")), 0o755);
        machine.revert();
        assert_eq!((mode(&one), mode(&two)), (0o755, 0o755));

        // Its name in the store of a package manager is not the agent's.
        let store = machine.root.join("tools/v9/store/files/3f/9a");
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::hard_link(&one, &store).unwrap();
        assert_eq!(
            only(&machine.apply(), &one),
            is(QUARANTINE_REFUSED, program::HARD_LINKED)
        );
        assert_eq!(mode(&store), 0o755);
    }

    /// bun keeps every file it installs under a second name in its cache: the
    /// published places name both, and the file is one lock.
    #[test]
    fn a_program_bun_installed_is_locked_with_its_name_in_the_cache() {
        let embedded: crate::agent_visibility_params::AgentVisibilityParamsJSON =
            serde_json::from_str(&crate::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB)
                .expect("the embedded params");
        let vendor = "vendor/x86_64-unknown-linux-musl/bin/codex";
        for (agent, installed, cached) in [
            (
                "claude_code",
                "@anthropic-ai/claude-code-linux-x64/claude".to_string(),
                "@anthropic-ai/claude-code-linux-x64@2.1.357@@@1/claude".to_string(),
            ),
            (
                "claude_code",
                "@anthropic-ai/claude-code/bin/claude.exe".to_string(),
                "@anthropic-ai/claude-code@2.1.357@@@1/bin/claude.exe".to_string(),
            ),
            (
                "codex",
                "@openai/codex/bin/codex.js".to_string(),
                "@openai/codex@0.179.0@@@1/bin/codex.js".to_string(),
            ),
            (
                "codex",
                format!("@openai/codex-linux-x64/{vendor}"),
                format!("@openai/codex@0.179.0-ecbb646f5cac6bc8@@@1/{vendor}"),
            ),
        ] {
            let machine = Machine::new();
            let mut entries = embedded.agent_quarantine_plans[agent].entries.clone();
            entries.retain(|entry| entry.platforms.iter().any(|name| name == "linux"));
            for entry in &mut entries {
                entry.platforms = list(&["linux", "macos"]);
                // Nothing outside the folder of this test is looked at.
                entry.paths.retain(|place| place.starts_with("~/"));
            }
            machine.add_plan("qtool", entries);
            let bun = machine.home().join(".bun/install");
            let one = bun.join("global/node_modules").join(installed);
            let two = bun.join("cache").join(cached);
            script(&one, 0o755);
            std::fs::create_dir_all(two.parent().unwrap()).unwrap();
            std::fs::hard_link(&one, &two).unwrap();
            let report = machine.apply();
            let rows: Vec<_> = report
                .files
                .iter()
                .filter(|row| row.state != QUARANTINE_MISSING)
                .collect();
            assert_eq!(rows.len(), 1, "{agent}: {report:?}");
            assert_eq!(rows[0].state, QUARANTINE_LOCKED, "{agent}: {report:?}");
            assert_eq!((start(&one), start(&two)), (DENIED, DENIED), "{agent}");
            machine.revert();
            assert_eq!((mode(&one), mode(&two)), (0o755, 0o755), "{agent}");
            // In a project too: a name the plan does not know.
            let project = machine.home().join("project/node_modules/tool");
            std::fs::create_dir_all(project.parent().unwrap()).unwrap();
            std::fs::hard_link(&one, &project).unwrap();
            let report = machine.apply();
            assert!(
                report.files.iter().any(
                    |row| row.state == QUARANTINE_REFUSED && row.detail == program::HARD_LINKED
                ),
                "{agent}: {report:?}"
            );
            assert_eq!(start(&project), Ok(Some(7)), "{agent}");
        }
    }

    #[test]
    fn a_name_added_after_the_lock_does_not_keep_it() {
        for by_the_upkeep in [false, true] {
            let (machine, one, _two) = with_two_names();
            let third = machine.root.join("elsewhere");
            machine.apply();
            std::fs::hard_link(&one, &third).unwrap();
            assert_eq!(only(&machine.apply(), &one).0, QUARANTINE_LOCKED);
            let report = if by_the_upkeep {
                machine.now.set(START + 73 * HOUR);
                machine.upkeep()
            } else {
                machine.revert()
            };
            assert_eq!(only(&report, &one).0, QUARANTINE_OPEN);
            assert_eq!(start(&third), Ok(Some(7)));
        }
    }

    /// A file with several names is known by the one it was opened by, also
    /// while it is open by another.
    #[test]
    fn each_name_of_a_file_is_told_from_the_others() {
        let (_machine, one, two) = with_two_names();
        let first = program::open(&one).unwrap();
        let second = program::open(&two).unwrap();
        assert_eq!(first.path, one.to_string_lossy());
        assert_eq!(second.path, two.to_string_lossy());
        assert_eq!(first.identity(), second.identity());
    }

    /// A locked file renamed inside its folder keeps the lock, and the
    /// release finds it.
    #[test]
    fn a_locked_file_renamed_in_its_folder_is_followed() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        let renamed = machine.version("1.0.0.old");
        machine.apply();
        std::fs::rename(&program, &renamed).unwrap();
        assert_eq!(
            only(&machine.revert(), &renamed),
            is(QUARANTINE_OPEN, QUARANTINE_RELEASED)
        );
        assert_eq!(mode(&renamed), 0o755);
        assert!(mark(&renamed).is_none());
        assert!(!machine.ledger_text().contains("1.0.0"));

        // While the lock is wanted the renamed file stays locked, whatever
        // took its place is locked again, and both are released.
        std::fs::rename(&renamed, &program).unwrap();
        machine.apply();
        std::fs::rename(&program, &renamed).unwrap();
        machine.install("1.0.0");
        let report = machine.apply();
        assert_eq!(report.count(QUARANTINE_LOCKED), 2, "{report:?}");
        let details: Vec<&str> = report.files.iter().map(|f| f.detail.as_str()).collect();
        assert_eq!(details, [QUARANTINE_LOCKED_AGAIN, ""], "{report:?}");
        assert_eq!(start(&renamed), DENIED);
        // The ledger has the path the file has now.
        assert!(machine.ledger_text().contains("1.0.0.old"));
        let report = machine.revert_all();
        assert_eq!(report.count(QUARANTINE_OPEN), 2, "{report:?}");
        assert_eq!((mode(&program), mode(&renamed)), (0o755, 0o755));

        // Another file of the folder is not taken for it.
        machine.apply();
        let other = machine.version("notes");
        script(&other, 0o644);
        std::fs::remove_file(&program).unwrap();
        machine.revert();
        assert_eq!(mode(&other), 0o644);
    }

    /// A ledger that cannot be parsed is put aside, and the marks do its
    /// work.
    #[test]
    fn a_ledger_that_cannot_be_read_is_put_aside() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        std::fs::write(machine.ledger().file(), "{ not json").unwrap();
        let report = machine.verify();
        assert_eq!(only(&report, &program), is(QUARANTINE_LOCKED, ""));
        assert!(report
            .detail
            .starts_with("the record of the locks could not be read: it is damaged"));
        let report = machine.apply();
        assert_eq!(only(&report, &program), is(QUARANTINE_LOCKED, ""));
        assert!(report.detail.contains("was put aside"), "{report:?}");
        assert!(machine.ledger_text().contains("versions/1.0.0"));
        assert_eq!(machine.revert_all().count(QUARANTINE_OPEN), 1);
        assert_eq!(mode(&program), 0o755);
    }

    /// Without a ledger to write nothing is locked; and what cannot be
    /// released is counted, with the reason.
    #[test]
    fn nothing_is_locked_without_a_ledger_to_write() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        // A file where the ledger's folder belongs.
        std::fs::create_dir_all(machine.root.join("private")).unwrap();
        let folder = machine.root.join("private/agent-quarantine");
        std::fs::write(&folder, "").unwrap();
        let report = machine.apply();
        let (state, detail) = only(&report, &program);
        assert_eq!(state, QUARANTINE_FAILED);
        assert_eq!(
            detail,
            "the record of the locks cannot be kept: not a directory"
        );
        assert_eq!(mode(&program), 0o755);
        assert!(!machine.revert().measured);
        assert!(!machine.upkeep().measured);
        // The last release there is still releases what carries a mark.
        std::fs::remove_file(&folder).unwrap();
        machine.apply();
        std::fs::remove_dir_all(&folder).unwrap();
        std::fs::write(&folder, "").unwrap();
        let report = machine.revert_all();
        assert_eq!(report.count(QUARANTINE_OPEN), 1, "{report:?}");
        assert_eq!(report.count(QUARANTINE_FAILED), 1, "{report:?}");
        assert_eq!(mode(&program), 0o755);
    }

    /// The ledger opens and cannot be written: the file is not touched, or
    /// only its mark would know of the lock.
    #[test]
    fn nothing_is_locked_when_the_ledger_cannot_be_written() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        machine.apply();
        machine.revert();
        // A folder where the new ledger is written first.
        let folder = machine.ledger().file().parent().unwrap().to_path_buf();
        std::fs::create_dir(folder.join("ledger.json.new")).unwrap();
        let (state, detail) = only(&machine.apply(), &program);
        assert_eq!(state, QUARANTINE_FAILED);
        assert!(
            detail.starts_with("the record of the locks cannot be kept: "),
            "{detail}"
        );
        assert_eq!(mode(&program), 0o755);
        assert!(mark(&program).is_none());
    }

    /// The ledger is private to the account, and a call waits for the one
    /// that is changing it.
    #[test]
    fn the_ledger_is_private_and_changed_by_one_call_at_a_time() {
        let machine = Machine::new();
        machine.apply();
        let file = machine.ledger().file();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
        let place = machine.ledger();
        let (done, answer) = std::sync::mpsc::channel();
        let waiting = machine
            .ledger()
            .change(|_| {
                let waiting = std::thread::spawn(move || {
                    let changed = place.change(|_| ()).map(|_| ());
                    done.send(()).unwrap();
                    changed
                });
                assert!(answer.recv_timeout(Duration::from_millis(300)).is_err());
                waiting
            })
            .unwrap()
            .value;
        waiting.join().unwrap().unwrap();
        answer.recv().expect("the lock is free");
    }

    /// A program that was not runnable is locked by its mark, stays as it
    /// was, and gets nothing at the release.
    #[test]
    fn a_program_that_was_not_runnable_gets_no_bits() {
        let machine = Machine::new();
        let program = machine.version("1.0.0");
        set_mode(&program, 0o640);
        assert_eq!(
            only(&machine.verify(), &program),
            is(
                QUARANTINE_OPEN,
                "it is not runnable, and EDAMAME did not lock it"
            )
        );
        assert_eq!(machine.apply().count(QUARANTINE_LOCKED), 1);
        assert_eq!(only(&machine.verify(), &program), is(QUARANTINE_LOCKED, ""));
        machine.revert();
        assert_eq!(mode(&program), 0o640);
    }

    /// The published function reads without changing anything, on this very
    /// machine: no plan is validated in the embedded copy.
    #[test]
    fn a_check_of_this_machine_is_measured() {
        let home = tempfile::tempdir().unwrap();
        let request = |action| AgentQuarantineRequest {
            agents: params::agent_quarantine_plans().into_keys().collect(),
            action,
            home: home.path().to_string_lossy().into_owned(),
            images: Vec::new(),
        };
        let report = quarantine_agent_programs(&request(AgentQuarantineAction::Verify));
        assert!(report.measured, "{report:?}");
        assert_eq!(report.count(QUARANTINE_LOCKED), 0, "{report:?}");
    }
}
