//! The decisions over names and places, and what the params keep of the
//! published markers. What a published agent becomes on a device is tested in
//! a process of its own (`tests/published_agent.rs`): it puts params in force
//! that name an agent nobody coded for.

use super::*;
use crate::agent_visibility_params::{params_from_published_json, AgentVisibilityParams};
use crate::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB;

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn read_markers(markers: serde_json::Value) -> AgentVisibilityParams {
    let mut published: serde_json::Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    published["agent_install_markers"] = markers;
    params_from_published_json(&published.to_string()).expect("the file is taken")
}

/// The nine agents of this release have code: nothing published narrows or
/// widens what is known of them.
#[test]
fn the_agents_of_this_build_are_known_to_the_code() {
    for agent_type in [
        "claude_code",
        "claude_desktop",
        "cline",
        "codex",
        "cursor",
        "hermes",
        "openclaw",
        "paseo",
        "pi",
        " Cursor ",
    ] {
        assert!(!known_only_from_published_files(agent_type), "{agent_type}");
    }
    for agent_type in ["example_agent", "cursor2", "host", ""] {
        assert!(known_only_from_published_files(agent_type), "{agent_type}");
    }
    // An agent the embedded copy brings along (published before the release
    // that embeds it) comes with plans this build reads whole.
    for (agent_type, plan) in params::agent_stop_plans() {
        if known_only_from_published_files(&agent_type) {
            assert!(!plan.include_privileged, "{agent_type}");
            for entry in plan.separable.iter().chain(&plan.host) {
                assert!(stop_entry_is_evidenced(entry), "{agent_type}: {entry:?}");
            }
        }
    }
    for (agent_type, plan) in params::agent_quarantine_plans() {
        if known_only_from_published_files(&agent_type) {
            for entry in &plan.entries {
                assert!(
                    quarantine_entry_is_evidenced(entry),
                    "{agent_type}: {entry:?}"
                );
            }
        }
    }
}

/// A file without the key is not one of this version.
#[test]
fn a_file_without_the_key_is_refused() {
    let mut without: serde_json::Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    without
        .as_object_mut()
        .expect("an object")
        .remove("agent_install_markers");
    let refused = params_from_published_json(&without.to_string())
        .err()
        .expect("refused");
    assert!(
        format!("{refused:#}").contains("missing field `agent_install_markers`"),
        "{refused:#}"
    );
}

#[test]
fn a_place_names_a_product_or_says_nothing() {
    for place in [
        "/.example/",
        "/example.app/contents/macos/",
        "/.local/share/example/versions/",
        "node_modules/@example/cli/",
        "/node_modules/example-agent/",
        "/opt/example",
        "/appdata/local/programs/example/app-",
        "/google chrome.app/example/",
    ] {
        assert!(names_a_product(place), "{place}");
    }
    for place in [
        "",
        "/",
        "/usr/bin/",
        "/usr/local/bin/",
        "/applications/",
        "/contents/macos/",
        "/library/application support/",
        "/program files (x86)/",
        "/appdata/local/programs/",
        "node_modules/",
        "/node_modules/.bin/",
        "/.config/",
        "/.nvm/versions/node/v18.2.0/bin/",
        "/usr/bin/python3.12",
        "/bin/node",
        "/homebrew/bin/",
        // A name the text cuts off may be a shared one.
        "/usr/l",
        "ules/bin/",
        "/program fil",
        "/applications/google chro",
        // An ordinary program's own place.
        "/google chrome.app/contents/macos/",
        "/slack.app/",
        "/firefox/firefox",
        "/visual studio code.app/contents/",
        "/usr/share/code/",
        "/1password.app/",
        "/2.1.4/",
        "/ab/",
    ] {
        assert!(!names_a_product(place), "{place}");
    }
}

#[test]
fn an_ordinary_program_is_known_with_its_helpers() {
    for name in [
        "google chrome",
        "google chrome helper (renderer)",
        "firefox",
        "code",
        "code helper (plugin)",
        "slack",
        "falcond",
        "1password",
        "backupd",
        "onedrive",
    ] {
        assert!(is_ordinary_program(name), "{name}");
    }
    for name in ["example", "code puppy", "codex", "slackbot-agent", "node"] {
        assert!(!is_ordinary_program(name), "{name}");
    }
    // Every entry is written as a tool name is read.
    for name in ORDINARY_PROGRAMS.iter().chain(SHARED_NAMES) {
        assert_eq!(*name, name.trim().to_ascii_lowercase());
        assert!(!name.contains('/') && !name.ends_with(".exe"), "{name}");
    }
    for name in SHARED_NAMES {
        assert!(!name.starts_with('.'), "{name} is compared without its dot");
        assert!(!names_a_product(&format!("/{name}/")), "{name}");
    }
}

#[test]
fn a_marker_is_a_place_of_one_product_below_the_home() {
    for marker in [
        ".example/config.json",
        ".example",
        ".config/example/settings.json",
        "Library/Application Support/Example/config.json",
        "AppData/Roaming/Example/config.json",
        ".local/share/example",
        ".local/share/example/sessions",
        "Documents-example/state.json",
    ] {
        assert!(is_a_marker(marker), "{marker}");
    }
    for marker in [
        "",
        " ",
        " .example",
        "/etc/example",
        "~/.example",
        "~other/.example",
        "C:/Users/me/.example",
        "C:\\Users\\me\\.example",
        ".example\\config.json",
        "../example",
        ".example/../../other",
        "./example",
        ".example//config.json",
        ".example/",
        ".example/*.json",
        ".example/config?.json",
        ".example/\u{7}",
        // A shared directory is on every device.
        ".config",
        ".local",
        ".local/share",
        ".cache",
        ".npm",
        "Library",
        "Library/Application Support",
        "Library/Preferences",
        "AppData",
        "AppData/Roaming",
        ".vscode/extensions",
        ".agents/skills",
        ".gitconfig",
        ".ssh/config",
        // An ordinary program's.
        ".config/google-chrome",
        ".config/Code/User/settings.json",
        "Library/Application Support/Slack",
        // What a person keeps.
        "Documents",
        "Documents/example/config.json",
        "Desktop/example",
        "Downloads/example-installer",
        // What macOS keeps for each application, or from the cloud.
        "Library/Containers/com.example.agent/Data/state.json",
        "Library/Group Containers/example.agent/state.json",
        "library/CloudStorage/example/state.json",
    ] {
        assert!(!is_a_marker(marker), "{marker:?}");
    }
}

#[test]
fn the_params_keep_only_markers_that_can_tell_and_agents_that_are_slugs() {
    let read = read_markers(serde_json::json!({
        "example_agent": {
            "common": [".example/config.json", ".config", "/etc/passwd", "../x/example"],
            "macos": ["Library/Application Support/Example/config.json", "Documents/example"],
            "linux": [".config/example/config.json"],
            "windows": ["AppData"]
        },
        "only_shared": {"common": [".config"], "macos": ["Library"], "linux": [], "windows": []},
        "nothing": {"common": [], "macos": [], "linux": [], "windows": []},
        "Example": {"common": [".example2/x"], "macos": [], "linux": [], "windows": []},
        "exam-ple": {"common": [".example3/x"], "macos": [], "linux": [], "windows": []},
        "host": {"common": [".example4/x"], "macos": [], "linux": [], "windows": []}
    }));
    let kept: Vec<&str> = read
        .agent_install_markers
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(kept, ["example_agent"]);
    let markers = &read.agent_install_markers["example_agent"];
    let on = |platform| markers.for_platform(platform);
    use params::DesktopPlatform::{Linux, Macos, Windows};
    assert_eq!(
        on(Macos),
        [
            ".example/config.json",
            "Library/Application Support/Example/config.json"
        ]
    );
    assert_eq!(
        on(Linux),
        [".example/config.json", ".config/example/config.json"]
    );
    assert_eq!(on(Windows), [".example/config.json"]);
}

/// An entry this build cannot read refuses the file, as for the stop plans.
#[test]
fn an_unreadable_entry_refuses_the_file() {
    let mut published: serde_json::Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    published["agent_install_markers"] =
        serde_json::json!({"example_agent": {"common": [".example/x"]}});
    assert!(params_from_published_json(&published.to_string()).is_err());
}

fn stop_entry(
    names: &[&str],
    path_needles: &[&str],
    script_needles: &[&str],
    titles: &[&str],
) -> AgentStopEntryJSON {
    AgentStopEntryJSON {
        platforms: list(&["linux", "macos", "windows"]),
        names: list(names),
        path_needles: list(path_needles),
        path_excludes: Vec::new(),
        script_needles: list(script_needles),
        titles: list(titles),
    }
}

#[test]
fn a_stop_entry_counts_with_evidence_that_names_a_product() {
    for entry in [
        stop_entry(&["example"], &["/.example/bin/"], &[], &[]),
        stop_entry(&["node"], &[], &["/node_modules/example-agent/"], &[]),
        stop_entry(&["node"], &[], &[], &["example agent"]),
        stop_entry(&["example"], &["/example.app/contents/macos/"], &[], &[]),
    ] {
        assert!(stop_entry_is_evidenced(&entry), "{entry:?}");
    }
    for entry in [
        // No evidence at all: a name is anyone's.
        stop_entry(&["example"], &[], &[], &[]),
        // Evidence that is in every path.
        stop_entry(&["example"], &["/usr/local/bin/"], &[], &[]),
        stop_entry(&["node"], &["/.nvm/versions/"], &[], &[]),
        stop_entry(&["node"], &[], &["/node_modules/"], &[]),
        // One piece is enough to recognise a process: each must hold.
        stop_entry(
            &["example"],
            &["/.example/bin/", "/applications/"],
            &[],
            &[],
        ),
        stop_entry(
            &["node"],
            &[],
            &["/node_modules/example-agent/", "/node_modules/"],
            &[],
        ),
        stop_entry(&["node"], &[], &[], &["npm"]),
        // Ordinary programs, with or without evidence of their own.
        stop_entry(&["google chrome"], &[], &[], &[]),
        stop_entry(
            &["google chrome"],
            &["/google chrome.app/contents/macos/"],
            &[],
            &[],
        ),
        stop_entry(&["example", "firefox"], &["/.example/bin/"], &[], &[]),
        stop_entry(&["slack helper"], &["/.example/bin/"], &[], &[]),
        stop_entry(&["falcond"], &["/library/cs/example/falcond"], &[], &[]),
    ] {
        assert!(!stop_entry_is_evidenced(&entry), "{entry:?}");
    }
}

#[test]
fn a_quarantine_entry_counts_with_evidence_that_names_a_product() {
    let entry = |paths: &[&str], commands: &[&str], needles: &[&str]| AgentQuarantineEntryJSON {
        platforms: list(&["linux"]),
        paths: list(paths),
        commands: list(commands),
        needles: list(needles),
    };
    for entry in [
        entry(&["~/.example/bin/example"], &[], &["/.example/bin/"]),
        entry(&[], &["example"], &["/node_modules/example-agent/"]),
        entry(
            &["/Applications/Example.app/Contents/MacOS/Example"],
            &["example"],
            &["/example.app/contents/macos/"],
        ),
    ] {
        assert!(quarantine_entry_is_evidenced(&entry), "{entry:?}");
    }
    for entry in [
        entry(&["~/.example/bin/example"], &[], &[]),
        entry(&["/usr/local/bin/example"], &[], &["/usr/local/bin/"]),
        entry(
            &["~/.example/bin/example"],
            &[],
            &["/.example/bin/", "/applications/"],
        ),
        entry(
            &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
            &[],
            &["/.example/bin/"],
        ),
        entry(
            &["C:\\Program Files\\Mozilla Firefox\\Firefox.exe"],
            &[],
            &["/.example/bin/"],
        ),
        entry(&[], &["example", "code"], &["/.example/bin/"]),
    ] {
        assert!(!quarantine_entry_is_evidenced(&entry), "{entry:?}");
    }
}
