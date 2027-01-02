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

fn places(common: &[&str]) -> PlatformFoldersJSON {
    PlatformFoldersJSON {
        common: list(common),
        ..PlatformFoldersJSON::default()
    }
}

/// A description of one settings file per given place, all in JSON.
fn described(files: PlatformFoldersJSON) -> AgentConfigurationJSON {
    AgentConfigurationJSON {
        mcp_servers: vec![params::AgentMcpServersJSON {
            files,
            format: AgentSettingsFormat::Json,
            key: list(&["mcpServers"]),
        }],
        instruction_roots: PlatformFoldersJSON::default(),
        instruction_files: Vec::new(),
    }
}

const MARKERS: [&str; 5] = [
    ".example/bin/example",
    ".config/example/state.json",
    "Library/Application Support/Example/Local State",
    "AppData/Roaming/Example/config.json",
    ".example.json",
];

/// A place is read in the product's own folder, which one of its markers
/// says, and nowhere else.
#[test]
fn a_place_is_in_the_folder_of_the_product() {
    let markers = list(&MARKERS);
    for place in [
        ".example",
        ".example/mcp.json",
        ".example/bin/settings.toml",
        ".example/profiles/*/mcp.json",
        ".example/*/*/mcp.json",
        ".config/example/mcp.json",
        "Library/Application Support/Example/User/mcp.json",
        "AppData/Roaming/Example/mcp.json",
        ".example.json",
    ] {
        assert!(is_a_place_of("example", place, &markers), "{place}");
    }
    let long = format!(".example/{}", "a".repeat(200));
    for place in [
        // Not below the home, or not where it says.
        "",
        "/etc/example/mcp.json",
        "~/.example/mcp.json",
        "../other/.example/mcp.json",
        ".example/../.other/mcp.json",
        ".example/./mcp.json",
        ".example//mcp.json",
        ".example/",
        "C:/Users/x/.example/mcp.json",
        ".example\\mcp.json",
        "$HOME/.example/mcp.json",
        ".example/mcp.json:stream",
        ".example/mcp.json.",
        ".example/folder /mcp.json",
        ".example/a\nb",
        // Another folder than the product's.
        "mcp.json",
        ".example2/mcp.json",
        ".config/mcp.json",
        ".config/other/mcp.json",
        ".local/share/example/mcp.json",
        "Documents/example/mcp.json",
        ".other/mcp.json",
        ".aws/credentials",
        // `*` is one whole folder, below the product's own.
        "*/mcp.json",
        ".config/*/mcp.json",
        ".example/*",
        ".example/**/mcp.json",
        ".example/*.json",
        ".example/mcp.jso?",
        ".example/*/*/*/mcp.json",
        // Longer than a place is.
        ".example/a/b/c/d/e/f/g/h/i/j",
        &long,
    ] {
        assert!(!is_a_place_of("example", place, &markers), "{place}");
    }
    assert!(!is_a_place_of("example", ".example/mcp.json", &[]));
    // A folder another agent's instructions are in, whatever the markers say.
    let claimed = list(&[".claude/local/example", ".cursor/example"]);
    for place in [".claude/settings.json", ".cursor/mcp.json"] {
        assert!(!is_a_place_of("example", place, &claimed), "{place}");
    }
}

#[test]
fn a_key_is_a_few_plain_names() {
    use AgentSettingsFormat::{Json, Toml, Yaml};
    for (format, key) in [
        (Json, list(&["mcpServers"])),
        (Json, list(&["tools", "mcp.servers", "my list"])),
        (Toml, list(&["tools", "mcp_servers"])),
        (Yaml, list(&["mcp-servers"])),
    ] {
        assert!(is_a_key(format, &key), "{format:?} {key:?}");
    }
    for (format, key) in [
        (Json, list(&[])),
        (Json, list(&["a", "b", "c", "d"])),
        (Json, list(&[""])),
        (Json, list(&["a\u{0}"])),
        (Json, vec!["a".repeat(65)]),
        (Toml, list(&["mcp.servers"])),
        (Toml, list(&["a]"])),
        (Yaml, list(&["a", "b"])),
        (Yaml, list(&["a b"])),
    ] {
        assert!(!is_a_key(format, &key), "{format:?} {key:?}");
    }
}

/// The forms a place has on the three systems: each is read where its list
/// says, beside what is the same everywhere.
#[test]
fn a_description_is_judged_for_each_platform() {
    let markers = list(&MARKERS);
    let files = PlatformFoldersJSON {
        common: list(&[".example/mcp.json"]),
        macos: list(&["Library/Application Support/Example/mcp.json"]),
        linux: list(&[".config/example/mcp.json"]),
        windows: list(&["AppData/Roaming/Example/mcp.json", ".ssh/config"]),
    };
    let published = AgentConfigurationJSON {
        instruction_roots: places(&[".example", "/etc"]),
        instruction_files: vec![params::AgentInstructionFilesJSON {
            places: places(&[".example/steering"]),
            kind: AgentInstructionKind::Rule,
        }],
        ..described(files)
    };
    let none: &[&str] = &[];
    for (platform, own, refused) in [
        (
            DesktopPlatform::Macos,
            "Library/Application Support/Example/mcp.json",
            none,
        ),
        (DesktopPlatform::Linux, ".config/example/mcp.json", none),
        (
            DesktopPlatform::Windows,
            "AppData/Roaming/Example/mcp.json",
            &[".ssh/config"],
        ),
    ] {
        let judged = judged("example", &published, &markers, platform);
        let read: Vec<&str> = judged
            .mcp_servers
            .iter()
            .map(|list| list.place.as_str())
            .collect();
        assert_eq!(read, [".example/mcp.json", own]);
        assert_eq!(judged.instruction_roots, [".example"]);
        assert_eq!(
            judged.instruction_files,
            [(".example/steering".to_string(), AgentInstructionKind::Rule)]
        );
        assert_eq!(judged.refused_settings, refused);
        assert_eq!(judged.refused_instructions, ["/etc"]);
    }
}

/// A description past a bound is not read at all, and that is said once.
#[test]
fn a_description_of_a_thousand_entries_gives_nothing() {
    let markers = list(&MARKERS);
    let whole = Configuration {
        refused_settings: vec![String::new()],
        refused_instructions: vec![String::new()],
        ..Configuration::default()
    };
    let thousand: Vec<String> = (0..1000).map(|n| format!(".example/{n}.json")).collect();
    let thousand = PlatformFoldersJSON {
        linux: thousand,
        ..PlatformFoldersJSON::default()
    };
    let one = described(places(&[".example/mcp.json"]));
    let many_lists = AgentConfigurationJSON {
        mcp_servers: vec![one.mcp_servers[0].clone(); 1000],
        ..one.clone()
    };
    let many_roots = AgentConfigurationJSON {
        instruction_roots: thousand.clone(),
        ..one.clone()
    };
    let many_documents = AgentConfigurationJSON {
        instruction_files: vec![params::AgentInstructionFilesJSON {
            places: thousand.clone(),
            kind: AgentInstructionKind::Rule,
        }],
        ..one.clone()
    };
    for published in [described(thousand), many_lists, many_roots, many_documents] {
        for platform in DesktopPlatform::ALL {
            assert_eq!(judged("example", &published, &markers, platform), whole);
        }
    }
    // A key that leads nowhere: its file is not read.
    let mut without_a_key = one;
    without_a_key.mcp_servers[0].key.clear();
    let judged = judged("example", &without_a_key, &markers, DesktopPlatform::Linux);
    assert!(judged.mcp_servers.is_empty());
    assert_eq!(judged.refused_settings, [".example/mcp.json"]);
}

fn read_places(agents: serde_json::Value) -> AgentVisibilityParams {
    let mut published: serde_json::Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    published["agent_configuration_places"] = serde_json::json!({"agents": agents});
    params_from_published_json(&published.to_string()).expect("the file is taken")
}

/// A file from before the key is taken. A format or a kind a later client
/// knows takes the agent that has it out, and the file is still taken.
#[test]
fn what_cannot_be_read_of_the_places_leaves_the_rest() {
    let mut before: serde_json::Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    before
        .as_object_mut()
        .expect("an object")
        .remove("agent_configuration_places");
    let taken = params_from_published_json(&before.to_string()).expect("the file is taken");
    assert!(taken.agent_configuration_places.is_empty());

    let entry = |format: &str, kind: &str| {
        let places = serde_json::json!({
            "common": [".example/x"], "macos": [], "linux": [], "windows": []
        });
        serde_json::json!({
            "mcp_servers": [{"files": places, "format": format, "key": ["mcpServers"]}],
            "instruction_roots": places,
            "instruction_files": [{"places": places, "kind": kind}],
        })
    };
    let taken = read_places(serde_json::json!({
        "example": entry("json", "rule"),
        "another_format": entry("ini", "rule"),
        "another_kind": entry("yaml", "melody"),
    }));
    let read: Vec<&String> = taken.agent_configuration_places.keys().collect();
    assert_eq!(read, ["example"]);
    let skipped: Vec<(&str, &str)> = taken
        .skipped_entries
        .iter()
        .map(|entry| (entry.list.as_str(), entry.entry.as_str()))
        .collect();
    assert_eq!(
        skipped,
        [
            ("agent_configuration_places.agents", "another_format"),
            ("agent_configuration_places.agents", "another_kind"),
        ]
    );
}

/// What the embedded copy describes is read whole: nothing of it is refused,
/// and only agents it names markers for are described.
#[test]
fn the_embedded_places_are_read_as_they_are() {
    let embedded: serde_json::Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    let described = embedded["agent_configuration_places"]["agents"]
        .as_object()
        .expect("the key is embedded");
    let taken = params_from_published_json(&embedded.to_string()).expect("the file is taken");
    for (agent_type, published) in &taken.agent_configuration_places {
        let markers = &taken.agent_install_markers[agent_type];
        for platform in DesktopPlatform::ALL {
            let judged = judged(
                agent_type,
                published,
                &markers.for_platform(platform),
                platform,
            );
            assert!(
                judged.refused_settings.is_empty() && judged.refused_instructions.is_empty(),
                "{agent_type}: {judged:?}"
            );
        }
    }
    assert_eq!(described.len(), taken.agent_configuration_places.len());
}
