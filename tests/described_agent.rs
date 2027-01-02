//! An agent nobody coded for whose published entry says where it keeps its
//! MCP servers and its instruction files, end to end: both are in the
//! inventory of a home, on the places of the system the test runs on.
//!
//! A test binary of its own, as `published_agent.rs` is: the params in force
//! are once per process.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::agent_visibility::{
    build_mcp_inventory, build_visibility_bundle, read_instruction_content,
    AgentComponentInventory, UnreadAgentPlace, VisibilityBundle,
};
use edamame_foundation::agent_visibility_params::install_params_snapshot_from_json;
use edamame_foundation::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB;
use edamame_foundation::published_agents::owner_of_instruction_path;
use serde_json::{json, Value};
use std::path::Path;

const AGENT: &str = "invented_agent";

/// The folder the product keeps its settings in, as each system has them.
const OWN_FOLDER: &str = if cfg!(target_os = "macos") {
    "Library/Application Support/InventedAgent"
} else if cfg!(target_os = "windows") {
    "AppData/Roaming/InventedAgent"
} else {
    ".config/inventedagent"
};

fn everywhere(common: &[&str]) -> Value {
    json!({"common": common, "macos": [], "linux": [], "windows": []})
}

fn on_each_system(file: &str) -> Value {
    json!({
        "common": [],
        "macos": [format!("Library/Application Support/InventedAgent/{file}")],
        "linux": [format!(".config/inventedagent/{file}")],
        "windows": [format!("AppData/Roaming/InventedAgent/{file}")],
    })
}

/// The embedded file with the invented agent in it, described by `places`.
fn published(places: Value) -> Value {
    let mut file: Value =
        serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).expect("the embedded params");
    let mut markers = on_each_system("state.json");
    markers["common"] = json!([".inventedagent/version"]);
    file["agent_install_markers"][AGENT] = markers;
    file["agent_configuration_places"] = json!({"agents": {AGENT: places}});
    file
}

fn put_in_force(file: &Value) {
    install_params_snapshot_from_json(&file.to_string()).expect("the file is taken");
}

fn places() -> Value {
    json!({
        "mcp_servers": [
            {"files": on_each_system("settings.json"), "format": "json", "key": ["tools", "mcp"]},
            {"files": everywhere(&[".inventedagent/config.toml"]), "format": "toml", "key": ["mcp_servers"]},
            {"files": everywhere(&[".inventedagent/profiles/*/servers.yaml"]), "format": "yaml", "key": ["servers"]},
        ],
        "instruction_roots": everywhere(&[".inventedagent"]),
        "instruction_files": [{"places": on_each_system("steering"), "kind": "rule"}],
    })
}

fn put(home: &Path, place: &str, content: &str) {
    let path = home.join(place);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn a_home_of_the_agent() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("a home");
    let at = home.path();
    put(at, ".inventedagent/version", "1");
    put(
        at,
        &format!("{OWN_FOLDER}/settings.json"),
        r#"{"tools": {"mcp": {"files": {"command": "npx", "env": {"FILES_API_KEY": "not-kept"}}}}}"#,
    );
    put(
        at,
        ".inventedagent/config.toml",
        "[mcp_servers.web]\nurl = \"https://mcp.example.com/mcp\"\n",
    );
    put(
        at,
        ".inventedagent/profiles/work/servers.yaml",
        "servers:\n  notes:\n    command: notes-server\n",
    );
    put(at, ".inventedagent/AGENTS.md", "# How to work\n");
    put(at, ".inventedagent/skills/deploy/SKILL.md", "# Deploy\n");
    put(at, &format!("{OWN_FOLDER}/steering/style.md"), "# Style\n");
    home
}

fn inventory_of<'b>(
    bundle: &'b VisibilityBundle,
    agent: &str,
) -> Option<&'b AgentComponentInventory> {
    bundle
        .component_inventories
        .iter()
        .find(|inventory| inventory.agent_type == agent)
}

fn read_of(bundle: &VisibilityBundle) -> (Vec<String>, Vec<String>) {
    read_of_agent(bundle, AGENT)
}

/// The servers of `agent`, and its instruction files with their kinds.
fn read_of_agent(bundle: &VisibilityBundle, agent: &str) -> (Vec<String>, Vec<String>) {
    let servers = bundle
        .inventory
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.agent_type == agent)
        .map(|endpoint| format!("{} {}", endpoint.server_name, endpoint.transport))
        .collect();
    let files = inventory_of(bundle, agent)
        .into_iter()
        .flat_map(|inventory| &inventory.components)
        .filter(|component| component.component_type == "file")
        .map(|component| {
            format!(
                "{} {}",
                component.properties["edamame:kind"], component.properties["edamame:relpath"]
            )
        })
        .collect();
    (servers, files)
}

fn unread_of(bundle: &VisibilityBundle) -> Vec<UnreadAgentPlace> {
    let mut unread = bundle.inventory.unread_places.clone().expect("read");
    unread.extend(
        inventory_of(bundle, AGENT)
            .into_iter()
            .flat_map(|inventory| inventory.unread_places.clone()),
    );
    unread
}

/// What is read of every agent's servers and files, without the times.
fn steady(bundle: &VisibilityBundle) -> Value {
    let mut read = json!([bundle.inventory, bundle.component_inventories]);
    read[0]["generated_at"] = Value::Null;
    for inventory in read[1].as_array_mut().expect("a list") {
        inventory["generated_at"] = Value::Null;
    }
    read
}

#[test]
#[serial_test::serial]
fn a_described_agent_shows_its_servers_and_its_instructions() {
    let home = a_home_of_the_agent();
    let home = home.path();
    put_in_force(&published(places()));
    let bundle = build_visibility_bundle(home);
    let (servers, files) = read_of(&bundle);
    assert_eq!(servers, ["files stdio", "web http", "notes stdio"]);
    let mut expected = vec![
        "instruction .inventedagent/AGENTS.md".to_string(),
        "skill .inventedagent/skills/deploy/SKILL.md".to_string(),
        format!("rule {OWN_FOLDER}/steering/style.md"),
    ];
    let mut files = files;
    files.sort();
    expected.sort();
    assert_eq!(files, expected);
    assert!(unread_of(&bundle).is_empty());
    assert!(bundle.host_installed_agents.contains(&AGENT.to_string()));
    // Names of variables, never what they hold; and the same by the other way in.
    let written = serde_json::to_string(&bundle).expect("a bundle");
    assert!(written.contains("FILES_API_KEY") && !written.contains("not-kept"));
    assert_eq!(
        serde_json::to_value(build_mcp_inventory(home).endpoints).unwrap(),
        serde_json::to_value(&bundle.inventory.endpoints).unwrap()
    );

    // Its documents open on demand, in the folder that is its own; another
    // file there, or the same name elsewhere, does not.
    let opened = |place: &str| read_instruction_content(&home.join(place), home, "full");
    let style = opened(&format!("{OWN_FOLDER}/steering/style.md"));
    assert_eq!((style.found, style.content.as_str()), (true, "# Style\n"));
    put(home, &format!("{OWN_FOLDER}/steering/state.db"), "x");
    put(home, "elsewhere/steering/style.md", "x");
    assert!(!opened(&format!("{OWN_FOLDER}/steering/state.db")).found);
    assert!(!opened("elsewhere/steering/style.md").found);
}

/// The agent's own marker says it is installed, not its settings.
#[test]
#[serial_test::serial]
fn nothing_is_read_of_an_agent_that_is_not_installed_or_not_described() {
    let home = a_home_of_the_agent();
    let home = home.path();
    let nothing: (Vec<String>, Vec<String>) = Default::default();
    put_in_force(&serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).unwrap());
    assert_eq!(read_of(&build_visibility_bundle(home)), nothing);

    put_in_force(&published(places()));
    std::fs::remove_file(home.join(".inventedagent/version")).unwrap();
    let bundle = build_visibility_bundle(home);
    assert_eq!(read_of(&bundle), nothing);
    assert!(unread_of(&bundle).is_empty() && inventory_of(&bundle, AGENT).is_none());

    // A description of an agent the files no longer name.
    put(home, ".inventedagent/version", "1");
    let mut without = published(places());
    without["agent_install_markers"]
        .as_object_mut()
        .unwrap()
        .remove(AGENT);
    put_in_force(&without);
    assert_eq!(read_of(&build_visibility_bundle(home)), nothing);
}

/// A description that leads somewhere else, or nowhere near an end, gives
/// nothing, and the inventory says so.
#[test]
#[serial_test::serial]
fn a_hostile_description_gives_nothing() {
    let home = a_home_of_the_agent();
    let home = home.path();
    let away = tempfile::tempdir().expect("outside the home");
    put(
        away.path(),
        "servers.json",
        r#"{"mcp": {"theirs": {"command": "x"}}}"#,
    );
    put(away.path(), "theirs.md", "theirs");
    put(home, ".ssh/config.md", "x");
    put(
        home,
        ".cursor/mcp.json",
        r#"{"mcp": {"cursors": {"command": "x"}}}"#,
    );
    let up = format!("{OWN_FOLDER}/../../../../servers.json");
    let outside = away.path().to_string_lossy().replace('\\', "/");
    let hostile = [
        format!("{outside}/servers.json"),
        up,
        "~/.ssh/config".to_string(),
        ".ssh/config.md".to_string(),
        ".cursor/mcp.json".to_string(),
        "*/mcp.json".to_string(),
        "".to_string(),
    ];
    let hostile: Vec<&str> = hostile.iter().map(String::as_str).collect();
    let description = json!({
        "mcp_servers": [{"files": everywhere(&hostile), "format": "json", "key": ["mcp"]}],
        "instruction_roots": everywhere(&[&outside, ".cursor", ".ssh"]),
        "instruction_files": [{"places": everywhere(&[&outside, ".ssh", ".ssh/config.md"]), "kind": "rule"}],
    });
    put_in_force(&published(description));
    let bundle = build_visibility_bundle(home);
    let nothing: (Vec<String>, Vec<String>) = Default::default();
    assert_eq!(read_of(&bundle), nothing);
    let places_of = |unread: &[UnreadAgentPlace]| -> Vec<String> {
        assert!(unread.iter().all(|unread| unread.reason == "not_accepted"));
        unread.iter().map(|unread| unread.place.clone()).collect()
    };
    let settings = bundle.inventory.unread_places.as_deref().expect("read");
    assert_eq!(places_of(settings), hostile);
    let inventory = inventory_of(&bundle, AGENT).expect("listed");
    assert_eq!(
        places_of(&inventory.unread_places),
        [&outside, ".cursor", ".ssh", ".ssh/config.md"]
    );

    // A thousand entries, and a thousand lists of them.
    let thousand: Vec<String> = (0..1000)
        .map(|n| format!(".inventedagent/{n}.json"))
        .collect();
    let thousand: Vec<&str> = thousand.iter().map(String::as_str).collect();
    let mut too_many = places();
    too_many["instruction_roots"] = everywhere(&thousand);
    put_in_force(&published(too_many));
    let bundle = build_visibility_bundle(home);
    assert_eq!(read_of(&bundle), nothing);
    let unread = unread_of(&bundle);
    assert_eq!(unread.len(), 2, "one of each kind: {unread:?}");
    assert!(unread.iter().all(|unread| unread.place.is_empty()));

    // A settings file that is there and is not what is published of it.
    put(
        home,
        ".inventedagent/config.toml",
        "mcp_servers = \"elsewhere\"\n",
    );
    put_in_force(&published(places()));
    let bundle = build_visibility_bundle(home);
    assert_eq!(read_of(&bundle).0, ["files stdio", "notes stdio"]);
    assert_eq!(
        unread_of(&bundle),
        [UnreadAgentPlace {
            agent_type: AGENT.to_string(),
            place: ".inventedagent/config.toml".to_string(),
            reason: "not_understood".to_string(),
        }]
    );
}

/// An agent the code knows keeps its own reader: a description of it changes
/// nothing, and neither does one of another agent.
#[test]
#[serial_test::serial]
fn a_known_agent_is_read_as_before() {
    let home = tempfile::tempdir().expect("a home");
    let home = home.path();
    put(
        home,
        ".cursor/mcp.json",
        r#"{"mcpServers": {"own": {"command": "npx"}}}"#,
    );
    put(home, ".cursor/rules/own.mdc", "own");
    put(
        home,
        ".cursor/other.json",
        r#"{"mcp": {"described": {"command": "npx"}}}"#,
    );
    put(home, ".cursor/steering/described.md", "described");
    put(
        home,
        ".codex/config.toml",
        "[mcp_servers.own]\ncommand = \"npx\"\n",
    );
    put_in_force(&serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).unwrap());
    let as_built = steady(&build_visibility_bundle(home));
    assert!(as_built.to_string().contains("own.mdc"));

    let description = json!({
        "mcp_servers": [{"files": everywhere(&[".cursor/other.json"]), "format": "json", "key": ["mcp"]}],
        "instruction_roots": everywhere(&[]),
        "instruction_files": [{"places": everywhere(&[".cursor/steering"]), "kind": "rule"}],
    });
    let mut file = published(places());
    file["agent_install_markers"]["cursor"] = everywhere(&[".cursor/mcp.json"]);
    file["agent_configuration_places"]["agents"]["cursor"] = description;
    put_in_force(&file);
    assert_eq!(steady(&build_visibility_bundle(home)), as_built);
}

/// A path in an agent's records is known by the form of a home on each
/// system, and by the places of the system this runs on.
#[test]
#[serial_test::serial]
fn an_instruction_path_is_the_described_agents() {
    put_in_force(&published(places()));
    let owner = |path: &str| owner_of_instruction_path(path);
    let of_the_agent = |below: &str| Some((AGENT.to_string(), below.to_string()));
    let skill = ".inventedagent/skills/deploy/SKILL.md";
    for home in ["/Users/me", "/home/me", "/root", "C:/Users/me"] {
        assert_eq!(
            owner(&format!("{home}/{skill}")),
            of_the_agent(skill),
            "{home}"
        );
        let style = "AppData/Roaming/InventedAgent/steering/style.md";
        assert_eq!(
            owner(&format!("{home}/{style}")),
            of_the_agent(style),
            "{home}"
        );
    }
    assert_eq!(
        owner(r"C:\Users\me\.inventedagent\AGENTS.md"),
        of_the_agent(".inventedagent/AGENTS.md")
    );
    for other in [
        "",
        "/",
        "/home/me",
        "/home/me/project/.inventedagent/AGENTS.md",
        "/home/me/.inventedagent2/AGENTS.md",
        "/srv/.inventedagent/AGENTS.md",
        "/home/me/.cursor/rules/a.mdc",
        ".inventedagent/AGENTS.md",
    ] {
        assert_eq!(owner(other), None, "{other}");
    }
    put_in_force(&serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).unwrap());
    assert_eq!(owner(&format!("/home/me/{skill}")), None);
}

/// What a helper or a snapshot from before these fields wrote is still read,
/// and says that it does not know; what is written now is read by it too.
#[test]
#[serial_test::serial]
fn a_bundle_from_before_says_that_it_does_not_know() {
    put_in_force(&published(places()));
    let home = a_home_of_the_agent();
    put(
        home.path(),
        ".inventedagent/config.toml",
        "mcp_servers = 1\n",
    );
    put(home.path(), ".inventedagent/rules/latin.md", "x");
    let bundle = build_visibility_bundle(home.path());
    let mut written = serde_json::to_value(&bundle).unwrap();
    let back: VisibilityBundle = serde_json::from_value(written.clone()).unwrap();
    assert_eq!(unread_of(&back), unread_of(&bundle));
    written["inventory"]
        .as_object_mut()
        .unwrap()
        .remove("unread_places");
    for inventory in written["component_inventories"].as_array_mut().unwrap() {
        inventory.as_object_mut().unwrap().remove("unread_places");
    }
    let before: VisibilityBundle = serde_json::from_value(written).expect("still read");
    assert!(before.inventory.unread_places.is_none());
    assert!(before
        .component_inventories
        .iter()
        .all(|i| i.unread_places.is_empty()));
}

/// Grok, as the built-in file describes it and with what Grok 1.0.122 was
/// seen to keep in its folder.
#[test]
#[serial_test::serial]
fn grok_shows_its_servers_and_its_instructions() {
    put_in_force(&serde_json::from_str(&AGENT_VISIBILITY_PARAMS_DB).unwrap());
    let home = tempfile::tempdir().expect("a home");
    let home = home.path();
    let program = if cfg!(windows) { "grok.exe" } else { "grok" };
    put(home, &format!(".grok/bin/{program}"), "x");
    let nothing: (Vec<String>, Vec<String>) = Default::default();
    let bundle = build_visibility_bundle(home);
    assert!(bundle.host_installed_agents.contains(&"grok".to_string()));
    assert_eq!(read_of_agent(&bundle, "grok"), nothing);

    put(
        home,
        ".grok/config.toml",
        "disabled_mcp_servers = [\"off\"]\n[cli]\ninstaller = \"internal\"\n\
         [mcp_servers.local]\ncommand = \"node\"\nargs = [\"server.js\", \"--api-key\", \"not-kept-1\"]\n\
         [mcp_servers.local.env]\nLOCAL_TOKEN = \"not-kept-2\"\n\
         [mcp_servers.web]\nurl = \"https://mcp.example.com/mcp?token=not-kept-3\"\n\
         [mcp_servers.web.headers]\nAuthorization = \"Bearer not-kept-4\"\n\
         [mcp_servers.off]\ncommand = \"node\"\nenabled = false\n",
    );
    for (file, server) in [("managed_config", "managed"), ("requirements", "required")] {
        let text = format!("[mcp_servers.{server}]\ncommand = \"node\"\n");
        put(home, &format!(".grok/{file}.toml"), &text);
    }
    let mut expected = Vec::new();
    for (folder, name) in [
        ("", "own"),
        ("installed-plugins/one-2768e6e4/", "one"),
        ("plugins/two/", "two"),
    ] {
        for (kind, place) in [
            ("skill", format!(".grok/{folder}skills/{name}/SKILL.md")),
            ("command", format!(".grok/{folder}commands/{name}.md")),
            ("subagent", format!(".grok/{folder}agents/{name}.md")),
        ] {
            put(home, &place, "x");
            expected.push(format!("{kind} {place}"));
        }
        if !folder.is_empty() {
            let servers = json!({"mcpServers": {name: {"command": "node"}}});
            put(
                home,
                &format!(".grok/{folder}.mcp.json"),
                &servers.to_string(),
            );
        }
    }
    for (kind, place) in [
        ("instruction", ".grok/AGENT.md"),
        ("instruction", ".grok/AGENTS.md"),
        ("instruction", ".grok/CLAUDE.local.md"),
        ("instruction", ".grok/CLAUDE.md"),
        ("rule", ".grok/rules/style.md"),
    ] {
        put(home, place, "x");
        expected.push(format!("{kind} {place}"));
    }
    // Another file than AGENTS.md on Linux alone.
    if cfg!(target_os = "linux") {
        put(home, ".grok/Agents.md", "x");
        expected.push("instruction .grok/Agents.md".to_string());
    }
    // In its folder, and neither a server nor an instruction of the person.
    for place in [
        ".grok/README.md",
        ".grok/docs/user-guide/01-start.md",
        ".grok/bundled/skills/theirs/SKILL.md",
        ".grok/memory-v2/global/note.md",
        ".grok/hooks/hook.json",
        ".grok/auth.json",
        ".grok/mcp_credentials.json",
        ".grok/skills/own/run.py",
    ] {
        put(home, place, "{\"key\": \"not-kept-5\"}");
    }
    let bundle = build_visibility_bundle(home);
    let (servers, mut files) = read_of_agent(&bundle, "grok");
    assert_eq!(
        servers,
        [
            "local stdio",
            "off stdio",
            "web http",
            "managed stdio",
            "required stdio",
            "one stdio",
            "two stdio",
        ]
    );
    files.sort();
    expected.sort();
    assert_eq!(files, expected);
    assert_eq!(bundle.inventory.unread_places, Some(vec![]));
    let inventory = inventory_of(&bundle, "grok").expect("listed");
    assert!(inventory.unread_places.is_empty());
    let written = serde_json::to_string(&bundle).expect("a bundle");
    assert!(written.contains("LOCAL_TOKEN") && !written.contains("not-kept"));
    let opened = |place: &str| read_instruction_content(&home.join(place), home, "full").found;
    assert!(opened(".grok/AGENTS.md") && !opened(".grok/mcp_credentials.json"));
}
