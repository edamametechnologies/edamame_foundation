//! The reader alone, on a home of its own: the formats, and what a place that
//! is not what it says gives. What a published description becomes on a device
//! is tested in a process of its own (`tests/described_agent.rs`).

use super::*;
use serde_json::json;

const AGENT: &str = "invented_agent";

fn key(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

/// Name, command, arguments, address and variables of each server, by name.
fn told(servers: Option<Vec<RawMcpServer>>) -> Value {
    let Some(mut servers) = servers else {
        return json!("not understood");
    };
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    servers
        .iter()
        .map(|server| {
            json!([
                server.name,
                server.command,
                server.args,
                server.url,
                server.env_keys,
                server.has_auth_header,
            ])
        })
        .collect()
}

/// A server that is started and one that is connected to, in `told`'s words.
fn two_servers() -> Value {
    json!([
        [
            "files",
            "npx",
            ["-y", "files-server, v2"],
            null,
            ["API_KEY", "REGION"],
            false
        ],
        [
            "web site",
            null,
            [],
            "https://mcp.example.com/sse",
            [],
            true
        ],
    ])
}

fn put(home: &Path, place: &str, content: impl AsRef<[u8]>) -> PathBuf {
    let path = home.join(place);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, content).unwrap();
    path
}

fn a_home() -> tempfile::TempDir {
    tempfile::tempdir().expect("a home")
}

#[test]
fn the_servers_of_a_json_file_are_read_at_the_published_key() {
    let servers = json!({
        "files": {
            "command": "npx",
            "args": ["-y", "files-server, v2"],
            "env": {"API_KEY": "not kept", "REGION": "eu"},
        },
        "web site": {
            "url": "https://mcp.example.com/sse",
            "headers": {"Authorization": "Bearer not-kept"},
        },
    });
    let top = json!({"mcpServers": servers, "theme": "dark"}).to_string();
    assert_eq!(
        told(json_servers(&top, &key(&["mcpServers"]))),
        two_servers()
    );
    // Further down, and under a name with a dot.
    let below = json!({"tools": {"mcp.servers": servers}}).to_string();
    let found = json_servers(&below, &key(&["tools", "mcp.servers"]));
    assert_eq!(told(found), two_servers());

    for none in [r#"{}"#, r#"{"mcpServers": {}}"#, r#"{"mcpServers": null}"#] {
        assert_eq!(
            told(json_servers(none, &key(&["mcpServers"]))),
            json!([]),
            "{none}"
        );
    }
    for other in [
        "",
        "[]",
        "{\"mcpServers\": {",
        "// a comment\n{\"mcpServers\": {}}",
        r#"{"mcpServers": [{"name": "files", "command": "npx"}]}"#,
        r#"{"mcpServers": {"files": "npx files-server"}}"#,
    ] {
        let read = told(json_servers(other, &key(&["mcpServers"])));
        assert_eq!(read, json!("not understood"), "{other}");
    }
}

#[test]
fn the_servers_of_a_toml_file_are_read_at_the_published_key() {
    let tables = r#"
model = "x" # mcp_servers
[mcp_servers.files]           # the files
command = "npx"
args = ["-y", "files-server, v2"]
[mcp_servers.files.env]
API_KEY = "not # kept"
REGION = "eu"

[mcp_servers."web site"]
url = 'https://mcp.example.com/sse'
[mcp_servers."web site".headers]
Authorization = "Bearer not-kept"
[other]
command = "not a server"
"#;
    let in_one_line = r#"
[mcp_servers]
files = { command = "npx", args = ["-y", "files-server, v2"], env = { API_KEY = "a,b", REGION = "eu" } }
"web site".url = "https://mcp.example.com/sse"
"web site".headers.Authorization = "x"
"#;
    for text in [tables, in_one_line] {
        let text = text.replace('\n', "\r\n");
        assert_eq!(
            told(toml_servers(&text, &key(&["mcp_servers"]))),
            two_servers(),
            "{text}"
        );
    }
    let below = tables.replace("mcp_servers", "tools.mcp");
    assert_eq!(
        told(toml_servers(&below, &key(&["tools", "mcp"]))),
        two_servers()
    );
    // A backslash, and a list that goes on below.
    let windows =
        "[mcp_servers.a]\ncommand = \"C:\\\\Tools\\\\a.exe\"\nargs = [\n  \"--port=1\",\n]\n";
    assert_eq!(
        told(toml_servers(windows, &key(&["mcp_servers"]))),
        json!([["a", "C:\\Tools\\a.exe", [], null, [], false]])
    );

    for none in ["model = \"x\"\n", "[mcp_servers]\n", "mcp_servers = {}\n"] {
        assert_eq!(
            told(toml_servers(none, &key(&["mcp_servers"]))),
            json!([]),
            "{none}"
        );
    }
    for other in [
        "mcp_servers = { files = { command = \"npx\" } }\n",
        "[[mcp_servers]]\nname = \"files\"\ncommand = \"npx\"\n",
        "[mcp_servers]\nfiles = \"npx\"\n",
    ] {
        let read = told(toml_servers(other, &key(&["mcp_servers"])));
        assert_eq!(read, json!("not understood"), "{other}");
    }
    let in_its_parent = toml_servers("tools = { mcp = {} }\n", &key(&["tools", "mcp"]));
    assert_eq!(told(in_its_parent), json!("not understood"));
}

#[test]
fn the_servers_of_a_yaml_file_are_read_at_the_published_key() {
    let block = r#"---
model: x
mcp_servers:   # the servers
    files:
        command: npx
        args:
        - "-y"
        - 'files-server, v2'
        env:
            API_KEY: not kept
            REGION: eu

    "web site":
        url: https://mcp.example.com/sse
        headers:
            Authorization: Bearer not-kept
other:
    command: not a server
"#;
    let in_one_line = r#"mcp_servers:
  files: {command: npx, args: [-y, "files-server, v2"], env: {API_KEY: a, REGION: eu}}
  web site:
    url: "https://mcp.example.com/sse"
    headers: {Authorization: x}
"#;
    for text in [block, in_one_line] {
        assert_eq!(
            told(yaml_servers(text, &key(&["mcp_servers"]))),
            two_servers(),
            "{text}"
        );
    }
    for none in [
        "model: x\n",
        "mcp_servers:\n",
        "mcp_servers: {}\nmodel: x\n",
        "mcp_servers:\nmodel: x\n",
        "other:\n  mcp_servers:\n    files:\n      command: npx\n",
    ] {
        assert_eq!(
            told(yaml_servers(none, &key(&["mcp_servers"]))),
            json!([]),
            "{none}"
        );
    }
    for other in [
        "mcp_servers: {files: {command: npx}}\n",
        "mcp_servers:\n  - name: files\n    command: npx\n",
        "mcp_servers:\n- name: files\n  command: npx\n",
        "mcp_servers:\n  files: npx\n",
        "mcp_servers:\n  <<: *shared\n",
    ] {
        let read = told(yaml_servers(other, &key(&["mcp_servers"])));
        assert_eq!(read, json!("not understood"), "{other}");
    }
}

/// No text makes the line readers wait or end the process.
#[test]
fn a_hostile_text_is_read_or_not_understood() {
    let deep = "{a = ".repeat(200_000);
    for text in [
        format!("[mcp_servers]\na = {deep}\n"),
        format!("mcp_servers:\n  a: {deep}\n"),
        "[".repeat(1_000_000),
        "mcp_servers:\n".to_string() + &" ".repeat(1_000_000) + "\"",
        "[mcp_servers.\n\u{0}=\u{0}\n=\n\"\n#\n".to_string(),
    ] {
        let _ = toml_servers(&text, &key(&["mcp_servers"]));
        let _ = yaml_servers(&text, &key(&["mcp_servers"]));
        let _ = json_servers(&text, &key(&["mcp_servers"]));
    }
}

fn a_list(place: &str) -> McpServersPlace {
    McpServersPlace {
        place: place.to_string(),
        format: AgentSettingsFormat::Json,
        key: key(&["mcpServers"]),
    }
}

/// The names of the servers read at `places`, and each unread place with its
/// reason.
fn servers_at(home: &Path, places: &[&str]) -> (Vec<String>, Vec<(String, String)>) {
    let described = Configuration {
        mcp_servers: places.iter().map(|place| a_list(place)).collect(),
        ..Configuration::default()
    };
    let (endpoints, unread) = Reader::new(AGENT, home).mcp_endpoints(&described);
    assert!(endpoints
        .iter()
        .all(|e| e.agent_type == AGENT && !e.is_edamame_server));
    (
        endpoints.into_iter().map(|e| e.server_name).collect(),
        reasons(unread),
    )
}

fn reasons(unread: Vec<UnreadAgentPlace>) -> Vec<(String, String)> {
    assert!(unread.iter().all(|unread| unread.agent_type == AGENT));
    unread.into_iter().map(|u| (u.place, u.reason)).collect()
}

fn said(place: &str, reason: &str) -> (String, String) {
    (place.to_string(), reason.to_string())
}

const ONE_SERVER: &str = r#"{"mcpServers": {"files": {"command": "npx"}}}"#;

/// What is not there is not said; what is there and is not read is.
#[test]
fn a_settings_file_that_is_not_read_is_said() {
    let home = a_home();
    let home = home.path();
    put(home, ".invented/mcp.json", ONE_SERVER);
    put(home, ".invented/empty.json", " \n");
    put(home, ".invented/broken.json", "{");
    put(home, ".invented/latin.json", b"{\"mcpServers\": \"\xe9\"}");
    std::fs::create_dir_all(home.join(".invented/folder.json")).unwrap();
    let huge = put(home, ".invented/huge.json", "");
    std::fs::File::options()
        .write(true)
        .open(huge)
        .unwrap()
        .set_len(MAX_MCP_CONFIG_BYTES + 1)
        .unwrap();
    let many: Value = (0..1000)
        .map(|n| (format!("server{n}"), json!({"command": "npx"})))
        .collect::<Servers>()
        .into();
    put(
        home,
        ".invented/many.json",
        json!({"mcpServers": many}).to_string(),
    );

    let none: (Vec<String>, Vec<(String, String)>) = Default::default();
    assert_eq!(servers_at(home, &[".invented/mcp.json"]).0, ["files"]);
    assert_eq!(servers_at(home, &[".invented/mcp.json"]).1, none.1);
    for absent in [
        ".invented/none.json",
        ".other/mcp.json",
        ".invented/mcp.json/x",
        ".invented/empty.json",
    ] {
        assert_eq!(servers_at(home, &[absent]), none, "{absent}");
    }
    for (place, reason) in [
        (".invented/broken.json", UNREAD_NOT_UNDERSTOOD),
        (".invented/latin.json", UNREAD_NOT_UNDERSTOOD),
        (".invented/huge.json", UNREAD_TOO_LARGE),
        (".invented/many.json", UNREAD_TOO_MANY),
    ] {
        assert_eq!(
            servers_at(home, &[place]),
            (vec![], vec![said(place, reason)])
        );
    }
    // A folder: the systems give another error for it.
    let (servers, unread) = servers_at(home, &[".invented/folder.json"]);
    assert_eq!((servers.len(), unread.len()), (0, 1), "{unread:?}");
    // One that is read and one that is not: both are told.
    let (servers, unread) = servers_at(home, &[".invented/broken.json", ".invented/mcp.json"]);
    assert_eq!((servers.len(), unread.len()), (1, 1));
}

#[test]
fn a_place_with_any_folder_is_every_folder_there() {
    let home = a_home();
    let home = home.path();
    put(home, ".invented/profiles/one/mcp.json", ONE_SERVER);
    put(
        home,
        ".invented/profiles/two/mcp.json",
        ONE_SERVER.replace("files", "web"),
    );
    put(home, ".invented/profiles/three.json", "{}");
    std::fs::create_dir_all(home.join(".invented/profiles/without")).unwrap();
    let place = ".invented/profiles/*/mcp.json";
    assert_eq!(
        servers_at(home, &[place]),
        (vec!["files".into(), "web".into()], vec![])
    );
    for index in 0..MAX_FOLDERS_PER_PLACE {
        put(
            home,
            &format!(".invented/profiles/p{index}/mcp.json"),
            ONE_SERVER,
        );
    }
    assert_eq!(
        servers_at(home, &[place]),
        (vec![], vec![said(place, UNREAD_TOO_MANY)])
    );
}

fn instructions_at(home: &Path, described: &Configuration) -> (Vec<String>, Vec<(String, String)>) {
    let (components, unread) = Reader::new(AGENT, home).instruction_components(described);
    let listed = components
        .iter()
        .map(|component| {
            assert_eq!(component.component_type, "file");
            assert!(component.content_hash.is_some());
            format!(
                "{} {}",
                component.properties["edamame:kind"], component.properties["edamame:relpath"]
            )
        })
        .collect();
    (listed, reasons(unread))
}

fn rules_at(places: &[&str]) -> Configuration {
    Configuration {
        instruction_files: places
            .iter()
            .map(|place| (place.to_string(), params::AgentInstructionKind::Rule))
            .collect(),
        ..Configuration::default()
    }
}

#[test]
fn the_documents_of_a_root_and_of_a_named_place_are_listed() {
    let home = a_home();
    let home = home.path();
    for document in [
        ".invented/AGENTS.md",
        ".invented/notes.md",
        ".invented/skills/deploy/SKILL.md",
        ".invented/skills/deploy/build.py",
        ".invented/skills/.system/SKILL.md",
        ".invented/commands/go.md",
        ".invented/sessions/one.md",
        ".invented/steering/style.md",
        ".invented/steering/deep/er/tone.mdc",
        ".invented/steering/data.json",
        ".invented/single.md",
    ] {
        put(home, document, "# a document\n");
    }
    let described = Configuration {
        instruction_roots: vec![".invented".to_string()],
        ..rules_at(&[
            ".invented/steering",
            ".invented/single.md",
            ".invented/none",
        ])
    };
    assert_eq!(
        instructions_at(home, &described),
        (
            vec![
                "instruction .invented/AGENTS.md".to_string(),
                "command .invented/commands/go.md".to_string(),
                "rule .invented/single.md".to_string(),
                "skill .invented/skills/deploy/SKILL.md".to_string(),
                "rule .invented/steering/deep/er/tone.mdc".to_string(),
                "rule .invented/steering/style.md".to_string(),
            ],
            vec![]
        )
    );
    // A file that is no document is not one because a place names it.
    let data = ".invented/steering/data.json";
    assert_eq!(
        instructions_at(home, &rules_at(&[data])),
        (vec![], vec![said(data, UNREAD_NOT_ACCEPTED)])
    );
}

/// Said as what it is on every system: Windows refuses to open a folder as it
/// refuses a file the person may not read.
#[test]
fn a_folder_in_the_place_of_a_settings_file_is_said() {
    let home = a_home();
    let place = ".invented/mcp.json";
    std::fs::create_dir_all(home.path().join(place)).unwrap();
    assert_eq!(
        servers_at(home.path(), &[place]),
        (vec![], vec![said(place, UNREAD_NOT_A_FILE)])
    );
}

#[test]
fn documents_past_a_bound_are_said() {
    let home = a_home();
    let home = home.path();
    let huge = put(home, ".invented/rules/huge.md", "");
    std::fs::File::options()
        .write(true)
        .open(huge)
        .unwrap()
        .set_len(INSTRUCTION_MAX_FILE_BYTES + 1)
        .unwrap();
    put(home, ".invented/rules/small.md", "small");
    assert_eq!(
        instructions_at(home, &rules_at(&[".invented/rules"])),
        (
            vec!["rule .invented/rules/small.md".to_string()],
            vec![said(".invented/rules/huge.md", UNREAD_TOO_LARGE)]
        )
    );
    // More documents than are listed, then more entries than are looked at.
    for (folder, count, extension) in [
        ("documents", INSTRUCTION_MAX_FILES + 1, "md"),
        ("entries", MAX_ENTRIES + 1, "txt"),
    ] {
        let place = format!(".invented/{folder}");
        for index in 0..count {
            put(home, &format!("{place}/{index}.{extension}"), "");
        }
        assert_eq!(
            instructions_at(home, &rules_at(&[&place])),
            (vec![], vec![said(&place, UNREAD_TOO_MANY)])
        );
    }
    // What is said of one agent is bounded too.
    let places: Vec<String> = (0..40).map(|n| format!(".invented/{n}.txt")).collect();
    for place in &places {
        put(home, place, "x");
    }
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    let (_, unread) = instructions_at(home, &rules_at(&places));
    assert_eq!(unread.len(), MAX_UNREAD_PLACES);
}

#[cfg(unix)]
mod links {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A link out of the home gives nothing, whatever it stands for: a
    /// settings file, a folder of the way, a document, a folder of documents.
    #[test]
    fn a_link_out_of_the_home_is_not_followed() {
        let outside = a_home();
        let outside = outside.path();
        put(outside, "mcp.json", ONE_SERVER);
        put(outside, "rules/theirs.md", "theirs");
        let home = a_home();
        let home = home.path();
        put(home, ".invented/rules/mine.md", "mine");
        symlink(outside.join("mcp.json"), home.join(".invented/mcp.json")).unwrap();
        symlink(outside, home.join(".invented/away")).unwrap();
        for place in [".invented/mcp.json", ".invented/away/mcp.json"] {
            let expected = (vec![], vec![said(place, UNREAD_NOT_THEIRS)]);
            assert_eq!(servers_at(home, &[place]), expected);
        }
        assert_eq!(
            servers_at(home, &[".invented/away/*/mcp.json"]),
            (vec![], vec![said(".invented/away", UNREAD_NOT_THEIRS)])
        );
        symlink(
            outside.join("rules/theirs.md"),
            home.join(".invented/rules/theirs.md"),
        )
        .unwrap();
        symlink(outside.join("rules"), home.join(".invented/rules/more")).unwrap();
        assert_eq!(
            instructions_at(
                home,
                &rules_at(&[".invented/rules", ".invented/away/rules"])
            ),
            (
                vec!["rule .invented/rules/mine.md".to_string()],
                vec![
                    said(".invented/rules/more", UNREAD_NOT_THEIRS),
                    said(".invented/away/rules", UNREAD_NOT_THEIRS),
                    said(".invented/rules/theirs.md", UNREAD_NOT_THEIRS),
                ]
            )
        );
    }

    /// People keep their settings in a folder of their own and link them.
    /// Another file is not passed for a document that way.
    #[test]
    fn a_link_inside_the_home_is_followed_to_what_it_says_it_is() {
        let home = a_home();
        let home = home.path();
        put(home, "dotfiles/mcp.json", ONE_SERVER);
        put(home, "dotfiles/rules/style.md", "style");
        put(home, "private/key", "a key");
        std::fs::create_dir(home.join(".invented")).unwrap();
        for (target, link) in [
            ("dotfiles/mcp.json", ".invented/mcp.json"),
            ("dotfiles/rules", ".invented/rules"),
            ("private/key", ".invented/key.md"),
            ("nowhere", ".invented/lost.md"),
        ] {
            symlink(home.join(target), home.join(link)).unwrap();
        }
        assert_eq!(
            servers_at(home, &[".invented/mcp.json"]),
            (vec!["files".into()], vec![])
        );
        let places = [".invented/rules", ".invented/key.md", ".invented/lost.md"];
        assert_eq!(
            instructions_at(home, &rules_at(&places)),
            (
                vec!["rule .invented/rules/style.md".to_string()],
                vec![said(".invented/key.md", UNREAD_NOT_ACCEPTED)]
            )
        );
    }

    #[test]
    fn a_pipe_is_not_waited_for_and_a_closed_file_is_said() {
        use crate::regular_file::testing::{answers, put_a_pipe_at};
        use std::os::unix::fs::PermissionsExt;
        let home = a_home();
        let path = home.path().to_path_buf();
        put_a_pipe_at(&path.join(".invented/mcp.json"));
        let read = answers("a pipe", move || servers_at(&path, &[".invented/mcp.json"]));
        let expected = (vec![], vec![said(".invented/mcp.json", UNREAD_NOT_A_FILE)]);
        assert_eq!(read, expected);

        // SAFETY: reads the id of this process.
        if unsafe { libc::geteuid() } != 0 {
            let closed = put(home.path(), ".invented/closed.json", ONE_SERVER);
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                servers_at(home.path(), &[".invented/closed.json"]),
                (
                    vec![],
                    vec![said(".invented/closed.json", UNREAD_NOT_READABLE)]
                )
            );
        }
    }
}

/// On Windows anybody may make a junction, which needs no right a link needs:
/// one out of the home gives nothing, and one inside it is followed.
#[cfg(windows)]
#[test]
fn a_junction_out_of_the_home_is_not_followed() {
    // `mklink` reads a slash in a path as the start of an option.
    let in_its_way = |path: PathBuf| path.to_string_lossy().replace('/', "\\");
    let junction = |at: PathBuf, to: PathBuf| {
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(in_its_way(at))
            .arg(in_its_way(to))
            .output()
            .expect("cmd runs");
        assert!(made.status.success(), "{made:?}");
    };
    let outside = a_home();
    put(outside.path(), "mcp.json", ONE_SERVER);
    put(outside.path(), "rules/theirs.md", "theirs");
    let home = a_home();
    let home = home.path();
    put(home, ".invented/rules/mine.md", "mine");
    put(home, "dotfiles/mcp.json", ONE_SERVER);
    junction(home.join(".invented/away"), outside.path().into());
    junction(home.join(".invented/rules/more"), outside.path().into());
    junction(home.join(".invented/own"), home.join("dotfiles"));
    for (place, servers, unread) in [
        (
            ".invented/away/mcp.json",
            vec![],
            Some(".invented/away/mcp.json"),
        ),
        (".invented/away/*/mcp.json", vec![], Some(".invented/away")),
        (".invented/own/mcp.json", vec!["files".to_string()], None),
    ] {
        let unread = unread.map(|place| said(place, UNREAD_NOT_THEIRS));
        assert_eq!(
            servers_at(home, &[place]),
            (servers, unread.into_iter().collect()),
            "{place}"
        );
    }
    assert_eq!(
        instructions_at(home, &rules_at(&[".invented/rules"])),
        (
            vec!["rule .invented/rules/mine.md".to_string()],
            vec![said(".invented/rules/more", UNREAD_NOT_THEIRS)]
        )
    );
}
