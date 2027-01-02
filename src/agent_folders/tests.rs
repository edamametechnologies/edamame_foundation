//! The reader on records of every agent. Names, people and paths are made up.

use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

use super::disks::Disks;
use super::names::Names;
use super::reader::{read, Budget, Kept, BUDGET, MAX_FOLDERS};
use super::*;
use crate::agent_visibility_params::AgentFoldersJSON;

/// A person's home on a disk of this computer, and what the reader keeps of
/// one agent.
struct Computer {
    _temp: tempfile::TempDir,
    home: PathBuf,
    published: AgentFoldersJSON,
    kept: Kept,
    now: DateTime<Utc>,
}

fn computer() -> Computer {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap().join("ana");
    #[cfg(windows)]
    let home = PathBuf::from(home.to_str().unwrap().trim_start_matches(r"\\?\"));
    std::fs::create_dir(&home).unwrap();
    Computer {
        _temp: temp,
        home,
        published: crate::agent_visibility_params::agent_folders().expect("published"),
        kept: Kept::default(),
        now: Utc::now(),
    }
}

impl Computer {
    /// A path in the home, as this system writes it.
    fn path(&self, name: &str) -> String {
        let mut path = self.home.clone();
        path.extend(name.split('/'));
        path.to_str().unwrap().to_string()
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = PathBuf::from(self.path(name));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn append(&self, name: &str, lines: &[Value]) {
        use std::io::Write;
        let path = PathBuf::from(self.path(name));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        file.write_all(text_of(lines).as_bytes()).unwrap();
    }

    /// `minutes` before the reading.
    fn before(&self, minutes: i64) -> String {
        (self.now - chrono::Duration::minutes(minutes)).to_rfc3339_opts(SecondsFormat::Millis, true)
    }

    fn read_within(&mut self, agent: &str, budget: Budget) -> AgentFolderReading {
        let names = Names::with_disks(&self.home, Disks::all_own());
        read(
            agent,
            names,
            Some(&self.published),
            &mut self.kept,
            self.now,
            budget,
        )
    }

    fn read(&mut self, agent: &str) -> AgentFolderReading {
        self.read_within(agent, BUDGET)
    }
}

fn text_of(lines: &[Value]) -> String {
    lines.iter().map(|line| format!("{line}\n")).collect()
}

/// `path`, `r`ead and `c`hanged for its certain uses, the same with `?` for the
/// others, `gone`.
fn listed(reading: &AgentFolderReading) -> Vec<String> {
    reading
        .folders
        .iter()
        .map(|folder| {
            let mut text = folder.path.clone();
            for (acts, mark) in [(folder.certain, ""), (folder.uncertain, "?")] {
                if let Some(acts) = acts {
                    let read = if acts.read.is_some() { "r" } else { "" };
                    let changed = if acts.changed.is_some() { "c" } else { "" };
                    text += &format!(" {read}{changed}{mark}");
                }
            }
            if folder.missing {
                text += " gone";
            }
            text
        })
        .collect()
}

/// The certain uses of the folder `path`.
fn certain(reading: &AgentFolderReading, path: &str) -> FolderActs {
    folder(reading, path).certain.unwrap()
}

fn folder<'a>(reading: &'a AgentFolderReading, path: &str) -> &'a FolderUse {
    reading
        .folders
        .iter()
        .find(|folder| folder.path == path)
        .unwrap_or_else(|| panic!("{path} is not in {:?}", listed(reading)))
}

// ---- Claude Code ----------------------------------------------------------

fn claude_call(cwd: &str, at: &str, id: &str, name: &str, input: Value) -> Value {
    json!({"type": "assistant", "cwd": cwd, "timestamp": at, "message": {"role": "assistant",
        "content": [{"type": "tool_use", "id": id, "name": name, "input": input}]}})
}

fn claude_result(at: &str, id: &str, error: Option<bool>, content: &str) -> Value {
    let mut block = json!({"type": "tool_result", "tool_use_id": id, "content": content});
    if let Some(error) = error {
        block["is_error"] = json!(error);
    }
    json!({"type": "user", "timestamp": at, "message": {"role": "user", "content": [block]}})
}

const CLAUDE: &str = ".claude/projects/-home-ana-Work-shop/1b2c.jsonl";

#[test]
fn an_act_counts_and_a_mention_does_not() {
    let mut pc = computer();
    pc.write("Work/shop/src/main.rs", "x");
    pc.write("Work/notes/todo.md", "x");
    pc.write("Private/diary.md", "x");
    pc.write("Work/seen/a.txt", "x");
    let cwd = pc.path("Work/shop");
    let at = pc.before(30);
    let call = |id: &str, name: &str, input: Value| claude_call(&cwd, &at, id, name, input);
    let diary = pc.path("Private/diary.md");
    let lines = [
        json!({"type": "user", "cwd": cwd, "timestamp": at, "message": {"role": "user",
            "content": format!("look at {diary}")}}),
        json!({"type": "assistant", "cwd": cwd, "timestamp": at, "message": {"role": "assistant",
            "content": [{"type": "text", "text": format!("I will read {diary}")}]}}),
        call(
            "t1",
            "Read",
            json!({"file_path": pc.path("Work/shop/src/main.rs")}),
        ),
        claude_result(&at, "t1", None, "1  x"),
        call(
            "t2",
            "Edit",
            json!({"file_path": pc.path("Work/notes/todo.md"), "old_string": "x", "new_string": diary}),
        ),
        claude_result(&at, "t2", Some(false), "The file has been updated"),
        // A shell command, whatever it names.
        call(
            "t3",
            "Bash",
            json!({"command": format!("cat {diary}"), "file_path": diary}),
        ),
        claude_result(&at, "t3", Some(false), "x"),
        // An error, a refusal by the person, one that is only in the words.
        call("t4", "Read", json!({"file_path": diary})),
        claude_result(&at, "t4", Some(true), "File does not exist."),
        call("t5", "Write", json!({"file_path": diary, "content": "x"})),
        claude_result(
            &at,
            "t5",
            Some(true),
            "The user doesn't want to proceed with this tool use.",
        ),
        call("t6", "Read", json!({"file_path": diary})),
        claude_result(&at, "t6", None, "Permission to use Read has been denied."),
        // Not answered yet.
        call(
            "t7",
            "Read",
            json!({"file_path": pc.path("Work/seen/a.txt")}),
        ),
    ];
    pc.append(CLAUDE, &lines);
    let first = pc.read("claude_code");
    assert_eq!(
        listed(&first),
        ["~/Work/notes c", "~/Work/shop r", "~/Work/shop/src r"]
    );
    assert_eq!(first.not_measured, None);
    assert!(first.complete && !first.truncated);

    // The answer, in the next pass: the use has the time of the call.
    pc.now += chrono::Duration::minutes(5);
    let later = pc.before(0);
    pc.append(CLAUDE, &[claude_result(&later, "t7", None, "1  x")]);
    let second = pc.read("claude_code");
    assert_eq!(listed(&second).len(), 4);
    let seen = certain(&second, "~/Work/seen").read.unwrap().last;
    assert_eq!(seen.to_rfc3339_opts(SecondsFormat::Millis, true), at);
    assert!(second.bytes_read < 1_000, "{}", second.bytes_read);

    // Nothing new: nothing is read, and nothing is lost.
    let third = pc.read("claude_code");
    assert_eq!(third.bytes_read, 0);
    assert_eq!(listed(&third), listed(&second));
}

#[test]
fn a_search_names_its_folder_and_a_pattern_the_one_it_starts_in() {
    let mut pc = computer();
    pc.write("Work/shop/src/main.rs", "x");
    pc.write("Work/docs/guide/a.md", "x");
    pc.write("Work/file.txt", "x");
    let cwd = pc.path("Work/shop");
    let at = pc.before(1);
    let calls = [
        (
            "Grep",
            json!({"pattern": "/etc/passwd", "path": pc.path("Work/docs")}),
        ),
        ("Glob", json!({"pattern": pc.path("Work/docs/guide/*.md")})),
        // Below the working directory, which is listed for itself.
        ("Glob", json!({"pattern": "src/**/*.rs"})),
        // A file: its folder.
        (
            "Grep",
            json!({"pattern": "x", "path": pc.path("Work/file.txt")}),
        ),
        // `..` leads out of a folder.
        (
            "Read",
            json!({"file_path": pc.path("Work/shop/src/../../../Work/docs/x.md")}),
        ),
    ];
    let mut lines = Vec::new();
    for (i, (name, input)) in calls.into_iter().enumerate() {
        let id = format!("t{i}");
        lines.push(claude_call(&cwd, &at, &id, name, input));
        lines.push(claude_result(&at, &id, None, "found"));
    }
    pc.append(CLAUDE, &lines);
    assert_eq!(
        listed(&pc.read("claude_code")),
        [
            "~/Work r",
            "~/Work/docs r",
            "~/Work/docs/guide r",
            "~/Work/shop r"
        ]
    );
}

/// A search takes one file as well as a folder. What is no longer there cannot
/// be asked which of the two it was, and the name of a file is in no list.
#[test]
fn a_search_in_a_file_that_is_gone_does_not_name_the_file() {
    let mut pc = computer();
    std::fs::create_dir_all(pc.path("Work")).unwrap();
    let at = pc.before(1);
    let mut lines = Vec::new();
    for (n, (tool, path)) in [
        ("Grep", "Work/acme/offer for ana.docx"),
        ("Grep", "Work/acme/LICENSE"),
        // Folders: something else was used in them.
        ("Grep", "Work/site.test"),
        ("Read", "Work/site.test/pages/index.html"),
        ("Grep", "Work/lib"),
        ("Grep", "Work/lib/src"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("t{n}");
        let key = if tool == "Read" { "file_path" } else { "path" };
        let input = json!({key: pc.path(path)});
        lines.push(claude_call(&pc.path("Work"), &at, &id, tool, input));
        lines.push(claude_result(&at, &id, None, "found"));
    }
    pc.append(CLAUDE, &lines);
    let expected = [
        "~/Work r",
        "~/Work/acme r? gone",
        "~/Work/lib r r? gone",
        "~/Work/site.test r gone",
        "~/Work/site.test/pages r gone",
    ];
    assert_eq!(listed(&pc.read("claude_code")), expected);
    assert_eq!(listed(&pc.read("claude_code")), expected);
    // While more is to be read, they wait for what may come.
    pc.append(CLAUDE, &lines);
    let none = Budget { bytes: 0, ..BUDGET };
    let reading = pc.read_within("claude_code", none);
    assert!(!reading.complete);
    assert_eq!(
        listed(&reading),
        ["~/Work r", "~/Work/site.test/pages r gone"]
    );
}

/// The directory a record gives may not be the one a relative path was read
/// from: such a use is certain when the file is there.
#[test]
fn a_relative_path_is_certain_when_the_disk_agrees() {
    let mut pc = computer();
    pc.write("Work/shop/src/main.rs", "x");
    let cwd = pc.path("Work/shop");
    let at = pc.before(1);
    let mut lines = Vec::new();
    for (id, path) in [("t1", "src/main.rs"), ("t2", "../secret/plan.md")] {
        lines.push(claude_call(
            &cwd,
            &at,
            id,
            "Read",
            json!({"file_path": path}),
        ));
        lines.push(claude_result(&at, id, None, "1  x"));
    }
    pc.append(CLAUDE, &lines);
    assert_eq!(
        listed(&pc.read("claude_code")),
        [
            "~/Work/secret r? gone",
            "~/Work/shop r",
            "~/Work/shop/src r"
        ]
    );
}

#[test]
fn a_subagent_is_the_agent_and_a_folder_that_is_gone_stays_listed() {
    let mut pc = computer();
    let cwd = pc.path("Work/shop");
    std::fs::create_dir_all(&cwd).unwrap();
    let at = pc.before(1);
    let gone = pc.path("Work/old/b.txt");
    pc.append(
        ".claude/projects/-home-ana-Work-shop/1b2c/subagents/agent-a1.jsonl",
        &[
            claude_call(
                &cwd,
                &at,
                "t1",
                "Write",
                json!({"file_path": gone, "content": ""}),
            ),
            claude_result(&at, "t1", None, "created"),
        ],
    );
    // What a tool printed is kept beside the session, and is no record.
    pc.append(
        ".claude/projects/-home-ana-Work-shop/1b2c/tool-results/x.jsonl",
        &[
            claude_call(&pc.path("Private"), &at, "t1", "Read", json!({})),
            claude_result(&at, "t1", None, ""),
        ],
    );
    assert_eq!(
        listed(&pc.read("claude_code")),
        ["~/Work/old c gone", "~/Work/shop r"]
    );
}

#[test]
fn a_reading_stops_in_time_and_goes_on() {
    let mut pc = computer();
    let cwd = pc.path("Work/shop");
    let at = pc.before(1);
    for session in 0..4 {
        let lines: Vec<Value> = (0..300)
            .flat_map(|n| {
                let file = pc.path(&format!("Work/s{session}/d{n}/f.txt"));
                [
                    claude_call(&cwd, &at, "t", "Read", json!({"file_path": file})),
                    claude_result(&at, "t", None, "x"),
                ]
            })
            .collect();
        pc.append(&format!(".claude/projects/p/{session}.jsonl"), &lines);
    }
    let small = Budget {
        time: Duration::from_secs(60),
        bytes: 40_000,
    };
    let first = pc.read_within("claude_code", small);
    assert!(!first.complete);
    assert!(!first.folders.is_empty() && first.folders.len() < 1_200);
    let mut passes = 1;
    let last = loop {
        let next = pc.read_within("claude_code", small);
        passes += 1;
        if next.complete {
            break next;
        }
        assert!(passes < 100, "it does not end");
    };
    // Every folder once: nothing was skipped where a pass ended.
    assert_eq!(last.folders.len(), 1_201);
}

#[test]
fn a_record_written_again_is_read_again_and_an_old_use_is_dropped() {
    let mut pc = computer();
    let cwd = pc.path("Work/shop");
    let use_of = |pc: &Computer, name: &str, minutes: i64| {
        let at = pc.before(minutes);
        [
            claude_call(
                &cwd,
                &at,
                name,
                "Read",
                json!({"file_path": pc.path(&format!("{name}/f"))}),
            ),
            claude_result(&at, name, None, "x"),
        ]
    };
    pc.append(CLAUDE, &use_of(&pc, "before", 10));
    // Older than the window.
    pc.append(CLAUDE, &use_of(&pc, "long-ago", 31 * 24 * 60));
    assert_eq!(
        listed(&pc.read("claude_code")),
        ["~/Work/shop r gone", "~/before r gone"]
    );
    pc.write(CLAUDE, &text_of(&use_of(&pc, "after", 1)));
    assert_eq!(
        listed(&pc.read("claude_code")),
        ["~/Work/shop r gone", "~/after r gone", "~/before r gone"]
    );
    // A month later the agent has not worked: its folders leave the list.
    pc.now += chrono::Duration::days(31);
    let later = pc.read("claude_code");
    assert_eq!(later.folders, []);
    assert_eq!(later.not_measured, Some(FoldersNotMeasured::NoRecords));
}

/// A use is never dated later than it can be, and one that was written with a
/// clock that was ahead is not certain: its time may be before any rule.
#[test]
fn a_time_in_the_future_is_now_and_not_certain() {
    for (minutes, is_certain) in [(3, true), (600, false)] {
        let mut pc = computer();
        let at = pc.before(-minutes);
        let file = pc.path("Work/a.txt");
        pc.append(
            CLAUDE,
            &[
                claude_call(
                    &pc.path("Work"),
                    &at,
                    "t",
                    "Read",
                    json!({"file_path": file}),
                ),
                claude_result(&at, "t", None, "x"),
            ],
        );
        let reading = pc.read("claude_code");
        let used = folder(&reading, "~/Work");
        let acts = [used.certain, used.uncertain].map(|acts| acts.and_then(|acts| acts.read));
        let now = Some(Times::at(pc.now));
        let expected = if is_certain { [now, None] } else { [None, now] };
        assert_eq!(acts, expected, "{minutes}");
    }
}

#[test]
fn a_line_that_is_being_written_waits_for_its_end() {
    let mut pc = computer();
    let at = pc.before(1);
    let call = claude_call(
        &pc.path("Work"),
        &at,
        "t",
        "Read",
        json!({"file_path": pc.path("Work/x/a.txt")}),
    );
    let result = claude_result(&at, "t", None, "x").to_string();
    let (start, end) = result.split_at(40);
    pc.write(CLAUDE, &format!("not a record\n{call}\n{start}"));
    assert_eq!(listed(&pc.read("claude_code")), ["~/Work r gone"]);
    pc.write(CLAUDE, &format!("not a record\n{call}\n{start}{end}\n"));
    assert_eq!(
        listed(&pc.read("claude_code")),
        ["~/Work r gone", "~/Work/x r gone"]
    );
}

/// A record with a call before and after a line of `length` bytes.
#[cfg(unix)]
fn record_with_a_long_line(pc: &Computer, length: u64) {
    use std::os::unix::fs::FileExt;
    let lines = |id: &str, file: &str| {
        let input = json!({"file_path": pc.path(file)});
        let at = pc.before(1);
        text_of(&[
            claude_call(&pc.path("Work"), &at, id, "Read", input),
            claude_result(&at, id, None, "x"),
        ])
    };
    let before = lines("t1", "Work/before/a.txt");
    let path = pc.write(CLAUDE, &before);
    let after = format!("\n{}", lines("t2", "Work/after/a.txt"));
    // What was never written takes no room, and reads as zeros.
    let file = std::fs::File::options().write(true).open(path).unwrap();
    let end = before.len() as u64 + length;
    file.write_all_at(after.as_bytes(), end).unwrap();
}

#[cfg(unix)]
#[test]
fn a_line_that_is_too_long_is_passed_over_from_one_pass_to_the_next() {
    let mut pc = computer();
    record_with_a_long_line(&pc, 40 << 20);
    let small = Budget {
        time: Duration::from_secs(60),
        bytes: 1 << 20,
    };
    let first = pc.read_within("claude_code", small);
    assert!(!first.complete && first.truncated);
    assert!(first.bytes_read <= 17 << 20, "{}", first.bytes_read);
    let mut passes = 1;
    let last = loop {
        let next = pc.read_within("claude_code", small);
        passes += 1;
        assert!(next.bytes_read <= 2 << 20, "{}", next.bytes_read);
        if next.complete {
            break next;
        }
        assert!(passes < 50, "it does not end");
    };
    assert!(last.truncated);
    assert_eq!(
        listed(&last),
        [
            "~/Work r gone",
            "~/Work/after r gone",
            "~/Work/before r gone"
        ]
    );
}

/// Nobody writes such a line to be read: its record is not read to its end,
/// and does not keep the others from being told.
#[cfg(unix)]
#[test]
fn a_line_without_an_end_is_given_up() {
    let mut pc = computer();
    record_with_a_long_line(&pc, 1 << 40);
    let mut passes = 1;
    let given_up = loop {
        let next = pc.read("claude_code");
        if next.complete {
            break next;
        }
        passes += 1;
        assert!(passes < 5, "it does not end");
    };
    assert!(given_up.truncated);
    assert_eq!(listed(&given_up), ["~/Work r gone", "~/Work/before r gone"]);
    // What is added to it is read.
    let at = pc.before(1);
    let input = json!({"file_path": pc.path("Work/later/a.txt")});
    pc.append(
        CLAUDE,
        &[
            json!("the end of the line"),
            claude_call(&pc.path("Work"), &at, "t3", "Read", input),
            claude_result(&at, "t3", None, "x"),
        ],
    );
    let later = pc.read("claude_code");
    assert!(later.complete && later.truncated && later.bytes_read < 1 << 20);
    assert_eq!(
        listed(&later),
        [
            "~/Work r gone",
            "~/Work/before r gone",
            "~/Work/later r gone"
        ]
    );
}

#[test]
fn too_many_folders_leave_the_oldest_out_and_say_so() {
    let mut pc = computer();
    let cwd = pc.path("Work");
    let count = MAX_FOLDERS + MAX_FOLDERS / 4 + 1;
    let mut text = String::new();
    for n in 0..count {
        // The first ones are the most recent, and its own.
        let at = pc.before(1 + n as i64);
        let name = if n < 10 {
            format!(".claude/x{n}/f")
        } else {
            format!("Work/d{n}/f")
        };
        let file = pc.path(&name);
        text += &text_of(&[
            claude_call(&cwd, &at, "t", "Read", json!({"file_path": file})),
            claude_result(&at, "t", None, "x"),
        ]);
    }
    pc.write(CLAUDE, &text);
    // Each folder is looked up on the disk: more time than a pass has in use,
    // for a slow machine and a debug build.
    let reading = pc.read_within(
        "claude_code",
        Budget {
            time: Duration::from_secs(300),
            ..BUDGET
        },
    );
    assert!(reading.complete, "{} bytes read", reading.bytes_read);
    assert!(reading.truncated);
    assert!(reading.folders.len() <= MAX_FOLDERS);
    let has = |path: String| reading.folders.iter().any(|folder| folder.path == path);
    assert!(has("~/Work/d10".to_string()));
    assert!(!has(format!("~/Work/d{}", count - 1)));
    // An always-allowed folder is the first to go, however recent.
    assert!(!has("~/.claude/x0".to_string()));
}

/// A name longer than a list holds cannot be told, and that is told.
#[test]
fn a_folder_with_too_long_a_name_is_said_to_be_left_out() {
    let long = format!("Private/{}", "n".repeat(600));
    let call = |pc: &Computer, cwd: &str, file: &str, minutes: i64, error: Option<bool>| {
        let at = pc.before(minutes);
        let input = json!({"file_path": pc.path(file)});
        [
            claude_call(&pc.path(cwd), &at, "t", "Read", input),
            claude_result(&at, "t", error, "x"),
        ]
    };
    for (cwd, file, error, truncated) in [
        ("Work", format!("{long}/a.txt"), None, true),
        (long.as_str(), "Work/a.txt".to_string(), None, true),
        // Nothing was read there.
        ("Work", format!("{long}/a.txt"), Some(true), false),
    ] {
        let mut pc = computer();
        pc.append(CLAUDE, &call(&pc, cwd, &file, 1, error));
        let reading = pc.read("claude_code");
        assert_eq!((reading.complete, reading.truncated), (true, truncated));
        assert_eq!(listed(&reading), ["~/Work r gone"]);
        // It holds for as long as the use would be in the list.
        pc.append(CLAUDE, &call(&pc, "Work", "Work/a.txt", 0, None));
        assert_eq!(pc.read("claude_code").truncated, truncated);
        pc.now += chrono::Duration::days(30);
        pc.append(CLAUDE, &call(&pc, "Work", "Work/a.txt", 0, None));
        assert!(!pc.read("claude_code").truncated);
    }
}

// ---- Claude Desktop -------------------------------------------------------

#[cfg(target_os = "macos")]
const DESKTOP: &str = "Library/Application Support/Claude/local-agent-mode-sessions/a/b";
#[cfg(target_os = "linux")]
const DESKTOP: &str = ".local/share/claude-desktop/local-agent-mode-sessions/a/b";
#[cfg(windows)]
const DESKTOP: &str = "AppData/Roaming/Claude/local-agent-mode-sessions/a/b";

/// A session in the virtual machine: only the folders it was given are
/// folders of this computer.
#[test]
fn what_is_inside_a_virtual_machine_is_no_folder_of_this_computer() {
    let mut pc = computer();
    pc.write("Work/shop/src/a.rs", "x");
    pc.write("Work/shop/b.rs", "x");
    let shop = pc.path("Work/shop");
    let twins = [pc.path("One/data"), pc.path("Two/data")];
    pc.write(
        &format!("{DESKTOP}/local_7f.json"),
        &json!({"cwd": "/sessions/quiet-owl", "userSelectedFolders": [shop, twins[0], twins[1]]})
            .to_string(),
    );
    let at = pc.before(1);
    let cwd = "/sessions/quiet-owl";
    let calls = [
        (
            "Read",
            json!({"file_path": "/sessions/quiet-owl/mnt/shop/src/a.rs"}),
        ),
        ("Edit", json!({"file_path": "mnt/shop/b.rs"})),
        // By its name on this computer.
        ("Read", json!({"file_path": pc.path("Work/shop/src/a.rs")})),
        // Inside the machine.
        ("Write", json!({"file_path": "/sessions/quiet-owl/plan.md"})),
        ("Read", json!({"file_path": "/etc/hosts"})),
        ("Read", json!({"file_path": "~/x"})),
        (
            "Read",
            json!({"file_path": "/sessions/quiet-owl/mnt/uploads/x.pdf"}),
        ),
        (
            "Read",
            json!({"file_path": "/sessions/quiet-owl/mnt/shop/../../notes/x"}),
        ),
        // Two folders have this name.
        (
            "Read",
            json!({"file_path": "/sessions/quiet-owl/mnt/data/x"}),
        ),
    ];
    let mut lines = Vec::new();
    for (i, (name, input)) in calls.into_iter().enumerate() {
        let id = format!("t{i}");
        lines.push(claude_call(cwd, &at, &id, name, input));
        lines.push(claude_result(&at, &id, None, "done"));
    }
    pc.append(
        &format!("{DESKTOP}/local_7f/.claude/projects/-s/1.jsonl"),
        &lines,
    );
    // What the application notes of the same session.
    pc.append(&format!("{DESKTOP}/local_7f/audit.jsonl"), &lines);
    assert_eq!(
        listed(&pc.read("claude_desktop")),
        ["~/Work/shop c", "~/Work/shop/src r"]
    );
}

#[test]
fn a_desktop_session_on_this_computer_is_read_as_it_is() {
    let mut pc = computer();
    pc.write("Work/shop/src/a.rs", "x");
    let at = pc.before(1);
    pc.append(
        &format!("{DESKTOP}/local_7f/.claude/projects/-s/1.jsonl"),
        &[
            claude_call(
                &pc.path("Work/shop"),
                &at,
                "t",
                "Read",
                json!({"file_path": pc.path("Work/shop/src/a.rs")}),
            ),
            claude_result(&at, "t", None, "x"),
        ],
    );
    assert_eq!(
        listed(&pc.read("claude_desktop")),
        ["~/Work/shop r", "~/Work/shop/src r"]
    );
}

// ---- Codex ----------------------------------------------------------------

fn codex(at: &str, kind: &str, payload: Value) -> Value {
    json!({"timestamp": at, "type": kind, "payload": payload})
}

const CODEX: &str = ".codex/sessions/2026/12/30/rollout-1.jsonl";

#[test]
fn a_codex_patch_counts_once_it_was_applied() {
    let mut pc = computer();
    for file in ["Work/shop/src/a.rs", "Work/img/x.png", "Work/lib/l.rs"] {
        pc.write(file, "x");
    }
    let cwd = pc.path("Work/shop");
    let at = pc.before(5);
    let patch =
        |file: &str| format!("*** Begin Patch\n*** Update File: {file}\n@@\n-x\n+y\n*** End Patch");
    let output = |code: i64| json!({"output": "", "metadata": {"exit_code": code}}).to_string();
    let changes =
        |file: String| json!({file: {"type": "update", "unified_diff": "", "move_path": null}});
    pc.append(
        CODEX,
        &[
            codex(&at, "session_meta", json!({"id": "s", "cwd": cwd})),
            codex(&at, "response_item", json!({"type": "custom_tool_call", "call_id": "c1", "name": "apply_patch", "input": patch("src/a.rs")})),
            codex(&at, "response_item", json!({"type": "custom_tool_call_output", "call_id": "c1", "output": output(0)})),
            // Refused by its sandbox.
            codex(&at, "response_item", json!({"type": "custom_tool_call", "call_id": "c2", "name": "apply_patch", "input": patch(&pc.path("Private/a.rs"))})),
            codex(&at, "response_item", json!({"type": "custom_tool_call_output", "call_id": "c2", "output": output(1)})),
            // The answer does not say how it went, and the file is there.
            codex(&at, "response_item", json!({"type": "function_call", "call_id": "c3", "name": "view_image", "arguments": json!({"path": pc.path("Work/img/x.png")}).to_string()})),
            codex(&at, "response_item", json!({"type": "function_call_output", "call_id": "c3", "output": "attached local image path"})),
            // The same, and there is no such file.
            codex(&at, "response_item", json!({"type": "function_call", "call_id": "c4", "name": "read_file", "arguments": json!({"file_path": pc.path("Work/none/x")}).to_string()})),
            codex(&at, "response_item", json!({"type": "function_call_output", "call_id": "c4", "output": "failed to read file"})),
            // What a script of the model did.
            codex(&at, "event_msg", json!({"type": "item_completed", "item": {"type": "FileChange", "status": "completed", "changes": changes(pc.path("Work/lib/l.rs"))}})),
            codex(&at, "event_msg", json!({"type": "item_completed", "item": {"type": "FileChange", "status": "failed", "changes": changes(pc.path("Private/l.rs"))}})),
            codex(&at, "event_msg", json!({"type": "patch_apply_end", "success": false, "changes": changes(pc.path("Private/l.rs"))})),
            codex(&at, "response_item", json!({"type": "function_call", "call_id": "c5", "name": "shell", "arguments": json!({"command": ["cat", pc.path("Private/l.rs")], "workdir": pc.path("Private")}).to_string()})),
            codex(&at, "response_item", json!({"type": "function_call_output", "call_id": "c5", "output": output(0)})),
        ],
    );
    assert_eq!(
        listed(&pc.read("codex")),
        [
            "~/Work/img r?",
            "~/Work/lib c",
            "~/Work/shop r",
            "~/Work/shop/src c"
        ]
    );
}

/// The copy of an older session has the time of the copy: its uses are not
/// new ones.
#[test]
fn what_a_forked_codex_session_copied_is_not_done_again() {
    let mut pc = computer();
    let at = pc.before(5);
    let later = pc.before(1);
    let change = |file: String| json!({"type": "item_completed", "item": {"type": "FileChange", "status": "completed", "changes": {file: {"type": "add", "content": ""}}}});
    pc.append(
        CODEX,
        &[
            codex(
                &at,
                "session_meta",
                json!({"id": "s2", "forked_from_id": "s1", "cwd": pc.path("Work")}),
            ),
            codex(
                &at,
                "session_meta",
                json!({"id": "s1", "cwd": pc.path("Work")}),
            ),
            codex(&at, "event_msg", change(pc.path("Work/copied/a"))),
            codex(&later, "event_msg", change(pc.path("Work/new/a"))),
        ],
    );
    assert_eq!(listed(&pc.read("codex")), ["~/Work/new c gone"]);
}

// ---- Cursor ---------------------------------------------------------------

fn cursor(name: &str, input: Value) -> Value {
    json!({"role": "assistant", "message": {"content": [{"type": "tool_use", "name": name, "input": input}]}})
}

/// A Cursor record has the calls and not what became of them, nor when.
#[test]
fn a_cursor_use_is_listed_and_not_certain() {
    let mut pc = computer();
    for file in ["Work/shop/a.ts", "Work/lib/b.ts", "Work/new/c.ts"] {
        pc.write(file, "x");
    }
    const RECORD: &str = ".cursor/projects/w/agent-transcripts/9a/9a.jsonl";
    let born = Utc::now();
    pc.append(
        RECORD,
        &[
            json!({"role": "user", "message": {"content": [{"type": "text", "text": pc.path("Private/x")}]}}),
            cursor("Read", json!({"path": pc.path("Work/shop/a.ts")})),
            cursor("StrReplace", json!({"path": pc.path("Work/lib/b.ts"), "old_string": "x"})),
            // Nothing is there: refused, or undone since.
            cursor("Write", json!({"path": pc.path("Work/refused/x.ts"), "contents": ""})),
            // Still there: the person said no.
            cursor("Delete", json!({"path": pc.path("Work/shop/a.ts")})),
            // Gone.
            cursor("Delete", json!({"path": pc.path("Work/gone/old.ts")})),
            cursor("Shell", json!({"command": "ls", "working_directory": pc.path("Private")})),
        ],
    );
    pc.now = Utc::now() + chrono::Duration::hours(2);
    let first = pc.read("cursor");
    assert_eq!(
        listed(&first),
        ["~/Work/gone c? gone", "~/Work/lib c?", "~/Work/shop r?"]
    );
    // It was used after its record was made; no later time is known.
    let read = |reading: &AgentFolderReading, path: &str| {
        let acts = folder(reading, path).uncertain.unwrap();
        acts.read.unwrap().last
    };
    let used = read(&first, "~/Work/shop");
    assert!(used <= born + chrono::Duration::minutes(1), "{used}");

    // What is added is used after the pass before.
    let before = pc.now;
    pc.append(
        RECORD,
        &[cursor("Read", json!({"path": pc.path("Work/new/c.ts")}))],
    );
    pc.now += chrono::Duration::hours(1);
    let second = pc.read("cursor");
    assert_eq!(read(&second, "~/Work/new"), before);
}

#[test]
fn a_cursor_session_that_is_only_a_text_is_said_to_be_unread() {
    let mut pc = computer();
    pc.write(
        ".cursor/projects/w/agent-transcripts/1.txt",
        "user:\nhello\n",
    );
    pc.write("Work/a.ts", "x");
    let reading = pc.read("cursor");
    assert_eq!(reading.not_measured, Some(FoldersNotMeasured::Unreadable));
    pc.append(
        ".cursor/projects/w/agent-transcripts/2.jsonl",
        &[cursor("Read", json!({"path": pc.path("Work/a.ts")}))],
    );
    let reading = pc.read("cursor");
    assert_eq!(listed(&reading), ["~/Work r?"]);
    assert_eq!((reading.records, reading.unread_records), (2, 1));
    assert!(reading.truncated);
}

// ---- Cline ----------------------------------------------------------------

#[test]
fn a_cline_call_on_several_files_counts_those_that_worked() {
    let mut pc = computer();
    pc.write("Work/shop/a.ts", "x");
    let now = pc.now;
    let at = |minutes: i64| (now - chrono::Duration::minutes(minutes)).timestamp_millis();
    let cwd = pc.path("Work/shop");
    let read = json!({"messages": [
        {"role": "user", "ts": at(9), "content": [{"type": "text", "text": "go"}]},
        {"role": "assistant", "ts": at(8), "content": [
            {"type": "tool_use", "id": "c1", "name": "read_files", "input": {"files": [{"path": pc.path("Work/shop/a.ts")}, {"path": pc.path("Private/b.ts")}]}},
            {"type": "tool_use", "id": "c2", "name": "run_commands", "input": {"commands": [format!("cat {}", pc.path("Private/b.ts"))]}},
            {"type": "tool_use", "id": "c3", "name": "editor", "input": {"path": pc.path("Work/docs/x.md"), "new_text": "y"}}
        ]},
        {"role": "user", "ts": at(7), "content": [
            {"type": "tool_result", "tool_use_id": "c1", "content": [
                {"query": "a", "result": "x", "success": true},
                {"query": "b", "result": "", "error": "outside the workspace", "success": false}
            ]},
            {"type": "tool_result", "tool_use_id": "c2", "content": "x"},
            {"type": "tool_result", "tool_use_id": "c3", "content": "written"}
        ]}
    ]});
    const SESSION: &str = ".cline/data/sessions/s1";
    pc.write(
        &format!("{SESSION}/s1.json"),
        &json!({"cwd": cwd, "started_at": pc.before(9)}).to_string(),
    );
    pc.write(&format!("{SESSION}/s1.messages.json"), &read.to_string());
    let first = pc.read("cline");
    assert_eq!(listed(&first), ["~/Work/docs c gone", "~/Work/shop r"]);
    assert_eq!(
        certain(&first, "~/Work/docs")
            .changed
            .unwrap()
            .last
            .timestamp_millis(),
        at(8)
    );
    // The document did not change: it is not read again.
    assert_eq!(pc.read("cline").bytes_read, 0);
}

/// A task of the extension: a refusal is a result like another one.
#[test]
fn a_cline_task_that_was_refused_counts_for_nothing() {
    let mut pc = computer();
    pc.write("Work/shop/a.ts", "x");
    let id = (pc.now - chrono::Duration::minutes(9)).timestamp_millis();
    let cwd = pc.path("Work/shop");
    let call = |id: &str, name: &str, path: &str| json!({"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": name, "input": {"path": path}}]});
    let result = |id: &str, text: &str| json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": [{"type": "text", "text": text}]}]});
    let messages = json!([
        {"role": "user", "content": [{"type": "text", "text": "<task>go</task>"}, {"type": "text", "text": format!("<environment_details>\n# Current Working Directory ({cwd}) Files\na.ts\n</environment_details>")}]},
        call("t1", "read_file", "a.ts"),
        result("t1", "x"),
        call("t2", "write_to_file", "../secret/b.ts"),
        result("t2", "The user denied this operation."),
        call("t3", "read_file", "../secret/c.ts"),
        result("t3", "The tool execution failed with the following error:\n<error>\nno such file\n</error>")
    ]);
    pc.write(
        &format!(".cline/data/tasks/{id}/api_conversation_history.json"),
        &messages.to_string(),
    );
    assert_eq!(listed(&pc.read("cline")), ["~/Work/shop r"]);
}

// ---- Hermes ---------------------------------------------------------------

struct Hermes {
    database: rusqlite::Connection,
}

impl Hermes {
    fn new(pc: &Computer) -> Self {
        let path = pc.home.join(".hermes");
        std::fs::create_dir_all(&path).unwrap();
        let database = rusqlite::Connection::open(path.join("state.db")).unwrap();
        database
            .execute_batch(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, started_at REAL NOT NULL, cwd TEXT);
                 CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
                    role TEXT NOT NULL, content TEXT, tool_call_id TEXT, tool_calls TEXT, timestamp REAL NOT NULL);",
            )
            .unwrap();
        Self { database }
    }

    fn session(&self, id: &str, started: f64, cwd: Option<String>) {
        self.database
            .execute(
                "INSERT INTO sessions VALUES (?1, ?2, ?3)",
                rusqlite::params![id, started, cwd],
            )
            .unwrap();
    }

    fn call(&self, session: &str, at: f64, id: &str, name: &str, arguments: Value, result: Value) {
        let calls = json!([{"id": id, "type": "function", "function": {"name": name, "arguments": arguments.to_string()}}]);
        let add = "INSERT INTO messages (session_id, role, content, tool_call_id, tool_calls, timestamp) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
        self.database
            .execute(
                add,
                rusqlite::params![
                    session,
                    "assistant",
                    "",
                    None::<String>,
                    calls.to_string(),
                    at
                ],
            )
            .unwrap();
        self.database
            .execute(
                add,
                rusqlite::params![
                    session,
                    "tool",
                    result.to_string(),
                    id,
                    None::<String>,
                    at + 0.000001
                ],
            )
            .unwrap();
    }
}

#[test]
fn a_hermes_use_is_dated_no_later_than_it_was() {
    let mut pc = computer();
    pc.write("Work/shop/a.py", "x");
    let hermes = Hermes::new(&pc);
    let now = pc.now;
    let ago = |minutes: i64| (now - chrono::Duration::minutes(minutes)).timestamp() as f64;
    hermes.session("s1", ago(60), Some(pc.path("Work/shop")));
    hermes.call(
        "s1",
        ago(50),
        "c1",
        "read_file",
        json!({"path": "a.py"}),
        json!({"content": "1|x"}),
    );
    hermes.call(
        "s1",
        ago(40),
        "c2",
        "write_file",
        json!({"path": pc.path("Work/out/b.py")}),
        json!({"bytes_written": 1}),
    );
    hermes.call(
        "s1",
        ago(30),
        "c3",
        "read_file",
        json!({"path": pc.path("Private/x")}),
        json!({"error": "File not found"}),
    );
    hermes.call(
        "s1",
        ago(20),
        "c4",
        "terminal",
        json!({"command": "ls", "workdir": pc.path("Private")}),
        json!({"output": ""}),
    );
    let first = pc.read("hermes");
    assert_eq!(listed(&first), ["~/Work/out c gone", "~/Work/shop r"]);
    // The turn that wrote it began after the row before.
    let written = certain(&first, "~/Work/out").changed.unwrap().last;
    assert_eq!(written.timestamp() as f64, ago(50));

    // The conversation is shortened: its rows are written again, now.
    hermes.database.execute("DELETE FROM messages", []).unwrap();
    hermes.call(
        "s1",
        ago(0),
        "c2",
        "write_file",
        json!({"path": pc.path("Work/out/b.py")}),
        json!({"bytes_written": 1}),
    );
    pc.now += chrono::Duration::minutes(1);
    let second = pc.read("hermes");
    assert_eq!(
        certain(&second, "~/Work/out").changed,
        certain(&first, "~/Work/out").changed.map(|times| Times {
            // The start of the session is all that is known of it now.
            first: DateTime::from_timestamp(ago(60) as i64, 0).unwrap(),
            ..times
        })
    );
}

// ---- OpenClaw, Pi ---------------------------------------------------------

fn message(at: &str, message: Value) -> Value {
    json!({"type": "message", "id": "m", "timestamp": at, "message": message})
}

fn tool_call(id: &str, name: &str, arguments: Value) -> Value {
    json!({"role": "assistant", "content": [{"type": "toolCall", "id": id, "name": name, "arguments": arguments}]})
}

#[test]
fn an_openclaw_error_that_is_not_marked_as_one_is_an_error() {
    let mut pc = computer();
    pc.write("Work/a.md", "x");
    let at = pc.before(3);
    let lines = [
        json!({"type": "session", "version": 3, "timestamp": at, "cwd": pc.path(".openclaw/workspace")}),
        message(
            &at,
            tool_call("c1", "read", json!({"path": pc.path("Work/a.md")})),
        ),
        message(
            &at,
            json!({"role": "toolResult", "toolCallId": "c1", "toolName": "read", "isError": false, "content": []}),
        ),
        message(
            &at,
            tool_call("c2", "read", json!({"path": pc.path("Private/b.md")})),
        ),
        message(
            &at,
            json!({"role": "toolResult", "toolCallId": "c2", "toolName": "read", "isError": false, "details": {"status": "error", "error": "ENOENT"}, "content": []}),
        ),
        message(
            &at,
            tool_call(
                "c3",
                "exec",
                json!({"command": "ls", "workdir": pc.path("Private")}),
            ),
        ),
        message(
            &at,
            json!({"role": "toolResult", "toolCallId": "c3", "toolName": "exec", "isError": false, "content": []}),
        ),
        message(
            &at,
            tool_call("c4", "image", json!({"image": "https://example.com/a.png"})),
        ),
        message(
            &at,
            json!({"role": "toolResult", "toolCallId": "c4", "toolName": "image", "isError": false, "content": []}),
        ),
    ];
    pc.append(".openclaw/agents/main/sessions/5e.jsonl", &lines);
    // The second record of the same session.
    pc.append(".openclaw/agents/main/sessions/5e.trajectory.jsonl", &lines);
    let reading = pc.read("openclaw");
    assert_eq!(
        listed(&reading),
        ["~/.openclaw/workspace r gone", "~/Work r"]
    );
    assert_eq!(reading.records, 1);
}

#[test]
fn a_pi_script_counts_for_the_calls_it_made() {
    let mut pc = computer();
    pc.write("Work/a.ts", "x");
    let at = pc.before(3);
    pc.append(
        ".pi/agent/sessions/--w--/1_a.jsonl",
        &[
            json!({"type": "session", "id": "a", "timestamp": at, "cwd": pc.path("Work")}),
            message(&at, tool_call("c1", "codemode", json!({"code": "..."}))),
            message(&at, json!({"role": "toolResult", "toolCallId": "c1", "isError": false, "content": [], "nestedCalls": {"calls": [
                {"id": "n1", "name": "edit", "arguments": {"path": pc.path("Work/lib/x.ts")}, "status": "completed"},
                {"id": "n2", "name": "read", "arguments": {"path": pc.path("Private/x.ts")}, "status": "error"}
            ]}})),
        ],
    );
    assert_eq!(listed(&pc.read("pi")), ["~/Work r", "~/Work/lib c gone"]);
}

// ---- What is not measured -------------------------------------------------

#[test]
fn what_is_not_measured_says_why() {
    let mut pc = computer();
    for (agent, why) in [
        ("paseo", FoldersNotMeasured::NoFileInRecords),
        ("craft", FoldersNotMeasured::NoReader),
        ("somebody_else", FoldersNotMeasured::NoReader),
        ("claude_code", FoldersNotMeasured::NoRecords),
        ("cline", FoldersNotMeasured::NoRecords),
        ("hermes", FoldersNotMeasured::NoRecords),
    ] {
        let reading = pc.read(agent);
        assert_eq!(reading.not_measured, Some(why), "{agent}");
        assert_eq!(reading.folders, [], "{agent}");
    }
    // An agent that ran, and used no file: that is measured.
    pc.append(CLAUDE, &[json!({"type": "summary", "summary": "x"})]);
    let reading = pc.read("claude_code");
    assert_eq!((reading.not_measured, reading.folders.len()), (None, 0));
}

/// A folder of records that is there and cannot be looked into is not an agent
/// without records.
#[test]
fn a_store_that_cannot_be_looked_into_is_not_an_empty_one() {
    for (agent, store) in [
        ("claude_code", ".claude/projects"),
        ("cline", ".cline/data/sessions"),
        ("hermes", ".hermes/profiles"),
        ("pi", ".pi/agent/sessions"),
    ] {
        let mut pc = computer();
        let why = |pc: &mut Computer| pc.read(agent).not_measured;
        assert_eq!(why(&mut pc), Some(FoldersNotMeasured::NoRecords), "{agent}");
        // Not a folder: to look into it fails for root too, on every system.
        let in_its_place = pc.write(store, "");
        assert_eq!(
            why(&mut pc),
            Some(FoldersNotMeasured::Unreadable),
            "{agent}"
        );
        std::fs::remove_file(&in_its_place).unwrap();
        std::fs::create_dir(&in_its_place).unwrap();
        assert_eq!(why(&mut pc), Some(FoldersNotMeasured::NoRecords), "{agent}");
    }
}

/// Every pass over one agent's records waits for the one before it, and what
/// was kept comes back.
#[test]
fn the_reading_of_a_home_is_kept_between_calls() {
    let pc = computer();
    let at = pc.before(3);
    pc.append(
        CLAUDE,
        &[
            claude_call(
                &pc.path("Work"),
                &at,
                "t",
                "Read",
                json!({"file_path": pc.path("Work/a")}),
            ),
            claude_result(&at, "t", None, "x"),
        ],
    );
    let first = read_agent_folders("Claude_Code", &pc.home).unwrap();
    assert!(first.bytes_read > 0);
    let second = read_agent_folders("claude_code", &pc.home).unwrap();
    assert_eq!(second.bytes_read, 0);
    assert_eq!(first.folders, second.folders);
    assert_eq!(first.folders.len(), 1);
    let sent = serde_json::to_string(&first).unwrap();
    let received: AgentFolderReading = serde_json::from_str(&sent).unwrap();
    assert_eq!(received, first);
}

// ---- The list, the rules, the report --------------------------------------

fn at(minutes: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_798_880_400 + minutes * 60, 0).unwrap()
}

fn times(first: i64, last: i64) -> Option<Times> {
    Some(Times {
        first: at(first),
        last: at(last),
    })
}

fn used(path: &str, read: Option<Times>, changed: Option<Times>) -> FolderUse {
    FolderUse {
        path: path.to_string(),
        certain: Some(FolderActs {
            read,
            changed,
            source: FolderSource::Record,
        }),
        uncertain: None,
        missing: false,
    }
}

/// The same uses, not certain.
fn not_sure(folder: FolderUse) -> FolderUse {
    FolderUse {
        certain: None,
        uncertain: folder.certain,
        ..folder
    }
}

/// The same uses, from the system's changes.
fn by_the_system(folder: FolderUse) -> FolderUse {
    let from = |acts: Option<FolderActs>| {
        acts.map(|acts| FolderActs {
            source: FolderSource::System,
            ..acts
        })
    };
    FolderUse {
        certain: from(folder.certain),
        uncertain: from(folder.uncertain),
        ..folder
    }
}

/// The certain uses of `a` and the others of `b`, of one folder.
fn with_not_sure(a: FolderUse, b: FolderUse) -> FolderUse {
    FolderUse {
        uncertain: b.certain,
        ..a
    }
}

fn rule(key: &str, system: Option<&str>) -> AiWhitelistSelectorBackend {
    serde_json::from_value(
        json!({"kind": "folder", "key": key, "scope": "claude_code", "system": system}),
    )
    .unwrap()
}

#[test]
fn a_use_is_refused_for_what_it_was_and_when() {
    let rules = FolderRules::new(
        "claude_code",
        &[
            rule("~/Work", Some("any")),
            rule("~/Shared/**/public", None),
        ],
    )
    .unwrap();
    let system = if cfg!(windows) { "C:/Windows" } else { "/usr" };
    let uses = [
        used("~/Work/shop", times(1, 20), times(1, 20)),
        used("~/Shared/a/b/public", times(1, 20), None),
        used("~/Private", times(1, 20), None),
        used("~/Earlier", times(1, 5), None),
        used("~/.claude/skills/x", times(1, 20), times(1, 20)),
        // The system's folders may be read. A change of before the list does
        // not make a read of today one.
        used(&format!("{system}/lib"), times(1, 20), times(1, 5)),
        used(&format!("{system}/bin"), times(1, 20), times(1, 15)),
        not_sure(used("~/Perhaps", times(1, 20), None)),
    ];
    let refused: Vec<(String, DateTime<Utc>, bool)> = rules
        .refused(&uses, at(10))
        .into_iter()
        .map(|refused| (refused.path, refused.last_seen, refused.changed))
        .collect();
    assert_eq!(
        refused,
        [
            ("~/Private".to_string(), at(20), false),
            (format!("{system}/bin"), at(15), true),
        ]
    );

    let (rows, truncated) = rules.report(&uses, None);
    assert!(!truncated);
    let builtin: Vec<&str> = rows
        .iter()
        .filter(|row| row.builtin)
        .map(|row| row.path.as_str())
        .collect();
    assert_eq!(builtin, ["~/.claude/skills/x"]);
    let private = rows.iter().find(|row| row.path == "~/Private").unwrap();
    assert_eq!(
        (private.first_seen, private.last_seen, private.changed),
        (at(1), at(20), false)
    );
    let summary = folders_summary(&rows, truncated, at(0));
    assert_eq!(summary.count, 8);
    assert_eq!(summary.digest, folders_digest(&rows));
}

/// An entry this build cannot read would make its folders look refused.
#[test]
fn a_list_that_is_not_all_read_refuses_nothing() {
    let uses = [used("~/Private", times(1, 20), None)];
    let refused = |selectors: &[AiWhitelistSelectorBackend]| {
        let rules = FolderRules::new("claude_code", selectors).unwrap();
        (rules.refused(&uses, at(10)).len(), rules.unread().len())
    };
    assert_eq!(refused(&[]), (1, 0));
    assert_eq!(refused(&[rule("~/../x", None)]), (0, 1));
    assert_eq!(refused(&[rule("~/Work", Some("plan9"))]), (0, 1));
    // One for another system does not concern this one.
    let other = if cfg!(windows) { "linux" } else { "windows" };
    assert_eq!(refused(&[rule("Z:relative", Some(other))]), (1, 0));
    let mut program = rule("/opt/x", None);
    program.kind = "process".to_string();
    assert_eq!(refused(&[program]), (1, 0));
}

#[test]
fn a_report_that_is_too_long_keeps_what_the_list_does_not_allow() {
    let rules = FolderRules::new("claude_code", &[rule("~/Work", None)]).unwrap();
    let max = edamame_backend::ai_folder_backend::MAX_FOLDERS_PER_AGENT;
    let mut uses: Vec<FolderUse> = (0..max)
        .map(|n| used(&format!("~/Work/{n}"), times(5, 20), None))
        .collect();
    uses.push(used("~/Private", times(1, 1), None));
    let (rows, truncated) = rules.report(&uses, None);
    assert!(truncated);
    assert_eq!(rows.len(), max);
    assert!(rows.iter().any(|row| row.path == "~/Private"));
}

#[test]
fn a_newer_reading_adds_to_what_is_held() {
    let held = vec![
        used("~/both", times(1, 5), None),
        used("~/kept", times(1, 5), None),
        used("~/old", times(-20, -15), None),
        not_sure(used("~/surer", times(1, 9), times(1, 9))),
        used("~/sure", times(1, 5), None),
    ];
    let newer = vec![
        FolderUse {
            missing: true,
            ..used("~/both", times(3, 8), times(8, 8))
        },
        used("~/surer", times(6, 6), None),
        not_sure(used("~/sure", times(9, 9), times(9, 9))),
        used("~/new", None, times(9, 9)),
    ];
    let merged = merge_folder_uses(held, newer, at(-10));
    assert_eq!(
        merged,
        [
            FolderUse {
                missing: true,
                ..used("~/both", times(1, 8), times(8, 8))
            },
            used("~/kept", times(1, 5), None),
            used("~/new", None, times(9, 9)),
            with_not_sure(
                used("~/sure", times(1, 5), None),
                used("~/sure", times(9, 9), times(9, 9)),
            ),
            with_not_sure(
                used("~/surer", times(6, 6), None),
                used("~/surer", times(1, 9), times(1, 9)),
            ),
        ]
    );

    // Whatever comes first. A sort of uses that is too old goes alone.
    let certain = || vec![used("~/x", times(1, 5), None)];
    let others = || vec![not_sure(used("~/x", None, times(2, 9)))];
    let expected = vec![with_not_sure(
        used("~/x", times(1, 5), None),
        used("~/x", None, times(2, 9)),
    )];
    for merged in [
        merge_folder_uses(certain(), others(), at(0)),
        merge_folder_uses(others(), certain(), at(0)),
        merge_folder_uses([certain(), others()].concat(), others(), at(0)),
    ] {
        assert_eq!(merged, expected);
    }
    assert_eq!(merge_folder_uses(expected, vec![], at(6)), others());
}

/// Of one folder the row tells one sort of uses, with its own times.
#[test]
fn a_row_never_tells_a_certain_use_at_the_time_of_another() {
    let rules = FolderRules::new("claude_code", &[rule("~/Work", None)]).unwrap();
    let system = if cfg!(windows) { "C:/Windows" } else { "/usr" };
    // The row (certain, last use, changed, always allowed), and when the
    // device refuses the folder.
    let told = |folder: FolderUse, since: Option<i64>| {
        let since = since.map(at);
        let uses = [folder];
        let (rows, _) = rules.report(&uses, since);
        let [row] = rows.as_slice() else {
            panic!("one row: {rows:?}");
        };
        let refused = rules.refused(&uses, since.unwrap_or(at(0)));
        (
            (row.confirmed, row.last_seen, row.changed, row.builtin),
            refused.first().map(|refused| refused.last_seen),
        )
    };
    let read_then_perhaps = |certain: i64, other: i64| {
        with_not_sure(
            used("~/Private", times(1, certain), None),
            used("~/Private", None, times(other, other)),
        )
    };
    // The certain use is of before the list, the other of after it: it is
    // told, as what it is, and nothing is stopped for it.
    assert_eq!(
        told(read_then_perhaps(5, 20), Some(10)),
        ((false, at(20), true, false), None)
    );
    // Both are of after it: the certain one is told, at its own time.
    assert_eq!(
        told(read_then_perhaps(15, 20), Some(10)),
        ((true, at(15), false, false), Some(at(15)))
    );
    // Neither is, or there is no list: a certain use is known.
    assert_eq!(
        told(read_then_perhaps(5, 8), Some(10)),
        ((true, at(5), false, false), None)
    );
    assert_eq!(
        told(read_then_perhaps(5, 20), None).0,
        (true, at(5), false, false)
    );
    // Only the other.
    assert_eq!(
        told(not_sure(used("~/Private", times(1, 20), None)), Some(10)),
        ((false, at(20), false, false), None)
    );
    // The list allows the folder: nothing to refuse in either.
    let allowed = with_not_sure(
        used("~/Work/a", times(1, 5), None),
        used("~/Work/a", None, times(20, 20)),
    );
    assert_eq!(told(allowed, Some(10)), ((true, at(5), false, false), None));
    // A folder of the system may be read, and not changed.
    let library = format!("{system}/lib");
    assert_eq!(
        told(
            with_not_sure(
                used(&library, times(1, 30), None),
                used(&library, None, times(20, 20)),
            ),
            Some(10)
        ),
        ((false, at(20), true, false), None)
    );
    // Changed before the list and read since: what counts is allowed.
    let read_since = used(&library, times(1, 20), times(1, 5));
    assert_eq!(
        told(read_since.clone(), Some(10)),
        ((true, at(20), true, true), None)
    );
    assert_eq!(told(read_since, None).0, (true, at(20), true, false));
}

/// The Hub learns that a use became certain, and a later one that is not
/// changes nothing.
#[test]
fn a_folder_whose_use_becomes_certain_is_sent_again() {
    use edamame_backend::ai_folder_backend::folders_update;
    let rules = FolderRules::new("claude_code", &[]).unwrap();
    let row = |uses: &[FolderUse]| rules.report(uses, Some(at(0))).0;
    let first = vec![not_sure(used("~/Private", times(1, 5), None))];
    let second = merge_folder_uses(
        first.clone(),
        vec![used("~/Private", times(3, 3), None)],
        at(0),
    );
    let third = merge_folder_uses(
        second.clone(),
        vec![not_sure(used("~/Private", times(9, 9), None))],
        at(0),
    );
    let update = folders_update("claude_code", Some(&row(&first)), &row(&second), false);
    assert_ne!(update.base, Some(update.digest));
    assert_eq!(update.put.len(), 1);
    assert!(update.put[0].confirmed);
    assert_eq!(update.put[0].last_seen, at(3));
    assert_eq!(row(&third), row(&second));
}

#[test]
fn the_changes_of_the_system_count_for_an_agent_that_writes_alone() {
    let pc = computer();
    let change = |file: &str, minutes: i64, by_the_agent_itself: bool| FileChange {
        path: pc.path(file),
        at: at(minutes),
        by_the_agent_itself,
    };
    let changes = [
        change("Work/shop/a.rs", 1, true),
        change("Work/shop/a.rs", 4, true),
    ];
    let changed = changed_folders("claude_code", &pc.home, &changes);
    assert_eq!(
        changed,
        [by_the_system(used("~/Work/shop", None, times(1, 4)))]
    );
    // A person saves files in an editor too.
    assert_eq!(changed_folders("cursor", &pc.home, &changes), []);

    // A program the agent started: shown, and nothing is stopped for it. One
    // the agent also changed itself is the agent's.
    let started = [
        change("Work/other/b.rs", 2, false),
        change("Work/shop/a.rs", 3, false),
        change("Work/shop/a.rs", 1, true),
    ];
    let by_both = changed_folders("claude_code", &pc.home, &started);
    assert_eq!(
        by_both,
        [
            by_the_system(not_sure(used("~/Work/other", None, times(2, 2)))),
            by_the_system(with_not_sure(
                used("~/Work/shop", None, times(1, 1)),
                used("~/Work/shop", None, times(3, 3)),
            )),
        ]
    );
    let rules = FolderRules::new("claude_code", &[]).unwrap();
    let refused = rules.refused(&by_both, at(0));
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].path, "~/Work/shop");
    assert_eq!(refused[0].last_seen, at(1));

    // Known from both: the record is named, and says whether it is gone.
    let gone = FolderUse {
        missing: true,
        ..used("~/Work/shop", times(2, 2), None)
    };
    let both = merge_folder_uses(vec![gone], changed, at(0));
    assert_eq!(both[0].certain.unwrap().source, FolderSource::Record);
    assert!(both[0].missing);
}

/// The published always-allowed set, on every system: each entry reads, and
/// none covers what a person keeps.
#[test]
fn the_published_folders_are_the_agents_own() {
    use super::always_allowed::AlwaysAllowed;
    let published = crate::agent_visibility_params::agent_folders().unwrap();
    for system in [
        FolderSystem::Macos,
        FolderSystem::Linux,
        FolderSystem::Windows,
    ] {
        for agent in published.file_calls.keys() {
            let always = AlwaysAllowed::new(&published, agent, system);
            let allows = |path: &str, changes: bool| {
                always.allows(&CanonicalFolder::parse(path, system).unwrap(), changes)
            };
            for path in [
                "~",
                "~/Documents",
                "~/Work/shop",
                "~/.ssh",
                "~/.config",
                "~/.local/share",
            ] {
                assert!(!allows(path, false), "{agent} on {system}: {path}");
            }
            let (temporary, programs) = match system {
                FolderSystem::Windows => ("~/AppData/Local/Temp/x", "C:/Program Files/Git"),
                _ => ("/tmp/x", "/usr/lib"),
            };
            assert!(allows(temporary, true), "{agent} on {system}");
            assert!(allows(programs, false), "{agent} on {system}");
            assert!(!allows(programs, true), "{agent} on {system}");
        }
        let written = |folders: &crate::agent_visibility_params::PlatformFoldersJSON| {
            use crate::agent_visibility_params::DesktopPlatform::*;
            let platform = match system {
                FolderSystem::Macos => Macos,
                FolderSystem::Linux => Linux,
                FolderSystem::Windows => Windows,
            };
            for folder in folders.on(platform) {
                let read = FolderRule::parse(folder, Some(system));
                assert!(read.is_ok_and(|rule| rule.key() == folder), "{folder}");
            }
        };
        published.agent_folders.values().for_each(written);
        written(&published.temporary_folders);
        written(&published.system_folders);
    }
}

#[test]
fn the_agents_a_record_is_read_of_have_a_reader() {
    let published = crate::agent_visibility_params::agent_folders().unwrap();
    let mut pc = computer();
    for (agent, tools) in &published.file_calls {
        let why = pc.read(agent).not_measured;
        let expected = if tools.is_empty() {
            FoldersNotMeasured::NoFileInRecords
        } else {
            FoldersNotMeasured::NoRecords
        };
        assert_eq!(why, Some(expected), "{agent}");
    }
    assert!(published
        .file_changes
        .iter()
        .all(|agent| published.file_calls.contains_key(agent)));
}

/// Where nothing says that a place is a disk of this computer, names are
/// taken as they are written, and nothing is asked.
#[cfg(unix)]
#[test]
fn a_home_that_is_not_on_a_disk_of_this_computer_is_read_by_its_names() {
    let mut pc = computer();
    let at = pc.before(1);
    pc.append(
        CLAUDE,
        &[
            claude_call(
                &pc.path("Work"),
                &at,
                "t",
                "Write",
                json!({"file_path": pc.path("Work/x/../y/a")}),
            ),
            claude_result(&at, "t", None, "x"),
        ],
    );
    let names = Names::with_disks(&pc.home, Disks::unknown());
    let reading = read(
        "claude_code",
        names,
        Some(&pc.published),
        &mut pc.kept,
        pc.now,
        BUDGET,
    );
    assert_eq!(listed(&reading), ["~/Work r", "~/Work/y c"]);
}

/// What a month of heavy work costs: 400 sessions, 8,000 file calls in 900
/// folders, 25 KB a result. Run it alone, for the memory:
/// `cargo test --release --features packetcapture,fim --lib -- --ignored
/// --nocapture --exact agent_folders::tests::a_month_of_heavy_work`
#[test]
#[ignore = "a measurement, not a check"]
fn a_month_of_heavy_work() {
    fn memory(name: &str) -> String {
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or(": not known here")
            .trim_start_matches(':')
            .trim()
            .to_string()
    }
    let mut pc = computer();
    let folders: Vec<String> = (0..900)
        .map(|n| format!("Work/p{}/src/m{}", n / 30, n % 30))
        .collect();
    for folder in &folders {
        pc.write(&format!("{folder}/a.rs"), "x");
    }
    let text = "let x = 1; // ".repeat(1_800);
    for session in 0..400usize {
        let project = pc.path(&format!("Work/p{}", session % 30));
        let mut lines = Vec::new();
        for call in 0..20usize {
            let n = session * 20 + call;
            let at = pc.before(5 + (n as i64 * 5));
            let id = format!("t{n}");
            let file = pc.path(&format!("{}/a.rs", folders[(n * 7) % 900]));
            let name = if call % 3 == 0 { "Edit" } else { "Read" };
            lines.push(claude_call(
                &project,
                &at,
                &id,
                name,
                json!({"file_path": file}),
            ));
            lines.push(claude_result(&at, &id, None, &text));
        }
        pc.append(&format!(".claude/projects/-p/{session}.jsonl"), &lines);
    }
    eprintln!("before: {}, peak {}", memory("VmRSS"), memory("VmHWM"));
    for pass in ["first", "second", "third"] {
        if pass == "third" {
            let at = pc.before(0);
            let file = pc.path(&format!("{}/a.rs", folders[0]));
            pc.append(
                ".claude/projects/-p/7.jsonl",
                &[
                    claude_call(
                        &pc.path("Work/p7"),
                        &at,
                        "n1",
                        "Read",
                        json!({"file_path": file}),
                    ),
                    claude_result(&at, "n1", None, &text),
                ],
            );
        }
        let started = std::time::Instant::now();
        let reading = pc.read("claude_code");
        eprintln!(
            "{pass}: {:?}, {} bytes, {} records, {} folders, complete {}, {}, peak {}",
            started.elapsed(),
            reading.bytes_read,
            reading.records,
            reading.folders.len(),
            reading.complete,
            memory("VmRSS"),
            memory("VmHWM"),
        );
        assert_eq!(reading.folders.len(), 930);
    }
}
