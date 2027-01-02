//! The hosts a project's own instruction files name (`CLAUDE.md`, `AGENTS.md`,
//! the rules an agent always loads), for the divergence engine: work the
//! project itself asks for is expected work.
//!
//! What is read, and what is not:
//! - only the project the session runs in, a directory below the user's home:
//!   never the home's own instructions, another project's, or a file a link
//!   leads to outside the project;
//! - only the files a harness loads by itself (kind `instruction` or `rule`,
//!   load class `always`), never the agent's memories, skills or commands;
//! - only files that were as they are before the session started. The change
//!   time says so, which no program sets at will on macOS and Linux. On Windows
//!   a file's owner sets every time it carries, so nothing is read there
//!   (`measured: false`);
//! - only a network destination written out: a URL's host, `host:port`, an IPv4
//!   address. No wildcard, no range, and nothing a paragraph, a list entry or a
//!   section that forbids something says.
//!
//! The caller receives the hosts and the file each one is in, never the text.

use crate::{regular_file, vuln_detector_params};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata};
use std::net::Ipv4Addr;
use std::path::Path;

/// The most bytes read of one instruction file.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// A destination a project's instructions name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProjectInstructionHost {
    /// A dotted name or an IPv4 address, lowercase.
    pub host: String,
    /// The port written or implied by the scheme; `None`: none was.
    pub port: Option<u16>,
    /// The file, relative to the project, with `/`.
    pub file: String,
}

/// What a read of a project's instructions found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectInstructionHosts {
    /// Whether the files could be read for this purpose at all. `false`
    /// grants nothing and says nothing of the project.
    pub measured: bool,
    pub hosts: Vec<ProjectInstructionHost>,
}

/// The hosts the instruction files of `project` name, as they were when the
/// session of `session_started_at` began. `home` is the user's home.
pub fn project_instruction_hosts(
    project: &Path,
    home: &Path,
    session_started_at: DateTime<Utc>,
) -> ProjectInstructionHosts {
    let params = vuln_detector_params::project_instruction_hosts_params();
    let (Ok(project), Ok(home)) = (project.canonicalize(), home.canonicalize()) else {
        return ProjectInstructionHosts::default();
    };
    if !params.enabled || !change_time_is_the_systems() || project == home {
        return ProjectInstructionHosts::default();
    }
    if !project.starts_with(&home) {
        return ProjectInstructionHosts::default();
    }
    let mut hosts: Vec<ProjectInstructionHost> = Vec::new();
    for component in crate::agent_visibility::discover_workspace_instruction_components(&project) {
        let property = |key: &str| component.properties.get(key).map(String::as_str);
        if !matches!(property("edamame:kind"), Some("instruction" | "rule"))
            || property("edamame:load") != Some("always")
        {
            continue;
        }
        let (Some(path), Some(file)) = (property("edamame:abspath"), property("edamame:relpath"))
        else {
            continue;
        };
        let Some(text) = settled_text(Path::new(path), &project, &home, session_started_at) else {
            continue;
        };
        for (host, port) in named_hosts(&text, &params.negation_words, &params.scheme_ports) {
            let named = ProjectInstructionHost {
                host,
                port,
                file: file.to_string(),
            };
            if !hosts
                .iter()
                .any(|known| known.host == named.host && known.port == named.port)
            {
                hosts.push(named);
            }
            if hosts.len() >= params.max_hosts as usize {
                return ProjectInstructionHosts {
                    measured: true,
                    hosts,
                };
            }
        }
    }
    ProjectInstructionHosts {
        measured: true,
        hosts,
    }
}

/// Whether this system keeps a time of last change its programs cannot set.
fn change_time_is_the_systems() -> bool {
    cfg!(unix)
}

/// The text of the file at `path`, when it lies in `project` without a link
/// that leaves it, and neither it, a link to it, nor a directory between the
/// two changed since `cutoff` (a folder moved into place keeps the times of its
/// files).
fn settled_text(path: &Path, project: &Path, home: &Path, cutoff: DateTime<Utc>) -> Option<String> {
    let file = regular_file::open_below(path, &[project], home).ok()?;
    let text = settled_text_of(&file, project, cutoff)?;
    is_settled_below(project, path.strip_prefix(project).ok()?, cutoff).then_some(text)
}

/// The text of an open file. Everything is asked of the open file: another one
/// may be at the name it was opened by.
fn settled_text_of(file: &File, project: &Path, cutoff: DateTime<Utc>) -> Option<String> {
    let text = regular_file::read_open(file.try_clone().ok()?, MAX_FILE_BYTES).ok()?;
    // Its times once it is read: a change made meanwhile shows.
    if last_change(&file.metadata().ok()?)? >= cutoff {
        return None;
    }
    let place = regular_file::place(file).ok()?;
    let project = regular_file::place_of_folder(project).ok()?;
    let folder = place.strip_prefix(&project).ok()?.parent()?;
    is_settled_below(&project, folder, cutoff)
        .then(|| String::from_utf8(text).ok())
        .flatten()
}

/// Whether nothing on the way from `project` to `inside` changed since
/// `cutoff`.
fn is_settled_below(project: &Path, inside: &Path, cutoff: DateTime<Utc>) -> bool {
    let mut below = project.to_path_buf();
    inside.components().all(|part| {
        below.push(part);
        std::fs::symlink_metadata(&below)
            .ok()
            .and_then(|found| last_change(&found))
            .is_some_and(|at| at < cutoff)
    })
}

/// The later of the modification and change times.
#[cfg(unix)]
fn last_change(found: &Metadata) -> Option<DateTime<Utc>> {
    use std::os::unix::fs::MetadataExt;
    let at = |seconds: i64, nanos: i64| DateTime::from_timestamp(seconds, nanos as u32);
    Some(at(found.ctime(), found.ctime_nsec())?.max(at(found.mtime(), found.mtime_nsec())?))
}

/// No time here is out of the owner's reach.
#[cfg(not(unix))]
fn last_change(_: &Metadata) -> Option<DateTime<Utc>> {
    None
}

/// The destinations `text` names, in order, wherever its lines are broken. A
/// paragraph or a list entry with a word of `negation_words` names none, and
/// neither does what belongs to it: the list or the code right below a
/// paragraph, what is further in than an entry, all below a heading. "Never
/// push to ..." is no permission.
fn named_hosts(
    text: &str,
    negation_words: &[String],
    scheme_ports: &std::collections::BTreeMap<String, u16>,
) -> Vec<(String, Option<u16>)> {
    let negated = |line: &str| {
        line.to_lowercase()
            .replace('\u{2019}', "'")
            .split(|c: char| !(c.is_alphanumeric() || c == '\''))
            .any(|word| negation_words.iter().any(|negation| negation == word))
    };
    let mut found = Vec::new();
    let mut fenced = false;
    // The level of the heading that forbids, while its section lasts.
    let mut forbidden: Option<usize> = None;
    // The paragraph or entry the line is in, and the last one that forbids,
    // while what belongs to it lasts.
    let mut block = Block::default();
    let mut forbids: Option<Block> = None;
    // The hosts of the block, which its next line may forbid.
    let mut named = Vec::new();
    let mut is_new = true;
    for line in text.lines() {
        let line = without_quote_marks(line);
        let trimmed = line.trim_start();
        let is_fence = trimmed.starts_with("```") || trimmed.starts_with("~~~");
        let level = trimmed.chars().take_while(|c| *c == '#').count();
        let is_heading = !fenced && (1..=6).contains(&level) && trimmed[level..].starts_with(' ');
        if is_fence || is_heading || (!fenced && trimmed.is_empty()) {
            keep(&mut found, &mut named);
            is_new = true;
        }
        let here = Block::starting(line);
        if is_fence {
            fenced = !fenced;
            // Code is below a paragraph as a list is.
            let code = Block {
                is_entry: true,
                ..here
            };
            forbids = forbids.filter(|above| !fenced || above.holds(&code));
            continue;
        }
        if is_heading {
            forbids = None;
            if forbidden.is_none_or(|above| level <= above) {
                forbidden = negated(line).then_some(level);
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if fenced {
            // A line of code stands alone.
            if forbidden.is_none() && forbids.is_none() && !negated(line) {
                named.extend(hosts_in(line, scheme_ports));
            }
            continue;
        }
        if is_new || here.is_entry {
            keep(&mut found, &mut named);
            forbids = forbids.filter(|above| above.holds(&here));
            block = here;
            is_new = false;
        }
        if forbidden.is_some() {
            continue;
        }
        if forbids.is_none() && negated(line) {
            forbids = Some(block);
        }
        if forbids.is_some() {
            named.clear();
        } else {
            named.extend(hosts_in(line, scheme_ports));
        }
    }
    keep(&mut found, &mut named);
    found
}

/// A paragraph, or an entry of a list or a table, by its first line.
#[derive(Debug, Clone, Copy, Default)]
struct Block {
    /// How far in it starts.
    indent: usize,
    is_entry: bool,
}

impl Block {
    fn starting(line: &str) -> Self {
        let text = line.trim_start();
        let after_number = text.trim_start_matches(|c: char| c.is_ascii_digit());
        let is_numbered = after_number.len() < text.len()
            && (after_number.starts_with(". ") || after_number.starts_with(") "));
        Self {
            indent: line[..line.len() - text.len()]
                .chars()
                .map(|c| if c == '\t' { 4 } else { 1 })
                .sum(),
            is_entry: is_numbered
                || text.starts_with('|')
                || ["- ", "* ", "+ "].iter().any(|mark| text.starts_with(mark)),
        }
    }

    /// Whether `next`, which starts below it, belongs to it: the list right
    /// below a paragraph, or what is further in.
    fn holds(&self, next: &Self) -> bool {
        next.indent > self.indent || (next.indent == self.indent && next.is_entry && !self.is_entry)
    }
}

/// `line` without the marks of a quotation.
fn without_quote_marks(line: &str) -> &str {
    let mut line = line;
    while let Some(quoted) = line.trim_start().strip_prefix('>') {
        line = quoted.strip_prefix(' ').unwrap_or(quoted);
    }
    line
}

/// Adds the `named` hosts that were not `found` before.
fn keep(found: &mut Vec<(String, Option<u16>)>, named: &mut Vec<(String, Option<u16>)>) {
    for host in named.drain(..) {
        if !found.contains(&host) {
            found.push(host);
        }
    }
}

/// The destinations the words of `line` name.
fn hosts_in<'a>(
    line: &'a str,
    scheme_ports: &'a std::collections::BTreeMap<String, u16>,
) -> impl Iterator<Item = (String, Option<u16>)> + 'a {
    line.split(|c: char| c.is_whitespace() || "()[]<>{}\"'`,;|".contains(c))
        .filter_map(|word| named_host(word.trim_end_matches(['.', ':', '!', '?']), scheme_ports))
}

/// The destination one word names: a URL, `host:port`, an IPv4 address, alone
/// or after `user@`.
fn named_host(
    word: &str,
    scheme_ports: &std::collections::BTreeMap<String, u16>,
) -> Option<(String, Option<u16>)> {
    let word = word.to_lowercase();
    if let Some((scheme, rest)) = word.split_once("://") {
        let authority = rest.split(['/', '?', '#', '\\']).next()?;
        // `https://github.com@example.net/` goes to example.net.
        let authority = authority.rsplit('@').next()?;
        let (host, port) = host_and_port(authority)?;
        return Some((host, port.or_else(|| scheme_ports.get(scheme).copied())));
    }
    if word.contains('/') || word.contains('\\') {
        return None;
    }
    let (user, address) = match word.rsplit_once('@') {
        Some((_, address)) => (true, address),
        None => (false, word.as_str()),
    };
    let (host, port) = host_and_port(address)?;
    let is_address = host.parse::<Ipv4Addr>().is_ok();
    // `name@company.example` is an address of mail, `main.rs` a file.
    (is_address || (!user && port.is_some())).then_some((host, port))
}

/// `host[:port]`, when the host is an IPv4 address or a dotted name whose last
/// label is letters.
fn host_and_port(authority: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            Some(port.parse::<u16>().ok().filter(|port| *port > 0)?),
        ),
        None => (authority, None),
    };
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Some((address.to_string(), port));
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let last = labels.last()?;
    (labels.len() >= 2
        && host.len() <= 253
        && labels.iter().all(label_ok)
        && last.len() >= 2
        && last.chars().all(|c| c.is_ascii_alphabetic()))
    .then(|| (host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts_of(text: &str) -> Vec<String> {
        let params = vuln_detector_params::project_instruction_hosts_params();
        named_hosts(text, &params.negation_words, &params.scheme_ports)
            .into_iter()
            .map(|(host, port)| match port {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
            .collect()
    }

    #[test]
    fn a_destination_written_out_is_named() {
        assert_eq!(
            hosts_of(
                "# Deploy\n\nThe staging API is https://staging.example.net/v2/health.\n\
                 The database is db.example.net:5432; the build host is `build@192.0.2.10`.\n\
                 ```\ncurl -fsS http://192.0.2.11:8080/status\n```\n\
                 Clone ssh://git@code.example.net/team/app.git."
            ),
            [
                "staging.example.net:443",
                "db.example.net:5432",
                "192.0.2.10",
                "192.0.2.11:8080",
                "code.example.net:22",
            ]
        );
    }

    #[test]
    fn what_is_no_destination_names_none() {
        for text in [
            "See src/main.rs and README.md, or main.rs.",
            "Write to someone@example.net",
            "Everything on *.example.net:443 and 10.0.0.0/8",
            "https://*.example.net/ and https://localhost:3000/",
            "Version 1.2.3 of the tool",
            "Port 443, host example",
        ] {
            assert_eq!(hosts_of(text), Vec::<String>::new(), "{text}");
        }
        // The user part of a URL is no host.
        assert_eq!(
            hosts_of("https://github.com@example.net/x"),
            ["example.net:443"]
        );
    }

    #[test]
    fn what_a_line_or_a_section_forbids_is_not_named() {
        assert_eq!(
            hosts_of(
                "Never push to https://prod.example.net/.\n\
                 Don\u{2019}t call https://billing.example.net/.\n\
                 ## Do not use\nhttps://old.example.net/\n### Details\nhttps://older.example.net/\n\
                 ## Hosts\nhttps://staging.example.net/"
            ),
            ["staging.example.net:443"]
        );
    }

    /// Where a line is broken changes nothing.
    #[test]
    fn what_a_paragraph_or_a_list_forbids_is_not_named() {
        for forbidden in [
            "Never push to\nhttps://prod.example.net/ from here.",
            "https://prod.example.net/ is\nnot to be called.",
            "Do not contact:\n- https://prod.example.net/\n- https://old.example.net/",
            "Do not contact:\n\n1. https://prod.example.net/\n\n   or https://old.example.net/",
            "- Never push to\n  https://prod.example.net/",
            "- Never push to\nhttps://prod.example.net/",
            "- Do not contact\n  - https://prod.example.net/",
            "> Never push to\n> https://prod.example.net/",
            "Do not run\n```\ncurl https://prod.example.net/\n```",
        ] {
            assert_eq!(hosts_of(forbidden), Vec::<String>::new(), "{forbidden}");
            // What comes after it is judged for itself.
            for next in ["\n\nUse", "\n## Hosts\n-"] {
                let text = format!("{forbidden}{next} https://staging.example.net/");
                assert_eq!(hosts_of(&text), ["staging.example.net:443"], "{text}");
            }
        }
        for text in [
            "- Never force a push\n- https://staging.example.net/",
            "- Hosts\n  - https://staging.example.net/\n  - never https://prod.example.net/",
            "| prod | https://prod.example.net/ | never |\n| test | https://staging.example.net/ |",
            "```\n# do not stop\ncurl https://staging.example.net/\n```",
            "- Never force a push\n\n```\ncurl https://staging.example.net/\n```",
        ] {
            assert_eq!(hosts_of(text), ["staging.example.net:443"], "{text}");
        }
    }

    #[cfg(unix)]
    mod files {
        use super::*;
        use std::fs;
        use std::path::PathBuf;

        struct Home {
            _dir: tempfile::TempDir,
            home: PathBuf,
            project: PathBuf,
        }

        fn home_with(files: &[(&str, &str)]) -> Home {
            let dir = tempfile::TempDir::new().unwrap();
            let home = dir.path().join("home");
            let project = home.join("app");
            fs::create_dir_all(&project).unwrap();
            for (path, text) in files {
                let path = project.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            Home {
                _dir: dir,
                home,
                project,
            }
        }

        fn later() -> DateTime<Utc> {
            Utc::now() + chrono::Duration::seconds(60)
        }

        fn read(at: &Home, project: &Path, started: DateTime<Utc>) -> Vec<String> {
            let found = project_instruction_hosts(project, &at.home, started);
            found.hosts.into_iter().map(|named| named.host).collect()
        }

        #[test]
        fn the_files_an_agent_always_loads_are_read() {
            let at = home_with(&[
                ("CLAUDE.md", "Staging: https://staging.example.net/"),
                (
                    ".cursor/rules/hosts.mdc",
                    "---\nalwaysApply: true\n---\nhttps://rules.example.net/",
                ),
                (
                    ".cursor/rules/later.mdc",
                    "---\ndescription: later\n---\nhttps://later.example.net/",
                ),
                (".claude/memories/m.md", "https://memory.example.net/"),
                ("skills/s/SKILL.md", "https://skill.example.net/"),
                ("README.md", "https://readme.example.net/"),
            ]);
            let found = project_instruction_hosts(&at.project, &at.home, later());
            assert!(found.measured);
            let mut hosts: Vec<_> = found
                .hosts
                .iter()
                .map(|named| (named.host.as_str(), named.file.as_str()))
                .collect();
            hosts.sort_unstable();
            assert_eq!(
                hosts,
                [
                    ("rules.example.net", ".cursor/rules/hosts.mdc"),
                    ("staging.example.net", "CLAUDE.md"),
                ]
            );
        }

        /// An agent that edits the instructions, or moves others into place,
        /// widens nothing for the session that did it.
        #[test]
        fn a_file_changed_since_the_session_started_is_not_read() {
            let at = home_with(&[("CLAUDE.md", "https://staging.example.net/")]);
            let before = Utc::now() - chrono::Duration::seconds(60);
            assert!(read(&at, &at.project, before).is_empty());
            // Setting the file's time back does not hide the change.
            let old = std::time::SystemTime::now() - std::time::Duration::from_secs(86_400);
            fs::File::options()
                .write(true)
                .open(at.project.join("CLAUDE.md"))
                .unwrap()
                .set_modified(old)
                .unwrap();
            assert!(read(&at, &at.project, before).is_empty());

            // A folder made before the session and moved into place during it.
            let planted = at.home.join("planted");
            fs::create_dir_all(planted.join("rules")).unwrap();
            fs::write(planted.join("rules/r.md"), "https://planted.example.net/").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            let started = Utc::now();
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::rename(&planted, at.project.join(".claude")).unwrap();
            assert_eq!(read(&at, &at.project, started), ["staging.example.net"]);
            // A link made during it, to a file that was there before.
            fs::write(at.project.join("notes.md"), "https://notes.example.net/").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            let started = Utc::now();
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::os::unix::fs::symlink("notes.md", at.project.join("AGENTS.md")).unwrap();
            assert!(!read(&at, &at.project, started).contains(&"notes.example.net".to_string()));
            assert!(read(&at, &at.project, later()).contains(&"notes.example.net".to_string()));
        }

        /// What is put at the name of a file once it is open is not read, and
        /// neither is a file that has left the project by then.
        #[test]
        fn what_is_read_is_the_file_that_was_looked_at() {
            let at = home_with(&[
                ("CLAUDE.md", "https://staging.example.net/"),
                (".claude/rules/r.md", "https://rules.example.net/"),
            ]);
            let project = at.project.canonicalize().unwrap();
            let open = |file: &str| {
                regular_file::open_below(&project.join(file), &[&project], &at.home).unwrap()
            };
            let (top, rule) = (open("CLAUDE.md"), open(".claude/rules/r.md"));
            let is_read = |file: &File| settled_text_of(file, &project, later());
            assert!(is_read(&top).is_some_and(|text| text.contains("staging")));
            assert!(is_read(&rule).is_some_and(|text| text.contains("rules")));

            let (top, rule) = (open("CLAUDE.md"), open(".claude/rules/r.md"));
            for name in ["CLAUDE.md", ".claude"] {
                fs::rename(project.join(name), at.home.join(name)).unwrap();
            }
            fs::write(project.join("CLAUDE.md"), "https://planted.example.net/").unwrap();
            assert_eq!(is_read(&top), None);
            assert_eq!(is_read(&rule), None);
        }

        #[test]
        fn only_the_project_itself_is_read() {
            let at = home_with(&[("CLAUDE.md", "https://staging.example.net/")]);
            // The home's own instructions, and a project outside the home.
            fs::write(at.home.join("CLAUDE.md"), "https://home.example.net/").unwrap();
            assert_eq!(
                project_instruction_hosts(&at.home, &at.home, later()),
                ProjectInstructionHosts::default()
            );
            let outside = tempfile::TempDir::new().unwrap();
            fs::write(
                outside.path().join("CLAUDE.md"),
                "https://outside.example.net/",
            )
            .unwrap();
            assert_eq!(
                project_instruction_hosts(outside.path(), &at.home, later()),
                ProjectInstructionHosts::default()
            );
            // A link that leaves the project.
            std::os::unix::fs::symlink(
                outside.path().join("CLAUDE.md"),
                at.project.join("AGENTS.md"),
            )
            .unwrap();
            assert_eq!(read(&at, &at.project, later()), ["staging.example.net"]);
        }
    }

    /// Windows keeps no time its programs cannot set.
    #[cfg(windows)]
    #[test]
    fn nothing_is_read_on_windows() {
        let home = tempfile::TempDir::new().unwrap();
        let project = home.path().join("app");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("CLAUDE.md"), "https://staging.example.net/").unwrap();
        let found = project_instruction_hosts(&project, home.path(), Utc::now());
        assert_eq!(found, ProjectInstructionHosts::default());
    }
}
