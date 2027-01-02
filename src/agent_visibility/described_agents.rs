//! The MCP servers and the instruction files of an agent this build has no
//! code for, read where the signed published files say they are
//! (`agent_configuration_places`).
//!
//! What is published is data that changes without a release, so it decides
//! little: which places below the agent's own folder are looked at
//! (`published_agents::configuration`), which of three formats a settings
//! file is in, and the names that lead to its list of servers. Everything is
//! bounded, a file is read only when what opens is a regular file of this
//! person below their home, and no content is kept: a server's launch line is
//! redacted and an instruction file is a hash, as for every other agent.
//!
//! A place that is not there is an agent without servers or instructions. A
//! place that is there and could not be read is said ([`UnreadAgentPlace`]),
//! so that nobody takes it for that. Where a bound is passed nothing of the
//! place is used: a part of a list would read as the whole of it.

use super::{
    build_endpoint, classify_toplevel_instruction, instruction_component, parse_json_server,
    AgentComponent, McpEndpoint, RawMcpServer, INSTRUCTION_MAX_DEPTH, INSTRUCTION_MAX_FILES,
    INSTRUCTION_MAX_FILE_BYTES, MAX_MCP_CONFIG_BYTES,
};
use crate::agent_visibility_params::{
    self as params, AgentSettingsFormat, DesktopPlatform, InstructionInventoryJSON,
};
use crate::published_agents::{self, Configuration, McpServersPlace, ANY_FOLDER};
use crate::regular_file;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// The most servers of one settings file.
const MAX_SERVERS_PER_FILE: usize = 64;
/// The most folders a place with `*` stands for.
const MAX_FOLDERS_PER_PLACE: usize = 32;
/// The most folder entries looked at for one agent.
const MAX_ENTRIES: usize = 4096;
/// The most unread places said of one agent.
const MAX_UNREAD_PLACES: usize = 16;

/// A place an agent keeps its MCP servers or its instruction files at, and
/// what is there could not be read. Of the agents described by the published
/// files only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnreadAgentPlace {
    pub agent_type: String,
    /// Below the home, with `/`: the place as it is published, or the file
    /// found there. Empty for everything that is published of the agent.
    pub place: String,
    /// One of the codes below, as text: a collector of another version may
    /// know one more.
    pub reason: String,
}

/// The published place is not one that is read.
pub const UNREAD_NOT_ACCEPTED: &str = "not_accepted";
/// It leads out of the home, or to a file of somebody else.
pub const UNREAD_NOT_THEIRS: &str = "not_theirs";
/// Neither a regular file nor a folder.
pub const UNREAD_NOT_A_FILE: &str = "not_a_file";
/// The system refused to open it.
pub const UNREAD_NOT_READABLE: &str = "not_readable";
pub const UNREAD_TOO_LARGE: &str = "too_large";
pub const UNREAD_TOO_MANY: &str = "too_many";
/// The file is not in the format published for it.
pub const UNREAD_NOT_UNDERSTOOD: &str = "not_understood";

/// What was read of the described agents, and what was not.
type Read<T> = (Vec<T>, Vec<UnreadAgentPlace>);

/// The MCP servers of every described agent that is installed below `home`,
/// `room` at most: an agent whose servers do not fit is left out whole.
pub(super) fn mcp_endpoints(home: &Path, room: usize) -> Read<McpEndpoint> {
    let mut all: Read<McpEndpoint> = (Vec::new(), Vec::new());
    for agent_type in published_agents::described_agents() {
        let Some((reader, described)) = reader_of(&agent_type, home) else {
            continue;
        };
        let (endpoints, unread) = reader.mcp_endpoints(&described);
        all.1.extend(unread);
        if all.0.len() + endpoints.len() <= room {
            all.0.extend(endpoints);
        } else {
            all.1.push(UnreadAgentPlace {
                agent_type,
                place: String::new(),
                reason: UNREAD_TOO_MANY.to_string(),
            });
        }
    }
    all
}

/// The instruction files of `agent_type`; nothing for an agent that is not
/// described, or not installed below `home`.
pub(super) fn instruction_components(home: &Path, agent_type: &str) -> Read<AgentComponent> {
    match reader_of(agent_type, home) {
        Some((reader, described)) => reader.instruction_components(&described),
        None => (Vec::new(), Vec::new()),
    }
}

/// Whether `path`, below `home`, is a document at an instruction place of a
/// described agent.
pub(super) fn is_an_instruction_document(
    inventory: &InstructionInventoryJSON,
    path: &Path,
    home: &Path,
) -> bool {
    let (Some(platform), Ok(below)) = (DesktopPlatform::current(), path.strip_prefix(home)) else {
        return false;
    };
    let Some(names) = below
        .iter()
        .map(|name| name.to_str())
        .collect::<Option<Vec<&str>>>()
    else {
        return false;
    };
    is_a_document(inventory, path)
        && published_agents::described_agents().iter().any(|agent| {
            published_agents::configuration(agent, platform)
                .is_some_and(|described| described.holds_an_instruction(&names))
        })
}

fn reader_of<'a>(agent_type: &'a str, home: &'a Path) -> Option<(Reader<'a>, Configuration)> {
    let described = published_agents::configuration(agent_type, DesktopPlatform::current()?)?;
    published_agents::is_installed(agent_type, home)
        .then(|| (Reader::new(agent_type, home), described))
}

/// Whether a file is a document by its name: the extensions and the names the
/// instruction inventory knows.
fn is_a_document(inventory: &InstructionInventoryJSON, path: &Path) -> bool {
    let extension = path.extension().and_then(|extension| extension.to_str());
    extension.is_some_and(|extension| {
        inventory
            .document_extensions
            .iter()
            .any(|document| document.eq_ignore_ascii_case(extension))
    }) || path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| classify_toplevel_instruction(inventory, name).is_some())
}

/// Why something could not be read, or `None` when it is not there.
fn reason_of(error: &std::io::Error) -> Option<&'static str> {
    match error.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory => None,
        // Of `regular_file`, which gives these without an error of the system.
        ErrorKind::PermissionDenied if error.raw_os_error().is_none() => Some(UNREAD_NOT_THEIRS),
        ErrorKind::InvalidInput if error.raw_os_error().is_none() => Some(UNREAD_NOT_A_FILE),
        ErrorKind::InvalidData => Some(UNREAD_TOO_LARGE),
        _ => Some(UNREAD_NOT_READABLE),
    }
}

/// Reads one agent's places below one home.
struct Reader<'a> {
    agent_type: &'a str,
    home: &'a Path,
    /// The entries of folders that may still be looked at.
    entries_left: usize,
    unread: Vec<UnreadAgentPlace>,
}

impl<'a> Reader<'a> {
    fn new(agent_type: &'a str, home: &'a Path) -> Self {
        Self {
            agent_type,
            home,
            entries_left: MAX_ENTRIES,
            unread: Vec::new(),
        }
    }

    fn mcp_endpoints(mut self, described: &Configuration) -> Read<McpEndpoint> {
        self.say_refused(&described.refused_settings);
        let mut endpoints: Vec<McpEndpoint> = Vec::new();
        for list in &described.mcp_servers {
            for path in self.paths_of(&list.place) {
                match self.servers_of(&path, list) {
                    Ok(servers) => {
                        let path = path.to_string_lossy();
                        for server in servers {
                            let found = build_endpoint(self.agent_type, server, &path, false);
                            if !endpoints.iter().any(|known| known.id == found.id) {
                                endpoints.push(found);
                            }
                        }
                    }
                    Err(Some(reason)) => self.say_path(&path, reason),
                    Err(None) => {}
                }
            }
        }
        (endpoints, self.unread)
    }

    fn servers_of(
        &self,
        path: &Path,
        list: &McpServersPlace,
    ) -> Result<Vec<RawMcpServer>, Option<&'static str>> {
        let bytes = self.read(path, MAX_MCP_CONFIG_BYTES)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| UNREAD_NOT_UNDERSTOOD)?;
        let text = text.trim_start_matches('\u{feff}');
        let servers = match list.format {
            _ if text.trim().is_empty() => Some(Vec::new()),
            AgentSettingsFormat::Json => json_servers(text, &list.key),
            AgentSettingsFormat::Toml => toml_servers(text, &list.key),
            AgentSettingsFormat::Yaml => yaml_servers(text, &list.key),
        }
        .ok_or(UNREAD_NOT_UNDERSTOOD)?;
        if servers.len() > MAX_SERVERS_PER_FILE {
            return Err(Some(UNREAD_TOO_MANY));
        }
        Ok(servers)
    }

    fn instruction_components(mut self, described: &Configuration) -> Read<AgentComponent> {
        self.say_refused(&described.refused_instructions);
        let inventory = params::instruction_inventory();
        // By path, so that a document two places lead to is listed once: the
        // place that says what it is comes first.
        let mut found: BTreeMap<PathBuf, String> = BTreeMap::new();
        let places = described
            .instruction_files
            .iter()
            .map(|(place, kind)| (place, Some(kind.as_str())))
            .chain(
                described
                    .instruction_roots
                    .iter()
                    .map(|place| (place, None)),
            );
        for (place, kind) in places {
            for path in self.paths_of(place) {
                let documents = match kind {
                    Some(kind) => self.documents_at(&inventory, &path, kind),
                    None => self.documents_of_root(&inventory, &path),
                };
                match documents {
                    Ok(documents) if found.len() + documents.len() > INSTRUCTION_MAX_FILES => {
                        self.say_path(&path, UNREAD_TOO_MANY)
                    }
                    Ok(documents) => {
                        for (path, kind) in documents {
                            found.entry(path).or_insert(kind);
                        }
                    }
                    Err(Some(reason)) => self.say_path(&path, reason),
                    Err(None) => {}
                }
            }
        }
        let mut components = Vec::new();
        for (path, kind) in found {
            match self.document(&inventory, &path) {
                Ok(bytes) => components.push(instruction_component(
                    self.home,
                    self.agent_type,
                    &path,
                    &kind,
                    &bytes,
                )),
                Err(Some(reason)) => self.say_path(&path, reason),
                Err(None) => {}
            }
        }
        (components, self.unread)
    }

    /// The documents of a root laid out as the known agents lay out theirs.
    fn documents_of_root(
        &mut self,
        inventory: &InstructionInventoryJSON,
        root: &Path,
    ) -> Result<Vec<(PathBuf, String)>, Option<&'static str>> {
        let mut documents = Vec::new();
        for (path, is_folder) in self.entries_of(root)? {
            let name = path.file_name().and_then(|name| name.to_str());
            if let Some(kind) = name
                .filter(|_| !is_folder)
                .and_then(|name| classify_toplevel_instruction(inventory, name))
            {
                documents.push((path, kind.to_string()));
            }
        }
        for usual in &inventory.agent_subdirectories {
            let folder = root.join(&usual.directory);
            match self.documents_at(inventory, &folder, &usual.kind) {
                Err(None) => {}
                found => documents.extend(found?),
            }
        }
        Ok(documents)
    }

    /// The document at `path`, or those of the folder it is. Names that start
    /// with a dot are left out below a folder, as for every agent: a tool
    /// keeps its own state there.
    fn documents_at(
        &mut self,
        inventory: &InstructionInventoryJSON,
        path: &Path,
        kind: &str,
    ) -> Result<Vec<(PathBuf, String)>, Option<&'static str>> {
        let found = std::fs::metadata(path).map_err(|error| reason_of(&error))?;
        if !found.is_dir() {
            return if is_a_document(inventory, path) {
                Ok(vec![(path.to_path_buf(), kind.to_string())])
            } else {
                Err(Some(UNREAD_NOT_ACCEPTED))
            };
        }
        let mut documents = Vec::new();
        let mut folders = vec![(path.to_path_buf(), 0)];
        while let Some((folder, depth)) = folders.pop() {
            let entries = match self.entries_of(&folder) {
                Ok(entries) => entries,
                Err(Some(UNREAD_TOO_MANY)) => return Err(Some(UNREAD_TOO_MANY)),
                // One folder of them, such as a link out of the home.
                Err(reason) => {
                    reason.inspect(|reason| self.say_path(&folder, reason));
                    continue;
                }
            };
            for (path, is_folder) in entries {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                if name.starts_with('.') {
                    continue;
                }
                if is_folder {
                    if depth < INSTRUCTION_MAX_DEPTH {
                        folders.push((path, depth + 1));
                    }
                } else if is_a_document(inventory, &path) {
                    documents.push((path, kind.to_string()));
                }
            }
        }
        Ok(documents)
    }

    /// The content of a document: what opens is one too, so that a link does
    /// not pass another file for it.
    fn document(
        &self,
        inventory: &InstructionInventoryJSON,
        path: &Path,
    ) -> Result<Vec<u8>, Option<&'static str>> {
        let file = regular_file::open_below(path, &[self.home], self.home)
            .map_err(|error| reason_of(&error))?;
        let place = regular_file::place(&file).map_err(|error| reason_of(&error))?;
        if !is_a_document(inventory, &place) {
            return Err(Some(UNREAD_NOT_ACCEPTED));
        }
        regular_file::read_open(file, INSTRUCTION_MAX_FILE_BYTES).map_err(|error| reason_of(&error))
    }

    fn read(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, Option<&'static str>> {
        regular_file::open_below(path, &[self.home], self.home)
            .and_then(|file| regular_file::read_open(file, max_bytes))
            .map_err(|error| reason_of(&error))
    }

    /// The paths a place stands for, whether there or not: one, or one per
    /// folder where it has a `*`.
    fn paths_of(&mut self, place: &str) -> Vec<PathBuf> {
        let mut paths = vec![self.home.to_path_buf()];
        for name in place.split('/') {
            if name != ANY_FOLDER {
                paths.iter_mut().for_each(|path| path.push(name));
                continue;
            }
            let mut folders = Vec::new();
            for parent in &paths {
                match self.entries_of(parent) {
                    Ok(entries) => folders.extend(
                        entries
                            .into_iter()
                            .filter(|(_, is_folder)| *is_folder)
                            .map(|(path, _)| path),
                    ),
                    Err(Some(reason)) => self.say_path(parent, reason),
                    Err(None) => {}
                }
            }
            if folders.len() > MAX_FOLDERS_PER_PLACE {
                self.say(place, UNREAD_TOO_MANY);
                return Vec::new();
            }
            paths = folders;
        }
        paths
    }

    /// The entries of a folder below the home, in order, and whether each is
    /// a folder. A link counts as what it leads to; one to nothing is left
    /// out.
    fn entries_of(&mut self, folder: &Path) -> Result<Vec<(PathBuf, bool)>, Option<&'static str>> {
        let place = regular_file::place_of_folder(folder).map_err(|error| reason_of(&error))?;
        let home = regular_file::place_of_folder(self.home).map_err(|error| reason_of(&error))?;
        if !place.starts_with(home) {
            return Err(Some(UNREAD_NOT_THEIRS));
        }
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(folder).map_err(|error| reason_of(&error))? {
            if self.entries_left == 0 {
                return Err(Some(UNREAD_TOO_MANY));
            }
            self.entries_left -= 1;
            let path = entry.map_err(|error| reason_of(&error))?.path();
            if let Ok(found) = std::fs::metadata(&path) {
                entries.push((path, found.is_dir()));
            }
        }
        entries.sort();
        Ok(entries)
    }

    fn say_refused(&mut self, places: &[String]) {
        for place in places {
            self.say(place, UNREAD_NOT_ACCEPTED);
        }
    }

    fn say_path(&mut self, path: &Path, reason: &str) {
        let below = path.strip_prefix(self.home).unwrap_or(path);
        let below = below.to_string_lossy().replace('\\', "/");
        self.say(&below, reason);
    }

    fn say(&mut self, place: &str, reason: &str) {
        let unread = UnreadAgentPlace {
            agent_type: self.agent_type.to_string(),
            place: place.to_string(),
            reason: reason.to_string(),
        };
        if self.unread.len() < MAX_UNREAD_PLACES && !self.unread.contains(&unread) {
            self.unread.push(unread);
        }
    }
}

// ---------------------------------------------------------------------------
// The three formats. Each answers with the servers listed under `key`, none
// when the key is not there, and `None` for a file that lists them in a way
// the reader does not know. TOML and YAML are scanned by line, without a
// parser of the whole language, as the configurations of Codex and Hermes
// are; what a server is made of is then read as in a JSON file.
// ---------------------------------------------------------------------------

type Servers = serde_json::Map<String, Value>;

/// How deep a value written in one line is read: a server, its `env`, a
/// variable of it.
const MAX_INLINE_DEPTH: usize = 3;

fn json_servers(text: &str, key: &[String]) -> Option<Vec<RawMcpServer>> {
    let document: Value = serde_json::from_str(text).ok()?;
    let mut list = &document;
    for name in key {
        list = match list.as_object()?.get(name) {
            Some(below) if !below.is_null() => below,
            _ => return Some(Vec::new()),
        };
    }
    servers_in(list.as_object()?)
}

fn servers_in(servers: &Servers) -> Option<Vec<RawMcpServer>> {
    servers
        .iter()
        .map(|(name, server)| server.is_object().then(|| parse_json_server(name, server)))
        .collect()
}

/// `[<key>.<name>]` and the tables below it, or `<name> = { ... }` and
/// `<name>.<field> = ...` below `[<key>]`.
fn toml_servers(text: &str, key: &[String]) -> Option<Vec<RawMcpServer>> {
    let mut servers = Servers::new();
    let mut table: Vec<String> = Vec::new();
    for line in text.lines().map(before_comment) {
        if let Some(header) = line.strip_prefix('[') {
            table = dotted(header.trim_start_matches('[').trim_end_matches(']'));
            if let Some([name, ..]) = table.strip_prefix(key) {
                servers
                    .entry(name.clone())
                    .or_insert_with(|| Value::Object(Servers::new()));
            }
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let path = [table.clone(), dotted(name)].concat();
        match path.strip_prefix(key) {
            // The list, or what it is in, written in one line.
            Some([]) | None if key.starts_with(&path) && value != "{}" => return None,
            Some([]) | None => {}
            Some(below) => set(&mut servers, below, value_of(value, MAX_INLINE_DEPTH)),
        }
    }
    servers_in(&servers)
}

/// `<key>:` at the start of a line, the servers one level below it, and their
/// fields one level below them.
fn yaml_servers(text: &str, key: &[String]) -> Option<Vec<RawMcpServer>> {
    let mut lines = text
        .lines()
        .map(|line| (line.len() - line.trim_start().len(), before_comment(line)))
        .filter(|(_, line)| !line.is_empty())
        .skip_while(|(indent, line)| {
            *indent > 0 || field_of(line).is_none_or(|(name, _)| !key.contains(&name))
        });
    let Some((_, list)) = lines.next() else {
        return Some(Vec::new());
    };
    match field_of(list)?.1 {
        "" => {}
        "{}" | "~" | "null" => return Some(Vec::new()),
        _ => return None,
    }

    let mut servers = Servers::new();
    let (mut server, mut section) = (String::new(), String::new());
    let (mut server_level, mut field_level) = (None, None);
    for (indent, line) in lines {
        let is_item = line == "-" || line.starts_with("- ");
        if indent == 0 && !(is_item && server_level.is_none()) {
            break;
        }
        if indent == *server_level.get_or_insert(indent) {
            // A list of items says the name of a server in another way.
            let (name, value) = field_of(line).filter(|_| !is_item)?;
            let fields = match value {
                "" => Value::Object(Servers::new()),
                _ => value_of(value, MAX_INLINE_DEPTH),
            };
            servers.insert(name.clone(), fields);
            (server, section, field_level) = (name, String::new(), None);
            continue;
        }
        let level = *field_level.get_or_insert(indent);
        if let Some(item) = line.strip_prefix("- ") {
            let list = servers.get_mut(&server).and_then(|s| s.get_mut(&section));
            match list {
                Some(Value::Array(items)) => items.push(value_of(item, 1)),
                Some(list) => *list = Value::Array(vec![value_of(item, 1)]),
                None => {}
            }
        } else if let Some((name, value)) = field_of(line) {
            let value = value_of(value, MAX_INLINE_DEPTH - 1);
            if indent == level {
                set(&mut servers, &[server.clone(), name.clone()], value);
                section = name;
            } else {
                set(
                    &mut servers,
                    &[server.clone(), section.clone(), name],
                    value,
                );
            }
        }
    }
    servers_in(&servers)
}

/// Sets a server (`[name]`), a field of it, or a field of one of its parts
/// (`[name, "env", variable]`). What is deeper says nothing of a server.
fn set(servers: &mut Servers, path: &[String], value: Value) {
    let (Some((last, parents)), true) = (path.split_last(), path.len() <= MAX_INLINE_DEPTH) else {
        return;
    };
    let mut at = servers;
    for name in parents {
        let below = at.entry(name.clone()).or_insert(Value::Null);
        if !below.is_object() {
            *below = Value::Object(Servers::new());
        }
        let Some(fields) = below.as_object_mut() else {
            return;
        };
        at = fields;
    }
    at.insert(last.clone(), value);
}

/// A value as JSON: a list or a map written in one line down to `depth`, or a
/// text. Nothing for one that goes on below.
fn value_of(value: &str, depth: usize) -> Value {
    let value = value.trim();
    let items = |open: char, close: char| {
        let items = value.strip_prefix(open)?.strip_suffix(close)?;
        (depth > 0).then(|| {
            split_outside_quotes(items, &[','])
                .into_iter()
                .filter(|item| !item.trim().is_empty())
        })
    };
    if let Some(items) = items('[', ']') {
        return Value::Array(items.map(|item| value_of(item, depth - 1)).collect());
    }
    if let Some(items) = items('{', '}') {
        return Value::Object(
            items
                .filter_map(|item| {
                    let name = split_outside_quotes(item, &['=', ':']).into_iter().next()?;
                    let value = item.get(name.len() + 1..).unwrap_or_default();
                    Some((unquoted(name), value_of(value, depth - 1)))
                })
                .collect(),
        );
    }
    if value.is_empty() || value.starts_with(['[', '{', '|', '>']) {
        return Value::Null;
    }
    Value::String(unquoted(value))
}

/// `name: value`, or `name:`, of YAML.
fn field_of(line: &str) -> Option<(String, &str)> {
    let name = split_outside_quotes(line, &[':']).into_iter().next()?;
    let value = line.get(name.len()..)?.strip_prefix(':')?;
    (value.is_empty() || value.starts_with(' ')).then(|| (unquoted(name), value.trim()))
}

/// The names of a TOML key, without their quotes.
fn dotted(key: &str) -> Vec<String> {
    split_outside_quotes(key, &['.'])
        .into_iter()
        .map(unquoted)
        .collect()
}

fn unquoted(text: &str) -> String {
    let text = text.trim();
    let inside = |quote: char| text.strip_prefix(quote)?.strip_suffix(quote);
    if let Some(inside) = inside('"') {
        // The escapes the two formats share with JSON.
        return serde_json::from_str(text).unwrap_or_else(|_| inside.to_string());
    }
    inside('\'').unwrap_or(text).to_string()
}

/// A line without its comment and its outer spaces: what follows a `#` that
/// starts a word, outside quotes.
fn before_comment(line: &str) -> &str {
    let mut end = 0;
    for piece in split_outside_quotes(line, &['#']) {
        end += piece.len();
        if end == 0 || line[..end].ends_with(char::is_whitespace) {
            break;
        }
        end += 1;
    }
    line.get(..end).unwrap_or(line).trim()
}

/// The pieces of `text` between separators that are in no quotes and in no
/// brackets.
fn split_outside_quotes<'t>(text: &'t str, separators: &[char]) -> Vec<&'t str> {
    let (mut quote, mut is_escaped, mut brackets) = (None, false, 0usize);
    text.split(|c: char| {
        if let Some(open) = quote {
            if c == open && !is_escaped {
                quote = None;
            }
            is_escaped = open == '"' && c == '\\' && !is_escaped;
            return false;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '[' | '{' => brackets += 1,
            ']' | '}' => brackets = brackets.saturating_sub(1),
            _ => {}
        }
        brackets == 0 && separators.contains(&c)
    })
    .collect()
}

#[cfg(test)]
mod tests;
