//! Agents this build has no code for, known from the published files alone.
//!
//! The registry of supported agents, their transcript parsers and their
//! install locations are code: an agent nobody coded for would never be found
//! on a device. The signed agent-visibility params may name one
//! (`agent_install_markers`: files the product writes below a home). Such an
//! agent is listed like the others, reported as present when one of its
//! markers is there, and stopped by its published stop plan. Its sessions are
//! not read: nothing here parses a transcript. Its MCP servers and its
//! instruction files are read where the files say they are
//! (`agent_configuration_places`), below its own folder only
//! (`configuration`).
//!
//! Nobody measured such an agent in this build, so what a plan may do in its
//! name is narrower than for an agent the code knows, and decided here, in
//! code: a plan is data that changes without a release. An entry of its plans
//! counts only with evidence that names a product
//! ([`stop_entry_is_evidenced`], [`quarantine_entry_is_evidenced`]), never
//! for a program of everyday use, and a stop never takes a process of the
//! system account. The validator of the published files refuses what is
//! refused here; the two lists below are the same there.
//!
//! An agent the code knows ([`known_only_from_published_files`] is `false`)
//! is not read from here at all, whatever the files say of it.

use crate::agent_visibility_params::{
    self as params, AgentConfigurationJSON, AgentInstructionKind, AgentQuarantineEntryJSON,
    AgentSettingsFormat, AgentStopEntryJSON, DesktopPlatform, PlatformFoldersJSON,
};
use crate::supported_agents::SupportedAgentDefinition;
use std::path::{Path, PathBuf};

/// The most agents taken from the published files. The inventory a device
/// reports holds 32 agents; those the code knows come first.
const MAX_PUBLISHED_AGENTS: usize = 16;

/// Where the published agents come in a list of agents: after those the code
/// knows (the registry orders them from 10 up).
const SORT_ORDER: u32 = 900;

/// The most of each thing that is published of one agent's settings and
/// instruction files: lists of settings files, kinds of instruction places,
/// and the places of one list. Each place is looked up on every pass. An
/// agent that is over one of them is not read at all.
const MAX_MCP_LISTS: usize = 4;
const MAX_INSTRUCTION_LISTS: usize = 8;
const MAX_PLACES_PER_LIST: usize = 8;

/// The name of a place that stands for any one folder, and how often a place
/// may hold it.
pub(crate) const ANY_FOLDER: &str = "*";
const MAX_ANY_FOLDERS: usize = 2;

/// The longest place, in names and in characters.
const MAX_PLACE_NAMES: usize = 10;
const MAX_PLACE_CHARS: usize = 200;

/// The most names that lead to the list of MCP servers in a settings file,
/// and the longest.
const MAX_KEY_NAMES: usize = 3;
const MAX_KEY_CHARS: usize = 64;

/// Programs of everyday use that no published agent can be, by tool name
/// (lower case, no `.exe`): what a person works in, what guards the device,
/// what keeps its data. Stopping or locking one for an agent would harm the
/// person or the device. An application's helpers (`<name> helper ...`) are
/// covered by its name.
const ORDINARY_PROGRAMS: &[&str] = &[
    // Browsers.
    "arc",
    "brave",
    "brave browser",
    "brave-browser",
    "chrome",
    "chromium",
    "chromium-browser",
    "duckduckgo",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "google chrome",
    "google-chrome",
    "google-chrome-stable",
    "iexplore",
    "librewolf",
    "microsoft edge",
    "microsoft-edge",
    "microsoft-edge-stable",
    "msedge",
    "opera",
    "safari",
    "tor browser",
    "vivaldi",
    "vivaldi-bin",
    // Passwords and keys.
    "1password",
    "1password-browsersupport",
    "bitwarden",
    "dashlane",
    "enpass",
    "gnome-keyring-daemon",
    "gpg-agent",
    "keepass",
    "keepassxc",
    "keeper",
    "keeperpasswordmanager",
    "keychain access",
    "kwalletd5",
    "kwalletd6",
    "lastpass",
    "nordpass",
    "okta verify",
    "op",
    "passwords",
    "proton pass",
    "ssh-agent",
    // Security, device management, private networks.
    "anyconnect",
    "auditbeat",
    "auditd",
    "avast",
    "avastsvc",
    "avastui",
    "avgui",
    "avp",
    "bdservicehost",
    "bitdefender",
    "blockblock",
    "cbdefense",
    "cisco secure client",
    "clamd",
    "clamscan",
    "cloudflare warp",
    "com.crowdstrike.falcon.agent",
    "company portal",
    "cortex xdr",
    "csfalconcontainer",
    "csfalconservice",
    "cyserver",
    "cytray",
    "duo desktop",
    "egui",
    "ekrn",
    "elastic-agent",
    "elastic-endpoint",
    "falcon",
    "falcon-sensor",
    "falcond",
    "firewalld",
    "freshclam",
    "globalprotect",
    "intunemdmagent",
    "intunemdmdaemon",
    "jamf",
    "jamf protect",
    "jamfagent",
    "jamfdaemon",
    "jamfprotect",
    "kandji",
    "little snitch",
    "little snitch agent",
    "lulu",
    "malwarebytes",
    "mbam",
    "mbamservice",
    "mdatp",
    "microsoft defender",
    "msmpeng",
    "mssense",
    "nessusd",
    "nissrv",
    "nordvpn",
    "openvpn",
    "osqueryd",
    "ossec",
    "pangpa",
    "pangps",
    "protonvpn",
    "qualys-cloud-agent",
    "qualysagent",
    "santa",
    "santad",
    "savservice",
    "securityhealthservice",
    "sentinelagent",
    "sentinelctl",
    "sentineld",
    "sentinelone",
    "sophos",
    "sophosui",
    "tailscale",
    "tailscaled",
    "taniumclient",
    "velociraptor",
    "vpnagentd",
    "warp-svc",
    "wazuh-agentd",
    "wdavdaemon",
    "wireguard",
    "xagt",
    "zscaler",
    "zstunnel",
    // Backup and synchronisation.
    "acronis",
    "acronis true image",
    "arq",
    "arqagent",
    "backblaze",
    "backupd",
    "borg",
    "box",
    "bzserv",
    "bztransmit",
    "carbon copy cloner",
    "crashplan",
    "crashplanservice",
    "dropbox",
    "duplicati",
    "google drive",
    "googledrivefs",
    "nextcloud",
    "onedrive",
    "rclone",
    "restic",
    "superduper!",
    "syncthing",
    "time machine",
    "veeam",
    "veeamagent",
    // Messages, calls, mail, documents.
    "acrobat",
    "adobe acrobat",
    "calendar",
    "discord",
    "excel",
    "facetime",
    "finder",
    "keynote",
    "libreoffice",
    "mail",
    "messages",
    "microsoft excel",
    "microsoft outlook",
    "microsoft powerpoint",
    "microsoft teams",
    "microsoft word",
    "ms-teams",
    "notes",
    "notepad",
    "notion",
    "numbers",
    "obsidian",
    "olk",
    "onenote",
    "outlook",
    "pages",
    "photos",
    "powerpnt",
    "preview",
    "signal",
    "skype",
    "slack",
    "soffice",
    "soffice.bin",
    "spotify",
    "teams",
    "telegram",
    "textedit",
    "thunderbird",
    "vlc",
    "webex",
    "whatsapp",
    "winword",
    "zoom",
    "zoom.us",
    // Terminals, editors, tools of a developer's work.
    "alacritty",
    "android studio",
    "clion",
    "code",
    "code - insiders",
    "codium",
    "com.docker.backend",
    "containerd",
    "curl",
    "devenv",
    "docker",
    "docker desktop",
    "dockerd",
    "electron",
    "emacs",
    "ghostty",
    "git",
    "gnome-terminal",
    "gnome-terminal-server",
    "goland",
    "idea",
    "intellij idea",
    "iterm",
    "iterm2",
    "kitty",
    "konsole",
    "make",
    "mysqld",
    "nano",
    "nginx",
    "nvim",
    "openconsole",
    "podman",
    "postgres",
    "pycharm",
    "redis-server",
    "rider",
    "rsync",
    "rustrover",
    "ssh",
    "sublime text",
    "sublime_text",
    "terminal",
    "vim",
    "visual studio code",
    "vscodium",
    "webstorm",
    "wezterm",
    "wezterm-gui",
    "windowsterminal",
    "wt",
    "xcode",
    "xterm",
];

/// Directory and file names many products share, without a leading dot,
/// without an extension and without a version (`.nvm` is `nvm`,
/// `settings.json` is `settings`, `python3.12` is `python`). A place made of
/// these only says nothing of which product is there.
const SHARED_NAMES: &[&str] = &[
    // Where systems and people keep programs and files.
    "app",
    "appdata",
    "application support",
    "applications",
    "apps",
    "bin",
    "cache",
    "caches",
    "caskroom",
    "cellar",
    "containers",
    "contents",
    "data",
    "desktop",
    "dev",
    "documents",
    "downloads",
    "etc",
    "frameworks",
    "group containers",
    "helpers",
    "home",
    "homebrew",
    "launchagents",
    "lib",
    "libexec",
    "library",
    "linuxbrew",
    "local",
    "locallow",
    "macos",
    "microsoft",
    "opt",
    "preferences",
    "private",
    "program files",
    "program files (x86)",
    "programdata",
    "programs",
    "public",
    "resources",
    "roaming",
    "root",
    "run",
    "sbin",
    "scripts",
    "share",
    "shared",
    "snap",
    "start menu",
    "state",
    "system",
    "temp",
    "tmp",
    "users",
    "usr",
    "var",
    "volumes",
    "windows",
    "windowsapps",
    // Runtimes, package managers and their directories.
    "asdf",
    "bun",
    "bunx",
    "cargo",
    "deno",
    "dist-packages",
    "fnm",
    "global",
    "install",
    "java",
    "mise",
    "node",
    "node_modules",
    "nodejs",
    "npm",
    "npm-global",
    "npx",
    "_npx",
    "nvm",
    "pip",
    "pipx",
    "pnpm",
    "pyenv",
    "python",
    "ruby",
    "rustup",
    "site-packages",
    "uv",
    "uvx",
    "venv",
    "volta",
    "yarn",
    // Editors' own directories, and what any product has in its own.
    "agent",
    "agents",
    "build",
    "cli",
    "config",
    "current",
    "dist",
    "extensions",
    "git",
    "gitconfig",
    "index",
    "latest",
    "logs",
    "main",
    "plugins",
    "releases",
    "server",
    "sessions",
    "settings",
    "skills",
    "src",
    "ssh",
    "update",
    "user",
    "vendor",
    "versions",
    "vscode",
    "vscode-server",
];

/// The places of a home nothing is looked for in, as the first names of a
/// path (lower case): where a person keeps their own files, and where macOS
/// keeps those of each application and of the cloud drives. What lies there
/// is no sign of a product a person installed, and on macOS a look at it
/// asks them.
const PLACES_NOT_LOOKED_AT: &[&str] = &[
    "desktop",
    "documents",
    "downloads",
    "dropbox",
    "google drive",
    "icloud drive",
    "library/cloudstorage",
    "library/containers",
    "library/group containers",
    "library/mobile documents",
    "movies",
    "music",
    "onedrive",
    "pictures",
    "public",
    "videos",
];

/// File endings left out before a name is compared.
const FILE_ENDINGS: &[&str] = &[
    ".app", ".cjs", ".db", ".exe", ".js", ".json", ".jsonl", ".md", ".mjs", ".plist", ".py",
    ".sqlite", ".toml", ".yaml", ".yml",
];

/// Whether this build has no code for `agent_type`: it knows it from the
/// published files at most. Its plans are then read with the guards of this
/// module. What the registry says (a file fetched without a signature) does
/// not count.
pub fn known_only_from_published_files(agent_type: &str) -> bool {
    !crate::agent_transcripts::has_adapter(&agent_type.trim().to_ascii_lowercase())
}

/// Whether `name` (lower case, without `.exe`) is a program of everyday use,
/// or a helper of one.
pub(crate) fn is_ordinary_program(name: &str) -> bool {
    ORDINARY_PROGRAMS.iter().any(|ordinary| {
        name.strip_prefix(ordinary)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(" helper"))
    })
}

/// Whether `place`, a piece of a path written with `/`, names a product: one
/// of its names is neither a shared one nor that of an ordinary program. A
/// name the piece cuts off (no `/` before or after it) may be the start or
/// the end of a shared one, and then counts as shared.
pub(crate) fn names_a_product(place: &str) -> bool {
    let place = place.to_ascii_lowercase();
    let last = place.split('/').count() - 1;
    place.split('/').enumerate().any(|(index, whole)| {
        let name = whole.trim_start_matches(['.', '@']);
        let name = FILE_ENDINGS
            .iter()
            .find_map(|ending| name.strip_suffix(ending))
            .unwrap_or(name);
        let name = name.trim_end_matches(|c: char| {
            c.is_ascii_digit() || c == '.' || c == '-' || c == '_' || c == ' '
        });
        let (cut_before, cut_after) = (index == 0, index == last);
        name.chars().count() >= 3
            && !is_ordinary_program(name)
            && !SHARED_NAMES.iter().chain(ORDINARY_PROGRAMS).any(|listed| {
                match (cut_before, cut_after) {
                    (false, false) => *listed == name,
                    (false, true) => listed.starts_with(name),
                    (true, false) => listed.ends_with(name),
                    (true, true) => listed.contains(name),
                }
            })
    })
}

/// Whether an entry of a published agent's stop plan may be used: it asks for
/// evidence, every piece of it names a product (one is enough to recognise a
/// process), and it names no ordinary program. Beside what every entry is
/// held to (`process_control`).
pub fn stop_entry_is_evidenced(entry: &AgentStopEntryJSON) -> bool {
    let evidence = || {
        entry
            .path_needles
            .iter()
            .chain(&entry.script_needles)
            .chain(&entry.titles)
    };
    evidence().next().is_some()
        && entry
            .path_needles
            .iter()
            .chain(&entry.script_needles)
            .all(|needle| names_a_product(needle))
        // A title is a whole name.
        && entry
            .titles
            .iter()
            .all(|title| names_a_product(&format!("/{title}/")))
        && !entry.names.iter().any(|name| is_ordinary_program(name))
}

/// Whether an entry of a published agent's quarantine plan may be used: every
/// needle the real path is held to names a product, and neither a command nor
/// the file of a path is an ordinary program.
pub fn quarantine_entry_is_evidenced(entry: &AgentQuarantineEntryJSON) -> bool {
    let is_ordinary = |file: &str| {
        let name = file.trim().to_ascii_lowercase().replace('\\', "/");
        let name = name.rsplit('/').next().unwrap_or_default();
        is_ordinary_program(name.strip_suffix(".exe").unwrap_or(name))
    };
    !entry.needles.is_empty()
        && entry.needles.iter().all(|needle| names_a_product(needle))
        && !entry
            .paths
            .iter()
            .chain(&entry.commands)
            .any(|file| is_ordinary(file))
}

/// Whether an agent may be published under `agent_type`: a slug as every
/// list writes it, and not `host`, which the policies read as the device.
pub(crate) fn is_a_slug(agent_type: &str) -> bool {
    (2..=40).contains(&agent_type.len())
        && agent_type
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && agent_type != "host"
}

/// Whether `marker` can say that a product is installed: a place below the
/// home, written with `/`, without a step up or a wildcard, outside the
/// places nothing is looked for in, that names a product. A shared directory
/// (`.config`, `Library/Application Support`) is on every device.
pub(crate) fn is_a_marker(marker: &str) -> bool {
    let lowered = format!("{}/", marker.to_ascii_lowercase());
    !marker.is_empty()
        && marker.trim() == marker
        && !marker.starts_with('~')
        && !marker.contains(['\\', ':', '*', '?'])
        && !marker.contains(char::is_control)
        && marker
            .split('/')
            .all(|name| !name.is_empty() && name != "." && name != "..")
        && !PLACES_NOT_LOOKED_AT.iter().any(|place| {
            lowered
                .strip_prefix(place)
                .is_some_and(|rest| rest.starts_with('/'))
        })
        && names_a_product(&format!("/{marker}/"))
}

/// The folder of the product a marker belongs to: its first names, up to the
/// one that names a product (`.example` for `.example/bin/example`).
fn product_folder(marker: &str) -> Option<&str> {
    marker
        .match_indices('/')
        .map(|(end, _)| &marker[..end])
        .chain([marker])
        .find(|folder| names_a_product(&format!("/{folder}/")))
}

/// Whether `place` is one `agent_type` keeps files of its own at: a place
/// below the home, held to what a marker is held to, in the folder of the
/// product one of its `markers` belongs to, and not in a folder that is
/// another agent's. `*` stands for one folder, below that.
fn is_a_place_of(agent_type: &str, place: &str, markers: &[String]) -> bool {
    let names: Vec<&str> = place.split('/').collect();
    let fixed = names.iter().take_while(|name| **name != ANY_FOLDER).count();
    let fixed = names[..fixed].join("/");
    let is_below = |folder: &str| {
        fixed
            .strip_prefix(folder)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    place.chars().count() <= MAX_PLACE_CHARS
        && names.len() <= MAX_PLACE_NAMES
        && names.last() != Some(&ANY_FOLDER)
        && names.iter().filter(|name| **name == ANY_FOLDER).count() <= MAX_ANY_FOLDERS
        && names
            .iter()
            .filter(|name| **name != ANY_FOLDER)
            .all(|name| is_a_name(name))
        && is_a_marker(&fixed)
        && markers
            .iter()
            .filter_map(|marker| product_folder(marker))
            .any(is_below)
        && !fixed.split('/').any(|name| {
            params::observed_instruction_config_directory_agent(name)
                .is_some_and(|owner| owner != agent_type)
        })
}

/// Whether `name` is the name of a file or a folder on every platform, as it
/// is written: Windows drops a dot or a space at the end, and reads the rest
/// of these as something else than a name.
fn is_a_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with(['.', ' '])
        && !name.contains(['\\', ':', '*', '?', '"', '<', '>', '|'])
        && !name.contains(char::is_control)
}

/// Whether `key` can lead to a list in a file of `format`: one or a few
/// names, which TOML and YAML write without quotes.
fn is_a_key(format: AgentSettingsFormat, key: &[String]) -> bool {
    let most = match format {
        AgentSettingsFormat::Json | AgentSettingsFormat::Toml => MAX_KEY_NAMES,
        AgentSettingsFormat::Yaml => 1,
    };
    (1..=most).contains(&key.len())
        && key.iter().all(|name| {
            (1..=MAX_KEY_CHARS).contains(&name.chars().count())
                && !name.contains(char::is_control)
                && (format == AgentSettingsFormat::Json
                    || name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        })
}

/// The files of the published markers of `agent_type` below `home`, on this
/// platform. Empty for an agent the code knows, for one the files do not
/// list, and off the desktop.
pub(crate) fn install_markers(agent_type: &str, home: &Path) -> Vec<PathBuf> {
    if !known_only_from_published_files(agent_type) {
        return Vec::new();
    }
    params::agent_install_markers()
        .get(agent_type)
        .map(params::AgentInstallMarkersJSON::for_this_platform)
        .unwrap_or_default()
        .iter()
        .map(|marker| home.join(marker))
        .collect()
}

/// Whether a file or directory a published marker names is there with
/// content. It is looked at and never opened.
pub(crate) fn is_installed(agent_type: &str, home: &Path) -> bool {
    install_markers(agent_type, home)
        .iter()
        .any(|marker| crate::supported_agents::marker_has_content(marker))
}

/// What the published files say of the settings and the instruction files of
/// an agent, judged: the places that may be read, below the home.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Configuration {
    pub(crate) mcp_servers: Vec<McpServersPlace>,
    /// Folders laid out as the known agents lay out theirs.
    pub(crate) instruction_roots: Vec<String>,
    /// Documents, or folders of documents, of one kind.
    pub(crate) instruction_files: Vec<(String, AgentInstructionKind)>,
    /// The published places that are not read, of the settings files and of
    /// the instruction files. One empty place: nothing of what is published
    /// of this agent is.
    pub(crate) refused_settings: Vec<String>,
    pub(crate) refused_instructions: Vec<String>,
}

/// A settings file that lists MCP servers.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct McpServersPlace {
    pub(crate) place: String,
    pub(crate) format: AgentSettingsFormat,
    pub(crate) key: Vec<String>,
}

/// Where `agent_type` keeps its MCP servers and its instruction files on
/// `platform`. `None` for an agent the code knows, which has a reader of its
/// own, and for one the published files do not describe.
pub(crate) fn configuration(agent_type: &str, platform: DesktopPlatform) -> Option<Configuration> {
    if !known_only_from_published_files(agent_type) {
        return None;
    }
    let published = params::agent_configuration(agent_type)?;
    let markers = params::agent_install_markers()
        .get(agent_type)
        .map(|markers| markers.for_platform(platform))
        .unwrap_or_default();
    Some(judged(agent_type, &published, &markers, platform))
}

/// [`configuration`] of `published`, for an agent with these `markers`.
pub(crate) fn judged(
    agent_type: &str,
    published: &AgentConfigurationJSON,
    markers: &[String],
    platform: DesktopPlatform,
) -> Configuration {
    let is_long = |places: &PlatformFoldersJSON| {
        [
            &places.common,
            &places.macos,
            &places.linux,
            &places.windows,
        ]
        .iter()
        .any(|list| list.len() > MAX_PLACES_PER_LIST)
    };
    if published.mcp_servers.len() > MAX_MCP_LISTS
        || published.instruction_files.len() > MAX_INSTRUCTION_LISTS
        || published
            .mcp_servers
            .iter()
            .any(|list| is_long(&list.files))
        || published
            .instruction_files
            .iter()
            .any(|list| is_long(&list.places))
        || is_long(&published.instruction_roots)
    {
        return Configuration {
            refused_settings: vec![String::new()],
            refused_instructions: vec![String::new()],
            ..Configuration::default()
        };
    }

    let mut judged = Configuration::default();
    let is_taken = |place: &str| is_a_place_of(agent_type, place, markers);
    for list in &published.mcp_servers {
        let has_a_key = is_a_key(list.format, &list.key);
        for place in list.files.on(platform).map(str::to_string) {
            if has_a_key && is_taken(&place) {
                judged.mcp_servers.push(McpServersPlace {
                    place,
                    format: list.format,
                    key: list.key.clone(),
                });
            } else {
                judged.refused_settings.push(place);
            }
        }
    }
    for place in published.instruction_roots.on(platform) {
        if is_taken(place) {
            judged.instruction_roots.push(place.to_string());
        } else {
            judged.refused_instructions.push(place.to_string());
        }
    }
    for list in &published.instruction_files {
        for place in list.places.on(platform) {
            if is_taken(place) {
                judged
                    .instruction_files
                    .push((place.to_string(), list.kind));
            } else {
                judged.refused_instructions.push(place.to_string());
            }
        }
    }
    judged
}

/// The agent the published files describe whose instruction files `path` is
/// one of, and the path below the home. The home is known by its form
/// (`/Users/<name>`, `/home/<name>`, `/root`, `C:\Users\<name>`): the path
/// comes from an agent's records, and is not looked at.
pub fn owner_of_instruction_path(path: &str) -> Option<(String, String)> {
    let path = path.replace('\\', "/");
    let names: Vec<&str> = path.split('/').filter(|name| !name.is_empty()).collect();
    let names = match names.as_slice() {
        [drive, rest @ ..] if drive.len() == 2 && drive.ends_with(':') => rest,
        all => all,
    };
    let below_home = match names {
        [parent, _, rest @ ..]
            if parent.eq_ignore_ascii_case("users") || parent.eq_ignore_ascii_case("home") =>
        {
            rest
        }
        ["root", rest @ ..] => rest,
        _ => return None,
    };
    described_agents()
        .into_iter()
        .find(|agent_type| {
            DesktopPlatform::ALL.iter().any(|platform| {
                configuration(agent_type, *platform)
                    .is_some_and(|described| described.holds_an_instruction(below_home))
            })
        })
        .map(|agent_type| (agent_type, below_home.join("/")))
}

/// The agents listed from the published files only whose settings or
/// instruction files they describe.
pub fn described_agents() -> Vec<String> {
    let described = params::configured_agents();
    if described.is_empty() {
        return Vec::new();
    }
    definitions()
        .into_iter()
        .map(|agent| agent.agent_type)
        .filter(|agent_type| described.contains(agent_type))
        .collect()
}

impl Configuration {
    /// Whether `names`, a path below a home, lies at or below one of the
    /// instruction places.
    pub(crate) fn holds_an_instruction(&self, names: &[&str]) -> bool {
        self.instruction_roots
            .iter()
            .chain(self.instruction_files.iter().map(|(place, _)| place))
            .any(|place| {
                let place: Vec<&str> = place.split('/').collect();
                place.len() <= names.len()
                    && place
                        .iter()
                        .zip(names)
                        .all(|(wanted, name)| *wanted == ANY_FOLDER || wanted == name)
            })
    }
}

/// Whether the published files name `agent_type` no more: an agent this build
/// has no code for, and a file in force that does not list it. What a device
/// remembers of it (that it is present) is then about nothing. The embedded
/// copy says nothing of it either way: it can be older than the published
/// file, and it is in force from every start until that file is read.
pub fn is_withdrawn(agent_type: &str) -> bool {
    known_only_from_published_files(agent_type)
        && !params::is_embedded_copy()
        && !params::agent_install_markers().contains_key(agent_type)
}

/// The name shown for `agent_type`: the published one, else the slug in
/// words (`my_agent`: "My Agent").
fn display_name(agent_type: &str) -> String {
    let published = params::workspace_attribution();
    let labels = &published.workspace_attribution.agent_labels;
    match labels.get(agent_type).map(|name| name.trim()) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => agent_type
            .split('_')
            .filter(|word| !word.is_empty())
            .map(|word| word[..1].to_ascii_uppercase() + &word[1..])
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// The agents the published files add to those this build has code for, on
/// this platform: observed on disk only, without a plugin, an MCP
/// configuration or an icon.
pub(crate) fn definitions() -> Vec<SupportedAgentDefinition> {
    params::agent_install_markers()
        .iter()
        .filter(|(agent_type, markers)| {
            known_only_from_published_files(agent_type) && !markers.for_this_platform().is_empty()
        })
        .take(MAX_PUBLISHED_AGENTS)
        .map(|(agent_type, _)| {
            let name = display_name(agent_type);
            SupportedAgentDefinition::observed_only(
                agent_type,
                &name,
                &format!("{name}, detected on disk. Its sessions are not read. No plugin."),
                SORT_ORDER,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
