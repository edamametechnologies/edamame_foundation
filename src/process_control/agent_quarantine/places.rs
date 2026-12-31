//! What a quarantine plan may name, and what is never locked whatever a plan
//! says: decisions over names and paths, the same on every platform.

use crate::agent_visibility_params::{
    AgentQuarantineEntryJSON, AgentStopPlanJSON, DesktopPlatform,
};
use crate::process_control::agent_stop::{is_own_program, may_name};
use crate::vuln_detector_params;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Programs many others share, by their name without a version (`python3.12`
/// is `python`): locking one would stop programs that are not the agent.
/// Beside the published list of script runtimes, which changes without a
/// release: what is never locked is decided here.
const SHARED_PROGRAMS: &[&str] = &[
    // Language runtimes.
    "node",
    "nodejs",
    "bun",
    "bunx",
    "deno",
    "python",
    "pythonw",
    "pypy",
    "py",
    "ruby",
    "irb",
    "java",
    "javaw",
    "perl",
    "php",
    "lua",
    "luajit",
    "julia",
    "dotnet",
    "mono",
    "electron",
    "erl",
    "elixir",
    "escript",
    "osascript",
    "wscript",
    "cscript",
    "mshta",
    "rundll",
    "tsx",
    "ts-node",
    // Shells the stop's list does not hold, and what starts other programs.
    "ash",
    "mksh",
    "nu",
    "elvish",
    "xonsh",
    "busybox",
    "toybox",
    "coreutils",
    "env",
    "xargs",
    "doas",
    "pkexec",
    "nohup",
    "setsid",
    "launchctl",
    "systemctl",
    "open",
    "xdg-open",
    "explorer",
    // Package managers and what runs a package.
    "npm",
    "npx",
    "pnpm",
    "pnpx",
    "yarn",
    "corepack",
    "pip",
    "pipx",
    "uv",
    "uvx",
    "poetry",
    "conda",
    "mamba",
    "gem",
    "bundle",
    "cargo",
    "rustup",
    "go",
    "brew",
    "volta",
    "fnm",
    "nvm",
    "asdf",
    "mise",
    "docker",
    "podman",
    // Tools of the user's work.
    "git",
    "gh",
    "curl",
    "wget",
    "ssh",
    "scp",
    "make",
    "code",
];

/// Folder names many products share. A piece of evidence made of these only
/// is in the paths of programs that are not the agent's.
const SHARED_FOLDERS: &[&str] = &[
    "applications",
    "contents",
    "macos",
    "resources",
    "frameworks",
    "helpers",
    "library",
    "application support",
    "system",
    "volumes",
    "users",
    "home",
    "root",
    "shared",
    "public",
    "usr",
    "local",
    ".local",
    "opt",
    "bin",
    "sbin",
    "lib",
    "lib64",
    "libexec",
    "share",
    "etc",
    "var",
    "tmp",
    "private",
    "homebrew",
    "linuxbrew",
    ".linuxbrew",
    "cellar",
    "caskroom",
    "node_modules",
    ".bin",
    "versions",
    "version",
    "current",
    "latest",
    "dist",
    "vendor",
    "app",
    "apps",
    "program files",
    "program files (x86)",
    "programdata",
    "windowsapps",
    "windows",
    "system32",
    "appdata",
    "roaming",
    "programs",
    "npm",
    ".npm",
    ".npm-global",
    ".nvm",
    ".bun",
    ".cargo",
    ".config",
    ".cache",
    "install",
    "global",
    "site-packages",
    "python",
    "node",
    "scripts",
    "extensions",
];

/// The shortest evidence: a shorter text is in unrelated paths.
const SHORTEST_NEEDLE: usize = 6;

/// The most folders of a place that may be written with a wildcard.
const MAX_WILDCARD_FOLDERS: usize = 2;
/// The most entries looked at in one folder, and the most paths one place
/// gives: a folder with more is told as not read whole.
pub(super) const MAX_FOLDER_ENTRIES: usize = 4_096;
const MAX_PLACE_PATHS: usize = 4_096;
const TOO_MANY_PATHS: &str = "the place names more files than are looked at";
/// The most entries looked at below the folder of one package, and below
/// those of one agent, for the other names of its programs.
#[cfg(unix)]
pub(super) const MAX_PACKAGE_ENTRIES: usize = 4_096;
#[cfg(unix)]
pub(super) const MAX_PACKAGES_ENTRIES: usize = 65_536;

/// The file name of a program as it is compared: lower case, without `.exe`.
pub(super) fn program_name(path: &str) -> String {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    name.strip_suffix(".exe").unwrap_or(name).to_string()
}

/// The file a command of a plan is, in a folder of programs. On Windows only
/// the program itself: npm puts scripts beside it under the same name, which
/// are not programs the system starts.
pub(super) fn command_file(command: &str, platform: DesktopPlatform) -> String {
    if platform == DesktopPlatform::Windows && !command.to_ascii_lowercase().ends_with(".exe") {
        format!("{command}.exe")
    } else {
        command.to_string()
    }
}

/// `name` without its version: `python3.12`, `node-v22.1`, `java-17` are
/// `python`, `node`, `java`.
fn without_version(name: &str) -> &str {
    let first = name.split(['-', '_', '.', ' ']).next().unwrap_or(name);
    first.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// Whether `name` (as [`program_name`] gives it) is a program others share:
/// a runtime, a shell, a package manager.
pub(super) fn is_shared_program(name: &str) -> bool {
    let whole = name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'));
    [name, whole, without_version(name)].iter().any(|name| {
        SHARED_PROGRAMS.contains(name)
            || vuln_detector_params::is_script_runtime_basename(name)
            || (!name.is_empty() && !may_name(name) && name.chars().count() >= 2)
    })
}

/// Whether a plan may name the program `name` to lock: never a runtime, a
/// shell, a system or session program, a program of ours.
fn may_lock_name(name: &str) -> bool {
    let name = program_name(name);
    may_name(&name) && !is_shared_program(&name)
}

/// Whether `needle` is evidence of one product: a piece of a path from a
/// separator on, that names more than folders many products share. One
/// written from `/usr/` on names a whole place there.
fn is_evidence(needle: &str) -> bool {
    needle.starts_with('/')
        && !needle.contains(['*', '?', '\\'])
        && !needle.contains("/../")
        && needle.chars().count() >= SHORTEST_NEEDLE
        && needle.split('/').any(names_a_product)
        && (!needle.starts_with(USR) || under(needle, NOT_THE_SYSTEMS) || is_a_packages(needle))
}

/// Whether the name of a folder is one product's: not one that many share,
/// and not a version alone.
fn names_a_product(folder: &str) -> bool {
    !folder.is_empty()
        && !SHARED_FOLDERS.contains(&folder)
        && !folder.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Whether `needle` is written in full from `/usr/` on and names what a
/// Linux package installs for one product: the product's own folder, up to a
/// `/`, or its one program in `/usr/bin`.
fn is_a_packages(needle: &str) -> bool {
    if let Some(name) = needle.strip_prefix(PACKAGED_PROGRAMS) {
        return !name.contains('/') && may_lock_name(name);
    }
    needle.ends_with('/')
        && PACKAGED_FOLDERS.iter().any(|folder| {
            needle
                .strip_prefix(folder)
                .and_then(|rest| rest.split('/').next())
                .is_some_and(|own| {
                    names_a_product(own)
                        && !SYSTEM_FOLDERS.contains(&own)
                        && !own.contains("-linux-")
                        && !is_shared_program(own)
                })
        })
}

fn under(path: &str, folders: &[&str]) -> bool {
    folders.iter().any(|folder| path.starts_with(folder))
}

/// Whether `place` is a full path (or one under the home, `~/...`) without a
/// step up, and with few wildcards.
fn is_a_place(place: &str) -> bool {
    let rest = match place.strip_prefix("~/") {
        Some(rest) => rest,
        None => match place.strip_prefix('/') {
            Some(rest) => rest,
            None => match place.get(1..3) {
                Some(":/") if place.starts_with(|c: char| c.is_ascii_alphabetic()) => &place[3..],
                _ => return false,
            },
        },
    };
    !place.contains(['\\', '\0', '?'])
        && !rest.is_empty()
        && rest
            .split('/')
            .all(|folder| !folder.is_empty() && folder != "." && folder != "..")
        && rest
            .split('/')
            .filter(|folder| folder.contains('*'))
            .count()
            <= MAX_WILDCARD_FOLDERS
        && !rest.split('/').next().unwrap_or_default().contains('*')
}

/// Whether an entry can be used as published. One that cannot is left out
/// whole: an entry that lost a piece of evidence would take other programs
/// for the agent's.
pub(super) fn entry_is_sound(entry: &AgentQuarantineEntryJSON) -> bool {
    !(entry.paths.is_empty() && entry.commands.is_empty())
        && !entry.needles.is_empty()
        && entry.needles.iter().all(|needle| is_evidence(needle))
        && entry.paths.iter().all(|place| {
            is_a_place(place) && {
                // The file's own name, unless it is any name in the folder.
                let name = place.rsplit('/').next().unwrap_or_default();
                name.contains('*') || may_lock_name(name)
            }
        })
        && entry
            .commands
            .iter()
            .all(|name| !name.contains(['/', '\\', '*', '?', ':', '~']) && may_lock_name(name))
}

/// A path as evidence and refusals are read in: lower case, with `/`,
/// without the prefixes a system puts before a full path.
pub(super) fn comparable(path: &str) -> String {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let path = path.strip_prefix("//?/").unwrap_or(&path);
    let path = path
        .strip_prefix("/system/volumes/data")
        .filter(|rest| rest.starts_with('/'))
        .unwrap_or(path);
    path.to_string()
}

/// Whether the real path `path` is below `folder`, which is one as well.
pub(super) fn is_in(path: &str, folder: &Path) -> bool {
    let folder = comparable(&folder.to_string_lossy());
    let rest = comparable(path);
    let rest = rest.strip_prefix(folder.trim_end_matches('/'));
    rest.is_some_and(|rest| rest.starts_with('/'))
}

/// Whether the real path `path` holds one of `needles`. One written from
/// `/usr/` on is the start of the path, and a program in `/usr/bin` is the
/// whole of it: `/usr/bin/tool` says nothing of `/usr/bin/tool-other`.
pub(super) fn holds_evidence(path: &str, needles: &[String]) -> bool {
    let path = comparable(path);
    needles.iter().any(|needle| {
        if needle.starts_with(PACKAGED_PROGRAMS) {
            path == *needle
        } else if needle.starts_with(USR) {
            path.starts_with(needle.as_str())
        } else {
            path.contains(needle.as_str())
        }
    })
}

/// The folders the evidence names in the real path `path`: up to the end of
/// each piece of evidence that ends with a folder. A package has the names of
/// its program there.
#[cfg(any(unix, test))]
pub(super) fn evidence_folders(path: &str, needles: &[String]) -> Vec<PathBuf> {
    let compared = comparable(path);
    // What the comparison leaves out is at the start.
    let left_out = path.len() - compared.len();
    let mut folders: Vec<PathBuf> = needles
        .iter()
        .filter(|needle| needle.ends_with('/'))
        .filter_map(|needle| Some(compared.find(needle.as_str())? + needle.len()))
        .filter_map(|end| path.get(..left_out + end).map(PathBuf::from))
        .collect();
    folders.sort();
    folders.dedup();
    folders
}

const MACOS_SYSTEM: &[&str] = &[
    "/system/",
    "/bin/",
    "/sbin/",
    "/usr/",
    "/etc/",
    "/dev/",
    "/library/apple/",
    "/private/etc/",
    "/private/var/db/",
];
const LINUX_SYSTEM: &[&str] = &[
    "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/usr/", "/etc/", "/boot/",
    "/dev/", "/proc/", "/sys/", "/run/",
];
/// Where programs that are not the system's are installed below `/usr`: what
/// the administrator installs, and the packages npm installs for everyone.
const NOT_THE_SYSTEMS: &[&str] = &["/usr/local/", "/usr/lib/node_modules/"];

const USR: &str = "/usr/";
/// Where a Linux package puts the folder of its product, beside those of
/// the system, and where it puts a program that is one file.
const PACKAGED_FOLDERS: &[&str] = &["/usr/share/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/"];
const PACKAGED_PROGRAMS: &str = "/usr/bin/";
/// Folders there that are the system's or hold what many programs use.
/// Beside [`SHARED_FOLDERS`], the names of shared programs (`python3`,
/// `git-core`, `systemd`) and the folder of the machine's architecture.
const SYSTEM_FOLDERS: &[&str] = &[
    "applications",
    "apt",
    "cargo",
    "cups",
    "dbus-1.0",
    "debug",
    "dpkg",
    "firmware",
    "flatpak",
    "games",
    "gcc",
    "gnome-shell",
    "gvfs",
    "jvm",
    "kernel",
    "modules",
    "openssh",
    "packagekit",
    "pam.d",
    "polkit-1",
    "rpm",
    "rustlib",
    "security",
    "snapd",
    "ssl",
    "udev",
    "xorg",
];

/// Where the commands of the system are, and beside them those a package or
/// an administrator puts there: one folder for the programs of everybody.
const COMMAND_FOLDERS: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/bin/",
    "/sbin/",
];

/// The programs an agent's stop plan knows by their own name. A runtime it
/// tells by the script it runs, or by its title, is not one of them: every
/// other program that runs on it is that very file.
pub(super) fn own_names(plan: &AgentStopPlanJSON, platform: DesktopPlatform) -> Vec<String> {
    plan.separable
        .iter()
        .chain(&plan.host)
        .filter(|entry| entry.applies_to(platform))
        .filter(|entry| entry.script_needles.is_empty() && entry.titles.is_empty())
        .flat_map(|entry| &entry.names)
        .map(|name| program_name(name))
        .collect()
}

/// Whether the real path `path` is a command beside those of the system that
/// is not one of `own_names`. The evidence alone does not tell there: a piece
/// of the path of one command is in the path of the others.
pub(super) fn is_another_command(path: &str, own_names: &[String]) -> bool {
    let path = comparable(path);
    COMMAND_FOLDERS
        .iter()
        .filter_map(|folder| path.strip_prefix(folder))
        .any(|name| !name.contains('/') && !own_names.contains(&program_name(name)))
}

/// Whether the real path `path` is a place of the operating system. On Linux
/// a package installs below `/usr` too: what `needles` name there in full is
/// the product's (see [`is_a_packages`]).
pub(super) fn is_system_place(path: &str, platform: DesktopPlatform, needles: &[String]) -> bool {
    let path = comparable(path);
    match platform {
        DesktopPlatform::Macos => under(&path, MACOS_SYSTEM) && !under(&path, NOT_THE_SYSTEMS),
        DesktopPlatform::Linux => {
            under(&path, LINUX_SYSTEM)
                && !under(&path, NOT_THE_SYSTEMS)
                && !needles.iter().any(|needle| {
                    is_a_packages(needle) && holds_evidence(&path, std::slice::from_ref(needle))
                })
        }
        DesktopPlatform::Windows => {
            let on_a_drive = path.get(1..3) == Some(":/");
            // A share of another machine, or a path the system did not name
            // by its drive, is not looked at further.
            !on_a_drive
                || path
                    .get(2..)
                    .is_some_and(|rest| rest.starts_with("/windows/"))
                || windows_folder().is_some_and(|folder| {
                    path.starts_with(&format!("{}/", folder.trim_end_matches('/')))
                })
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_folder() -> Option<String> {
    let folder = comparable(&crate::account_session::windows_dir().to_string_lossy());
    (!folder.is_empty()).then_some(folder)
}

#[cfg(not(target_os = "windows"))]
fn windows_folder() -> Option<String> {
    None
}

/// Why the program at the real path `path` is never locked for an agent
/// with this evidence and these programs of its own ([`own_names`]); `None`
/// when nothing speaks against it.
pub(super) fn refusal(
    path: &str,
    platform: DesktopPlatform,
    needles: &[String],
    own_names: &[String],
    own_image: Option<&str>,
) -> Option<&'static str> {
    let name = program_name(path);
    if is_own_program(path, own_image) {
        Some("a program of EDAMAME")
    } else if is_shared_program(&name) {
        Some("a runtime, a shell or a tool other programs share")
    } else if is_system_place(path, platform, needles) {
        Some("a program of the operating system")
    } else if is_another_command(path, own_names) {
        Some(ANOTHER_COMMAND)
    } else if !holds_evidence(path, needles) {
        Some(NOT_THE_AGENTS)
    } else {
        None
    }
}

/// The refusal of a command the agent's stop plan does not know.
pub(super) const ANOTHER_COMMAND: &str =
    "a command beside those of the system that is not known to be this agent's";

/// The refusal of a file at a place of the plan that is not the agent's.
pub(super) const NOT_THE_AGENTS: &str = "its real path holds none of the evidence of this agent";

/// The paths a place names, and the folders on the way that could not be read
/// whole: what is there and not among the paths is not known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Expanded {
    pub paths: Vec<PathBuf>,
    /// Each folder with the reason.
    pub unread: Vec<(PathBuf, String)>,
}

impl Expanded {
    fn not_read(&mut self, folder: &Path, reason: impl Into<String>) {
        self.unread.push((folder.to_path_buf(), reason.into()));
    }
}

/// The files `place` names for the user of `home`: the place itself, or,
/// where it has wildcards, what is there that matches. A folder that is not
/// there holds nothing; one that is there and cannot be read, or has more in
/// it than is looked at, is among the unread.
pub(super) fn expand(place: &str, home: &Path) -> Expanded {
    let (start, rest) = match place.strip_prefix("~/") {
        Some(rest) => (home.to_path_buf(), rest),
        None => match place.strip_prefix('/') {
            Some(rest) => (PathBuf::from("/"), rest),
            None => (PathBuf::from(&place[..3]), &place[3..]),
        },
    };
    let mut found = Expanded {
        paths: vec![start],
        unread: Vec::new(),
    };
    for folder in rest.split('/') {
        if !folder.contains('*') {
            for path in &mut found.paths {
                path.push(folder);
            }
            continue;
        }
        for parent in std::mem::take(&mut found.paths) {
            matching_entries(&parent, folder, &mut found);
            if found.paths.len() > MAX_PLACE_PATHS {
                found.paths.truncate(MAX_PLACE_PATHS);
                found.not_read(&parent, TOO_MANY_PATHS);
                break;
            }
        }
    }
    found
}

/// Adds the entries of `folder` whose name matches `pattern`, in name order.
/// The links on the way to the folder are resolved first, then the real
/// folder is read as itself.
fn matching_entries(folder: &Path, pattern: &str, found: &mut Expanded) {
    let listed = super::program::resolve(folder)
        .and_then(|real| super::program::names(&real, MAX_FOLDER_ENTRIES));
    let listed = match listed {
        Ok(listed) => listed,
        Err(error) => {
            return match error.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {}
                _ => found.not_read(folder, error.to_string()),
            }
        }
    };
    let mut names: Vec<OsString> = listed
        .names
        .into_iter()
        .filter(|name| matches(pattern, &name.to_string_lossy()))
        .collect();
    let matching = names.len();
    names.retain(|name| name.to_str().is_some());
    if names.len() < matching {
        found.not_read(folder, "a name in it is not text");
    }
    if let Some(reason) = listed.cut_off {
        found.not_read(folder, reason);
    }
    names.sort();
    found
        .paths
        .extend(names.into_iter().map(|name| folder.join(name)));
}

/// Whether `name` is `pattern`, where `*` stands for any text. A name that
/// starts with a dot matches only a pattern that does.
pub(in crate::process_control) fn matches(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let pieces: Vec<&str> = pattern.split('*').collect();
    let (Some(first), Some(last)) = (pieces.first(), pieces.last()) else {
        return false;
    };
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    if pieces.len() == 1 {
        return rest.is_empty();
    }
    for piece in &pieces[1..pieces.len() - 1] {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Whether a file with several names (hard links) may be the agent's alone:
/// it belongs to the user the request is for, who could change it anyway, or
/// to the system account, and then no name of it is in anybody's home, where
/// that user could have put it.
#[cfg(any(unix, test))]
pub(super) fn is_one_owners(owner: u32, home_owner: u32, in_a_home: bool) -> bool {
    owner == home_owner || (owner == 0 && !in_a_home)
}

/// Whether one of `names` is in one of `homes`.
#[cfg(any(unix, test))]
pub(super) fn any_in_a_home(names: &[String], homes: &[PathBuf]) -> bool {
    homes
        .iter()
        .filter(|home| home.as_path() != Path::new("/"))
        .any(|home| names.iter().any(|name| Path::new(name).starts_with(home)))
}

/// The same on Windows, by the names alone: all of them in the profile of the
/// user the request is for, or none in any profile.
#[cfg(any(target_os = "windows", test))]
pub(super) fn are_in_one_profile(names: &[String], home: &Path) -> bool {
    let names: Vec<String> = names.iter().map(|name| comparable(name)).collect();
    let home = comparable(&home.to_string_lossy());
    let home = home.trim_end_matches('/');
    let own = format!("{home}/");
    let profiles = home.rfind('/').map(|end| &home[..=end]);
    names.iter().all(|name| name.starts_with(&own))
        || profiles.is_some_and(|folder| !names.iter().any(|name| name.starts_with(folder)))
}

/// The folders where a plan names programs installed for every user, compared
/// as paths are: the one of each place outside the homes, up to its first
/// wildcard, and, when it has commands, what each folder of programs outside
/// the homes belongs to (`/usr/local/` for `/usr/local/bin`): a package puts
/// its command there and its files beside it.
#[cfg(any(unix, test))]
pub(super) fn folders_for_everybody(
    entry: &AgentQuarantineEntryJSON,
    folders_of_commands: &[String],
) -> Vec<String> {
    let of_places = entry
        .paths
        .iter()
        .filter(|place| !place.starts_with("~/"))
        .filter_map(|place| {
            let literal = place.split('*').next().unwrap_or_default();
            literal.rfind('/').map(|end| &literal[..=end])
        });
    let of_commands = folders_of_commands
        .iter()
        .filter(|folder| !entry.commands.is_empty() && !folder.starts_with("~/"))
        .filter(|folder| !folder.contains('*'))
        .map(|folder| folder.strip_suffix("/bin").unwrap_or(folder));
    of_places
        .chain(of_commands)
        .map(|folder| format!("{}/", comparable(folder).trim_end_matches('/')))
        // The root alone names no place.
        .filter(|folder| folder != "/")
        .collect()
}

/// Whether the real path `path` is in one of these folders.
#[cfg(any(unix, test))]
pub(super) fn is_for_everybody(path: &str, folders: &[String]) -> bool {
    let path = comparable(path);
    folders
        .iter()
        .any(|folder| path.starts_with(folder.as_str()))
}

/// Whether a file at the real path `path`, owned by `file_owner`, is in the
/// home of another user than the one whose home is `home`. A file of that
/// user or of the system account is not another user's. `owners_home` is the
/// home of `file_owner`.
#[cfg(any(unix, test))]
pub(super) fn is_in_another_home(
    path: &Path,
    file_owner: u32,
    home: &Path,
    home_owner: u32,
    owners_home: Option<&Path>,
) -> bool {
    if file_owner == home_owner || path.starts_with(home) {
        return false;
    }
    if owners_home
        .is_some_and(|other| file_owner != 0 && other != Path::new("/") && path.starts_with(other))
    {
        return true;
    }
    // Beside the user's home: `/home/<another>/...`.
    home.parent()
        .is_some_and(|homes| homes != Path::new("/") && path.starts_with(homes))
}
