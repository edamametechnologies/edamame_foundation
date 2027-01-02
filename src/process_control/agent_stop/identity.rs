//! What says that a process is an agent's beyond the name of its program.
//!
//! A program of the system account is stopped for an agent only when the
//! published plans know it by more than its name: by the place its file is
//! in, or by the script a runtime runs. A name is anybody's, and the
//! system account's programs are what the machine runs on.

use super::engine::{image_tool_name, name_hit, normalize_path, script_of, Detail, Row};
use crate::agent_visibility_params::AgentStopEntryJSON;

/// The folders of the operating system's own programs. A program there is an
/// agent's only when the evidence is its whole path: a part of the path of
/// one command is in the paths of its neighbours.
const SYSTEM_FOLDERS: &[&str] = &[
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/system/",
    "/library/apple/",
    ":/windows/",
];

/// The homes of the system accounts of Windows, which are in its folder.
const HOMES_IN_SYSTEM_FOLDERS: &[&str] = &[
    ":/windows/system32/config/systemprofile/",
    ":/windows/syswow64/config/systemprofile/",
    ":/windows/serviceprofiles/",
];

/// The programs that install the system's software (tool names, lower case).
/// One that is ended at work can leave the system unable to start.
const INSTALLERS_OF_THE_SYSTEM: &[&str] = &[
    "apk",
    "apt",
    "apt-get",
    "aptitude",
    "dism",
    "dismhost",
    "dnf",
    "dnf5",
    "dnf5daemon-server",
    "dpkg",
    "installer",
    "microdnf",
    "msiexec",
    "pacman",
    "rpm",
    "rpm-ostree",
    "softwareupdate",
    "tiworker",
    "transactional-update",
    "trustedinstaller",
    "unattended-upgrade",
    "wusa",
    "yum",
    "zypper",
];

/// A path as it is compared: without the prefixes a system puts before a
/// full path.
fn comparable(path: &str) -> String {
    let path = normalize_path(path);
    let path = path.strip_prefix("//?/").unwrap_or(&path);
    path.strip_prefix("/system/volumes/data")
        .filter(|rest| rest.starts_with('/'))
        .unwrap_or(path)
        .to_string()
}

/// Whether the comparable `path` is in a folder of the operating system's
/// own programs.
fn is_in_system_folder(path: &str) -> bool {
    let below = |folder: &&str| match folder.strip_prefix(':') {
        // After the letter of the drive.
        Some(rest) => path
            .split_once(':')
            .is_some_and(|(drive, path)| drive.len() == 1 && path.starts_with(rest)),
        None => path.starts_with(*folder),
    };
    SYSTEM_FOLDERS.iter().any(below) && !HOMES_IN_SYSTEM_FOLDERS.iter().any(below)
}

/// Whether the place of the image at `path` is one that `needles` name.
fn is_at_a_place_of(path: &str, needles: &[String]) -> bool {
    let path = comparable(path);
    if is_in_system_folder(&path) {
        return needles.contains(&path);
    }
    needles.iter().any(|needle| path.contains(needle.as_str()))
}

/// Whether the process of `row` and `detail`, which one of `entries`
/// recognised, is known by more than the name of its program: its file is at
/// a place `entries` or `needles` (the evidence of the agent's launch
/// programs) name, or it is a runtime whose script is at one. A title is a
/// name the program gave itself, so it does not count.
pub(super) fn is_known_beyond_its_name(
    entries: &[AgentStopEntryJSON],
    needles: &[String],
    row: &Row,
    detail: &Detail,
) -> bool {
    let Some(image) = detail.image.as_deref().or(row.image.as_deref()) else {
        return false;
    };
    let script = detail.argv.as_deref().and_then(script_of);
    let path = normalize_path(image);
    let mut of_name = entries
        .iter()
        .filter(|entry| name_hit(entry, row))
        .filter(|entry| {
            !entry
                .path_excludes
                .iter()
                .any(|needle| path.contains(needle.as_str()))
        })
        .peekable();
    if of_name.peek().is_none() {
        return false;
    }
    is_at_a_place_of(image, needles)
        || of_name.any(|entry| {
            is_at_a_place_of(image, &entry.path_needles)
                || script.as_deref().is_some_and(|script| {
                    entry
                        .script_needles
                        .iter()
                        .any(|needle| script.contains(needle.as_str()))
                })
        })
}

/// Whether the process installs the system's software: a program of the
/// system by its place, and one of [`INSTALLERS_OF_THE_SYSTEM`] by the name
/// of its file or, where a runtime runs it, by the name of the process.
pub(super) fn installs_the_system(row: &Row, image: &str) -> bool {
    let named = |name: &str| INSTALLERS_OF_THE_SYSTEM.contains(&name);
    is_in_system_folder(&comparable(image))
        && (named(&row.name) || image_tool_name(image).is_some_and(|tool| named(&tool)))
}
