//! From a path an agent wrote in its record to the canonical name of a folder.
//!
//! A record holds a path the way the agent was given it: through a link, with
//! `..`, relative to a working directory, in the short form of Windows. The
//! folder a rule is compared with is the real one, so that a link inside an
//! allowed folder does not open a folder outside it.
//!
//! `..` is taken from the text first, as the programs these agents are written
//! in do before they open a file. The rest is walked one name at a time and
//! links are read, never followed by an open. Only names are learned here:
//! nothing is opened, listed or written.
//! The walk stops looking, and takes the rest of the path as it is written,
//! below the last folder that is there, which has the name it has on the disk:
//! - where another machine starts (a network folder, a mapped drive), which
//!   may never answer;
//! - where the person the agent ran for could not have looked: the helper may
//!   look everywhere, and what it would learn there is not theirs to know;
//! - at the first name that is not there.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::Metadata;
use std::path::{Component, Path, PathBuf};

use edamame_backend::ai_folder_rule::{CanonicalFolder, FolderRefusal, FolderSystem};

use super::disks::Disks;
use crate::regular_file::Person;

/// The most links read on the way of one path.
const MAX_LINKS: usize = 40;
/// The most names of one path, those of the links on its way included.
const MAX_STEPS: usize = 1_024;
/// The most answers kept for one pass over an agent's records.
const MAX_KEPT_ANSWERS: usize = 65_536;

/// What is at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Found {
    Folder,
    File,
    /// Nothing is there.
    Missing,
    /// Not looked at: another machine, a place that is not the person's to
    /// look at, or an answer that was no answer.
    Unknown,
}

/// What an argument of a call names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Argument {
    /// A file: its folder is the one used.
    File,
    /// A folder.
    Folder,
    /// A folder or one file: a search takes both.
    Either,
}

/// The folder an argument led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Placed {
    /// The canonical name of the folder.
    pub folder: String,
    /// What is where the argument leads.
    pub found: Found,
    /// The folder `folder` is in, where nothing says whether that is a folder
    /// or a file.
    pub above: Option<String>,
    /// The argument was relative to the working directory of its session.
    pub relative: bool,
    /// A name in it is the short form of Windows of one that is gone: which
    /// one it was is not known.
    pub shortened: bool,
}

/// Why an argument led to no folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unplaced {
    /// Its name has no canonical form: relative without a directory to start
    /// from, or no path at all.
    NoName,
    /// Its folder has a name longer than a list holds.
    TooLong,
}

/// A path without links, as far as it was looked at.
#[derive(Debug, Clone)]
struct Real {
    path: PathBuf,
    found: Found,
}

/// The names of the folders of one person on one system.
pub(super) struct Names {
    system: FolderSystem,
    /// The home as it was given, and where it leads.
    home: PathBuf,
    real_home: PathBuf,
    disks: Disks,
    reach: Reach,
    /// The path of what is there, by the names it has on the disk.
    on_disk: fn(&Path) -> Option<PathBuf>,
    /// The folders already walked.
    walked: HashMap<PathBuf, Real>,
}

impl Names {
    /// The names for the person whose home is `home`; `None` on a system no
    /// agent is followed on, or for a home that is no absolute path.
    pub fn new(home: &Path) -> Option<Self> {
        Self::with_disks(home, Disks::read())
    }

    pub fn with_disks(home: &Path, disks: Disks) -> Option<Self> {
        let system = FolderSystem::current()?;
        if !home.is_absolute() {
            return None;
        }
        let mut names = Self {
            system,
            home: home.to_path_buf(),
            real_home: home.to_path_buf(),
            disks,
            reach: Reach::Anywhere,
            on_disk,
            walked: HashMap::new(),
        };
        // The home is the person's: its own way is walked freely.
        names.real_home = names.walk(home).path;
        names.reach = Reach::of(&names.real_home);
        names.walked.clear();
        Some(names)
    }

    pub fn system(&self) -> FolderSystem {
        self.system
    }

    /// The home of the person, without links.
    pub fn real_home(&self) -> &Path {
        &self.real_home
    }

    /// The folder the argument `text` names; one that is relative starts at
    /// `directory`, the working directory of its session.
    pub fn place(
        &mut self,
        text: &str,
        directory: Option<&str>,
        argument: Argument,
    ) -> Result<Placed, Unplaced> {
        let (path, relative) = match self.absolute(text) {
            Some(path) => (path, false),
            None => {
                let text = text.trim();
                // An address is no path (`https://...`).
                if text.is_empty() || text.contains("://") || text.contains('\0') {
                    return Err(Unplaced::NoName);
                }
                let start = directory
                    .and_then(|directory| self.absolute(directory))
                    .ok_or(Unplaced::NoName)?;
                (start.join(native(text)), true)
            }
        };
        let real = self.real(&lexical(&path));
        let above = real.path.parent().unwrap_or(&real.path);
        let is_there = matches!(real.found, Found::Folder | Found::File);
        let folder = match (argument, real.found) {
            (_, Found::Folder) => real.path.as_path(),
            (Argument::File, _) | (_, Found::File) => above,
            _ => real.path.as_path(),
        };
        let folder = self.canonical(folder)?;
        let is_told = is_there || text.trim_end().ends_with(['/', '\\']);
        let above = match argument {
            Argument::Either if !is_told => Some(self.canonical(above)?),
            _ => None,
        };
        let shortened = self.system == FolderSystem::Windows
            && !is_there
            && folder.split('/').any(is_short_form);
        Ok(Placed {
            folder,
            found: real.found,
            above,
            relative,
            shortened,
        })
    }

    /// Whether the folder with the canonical name `folder` is gone. One that
    /// was not looked at is not.
    pub fn is_gone(&mut self, folder: &str) -> bool {
        self.absolute(folder)
            .is_some_and(|path| self.real(&path).found == Found::Missing)
    }

    /// Whose records are read, where this process may read everything: what a
    /// link leads to may be somebody else's.
    pub fn person(&self) -> Option<Person> {
        match &self.reach {
            #[cfg(unix)]
            Reach::Of { uid } => Some(Person::new(*uid, &self.real_home)),
            _ => None,
        }
    }

    /// Whether `path` leads into the profile of another person (Windows,
    /// where the files of an account may be owned by its administrators).
    pub fn is_in_another_profile(&self, path: &Path) -> bool {
        #[cfg(windows)]
        {
            let Some(real) = std::fs::canonicalize(path)
                .ok()
                .and_then(|path| path.to_str().map(native))
            else {
                return true;
            };
            real.ancestors()
                .zip(real.ancestors().skip(1))
                .any(|(next, here)| !self.reach.may_look(here, next))
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            false
        }
    }

    /// The canonical name of a real path.
    fn canonical(&self, path: &Path) -> Result<String, Unplaced> {
        #[cfg(target_os = "macos")]
        let path = &without_data_volume(path);
        let text = path.to_str().ok_or(Unplaced::NoName)?;
        let named = |home: &Path| {
            home.to_str()
                .map(|home| CanonicalFolder::parse_with_home(text, home, self.system))
                .unwrap_or(Err(FolderRefusal::Relative))
        };
        let folder = match named(&self.real_home) {
            // Where the walk did not look, the home may still be written the
            // way it was given.
            Ok(folder) if !folder.as_str().starts_with('~') => named(&self.home).unwrap_or(folder),
            other => other.map_err(|refusal| match refusal {
                FolderRefusal::TooLong => Unplaced::TooLong,
                _ => Unplaced::NoName,
            })?,
        };
        Ok(folder.as_str().to_string())
    }

    /// `text` as a path of this system when it says where it starts: at a
    /// root, at a drive, at a server or at the home.
    fn absolute(&self, text: &str) -> Option<PathBuf> {
        let text = text.trim_end_matches(['\r', '\n']);
        if text.contains('\0') {
            return None;
        }
        let path = native(text);
        if let Ok(below) = path.strip_prefix("~") {
            return Some(self.home.join(below));
        }
        // On Windows `\work` and `C:work` start at a drive or a directory of
        // the process that said it: they are not absolute.
        path.is_absolute().then_some(path)
    }

    /// `path` without links. The folder it is in is walked once per pass: an
    /// agent uses many files in few folders.
    fn real(&mut self, path: &Path) -> Real {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return self.walk(path);
        };
        let start = match self.walked.get(parent) {
            Some(known) => known.clone(),
            None => {
                let real = self.walk(parent);
                if self.walked.len() < MAX_KEPT_ANSWERS {
                    self.walked.insert(parent.to_path_buf(), real.clone());
                }
                real
            }
        };
        self.go_on(start, vec![name.to_os_string()])
    }

    fn walk(&self, path: &Path) -> Real {
        let Some((root, names)) = split(path) else {
            return Real {
                path: lexical(path),
                found: Found::Unknown,
            };
        };
        let start = Real {
            found: self.look_at_root(&root),
            path: root,
        };
        self.go_on(start, names)
    }

    /// What is at a root: another machine is not asked.
    fn look_at_root(&self, root: &Path) -> Found {
        if self.disks.is_own_root(root) {
            Found::Folder
        } else {
            Found::Unknown
        }
    }

    /// From `start`, a path without links, by `names`.
    fn go_on(&self, start: Real, names: Vec<OsString>) -> Real {
        let mut here = start;
        let mut left = names;
        left.reverse();
        let (mut links, mut steps) = (0, 0);
        while let Some(name) = left.pop() {
            steps += 1;
            if steps > MAX_STEPS {
                // No system opens such a path.
                here.found = Found::Missing;
                break;
            }
            if name == "." {
                continue;
            }
            if name == ".." {
                // In a link: from a folder without links, up is its parent.
                here.path.pop();
                continue;
            }
            if here.found == Found::File {
                here = self.past(&here.path, &name, Found::Missing);
                continue;
            }
            let next = here.path.join(&name);
            if here.found != Found::Folder {
                here.path = next;
                continue;
            }
            if self.disks.is_elsewhere(&next) || !self.reach.may_look(&here.path, &next) {
                here = self.past(&here.path, &name, Found::Unknown);
                continue;
            }
            let found = std::fs::symlink_metadata(&next);
            let leads_to = match &found {
                Ok(found) if found.file_type().is_symlink() => std::fs::read_link(&next).ok(),
                _ => None,
            };
            let Some(target) = leads_to else {
                here = match kind_of(found) {
                    found @ (Found::Folder | Found::File) => Real { path: next, found },
                    found => self.past(&here.path, &name, found),
                };
                continue;
            };
            links += 1;
            if links > MAX_LINKS {
                here = self.past(&here.path, &name, Found::Missing);
                continue;
            }
            #[cfg(windows)]
            let target = native(&target.to_string_lossy());
            if target.is_absolute() {
                let Some((root, names)) = split(&target) else {
                    // A share of another machine.
                    here = Real {
                        path: lexical(&target),
                        found: Found::Unknown,
                    };
                    continue;
                };
                here = Real {
                    found: self.look_at_root(&root),
                    path: root,
                };
                left.extend(names.into_iter().rev());
            } else {
                left.extend(names_of(&target).into_iter().rev());
            }
        }
        if matches!(here.found, Found::Folder | Found::File) {
            here.path = self.as_written(&here.path);
        }
        here
    }

    /// `name` in `here`, where a walk stops looking: `here` is the last that
    /// is there, and has the name it has on the disk.
    fn past(&self, here: &Path, name: &OsStr, found: Found) -> Real {
        Real {
            path: self.as_written(here).join(name),
            found,
        }
    }

    /// `path` in the case, and the length, its names have on the disk: one
    /// folder has one name in a list, however an agent spelled it. Only for
    /// what was walked: it holds no link and is on a disk of this computer.
    fn as_written(&self, path: &Path) -> PathBuf {
        (self.on_disk)(path).unwrap_or_else(|| path.to_path_buf())
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn on_disk(path: &Path) -> Option<PathBuf> {
    let path = std::fs::canonicalize(path).ok()?;
    Some(path.to_str().map(native).unwrap_or(path))
}

/// Elsewhere a name has one spelling.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn on_disk(_: &Path) -> Option<PathBuf> {
    None
}

/// Whether `name` looks like the short form Windows gives a longer one
/// (`PROGRA~1`, `REPORT~2.DOC`).
fn is_short_form(name: &str) -> bool {
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    let Some((start, number)) = stem.rsplit_once('~') else {
        return false;
    };
    !start.is_empty()
        && !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && stem.chars().count() <= 8
        && extension.chars().count() <= 3
        && !extension.contains('.')
}

fn kind_of(found: std::io::Result<Metadata>) -> Found {
    match found {
        Ok(found) if found.is_dir() => Found::Folder,
        Ok(_) => Found::File,
        Err(error) => match error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => Found::Missing,
            _ => Found::Unknown,
        },
    }
}

/// The root of `path` and the names below it; `None` when its root is a share
/// of another machine, or no root this system opens files at.
fn split(path: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    #[cfg(windows)]
    {
        use std::path::Prefix;
        match path.components().next()? {
            Component::Prefix(prefix) if matches!(prefix.kind(), Prefix::Disk(_)) => {}
            _ => return None,
        }
    }
    let mut root = PathBuf::new();
    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::Prefix(_) | Component::RootDir => root.push(part.as_os_str()),
            _ => names.push(part.as_os_str().to_os_string()),
        }
    }
    root.has_root().then_some((root, names))
}

fn names_of(path: &Path) -> Vec<OsString> {
    path.components()
        .map(|part| part.as_os_str().to_os_string())
        .collect()
}

/// `path` with its `..` taken from the text alone.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            _ => out.push(part.as_os_str()),
        }
    }
    out
}

/// `text` as this system's own functions take it. On Windows the prefixes
/// that turn off the reading of a path (`\\?\`, `\\.\`, `\??\`) are taken off,
/// both separators are one, and a path of Git Bash starts at its drive.
fn native(text: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let of_git_bash = drive_path_of_git_bash(text);
        let text = of_git_bash.as_deref().unwrap_or(text).replace('/', "\\");
        let rest = [r"\\?\", r"\\.\", r"\??\"]
            .iter()
            .find_map(|prefix| text.strip_prefix(prefix));
        match rest {
            Some(rest)
                if rest
                    .get(..4)
                    .is_some_and(|unc| unc.eq_ignore_ascii_case(r"UNC\")) =>
            {
                PathBuf::from(format!(r"\\{}", &rest[4..]))
            }
            Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
            _ => PathBuf::from(text),
        }
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(text)
    }
}

/// `C:/work` for `/c/work` and `/cygdrive/c/work`, the names Git Bash and
/// Cygwin give it on Windows. An agent that runs its commands there writes
/// them in its file calls too, and Claude Code takes them. Without this it
/// read as a folder `c` of the drive.
#[cfg(any(windows, test))]
fn drive_path_of_git_bash(text: &str) -> Option<String> {
    let rest = text.strip_prefix('/')?;
    let rest = rest.strip_prefix("cygdrive/").unwrap_or(rest);
    let (drive, below) = rest.split_once('/').unwrap_or((rest, ""));
    match drive.as_bytes() {
        [letter] if letter.is_ascii_alphabetic() => {
            Some(format!("{}:/{below}", letter.to_ascii_uppercase() as char))
        }
        _ => None,
    }
}

/// macOS shows the disk of the person's files twice: `/Users` is
/// `/System/Volumes/Data/Users`.
#[cfg(any(target_os = "macos", target_os = "ios", all(test, unix)))]
pub(super) fn without_data_volume(path: &Path) -> PathBuf {
    match path.strip_prefix("/System/Volumes/Data") {
        Ok(rest) if !rest.as_os_str().is_empty() => Path::new("/").join(rest),
        _ => path.to_path_buf(),
    }
}

/// Where the walk may look.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reach {
    /// Where this process may: it runs as the person, and the system decides.
    Anywhere,
    /// This process may look everywhere and the person may not: only through
    /// folders that are open to everyone, or the person's own.
    #[cfg(unix)]
    Of { uid: u32 },
    /// Not in the profile of another person.
    #[cfg(windows)]
    NotInOtherProfiles { home: PathBuf },
}

impl Reach {
    #[cfg(unix)]
    fn of(home: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: reads the id of this process.
        if unsafe { libc::geteuid() } != 0 {
            return Self::Anywhere;
        }
        match std::fs::symlink_metadata(home).map(|home| home.uid()) {
            Ok(0) => Self::Anywhere,
            Ok(uid) => Self::Of { uid },
            // Nobody's home: only what is open to everyone.
            Err(_) => Self::Of { uid: u32::MAX },
        }
    }

    #[cfg(windows)]
    fn of(home: &Path) -> Self {
        Self::NotInOtherProfiles {
            home: home.to_path_buf(),
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn of(_home: &Path) -> Self {
        Self::Anywhere
    }

    /// Whether what is at `next`, a name in the folder `here`, may be looked
    /// at.
    fn may_look(&self, here: &Path, next: &Path) -> bool {
        match self {
            Self::Anywhere => true,
            #[cfg(unix)]
            Self::Of { uid } => {
                let _ = next;
                std::fs::symlink_metadata(here).is_ok_and(|here| lets_through(&here, *uid))
            }
            #[cfg(windows)]
            Self::NotInOtherProfiles { home } => {
                let same = |a: &Path, b: &Path| {
                    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
                };
                !home.parent().is_some_and(|profiles| same(profiles, here))
                    || same(home, next)
                    || same(&here.join("Public"), next)
                    // The person's own profile, written in its short form.
                    || std::fs::canonicalize(next).is_ok_and(|next| {
                        next.to_str().is_some_and(|next| same(&native(next), home))
                    })
            }
        }
    }
}

/// Whether the mode of `folder` lets the account `uid` through it. What its
/// group or an access list would add is not known here, and is not assumed.
#[cfg(unix)]
fn lets_through(folder: &Metadata, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let own = folder.uid() == uid;
    let bit = if own { 0o100 } else { 0o001 };
    folder.mode() & bit != 0
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A home of its own, without a link in its path.
    struct Home {
        _temp: tempfile::TempDir,
        base: PathBuf,
        home: PathBuf,
    }

    fn home() -> Home {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        let home = base.join("ana");
        std::fs::create_dir(&home).unwrap();
        Home {
            _temp: temp,
            base,
            home,
        }
    }

    impl Home {
        fn folder(&self, name: &str) -> PathBuf {
            let folder = self.home.join(name);
            std::fs::create_dir_all(&folder).unwrap();
            folder
        }

        fn file(&self, name: &str) -> PathBuf {
            let file = self.home.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "x").unwrap();
            file
        }

        fn names(&self) -> Names {
            Names::new(&self.home).unwrap()
        }

        fn outside(&self, name: &str) -> String {
            let folder = self.base.join(name);
            CanonicalFolder::parse(folder.to_str().unwrap(), FolderSystem::current().unwrap())
                .unwrap()
                .as_str()
                .to_string()
        }
    }

    fn file_in(names: &mut Names, text: &str) -> (String, Found) {
        let placed = names.place(text, None, Argument::File).unwrap();
        (placed.folder, placed.found)
    }

    #[test]
    fn a_file_names_its_folder_and_a_folder_itself() {
        let home = home();
        let file = home.file("Work/app/src/main.rs");
        let mut names = home.names();
        let text = file.to_str().unwrap();
        assert_eq!(
            file_in(&mut names, text),
            ("~/Work/app/src".to_string(), Found::File)
        );
        let folder = names.place(text, None, Argument::Folder).unwrap();
        assert_eq!(folder.folder, "~/Work/app/src");
        // A folder given where a file is expected is the folder used.
        assert_eq!(
            file_in(&mut names, "~/Work/app"),
            ("~/Work/app".to_string(), Found::Folder)
        );
        let itself = names.place("~", None, Argument::Folder).unwrap();
        assert_eq!(itself.folder, "~");
    }

    #[test]
    fn what_may_be_a_folder_or_a_file_says_so_unless_it_is_there() {
        let home = home();
        home.file("Work/app/a.txt");
        let mut names = home.names();
        for (text, folder, above) in [
            ("~/Work/app", "~/Work/app", None),
            ("~/Work/app/a.txt", "~/Work/app", None),
            ("~/Work/gone", "~/Work/gone", Some("~/Work")),
            (
                "~/Work/gone/b.txt",
                "~/Work/gone/b.txt",
                Some("~/Work/gone"),
            ),
            // Only a folder is written so.
            ("~/Work/gone/", "~/Work/gone", None),
        ] {
            let placed = names.place(text, None, Argument::Either).unwrap();
            let placed = (placed.folder.as_str(), placed.above.as_deref());
            assert_eq!(placed, (folder, above), "{text}");
        }
    }

    #[test]
    fn a_link_inside_a_folder_leads_to_the_folder_it_points_to() {
        let home = home();
        home.folder("Work");
        let secret = home.file("Private/letters/a.txt");
        symlink(home.home.join("Private"), home.home.join("Work/shortcut")).unwrap();
        symlink(&secret, home.home.join("Work/a.txt")).unwrap();
        symlink("../Private/letters", home.home.join("Work/near")).unwrap();
        let mut names = home.names();
        for text in [
            "~/Work/shortcut/letters/a.txt",
            "~/Work/a.txt",
            "~/Work/near/a.txt",
        ] {
            assert_eq!(
                file_in(&mut names, text),
                ("~/Private/letters".to_string(), Found::File),
                "{text}"
            );
        }
        // A file that is not there yet, through a link that is.
        assert_eq!(
            file_in(&mut names, "~/Work/shortcut/new.txt"),
            ("~/Private".to_string(), Found::Missing)
        );
        // A link that leads nowhere names what it points to.
        symlink("/no/such/place/file", home.home.join("Work/dead")).unwrap();
        assert_eq!(
            file_in(&mut home.names(), "~/Work/dead"),
            ("/no/such/place".to_string(), Found::Missing)
        );
    }

    #[test]
    fn up_is_taken_from_the_text_and_in_a_link_from_its_folder() {
        let home = home();
        home.folder("Work/app");
        home.file("Private/keys/a.txt");
        symlink(home.home.join("Private/keys"), home.home.join("Work/link")).unwrap();
        symlink("link/../more", home.home.join("Work/through")).unwrap();
        let mut names = home.names();
        assert_eq!(
            file_in(&mut names, "~/Work/app/../../Private/keys/a.txt").0,
            "~/Private/keys"
        );
        for (text, folder) in [
            // The programs the agents are written in read this as `~/Work`.
            ("~/Work/link/..", "~/Work"),
            ("~/Work/gone/../app", "~/Work/app"),
            // The system reads a link itself: up from `~/Private/keys`.
            ("~/Work/through", "~/Private/more"),
            ("/../..", "/"),
        ] {
            let placed = names.place(text, None, Argument::Folder).unwrap();
            assert_eq!(placed.folder, folder, "{text}");
        }
    }

    #[test]
    fn links_in_a_circle_end() {
        let home = home();
        symlink(home.home.join("b"), home.home.join("a")).unwrap();
        symlink(home.home.join("a"), home.home.join("b")).unwrap();
        let placed = home.names().place("~/a/x.txt", None, Argument::File);
        assert_eq!(placed.unwrap().found, Found::Missing);
        // A folder below itself, over and over.
        symlink(".", home.home.join("me")).unwrap();
        let long = format!("~/{}x.txt", "me/".repeat(MAX_LINKS + 1));
        let placed = home.names().place(&long, None, Argument::File);
        assert_eq!(placed.unwrap().found, Found::Missing);
        // More names than any system opens, without a walk for each.
        let long = format!("/{}", "a/".repeat(20_000));
        let placed = home.names().place(&long, None, Argument::File);
        assert_eq!(placed, Err(Unplaced::TooLong));
    }

    #[test]
    fn a_folder_that_is_gone_keeps_its_name_and_says_so() {
        let home = home();
        let gone = home.folder("Work/old");
        let mut names = home.names();
        assert!(!names.is_gone("~/Work/old"));
        std::fs::remove_dir(&gone).unwrap();
        let mut names = home.names();
        assert_eq!(
            file_in(&mut names, "~/Work/old/a.txt"),
            ("~/Work/old".to_string(), Found::Missing)
        );
        assert!(names.is_gone("~/Work/old"));
        assert!(!names.is_gone("~/Work"));
    }

    /// As on Windows, where a path may hold the short form of a name.
    #[test]
    fn a_folder_that_is_gone_is_below_the_name_its_parent_has_on_the_disk() {
        fn on_disk(path: &Path) -> Option<PathBuf> {
            Some(path.to_str()?.replace("ANABEL~1", "anabel.long").into())
        }
        let home = home();
        home.folder("ANABEL~1/Temp/now");
        let mut names = home.names();
        names.on_disk = on_disk;
        for (text, folder, found) in [
            ("now/a.txt", "Temp/now", Found::Missing),
            ("gone/a.txt", "Temp/gone", Found::Missing),
            ("gone/more/a.txt", "Temp/gone/more", Found::Missing),
        ] {
            let text = format!("~/ANABEL~1/Temp/{text}");
            let folder = format!("~/anabel.long/{folder}");
            assert_eq!(file_in(&mut names, &text), (folder, found), "{text}");
        }
        // The home itself was given in that form.
        let mut names = Names::new(&home.home.join("ANABEL~1")).unwrap();
        names.on_disk = on_disk;
        names.real_home = on_disk(&names.home).unwrap();
        let text = home.home.join("ANABEL~1/Temp/gone/a.txt");
        assert_eq!(file_in(&mut names, text.to_str().unwrap()).0, "~/Temp/gone");
    }

    #[test]
    fn the_short_form_of_a_name_is_known() {
        for name in ["PROGRA~1", "REPORT~2.DOC", "AB12C3~1", "A~10"] {
            assert!(is_short_form(name), "{name}");
        }
        for name in [
            "",
            "~",
            "~1",
            "a~",
            "a~b",
            "notes~1.backup",
            "PROGRAMS~1",
            "a~1.b.c",
            "Work",
        ] {
            assert!(!is_short_form(name), "{name}");
        }
    }

    #[test]
    fn a_home_that_is_a_link_is_home_both_ways() {
        let home = home();
        home.file("Work/a.txt");
        let linked = home.base.join("linked");
        symlink(&home.home, &linked).unwrap();
        let mut names = Names::new(&linked).unwrap();
        for text in [
            home.home.join("Work/a.txt"),
            linked.join("Work/a.txt"),
            PathBuf::from("~/Work/a.txt"),
        ] {
            assert_eq!(file_in(&mut names, text.to_str().unwrap()).0, "~/Work");
        }
        assert_eq!(names.real_home(), home.home);
    }

    #[test]
    fn a_path_of_git_bash_names_a_drive() {
        for (text, drive) in [
            ("/c/work/a", Some("C:/work/a")),
            ("/D/", Some("D:/")),
            ("/d", Some("D:/")),
            ("/cygdrive/c/work", Some("C:/work")),
            ("/work/a", None),
            ("//c/share", None),
            ("/1/a", None),
            ("c/work", None),
            ("C:/work", None),
            ("/", None),
            ("", None),
        ] {
            assert_eq!(drive_path_of_git_bash(text).as_deref(), drive, "{text}");
        }
    }

    #[test]
    fn a_relative_path_needs_the_directory_of_its_session() {
        let home = home();
        home.file("Work/app/src/main.rs");
        let mut names = home.names();
        let directory = home.home.join("Work/app");
        let placed = names
            .place("src/main.rs", directory.to_str(), Argument::File)
            .unwrap();
        assert_eq!(placed.folder, "~/Work/app/src");
        assert!(placed.relative);
        for (text, directory) in [
            ("src/main.rs", None),
            ("src/main.rs", Some("app")),
            ("", directory.to_str()),
            ("https://example.com/a.pdf", directory.to_str()),
            ("/a\0b", None),
        ] {
            assert_eq!(
                names.place(text, directory, Argument::File),
                Err(Unplaced::NoName),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_name_longer_than_a_list_holds_is_told_and_not_shortened() {
        let home = home();
        let long = format!("~/{}/a.txt", "n".repeat(600));
        assert_eq!(
            home.names().place(&long, None, Argument::File),
            Err(Unplaced::TooLong)
        );
    }

    #[test]
    fn accents_are_one_name_in_both_forms() {
        let home = home();
        home.folder("Cafe\u{301}");
        let mut names = home.names();
        assert_eq!(file_in(&mut names, "~/Cafe\u{301}/a.txt").0, "~/Caf\u{e9}");
    }

    /// Nothing is asked of another machine: a link that lies there is not even
    /// seen, so nothing waits for a server that does not answer.
    #[test]
    fn nothing_below_a_network_folder_is_looked_at() {
        let home = home();
        home.folder("Private");
        let share = home.folder("share");
        symlink(home.home.join("Private"), share.join("link")).unwrap();
        symlink(&share, home.home.join("near")).unwrap();
        let disks = Disks::for_tests(&[(Path::new("/"), true), (&share, false)]);
        let mut names = Names::with_disks(&home.home, disks).unwrap();
        for text in ["~/share/link/a.txt", "~/near/link/a.txt"] {
            assert_eq!(
                file_in(&mut names, text),
                ("~/share/link".to_string(), Found::Unknown),
                "{text}"
            );
        }
        assert!(!names.is_gone("~/share/never/there"));
        // The same path on a disk of this computer is followed.
        assert_eq!(
            file_in(&mut home.names(), "~/share/link/a.txt").0,
            "~/Private"
        );
        // Without a list of what is mounted, nothing is looked at.
        let mut blind = Names::with_disks(&home.home, Disks::unknown()).unwrap();
        assert_eq!(
            file_in(&mut blind, "~/near/link/a.txt"),
            ("~/near/link".to_string(), Found::Unknown)
        );
    }

    /// What the helper may see and the person may not stays unsaid: neither
    /// where a link in another person's folder leads, nor whether it is there.
    #[test]
    fn what_the_person_cannot_look_at_is_not_told() {
        let home = home();
        let other = home.base.join("bob");
        std::fs::create_dir_all(other.join("plans")).unwrap();
        symlink(other.join("plans"), other.join("link")).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut names = home.names();
        // As the helper reads for a person who does not own `bob`.
        names.reach = Reach::Of { uid: u32::MAX };
        for (text, folder) in [("bob/link/a.txt", "bob/link"), ("bob/no/a.txt", "bob/no")] {
            let text = home.base.join(text);
            assert_eq!(
                file_in(&mut names, text.to_str().unwrap()),
                (home.outside(folder), Found::Unknown)
            );
        }
        // Its owner is told.
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&other).unwrap().uid();
        let mut names = home.names();
        names.reach = Reach::Of { uid };
        let link = other.join("link/a.txt");
        assert_eq!(
            file_in(&mut names, link.to_str().unwrap()).0,
            home.outside("bob/plans")
        );
    }

    /// A record that leads to a file of somebody else is not read for this
    /// person, wherever the link to it lies.
    #[test]
    fn a_file_of_somebody_else_is_not_theirs() {
        use std::os::unix::fs::MetadataExt;
        let home = home();
        let file = home.file("sessions/a.jsonl");
        let about = std::fs::metadata(&file).unwrap();
        let mut names = home.names();
        let is_theirs = |names: &Names| {
            let opened = super::super::stores::open(names, &file).is_ok();
            assert_eq!(super::super::stores::is_all_theirs(names, &file), opened);
            opened
        };
        names.reach = Reach::Of { uid: about.uid() };
        assert!(is_theirs(&names));
        names.reach = Reach::Of { uid: u32::MAX };
        // One the system wrote in the home is theirs, and has one name.
        assert_eq!(is_theirs(&names), about.uid() == 0);
        std::fs::hard_link(&file, home.home.join("sessions/b.jsonl")).unwrap();
        assert!(!is_theirs(&names));
    }

    #[test]
    fn the_data_volume_of_macos_is_the_root() {
        for (path, name) in [
            ("/System/Volumes/Data/Users/ana", "/Users/ana"),
            ("/System/Volumes/Data", "/System/Volumes/Data"),
            ("/System/Volumes/Database", "/System/Volumes/Database"),
            ("/Users/ana", "/Users/ana"),
        ] {
            assert_eq!(without_data_volume(Path::new(path)), Path::new(name));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_folder_has_the_case_of_the_disk() {
        let home = home();
        home.file("Work/App/a.txt");
        assert_eq!(
            file_in(&mut home.names(), "~/work/app/A.TXT").0,
            "~/Work/App"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn a_prefix_and_a_separator_do_not_make_another_folder() {
        for text in [
            r"\\?\C:\Work\a",
            r"\??\C:\Work\a",
            r"\\.\C:\Work\a",
            "C:/Work/a",
        ] {
            assert_eq!(native(text), Path::new(r"C:\Work\a"), "{text}");
        }
        assert_eq!(native(r"\\?\UNC\nas\team"), Path::new(r"\\nas\team"));
        assert_eq!(native("/c/Work/a"), Path::new(r"C:\Work\a"));
    }

    #[test]
    fn a_path_of_git_bash_is_the_folder_on_its_drive() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("work")).unwrap();
        let text = home.path().join("work").join("a.txt");
        let text = text.to_str().unwrap().replace('\\', "/");
        let (drive, rest) = text.split_once(':').unwrap();
        let mut names = Names::new(home.path()).unwrap();
        for text in [
            format!("/{}{rest}", drive.to_ascii_lowercase()),
            format!("/cygdrive/{}{rest}", drive.to_ascii_lowercase()),
        ] {
            let placed = names.place(&text, None, Argument::File).unwrap();
            assert_eq!(placed.folder, "~/work", "{text}");
            assert!(!placed.relative);
        }
    }

    #[test]
    fn a_share_is_named_and_not_asked() {
        let home = tempfile::tempdir().unwrap();
        let mut names = Names::new(home.path()).unwrap();
        let placed = names
            .place(r"\\no-such-server\team\a.txt", None, Argument::File)
            .unwrap();
        assert_eq!(placed.folder, "//no-such-server/team");
        assert_eq!(placed.found, Found::Unknown);
    }

    #[test]
    fn a_folder_has_the_case_of_the_disk() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("Work").join("App");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.txt"), "x").unwrap();
        let mut names = Names::new(home.path()).unwrap();
        let text = home.path().join("work").join("APP").join("A.TXT");
        let placed = names.place(text.to_str().unwrap(), None, Argument::File);
        assert_eq!(placed.unwrap().folder, "~/Work/App");
    }

    /// The short form of `path`, `None` on a disk that gives none.
    fn short_form(path: &Path) -> Option<PathBuf> {
        use windows::{core::HSTRING, Win32::Storage::FileSystem::GetShortPathNameW};
        let mut short = vec![0_u16; 1024];
        // SAFETY: both are buffers of this function, each with its size.
        let length = unsafe { GetShortPathNameW(&HSTRING::from(path), Some(&mut short)) };
        let short = String::from_utf16(short.get(..length as usize)?).ok()?;
        let short = PathBuf::from(short);
        (length > 0 && short != path).then_some(short)
    }

    #[test]
    fn a_folder_that_is_gone_has_the_long_name_of_the_folder_it_was_in() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("firstname.lastname");
        std::fs::create_dir_all(home.join("Temp").join("a longer name")).unwrap();
        let Some(short) = short_form(&home) else {
            eprintln!("this disk gives no short names: not tested");
            return;
        };
        let mut names = Names::new(&home).unwrap();
        for (text, folder) in [
            ("Temp/gone", "~/Temp/gone"),
            ("temp/gone/more", "~/Temp/gone/more"),
        ] {
            let text = short.join(text).join("a.txt");
            let placed = names.place(text.to_str().unwrap(), None, Argument::File);
            let placed = placed.unwrap();
            assert_eq!(placed.folder, folder);
            assert!(!placed.shortened);
        }
        // Its own name in the short form, and no longer there to be asked.
        let text = short.join("Temp").join("ALONGE~9").join("a.txt");
        let placed = names.place(text.to_str().unwrap(), None, Argument::File);
        assert!(placed.unwrap().shortened);
    }
}
