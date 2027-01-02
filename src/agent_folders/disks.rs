//! Which places of this computer are on a disk of its own.
//!
//! A question about a file on another machine waits for that machine, for
//! minutes when it does not answer. Before a name is looked at, this says
//! whether it can be: by the kind of what is mounted there, from the list the
//! system keeps in memory, without asking the mounted system itself. Only
//! kinds known to be a disk are looked at: a kind this list does not know is
//! taken for another machine.

#[cfg(unix)]
use std::collections::HashMap;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

/// File systems of a disk, or of the memory, of this computer.
#[cfg(any(target_os = "linux", target_os = "android"))]
const OWN_KINDS: &[&str] = &[
    "apfs", "bcachefs", "btrfs", "devtmpfs", "ecryptfs", "erofs", "exfat", "ext2", "ext3", "ext4",
    "f2fs", "fuseblk", "hfsplus", "iso9660", "jfs", "nilfs2", "ntfs", "ntfs3", "overlay", "ramfs",
    "reiserfs", "rootfs", "squashfs", "tmpfs", "udf", "vfat", "xfs", "zfs",
];
#[cfg(any(target_os = "macos", target_os = "ios"))]
const OWN_KINDS: &[&str] = &["apfs", "cd9660", "exfat", "hfs", "msdos", "ntfs", "udf"];

/// What is mounted where, read once for a pass.
pub(crate) struct Disks {
    /// By mount point, whether it is a disk of this computer. `None`: the
    /// list was not read, and no place is known to be.
    #[cfg(unix)]
    mounts: Option<HashMap<PathBuf, bool>>,
}

#[cfg(unix)]
impl Disks {
    pub fn read() -> Self {
        Self {
            mounts: mounts().filter(|mounts| !mounts.is_empty()),
        }
    }

    /// The root itself is one of the mounts.
    pub fn is_own_root(&self, root: &Path) -> bool {
        self.mounts
            .as_ref()
            .and_then(|mounts| mounts.get(&key(root)))
            .copied()
            .unwrap_or(false)
    }

    /// Whether something that is not a disk of this computer is mounted at
    /// `path`, whose parent is on one.
    pub fn is_elsewhere(&self, path: &Path) -> bool {
        self.mounts
            .as_ref()
            .and_then(|mounts| mounts.get(&key(path)))
            .is_some_and(|own| !own)
    }

    /// What the link at `path` (absolute) says, when the whole way to it is on
    /// disks of this computer. The links on the way are followed one by one,
    /// each looked up before what it leads to is asked for anything. `None`
    /// for what is no link, and for what is not looked at. Asked by the agent
    /// stop, which the phones do not have.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub fn link_at(&self, path: &Path) -> Option<PathBuf> {
        /// The most links on the way to one.
        const MOST_LINKS: usize = 16;
        // Without the list, no place is known to be here.
        self.mounts.as_ref()?;
        let names = |path: &Path| -> Vec<std::ffi::OsString> {
            path.components()
                .filter(|part| {
                    use std::path::Component::{Normal, ParentDir};
                    matches!(part, Normal(_) | ParentDir)
                })
                .map(|part| part.as_os_str().to_os_string())
                .rev()
                .collect()
        };
        let (mut here, mut left, mut links) = (PathBuf::from("/"), names(path), 0);
        while let Some(name) = left.pop() {
            if name == ".." {
                here.pop();
                continue;
            }
            let next = here.join(name);
            if self.is_elsewhere(&next) {
                return None;
            }
            if !std::fs::symlink_metadata(&next).ok()?.is_symlink() {
                here = next;
                continue;
            }
            let leads_to = std::fs::read_link(&next).ok()?;
            if left.is_empty() {
                return Some(leads_to);
            }
            links += 1;
            if links > MOST_LINKS {
                return None;
            }
            if leads_to.is_absolute() {
                here = PathBuf::from("/");
            }
            left.extend(names(&leads_to));
        }
        None
    }

    #[cfg(test)]
    pub fn for_tests(mounts: &[(&Path, bool)]) -> Self {
        Self {
            mounts: Some(mounts.iter().map(|(path, own)| (key(path), *own)).collect()),
        }
    }

    #[cfg(test)]
    pub fn unknown() -> Self {
        Self { mounts: None }
    }
}

/// A place as it is looked up. A name on macOS is the same in capitals, and
/// what is on the disk of the person's files is also below
/// `/System/Volumes/Data`: a network folder is found by any of its names.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn key(path: &Path) -> PathBuf {
    use edamame_backend::ai_folder_rule::{CanonicalFolder, FolderSystem};
    let path = super::names::without_data_volume(path);
    let text = path.to_string_lossy();
    match CanonicalFolder::parse(&text, FolderSystem::Macos) {
        Ok(folder) => PathBuf::from(folder.as_str().to_lowercase()),
        Err(_) => PathBuf::from(text.to_lowercase()),
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
fn key(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn mounts() -> Option<HashMap<PathBuf, bool>> {
    std::fs::read("/proc/self/mountinfo")
        .ok()
        .map(|table| parse_mountinfo(&table))
}

/// `<id> <parent> <major>:<minor> <root> <mount point> <options> [<tag>...] -
/// <file system> <source> <options>`, one line per mount, oldest first: of two
/// mounts at one place the last one is seen.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_mountinfo(table: &[u8]) -> HashMap<PathBuf, bool> {
    use std::os::unix::ffi::OsStringExt;
    table
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|byte| *byte == b' ');
            let point = unescaped(fields.nth(4)?);
            let kind = fields.skip_while(|field| *field != b"-").nth(1)?;
            let own = OWN_KINDS.iter().any(|own| own.as_bytes() == kind);
            Some((PathBuf::from(std::ffi::OsString::from_vec(point)), own))
        })
        .collect()
}

/// A space, a tab, a line feed and a backslash are written `\` and three octal
/// digits.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn unescaped(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((first, tail)) = rest.split_first() {
        let code = (*first == b'\\')
            .then(|| tail.get(..3))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match code {
            Some(code) => {
                out.push(code);
                rest = &tail[3..];
            }
            None => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn mounts() -> Option<HashMap<PathBuf, bool>> {
    /// More mounts than this are not read.
    const MOST: usize = 4_096;
    // SAFETY: with no buffer, the number of mounts is returned.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    // A few may appear in between.
    let room = usize::try_from(count).ok()?.saturating_add(16).min(MOST);
    let mut list: Vec<libc::statfs> = Vec::with_capacity(room);
    let bytes = libc::c_int::try_from(room * std::mem::size_of::<libc::statfs>()).ok()?;
    // SAFETY: the buffer holds `bytes`, and the call fills at most that. It
    // reads what the system keeps in memory (`MNT_NOWAIT`) and asks no file
    // system.
    let filled = unsafe { libc::getfsstat(list.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    let filled = usize::try_from(filled).ok()?.min(room);
    // SAFETY: the call wrote the first `filled` entries.
    unsafe { list.set_len(filled) };
    Some(
        list.iter()
            .filter_map(|mount| {
                let kind = text_of(&mount.f_fstypename)?;
                let own =
                    mount.f_flags & libc::MNT_LOCAL as u32 != 0 && OWN_KINDS.contains(&&*kind);
                Some((key(Path::new(&text_of(&mount.f_mntonname)?)), own))
            })
            .collect(),
    )
}

/// The text of a C array that ends at its first zero.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn text_of(field: &[libc::c_char]) -> Option<String> {
    let bytes: Vec<u8> = field
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
impl Disks {
    /// Every place is on a disk of this computer.
    pub fn all_own() -> Self {
        #[cfg(unix)]
        return Self::for_tests(&[(Path::new("/"), true)]);
        #[cfg(not(unix))]
        Self::read()
    }
}

#[cfg(not(unix))]
impl Disks {
    pub fn read() -> Self {
        Self {}
    }

    /// Only a drive whose letter names a fixed disk: a mapped drive is another
    /// machine, and a drive without a disk in it answers with a window.
    pub fn is_own_root(&self, root: &Path) -> bool {
        #[cfg(windows)]
        {
            use windows::core::HSTRING;
            use windows::Win32::Storage::FileSystem::GetDriveTypeW;
            /// `DRIVE_FIXED` and `DRIVE_RAMDISK`.
            const OWN: [u32; 2] = [3, 6];
            let root = HSTRING::from(root.as_os_str());
            // SAFETY: a NUL-terminated name, which outlives the call.
            OWN.contains(&unsafe { GetDriveTypeW(&root) })
        }
        #[cfg(not(windows))]
        {
            let _ = root;
            false
        }
    }

    /// What is mounted in a folder is a link there, read as one.
    pub fn is_elsewhere(&self, _path: &Path) -> bool {
        false
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_root_of_this_computer_is_a_disk() {
        assert!(Disks::read().is_own_root(Path::new("/")));
        assert!(!Disks::unknown().is_own_root(Path::new("/")));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_link_is_read_only_when_its_whole_way_is_here() {
        use std::os::unix::fs::symlink;
        let held = tempfile::tempdir().unwrap();
        let root = held.path().canonicalize().unwrap();
        let (bin, share) = (root.join("bin"), root.join("share"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&share).unwrap();
        symlink("../lib/tool.js", bin.join("tool")).unwrap();
        symlink("x.js", share.join("tool")).unwrap();
        symlink(&bin, root.join("here")).unwrap();
        symlink("share", root.join("there")).unwrap();
        symlink("round", root.join("round")).unwrap();
        std::fs::write(bin.join("file"), "").unwrap();

        let disks = Disks::for_tests(&[(Path::new("/"), true), (&share, false)]);
        let says = Some(PathBuf::from("../lib/tool.js"));
        assert_eq!(disks.link_at(&bin.join("tool")), says);
        assert_eq!(disks.link_at(&root.join("here/tool")), says);
        assert_eq!(disks.link_at(&root.join("share/../bin/tool")), None);
        assert_eq!(disks.link_at(&root.join("here/../bin/tool")), says);
        // On the other machine, by its name and through a link.
        assert_eq!(disks.link_at(&share.join("tool")), None);
        assert_eq!(disks.link_at(&root.join("there/tool")), None);
        // No link, nothing there, a circle, and no list of what is mounted.
        assert_eq!(disks.link_at(&bin.join("file")), None);
        assert_eq!(disks.link_at(&bin.join("none")), None);
        assert_eq!(disks.link_at(&root.join("round/tool")), None);
        assert_eq!(Disks::unknown().link_at(&bin.join("tool")), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_network_folder_is_found_by_any_of_its_names() {
        let disks = Disks::for_tests(&[(Path::new("/Users/ana/Caf\u{e9}"), false)]);
        for name in [
            "/Users/ana/Caf\u{e9}",
            "/users/ANA/cafe\u{301}",
            "/System/Volumes/Data/Users/ana/Caf\u{e9}",
        ] {
            assert!(disks.is_elsewhere(Path::new(name)), "{name}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_network_folder_is_told_from_a_disk() {
        let table = b"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
            30 22 0:26 / /mnt/team\\040share rw shared:9 master:2 - nfs4 nas:/team rw\n\
            31 22 0:27 / /media/usb rw - vfat /dev/sdb1 rw\n\
            32 22 0:28 / /home/ana/remote rw - fuse.sshfs ana@host:/ rw\n\
            33 22 0:29 / /net rw - autofs auto rw\n\
            34 22 0:30 / /proc rw - proc proc rw\n\
            35 31 0:31 / /media/usb rw - cifs //nas/usb rw\n\
            a line that does not read\n";
        let disks = Disks {
            mounts: Some(parse_mountinfo(table)),
        };
        assert!(disks.is_own_root(Path::new("/")));
        for elsewhere in [
            "/mnt/team share",
            "/home/ana/remote",
            "/net",
            "/proc",
            // Mounted over the disk.
            "/media/usb",
        ] {
            assert!(disks.is_elsewhere(Path::new(elsewhere)), "{elsewhere}");
        }
        assert!(!disks.is_elsewhere(Path::new("/home/ana")));
    }
}
