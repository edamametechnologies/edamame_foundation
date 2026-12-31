//! The access list of a Windows file as bytes: the one entry a lock adds,
//! found, added and taken out again with every other entry kept as it is,
//! in its order. Plain data, the same on every platform; reading the list
//! from a file and setting it are in `program_windows`.
//!
//! The layout is the system's own (`ACL`, `ACE_HEADER`): a header of eight
//! bytes (revision, size, count), then the entries, each with its type, its
//! flags and its size first.

const HEADER: usize = 8;
const ENTRY_HEADER: usize = 4;

/// `Everyone` (S-1-1-0).
const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
#[cfg(test)]
const ALLOW: u8 = 0;
const DENY: u8 = 1;
/// `FILE_EXECUTE`.
const EXECUTE: u32 = 0x20;

/// The entry a lock adds: everyone is denied to execute, on this file, by
/// nobody's inheritance.
fn our_entry() -> [u8; 20] {
    let mut entry = [0u8; 20];
    entry[0] = DENY;
    entry[2..4].copy_from_slice(&20u16.to_le_bytes());
    entry[4..8].copy_from_slice(&EXECUTE.to_le_bytes());
    entry[8..].copy_from_slice(&EVERYONE);
    entry
}

fn number(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?).into())
}

/// The entries of a list; `None` when the bytes are not one.
fn entries(list: &[u8]) -> Option<Vec<&[u8]>> {
    let size = number(list, 2)?;
    let list = list.get(..size)?;
    let mut at = HEADER;
    let mut entries = Vec::new();
    for _ in 0..number(list, 4)? {
        let size = number(list, at + 2)?;
        if size < ENTRY_HEADER {
            return None;
        }
        entries.push(list.get(at..at + size)?);
        at += size;
    }
    Some(entries)
}

/// A list of `revision` with these entries; `None` when it is too long.
fn list_of(revision: u8, entries: &[&[u8]]) -> Option<Vec<u8>> {
    let size = HEADER + entries.iter().map(|entry| entry.len()).sum::<usize>();
    let mut list = vec![revision, 0];
    list.extend(u16::try_from(size).ok()?.to_le_bytes());
    list.extend(u16::try_from(entries.len()).ok()?.to_le_bytes());
    list.extend([0, 0]);
    for entry in entries {
        list.extend(*entry);
    }
    Some(list)
}

/// Whether the list holds our entry, wherever it is; `None` when it cannot
/// be read.
pub(super) fn holds_ours(list: &[u8]) -> Option<bool> {
    Some(entries(list)?.iter().any(|entry| *entry == our_entry()))
}

/// Whether our entry decides: the system reads a list from its start, so an
/// entry that lets someone execute must not come before it.
pub(super) fn denies(list: &[u8]) -> Option<bool> {
    let entries = entries(list)?;
    Some(
        entries
            .iter()
            .position(|entry| *entry == our_entry())
            .is_some_and(|ours| entries[..ours].iter().all(|entry| entry[0] == DENY)),
    )
}

/// The list with our entry first, once, and every other entry as it was.
pub(super) fn with_ours(list: &[u8]) -> Option<Vec<u8>> {
    let ours = our_entry();
    let mut kept: Vec<&[u8]> = vec![&ours];
    kept.extend(entries(list)?.into_iter().filter(|entry| *entry != ours));
    list_of(*list.first()?, &kept)
}

/// The list without our entry, and every other entry as it was.
pub(super) fn without_ours(list: &[u8]) -> Option<Vec<u8>> {
    let ours = our_entry();
    let mut kept = entries(list)?;
    kept.retain(|entry| *entry != ours);
    list_of(*list.first()?, &kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry of `kind` with `flags` and `mask` for the account whose last
    /// number is `account` (S-1-5-21-1-2-3-<account>).
    fn entry(kind: u8, flags: u8, mask: u32, account: u32) -> Vec<u8> {
        let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for number in [21, 1, 2, 3, account] {
            sid.extend(u32::to_le_bytes(number));
        }
        let mut entry = vec![kind, flags];
        entry.extend(((ENTRY_HEADER + 4 + sid.len()) as u16).to_le_bytes());
        entry.extend(mask.to_le_bytes());
        entry.extend(sid);
        entry
    }

    fn list(entries: &[Vec<u8>]) -> Vec<u8> {
        let entries: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        list_of(2, &entries).unwrap()
    }

    #[test]
    fn the_entry_is_added_first_and_taken_out_exactly() {
        let before = list(&[
            entry(DENY, 0, 0x2, 1001),
            entry(ALLOW, 0, 0x1F_01FF, 1001),
            // Inherited, and of a type with another layout.
            entry(ALLOW, 0x10, 0x12_00A9, 545),
            entry(9, 0x10, 0x1F_01FF, 544),
        ]);
        assert_eq!(holds_ours(&before), Some(false));
        assert_eq!(denies(&before), Some(false));
        let locked = with_ours(&before).unwrap();
        assert_eq!(denies(&locked), Some(true));
        assert_eq!(locked.len(), before.len() + 20);
        assert_eq!(
            entries(&locked).unwrap()[1..],
            entries(&before).unwrap()[..]
        );
        // Everyone (S-1-1-0) is denied to execute, and only that.
        assert_eq!(
            entries(&locked).unwrap()[0],
            [1, 0, 20, 0, 0x20, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        );
        // Twice is once, and out is exactly what it was.
        assert_eq!(with_ours(&locked).unwrap(), locked);
        assert_eq!(without_ours(&locked).unwrap(), before);
        assert_eq!(without_ours(&before).unwrap(), before);
    }

    /// What others added meanwhile is kept, also an entry that looks like
    /// ours but is not.
    #[test]
    fn every_other_entry_is_kept() {
        let locked = with_ours(&list(&[entry(ALLOW, 0, 0x1F_01FF, 1001)])).unwrap();
        let mut inherited = our_entry().to_vec();
        inherited[1] = 0x10;
        let mut wider = our_entry().to_vec();
        wider[4] = 0x21;
        let mut changed: Vec<Vec<u8>> = entries(&locked)
            .unwrap()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        changed.extend([inherited.clone(), wider.clone()]);
        let released = without_ours(&list(&changed)).unwrap();
        assert_eq!(
            entries(&released).unwrap(),
            [
                entry(ALLOW, 0, 0x1F_01FF, 1001).as_slice(),
                &inherited,
                &wider
            ]
        );
        assert_eq!(holds_ours(&released), Some(false));
    }

    /// An entry behind one that lets someone execute decides nothing: the
    /// lock is not in force, and is put first again.
    #[test]
    fn an_entry_behind_an_allow_does_not_deny() {
        let allow = entry(ALLOW, 0, 0x1F_01FF, 1001);
        let behind = list(&[allow.clone(), our_entry().to_vec()]);
        assert_eq!(holds_ours(&behind), Some(true));
        assert_eq!(denies(&behind), Some(false));
        let locked = with_ours(&behind).unwrap();
        assert_eq!(denies(&locked), Some(true));
        assert_eq!(entries(&locked).unwrap().len(), 2);
        assert_eq!(without_ours(&locked).unwrap(), list(&[allow]));
    }

    /// Bytes that are no list are not changed into one.
    #[test]
    fn what_is_not_a_list_is_refused() {
        let good = list(&[entry(ALLOW, 0, 0x1F_01FF, 1001)]);
        let mut too_many = good.clone();
        too_many[4] = 2;
        let mut no_size = good.clone();
        no_size[HEADER + 2] = 0;
        for bad in [&[][..], &good[..6], &good[..12], &too_many, &no_size] {
            assert_eq!(holds_ours(bad), None);
            assert_eq!(denies(bad), None);
            assert_eq!(with_ours(bad), None);
            assert_eq!(without_ours(bad), None);
        }
        // An empty list lets nobody do anything; it can be locked too.
        let empty = list(&[]);
        assert_eq!(without_ours(&with_ours(&empty).unwrap()).unwrap(), empty);
    }
}
