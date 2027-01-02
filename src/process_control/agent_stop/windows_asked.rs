//! Windows: a program that has a window is asked to close it before it is
//! ended.
//!
//! The request is the one its user makes with the window's close button
//! (`WM_CLOSE`, sent by the system's own `taskkill` without `/F`). A window
//! message does not cross sessions, so the helper, a service, has it sent in
//! the session of the account that runs the program, as that account. What
//! cannot be asked is ended as before: a program without a window, one of
//! another session of the account, one that runs with more rights than its
//! user, one of the system account.

use super::engine::Program;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The most programs asked in one stop: an agent is one or two.
const MOST_ASKED: usize = 8;

/// Asks `programs` with `close`, each on a thread of its own, and gives
/// those that were asked by `until`. One that takes longer counts as not
/// asked: the stop does not wait for it.
pub(super) fn ask(
    programs: &[Program],
    until: Instant,
    close: fn(&Program, Duration) -> bool,
) -> HashSet<u32> {
    let (sender, receiver) = mpsc::channel();
    let mut waiting = 0;
    for program in programs.iter().take(MOST_ASKED).cloned() {
        let sender = sender.clone();
        let started = std::thread::Builder::new()
            .name("agent-stop-close".to_string())
            .spawn(move || {
                let within = until.saturating_duration_since(Instant::now());
                let asked = opens_windows(&program.image) && close(&program, within);
                let _ = sender.send((program.pid, asked));
            });
        waiting += usize::from(started.is_ok());
    }
    let mut asked = HashSet::new();
    while waiting > 0 {
        let left = until.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(left) {
            Ok((pid, true)) => {
                asked.insert(pid);
            }
            Ok((_, false)) => {}
            Err(_) => break,
        }
        waiting -= 1;
    }
    asked
}

/// Whether the program at `image` was built to open windows. A command line
/// program has none to close, and is not asked. Nor is one whose file is on
/// another machine: it would be asked for in the name of the system account.
fn opens_windows(image: &str) -> bool {
    #[cfg(target_os = "windows")]
    if crate::process_control::agent_quarantine::stays_here(std::path::Path::new(image)).is_err() {
        return false;
    }
    std::fs::File::open(image)
        .ok()
        .and_then(|mut file| subsystem(&mut file))
        == Some(IMAGE_SUBSYSTEM_WINDOWS_GUI)
}

const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;

/// The subsystem a Windows program was linked for, from its header (the PE
/// format's `IMAGE_OPTIONAL_HEADER.Subsystem`, at the same place in 32-bit
/// and 64-bit programs).
fn subsystem(program: &mut (impl Read + Seek)) -> Option<u16> {
    let mut dos = [0u8; 64];
    program.read_exact(&mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let pe_at = u32::from_le_bytes(dos[60..64].try_into().ok()?);
    program.seek(SeekFrom::Start(u64::from(pe_at))).ok()?;
    // The signature, the file header and the optional header up to the
    // field.
    let mut header = [0u8; 4 + 20 + 70];
    program.read_exact(&mut header).ok()?;
    let optional_magic = u16::from_le_bytes([header[24], header[25]]);
    if &header[..4] != b"PE\0\0" || ![0x10b, 0x20b].contains(&optional_magic) {
        return None;
    }
    Some(u16::from_le_bytes([header[92], header[93]]))
}

#[cfg(target_os = "windows")]
pub(super) mod in_session {
    use super::Program;
    use crate::account_session::{
        launch_for_home, run_in_session_captured, system_dir, RunAs, StartKind,
    };
    use flodbadd::process_events::process_start_ms;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        OpenProcess, CREATE_NO_WINDOW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Holds a process's pid: it is not handed out again while this lives.
    struct Held(HANDLE);

    impl Held {
        /// The process that started at `start_ms` under `pid`, no other.
        fn of(pid: u32, start_ms: u64) -> Option<Self> {
            // SAFETY: the handle is closed when this is dropped.
            let handle =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
            let held = Self(handle);
            (process_start_ms(pid) == Some(start_ms)).then_some(held)
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            // SAFETY: opened in `of`, closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    fn session_of(pid: u32) -> Option<u32> {
        let mut session = 0u32;
        // SAFETY: `session` outlives the call.
        unsafe { ProcessIdToSessionId(pid, &mut session) }.ok()?;
        Some(session)
    }

    /// The home of the account `pid` runs as.
    fn home_of(pid: u32) -> Option<PathBuf> {
        let pid = Pid::from_u32(pid);
        let mut system = sysinfo::System::new().ok()?;
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing()
                .with_user(UpdateKind::Always)
                .without_tasks(),
        );
        let account = system.process(pid)?.user_id()?;
        crate::runner_cli::profile_path_from_sid(&std::ops::Deref::deref(account).to_string())
    }

    /// Asks the windows of `program` to close. Whether they were asked: not
    /// when it has none, nor when its session is not the one its account's
    /// programs start in.
    pub fn close_program(program: &Program, within: Duration) -> bool {
        let Some(_held) = Held::of(program.pid, program.start_ms) else {
            return false;
        };
        let Some(session) = session_of(program.pid) else {
            return false;
        };
        let Some(home) = home_of(program.pid) else {
            return false;
        };
        let system = system_dir();
        let taskkill = system.join("taskkill.exe");
        let arguments = format!("/PID {}", program.pid);
        // The request shows nothing: a session the user left will do.
        match launch_for_home(Some(&home), StartKind::Background).map(|launch| launch.run_as) {
            Ok(RunAs::Session { token, .. }) if token.session_id == session => {
                run_in_session_captured(
                    &token,
                    &taskkill,
                    &format!("taskkill.exe {arguments}"),
                    &system,
                    Vec::new(),
                    within,
                )
                .is_ok_and(|run| run.exit_code == 0)
            }
            Ok(RunAs::Process) if session_of(std::process::id()) == Some(session) => {
                run_here(&taskkill, &arguments, within)
            }
            _ => false,
        }
    }

    /// The same, from a process of the account itself.
    fn run_here(taskkill: &Path, arguments: &str, within: Duration) -> bool {
        let until = Instant::now() + within;
        let Ok(mut child) = Command::new(taskkill)
            .args(arguments.split(' '))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
        else {
            return false;
        };
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    let _ = child.kill();
                    return false;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// The start of a program with this optional header and subsystem.
    fn program(magic: u16, subsystem: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
        bytes[128..132].copy_from_slice(b"PE\0\0");
        bytes[152..154].copy_from_slice(&magic.to_le_bytes());
        bytes[220..222].copy_from_slice(&subsystem.to_le_bytes());
        bytes
    }

    #[test]
    fn only_a_program_with_windows_is_asked() {
        for magic in [0x10b, 0x20b] {
            assert_eq!(subsystem(&mut Cursor::new(program(magic, 2))), Some(2));
            assert_eq!(subsystem(&mut Cursor::new(program(magic, 3))), Some(3));
        }
        for other in [
            Vec::new(),
            b"#!/bin/sh\necho\n".to_vec(),
            program(0x107, 2),
            program(0x20b, 2)[..200].to_vec(),
        ] {
            assert_eq!(subsystem(&mut Cursor::new(other)), None);
        }
        assert!(!opens_windows("/no/such/program.exe"));
    }

    fn windowed(name: &str, pid: u32) -> Program {
        let path =
            std::env::temp_dir().join(format!("edamame-asked-{}-{name}.exe", std::process::id()));
        std::fs::write(&path, program(0x20b, 2)).expect("a program of the test");
        Program {
            pid,
            start_ms: 1,
            image: path.to_string_lossy().into_owned(),
        }
    }

    /// One that answers in time is waited for, one that does not counts as
    /// not asked and holds up nobody.
    #[test]
    fn a_request_that_does_not_come_back_is_not_waited_for() {
        let programs = [
            windowed("quick", 7),
            windowed("slow", 8),
            windowed("no", 9),
            Program {
                pid: 7,
                start_ms: 1,
                image: "/no/such/program.exe".to_string(),
            },
        ];
        let started = Instant::now();
        let asked = ask(
            &programs,
            started + Duration::from_millis(500),
            |program, _| match program.pid {
                8 => {
                    std::thread::sleep(Duration::from_secs(5));
                    true
                }
                pid => pid == 7,
            },
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(asked, HashSet::from([7]));
        for program in &programs[..3] {
            let _ = std::fs::remove_file(&program.image);
        }
    }
}
