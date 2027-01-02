//! A program that crashed in native code is reported at its next start, from
//! what Windows recorded, and a local listener takes the place of Sentry.
//!
//! The test starts itself as the program: it crashes in each way, and the
//! next start must send the one event. It needs Windows Error Reporting, as
//! the product does; each report is printed (`--nocapture`).

#![cfg(all(target_os = "windows", feature = "monitoring"))]

mod sentry_listener;

use edamame_foundation::{logger, native_crash};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const ROLE: &str = "NATIVE_CRASH_TEST_ROLE";
const FOLDER: &str = "NATIVE_CRASH_TEST_FOLDER";
const DSN: &str = "NATIVE_CRASH_TEST_DSN";
const VERSION: &str = "9.8.7";

/// Not the error mode of the process that started the test: a CI runner's
/// turns the recording of crashes off for what it starts.
const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;

/// The ways to crash, with the exit code and the module it is recorded in:
/// the program itself, one of Windows, or either.
const WAYS: [(&str, u32, Option<&str>); 4] = [
    ("access-violation", 0xC000_0005, Some("")),
    ("fail-fast", 0xC000_0409, Some("")),
    ("abort", 0xC000_0409, Some("ucrtbase.dll")),
    ("stack-overflow", 0xC000_00FD, None),
];

#[allow(unconditional_recursion)]
fn overflow(depth: u64) -> u64 {
    let block = std::hint::black_box([depth; 512]);
    overflow(depth + 1) + std::hint::black_box(block)[7]
}

fn crash(way: &str) {
    extern "C" {
        /// The C runtime's, which `std::terminate` ends in.
        fn abort() -> !;
    }
    match way {
        "access-violation" => {
            let nowhere = std::hint::black_box(8usize) as *const u8;
            // SAFETY: there is none: the program is there to crash.
            std::hint::black_box(unsafe { nowhere.read_volatile() });
        }
        "fail-fast" => std::process::abort(),
        // SAFETY: it takes nothing and does not return.
        "abort" => unsafe { abort() },
        "stack-overflow" => {
            std::hint::black_box(overflow(0));
        }
        other => panic!("no such way: {other}"),
    }
}

/// The program, when the test started it: nothing in an ordinary run.
#[test]
fn the_program() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let folder = std::env::var(FOLDER).unwrap();
    logger::init_logger("posture", &std::env::var(DSN).unwrap(), VERSION, "", &[]);
    native_crash::follow_this_run_in(Path::new(&folder), "posture", VERSION);
    match role.as_str() {
        "off" => logger::set_error_reporting_enabled(false),
        "start" => {
            logger::set_error_reporting_enabled(true);
            // The report leaves on a thread of its own, and the earlier runs
            // are forgotten after it.
            let noted = Path::new(&folder).join("posture.json");
            let until = Instant::now() + Duration::from_secs(20);
            while Instant::now() < until {
                let runs = std::fs::read_to_string(&noted).unwrap_or_default();
                if runs.matches("\"process\"").count() == 1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        way => {
            logger::set_error_reporting_enabled(true);
            crash(way);
        }
    }
}

/// The program under a name of its own, in a folder of its own: a program is
/// reported three times a day at most, counted by its name in the log.
struct Program {
    folder: tempfile::TempDir,
    name: String,
    dsn: String,
}

impl Program {
    fn new(way: &str, dsn: &str) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let name = format!("{way}-{}.exe", std::process::id());
        std::fs::copy(std::env::current_exe().unwrap(), folder.path().join(&name)).unwrap();
        Self {
            folder,
            name,
            dsn: dsn.to_string(),
        }
    }

    fn noted(&self) -> std::path::PathBuf {
        self.folder.path().join("posture.json")
    }

    /// Runs it to its end and returns its exit code. Windows Error Reporting
    /// holds a crashed process while it records the crash.
    fn run(&self, role: &str) -> Option<u32> {
        let mut program = Command::new(self.folder.path().join(&self.name))
            .args(["--exact", "the_program", "--nocapture"])
            .env(ROLE, role)
            .env(FOLDER, self.folder.path())
            .env(DSN, &self.dsn)
            // A debug build in a CI job reports nothing: this test is one there.
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .creation_flags(CREATE_DEFAULT_ERROR_MODE)
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(120);
        while Instant::now() < until {
            if let Some(status) = program.try_wait().unwrap() {
                return status.code().map(|code| code as u32);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        program.kill().unwrap();
        program.wait().unwrap();
        None
    }
}

#[test]
fn a_crash_in_native_code_is_reported_once_at_the_next_start() {
    if std::env::var(ROLE).is_ok() {
        return;
    }
    let (dsn, items) = sentry_listener::start();
    for (way, code, module) in WAYS {
        let program = Program::new(way, &dsn);
        let start = || -> Vec<serde_json::Value> {
            assert_eq!(program.run("start"), Some(0));
            let received = sentry_listener::drain(&items).into_iter();
            received
                .map(|item| {
                    assert_eq!(item.kind, "event", "{item:?}");
                    item.payload
                })
                .collect()
        };
        assert!(start().is_empty(), "{way}: nothing crashed yet");
        let ended = program.run(way);
        assert!(ended.is_none() || ended == Some(code), "{way}: {ended:x?}");

        let mut received = Vec::new();
        for _ in 0..6 {
            received = start();
            if !received.is_empty() {
                break;
            }
        }
        assert_eq!(
            received.len(),
            1,
            "{way}: one event (none: is Windows Error Reporting on?): {received:?}"
        );
        let event = &received[0];
        println!("{way}:\n{event:#}");
        let exception = &event["exception"]["values"][0];
        let value = exception["value"].as_str().unwrap();
        let place = value
            .strip_prefix(&format!("0x{code:08X} in "))
            .unwrap_or_else(|| panic!("{way}: {value}"));
        let (named, offset) = place.split_once("+0x").expect("a module and an offset");
        assert!(u64::from_str_radix(offset, 16).is_ok(), "{way}: {value}");
        match module {
            Some("") => assert_eq!(named, program.name),
            Some(module) => assert_eq!(named.to_lowercase(), module),
            None => assert_ne!(named, "other"),
        }
        assert_eq!(event["release"], VERSION);
        assert_eq!(event["level"], "fatal");
        assert_eq!(event["tags"]["exe"], "posture");
        assert_eq!(event["tags"]["os"], "windows");
        let build = event["tags"]["windows_build"].as_str().unwrap();
        assert!(build.parse::<u32>().is_ok(), "{build:?}");
        // No folder, no account, no computer, no list of modules.
        let text = event.to_string();
        assert!(!text.contains('\\'), "{text}");
        assert!(event["debug_meta"].is_null(), "{text}");
        for name in ["USERNAME", "COMPUTERNAME"] {
            if let Ok(name) = std::env::var(name) {
                assert!(!text.contains(&name), "{name} left: {text}");
            }
        }

        assert!(start().is_empty(), "{way}: reported twice");
    }
}

/// Turned off after a crash, and on again: the crash is not reported.
#[test]
fn a_crash_is_forgotten_once_reports_are_off() {
    if std::env::var(ROLE).is_ok() {
        return;
    }
    let (dsn, items) = sentry_listener::start();
    let program = Program::new("forgotten", &dsn);
    program.run("fail-fast");
    assert!(program.noted().exists());
    assert_eq!(program.run("off"), Some(0));
    assert!(!program.noted().exists());
    assert_eq!(program.run("start"), Some(0));
    let received = sentry_listener::drain(&items);
    assert!(received.is_empty(), "{received:?}");
}
