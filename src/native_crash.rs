//! Crashes of this product's own programs in native code on Windows,
//! reported at the next start.
//!
//! A panic and an error line leave the process that had them. An access
//! violation, a fail-fast (`__fastfail`, `abort`, `std::terminate`) and a
//! stack overflow end theirs at once, and a fail-fast runs none of its
//! handlers. Windows records all of them: Windows Error Reporting writes an
//! `Application Error` event (1000) with the exception code, the module and
//! the offset in it to the Application log, which a service and the person at
//! the computer may read. So nothing is registered, and nothing runs in a
//! process that crashed.
//!
//! Each run notes its process id, its creation time and its version in its
//! account's private folder. The next start of the same program looks the
//! earlier runs up in the log, by both numbers: it finds the crashes of its
//! own account's runs and no other's. Each one is an event, sent as every
//! other is (`logger`: the crash-report setting, the scrub, the transport),
//! and its run is forgotten. Turning crash reports off forgets every run: a
//! crash while they were off is never reported.
//!
//! What leaves is the exception code, the module and the offset in it, the
//! program and its version, the time and the build of Windows. A module
//! outside this program's folder and the Windows folder is "other", and no
//! folder is named. The log holds no stack, and no memory is read.
//!
//! Not covered: a run that ended before it noted itself, a command that runs
//! once, a machine whose policy turns Windows Error Reporting off, and a
//! program whose parent process asked for no crash handling
//! (`SEM_NOGPFAULTERRORBOX` is inherited).

use crate::whole_file::{self, NewFile};
use chrono::{DateTime, TimeDelta, Utc};
use sentry::protocol::{Event, Exception, Level, Mechanism};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Earlier runs one program remembers.
const MAX_RUNS: usize = 8;
/// Crashes of one program that are reported in 24 hours.
const MAX_A_DAY: usize = 3;
/// What is said of a module that is neither this program's nor Windows'.
const OTHER: &str = "other";
/// What the log says of an address in no module.
const UNKNOWN: &str = "unknown";

/// One run of a program: what Windows names it by, and its version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Run {
    process: u32,
    /// Creation time of the process, as Windows counts it (a `FILETIME`).
    created: u64,
    version: String,
}

/// The runs of one program of this account, kept in a file of its private
/// folder.
struct Runs {
    file: PathBuf,
    own: Run,
}

impl Runs {
    fn new(folder: &Path, executable_type: &str, own: Run) -> Self {
        Self {
            file: folder.join(format!("{executable_type}.json")),
            own,
        }
    }

    /// The runs before this one, oldest first. None when the file is not
    /// there or is not one of ours.
    fn earlier(&self) -> Vec<Run> {
        let mut runs: Vec<Run> = std::fs::read(&self.file)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        runs.retain(|run| *run != self.own);
        runs
    }

    /// Keeps the newest of `earlier`, and this run.
    fn keep(&self, mut earlier: Vec<Run>) -> std::io::Result<()> {
        earlier.push(self.own.clone());
        let excess = earlier.len().saturating_sub(MAX_RUNS);
        earlier.drain(..excess);
        let bytes = serde_json::to_vec(&earlier)?;
        whole_file::replace(&self.file, &bytes, NewFile::OwnerOnly)
    }

    fn forget(&self) -> std::io::Result<()> {
        match std::fs::remove_file(&self.file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// A crash as the log holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Crash {
    at: DateTime<Utc>,
    /// File name of the program.
    program: String,
    program_path: String,
    module_path: String,
    code: u32,
    offset: u64,
    process: u32,
    created: u64,
}

impl Crash {
    /// From the XML of an `Application Error` event. Windows 10 and its
    /// servers wrote the values without names, later versions name them: the
    /// order is the same.
    fn from_event(xml: &str) -> Option<Self> {
        let values = event_values(xml);
        let value = |at: usize| values.get(at).map(String::as_str);
        Some(Self {
            at: event_time(xml)?,
            program: value(0)?.to_string(),
            code: hex(value(6)?)?.try_into().ok()?,
            offset: hex(value(7)?)?,
            process: hex(value(8)?)?.try_into().ok()?,
            created: hex(value(9)?)?,
            program_path: value(10)?.to_string(),
            module_path: value(11)?.to_string(),
        })
    }

    fn is_of(&self, run: &Run) -> bool {
        self.process == run.process && self.created == run.created
    }

    /// Where it happened, without a folder: `<module>+0x<offset>`, or
    /// [`OTHER`], or [`UNKNOWN`] for an address in no module, whose "offset"
    /// is the address.
    fn place(&self, windows_folder: &str) -> String {
        match module_named(&self.module_path, &self.program_path, windows_folder) {
            named @ (OTHER | UNKNOWN) => named.to_string(),
            module => format!("{module}+0x{:x}", self.offset),
        }
    }

    /// The report. The program, the system and the architecture are tags that
    /// every event gets.
    fn event(&self, run: &Run, windows_folder: &str, build: &str) -> Event<'static> {
        let code = format!("0x{:08X}", self.code);
        let place = self.place(windows_folder);
        // The same for every report of this crash: one sent a second time,
        // because the first start ended before it forgot the run, is dropped
        // where it arrives.
        let digest = Sha256::digest(format!("{}:{}", run.created, run.process));
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Event {
            event_id: sentry::types::Uuid::from_bytes(id),
            level: Level::Fatal,
            timestamp: self.at.into(),
            release: Some(run.version.clone().into()),
            fingerprint: vec![
                "native crash".into(),
                code.clone().into(),
                place.clone().into(),
            ]
            .into(),
            exception: vec![Exception {
                ty: format!("Native crash: {}", kind(self.code)),
                value: Some(format!("{code} in {place}")),
                mechanism: Some(Mechanism {
                    ty: "windows_error_reporting".into(),
                    handled: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            }]
            .into(),
            tags: [("windows_build".to_string(), build.to_string())].into(),
            ..Default::default()
        }
    }
}

/// The exception codes a person knows by name.
fn kind(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "access violation",
        0xC000_0409 | 0xC000_0602 => "fail-fast",
        0xC000_00FD => "stack overflow",
        0xC000_0374 => "heap corruption",
        0xC000_001D => "illegal instruction",
        0xE06D_7363 => "C++ exception",
        _ => "exception",
    }
}

/// The name a module may be reported by: its file's, when it is in the folder
/// of the program that crashed or in the Windows folder.
fn module_named<'a>(module_path: &'a str, program_path: &str, windows_folder: &str) -> &'a str {
    if module_path.eq_ignore_ascii_case(UNKNOWN) {
        return UNKNOWN;
    }
    let Some((_, name)) = module_path.rsplit_once('\\') else {
        return OTHER;
    };
    let program_folder = program_path
        .rsplit_once('\\')
        .map_or("", |(folder, _)| folder);
    let known = is_below(module_path, program_folder) || is_below(module_path, windows_folder);
    let plain = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c));
    if known && plain {
        name
    } else {
        OTHER
    }
}

/// Whether `path` is below `folder`, as Windows compares them.
fn is_below(path: &str, folder: &str) -> bool {
    let plain = |path: &str| {
        path.trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let folder = plain(folder);
    !folder.is_empty()
        && !path.split('\\').any(|part| part == "..")
        && plain(path)
            .strip_prefix(&folder)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).ok()
}

/// `TimeCreated` of an event.
fn event_time(xml: &str) -> Option<DateTime<Utc>> {
    let (_, rest) = xml.split_once("SystemTime=")?;
    let quote = rest.chars().next()?;
    let (time, _) = rest[quote.len_utf8()..].split_once(quote)?;
    DateTime::parse_from_rfc3339(time).ok().map(Into::into)
}

/// The values of an event's `EventData`, in their order.
fn event_values(xml: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut rest = xml.split_once("<EventData").map_or("", |(_, rest)| rest);
    while let Some((_, element)) = rest.split_once("<Data") {
        let Some((tag, after)) = element.split_once('>') else {
            break;
        };
        if tag.ends_with('/') {
            values.push(String::new());
            rest = after;
            continue;
        }
        let Some((text, after)) = after.split_once("</Data>") else {
            break;
        };
        // `&amp;` last: what it gives back is text, not another entity.
        let text = text
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&");
        values.push(text.trim().to_string());
        rest = after;
    }
    values
}

/// The crashes of `runs` among `crashes` that are reported, oldest run first:
/// at most [`MAX_A_DAY`] of the program in the 24 hours up to each.
fn to_report<'a>(runs: &'a [Run], crashes: &'a [Crash]) -> Vec<(&'a Run, &'a Crash)> {
    runs.iter()
        .filter_map(|run| Some((run, crashes.iter().find(|crash| crash.is_of(run))?)))
        .filter(|(_, crash)| {
            let before = crashes.iter().filter(|other| {
                other.program.eq_ignore_ascii_case(&crash.program)
                    && other.at < crash.at
                    && crash.at - other.at < TimeDelta::days(1)
            });
            before.count() < MAX_A_DAY
        })
        .collect()
}

#[cfg(target_os = "windows")]
pub(crate) use on_windows::reports_turned;
#[cfg(target_os = "windows")]
pub use on_windows::{follow_this_run, follow_this_run_in};

#[cfg(target_os = "windows")]
mod on_windows {
    use super::*;
    use std::sync::OnceLock;
    use std::time::Duration;
    use tracing::{debug, info, warn};
    use windows::core::{Free, HSTRING};
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::EventLog::{
        EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
        EvtRenderEventXml, EVT_HANDLE,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    /// How far back the log is read: an older crash is not reported.
    const MAX_AGE_DAYS: i64 = 7;
    /// Events read at one start, the newest first.
    const MAX_EVENTS: usize = 500;
    /// For the reports of one start to leave, a little more than the
    /// transport gives one.
    const FLUSH: Duration = Duration::from_secs(35);

    static RUNS: OnceLock<Runs> = OnceLock::new();

    /// Notes this run, so that the next start can report its crash. Called
    /// once by a program that stays (the app, a service), when its logger is
    /// set up and before it learns the crash-report setting. Does nothing in
    /// a process that sends no reports at all.
    pub fn follow_this_run(executable_type: &str, version: &str) {
        let Some(folder) = crate::model_copies::shared_private_dir("crash-reports") else {
            return;
        };
        if let Err(e) = crate::model_copies::prepare_shared_private_dir(&folder) {
            warn!("A crash of this program in native code will not be reported: {e}");
            return;
        }
        follow_this_run_in(&folder, executable_type, version);
    }

    /// [`follow_this_run`] with the folder given, which is there.
    pub fn follow_this_run_in(folder: &Path, executable_type: &str, version: &str) {
        let sends = sentry::Hub::current()
            .client()
            .is_some_and(|client| client.is_enabled());
        let Some(created) = this_process_created().filter(|_| sends) else {
            return;
        };
        let own = Run {
            process: std::process::id(),
            created,
            version: version.to_string(),
        };
        let runs = Runs::new(folder, executable_type, own);
        if let Err(e) = runs.keep(runs.earlier()) {
            warn!("A crash of this program in native code will not be reported: {e}");
            return;
        }
        let _ = RUNS.set(runs);
    }

    /// The crash-report setting this process was told. On: the crashes of the
    /// earlier runs are reported, on a thread of their own. Off: no run is
    /// remembered.
    pub(crate) fn reports_turned(on: bool) {
        let Some(runs) = RUNS.get() else {
            return;
        };
        if !on {
            if let Err(e) = runs.forget() {
                warn!("The noted runs of this program were not removed: {e}");
            }
            return;
        }
        let _ = std::thread::Builder::new()
            .name("native-crashes".into())
            .spawn(move || report_earlier(runs));
    }

    fn report_earlier(runs: &Runs) {
        let mut earlier = runs.earlier();
        let events = application_errors().unwrap_or_else(|e| {
            debug!("The Application log could not be read: {e}");
            Vec::new()
        });
        let crashes: Vec<Crash> = events
            .iter()
            .filter_map(|xml| Crash::from_event(xml))
            .collect();
        let windows_folder = std::env::var("SystemRoot").unwrap_or_default();
        let build = sysinfo::System::kernel_version().unwrap_or_default();
        let reported = to_report(&earlier, &crashes);
        for (run, crash) in &reported {
            info!(
                "An earlier run of this program crashed in native code: 0x{:08X} in {}",
                crash.code,
                crash.place(&windows_folder)
            );
            sentry::capture_event(crash.event(run, &windows_folder, &build));
        }
        if !reported.is_empty() {
            if let Some(client) = sentry::Hub::current().client() {
                client.flush(Some(FLUSH));
            }
        }
        if !crate::logger::error_reporting_enabled() {
            return;
        }
        // Forgotten once sent, and this run noted again when it had been
        // forgotten (reports turned off, then on).
        earlier.retain(|run| !crashes.iter().any(|crash| crash.is_of(run)));
        if let Err(e) = runs.keep(earlier) {
            warn!("The noted runs of this program were not written: {e}");
        }
    }

    fn this_process_created() -> Option<u64> {
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: this process's own handle, and out parameters that are local.
        unsafe { GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user) }.ok()?;
        Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    /// A handle of the event log, closed when dropped.
    struct Handle(EVT_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle this module opened, closed once.
            unsafe { self.0.free() };
        }
    }

    /// The `Application Error` events of the last days as XML, the newest
    /// first.
    fn application_errors() -> windows::core::Result<Vec<String>> {
        let query = format!(
            "*[System[Provider[@Name='Application Error'] and (EventID=1000) \
             and TimeCreated[timediff(@SystemTime) <= {}]]]",
            TimeDelta::days(MAX_AGE_DAYS).num_milliseconds()
        );
        // SAFETY: two strings that outlive the call.
        let found = Handle(unsafe {
            EvtQuery(
                None,
                &HSTRING::from("Application"),
                &HSTRING::from(query),
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            )
        }?);
        let mut events = Vec::new();
        while events.len() < MAX_EVENTS {
            let mut next = [0isize; 16];
            let mut count = 0u32;
            // SAFETY: an open query, and out parameters that are local. It
            // fails once there is no further event.
            if unsafe { EvtNext(found.0, &mut next, 5_000, 0, &mut count) }.is_err() {
                break;
            }
            for event in next.iter().take(count as usize) {
                events.extend(event_xml(&Handle(EVT_HANDLE(*event))));
            }
        }
        Ok(events)
    }

    fn event_xml(event: &Handle) -> Option<String> {
        let (mut used, mut count) = (0u32, 0u32);
        let mut render = |buffer: &mut [u16]| {
            let bytes = std::mem::size_of_val(buffer) as u32;
            // SAFETY: an open event, and a buffer of the size given.
            unsafe {
                EvtRender(
                    None,
                    event.0,
                    EvtRenderEventXml.0,
                    bytes,
                    Some(buffer.as_mut_ptr().cast()),
                    &mut used,
                    &mut count,
                )
            }
            .map(|()| used)
            .map_err(|_| used)
        };
        // The first call says how many bytes the text takes.
        let needed = render(&mut []).unwrap_or_else(|needed| needed);
        let mut text = vec![0u16; (needed as usize).div_ceil(2)];
        render(&mut text).ok()?;
        Some(
            String::from_utf16_lossy(&text)
                .trim_end_matches('\0')
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An event of Windows 10 (19041) as it was recorded and published, with
    /// the names of the program and the computer replaced: no name on a value.
    const WINDOWS_10: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
  <Provider Name="Application Error" />
  <EventID Qualifiers="0">1000</EventID>
  <Version>0</Version>
  <Level>2</Level>
  <Task>100</Task>
  <Opcode>0</Opcode>
  <Keywords>0x80000000000000</Keywords>
  <TimeCreated SystemTime="2021-10-29T10:40:58.1624792Z" />
  <EventRecordID>23932</EventRecordID>
  <Correlation />
  <Execution ProcessID="0" ThreadID="0" />
  <Channel>Application</Channel>
  <Computer>computer</Computer>
  <Security />
  </System>
  <EventData>
  <Data>program.exe</Data>
  <Data>4.1.2.1</Data>
  <Data>61772ed8</Data>
  <Data>ntdll.dll</Data>
  <Data>10.0.19041.1288</Data>
  <Data>a280d1d6</Data>
  <Data>c0000005</Data>
  <Data>000000000002a9c0</Data>
  <Data>6e4c</Data>
  <Data>01d7ccb17554bda3</Data>
  <Data>C:\Program Files\Program\program.exe</Data>
  <Data>C:\Windows\SYSTEM32\ntdll.dll</Data>
  <Data>9bf7f2d7-5c49-431f-be39-c07944117e05</Data>
  <Data />
  <Data />
  </EventData>
  </Event>"#;

    /// An event of Windows Server 2025 (26100), likewise, as the log's own
    /// call renders it (one line, single quotes): a fail-fast of `abort`.
    const WINDOWS_SERVER_2025: &str = concat!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>",
        "<Provider Name='Application Error' Guid='{a0e9b465-b939-57d7-b27d-95d8e925ff57}'/>",
        "<EventID>1000</EventID><Version>0</Version><Level>2</Level><Task>100</Task>",
        "<Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>",
        "<TimeCreated SystemTime='2025-06-12T05:35:40.0763552Z'/>",
        "<EventRecordID>96498</EventRecordID><Correlation/>",
        "<Execution ProcessID='6232' ThreadID='7624'/><Channel>Application</Channel>",
        "<Computer>computer</Computer><Security UserID='S-1-5-18'/></System><EventData>",
        "<Data Name='AppName'>program.exe</Data>",
        "<Data Name='AppVersion'>10.0.26100.1882</Data>",
        "<Data Name='AppTimeStamp'>c6bd45bd</Data>",
        "<Data Name='ModuleName'>ucrtbase.dll</Data>",
        "<Data Name='ModuleVersion'>10.0.26100.4202</Data>",
        "<Data Name='ModuleTimeStamp'>32a4a0e5</Data>",
        "<Data Name='ExceptionCode'>c0000409</Data>",
        "<Data Name='FaultingOffset'>000000000001cba8</Data>",
        "<Data Name='ProcessId'>0x2b38</Data>",
        "<Data Name='ProcessCreationTime'>0x1dbdb38ffc3e818</Data>",
        "<Data Name='AppPath'>c:\\program files\\r&amp;d\\program.exe</Data>",
        "<Data Name='ModulePath'>C:\\WINDOWS\\System32\\ucrtbase.dll</Data>",
        "<Data Name='IntegratorReportId'>0449aa96-d846-4571-8595-4bcd7293f477</Data>",
        "<Data Name='PackageFullName'></Data><Data Name='PackageRelativeAppId'/>",
        "</EventData></Event>"
    );

    const WINDOWS: &str = r"C:\Windows";

    fn time(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    fn run(process: u32, created: u64) -> Run {
        Run {
            process,
            created,
            version: "2.4.3".into(),
        }
    }

    /// The crash of `run` in a module of the program's own folder.
    fn crash(run: &Run, at: &str) -> Crash {
        Crash {
            at: time(at),
            program: "edamame_posture.exe".into(),
            program_path: r"C:\Users\alice\tools\edamame_posture.exe".into(),
            module_path: r"C:\Users\alice\tools\edamame_posture.exe".into(),
            code: 0xC000_0005,
            offset: 0x1234,
            process: run.process,
            created: run.created,
        }
    }

    #[test]
    fn an_event_is_read_with_and_without_names_on_its_values() {
        let crash = Crash::from_event(WINDOWS_10).unwrap();
        assert_eq!(crash.at, time("2021-10-29T10:40:58.1624792Z"));
        assert_eq!(crash.program, "program.exe");
        assert_eq!((crash.code, crash.offset), (0xC000_0005, 0x2a9c0));
        assert_eq!(
            (crash.process, crash.created),
            (0x6e4c, 0x01d7_ccb1_7554_bda3)
        );
        assert_eq!(crash.place(WINDOWS), "ntdll.dll+0x2a9c0");

        let crash = Crash::from_event(WINDOWS_SERVER_2025).unwrap();
        assert_eq!(crash.at, time("2025-06-12T05:35:40.0763552Z"));
        assert_eq!((crash.code, crash.offset), (0xC000_0409, 0x1cba8));
        assert_eq!(
            (crash.process, crash.created),
            (0x2b38, 0x01db_db38_ffc3_e818)
        );
        assert_eq!(crash.program_path, r"c:\program files\r&d\program.exe");
        assert_eq!(crash.place(WINDOWS), "ucrtbase.dll+0x1cba8");
    }

    #[test]
    fn a_text_that_is_no_such_event_is_no_crash() {
        for text in [
            "",
            "<Event/>",
            "<EventData><Data>program.exe</Data></EventData>",
            "<EventData><Data",
            "<EventData><Data>never closed",
        ] {
            assert_eq!(Crash::from_event(text), None, "{text}");
        }
        for (value, other) in [
            ("c0000409", "not a code"),
            ("0x2b38", "0x1000000000"),
            ("0x1dbdb38ffc3e818", ""),
            ("2025-06-12T05:35:40.0763552Z", "yesterday"),
        ] {
            let text = WINDOWS_SERVER_2025.replace(value, other);
            assert_eq!(Crash::from_event(&text), None, "{value} as {other:?}");
        }
    }

    #[test]
    fn a_module_is_named_in_this_programs_folder_and_in_windows_only() {
        let program = r"C:\Program Files\WindowsApps\Product_2.4.3.0_x64\edamame.exe";
        let named = |module: &str| module_named(module, program, WINDOWS).to_string();
        for (module, name) in [
            (
                r"c:\program files\windowsapps\product_2.4.3.0_x64\flutter_windows.dll",
                "flutter_windows.dll",
            ),
            (r"C:\WINDOWS\System32\ntdll.dll", "ntdll.dll"),
            (
                r"\\?\C:\Windows\System32\DriverStore\FileRepository\nv.inf_amd64\nvwgf2umx.dll",
                "nvwgf2umx.dll",
            ),
            ("unknown", "unknown"),
        ] {
            assert_eq!(named(module), name, "{module}");
        }
        for module in [
            r"C:\Users\alice\AppData\Local\Overlay\hook.dll",
            r"C:\Program Files\Security Product\inject.dll",
            r"C:\WindowsOfAlice\x.dll",
            r"C:\Windows\..\Users\alice\x.dll",
            r"C:\Windows\Temp\alice@example.com.dll",
            r"C:\Windows\Temp\notes of alice.dll",
            r"C:\Windows\",
            r"\\server\alice\x.dll",
            "alice.dll",
            "",
        ] {
            assert_eq!(named(module), OTHER, "{module}");
        }
        // A program or a system folder that is not known names nothing.
        assert_eq!(
            module_named(r"C:\Windows\System32\ntdll.dll", "", ""),
            OTHER
        );
    }

    /// The whole report, after the scrub every event goes through: what may
    /// leave and nothing else, and the scrub takes none of it away.
    #[test]
    fn a_report_holds_the_code_the_place_and_the_version_only() {
        let run = run(0x2b38, 0x01db_db38_ffc3_e818);
        let sent = |crash: &Crash| {
            let event = crash.event(&run, WINDOWS, "26100");
            serde_json::to_value(crate::logger::scrub_sentry_event(event)).unwrap()
        };
        let event = sent(&Crash::from_event(WINDOWS_SERVER_2025).unwrap());
        assert_eq!(
            event,
            serde_json::json!({
                "event_id": event["event_id"],
                "level": "fatal",
                "timestamp": event["timestamp"],
                "release": "2.4.3",
                "fingerprint": ["native crash", "0xC0000409", "ucrtbase.dll+0x1cba8"],
                "exception": {"values": [{
                    "type": "Native crash: fail-fast",
                    "value": "0xC0000409 in ucrtbase.dll+0x1cba8",
                    "mechanism": {"type": "windows_error_reporting", "handled": false},
                }]},
                "tags": {"windows_build": "26100"},
            })
        );
        let at = event["timestamp"].as_f64().unwrap();
        assert!((at - 1_749_706_540.076).abs() < 0.01, "{at}");

        // An address in no module: not said.
        let mut crash = crash(&run, "2027-01-01T10:00:00Z");
        crash.module_path = "unknown".into();
        assert_eq!(crash.place(WINDOWS), "unknown");
        // A module, a program and a folder named after a person.
        crash.program = "alice.exe".into();
        crash.module_path = r"C:\Users\alice\secret\hook.dll".into();
        let text = sent(&crash).to_string();
        assert!(text.contains("0xC0000005 in other\""), "{text}");
        for hidden in ["alice", "Users", "secret", "hook", "1234", "11064"] {
            assert!(!text.contains(hidden), "{hidden} left: {text}");
        }
    }

    /// The process number alone is used again within hours, and the log is
    /// the whole machine's.
    #[test]
    fn only_the_crash_of_a_noted_run_is_reported() {
        let noted = [run(4012, 100), run(7000, 200), run(4012, 300)];
        let of_another = run(4012, 250);
        let crashes = [
            crash(&of_another, "2027-01-01T09:00:00Z"),
            crash(&noted[2], "2027-01-01T10:00:00Z"),
        ];
        assert_eq!(to_report(&noted, &crashes), [(&noted[2], &crashes[1])]);
        assert!(to_report(&noted[..2], &crashes).is_empty());
    }

    #[test]
    fn a_program_that_keeps_crashing_is_reported_a_few_times_a_day() {
        let noted: Vec<Run> = (0..6).map(|i| run(100 + i, u64::from(i))).collect();
        // Five in an hour, and the next one a day later.
        let at = |i: usize| match i {
            5 => "2027-01-02T12:00:00Z".to_string(),
            _ => format!("2027-01-01T10:{i}0:00Z"),
        };
        let mut crashes: Vec<Crash> = noted
            .iter()
            .enumerate()
            .map(|(i, run)| crash(run, &at(i)))
            .collect();
        let reported = |crashes: &[Crash]| -> Vec<u32> {
            let found = to_report(&noted, crashes);
            found.iter().map(|(run, _)| run.process).collect()
        };
        assert_eq!(reported(&crashes), [100, 101, 102, 105]);
        // Another program's crashes do not count.
        for crash in &mut crashes[..3] {
            crash.program = "another.exe".into();
        }
        assert_eq!(reported(&crashes), [100, 101, 102, 103, 104, 105]);
    }

    #[test]
    fn a_program_remembers_its_last_runs_and_none_once_reports_are_off() {
        let folder = tempfile::tempdir().unwrap();
        let runs = |own: Run| Runs::new(folder.path(), "posture", own);
        for i in 0..20 {
            let this = runs(run(i, u64::from(i)));
            this.keep(this.earlier()).unwrap();
        }
        let next = runs(run(20, 20));
        let earlier: Vec<u32> = next.earlier().iter().map(|run| run.process).collect();
        assert_eq!(earlier, [12, 13, 14, 15, 16, 17, 18, 19]);
        // Another program's runs are its own.
        let app = Runs::new(folder.path(), "app", run(21, 21));
        assert!(app.earlier().is_empty());

        next.forget().unwrap();
        assert!(next.earlier().is_empty());
        next.forget().expect("nothing to forget is no failure");

        // Noted again when reports are turned on again.
        next.keep(next.earlier()).unwrap();
        assert!(
            next.earlier().is_empty(),
            "its own run is not an earlier one"
        );
        assert_eq!(runs(run(22, 22)).earlier(), [run(20, 20)]);

        std::fs::write(folder.path().join("posture.json"), "{not ours").unwrap();
        assert!(next.earlier().is_empty());
        next.keep(next.earlier()).unwrap();
        assert_eq!(runs(run(22, 22)).earlier(), [run(20, 20)]);
    }
}
