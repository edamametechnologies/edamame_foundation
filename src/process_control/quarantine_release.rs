//! The release of every quarantine of this machine, for the removal of a
//! package and for support.
//!
//! macOS lets a program change an application that was opened once only when
//! it has Full Disk Access, whatever account it runs as. It judges the program
//! that started the command: an uninstall script run from a terminal is
//! refused what EDAMAME's own service may do. So where macOS refused, the
//! command runs itself once more as a service of its own, which macOS judges
//! as EDAMAME, and takes that answer. Without it a locked application would
//! stay locked for good once EDAMAME is gone.

use super::{
    quarantine_agent_programs, AgentQuarantineAction, AgentQuarantineReport, AgentQuarantineRequest,
};

/// Why a lock or a release failed, when macOS refused the change.
pub const QUARANTINE_MACOS_REFUSES: &str =
    "macOS refuses the change: EDAMAME needs Full Disk Access";

/// Release every quarantine of this machine. The caller is the program's
/// release command: on macOS this may start the same command line again.
pub fn release_every_quarantine() -> AgentQuarantineReport {
    #[cfg(target_os = "macos")]
    return as_a_service::release();
    #[cfg(not(target_os = "macos"))]
    return release_here();
}

fn release_here() -> AgentQuarantineReport {
    quarantine_agent_programs(&AgentQuarantineRequest {
        agents: Vec::new(),
        action: AgentQuarantineAction::RevertAll,
        home: String::new(),
        images: Vec::new(),
    })
}

#[cfg(any(target_os = "macos", test))]
fn was_refused(report: &AgentQuarantineReport) -> bool {
    report
        .files
        .iter()
        .any(|file| file.says(QUARANTINE_MACOS_REFUSES))
}

/// What the two releases say together: what the first one settled, and the
/// answer of the second to the rest. A second one that measured nothing says
/// nothing.
#[cfg(any(target_os = "macos", test))]
fn together(first: AgentQuarantineReport, second: AgentQuarantineReport) -> AgentQuarantineReport {
    if !second.measured {
        return first;
    }
    let same = |a: &super::AgentQuarantineFile, b: &super::AgentQuarantineFile| {
        a.agent == b.agent && a.path == b.path
    };
    let mut files: Vec<_> = first
        .files
        .into_iter()
        .filter(|file| {
            !file.says(QUARANTINE_MACOS_REFUSES)
                || !second.files.iter().any(|other| same(file, other))
        })
        .collect();
    for file in second.files {
        if !files.iter().any(|known| same(known, &file)) {
            files.push(file);
        }
    }
    AgentQuarantineReport { files, ..first }
}

/// The name of the service that the release run by `process` starts. Each has
/// its own: two removals at once must not end each other's service.
#[cfg(any(target_os = "macos", test))]
fn label_for(process: u32) -> String {
    format!("com.edamametechnologies.edamame-quarantine-release.{process}")
}

/// The job of one run of `arguments` (the program first), told in its
/// environment where its answer goes. It runs once, and is never started
/// again.
#[cfg(any(target_os = "macos", test))]
fn job(label: &str, arguments: &[String], answer_in: (&str, &str)) -> String {
    let text = |value: &str| {
        let value = value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!("<string>{value}</string>")
    };
    let arguments: String = arguments.iter().map(|argument| text(argument)).collect();
    let (name, value) = answer_in;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\
         <key>Label</key>{}\
         <key>RunAtLoad</key><true/>\
         <key>KeepAlive</key><false/>\
         <key>ProgramArguments</key><array>{arguments}</array>\
         <key>EnvironmentVariables</key><dict><key>{name}</key>{}</dict>\
         </dict></plist>\n",
        text(label),
        text(value),
    )
}

#[cfg(target_os = "macos")]
mod as_a_service {
    use super::*;
    use std::fs;
    use std::io::{Error, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use tracing::warn;

    /// Where the run as a service writes its answer.
    const ANSWER_IN: &str = "EDAMAME_QUARANTINE_ANSWER_IN";
    /// Only root may look into it.
    const HOME_OF_ROOT: &str = "/private/var/root";
    const ANSWER: &str = "answer.json";
    /// The release of everything, and the start of the service.
    const LIMIT: Duration = Duration::from_secs(
        crate::process_control::AGENT_QUARANTINE_RELEASE_ALL_BUDGET.as_secs() + 15,
    );

    pub(super) fn release() -> AgentQuarantineReport {
        if let Some(folder) = answer_in() {
            let report = release_here();
            if let Err(error) = answer(&folder, &report) {
                warn!("Agent quarantine: the release could not write its answer: {error}");
            }
            return report;
        }
        let report = release_here();
        // SAFETY: geteuid has no preconditions and cannot fail.
        if !was_refused(&report) || unsafe { libc::geteuid() } != 0 {
            return report;
        }
        match run_as_a_service() {
            Ok(second) => together(report, second),
            Err(error) => {
                warn!("Agent quarantine: the release could not run as a service: {error}");
                report
            }
        }
    }

    /// The folder this run writes its answer in, when launchd started it for
    /// that: a private folder of root, made by the run that asked.
    fn answer_in() -> Option<PathBuf> {
        let folder = PathBuf::from(std::env::var_os(ANSWER_IN)?);
        // SAFETY: getppid has no preconditions and cannot fail.
        let is_a_service = unsafe { libc::getppid() } == 1;
        let is_private = fs::symlink_metadata(&folder)
            .is_ok_and(|seen| seen.is_dir() && seen.uid() == 0 && seen.mode() & 0o077 == 0);
        (is_a_service && is_private && folder.parent() == Some(Path::new(HOME_OF_ROOT)))
            .then_some(folder)
    }

    fn answer(folder: &Path, report: &AgentQuarantineReport) -> Result<(), Error> {
        let part = folder.join("answer.part");
        write_new(&part, serde_json::to_string(report)?.as_bytes())?;
        fs::rename(part, folder.join(ANSWER))
    }

    fn write_new(path: &Path, content: &[u8]) -> Result<(), Error> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content)
    }

    /// Run this command line once as a service of the system, and read its
    /// answer.
    fn run_as_a_service() -> Result<AgentQuarantineReport, Error> {
        let mut arguments = vec![std::env::current_exe()?];
        arguments.extend(std::env::args_os().skip(1).map(PathBuf::from));
        let arguments = arguments
            .into_iter()
            .map(|argument| argument.into_os_string().into_string())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::other("the command line is not text"))?;
        let process = std::process::id();
        let label = label_for(process);
        let folder = Path::new(HOME_OF_ROOT).join(format!("edamame-quarantine-release.{process}"));
        // One that an interrupted run of the same number left: only the
        // system account writes here.
        fs::remove_dir_all(&folder).ok();
        fs::DirBuilder::new().mode(0o700).create(&folder)?;
        let result = run_in(&folder, &label, &arguments);
        // Also ends a run that gave no answer in time.
        launchctl(&["bootout", &format!("system/{label}")]).ok();
        fs::remove_dir_all(&folder).ok();
        result
    }

    fn run_in(
        folder: &Path,
        label: &str,
        arguments: &[String],
    ) -> Result<AgentQuarantineReport, Error> {
        let told = folder
            .to_str()
            .ok_or_else(|| Error::other("the folder is not text"))?;
        let plist = folder.join(format!("{label}.plist"));
        write_new(&plist, job(label, arguments, (ANSWER_IN, told)).as_bytes())?;
        // One that an interrupted run of the same number left.
        launchctl(&["bootout", &format!("system/{label}")]).ok();
        launchctl(&["bootstrap", "system", &plist.to_string_lossy()])?;
        let begin = Instant::now();
        while begin.elapsed() < LIMIT {
            match fs::read(folder.join(ANSWER)) {
                Ok(answer) => return Ok(serde_json::from_slice(&answer)?),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        Err(Error::other("no answer in time"))
    }

    fn launchctl(arguments: &[&str]) -> Result<(), Error> {
        let status = Command::new("/bin/launchctl")
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        match status.success() {
            true => Ok(()),
            false => Err(Error::other(format!("launchctl: {status}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        AgentQuarantineFile, QUARANTINE_ALSO_NAMED, QUARANTINE_FAILED, QUARANTINE_OPEN,
        QUARANTINE_RELEASED,
    };
    use super::*;

    fn row(path: &str, state: &str, detail: &str) -> AgentQuarantineFile {
        AgentQuarantineFile {
            agent: "claude_desktop".to_string(),
            path: path.to_string(),
            state: state.to_string(),
            detail: detail.to_string(),
        }
    }

    fn report(files: &[AgentQuarantineFile]) -> AgentQuarantineReport {
        AgentQuarantineReport {
            measured: true,
            detail: String::new(),
            files: files.to_vec(),
        }
    }

    #[test]
    fn only_a_refusal_of_macos_asks_for_a_second_release() {
        let refused = row("/a", QUARANTINE_FAILED, QUARANTINE_MACOS_REFUSES);
        let named = row(
            "/a",
            QUARANTINE_FAILED,
            &format!("{QUARANTINE_MACOS_REFUSES}; {QUARANTINE_ALSO_NAMED}/b"),
        );
        assert!(was_refused(&report(&[refused])));
        assert!(was_refused(&report(&[named])));
        assert!(!was_refused(&report(&[
            row("/a", QUARANTINE_OPEN, QUARANTINE_RELEASED),
            row(
                "/b",
                QUARANTINE_FAILED,
                "another order is changing the file"
            ),
        ])));
        assert!(!was_refused(&report(&[])));
    }

    #[test]
    fn the_second_release_answers_for_what_was_refused_and_for_nothing_else() {
        let released = row("/cli", QUARANTINE_OPEN, QUARANTINE_RELEASED);
        let failed = row("/other", QUARANTINE_FAILED, "read-only");
        let refused = row("/App", QUARANTINE_FAILED, QUARANTINE_MACOS_REFUSES);
        let first = report(&[released.clone(), refused.clone(), failed.clone()]);
        let freed = row("/App", QUARANTINE_OPEN, QUARANTINE_RELEASED);
        // The first release already settled "/cli": the second does not know it.
        assert_eq!(
            together(first.clone(), report(std::slice::from_ref(&freed))).files,
            [released.clone(), failed.clone(), freed]
        );
        // Refused again, not named, or not measured: it is still told.
        for second in [
            report(std::slice::from_ref(&refused)),
            report(&[]),
            AgentQuarantineReport {
                measured: false,
                ..report(&[])
            },
        ] {
            let files = together(first.clone(), second).files;
            assert_eq!(files.len(), 3, "{files:?}");
            assert!(files.contains(&refused), "{files:?}");
        }
    }

    #[test]
    fn two_removals_at_once_have_a_service_each() {
        assert_ne!(label_for(501), label_for(502));
    }

    #[test]
    fn a_job_runs_once_with_the_same_command_line() {
        let arguments = ["/A & B/<x>/helper".to_string(), "release".to_string()];
        let job = job("a.label", &arguments, ("ANSWER_IN", "/private/a&b"));
        for expected in [
            "<key>Label</key><string>a.label</string>",
            "<key>RunAtLoad</key><true/><key>KeepAlive</key><false/>",
            "<array><string>/A &amp; B/&lt;x&gt;/helper</string><string>release</string></array>",
            "<dict><key>ANSWER_IN</key><string>/private/a&amp;b</string></dict>",
        ] {
            assert!(job.contains(expected), "{expected}\n{job}");
        }
    }
}
