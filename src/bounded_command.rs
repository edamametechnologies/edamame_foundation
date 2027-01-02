//! A program of the system, run to its end within a time.
//!
//! It is asked about a file somebody else put on the disk, or one on a disk
//! that no longer answers: its caller goes on after the limit, whatever the
//! program waits for.

/// What a program that ended left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ran {
    /// Its exit code; `None` for one a signal ended.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use run::run_until;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod run {
    use super::Ran;
    use std::io::Read;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::mpsc::{channel, Receiver};
    use std::time::{Duration, Instant};

    /// Most kept of one stream; the rest is read and dropped, so that the program
    /// does not wait to write it.
    pub(super) const MAX_STREAM_BYTES: u64 = 1024 * 1024;

    /// Runs `command`, without input, until `deadline`. `None` when it did not
    /// start, or did not end by then: it is then killed, and what it was asked is
    /// not known.
    pub(crate) fn run_until(command: &mut Command, deadline: Instant) -> Option<Ran> {
        if Instant::now() >= deadline {
            return None;
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().ok()?;
        let streams = (
            child.stdout.take().map(read_aside),
            child.stderr.take().map(read_aside),
        );
        let ran = (|| {
            let stdout = text_by(streams.0?, deadline)?;
            let stderr = text_by(streams.1?, deadline)?;
            let code = status_by(&mut child, deadline)?.code();
            Some(Ran {
                code,
                stdout,
                stderr,
            })
        })();
        if ran.is_none() {
            let _ = child.kill();
            // A program held by the system does not die at once: it is waited for
            // aside.
            std::thread::spawn(move || child.wait());
        }
        ran
    }

    fn read_aside(mut stream: impl Read + Send + 'static) -> Receiver<String> {
        let (done, text) = channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = (&mut stream).take(MAX_STREAM_BYTES).read_to_end(&mut bytes);
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
            done.send(String::from_utf8_lossy(&bytes).into_owned())
        });
        text
    }

    fn text_by(stream: Receiver<String>, deadline: Instant) -> Option<String> {
        stream
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
    }

    /// A program closes its streams just before it ends.
    fn status_by(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
        let mut pause = Duration::from_millis(1);
        loop {
            if let Some(status) = child.try_wait().ok()? {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(50));
        }
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::run::MAX_STREAM_BYTES;
    use super::{run_until, Ran};
    use std::process::Command;
    use std::time::{Duration, Instant};

    fn shell(script: &str, limit: Duration) -> (Option<Ran>, Duration) {
        let started = Instant::now();
        let ran = run_until(
            Command::new("/bin/sh").args(["-c", script]),
            started + limit,
        );
        (ran, started.elapsed())
    }

    #[test]
    fn what_a_program_says_and_how_it_ends_is_told() {
        let (ran, _) = shell("echo out; echo err >&2; exit 3", Duration::from_secs(20));
        let ran = ran.unwrap();
        assert_eq!(
            (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
            (Some(3), "out\n", "err\n")
        );
        let (ran, _) = shell("kill -9 $$", Duration::from_secs(20));
        assert_eq!(ran.unwrap().code, None);
        let deadline = Instant::now() + Duration::from_secs(20);
        assert_eq!(run_until(&mut Command::new("/nonexistent"), deadline), None);
    }

    #[test]
    fn a_program_that_does_not_end_is_left_at_the_limit() {
        // With its streams open, with them closed, and held by one it started.
        for script in [
            "echo out; exec sleep 60",
            "exec >&- 2>&-; exec sleep 60",
            "sleep 20 & exit 0",
        ] {
            let (ran, took) = shell(script, Duration::from_millis(300));
            assert_eq!(ran, None, "{script}");
            assert!(took < Duration::from_secs(15), "{script}: {took:?}");
        }
    }

    #[test]
    fn a_program_that_says_more_than_is_kept_ends() {
        let more = MAX_STREAM_BYTES + 300_000;
        let script = format!("head -c {more} /dev/zero; echo done >&2");
        let (ran, _) = shell(&script, Duration::from_secs(60));
        let ran = ran.unwrap();
        assert_eq!(ran.stdout.len() as u64, MAX_STREAM_BYTES);
        assert_eq!((ran.code, ran.stderr.as_str()), (Some(0), "done\n"));
    }
}
