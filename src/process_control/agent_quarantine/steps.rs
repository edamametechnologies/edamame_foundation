//! The step on one file: what is read of it and of its entry in the ledger,
//! what is decided, and what is changed. One order at a time is in it, of
//! this process or of another one of this account: two that read a file
//! before either changed it would each write down what the other one left.
//!
//! It is a lock on one byte of a private file beside the ledger, at a place
//! the file's number gives, so a file that does not answer keeps nobody from
//! another one. The system lets go of it when the process ends, however it
//! ends. Whoever is in the step may wait for the ledger, never the reverse.

use super::ledger::Id;
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How long an order waits for another one that is in the step: a few file
/// reads and two writes of the ledger.
const WAIT: Duration = Duration::from_secs(5);
const AGAIN: Duration = Duration::from_millis(2);
/// What one part of an order spends in all on waits that came to nothing: a
/// process that was stopped keeps what it had, and it can have many files.
const IN_ALL: Duration = Duration::from_secs(10);
/// How long it still waits for each once that is spent.
const SHORTEST: Duration = Duration::from_millis(100);

/// How long a part of an order waits for others, in milliseconds that are
/// left.
#[derive(Debug)]
pub(super) struct Patience(AtomicU64);

impl Default for Patience {
    fn default() -> Self {
        Self(AtomicU64::new(milliseconds(IN_ALL)))
    }
}

impl Clone for Patience {
    fn clone(&self) -> Self {
        Self(AtomicU64::new(self.0.load(Ordering::Relaxed)))
    }
}

fn milliseconds(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

impl Patience {
    /// Calls `attempt` every `again` until it gives something, for `most` at
    /// the longest. [`io::ErrorKind::TimedOut`]: it did not, or `is_over`
    /// says that nobody needs it any more.
    pub(super) fn wait<T>(
        &self,
        most: Duration,
        again: Duration,
        is_over: &dyn Fn() -> bool,
        mut attempt: impl FnMut() -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        let left = Duration::from_millis(self.0.load(Ordering::Relaxed));
        let (started, most) = (Instant::now(), most.min(left.max(SHORTEST)));
        loop {
            if let Some(got) = attempt()? {
                return Ok(got);
            }
            if is_over() || started.elapsed() >= most {
                let left = left.saturating_sub(started.elapsed());
                self.0.store(milliseconds(left), Ordering::Relaxed);
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(again);
        }
    }
}

/// Until it is dropped, no other order is in the step on this file.
#[must_use]
pub(super) struct Step {
    file: File,
    at: u64,
}

impl Step {
    /// Waits for the step on the file `id`, in the open file of the locks.
    /// [`io::ErrorKind::TimedOut`]: another order is still in it, or
    /// `is_over` says that nobody needs it any more.
    pub(super) fn on(
        file: File,
        id: Id,
        patience: &Patience,
        is_over: &dyn Fn() -> bool,
    ) -> io::Result<Self> {
        let at = place_of(id);
        patience.wait(WAIT, AGAIN, is_over, || {
            Ok(range::try_lock(&file, at)?.then_some(()))
        })?;
        Ok(Self { file, at })
    }
}

impl Drop for Step {
    fn drop(&mut self) {
        range::unlock(&self.file, self.at);
    }
}

/// The byte for a file. Every build has to find the same one, so it is worked
/// out here (FNV-1a). Two files with one byte would wait for each other.
fn place_of((device, number): Id) -> u64 {
    let bytes = device.to_le_bytes().into_iter().chain(number.to_le_bytes());
    let mixed = bytes.fold(0xcbf2_9ce4_8422_2325, |mixed: u64, byte| {
        (mixed ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    // A place in a file is a signed number.
    mixed >> 2
}

#[cfg(unix)]
mod range {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    /// A lock of the open file, not of the process: two threads that opened
    /// it each for themselves keep each other out, and closing another
    /// descriptor of the file does not let go of it.
    fn set(file: &File, at: u64, kind: libc::c_int) -> io::Result<()> {
        // SAFETY: a plain structure, for which all zeros is a value.
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = kind as libc::c_short;
        lock.l_whence = libc::SEEK_SET as libc::c_short;
        lock.l_start = at as libc::off_t;
        lock.l_len = 1;
        // SAFETY: an open descriptor and a structure that outlives the call.
        match unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &lock) } {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    pub(super) fn try_lock(file: &File, at: u64) -> io::Result<bool> {
        match set(file, at, libc::F_WRLCK as libc::c_int) {
            Ok(()) => Ok(true),
            Err(error) => match error.raw_os_error() {
                Some(libc::EAGAIN | libc::EACCES) => Ok(false),
                _ => Err(error),
            },
        }
    }

    pub(super) fn unlock(file: &File, at: u64) {
        let _ = set(file, at, libc::F_UNLCK as libc::c_int);
    }
}

#[cfg(target_os = "windows")]
mod range {
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
    use windows::Win32::Storage::FileSystem::{LockFile, UnlockFile};

    fn halves(at: u64) -> (u32, u32) {
        (at as u32, (at >> 32) as u32)
    }

    /// A lock of the open handle: two threads that opened the file each for
    /// themselves keep each other out. The byte may be past its end.
    pub(super) fn try_lock(file: &File, at: u64) -> io::Result<bool> {
        let (low, high) = halves(at);
        // SAFETY: the open handle of `file`.
        match unsafe { LockFile(HANDLE(file.as_raw_handle()), low, high, 1, 0) } {
            Ok(()) => Ok(true),
            Err(error) if error.code() == ERROR_LOCK_VIOLATION.to_hresult() => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Said, and not left to the closing of the handle: the system then lets
    /// go of it when it has the time.
    pub(super) fn unlock(file: &File, at: u64) {
        let (low, high) = halves(at);
        // SAFETY: the open handle of `file`, and the byte it locked.
        let _ = unsafe { UnlockFile(HANDLE(file.as_raw_handle()), low, high, 1, 0) };
    }
}
