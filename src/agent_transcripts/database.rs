//! An agent's SQLite database, opened for reading. What it holds is whatever
//! a program of the user wrote: a read of it has a time limit, and its caller
//! bounds what it keeps.

use std::ffi::{c_int, c_void};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::{ffi, Connection, OpenFlags, OptionalExtension};

/// How long one database is read. The reads are a list of threads and a few
/// look-ups by key.
const READ_LIMIT: Duration = Duration::from_secs(10);
/// Largest value or row SQLite loads for a read.
const MAX_ROW_BYTES: c_int = 64 * 1024 * 1024;
/// Longest write-ahead log read. All of it is, before the first row.
const MAX_LOG_BYTES: u64 = 256 * 1024 * 1024;
/// Instructions of SQLite's machine between two looks at the clock.
const STEPS_BETWEEN_LOOKS: c_int = 10_000;

/// An open database whose reads end with an error past [`READ_LIMIT`].
pub(crate) struct Database {
    // Dropped before what it reads: its file's methods, its handler's time.
    connection: Connection,
    _methods: Arc<ffi::sqlite3_io_methods>,
    _until: Arc<Instant>,
}

impl std::ops::Deref for Database {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.connection
    }
}

impl Database {
    /// Opens the database at `path`, links followed. SQLite opens by name: the
    /// database, and beside the file itself, not beside a link to it, the
    /// files it keeps. Each is a regular file, or missing.
    pub(crate) fn open(path: &Path) -> anyhow::Result<Self> {
        Self::open_until(path, Instant::now() + READ_LIMIT)
    }

    fn open_until(path: &Path, until: Instant) -> anyhow::Result<Self> {
        // SQLite resolves links on Unix only.
        #[cfg(unix)]
        let path = &std::fs::canonicalize(path)?;
        for suffix in ["", "-wal", "-journal"] {
            let mut file = path.as_os_str().to_os_string();
            file.push(suffix);
            let Ok(found) = std::fs::metadata(&file) else {
                continue;
            };
            if !found.is_file() || (suffix == "-wal" && found.len() > MAX_LOG_BYTES) {
                anyhow::bail!("not a file that is read: the database{suffix}");
            }
        }
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        // A reader moves nothing of the log to the database when it closes.
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        let methods = without_the_shared_index(&connection)?;
        let until = Arc::new(until);
        // SAFETY: the handle of an open connection. The handler reads the
        // instant `until` owns, which the connection does not outlive.
        unsafe {
            let handle = connection.handle();
            ffi::sqlite3_limit(handle, ffi::SQLITE_LIMIT_LENGTH, MAX_ROW_BYTES);
            ffi::sqlite3_progress_handler(
                handle,
                STEPS_BETWEEN_LOOKS,
                Some(is_past),
                Arc::as_ptr(&until).cast_mut().cast(),
            );
        }
        Ok(Self {
            connection,
            _methods: methods,
            _until: until,
        })
    }

    /// Whether `name` is a table with rows of its own, not a view or a virtual
    /// table.
    pub(crate) fn has_table(&self, name: &str) -> bool {
        self.query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND rootpage > 0 AND name = ?1",
            [name],
            |_| Ok(()),
        )
        .optional()
        .is_ok_and(|found| found.is_some())
    }
}

/// Takes no part in the index of the write-ahead log that the programs using
/// the database share: SQLite is told that there is none it can read, and
/// reads the log for one of its own. The open file uses the methods returned
/// until it is closed.
fn without_the_shared_index(
    connection: &Connection,
) -> anyhow::Result<Arc<ffi::sqlite3_io_methods>> {
    let mut file: *mut ffi::sqlite3_file = std::ptr::null_mut();
    // SAFETY: the open connection's handle, and its own file, which nothing
    // reads yet. The methods are those of the file but for the index.
    unsafe {
        let asked = ffi::sqlite3_file_control(
            connection.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_FILE_POINTER,
            std::ptr::from_mut(&mut file).cast(),
        );
        if asked != ffi::SQLITE_OK || file.is_null() || (*file).pMethods.is_null() {
            anyhow::bail!("the database has no open file");
        }
        let mut methods = *(*file).pMethods;
        methods.xShmMap = Some(no_index);
        methods.xShmLock = Some(no_index_to_lock);
        methods.xShmBarrier = Some(no_index_to_order);
        methods.xShmUnmap = Some(no_index_to_leave);
        let methods = Arc::new(methods);
        (*file).pMethods = Arc::as_ptr(&methods);
        Ok(methods)
    }
}

unsafe extern "C" fn no_index(
    _file: *mut ffi::sqlite3_file,
    _page: c_int,
    _bytes: c_int,
    _extend: c_int,
    mapped: *mut *mut c_void,
) -> c_int {
    // SAFETY: where SQLite takes the mapping from.
    unsafe { *mapped = std::ptr::null_mut() };
    ffi::SQLITE_READONLY_CANTINIT
}

unsafe extern "C" fn no_index_to_lock(
    _file: *mut ffi::sqlite3_file,
    _first: c_int,
    _count: c_int,
    _flags: c_int,
) -> c_int {
    ffi::SQLITE_OK
}

unsafe extern "C" fn no_index_to_order(_file: *mut ffi::sqlite3_file) {}

unsafe extern "C" fn no_index_to_leave(_file: *mut ffi::sqlite3_file, _delete: c_int) -> c_int {
    ffi::SQLITE_OK
}

/// Ends the running statement (non-zero) past the instant `until` points to.
unsafe extern "C" fn is_past(until: *mut c_void) -> c_int {
    // SAFETY: the instant of `Database`, alive as long as its connection.
    let until = unsafe { &*until.cast::<Instant>() };
    c_int::from(Instant::now() >= *until)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(path: &Path, schema: &str) {
        let written = Connection::open(path).unwrap();
        written.execute_batch(schema).unwrap();
    }

    #[test]
    fn a_read_ends_at_its_time() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        database(&path, "CREATE TABLE t (id INTEGER)");
        let started = Instant::now();
        let until = started + Duration::from_millis(200);
        let opened = Database::open_until(&path, until).unwrap();
        let count = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c)
                     SELECT count(*) FROM c";
        let counted = opened.query_row(count, [], |row| row.get::<_, i64>(0));
        assert!(counted.is_err());
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn only_a_table_with_rows_of_its_own_is_one() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        let schema = "CREATE TABLE threads (id TEXT);
                      CREATE VIEW computed AS SELECT 1 AS id;
                      CREATE VIRTUAL TABLE searched USING fts5(text)";
        database(&path, schema);
        let opened = Database::open(&path).unwrap();
        let found = ["threads", "computed", "searched", "none"].map(|name| opened.has_table(name));
        assert_eq!(found, [true, false, false, false]);
    }

    /// What a program that has the database open wrote is in its log.
    #[test]
    fn the_log_is_read_and_its_shared_index_is_not() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        let rows = || -> i64 {
            let opened = Database::open(&path).unwrap();
            let count = opened.query_row("SELECT count(*) FROM t", [], |row| row.get(0));
            count.unwrap()
        };
        let program = Connection::open(&path).unwrap();
        let schema = "PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER);
                      PRAGMA wal_checkpoint(TRUNCATE)";
        program.execute_batch(schema).unwrap();
        for id in 1..4 {
            program.execute("INSERT INTO t VALUES (?1)", [id]).unwrap();
            assert_eq!(rows(), id);
        }

        let keep_the_log = DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE;
        program.set_db_config(keep_the_log, true).unwrap();
        drop(program);
        let index = temp.path().join("d.sqlite-shm");
        std::fs::remove_file(&index).unwrap();
        let kept = std::fs::read(&path).unwrap();
        for _ in 0..2 {
            assert_eq!(rows(), 3);
        }
        assert!(!index.exists());
        assert!(std::fs::read(&path).unwrap() == kept);

        let log = std::fs::File::options()
            .write(true)
            .open(temp.path().join("d.sqlite-wal"))
            .unwrap();
        log.set_len(MAX_LOG_BYTES + 1).unwrap();
        assert!(Database::open(&path).is_err());
    }

    /// The files beside a database are those beside the file a link leads to.
    #[cfg(unix)]
    #[test]
    fn a_linked_database_is_read_with_the_files_beside_its_target() {
        use crate::regular_file::testing::{answers, put_a_pipe_at};
        let temp = tempfile::tempdir().unwrap();
        let kept = temp.path().join("kept");
        std::fs::create_dir(&kept).unwrap();
        let (file, link) = (kept.join("d.sqlite"), temp.path().join("d.sqlite"));
        database(&file, "CREATE TABLE threads (id TEXT)");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(Database::open(&link).unwrap().has_table("threads"));
        for beside in ["-wal", "-journal"] {
            let pipe = kept.join(format!("d.sqlite{beside}"));
            put_a_pipe_at(&pipe);
            let link = link.clone();
            let refused = answers(beside, move || Database::open(&link).is_err());
            assert!(refused, "{beside}");
            std::fs::remove_file(&pipe).unwrap();
        }
    }
}
