//! An agent's SQLite database, opened for reading. What it holds is whatever
//! a program of the user wrote: a read of it has a time limit, and its caller
//! bounds what it keeps.

use std::ffi::{c_int, c_void};
use std::fs::File;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::{ffi, Connection, OpenFlags, OptionalExtension};

mod calls;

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
    // Dropped before what it reads: its file's methods, its handler's time,
    // and what it opens.
    connection: Connection,
    _methods: Arc<ffi::sqlite3_io_methods>,
    _until: Arc<Instant>,
    _reading: calls::Reading,
}

impl std::ops::Deref for Database {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.connection
    }
}

impl Database {
    /// Reads the database `file`, the open file its caller checked, with the
    /// log beside it. SQLite reads that file, whatever is at its name by now
    /// ([`calls`]).
    pub(crate) fn open(file: File) -> anyhow::Result<Self> {
        Self::open_until(file, Instant::now() + READ_LIMIT)
    }

    fn open_until(file: File, until: Instant) -> anyhow::Result<Self> {
        let path = crate::regular_file::place(&file)?;
        let reading = calls::Reading::new(&path, file)?;
        let connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        anyhow::ensure!(reading.is_taken(), "SQLite opened another file");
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
        // Before the first read, which can fail: closing the connection still
        // uses the methods, and only `Self` drops it before them.
        let database = Self {
            connection,
            _methods: methods,
            _until: until,
            _reading: reading,
        };
        // The first read opens the log: a database that has one that is not
        // read is not read without it.
        database.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
        Ok(database)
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
    use crate::regular_file::open;
    use std::path::Path;

    fn database(path: &Path, schema: &str) {
        let written = Connection::open(path).unwrap();
        written.execute_batch(schema).unwrap();
    }

    fn read(path: &Path) -> anyhow::Result<Database> {
        Database::open(open(path, true)?)
    }

    #[test]
    fn a_read_ends_at_its_time() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        database(&path, "CREATE TABLE t (id INTEGER)");
        let started = Instant::now();
        let until = started + Duration::from_millis(200);
        let opened = Database::open_until(open(&path, true).unwrap(), until).unwrap();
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
        let opened = read(&path).unwrap();
        let found = ["threads", "computed", "searched", "none"].map(|name| opened.has_table(name));
        assert_eq!(found, [true, false, false, false]);
    }

    /// What a program that has the database open wrote is in its log.
    #[test]
    fn the_log_is_read_and_its_shared_index_is_not() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        let rows = || -> i64 {
            let opened = read(&path).unwrap();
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
        assert!(read(&path).is_err());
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
        assert!(read(&link).unwrap().has_table("threads"));
        for beside in ["-wal", "-journal"] {
            let pipe = kept.join(format!("d.sqlite{beside}"));
            put_a_pipe_at(&pipe);
            let link = link.clone();
            let refused = answers(beside, move || read(&link).is_err());
            assert!(refused, "{beside}");
            std::fs::remove_file(&pipe).unwrap();
        }
    }

    /// A database whose programs are gone has no log: none is made for it.
    #[test]
    fn a_reader_makes_nothing_beside_the_database() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        let schema = "PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER);
                      INSERT INTO t VALUES (1)";
        database(&path, schema);
        let names = || std::fs::read_dir(temp.path()).unwrap().count();
        assert_eq!(names(), 1);
        let opened = read(&path).unwrap();
        let count: i64 = opened
            .query_row("SELECT count(*) FROM t", [], |row| row.get(0))
            .unwrap();
        assert_eq!((count, names()), (1, 1));
        drop(opened);
        assert_eq!(names(), 1);
    }

    /// The file that was checked is the one that is read, whatever its name
    /// leads to since.
    #[test]
    fn the_open_file_is_read_and_not_its_name() {
        let temp = tempfile::tempdir().unwrap();
        let (path, other) = (temp.path().join("d.sqlite"), temp.path().join("other"));
        database(&path, "CREATE TABLE checked (id INTEGER)");
        database(&other, "CREATE TABLE another (id INTEGER)");
        let file = open(&path, true).unwrap();
        let place = crate::regular_file::place(&file).unwrap();
        let reading = calls::Reading::new(&place, file).unwrap();
        std::fs::rename(&path, temp.path().join("moved")).unwrap();
        std::fs::rename(&other, &path).unwrap();
        let connection = Connection::open_with_flags(
            &place,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        assert!(reading.is_taken());
        let name: String = connection
            .query_row("SELECT name FROM sqlite_master", [], |row| row.get(0))
            .unwrap();
        assert_eq!(name, "checked");
        // It was given once: another connection reads nothing by that name.
        assert!(Connection::open(&place).is_err());
        drop(connection);
        drop(reading);
        assert!(Connection::open(&place).is_ok());
    }

    /// A log that is a link, or lies in another folder, is not the database's.
    #[cfg(unix)]
    #[test]
    fn a_log_that_leads_elsewhere_is_not_read() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("d.sqlite");
        let schema = "PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER)";
        database(&path, schema);
        let log = temp.path().join("d.sqlite-wal");
        let kept = temp.path().join("kept");
        std::fs::write(&kept, "").unwrap();
        std::fs::set_permissions(&kept, PermissionsExt::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
        symlink(&kept, &log).unwrap();
        assert!(read(&path).is_err());
        std::fs::remove_file(&log).unwrap();

        // One that is read is left as it is.
        std::fs::hard_link(&kept, &log).unwrap();
        assert!(read(&path).unwrap().has_table("t"));
        assert_eq!(std::fs::metadata(&kept).unwrap().mode() & 0o777, 0o600);
    }
}
