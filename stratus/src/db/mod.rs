//! The server's state store: one SQLite database owned by this process.
//!
//! It holds users, groups, grants, sessions, leases and fencing counters,
//! trash records, E2EE key envelopes, and the node index that gives each
//! entry a client has reached an ID (`shares::nodes`); never file contents,
//! and of the tree only the names and parents of indexed entries. The
//! database runs in WAL mode with `synchronous=FULL`, so a committed
//! transaction survives a crash or power loss. Every table but leases and the
//! node index records something held nowhere else (the first migration says
//! why for each), so the snapshots below are the store's only backup.
//!
//! The schema is a numbered list of migrations, [`MIGRATIONS`]. SQLite's
//! `user_version` records how many have been applied, and [`Store::open`]
//! applies the rest, each in its own transaction, before anything else reads
//! the database. A database whose version is newer than this build knows is
//! refused rather than guessed at.
//!
//! [`Store::snapshot`] takes a consistent copy while the server keeps
//! writing, through `VACUUM INTO` on a connection of its own, and
//! [`snapshot_periodically`] keeps one at a fixed path for the deployment to
//! collect.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use thiserror::Error;
use tracing::{error, info};

/// The database's file name, inside the server's working directory.
pub const FILE_NAME: &str = "stratus.db";

/// The directory, inside the working directory, the periodic snapshot is
/// written to.
pub const SNAPSHOT_DIR: &str = "snapshots";

/// How often [`snapshot_periodically`] replaces the snapshot.
pub const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// How long a connection waits for another's lock before giving up.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The schema's migrations, in order. Migration `i` takes the database from
/// version `i` to version `i + 1`. Append only: never edit or reorder one
/// that has shipped.
pub const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_initial.sql"),
    include_str!("migrations/0002_sessions.sql"),
    include_str!("migrations/0003_grants.sql"),
    include_str!("migrations/0004_homes.sql"),
    include_str!("migrations/0005_nodes.sql"),
    include_str!("migrations/0006_leases.sql"),
];

/// Why the state store could not do what was asked.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The database was written by a newer build; this one will not touch it.
    #[error("database schema version {found} is newer than the {known} this build knows")]
    NewerSchema { found: u32, known: u32 },

    /// SQLite would not switch the database to WAL mode.
    #[error("database journal mode is `{0}`, not `wal`")]
    NotWal(String),

    /// Migration `version` failed; the database stays at the version before it.
    #[error("migration to version {version} failed: {source}")]
    Migration {
        version: u32,
        source: rusqlite::Error,
    },

    /// SQLite takes the snapshot's destination as a UTF-8 string.
    #[error("snapshot path {0:?} is not valid UTF-8")]
    NonUtf8Path(PathBuf),
}

/// The open state store.
pub struct Store {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl Store {
    /// Open the database at `path`, creating it if absent, and bring its
    /// schema up to date.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let mut conn = Connection::open(path)?;
        configure(&conn)?;
        migrate(&mut conn, MIGRATIONS)?;
        Ok(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    /// The schema version the database is at.
    pub fn schema_version(&self) -> Result<u32, DbError> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        user_version(&conn)
    }

    /// Run `f` in one immediate transaction on the store's connection,
    /// committing what it did when it returns `Ok`.
    ///
    /// The connection is held for the whole call, so `f` must not wait on
    /// anything but the database.
    pub fn transaction<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, DbError> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// Write a consistent copy of the database to `dest`, replacing any file
    /// there, without blocking writers.
    ///
    /// The copy is written beside `dest` and renamed over it once synced, so
    /// `dest` always holds a whole snapshot.
    pub fn snapshot(&self, dest: &Path) -> Result<(), DbError> {
        if let Some(dir) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut partial = dest.as_os_str().to_owned();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        let partial_str = partial
            .to_str()
            .ok_or_else(|| DbError::NonUtf8Path(partial.clone()))?;
        match std::fs::remove_file(&partial) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }

        // A connection of its own, so the snapshot reads in WAL alongside the
        // writer rather than holding the store's connection while it copies.
        let reader = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.busy_timeout(BUSY_TIMEOUT)?;
        reader.execute("VACUUM INTO ?1", [partial_str])?;
        drop(reader);

        std::fs::File::open(&partial)?.sync_all()?;
        std::fs::rename(&partial, dest)?;
        if let Some(dir) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}

/// Open the store at `{workdir}/stratus.db` and start replacing
/// `{workdir}/snapshots/stratus.db` with a snapshot now and every
/// [`SNAPSHOT_INTERVAL`], as the server does at startup.
///
/// Must be called inside a Tokio runtime. The returned handle is the snapshot
/// task's.
pub fn start(workdir: &Path) -> Result<(Arc<Store>, tokio::task::JoinHandle<()>), DbError> {
    let path = workdir.join(FILE_NAME);
    let store = Arc::new(Store::open(&path)?);
    info!(
        "State store {:?} at schema version {}",
        path,
        store.schema_version()?
    );
    let snapshots = tokio::spawn(snapshot_periodically(
        store.clone(),
        workdir.join(SNAPSHOT_DIR).join(FILE_NAME),
        SNAPSHOT_INTERVAL,
    ));
    Ok((store, snapshots))
}

/// Replace the snapshot at `dest` now and then every `every`, for as long as
/// the server runs. A failed snapshot is logged and the next one tried.
pub async fn snapshot_periodically(store: Arc<Store>, dest: PathBuf, every: Duration) {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let store = store.clone();
        let target = dest.clone();
        match tokio::task::spawn_blocking(move || store.snapshot(&target)).await {
            Ok(Ok(())) => info!("State store snapshot written to {:?}", dest),
            Ok(Err(e)) => error!("State store snapshot to {:?} failed: {}", dest, e),
            Err(e) => error!("State store snapshot task failed: {}", e),
        }
    }
}

/// Set the connection-level settings every connection to the store uses.
fn configure(conn: &Connection) -> Result<(), DbError> {
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(DbError::NotWal(mode));
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", true)?;
    Ok(())
}

fn user_version(conn: &Connection) -> Result<u32, DbError> {
    Ok(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

/// Apply the migrations in `migrations` the database has not had yet, and
/// return the version it ends at.
fn migrate(conn: &mut Connection, migrations: &[&str]) -> Result<u32, DbError> {
    let known = u32::try_from(migrations.len()).expect("fewer than 2^32 migrations");
    let found = user_version(conn)?;
    if found > known {
        return Err(DbError::NewerSchema { found, known });
    }
    for (version, sql) in (found + 1..).zip(&migrations[found as usize..]) {
        let apply = |conn: &mut Connection| -> rusqlite::Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", version)?;
            tx.commit()
        };
        apply(conn).map_err(|source| DbError::Migration { version, source })?;
        info!("State store migrated to schema version {}", version);
    }
    Ok(known)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::*;

    /// Every table the current schema must have.
    const TABLES: &[&str] = &[
        "users",
        "groups",
        "group_members",
        "grants",
        "grant_changes",
        "sessions",
        "retired_refresh_tokens",
        "fencing_counters",
        "leases",
        "trash",
        "e2ee_envelopes",
        "nodes",
        "node_epochs",
    ];

    fn latest() -> u32 {
        MIGRATIONS.len() as u32
    }

    fn tables(conn: &Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        stmt.query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn insert_user(conn: &Connection, sub: &str) {
        conn.execute(
            "INSERT INTO users (iss, sub, created_at) VALUES ('https://idp.example', ?1, 0)",
            [sub],
        )
        .unwrap();
    }

    fn count_users(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM users", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn test_open_migrates_an_empty_database() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join(FILE_NAME)).unwrap();
        assert_eq!(store.schema_version().unwrap(), latest());

        let conn = store.conn.lock().unwrap();
        let present = tables(&conn);
        for table in TABLES {
            assert!(present.iter().any(|t| t == table), "missing table {table}");
        }
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let synchronous: i64 = conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 2, "synchronous should be FULL");
        let foreign_keys: bool = conn
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap();
        assert!(foreign_keys);
    }

    #[test]
    fn test_open_migrates_every_previous_version() {
        for from in 0..MIGRATIONS.len() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(FILE_NAME);
            {
                let mut conn = Connection::open(&path).unwrap();
                configure(&conn).unwrap();
                assert_eq!(
                    migrate(&mut conn, &MIGRATIONS[..from]).unwrap(),
                    from as u32
                );
            }
            let store = Store::open(&path).unwrap();
            assert_eq!(store.schema_version().unwrap(), latest(), "from {from}");
        }
    }

    #[test]
    fn test_reopening_a_current_database_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        {
            let store = Store::open(&path).unwrap();
            insert_user(&store.conn.lock().unwrap(), "alice");
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), latest());
        assert_eq!(count_users(&store.conn.lock().unwrap()), 1);
    }

    #[test]
    fn test_a_new_migration_keeps_data_written_under_the_previous_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        {
            let store = Store::open(&path).unwrap();
            insert_user(&store.conn.lock().unwrap(), "alice");
        }
        let mut next = MIGRATIONS.to_vec();
        next.push("ALTER TABLE users ADD COLUMN email TEXT;");

        let mut conn = Connection::open(&path).unwrap();
        configure(&conn).unwrap();
        assert_eq!(migrate(&mut conn, &next).unwrap(), latest() + 1);
        let (sub, email): (String, Option<String>) = conn
            .query_row("SELECT sub, email FROM users", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(sub, "alice");
        assert_eq!(email, None);
    }

    #[test]
    fn test_a_failed_migration_leaves_the_previous_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        drop(Store::open(&path).unwrap());

        let mut next = MIGRATIONS.to_vec();
        next.push("CREATE TABLE half_done (id INTEGER); SELECT * FROM no_such_table;");
        let mut conn = Connection::open(&path).unwrap();
        configure(&conn).unwrap();
        let err = migrate(&mut conn, &next).unwrap_err();
        assert!(
            matches!(err, DbError::Migration { version, .. } if version == latest() + 1),
            "{err}"
        );
        assert_eq!(user_version(&conn).unwrap(), latest());
        assert!(!tables(&conn).iter().any(|t| t == "half_done"));
    }

    #[test]
    fn test_a_newer_database_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        drop(Store::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", latest() + 1)
            .unwrap();

        match Store::open(&path) {
            Err(DbError::NewerSchema { found, known }) => {
                assert_eq!((found, known), (latest() + 1, latest()));
            }
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("a newer database was opened"),
        }
    }

    #[test]
    fn test_grants_name_exactly_one_principal() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join(FILE_NAME)).unwrap();
        let conn = store.conn.lock().unwrap();
        let neither = conn.execute(
            "INSERT INTO grants (share, access, created_at) VALUES ('docs', 'read', 0)",
            [],
        );
        assert!(neither.is_err());
        let no_user = conn.execute(
            "INSERT INTO grants (share, target, access, created_at, updated_at)
             VALUES ('docs', 'user', 'read', 0, 0)",
            [],
        );
        assert!(no_user.is_err(), "a user grant must name a user");
        let everyone_and_user = conn.execute(
            "INSERT INTO grants (share, target, user_id, access, created_at, updated_at)
             VALUES ('docs', 'everyone', 1, 'read', 0, 0)",
            [],
        );
        assert!(everyone_and_user.is_err(), "a grant names one principal");
        let dangling = conn.execute(
            "INSERT INTO grants (share, target, user_id, access, created_at, updated_at)
             VALUES ('docs', 'user', 42, 'read', 0, 0)",
            [],
        );
        assert!(dangling.is_err(), "foreign keys should be enforced");
    }

    /// Version 1's grants survive the rebuild in version 3, `admin` becoming
    /// `manage`.
    #[test]
    fn test_version_one_grants_survive_with_admin_as_manage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        {
            let mut conn = Connection::open(&path).unwrap();
            configure(&conn).unwrap();
            migrate(&mut conn, &MIGRATIONS[..2]).unwrap();
            insert_user(&conn, "alice");
            conn.execute_batch(
                "INSERT INTO groups (name, created_at) VALUES ('staff', 0);
                 INSERT INTO grants (share, user_id, access, created_at) VALUES ('docs', 1, 'admin', 5);
                 INSERT INTO grants (share, group_id, access, created_at) VALUES ('docs', 1, 'read', 6);",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let conn = store.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT target, user_id, group_id, access, updated_at FROM grants ORDER BY id")
            .unwrap();
        type Row = (String, Option<i64>, Option<i64>, String, i64);
        let rows: Vec<Row> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("user".to_string(), Some(1), None, "manage".to_string(), 5),
                ("group".to_string(), None, Some(1), "read".to_string(), 6),
            ]
        );
    }

    fn count_users_at(path: &Path) -> i64 {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        count_users(&conn)
    }

    /// Time is paused, so the sleeps below advance it instantly; a running
    /// `spawn_blocking` snapshot holds the clock until it finishes, so each
    /// sleep returns only after the snapshots due before it are written.
    #[tokio::test(start_paused = true)]
    async fn test_start_opens_the_store_and_snapshots_at_startup_and_hourly() {
        let dir = tempfile::tempdir().unwrap();
        let (store, snapshots) = start(dir.path()).unwrap();
        assert!(dir.path().join(FILE_NAME).is_file());
        assert_eq!(store.schema_version().unwrap(), latest());
        let snapshot = dir.path().join(SNAPSHOT_DIR).join(FILE_NAME);

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(snapshot.is_file(), "no snapshot at startup");
        assert_eq!(count_users_at(&snapshot), 0);

        insert_user(&store.conn.lock().unwrap(), "alice");
        tokio::time::sleep(SNAPSHOT_INTERVAL / 2).await;
        assert_eq!(count_users_at(&snapshot), 0, "snapshot before the hour");

        tokio::time::sleep(SNAPSHOT_INTERVAL / 2).await;
        assert_eq!(count_users_at(&snapshot), 1, "no snapshot after an hour");

        snapshots.abort();
    }

    #[test]
    fn test_snapshot_under_write_load_restores_and_opens() {
        /// Rows each writer transaction commits; a consistent snapshot holds a
        /// multiple of it.
        const BATCH: i64 = 10;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let store = Store::open(&path).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let (started, first_commit) = mpsc::channel();
        let writer = {
            let path = path.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut conn = Connection::open(&path).unwrap();
                configure(&conn).unwrap();
                let mut next = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let tx = conn.transaction().unwrap();
                    for _ in 0..BATCH {
                        insert_user(&tx, &format!("user-{next}"));
                        next += 1;
                    }
                    tx.commit().unwrap();
                    let _ = started.send(());
                }
                next
            })
        };
        first_commit.recv().unwrap();

        let snapshots: Vec<PathBuf> = (0..3)
            .map(|i| {
                let dest = dir.path().join(SNAPSHOT_DIR).join(format!("{i}.db"));
                store.snapshot(&dest).unwrap();
                dest
            })
            .collect();
        // Replacing an existing snapshot must work too.
        store.snapshot(&snapshots[0]).unwrap();

        stop.store(true, Ordering::Relaxed);
        let written = writer.join().unwrap();
        assert!(written > 0);

        for (i, snapshot) in snapshots.iter().enumerate() {
            let restored = dir.path().join(format!("restored-{i}")).join(FILE_NAME);
            std::fs::create_dir_all(restored.parent().unwrap()).unwrap();
            std::fs::copy(snapshot, &restored).unwrap();

            let store = Store::open(&restored).unwrap();
            assert_eq!(store.schema_version().unwrap(), latest());
            let conn = store.conn.lock().unwrap();
            let integrity: String = conn
                .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                .unwrap();
            assert_eq!(integrity, "ok");
            let rows = count_users(&conn);
            assert!(rows > 0, "snapshot {i} is empty");
            assert_eq!(rows % BATCH, 0, "snapshot {i} holds a partial transaction");
        }
    }
}
