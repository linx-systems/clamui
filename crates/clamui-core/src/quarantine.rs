use crate::common::{
    expand_path, local_time_zone, now_iso, path_from_wire, Context, LocalTimeZone,
};
use crate::AppResult;
use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use icu_casemap::CaseMapper;
use icu_locale_core::Locale;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DB_MODE: u32 = 0o600;
const QUARANTINE_DIR_MODE: u32 = 0o700;
const QUARANTINE_FILE_MODE: u32 = 0o400;
const BUFFER_SIZE: usize = 64 * 1024;
const SPACE_RESERVE: u64 = 10 * 1024 * 1024;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CLEANUP_CHECK_THROTTLE: Duration = Duration::from_secs(60);
static LAST_CLEANUP_CHECK: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct HashMismatch;

impl std::fmt::Display for HashMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("file hash mismatch")
    }
}

impl std::error::Error for HashMismatch {}

#[derive(Clone, Debug)]
struct RawPath(Vec<u8>);

impl RawPath {
    fn from_path(path: &Path) -> Self {
        Self(path.as_os_str().as_bytes().to_vec())
    }

    fn as_path(&self) -> PathBuf {
        PathBuf::from(OsString::from_vec(self.0.clone()))
    }

    fn display(&self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}

#[derive(Clone, Debug)]
pub struct QuarantineEntry {
    pub id: i64,
    original_path: RawPath,
    quarantine_path: RawPath,
    pub threat_name: String,
    pub detection_date: String,
    pub file_size: u64,
    pub file_hash: String,
    pub original_permissions: u32,
}

impl QuarantineEntry {
    fn to_json(&self) -> Value {
        // The database retains raw bytes. JSON has no reversible representation for
        // arbitrary Unix filenames, so these fields are display-only; all mutations
        // use the stable database id and therefore never round-trip a lossy path.
        json!({
            "id": self.id,
            "original_path": self.original_path.display(),
            "quarantine_path": self.quarantine_path.display(),
            "threat_name": self.threat_name,
            "detection_date": self.detection_date,
            "file_size": self.file_size,
            "file_hash": self.file_hash,
            "original_permissions": self.original_permissions,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Success,
    FileNotFound,
    PermissionDenied,
    DiskFull,
    DatabaseError,
    EntryNotFound,
    RestoreDestinationExists,
    InvalidRestorePath,
    Error,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UiCursor {
    anchor_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<CursorPosition>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CursorPosition {
    detection_date: String,
    id: i64,
}

struct UiListRequest {
    limit: usize,
    search: String,
    locale: Locale,
    cursor: Option<UiCursor>,
}

impl Status {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::FileNotFound => "file_not_found",
            Self::PermissionDenied => "permission_denied",
            Self::DiskFull => "disk_full",
            Self::DatabaseError => "database_error",
            Self::EntryNotFound => "entry_not_found",
            Self::RestoreDestinationExists => "restore_destination_exists",
            Self::InvalidRestorePath => "invalid_restore_path",
            Self::Error => "error",
        }
    }
}

#[derive(Debug)]
struct OperationResult {
    status: Status,
    entry: Option<QuarantineEntry>,
    error_message: Option<String>,
}

impl OperationResult {
    fn success(entry: QuarantineEntry) -> Self {
        Self {
            status: Status::Success,
            entry: Some(entry),
            error_message: None,
        }
    }

    fn failure(status: Status, error_message: impl Into<String>) -> Self {
        Self {
            status,
            entry: None,
            error_message: Some(error_message.into()),
        }
    }

    fn with_entry(
        status: Status,
        entry: QuarantineEntry,
        error_message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            entry: Some(entry),
            error_message: Some(error_message.into()),
        }
    }

    fn into_json(self) -> Value {
        let mut result = serde_json::Map::new();
        result.insert("status".into(), Value::String(self.status.as_str().into()));
        if let Some(entry) = self.entry {
            result.insert("entry".into(), entry.to_json());
        }
        if let Some(error_message) = self.error_message {
            result.insert("error_message".into(), Value::String(error_message));
        }
        Value::Object(result)
    }
}

#[derive(Debug)]
struct FileMove {
    directory_id: Option<String>,
    destination: RawPath,
    file_size: u64,
    file_hash: String,
    original_permissions: u32,
}

#[derive(Debug)]
struct QuarantineManager {
    db_path: PathBuf,
    quarantine_dir: PathBuf,
    home: PathBuf,
}

#[derive(Default)]
struct QuarantineDatabaseState {
    initialized: Mutex<bool>,
}

impl QuarantineManager {
    fn from_context(ctx: &Context) -> AppResult<Self> {
        let configured = ctx
            .settings()?
            .get("quarantine_directory")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(expand_path);
        let quarantine_dir = configured.unwrap_or_else(|| ctx.paths.data_dir.join("quarantine"));
        let manager = Self {
            db_path: ctx.paths.data_dir.join("quarantine.db"),
            quarantine_dir,
            home: ctx.paths.home.clone(),
        };
        // Only quarantining creates the folder. Recreating it here would make
        // a renamed or unmounted folder look present and empty.
        manager
            .harden_existing_quarantine_dir()
            .map_err(|error| error.to_string())?;
        let database_state = ctx.shared_state(QuarantineDatabaseState::default)?;
        manager.initialize_database(&database_state)?;
        Ok(manager)
    }

    fn ensure_quarantine_dir(&self) -> io::Result<()> {
        fs::create_dir_all(&self.quarantine_dir)?;
        self.harden_quarantine_dir()
    }

    fn harden_existing_quarantine_dir(&self) -> io::Result<()> {
        match self.harden_quarantine_dir() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn harden_quarantine_dir(&self) -> io::Result<()> {
        let dir = open_path(
            &self.quarantine_dir,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )?;
        fchmod(dir.as_raw_fd(), QUARANTINE_DIR_MODE)?;
        Ok(())
    }

    fn initialize_database(&self, state: &QuarantineDatabaseState) -> AppResult<()> {
        let mut initialized = state
            .initialized
            .lock()
            .map_err(|_| "quarantine database initialization lock is poisoned".to_owned())?;
        if *initialized {
            return Ok(());
        }
        if let Some(parent) = self.db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("Unable to create quarantine data directory: {error}"))?;
        }
        self.pin_database_file()?;
        let mut connection = self.connection()?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS quarantine (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 original_path TEXT NOT NULL,
                 quarantine_path TEXT NOT NULL UNIQUE,
                 threat_name TEXT NOT NULL,
                 detection_date TEXT NOT NULL,
                 file_size INTEGER NOT NULL,
                 file_hash TEXT NOT NULL,
                 original_permissions INTEGER NOT NULL DEFAULT 420 CHECK (original_permissions BETWEEN 0 AND 511),
                 state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'restored', 'deleted'))
             );
             CREATE INDEX IF NOT EXISTS idx_quarantine_detection_date ON quarantine(detection_date);
             CREATE INDEX IF NOT EXISTS idx_quarantine_original_path ON quarantine(original_path);
             CREATE TABLE IF NOT EXISTS quarantine_pending (
                 quarantine_path TEXT PRIMARY KEY,
                 original_path TEXT NOT NULL,
                 threat_name TEXT NOT NULL,
                 file_size INTEGER NOT NULL,
                 file_hash TEXT NOT NULL,
                 original_permissions INTEGER NOT NULL
             );",
        ).map_err(|error| format!("Unable to initialize quarantine database: {error}"))?;

        let mut has_permissions = false;
        let mut has_state = false;
        let mut statement = connection
            .prepare("PRAGMA table_info(quarantine)")
            .map_err(|error| error.to_string())?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|error| error.to_string())?;
        for column in columns {
            match column.map_err(|error| error.to_string())?.as_str() {
                "original_permissions" => has_permissions = true,
                "state" => has_state = true,
                _ => {}
            }
        }
        drop(statement);
        if !has_permissions {
            connection.execute_batch(
                "ALTER TABLE quarantine ADD COLUMN original_permissions INTEGER NOT NULL DEFAULT 420 CHECK (original_permissions BETWEEN 0 AND 511)",
            ).map_err(|error| format!("Unable to migrate quarantine permissions: {error}"))?;
        }
        if !has_state {
            connection.execute_batch(
                "ALTER TABLE quarantine ADD COLUMN state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'restored', 'deleted'))",
            ).map_err(|error| format!("Unable to migrate quarantine state: {error}"))?;
        }
        let migration = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        for table in ["quarantine", "quarantine_pending"] {
            let exists: bool = migration.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = 'directory_id')",
                [table],
                |row| row.get(0),
            ).map_err(|error| error.to_string())?;
            if !exists {
                migration
                    .execute_batch(&format!("ALTER TABLE {table} ADD COLUMN directory_id TEXT"))
                    .map_err(|error| error.to_string())?;
            }
        }
        migration.commit().map_err(|error| error.to_string())?;
        self.reconcile_pending(&mut connection)?;
        self.secure_database_files();
        *initialized = true;
        Ok(())
    }

    fn pin_database_file(&self) -> AppResult<()> {
        let file = open_path(
            &self.db_path,
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW,
            DB_MODE,
        )
        .map_err(|error| format!("Unable to securely create quarantine database: {error}"))?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() {
            return Err("Quarantine database is not a regular file".into());
        }
        fchmod(file.as_raw_fd(), DB_MODE).map_err(|error| error.to_string())?;
        Ok(())
    }

    fn secure_database_files(&self) {
        let wal = sidecar_path(&self.db_path, b"-wal");
        let shm = sidecar_path(&self.db_path, b"-shm");
        for path in [&self.db_path, &wal, &shm] {
            if let Ok(file) = open_path(
                path,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                0,
            ) {
                if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
                    continue;
                }
                let _ = fchmod(file.as_raw_fd(), DB_MODE);
            }
        }
    }

    fn connection(&self) -> AppResult<Connection> {
        let connection = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| format!("Unable to open quarantine database: {error}"))?;
        connection
            .busy_timeout(Duration::from_secs(30))
            .map_err(|error| error.to_string())?;
        connection
            .execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")
            .map_err(|error| error.to_string())?;
        self.secure_database_files();
        Ok(connection)
    }

    fn quarantine(&self, ctx: &Context, source: &Path, threat_name: &str) -> OperationResult {
        let source_path = absolute_without_following(source);
        let moved = match self.move_to_quarantine(&source_path, threat_name) {
            Ok(moved) => moved,
            Err(error) => return file_error(ctx, &source_path, error),
        };
        let inserted = (|| -> AppResult<i64> {
            let mut connection = self.connection()?;
            let transaction = connection
                .transaction()
                .map_err(|error| error.to_string())?;
            transaction.execute(
                "INSERT INTO quarantine (original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions, directory_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    source_path.as_os_str().as_bytes(),
                    &moved.destination.0,
                    threat_name,
                    now_iso(),
                    moved.file_size as i64,
                    &moved.file_hash,
                    (moved.original_permissions & 0o777) as i64,
                    &moved.directory_id,
                ],
            ).map_err(|error| error.to_string())?;
            let id = transaction.last_insert_rowid();
            transaction
                .execute(
                    "DELETE FROM quarantine_pending WHERE quarantine_path = ?1",
                    params![&moved.destination.0],
                )
                .map_err(|error| error.to_string())?;
            transaction.commit().map_err(|error| error.to_string())?;
            Ok(id)
        })();
        match inserted {
            Ok(id) => match self.get_entry(id) {
                Ok(Some(entry)) => OperationResult::success(entry),
                Ok(None) => OperationResult::failure(
                    Status::DatabaseError,
                    crate::i18n::translate(
                        ctx,
                        "Quarantine metadata was written but could not be read",
                    ),
                ),
                Err(error) => OperationResult::failure(Status::DatabaseError, error),
            },
            Err(_error) => {
                let rollback = self.restore_payload(
                    &moved.destination.as_path(),
                    &source_path,
                    moved.original_permissions,
                    &moved.file_hash,
                );
                let message = match rollback {
                    Ok(()) => {
                        if let Ok(connection) = self.connection() {
                            let _ = connection.execute(
                                "DELETE FROM quarantine_pending WHERE quarantine_path = ?1",
                                params![&moved.destination.0],
                            );
                        }
                        crate::i18n::translate(ctx, "Failed to record quarantine entry in database. File has been restored to original location.")
                    }
                    Err(rollback_error) => interpolate(
                        crate::i18n::translate(
                            ctx,
                            // Translators: Preserve `{error}` as a localized failure description and `{path}` as a user-provided file path.
                            "Failed to record quarantine entry in database. Rollback also failed: {error}. File may be orphaned at: {path}",
                        ),
                        &[
                            ("error", restore_error_message(ctx, &rollback_error)),
                            ("path", moved.destination.display()),
                        ],
                    ),
                };
                OperationResult::failure(Status::DatabaseError, message)
            }
        }
    }

    fn restore(&self, ctx: &Context, id: i64) -> OperationResult {
        let entry = match self.get_entry(id) {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                return OperationResult::failure(
                    Status::EntryNotFound,
                    interpolate(
                        crate::i18n::translate(ctx, "Quarantine entry not found: {id}"),
                        &[("id", id.to_string())],
                    ),
                )
            }
            Err(error) => return OperationResult::failure(Status::DatabaseError, error),
        };
        let payload = entry.quarantine_path.as_path();
        if let Err(error) = self.validate_quarantine_path(&payload) {
            return OperationResult::with_entry(Status::Error, entry, error.to_string());
        }
        if let Err(error) = self.restore_payload(
            &payload,
            &entry.original_path.as_path(),
            entry.original_permissions,
            &entry.file_hash,
        ) {
            let status = restore_error_status(&error);
            return OperationResult::with_entry(status, entry, restore_error_message(ctx, &error));
        }
        match self.remove_entry(id) {
            Ok(true) => OperationResult::success(entry),
            Ok(false) | Err(_) => OperationResult::with_entry(
                Status::DatabaseError,
                entry,
                crate::i18n::translate(ctx, "File restored successfully, but the database entry could not be removed. It may still appear in the list until cleaned up."),
            ),
        }
    }

    fn delete(&self, ctx: &Context, id: i64) -> OperationResult {
        let entry = match self.get_entry(id) {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                return OperationResult::failure(
                    Status::EntryNotFound,
                    interpolate(
                        crate::i18n::translate(ctx, "Quarantine entry not found: {id}"),
                        &[("id", id.to_string())],
                    ),
                )
            }
            Err(error) => return OperationResult::failure(Status::DatabaseError, error),
        };
        let payload = entry.quarantine_path.as_path();
        match self.delete_payload(&payload) {
            Ok(()) => {}
            // An explicit delete may drop an entry whose stored file is gone,
            // but only after identifying the folder that held the payload.
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && self.payload_missing_from_verified_root(id, &payload) => {}
            Err(error) => {
                return OperationResult::with_entry(file_status(&error), entry, error.to_string())
            }
        }
        match self.remove_entry(id) {
            Ok(true) => OperationResult::success(entry),
            Ok(false) | Err(_) => OperationResult::with_entry(
                Status::DatabaseError,
                entry,
                crate::i18n::translate(ctx, "File deleted successfully, but the database entry could not be removed. It may still appear in the list until cleaned up."),
            ),
        }
    }

    fn list(&self) -> AppResult<Vec<QuarantineEntry>> {
        self.maybe_cleanup_orphans();
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "SELECT id, original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions FROM quarantine ORDER BY detection_date DESC",
        ).map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], entry_from_row)
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }

    fn statistics(&self) -> AppResult<(u64, u64)> {
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(file_size), 0) FROM quarantine",
                [],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )
            .map_err(|error| error.to_string())
    }

    fn list_ui(&self, request: UiListRequest) -> AppResult<Value> {
        self.maybe_cleanup_orphans();
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| error.to_string())?;
        let (entry_count, total_size) = transaction
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(file_size), 0) FROM quarantine",
                [],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
            )
            .map_err(|error| error.to_string())?;
        let newest_id = transaction
            .query_row("SELECT MAX(id) FROM quarantine", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .map_err(|error| error.to_string())?;
        let cursor = if entry_count == 0 {
            None
        } else {
            request.cursor.or_else(|| {
                newest_id.map(|anchor_id| UiCursor {
                    anchor_id,
                    after: None,
                })
            })
        };
        let Some(cursor) = cursor else {
            transaction.commit().map_err(|error| error.to_string())?;
            return Ok(json!({
                "entries": [],
                "total_size": total_size,
                "entry_count": entry_count,
                "matched_count": 0,
                "cursor": Value::Null,
                "next_cursor": Value::Null,
            }));
        };

        let (mut entries, matched_count) = if request.search.is_empty() {
            let matched_count = transaction
                .query_row(
                    "SELECT COUNT(*) FROM quarantine WHERE id <= ?1",
                    [cursor.anchor_id],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|error| error.to_string())? as u64;
            let mut entries = Vec::with_capacity(request.limit + 1);
            match &cursor.after {
                Some(after) => {
                    let mut statement = transaction.prepare(
                        "SELECT id, original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions
                         FROM quarantine
                         WHERE id <= ?1 AND (detection_date < ?2 OR (detection_date = ?2 AND id < ?3))
                         ORDER BY detection_date DESC, id DESC
                         LIMIT ?4",
                    ).map_err(|error| error.to_string())?;
                    let mut rows = statement
                        .query(params![
                            cursor.anchor_id,
                            &after.detection_date,
                            after.id,
                            (request.limit + 1) as i64
                        ])
                        .map_err(|error| error.to_string())?;
                    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
                        entries.push(entry_from_row(row).map_err(|error| error.to_string())?);
                    }
                }
                None => {
                    let mut statement = transaction.prepare(
                        "SELECT id, original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions
                         FROM quarantine
                         WHERE id <= ?1
                         ORDER BY detection_date DESC, id DESC
                         LIMIT ?2",
                    ).map_err(|error| error.to_string())?;
                    let mut rows = statement
                        .query(params![cursor.anchor_id, (request.limit + 1) as i64])
                        .map_err(|error| error.to_string())?;
                    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
                        entries.push(entry_from_row(row).map_err(|error| error.to_string())?);
                    }
                }
            }
            (entries, matched_count)
        } else {
            let mapper = CaseMapper::new();
            let needle = mapper.lowercase_to_string(&request.search, &request.locale.id);
            let mut entries = Vec::with_capacity(request.limit + 1);
            let mut matched_count = 0_u64;
            let mut statement = transaction.prepare(
                "SELECT id, original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions
                 FROM quarantine
                 WHERE id <= ?1
                 ORDER BY detection_date DESC, id DESC",
            ).map_err(|error| error.to_string())?;
            let mut rows = statement
                .query([cursor.anchor_id])
                .map_err(|error| error.to_string())?;
            while let Some(row) = rows.next().map_err(|error| error.to_string())? {
                let entry = entry_from_row(row).map_err(|error| error.to_string())?;
                let threat_matches = mapper
                    .lowercase_to_string(&entry.threat_name, &request.locale.id)
                    .contains(needle.as_ref());
                let path_matches = if threat_matches {
                    false
                } else {
                    let original_path = entry.original_path.display();
                    mapper
                        .lowercase_to_string(&original_path, &request.locale.id)
                        .contains(needle.as_ref())
                };
                if !threat_matches && !path_matches {
                    continue;
                }
                matched_count += 1;
                let is_after_cursor = match cursor.after.as_ref() {
                    Some(after) => entry_precedes_cursor(&entry, after),
                    None => true,
                };
                if is_after_cursor && entries.len() < request.limit + 1 {
                    entries.push(entry);
                }
            }
            (entries, matched_count)
        };
        let has_next = entries.len() > request.limit;
        if has_next {
            entries.pop();
        }
        let current_cursor = encode_cursor(&cursor)?;
        let next_cursor = if has_next {
            entries
                .last()
                .map(|entry| {
                    encode_cursor(&UiCursor {
                        anchor_id: cursor.anchor_id,
                        after: Some(CursorPosition {
                            detection_date: entry.detection_date.clone(),
                            id: entry.id,
                        }),
                    })
                })
                .transpose()?
        } else {
            None
        };
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(json!({
            "entries": entries.into_iter().map(|entry| entry.to_json()).collect::<Vec<_>>(),
            "total_size": total_size,
            "entry_count": entry_count,
            "matched_count": matched_count,
            "cursor": current_cursor,
            "next_cursor": next_cursor,
        }))
    }

    fn get_entry(&self, id: i64) -> AppResult<Option<QuarantineEntry>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "SELECT id, original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions FROM quarantine WHERE id = ?1",
        ).map_err(|error| error.to_string())?;
        match statement.query_row([id], entry_from_row) {
            Ok(entry) => Ok(Some(entry)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn remove_entry(&self, id: i64) -> AppResult<bool> {
        let connection = self.connection()?;
        Ok(connection
            .execute("DELETE FROM quarantine WHERE id = ?1", [id])
            .map_err(|error| error.to_string())?
            > 0)
    }

    fn reconcile_pending(&self, connection: &mut Connection) -> AppResult<()> {
        let mut statement = connection.prepare(
            "SELECT quarantine_path, original_path, threat_name, file_size, file_hash, original_permissions FROM quarantine_pending",
        ).map_err(|error| error.to_string())?;
        let pending = statement
            .query_map([], |row| {
                Ok((
                    RawPath(row.get::<_, Vec<u8>>(0)?),
                    RawPath(row.get::<_, Vec<u8>>(1)?),
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        drop(statement);
        for (payload, original, threat, size, hash, permissions) in pending {
            if !matches!(fs::symlink_metadata(original.as_path()), Err(error) if error.kind() == io::ErrorKind::NotFound)
            {
                continue;
            }
            if verify_hash(&payload.as_path(), &hash).is_err() {
                continue;
            }
            let transaction = connection
                .unchecked_transaction()
                .map_err(|error| error.to_string())?;
            transaction.execute(
                "INSERT OR IGNORE INTO quarantine (original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions, directory_id) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, directory_id FROM quarantine_pending WHERE quarantine_path = ?2",
                params![&original.0, &payload.0, threat, now_iso(), size, hash, permissions],
            ).map_err(|error| error.to_string())?;
            transaction
                .execute(
                    "DELETE FROM quarantine_pending WHERE quarantine_path = ?1",
                    params![&payload.0],
                )
                .map_err(|error| error.to_string())?;
            transaction.commit().map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    fn add_pending(&self, source: &Path, moved: &FileMove, threat_name: &str) -> AppResult<()> {
        let connection = self.connection()?;
        connection.execute(
            "INSERT INTO quarantine_pending (quarantine_path, original_path, threat_name, file_size, file_hash, original_permissions, directory_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![&moved.destination.0, source.as_os_str().as_bytes(), threat_name, moved.file_size as i64, &moved.file_hash, moved.original_permissions as i64, &moved.directory_id],
        ).map_err(|error| error.to_string())?;
        Ok(())
    }

    fn rollback_failed_unlink(
        &self,
        source: &Path,
        expected: &fs::Metadata,
        moved: &FileMove,
        destination_parent: &PinnedParent,
    ) -> io::Result<()> {
        let mut connection = self.connection().map_err(io::Error::other)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(io::Error::other)?;
        // Keep the recovery copy if the original name or file changed.
        let Ok(current) = fs::symlink_metadata(source) else {
            return Ok(());
        };
        if (
            current.dev(),
            current.ino(),
            current.ctime(),
            current.ctime_nsec(),
        ) != (
            expected.dev(),
            expected.ino(),
            expected.ctime(),
            expected.ctime_nsec(),
        ) {
            return Ok(());
        }
        let removed = transaction
            .execute(
                "DELETE FROM quarantine_pending WHERE quarantine_path = ?1",
                params![&moved.destination.0],
            )
            .map_err(io::Error::other)?;
        if removed != 0 {
            unlink_name(
                destination_parent.directory.as_raw_fd(),
                &destination_parent.name,
            )?;
            destination_parent.directory.sync_all()?;
        }
        transaction.commit().map_err(io::Error::other)
    }

    fn move_to_quarantine(&self, source: &Path, threat_name: &str) -> Result<FileMove, io::Error> {
        self.ensure_quarantine_dir()?;
        let source_parent = pin_parent(source)?;
        let mut source_file = open_at(
            source_parent.directory.as_raw_fd(),
            &source_parent.name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )?;
        let source_metadata = source_file.metadata()?;
        if !source_metadata.is_file() {
            return Err(io::Error::other("Source is not a regular file"));
        }
        let file_size = source_metadata.len();
        if available_space(&self.quarantine_dir)? < file_size.saturating_add(SPACE_RESERVE) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let destination = self.quarantine_dir.join(quarantine_name());
        let destination_parent = pin_parent(&destination)?;
        let directory_id = ensure_directory_id(&destination_parent.directory)?;
        let mut destination_file = open_at(
            destination_parent.directory.as_raw_fd(),
            &destination_parent.name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            QUARANTINE_FILE_MODE,
        )?;
        let hash = match copy_hash_fsync(
            &mut source_file,
            &mut destination_file,
            QUARANTINE_FILE_MODE,
        ) {
            Ok(hash) => hash,
            Err(error) => {
                let _ = unlink_name(
                    destination_parent.directory.as_raw_fd(),
                    &destination_parent.name,
                );
                return Err(error);
            }
        };
        drop(destination_file);
        destination_parent.directory.sync_all()?;
        let moved = FileMove {
            directory_id,
            destination: RawPath::from_path(&destination),
            file_size,
            file_hash: hash,
            original_permissions: source_metadata.mode() as u32 & 0o777,
        };
        if let Err(error) = self.add_pending(source, &moved, threat_name) {
            let _ = unlink_name(
                destination_parent.directory.as_raw_fd(),
                &destination_parent.name,
            );
            return Err(io::Error::other(error));
        }
        ensure_name_identity(&source_parent, &source_metadata)?;
        if let Err(error) = unlink_name(source_parent.directory.as_raw_fd(), &source_parent.name) {
            if matches!(
                error.raw_os_error(),
                Some(libc::EACCES | libc::EPERM | libc::EROFS)
            ) {
                self.rollback_failed_unlink(source, &source_metadata, &moved, &destination_parent)
                    .map_err(|rollback| {
                        io::Error::other(format!("{error}; rollback: {rollback}"))
                    })?;
            }
            return Err(error);
        }
        source_parent.directory.sync_all()?;
        Ok(moved)
    }

    fn restore_payload(
        &self,
        payload: &Path,
        destination: &Path,
        permissions: u32,
        expected_hash: &str,
    ) -> Result<(), io::Error> {
        self.validate_quarantine_path(payload)?;
        let destination = validate_restore_path(destination, &self.home)?;
        let payload_parent = pin_parent(payload)?;
        let mut source = open_at(
            payload_parent.directory.as_raw_fd(),
            &payload_parent.name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )?;
        let source_metadata = source.metadata()?;
        if !source_metadata.is_file() {
            return Err(io::Error::other("Quarantined path is not a regular file"));
        }
        let (parent, name) = open_destination_parent(&destination)?;
        let mode = permissions & 0o777;
        // Anchor staging to the directory descriptor used for publication.
        let staging = tempfile::Builder::new()
            .prefix(".clamui-restore-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(format!("/proc/self/fd/{}", parent.as_raw_fd()))?;
        let staging_name = CString::new(staging.path().file_name().unwrap_or_default().as_bytes())?;
        let directory = open_at(
            parent.as_raw_fd(),
            &staging_name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )?;
        let staging_metadata = directory.metadata()?;
        if staging_metadata.uid() != unsafe { libc::geteuid() }
            || staging_metadata.mode() & 0o777 != 0o700
        {
            return Err(io::Error::other("Restore staging directory is not private"));
        }
        let mut target = open_at(
            directory.as_raw_fd(),
            c"payload",
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )?;
        if copy_hash_fsync(&mut source, &mut target, 0o600)? != expected_hash {
            return Err(io::Error::other(HashMismatch));
        }
        fchmod(target.as_raw_fd(), mode)?;
        if target.metadata()?.mode() & 0o777 != mode {
            return Err(io::Error::other("Unable to set restored file permissions"));
        }
        target.sync_all()?;
        ensure_name_identity(&payload_parent, &source_metadata)?;
        publish_restored_payload(&directory, &parent, &name, || {
            if unsafe {
                libc::renameat2(
                    directory.as_raw_fd(),
                    c"payload".as_ptr(),
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == 0
            {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        })?;
        parent.sync_all()?;
        ensure_name_identity(&payload_parent, &source_metadata)?;
        unlink_name(payload_parent.directory.as_raw_fd(), &payload_parent.name)?;
        payload_parent.directory.sync_all()
    }

    fn delete_payload(&self, payload: &Path) -> Result<(), io::Error> {
        self.validate_quarantine_path(payload)?;
        let parent = pin_parent(payload)?;
        let file = open_at(
            parent.directory.as_raw_fd(),
            &parent.name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("Quarantined path is not a regular file"));
        }
        fchmod(file.as_raw_fd(), 0)?;
        ensure_name_identity(&parent, &metadata)?;
        unlink_name(parent.directory.as_raw_fd(), &parent.name)?;
        parent.directory.sync_all()
    }

    fn payload_missing_from_verified_root(&self, id: i64, payload: &Path) -> bool {
        if payload.parent() != Some(self.quarantine_dir.as_path()) {
            return false;
        }
        let expected = self.connection().and_then(|connection| {
            connection
                .query_row(
                    "SELECT directory_id FROM quarantine WHERE id = ?1",
                    [id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .map_err(|error| error.to_string())
        });
        let (Ok(Some(expected)), Ok(parent)) = (expected, pin_parent(payload)) else {
            return false;
        };
        read_directory_id(&parent.directory).is_ok_and(|actual| actual == expected)
            && matches!(
                open_at(
                    parent.directory.as_raw_fd(),
                    &parent.name,
                    libc::O_PATH | libc::O_NOFOLLOW,
                    0,
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
    }

    fn validate_quarantine_path(&self, payload: &Path) -> Result<(), io::Error> {
        let root = self.quarantine_dir.canonicalize()?;
        let candidate = payload.canonicalize()?;
        if candidate.starts_with(&root) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Path is not inside quarantine directory",
            ))
        }
    }

    /// Entries detected before `cutoff`. The Rust backend stores UTC with a
    /// `Z`; the Python backend stored the local clock without an offset, so
    /// those are read in the local time zone. A clock reading that zone maps
    /// to a fold or gap cannot be placed, and such entries are never treated
    /// as old.
    fn old_entries(&self, cutoff: u64, zone: &LocalTimeZone) -> AppResult<OldEntries> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare(
                "SELECT id, detection_date FROM quarantine ORDER BY detection_date ASC, id ASC",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(classify_old_entries(rows, cutoff, zone))
    }

    /// Deletes the given entries that are still older than `cutoff`, so a
    /// cleanup never reaches entries the user did not see in the preview.
    fn cleanup_old(&self, ids: &[i64], cutoff: u64) -> AppResult<CleanupReport> {
        let old = self.old_entries(cutoff, &local_time_zone())?;
        let mut report = CleanupReport::default();
        for &id in ids.iter().filter(|id| old.ids.contains(id)) {
            // A database error fails this entry only, so the report still
            // counts the payloads that earlier entries removed.
            let deleted = match self.get_entry(id) {
                // Restored or deleted since the preview: nothing to remove.
                Ok(None) => continue,
                Ok(Some(entry)) => {
                    self.delete_payload(&entry.quarantine_path.as_path())
                        .is_ok()
                        && matches!(self.remove_entry(id), Ok(true))
                }
                Err(_) => false,
            };
            if deleted {
                report.removed += 1;
            } else {
                report.failed.push(id);
            }
        }
        Ok(report)
    }

    fn maybe_cleanup_orphans(&self) {
        let now = unix_timestamp();
        let previous = LAST_CLEANUP_CHECK.load(Ordering::Relaxed);
        if now.saturating_sub(previous) < CLEANUP_CHECK_THROTTLE.as_secs()
            || LAST_CLEANUP_CHECK
                .compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let marker = self
            .db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".last_orphan_cleanup");
        let last_cleanup = fs::read_to_string(&marker)
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if now.saturating_sub(last_cleanup) < CLEANUP_INTERVAL.as_secs() {
            return;
        }
        if self.cleanup_orphans().is_ok() {
            let _ = write_marker(&marker, now);
        }
    }

    fn cleanup_orphans(&self) -> AppResult<u64> {
        // ENOENT does not establish that historical storage is available: an
        // unmounted quarantine volume presents the same way. Preserve metadata
        // until an explicit deletion has removed the pinned payload.
        Ok(0)
    }
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    let manager = QuarantineManager::from_context(ctx)?;
    match action {
        "quarantine" => {
            let path = path_from_wire(required_string(&args, "path")?)?;
            let threat_name = required_string(&args, "threat_name")?;
            Ok(manager.quarantine(ctx, &path, threat_name).into_json())
        }
        "restore" => Ok(manager.restore(ctx, required_id(&args)?).into_json()),
        "delete" => Ok(manager.delete(ctx, required_id(&args)?).into_json()),
        "list" if args.get("schema").and_then(Value::as_str) == Some("ui") => {
            manager.list_ui(parse_ui_list_request(&args)?)
        }
        "list" => {
            let entries = manager.list()?;
            let (entry_count, total_size) = manager.statistics()?;
            Ok(json!({
                "entries": entries.into_iter().map(|entry| entry.to_json()).collect::<Vec<_>>(),
                "total_size": total_size,
                "entry_count": entry_count,
            }))
        }
        "statistics" => {
            let (entry_count, total_size) = manager.statistics()?;
            Ok(json!({"entry_count": entry_count, "total_size": total_size}))
        }
        "cleanup" => {
            let ids = cleanup_ids(&args)?;
            let report = manager.cleanup_old(&ids, cleanup_cutoff(&args)?)?;
            Ok(json!({"removed": report.removed, "failed": report.failed}))
        }
        "count_old" => {
            let old = manager.old_entries(cleanup_cutoff(&args)?, &local_time_zone())?;
            Ok(json!({"count": old.ids.len(), "ids": old.ids, "unplaced": old.unplaced}))
        }
        _ => Err(format!("Unknown quarantine action: {action}")),
    }
}

#[derive(Debug, Default, PartialEq)]
struct OldEntries {
    ids: Vec<i64>,
    /// Entries whose detection time cannot be placed on the timeline.
    unplaced: u64,
}

#[derive(Default)]
struct CleanupReport {
    removed: u64,
    failed: Vec<i64>,
}

fn classify_old_entries(
    rows: impl IntoIterator<Item = (i64, String)>,
    cutoff: u64,
    zone: &LocalTimeZone,
) -> OldEntries {
    let cutoff = i64::try_from(cutoff).unwrap_or(i64::MAX);
    let mut old = OldEntries::default();
    for (id, detection_date) in rows {
        // A time that never happened, also the first second of a gap that
        // the log parser accepts, never decides a deletion.
        if crate::logs::is_skipped_local_time(&detection_date, zone) {
            old.unplaced += 1;
            continue;
        }
        match crate::logs::parse_time(&detection_date, zone) {
            Some(detected) if detected.timestamp().as_second() < cutoff => old.ids.push(id),
            Some(_) => {}
            None => old.unplaced += 1,
        }
    }
    old
}

/// `ids` binds a cleanup to the entries a preview listed. There is no
/// unbound bulk delete: a request without them is refused.
fn cleanup_ids(args: &Value) -> AppResult<Vec<i64>> {
    args.get("ids")
        .and_then(Value::as_array)
        .and_then(|ids| ids.iter().map(Value::as_i64).collect::<Option<Vec<_>>>())
        .ok_or_else(|| "quarantine.cleanup requires ids, a list of entry ids".into())
}

/// Entries detected more than `days` (default 30) before now are old.
fn cleanup_cutoff(args: &Value) -> AppResult<u64> {
    let days = args.get("days").and_then(Value::as_i64).unwrap_or(30);
    if days < 0 {
        return Err("quarantine.cleanup days must be non-negative".into());
    }
    let seconds = u64::try_from(days)
        .ok()
        .and_then(|days| days.checked_mul(86_400))
        .ok_or("quarantine.cleanup days are out of range")?;
    Ok(unix_timestamp().saturating_sub(seconds))
}

fn required_string<'a>(args: &'a Value, key: &str) -> AppResult<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("quarantine.{key} must be a non-empty string"))
}

fn required_id(args: &Value) -> AppResult<i64> {
    args.get("id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or_else(|| "quarantine id must be a positive integer".into())
}

fn parse_ui_list_request(args: &Value) -> AppResult<UiListRequest> {
    let limit = match args.get("limit") {
        None => 20,
        Some(value) => value
            .as_u64()
            .filter(|limit| (1..=100).contains(limit))
            .ok_or_else(|| "quarantine.list limit must be an integer from 1 to 100".to_owned())?
            as usize,
    };
    let search = match args.get("search") {
        None => String::new(),
        Some(value) => value
            .as_str()
            .ok_or_else(|| "quarantine.list search must be a string".to_owned())?
            .to_owned(),
    };
    let locale_text = match args.get("search_locale") {
        None => "und",
        Some(value) => value
            .as_str()
            .ok_or_else(|| "quarantine.list search_locale must be a string".to_owned())?,
    };
    let locale = locale_text
        .parse::<Locale>()
        .map_err(|_| "quarantine.list search_locale must be a valid locale".to_owned())?;
    let cursor = match args.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(decode_cursor(value)?),
        Some(_) => return Err("quarantine.list cursor must be a string or null".into()),
    };
    Ok(UiListRequest {
        limit,
        search,
        locale,
        cursor,
    })
}

fn decode_cursor(value: &str) -> AppResult<UiCursor> {
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "quarantine.list cursor must be a valid cursor".to_owned())?;
    let cursor = serde_json::from_slice::<UiCursor>(&bytes)
        .map_err(|_| "quarantine.list cursor must be a valid cursor".to_owned())?;
    if cursor.anchor_id <= 0
        || cursor.after.as_ref().is_some_and(|after| {
            after.id <= 0 || after.id > cursor.anchor_id || after.detection_date.is_empty()
        })
    {
        return Err("quarantine.list cursor must be a valid cursor".into());
    }
    Ok(cursor)
}

fn encode_cursor(cursor: &UiCursor) -> AppResult<String> {
    let bytes = serde_json::to_vec(cursor).map_err(|error| error.to_string())?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn entry_precedes_cursor(entry: &QuarantineEntry, cursor: &CursorPosition) -> bool {
    entry.detection_date < cursor.detection_date
        || (entry.detection_date == cursor.detection_date && entry.id < cursor.id)
}

fn entry_from_row(row: &Row<'_>) -> rusqlite::Result<QuarantineEntry> {
    Ok(QuarantineEntry {
        id: row.get(0)?,
        original_path: RawPath(value_bytes(row, 1)?),
        quarantine_path: RawPath(value_bytes(row, 2)?),
        threat_name: row.get(3)?,
        detection_date: row.get(4)?,
        file_size: row.get::<_, i64>(5)?.max(0) as u64,
        file_hash: row.get(6)?,
        original_permissions: (row.get::<_, Option<i64>>(7)?.unwrap_or(0o644) as u32) & 0o777,
    })
}

fn value_bytes(row: &Row<'_>, index: usize) -> rusqlite::Result<Vec<u8>> {
    match row.get_ref(index)? {
        ValueRef::Blob(value) | ValueRef::Text(value) => Ok(value.to_vec()),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Blob,
            io::Error::other("quarantine path is neither BLOB nor TEXT").into(),
        )),
    }
}

fn open_path(path: &Path, flags: libc::c_int, mode: u32) -> io::Result<File> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let fd = unsafe { libc::open(path.as_ptr(), flags, mode as libc::mode_t) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn fchmod(fd: libc::c_int, mode: u32) -> io::Result<()> {
    if unsafe { libc::fchmod(fd, mode as libc::mode_t) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn open_at(
    directory_fd: libc::c_int,
    name: &CStr,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<File> {
    let fd = unsafe { libc::openat(directory_fd, name.as_ptr(), flags, mode as libc::mode_t) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn publish_restored_payload(
    staging: &File,
    parent: &File,
    name: &CStr,
    rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    match rename() {
        Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {}
        result => return result,
    }
    // Some filesystems reject RENAME_NOREPLACE. A hard link also
    // publishes atomically without replacing an existing name.
    if unsafe {
        libc::linkat(
            staging.as_raw_fd(),
            c"payload".as_ptr(),
            parent.as_raw_fd(),
            name.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // The destination is already published. TempDir retries staging cleanup on drop.
    let _ = unlink_name(staging.as_raw_fd(), c"payload");
    Ok(())
}

fn unlink_name(directory_fd: libc::c_int, name: &CStr) -> io::Result<()> {
    if unsafe { libc::unlinkat(directory_fd, name.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct PinnedParent {
    directory: File,
    name: CString,
}

fn pin_parent(path: &Path) -> io::Result<PinnedParent> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let directory = open_path(
        parent,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )?;
    let name = CString::new(
        path.file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
            .as_bytes(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    Ok(PinnedParent { directory, name })
}

fn ensure_name_identity(parent: &PinnedParent, pinned: &fs::Metadata) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            parent.directory.as_raw_fd(),
            parent.name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_dev == pinned.dev() as libc::dev_t && stat.st_ino == pinned.ino() as libc::ino_t {
        Ok(())
    } else {
        Err(io::Error::other(
            "File was replaced during operation; refusing to unlink it",
        ))
    }
}

fn open_destination_parent(destination: &Path) -> io::Result<(File, CString)> {
    if !destination.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Restore destination must be absolute",
        ));
    }
    let mut directory = open_path(
        Path::new("/"),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )?;
    let components = destination
        .components()
        .filter_map(|component| match component {
            Component::Normal(component) => Some(component),
            _ => None,
        })
        .collect::<Vec<_>>();
    let (leaf, parents) = components.split_last().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Restore destination has no file name",
        )
    })?;
    for part in parents {
        let part = CString::new(part.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
        let child = match open_at(
            directory.as_raw_fd(),
            &part,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        ) {
            Ok(child) => child,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if unsafe { libc::mkdirat(directory.as_raw_fd(), part.as_ptr(), 0o777) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                open_at(
                    directory.as_raw_fd(),
                    &part,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                    0,
                )?
            }
            Err(error) => return Err(error),
        };
        directory = child;
    }
    let leaf = CString::new(leaf.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    Ok((directory, leaf))
}

fn copy_hash_fsync(source: &mut File, destination: &mut File, mode: u32) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; BUFFER_SIZE];
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
        destination.write_all(&buffer[..read])?;
    }
    fchmod(destination.as_raw_fd(), mode)?;
    destination.sync_all()?;
    Ok(hex::encode(hash.finalize()))
}

fn verify_hash(path: &Path, expected: &str) -> io::Result<()> {
    let mut file = open_path(
        path,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("Quarantined path is not a regular file"));
    }
    let actual = copy_hash(&mut file)?;
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other(HashMismatch))
    }
}

fn copy_hash(file: &mut File) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; BUFFER_SIZE];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(hex::encode(hash.finalize()))
}

const DIRECTORY_ID_FILE: &CStr = c".clamui-directory-id";

fn read_directory_id(directory: &File) -> io::Result<String> {
    let file = open_at(
        directory.as_raw_fd(),
        DIRECTORY_ID_FILE,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("Invalid quarantine directory marker"));
    }
    let mut id = String::new();
    file.take(37).read_to_string(&mut id)?;
    uuid::Uuid::try_parse(&id)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(id)
}

/// Holds an exclusive `flock` on a quarantine directory until dropped.
struct DirectoryLock<'a>(&'a File);

impl<'a> DirectoryLock<'a> {
    fn acquire(directory: &'a File) -> io::Result<Self> {
        loop {
            if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(Self(directory));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

impl Drop for DirectoryLock<'_> {
    fn drop(&mut self) {
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Errors that mean a volume cannot provide what the marker needs. Entries
/// stored there keep an unknown directory identity.
fn unsupported_by_volume(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM | libc::EINVAL | libc::ENOLCK)
    )
}

fn ensure_directory_id(directory: &File) -> io::Result<Option<String>> {
    let marker_id = match read_directory_id(directory) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) =>
        {
            // Creation and repair run under a lock and look again, so two
            // processes never publish different identities for one folder.
            let _lock = match DirectoryLock::acquire(directory) {
                Ok(lock) => lock,
                Err(error) if unsupported_by_volume(&error) => return Ok(None),
                Err(error) => return Err(error),
            };
            match read_directory_id(directory) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    publish_directory_id(directory)
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    // A marker that is not a UUID identifies nothing. Keep its
                    // content under another name and start a new identity.
                    // Entries stored under the old identity keep their records.
                    set_aside_invalid_marker(directory)
                        .and_then(|()| publish_directory_id(directory))
                }
                result => result.map(Some),
            }
        }
        result => result.map(Some),
    };
    match marker_id {
        Ok(Some(id)) => {
            directory.sync_all()?;
            Ok(Some(id))
        }
        Ok(None) => Ok(None),
        Err(error) if unsupported_by_volume(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn publish_directory_id(directory: &File) -> io::Result<Option<String>> {
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let mut marker = tempfile::NamedTempFile::new_in(&pinned)?;
    marker.write_all(uuid::Uuid::new_v4().hyphenated().to_string().as_bytes())?;
    marker.as_file().sync_all()?;
    match marker.persist_noclobber(pinned.join(OsStr::from_bytes(DIRECTORY_ID_FILE.to_bytes()))) {
        Ok(_) => {}
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.error),
    }
    read_directory_id(directory).map(Some)
}

fn set_aside_invalid_marker(directory: &File) -> io::Result<()> {
    let aside = CString::new(format!(
        ".clamui-directory-id.invalid-{}",
        uuid::Uuid::new_v4().simple()
    ))
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let renamed = unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            DIRECTORY_ID_FILE.as_ptr(),
            directory.as_raw_fd(),
            aside.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn quarantine_name() -> String {
    let mut random = [0_u8; 8];
    if File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .is_err()
    {
        random = unix_timestamp().to_le_bytes();
    }
    format!("{}.payload", hex::encode(random))
}

fn available_space(path: &Path) -> io::Result<u64> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stats = unsafe { stats.assume_init() };
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize))
}

fn absolute_without_following(path: &Path) -> PathBuf {
    if path.is_absolute() {
        lexical_normalize(path)
    } else {
        lexical_normalize(
            &std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("/"))
                .join(path),
        )
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => normalized.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(value) => normalized.push(value),
            Component::Prefix(_) => {}
        }
    }
    normalized
}

const PROTECTED_RESTORE_ROOTS: [&str; 11] = [
    "/etc", "/var", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/sys", "/proc",
];

fn is_protected_restore_path(path: &Path) -> bool {
    PROTECTED_RESTORE_ROOTS
        .iter()
        .any(|root| path.starts_with(root))
}

/// Fedora Atomic and similar systems keep home directories below `/var/home`,
/// which must stay restorable even though `/var` itself is protected. Returns
/// the destination rebased onto the canonical home directory when it lies
/// inside it. Only the canonical home and the system `/home/<name>` spelling
/// are accepted, so neither a replaced parent directory elsewhere nor a
/// re-pointed `HOME` symlink can redirect a restore into a home. The remainder
/// is still opened component by component without following symlinks.
fn home_restore_destination(path: &Path, home: &Path) -> Option<PathBuf> {
    let canonical = trusted_home_below_var(home)?;
    home_aliases(&canonical, Path::new("/home"))
        .iter()
        .filter_map(|alias| path.strip_prefix(alias).ok())
        .find(|rest| !rest.as_os_str().is_empty())
        .map(|rest| canonical.join(rest))
}

/// The canonical home and `<system_home_root>/<name>` when that root resolves
/// to the directory holding the home (`/home` linking to `/var/home` on Fedora
/// Atomic).
fn home_aliases(canonical: &Path, system_home_root: &Path) -> Vec<PathBuf> {
    let mut aliases = vec![canonical.to_path_buf()];
    if let (Some(parent), Some(name)) = (canonical.parent(), canonical.file_name()) {
        if system_home_root.canonicalize().ok().as_deref() == Some(parent) {
            let alias = system_home_root.join(name);
            if !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }
    aliases
}

/// The exception only covers a non-root user's own home directory, so a
/// redirected `HOME` cannot unlock other protected locations.
fn trusted_home_below_var(home: &Path) -> Option<PathBuf> {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return None;
    }
    let home = home.canonicalize().ok()?;
    let var = Path::new("/var");
    if home == var || !home.starts_with(var) {
        return None;
    }
    let metadata = fs::metadata(&home).ok()?;
    (metadata.is_dir() && metadata.uid() == euid).then_some(home)
}

fn validate_restore_path(path: &Path, home: &Path) -> io::Result<PathBuf> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.iter().any(|byte| matches!(byte, b'\n' | b'\r' | 0)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid restore path",
        ));
    }
    let absolute = absolute_without_following(path);
    if let Some(resolved) = home_restore_destination(&absolute, home) {
        return Ok(resolved);
    }
    if is_protected_restore_path(&absolute) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Restore to protected system directory not allowed",
        ));
    }
    let mut current = PathBuf::from("/");
    for component in absolute.components() {
        if let Component::Normal(part) = component {
            current.push(part);
            if let Ok(metadata) = fs::symlink_metadata(&current) {
                if metadata.file_type().is_symlink() {
                    let target = current.canonicalize()?;
                    if is_protected_restore_path(&target) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Restore path contains symlink to protected directory",
                        ));
                    }
                }
            }
        }
    }
    Ok(absolute)
}

fn sidecar_path(db_path: &Path, suffix: &[u8]) -> PathBuf {
    let mut raw = db_path.as_os_str().as_bytes().to_vec();
    raw.extend_from_slice(suffix);
    PathBuf::from(OsString::from_vec(raw))
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn write_marker(path: &Path, timestamp: u64) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create(true)
        .truncate(true)
        .mode(DB_MODE)
        .custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    file.write_all(timestamp.to_string().as_bytes())?;
    file.sync_all()?;
    fchmod(file.as_raw_fd(), DB_MODE)
}

fn file_error(ctx: &Context, path: &Path, error: io::Error) -> OperationResult {
    OperationResult::failure(
        file_status(&error),
        interpolate(
            crate::i18n::translate(
                ctx,
                // Translators: Preserve `{path}` as a user-provided file path and `{error}` as the filesystem diagnostic.
                "Cannot quarantine {path}: {error}",
            ),
            &[
                ("path", path.display().to_string()),
                ("error", error.to_string()),
            ],
        ),
    )
}

fn restore_error_message(ctx: &Context, error: &io::Error) -> String {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<HashMismatch>())
    {
        crate::i18n::translate(
            ctx,
            // Translators: The em dash separates the integrity failure from its consequence.
            "File hash mismatch — file may be corrupted",
        )
    } else {
        error.to_string()
    }
}

fn interpolate(message: String, values: &[(&str, String)]) -> String {
    values.iter().fold(message, |rendered, (key, value)| {
        rendered.replace(&format!("{{{key}}}"), value)
    })
}

fn file_status(error: &io::Error) -> Status {
    match error.raw_os_error() {
        Some(libc::ENOENT) => Status::FileNotFound,
        Some(libc::EACCES) | Some(libc::EPERM) => Status::PermissionDenied,
        Some(libc::ENOSPC) => Status::DiskFull,
        _ => Status::Error,
    }
}

fn restore_error_status(error: &io::Error) -> Status {
    match error.raw_os_error() {
        Some(libc::EEXIST) => Status::RestoreDestinationExists,
        Some(libc::ELOOP) => Status::InvalidRestorePath,
        _ if matches!(
            error.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
        ) && error.to_string().to_ascii_lowercase().contains("restore") =>
        {
            Status::InvalidRestorePath
        }
        _ => file_status(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn home_aliases_cover_a_system_home_root_symlink() {
        // Mirrors /home -> /var/home on Fedora Atomic.
        let root = tempfile::tempdir().unwrap();
        let real_parent = root.path().join("var/home");
        fs::create_dir_all(real_parent.join("user")).unwrap();
        let system_root = root.path().join("home");
        symlink(&real_parent, &system_root).unwrap();
        let canonical = real_parent.join("user").canonicalize().unwrap();

        let aliases = home_aliases(&canonical, &system_root);
        assert_eq!(aliases, vec![canonical.clone(), system_root.join("user")]);

        let unrelated = root.path().join("elsewhere");
        fs::create_dir_all(&unrelated).unwrap();
        assert_eq!(home_aliases(&canonical, &unrelated), vec![canonical]);
    }

    #[test]
    fn regression_restore_falls_back_to_no_replace_link() {
        for unsupported in [libc::EINVAL, libc::ENOSYS] {
            let root = tempfile::tempdir().unwrap();
            let staging = tempfile::tempdir_in(root.path()).unwrap();
            let staged = staging.path().join("payload");
            let destination = root.path().join("restored");
            fs::write(&staged, b"restored payload").unwrap();
            fs::write(&destination, b"existing file").unwrap();
            let staging_fd = File::open(staging.path()).unwrap();
            let parent_fd = File::open(root.path()).unwrap();
            let publish = || {
                publish_restored_payload(&staging_fd, &parent_fd, c"restored", || {
                    Err(io::Error::from_raw_os_error(unsupported))
                })
            };

            let error = publish().unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
            assert_eq!(fs::read(&destination).unwrap(), b"existing file");
            assert!(staged.exists());

            fs::remove_file(&destination).unwrap();
            publish().unwrap();
            assert_eq!(fs::read(&destination).unwrap(), b"restored payload");
            assert!(!staged.exists());
        }
    }

    #[test]
    fn pinned_payload_parent_cannot_be_redirected_before_unlink() {
        let root = tempfile::tempdir().unwrap();
        let mutable_ancestor = root.path().join("a/swap");
        let payload = mutable_ancestor.join("quarantine/payload");
        let victim_root = root.path().join("victim/quarantine");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::create_dir_all(&victim_root).unwrap();
        fs::write(&payload, b"quarantine payload").unwrap();
        let victim = victim_root.join("payload");
        fs::write(&victim, b"must not be deleted").unwrap();

        let parent = pin_parent(&payload).unwrap();
        let payload_file = open_at(
            parent.directory.as_raw_fd(),
            &parent.name,
            libc::O_RDONLY | libc::O_NOFOLLOW,
            0,
        )
        .unwrap();
        let metadata = payload_file.metadata().unwrap();
        let moved_ancestor = root.path().join("a/swap-original");
        fs::rename(&mutable_ancestor, &moved_ancestor).unwrap();
        symlink(root.path().join("victim"), &mutable_ancestor).unwrap();

        ensure_name_identity(&parent, &metadata).unwrap();
        unlink_name(parent.directory.as_raw_fd(), &parent.name).unwrap();
        assert!(!moved_ancestor.join("quarantine/payload").exists());
        assert_eq!(fs::read(victim).unwrap(), b"must not be deleted");
    }

    #[test]
    fn legacy_detection_dates_are_read_in_their_local_zone() {
        // 2026-01-15 12:00 UTC. A legacy entry written 30 minutes later on the
        // local clock is younger than the cutoff, 30 minutes earlier is older.
        let cutoff = 1_768_478_400;
        let rows = |young: &str, old: &str| {
            vec![
                (1, young.to_owned()),
                (2, old.to_owned()),
                (3, "2026-01-15T11:59:59Z".to_owned()),
                (4, "2026-01-15T12:00:00.000Z".to_owned()),
            ]
        };
        let new_york = crate::common::resolve_time_zone("America/New_York").unwrap();
        assert_eq!(
            classify_old_entries(
                rows("2026-01-15T07:30:00.000000", "2026-01-15T06:30:00.000000"),
                cutoff,
                &new_york
            ),
            OldEntries {
                ids: vec![2, 3],
                unplaced: 0
            }
        );
        let berlin = crate::common::resolve_time_zone("Europe/Berlin").unwrap();
        assert_eq!(
            classify_old_entries(
                rows("2026-01-15T13:30:00.000000", "2026-01-15T12:30:00.000000"),
                cutoff,
                &berlin
            ),
            OldEntries {
                ids: vec![2, 3],
                unplaced: 0
            }
        );
    }

    #[test]
    fn legacy_detection_dates_in_a_fold_or_gap_are_never_old() {
        let berlin = crate::common::resolve_time_zone("Europe/Berlin").unwrap();
        let rows = vec![
            // The clock read 02:30 twice when summer time ended.
            (1, "2025-10-26T02:30:00".to_owned()),
            // 02:30 never happened when summer time began.
            (2, "2025-03-30T02:30:00".to_owned()),
            (3, "not a date".to_owned()),
            (4, "2025-01-01T00:00:00".to_owned()),
        ];
        assert_eq!(
            classify_old_entries(rows, 1_800_000_000, &berlin),
            OldEntries {
                ids: vec![4],
                unplaced: 3
            }
        );
    }

    #[test]
    fn legacy_detection_dates_at_the_start_of_a_gap_are_never_old() {
        // The log parser accepts the first second of a gap on purpose; a
        // deletion must not rest on a time that never happened.
        let berlin = crate::common::resolve_time_zone("Europe/Berlin").unwrap();
        let rows = vec![
            (1, "2025-03-30T02:00:00".to_owned()),
            (2, "2025-03-30T02:00:00.500000".to_owned()),
            (3, "2025-03-30T02:59:59".to_owned()),
            (4, "2025-03-30T01:59:59".to_owned()),
            (5, "2025-03-30T03:00:00".to_owned()),
        ];
        assert_eq!(
            classify_old_entries(rows, 1_800_000_000, &berlin),
            OldEntries {
                ids: vec![4, 5],
                unplaced: 3
            }
        );
    }
}
