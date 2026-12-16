use clamui_core::common::{Context, Paths};
use clamui_core::quarantine::dispatch;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct TestContext {
    root: TempDir,
    context: Context,
}

impl TestContext {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let config_dir = root.path().join("config/clamui");
        let data_dir = root.path().join("data/clamui");
        fs::create_dir_all(&home).unwrap();
        Self {
            context: Context::with_paths(Paths {
                home,
                config_dir,
                data_dir,
            })
            .unwrap(),
            root,
        }
    }

    fn data_dir(&self) -> PathBuf {
        self.root.path().join("data/clamui")
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.data_dir().join("quarantine")
    }
}

fn quarantine(context: &Context, path: &Path) -> Value {
    dispatch(
        context,
        "quarantine",
        json!({"path": path.to_string_lossy(), "threat_name": "Test.Signature"}),
    )
    .unwrap()
}

fn seed_entry(
    test: &TestContext,
    detection_date: &str,
    original_path: &[u8],
    threat_name: &str,
    file_size: i64,
) -> i64 {
    dispatch(&test.context, "list", json!({})).unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    let sequence = connection
        .query_row("SELECT COUNT(*) FROM quarantine", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap();
    connection
        .execute(
            "INSERT INTO quarantine (original_path, quarantine_path, threat_name, detection_date, file_size, file_hash, original_permissions)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 420)",
            params![
                original_path,
                format!("/fixture-payload-{sequence}"),
                threat_name,
                detection_date,
                file_size,
                format!("fixture-hash-{sequence}"),
            ],
        )
        .unwrap();
    connection.last_insert_rowid()
}

fn ui_list(context: &Context, arguments: Value) -> Value {
    dispatch(context, "list", arguments).unwrap()
}

fn listed_ids(response: &Value) -> Vec<i64> {
    response["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_i64().unwrap())
        .collect()
}

#[test]
fn quarantines_and_restores_with_hash_permissions_and_secure_payload_modes() {
    let test = TestContext::new();
    let source = test.root.path().join("infected.bin");
    fs::write(&source, b"malicious bytes").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();

    let quarantined = quarantine(&test.context, &source);
    assert_eq!(quarantined["status"], "success");
    assert!(!source.exists());
    let entry = quarantined["entry"].clone();
    assert_eq!(
        entry["file_hash"],
        "6fb27411e338c2c78f684a089aca430df725720411393642d8bd1321fc3818bd"
    );
    let listed = dispatch(&test.context, "list", json!({})).unwrap();
    assert_eq!(listed["entries"][0]["file_hash"], entry["file_hash"]);
    let payload = PathBuf::from(entry["quarantine_path"].as_str().unwrap());
    assert_eq!(fs::read(&payload).unwrap(), b"malicious bytes");
    assert_eq!(
        fs::metadata(&payload).unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert_eq!(
        fs::metadata(test.quarantine_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let restored = dispatch(&test.context, "restore", json!({"id": entry["id"]})).unwrap();
    assert_eq!(restored["status"], "success");
    assert_eq!(fs::read(&source).unwrap(), b"malicious bytes");
    assert_eq!(
        fs::metadata(&source).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(!payload.exists());
    assert_eq!(
        dispatch(&test.context, "list", json!({})).unwrap()["entry_count"],
        0
    );
}

#[test]
fn restores_legacy_blob_paths_and_in_place_schema_without_path_conversion() {
    let test = TestContext::new();
    let quarantine_dir = test.quarantine_dir();
    fs::create_dir_all(&quarantine_dir).unwrap();
    let original = test
        .root
        .path()
        .join(std::ffi::OsString::from_vec(b"restored-\xff.bin".to_vec()));
    let payload = quarantine_dir.join("legacy-payload.bin");
    let bytes = b"legacy bytes";
    fs::write(&payload, bytes).unwrap();
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o400)).unwrap();

    let database = test.data_dir().join("quarantine.db");
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_path TEXT NOT NULL,
            quarantine_path TEXT NOT NULL UNIQUE,
            threat_name TEXT NOT NULL,
            detection_date TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            file_hash TEXT NOT NULL
        );",
        )
        .unwrap();
    connection.execute(
        "INSERT INTO quarantine (original_path, quarantine_path, threat_name, detection_date, file_size, file_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            original.as_os_str().as_bytes(),
            payload.to_string_lossy().to_string(),
            "Legacy.Signature",
            "2000-01-01T00:00:00",
            bytes.len() as i64,
            "cf72d791425128735e440e877b45424baa22fc0496c97b226570ab0de1053fa6",
        ],
    ).unwrap();
    drop(connection);

    let restored = dispatch(&test.context, "restore", json!({"id": 1})).unwrap();
    assert_eq!(restored["status"], "success");
    assert_eq!(fs::read(&original).unwrap(), bytes);
    assert_eq!(
        original.file_name().unwrap().as_bytes(),
        b"restored-\xff.bin"
    );
    assert!(!payload.exists());

    let connection = Connection::open(database).unwrap();
    let columns = connection
        .prepare("PRAGMA table_info(quarantine)")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(columns
        .iter()
        .any(|column| column == "original_permissions"));
    assert!(columns.iter().any(|column| column == "state"));
}

#[test]
fn hash_tampering_blocks_restore_and_preserves_the_payload() {
    let test = TestContext::new();
    let source = test.root.path().join("infected.bin");
    fs::write(&source, b"original payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let entry = &quarantined["entry"];
    let payload = PathBuf::from(entry["quarantine_path"].as_str().unwrap());
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&payload, b"tampered payload").unwrap();

    let restored = dispatch(&test.context, "restore", json!({"id": entry["id"]})).unwrap();
    assert_eq!(restored["status"], "error");
    assert!(!source.exists());
    assert_eq!(fs::read(&payload).unwrap(), b"tampered payload");
    let listed = dispatch(&test.context, "list", json!({})).unwrap();
    assert_eq!(listed["entry_count"], 1);
    assert_eq!(listed["entries"][0]["id"], entry["id"]);
}

#[test]
fn restore_never_overwrites_an_existing_file_or_destination_symlink() {
    let test = TestContext::new();
    let source = test.root.path().join("infected.bin");
    let victim = test.root.path().join("victim.txt");
    fs::write(&source, b"quarantined payload").unwrap();
    fs::write(&victim, b"do not touch").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let entry = &quarantined["entry"];
    let payload = PathBuf::from(entry["quarantine_path"].as_str().unwrap());

    symlink(&victim, &source).unwrap();
    let restored = dispatch(&test.context, "restore", json!({"id": entry["id"]})).unwrap();
    assert_eq!(restored["status"], "restore_destination_exists");
    assert_eq!(fs::read(&victim).unwrap(), b"do not touch");
    assert!(payload.exists());
}

#[test]
fn rejects_source_symlinks_without_touching_their_targets() {
    let test = TestContext::new();
    let target = test.root.path().join("target.bin");
    let link = test.root.path().join("infected-link.bin");
    fs::write(&target, b"target bytes").unwrap();
    symlink(&target, &link).unwrap();

    let result = quarantine(&test.context, &link);
    assert_eq!(result["status"], "error");
    assert_eq!(fs::read(&target).unwrap(), b"target bytes");
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
}

#[test]
fn cleanup_removes_only_old_payloads_that_are_really_gone() {
    let test = TestContext::new();
    let source = test.root.path().join("old.bin");
    fs::write(&source, b"old payload").unwrap();
    let result = quarantine(&test.context, &source);
    let id = result["entry"]["id"].as_i64().unwrap();
    let payload = PathBuf::from(result["entry"]["quarantine_path"].as_str().unwrap());
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute(
            "UPDATE quarantine SET detection_date = '2000-01-01T00:00:00' WHERE id = ?1",
            [id],
        )
        .unwrap();
    drop(connection);

    let fresh = test.root.path().join("fresh.bin");
    fs::write(&fresh, b"fresh payload").unwrap();
    quarantine(&test.context, &fresh);

    let counted = dispatch(&test.context, "count_old", json!({"days": 30})).unwrap();
    assert_eq!(counted["count"], 1);
    assert_eq!(counted["ids"], json!([id]));
    assert!(payload.exists(), "counting must not delete anything");
    // The cleanup deletes only the previewed entries, so an entry that aged
    // or appeared in between is never reached.
    let report = dispatch(&test.context, "cleanup", json!({"ids": [], "days": 30})).unwrap();
    assert_eq!(report["removed"], 0);
    assert!(payload.exists());
    let report = dispatch(
        &test.context,
        "cleanup",
        json!({"ids": counted["ids"], "days": 30}),
    )
    .unwrap();
    assert_eq!(report["removed"], 1);
    assert_eq!(report["failed"], json!([]));
    assert!(!payload.exists());
    assert_eq!(
        dispatch(&test.context, "count_old", json!({"days": 30})).unwrap()["count"],
        0
    );
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
}

#[test]
fn cleanup_never_deletes_a_previewed_id_that_is_not_old() {
    let test = TestContext::new();
    let source = test.root.path().join("young.bin");
    fs::write(&source, b"young payload").unwrap();
    let result = quarantine(&test.context, &source);
    let id = result["entry"]["id"].as_i64().unwrap();
    let report = dispatch(&test.context, "cleanup", json!({"ids": [id], "days": 30})).unwrap();
    assert_eq!(report["removed"], 0);
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
}

/// The Python backend stored `datetime.now().isoformat()`: the local clock
/// without an offset. Run with TZ=America/New_York and TZ=Europe/Berlin; in
/// UTC both readings agree.
#[test]
fn cleanup_reads_legacy_detection_dates_in_the_local_time_zone() {
    use jiff::{tz::TimeZone, SignedDuration, Timestamp};
    let test = TestContext::new();
    let zone = TimeZone::system();
    let cutoff = Timestamp::now() - SignedDuration::from_hours(30 * 24);
    let local_clock = |shift_minutes: i64| {
        (cutoff + SignedDuration::from_mins(shift_minutes))
            .to_zoned_datetime(zone.clone())
            .strftime("%Y-%m-%dT%H:%M:%S%.6f")
            .to_string()
    };
    let mut ids = Vec::new();
    for (name, shift) in [("young-legacy.bin", 30), ("old-legacy.bin", -30)] {
        let source = test.root.path().join(name);
        fs::write(&source, name).unwrap();
        let id = quarantine(&test.context, &source)["entry"]["id"]
            .as_i64()
            .unwrap();
        let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
        connection
            .execute(
                "UPDATE quarantine SET detection_date = ?1 WHERE id = ?2",
                params![local_clock(shift), id],
            )
            .unwrap();
        ids.push(id);
    }

    let counted = dispatch(&test.context, "count_old", json!({"days": 30})).unwrap();
    assert_eq!(counted["count"], 1, "only the entry older than 30 days");
    assert_eq!(counted["ids"], json!([ids[1]]));
    assert_eq!(counted["unplaced"], 0);
}

#[test]
fn restore_masks_tampered_permission_bits_before_creating_the_destination() {
    let test = TestContext::new();
    let source = test.root.path().join("permission-mask.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    connection
        .execute(
            "UPDATE quarantine SET original_permissions = 3565 WHERE id = ?1",
            [id],
        )
        .unwrap();
    drop(connection);

    let restored = dispatch(&test.context, "restore", json!({"id": id})).unwrap();
    assert_eq!(restored["status"], "success");
    assert_eq!(
        fs::metadata(source).unwrap().permissions().mode() & 0o7777,
        0o755
    );
}

#[test]
fn startup_reconciles_durable_pending_intent_only_when_original_is_confirmed_missing() {
    let test = TestContext::new();
    let original = test.root.path().join("lost-before-finalize.bin");
    let payload = test.quarantine_dir().join("pending-payload");
    fs::create_dir_all(test.quarantine_dir()).unwrap();
    let bytes = b"pending payload";
    fs::write(&payload, bytes).unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection.execute_batch(
        "CREATE TABLE quarantine_pending (
             quarantine_path TEXT PRIMARY KEY, original_path TEXT NOT NULL, threat_name TEXT NOT NULL,
             file_size INTEGER NOT NULL, file_hash TEXT NOT NULL, original_permissions INTEGER NOT NULL
         )",
    ).unwrap();
    connection
        .execute(
            "INSERT INTO quarantine_pending VALUES (?1, ?2, 'Crash.Test', ?3, ?4, 420)",
            params![
                payload.as_os_str().as_bytes(),
                original.as_os_str().as_bytes(),
                bytes.len() as i64,
                "4dc92063247bfa3717b5be267566dbc71a87e2dec8682bfc40c08cac04f08564"
            ],
        )
        .unwrap();
    drop(connection);

    let listed = dispatch(&test.context, "list", json!({})).unwrap();
    let expected_payload = payload.to_string_lossy().into_owned();
    assert_eq!(listed["entry_count"], 1);
    assert_eq!(
        listed["entries"][0]["quarantine_path"].as_str(),
        Some(expected_payload.as_str())
    );
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM quarantine_pending", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn startup_preserves_pending_payload_when_an_original_replacement_exists() {
    let test = TestContext::new();
    let original = test.root.path().join("replacement.bin");
    let payload = test.quarantine_dir().join("pending-replacement");
    fs::create_dir_all(test.quarantine_dir()).unwrap();
    fs::write(&original, b"replacement").unwrap();
    let bytes = b"pending payload";
    fs::write(&payload, bytes).unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection.execute_batch(
        "CREATE TABLE quarantine_pending (
             quarantine_path TEXT PRIMARY KEY, original_path TEXT NOT NULL, threat_name TEXT NOT NULL,
             file_size INTEGER NOT NULL, file_hash TEXT NOT NULL, original_permissions INTEGER NOT NULL
         )",
    ).unwrap();
    connection
        .execute(
            "INSERT INTO quarantine_pending VALUES (?1, ?2, 'Crash.Test', ?3, ?4, 420)",
            params![
                payload.as_os_str().as_bytes(),
                original.as_os_str().as_bytes(),
                bytes.len() as i64,
                "4dc92063247bfa3717b5be267566dbc71a87e2dec8682bfc40c08cac04f08564"
            ],
        )
        .unwrap();
    drop(connection);

    assert_eq!(
        dispatch(&test.context, "list", json!({})).unwrap()["entry_count"],
        0
    );
    assert_eq!(fs::read(&original).unwrap(), b"replacement");
    assert_eq!(fs::read(&payload).unwrap(), bytes);
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM quarantine_pending", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn delete_removes_an_entry_whose_stored_file_is_missing() {
    let test = TestContext::new();
    let source = test.root.path().join("missing-payload.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());
    fs::remove_file(&payload).unwrap();

    let deleted = dispatch(&test.context, "delete", json!({"id": id})).unwrap();
    assert_eq!(deleted["status"], "success", "{deleted}");
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        0
    );
}

#[test]
fn delete_keeps_an_entry_when_the_quarantine_folder_is_unavailable() {
    let test = TestContext::new();
    let source = test.root.path().join("unmounted.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());
    let detached = test.root.path().join("detached-volume");
    fs::rename(test.quarantine_dir(), &detached).unwrap();

    let deleted = dispatch(&test.context, "delete", json!({"id": id})).unwrap();
    assert_ne!(deleted["status"], "success");
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
    assert!(!test.quarantine_dir().exists());
    assert_eq!(
        fs::read(detached.join(payload.file_name().unwrap())).unwrap(),
        b"payload"
    );
}

#[test]
fn delete_keeps_an_entry_when_an_unmounted_root_leaves_an_empty_directory() {
    let test = TestContext::new();
    let source = test.root.path().join("unmounted.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());
    let detached = test.root.path().join("detached-volume");
    fs::rename(test.quarantine_dir(), &detached).unwrap();

    fs::create_dir(test.quarantine_dir()).unwrap();

    let deleted = dispatch(&test.context, "delete", json!({"id": id})).unwrap();
    assert_ne!(deleted["status"], "success");
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
    assert!(test.quarantine_dir().is_dir());
    assert_eq!(
        fs::read(detached.join(payload.file_name().unwrap())).unwrap(),
        b"payload"
    );
}

#[test]
fn delete_keeps_a_legacy_entry_whose_payload_is_missing() {
    let test = TestContext::new();
    let source = test.root.path().join("legacy-missing.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());
    fs::remove_file(payload).unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute(
            "UPDATE quarantine SET directory_id = NULL WHERE id = ?1",
            [id],
        )
        .unwrap();

    let deleted = dispatch(&test.context, "delete", json!({"id": id})).unwrap();
    assert_ne!(deleted["status"], "success");
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
}

#[test]
fn invalid_directory_markers_are_replaced_with_a_fresh_identity() {
    for marker in [b"".as_slice(), b"broken-uuid"] {
        let test = TestContext::new();
        let earlier_source = test.root.path().join("earlier.bin");
        fs::write(&earlier_source, b"earlier").unwrap();
        let earlier = quarantine(&test.context, &earlier_source);
        let earlier_id = earlier["entry"]["id"].as_i64().unwrap();
        let earlier_payload = PathBuf::from(earlier["entry"]["quarantine_path"].as_str().unwrap());
        let marker_path = test.quarantine_dir().join(".clamui-directory-id");
        fs::write(&marker_path, marker).unwrap();
        let source = test.root.path().join("infected.bin");
        fs::write(&source, b"payload").unwrap();

        let quarantined = quarantine(&test.context, &source);
        assert_eq!(quarantined["status"], "success", "{quarantined}");
        let id = quarantined["entry"]["id"].as_i64().unwrap();
        let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());
        assert_eq!(fs::read(&payload).unwrap(), b"payload");
        let repaired = fs::read_to_string(&marker_path).unwrap();
        assert!(uuid::Uuid::try_parse(&repaired).is_ok(), "{repaired:?}");
        let set_aside: Vec<_> = fs::read_dir(test.quarantine_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".clamui-directory-id.invalid-")
            })
            .collect();
        assert_eq!(set_aside.len(), 1, "{set_aside:?}");
        assert_eq!(fs::read(&set_aside[0]).unwrap(), marker);
        let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
        let directory_id: Option<String> = connection
            .query_row(
                "SELECT directory_id FROM quarantine WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(directory_id.as_deref(), Some(repaired.as_str()));

        // The entry stored under the previous identity can no longer be verified.
        fs::remove_file(earlier_payload).unwrap();
        let deleted = dispatch(&test.context, "delete", json!({"id": earlier_id})).unwrap();
        assert_ne!(deleted["status"], "success");

        fs::remove_file(payload).unwrap();
        let deleted = dispatch(&test.context, "delete", json!({"id": id})).unwrap();
        assert_eq!(deleted["status"], "success", "{deleted}");
        assert_eq!(
            dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
            1
        );
    }
}

#[test]
fn concurrent_repairs_of_an_invalid_marker_agree_on_one_identity() {
    let test = TestContext::new();
    fs::create_dir_all(test.quarantine_dir()).unwrap();
    let marker_path = test.quarantine_dir().join(".clamui-directory-id");
    fs::write(&marker_path, b"broken-uuid").unwrap();
    let sources: Vec<_> = (0..8)
        .map(|index| {
            let source = test.root.path().join(format!("concurrent-{index}.bin"));
            fs::write(&source, b"payload").unwrap();
            source
        })
        .collect();

    let ids: Vec<i64> = std::thread::scope(|scope| {
        let workers: Vec<_> = sources
            .iter()
            .map(|source| scope.spawn(|| quarantine(&test.context, source)))
            .collect();
        workers
            .into_iter()
            .map(|worker| {
                let result = worker.join().unwrap();
                assert_eq!(result["status"], "success", "{result}");
                result["entry"]["id"].as_i64().unwrap()
            })
            .collect()
    });

    let marker = fs::read_to_string(&marker_path).unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    for id in ids {
        let directory_id: Option<String> = connection
            .query_row(
                "SELECT directory_id FROM quarantine WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(directory_id.as_deref(), Some(marker.as_str()));
    }
}

#[test]
fn cleanup_keeps_an_old_entry_whose_stored_file_is_missing() {
    let test = TestContext::new();
    let source = test.root.path().join("old-missing.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());
    fs::remove_file(&payload).unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute(
            "UPDATE quarantine SET detection_date = '2000-01-01T00:00:00' WHERE id = ?1",
            [id],
        )
        .unwrap();
    drop(connection);

    assert_eq!(
        dispatch(&test.context, "cleanup", json!({"ids": [id], "days": 30})).unwrap()["removed"],
        0
    );
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
}

#[test]
fn cleanup_preserves_metadata_when_the_payload_root_is_unavailable() {
    let test = TestContext::new();
    let source = test.root.path().join("unavailable-root.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection.execute(
        "UPDATE quarantine SET quarantine_path = ?1, detection_date = '2000-01-01T00:00:00' WHERE id = ?2",
        params![b"/proc/clamui-unavailable-payload".as_slice(), id],
    ).unwrap();
    drop(connection);

    assert_eq!(
        dispatch(&test.context, "cleanup", json!({"ids": [id], "days": 30})).unwrap()["removed"],
        0
    );
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
}

#[test]
fn passive_listing_preserves_an_entry_for_a_missing_historical_quarantine_root() {
    let test = TestContext::new();
    let source = test.root.path().join("historical-root.bin");
    fs::write(&source, b"payload").unwrap();
    let quarantined = quarantine(&test.context, &source);
    let id = quarantined["entry"]["id"].as_i64().unwrap();
    let unavailable_root = test.root.path().join("detached-volume/quarantine");
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute(
            "UPDATE quarantine SET quarantine_path = ?1 WHERE id = ?2",
            params![
                unavailable_root
                    .join("historical-payload")
                    .as_os_str()
                    .as_bytes(),
                id
            ],
        )
        .unwrap();
    drop(connection);

    let listed = dispatch(&test.context, "list", json!({})).unwrap();
    assert_eq!(listed["entry_count"], 1);
    assert_eq!(listed["entries"][0]["id"], id);
}

#[test]
fn startup_preserves_an_unverified_pending_payload_for_manual_recovery() {
    let test = TestContext::new();
    let original = test.root.path().join("missing-original.bin");
    let payload = test.quarantine_dir().join("unverified-pending");
    fs::create_dir_all(test.quarantine_dir()).unwrap();
    fs::write(&payload, b"payload changed after crash").unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection.execute_batch(
        "CREATE TABLE quarantine_pending (
             quarantine_path TEXT PRIMARY KEY, original_path TEXT NOT NULL, threat_name TEXT NOT NULL,
             file_size INTEGER NOT NULL, file_hash TEXT NOT NULL, original_permissions INTEGER NOT NULL
         )",
    ).unwrap();
    connection.execute(
        "INSERT INTO quarantine_pending VALUES (?1, ?2, 'Crash.Test', 1, 'not-a-valid-hash', 420)",
        params![payload.as_os_str().as_bytes(), original.as_os_str().as_bytes()],
    ).unwrap();
    drop(connection);

    assert_eq!(
        dispatch(&test.context, "list", json!({})).unwrap()["entry_count"],
        0
    );
    assert!(payload.exists());
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM quarantine_pending", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn ui_list_pages_tied_dates_preserves_anchor_and_seeks_past_deleted_cursor_rows() {
    let test = TestContext::new();
    let first_id = seed_entry(&test, "2024-01-01T00:00:00Z", b"/fixture/first", "First", 1);
    let second_id = seed_entry(
        &test,
        "2024-02-01T00:00:00Z",
        b"/fixture/second",
        "Second",
        2,
    );
    let third_id = seed_entry(&test, "2024-02-01T00:00:00Z", b"/fixture/third", "Third", 3);
    let fourth_id = seed_entry(
        &test,
        "2024-03-01T00:00:00Z",
        b"/fixture/fourth",
        "Fourth",
        4,
    );

    let first = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 2, "search": "", "search_locale": "und", "cursor": null}),
    );
    assert_eq!(listed_ids(&first), vec![fourth_id, third_id]);
    assert_eq!(first["matched_count"], 4);
    let second = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 2, "search": "", "search_locale": "und", "cursor": first["next_cursor"]}),
    );
    assert_eq!(listed_ids(&second), vec![second_id, first_id]);
    assert_eq!(second["next_cursor"], Value::Null);

    let canonical_first = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 2, "search": "", "search_locale": "und", "cursor": first["cursor"]}),
    );
    assert_eq!(listed_ids(&canonical_first), vec![fourth_id, third_id]);

    let newer_id = seed_entry(&test, "2025-01-01T00:00:00Z", b"/fixture/newer", "Newer", 5);
    seed_entry(
        &test,
        "2020-01-01T00:00:00Z",
        b"/fixture/backdated",
        "Backdated",
        6,
    );
    let anchored = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 2, "search": "", "search_locale": "und", "cursor": first["cursor"]}),
    );
    assert_eq!(listed_ids(&anchored), vec![fourth_id, third_id]);
    assert_eq!(anchored["entry_count"], 6);
    assert_eq!(anchored["matched_count"], 4);
    let refreshed = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 2, "search": "", "search_locale": "und", "cursor": null}),
    );
    assert_eq!(listed_ids(&refreshed), vec![newer_id, fourth_id]);

    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute("DELETE FROM quarantine WHERE id = ?1", [third_id])
        .unwrap();
    drop(connection);
    let after_deleted_cursor = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 2, "search": "", "search_locale": "und", "cursor": first["next_cursor"]}),
    );
    assert_eq!(listed_ids(&after_deleted_cursor), vec![second_id, first_id]);
}

#[test]
fn ui_list_keeps_global_statistics_separate_from_anchored_search_matches() {
    let test = TestContext::new();
    seed_entry(&test, "2024-01-01T00:00:00Z", b"/fixture/alpha", "Alpha", 5);
    seed_entry(&test, "2024-02-01T00:00:00Z", b"/fixture/beta", "Beta", 7);
    seed_entry(
        &test,
        "2024-03-01T00:00:00Z",
        b"/fixture/delta",
        "Delta",
        11,
    );

    let filtered = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 20, "search": "ta", "search_locale": "und", "cursor": null}),
    );
    assert_eq!(filtered["entry_count"], 3);
    assert_eq!(filtered["total_size"], 23);
    assert_eq!(filtered["matched_count"], 2);
    assert_eq!(listed_ids(&filtered).len(), 2);

    let empty = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 20, "search": "no match", "search_locale": "und", "cursor": null}),
    );
    assert_eq!(empty["matched_count"], 0);
    assert_eq!(empty["entries"], json!([]));
    assert_ne!(empty["cursor"], Value::Null);
}

#[test]
fn ui_list_uses_bounded_defaults_and_rejects_invalid_request_arguments() {
    let test = TestContext::new();
    let empty = ui_list(&test.context, json!({"schema": "ui"}));
    assert_eq!(empty["entries"], json!([]));
    assert_eq!(empty["cursor"], Value::Null);

    seed_entry(&test, "2024-01-01T00:00:00Z", b"/fixture/entry", "Entry", 1);
    assert!(dispatch(&test.context, "list", json!({"schema": "ui", "limit": 0}),).is_err());
    assert!(dispatch(&test.context, "list", json!({"schema": "ui", "limit": 101}),).is_err());
    assert!(dispatch(
        &test.context,
        "list",
        json!({"schema": "ui", "limit": u64::MAX}),
    )
    .is_err());
    assert!(dispatch(
        &test.context,
        "list",
        json!({"schema": "ui", "cursor": "not-a-cursor"}),
    )
    .is_err());
    assert!(dispatch(&test.context, "list", json!({"schema": "ui", "cursor": []}),).is_err());
    assert!(dispatch(
        &test.context,
        "list",
        json!({"schema": "ui", "search_locale": "invalid-locale"}),
    )
    .is_err());
}

#[test]
fn ui_list_leaves_legacy_results_unbounded() {
    let test = TestContext::new();
    for index in 0..25 {
        seed_entry(
            &test,
            &format!("2024-01-{index:02}T00:00:00Z"),
            format!("/fixture/legacy-{index}").as_bytes(),
            "Legacy",
            1,
        );
    }

    let legacy = dispatch(&test.context, "list", json!({})).unwrap();
    assert_eq!(legacy["entries"].as_array().unwrap().len(), 25);
    assert!(legacy.get("matched_count").is_none());
    let bounded = ui_list(
        &test.context,
        json!({"schema": "ui", "search": "", "search_locale": "und", "cursor": null}),
    );
    assert_eq!(bounded["entries"].as_array().unwrap().len(), 20);
    assert_eq!(bounded["matched_count"], 25);
}

#[test]
fn ui_list_applies_locale_lowercasing_to_literals_and_lossy_paths_without_folding() {
    let test = TestContext::new();
    let threat_id = seed_entry(
        &test,
        "2024-01-01T00:00:00Z",
        b"/fixture/plain",
        "Istanbul",
        1,
    );
    let path_id = seed_entry(
        &test,
        "2024-02-01T00:00:00Z",
        b"/fixture/\xffIstanbul",
        "Unrelated",
        1,
    );
    let sharp_s_id = seed_entry(
        &test,
        "2024-03-01T00:00:00Z",
        b"/fixture/sharp-s",
        "Straße",
        1,
    );

    let turkish = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 20, "search": "\u{131}stanbul", "search_locale": "tr", "cursor": null}),
    );
    assert_eq!(turkish["matched_count"], 2);
    assert_eq!(listed_ids(&turkish), vec![path_id, threat_id]);

    let no_fold = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 20, "search": "STRASSE", "search_locale": "de", "cursor": null}),
    );
    assert_eq!(no_fold["matched_count"], 0);
    let sharp_s = ui_list(
        &test.context,
        json!({"schema": "ui", "limit": 20, "search": "straße", "search_locale": "de", "cursor": null}),
    );
    assert_eq!(listed_ids(&sharp_s), vec![sharp_s_id]);
}

#[test]
fn regression_cleanup_rejects_days_outside_the_timestamp_range() {
    let test = TestContext::new();
    let result = dispatch(
        &test.context,
        "cleanup",
        json!({"ids": [], "days": i64::MAX}),
    );
    assert!(result.unwrap_err().contains("days"));
}

#[test]
fn cleanup_refuses_a_request_without_previewed_ids() {
    let test = TestContext::new();
    let source = test.root.path().join("unbound.bin");
    fs::write(&source, b"payload").unwrap();
    let id = quarantine(&test.context, &source)["entry"]["id"]
        .as_i64()
        .unwrap();
    let connection = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    connection
        .execute(
            "UPDATE quarantine SET detection_date = '2000-01-01T00:00:00Z' WHERE id = ?1",
            [id],
        )
        .unwrap();
    drop(connection);
    for args in [json!({"days": 30}), json!({"ids": "all", "days": 30})] {
        assert!(dispatch(&test.context, "cleanup", args)
            .unwrap_err()
            .contains("ids"));
    }
    assert_eq!(
        dispatch(&test.context, "statistics", json!({})).unwrap()["entry_count"],
        1
    );
}

#[test]
fn regression_corrupt_restore_never_publishes_the_original_name() {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let test = TestContext::new();
    let destination = test.root.path().join("restore");
    fs::create_dir(&destination).unwrap();
    let source = destination.join("sample.bin");
    fs::write(&source, b"expected").unwrap();
    let entry = quarantine(&test.context, &source)["entry"].clone();
    let payload = Path::new(entry["quarantine_path"].as_str().unwrap());
    fs::set_permissions(payload, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(payload, b"changed").unwrap();

    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0);
    let mut watch = unsafe { fs::File::from_raw_fd(fd) };
    let path = CString::new(destination.as_os_str().as_bytes()).unwrap();
    assert!(
        unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_CREATE | libc::IN_MOVED_TO) }
            >= 0
    );
    let result = dispatch(&test.context, "restore", json!({"id": entry["id"]})).unwrap();
    assert_eq!(result["status"], "error");
    let mut events = [0; 4096];
    match watch.read(&mut events) {
        Ok(count) => assert!(!events[..count]
            .windows(b"sample.bin\0".len())
            .any(|name| name == b"sample.bin\0")),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
    }
    assert_eq!(fs::read_dir(destination).unwrap().count(), 0);
}

#[test]
fn regression_quarantine_rejects_nonregular_input_without_waiting() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::mpsc;
    use std::time::Duration;

    let test = TestContext::new();
    let source = test.root.path().join("nonregular");
    let name = CString::new(source.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let (sender, receiver) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| sender.send(quarantine(&test.context, &source)).unwrap());
        let result = receiver.recv_timeout(Duration::from_secs(2));
        if result.is_err() {
            // Release a blocking reader so the failing test can exit.
            let _writer = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&source)
                .unwrap();
            receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let result = result.expect("opening nonregular input must return promptly");
        assert_ne!(result["status"], "success");
    });
}

#[test]
fn failed_source_unlink_does_not_leave_recoverable_duplicates() {
    // Root can unlink from a read-only directory despite its mode.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let test = TestContext::new();
    let directory = test.root.path().join("read-only");
    fs::create_dir(&directory).unwrap();
    let source = directory.join("infected.bin");
    fs::write(&source, b"quarantine test payload").unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o555)).unwrap();

    let result = quarantine(&test.context, &source);
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(result["status"], "permission_denied");
    assert_eq!(fs::read(&source).unwrap(), b"quarantine test payload");
    fs::remove_file(&source).unwrap();

    let listed = dispatch(&test.context, "list", json!({})).unwrap();
    assert_eq!(listed["entry_count"], 0);
    let contents = fs::read_dir(test.quarantine_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(contents, [".clamui-directory-id"]);
    let db = Connection::open(test.data_dir().join("quarantine.db")).unwrap();
    let pending: i64 = db
        .query_row("SELECT COUNT(*) FROM quarantine_pending", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(pending, 0);
}

#[test]
fn quarantines_and_restores_a_maximum_length_filename() {
    let test = TestContext::new();
    let source = test.root.path().join("a".repeat(255));
    fs::write(&source, b"quarantine test payload").unwrap();

    let quarantined = quarantine(&test.context, &source);
    assert_eq!(quarantined["status"], "success", "{quarantined}");
    assert!(!source.exists());

    let id = &quarantined["entry"]["id"];
    let restored = dispatch(&test.context, "restore", json!({"id": id})).unwrap();
    assert_eq!(restored["status"], "success");
    assert_eq!(fs::read(&source).unwrap(), b"quarantine test payload");
}

fn context_with_home(root: &Path) -> Context {
    let home = root.join("home/user");
    fs::create_dir_all(&home).unwrap();
    context_with_home_path(root, home)
}

fn context_with_home_path(root: &Path, home: PathBuf) -> Context {
    Context::with_paths(Paths {
        home,
        config_dir: root.join("config/clamui"),
        data_dir: root.join("data/clamui"),
    })
    .unwrap()
}

fn running_as_root() -> bool {
    fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0)
        .unwrap_or(false)
}

#[test]
fn regression_restores_into_a_home_directory_below_var() {
    // Fedora Atomic keeps home directories in /var/home. Root keeps the old rules.
    if running_as_root() {
        return;
    }
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let context = context_with_home(root.path());
    let source = root.path().join("home/user/Downloads/nested/infected.bin");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(&source, b"quarantined payload").unwrap();

    let quarantined = quarantine(&context, &source);
    assert_eq!(quarantined["status"], "success");
    // A missing intermediate directory is recreated.
    fs::remove_dir_all(root.path().join("home/user/Downloads")).unwrap();
    let restored = dispatch(
        &context,
        "restore",
        json!({"id": quarantined["entry"]["id"]}),
    )
    .unwrap();
    assert_eq!(restored["status"], "success", "{restored}");
    assert_eq!(fs::read(&source).unwrap(), b"quarantined payload");
}

#[test]
fn restore_does_not_follow_a_re_pointed_home_symlink() {
    // A HOME spelled through a symlink must not let a later change of that
    // symlink redirect a restore into another directory.
    if running_as_root() {
        return;
    }
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    fs::create_dir_all(root.path().join("first/user")).unwrap();
    fs::create_dir_all(root.path().join("second/user")).unwrap();
    let alias_root = tempfile::tempdir().unwrap();
    let alias = alias_root.path().join("home");
    symlink(root.path().join("first"), &alias).unwrap();
    let context = context_with_home_path(root.path(), alias.join("user"));
    let source = alias.join("user/infected.bin");
    fs::write(&source, b"quarantined payload").unwrap();
    let quarantined = quarantine(&context, &source);
    assert_eq!(quarantined["status"], "success");
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());

    fs::remove_file(&alias).unwrap();
    symlink(root.path().join("second"), &alias).unwrap();
    let restored = dispatch(
        &context,
        "restore",
        json!({"id": quarantined["entry"]["id"]}),
    )
    .unwrap();
    assert_ne!(restored["status"], "success");
    assert!(!root.path().join("second/user/infected.bin").exists());
    assert!(payload.exists());
}

#[test]
fn restore_does_not_follow_a_parent_outside_home_replaced_by_a_home_symlink() {
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let context = context_with_home(root.path());
    let scan_root = tempfile::tempdir().unwrap();
    let scan = scan_root.path().join("scan");
    let source = scan.join("infected.bin");
    fs::create_dir_all(&scan).unwrap();
    fs::write(&source, b"quarantined payload").unwrap();
    let quarantined = quarantine(&context, &source);
    assert_eq!(quarantined["status"], "success");
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());

    fs::remove_dir(&scan).unwrap();
    symlink(root.path().join("home/user"), &scan).unwrap();
    let restored = dispatch(
        &context,
        "restore",
        json!({"id": quarantined["entry"]["id"]}),
    )
    .unwrap();
    assert_ne!(restored["status"], "success");
    assert!(!root.path().join("home/user/infected.bin").exists());
    assert!(payload.exists());
}

#[test]
fn restore_inside_home_does_not_follow_a_replaced_parent_symlink() {
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let context = context_with_home(root.path());
    let source = root.path().join("home/user/docs/infected.bin");
    let other = root.path().join("home/user/other");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::create_dir_all(&other).unwrap();
    fs::write(&source, b"quarantined payload").unwrap();
    let quarantined = quarantine(&context, &source);
    assert_eq!(quarantined["status"], "success");
    let payload = PathBuf::from(quarantined["entry"]["quarantine_path"].as_str().unwrap());

    fs::remove_dir(root.path().join("home/user/docs")).unwrap();
    symlink(&other, root.path().join("home/user/docs")).unwrap();
    let restored = dispatch(
        &context,
        "restore",
        json!({"id": quarantined["entry"]["id"]}),
    )
    .unwrap();
    assert_ne!(restored["status"], "success");
    assert!(!other.join("infected.bin").exists());
    assert!(payload.exists());
}

#[test]
fn restore_below_var_outside_home_stays_blocked() {
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let context = context_with_home(root.path());
    let source = root.path().join("outside/infected.bin");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(&source, b"quarantined payload").unwrap();

    let quarantined = quarantine(&context, &source);
    assert_eq!(quarantined["status"], "success");
    let restored = dispatch(
        &context,
        "restore",
        json!({"id": quarantined["entry"]["id"]}),
    )
    .unwrap();
    assert_ne!(restored["status"], "success");
    assert!(!source.exists());
}

#[test]
fn restore_ignores_a_home_that_the_user_does_not_own() {
    // A redirected HOME must not unlock protected locations.
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let context = context_with_home_path(root.path(), PathBuf::from("/var/tmp"));
    let source = root.path().join("infected.bin");
    fs::write(&source, b"quarantined payload").unwrap();

    let quarantined = quarantine(&context, &source);
    assert_eq!(quarantined["status"], "success");
    let restored = dispatch(
        &context,
        "restore",
        json!({"id": quarantined["entry"]["id"]}),
    )
    .unwrap();
    assert_ne!(restored["status"], "success");
    assert!(!source.exists());
}
