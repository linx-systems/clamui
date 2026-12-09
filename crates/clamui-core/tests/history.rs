use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use clamui_core::{logs, Context, Paths};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Cursor, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};
use tempfile::TempDir;

fn context() -> (TempDir, Context) {
    let temp = TempDir::new().expect("temporary history root");
    let root = temp.path();
    let context = Context::with_paths(Paths {
        home: root.join("home"),
        config_dir: root.join("config/clamui"),
        data_dir: root.join("data/clamui"),
    })
    .expect("context");
    (temp, context)
}

fn history_entry(id: &str, timestamp: &str, log_type: &str, summary: &str) -> Value {
    json!({
        "id": id,
        "timestamp": timestamp,
        "type": log_type,
        "status": "success",
        "summary": summary,
        "details": "details",
        "path": null,
        "duration": 0.0,
        "scheduled": false,
    })
}

fn atomically_replace_json(path: &Path, value: &Value) {
    let replacement = path.with_extension("replacement");
    fs::write(
        &replacement,
        serde_json::to_vec_pretty(value).expect("replacement JSON"),
    )
    .expect("replacement write");
    fs::rename(replacement, path).expect("atomic replacement");
}

fn atomically_replace_json_preserving_mtime(path: &Path, value: &Value) {
    let metadata = fs::metadata(path).expect("original metadata");
    let original_modified = metadata.modified().expect("original modified time");
    let replacement = path.with_extension("replacement");
    let bytes = serde_json::to_vec_pretty(value).expect("replacement JSON");
    assert_eq!(bytes.len() as u64, metadata.len(), "replacement size");
    fs::write(&replacement, bytes).expect("replacement write");
    fs::rename(replacement, path).expect("atomic replacement");
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("replaced file")
        .set_times(fs::FileTimes::new().set_modified(original_modified))
        .expect("restore modified time");
}

fn fill_debug_log(path: &Path, content: &str, size: u64) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .expect("debug log");
    file.write_all(content.as_bytes())
        .expect("debug log content");
    file.set_len(size).expect("debug log size");
}

fn backup_names(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .expect("debug directory")
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix("clamui.log.").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn save_migrates_legacy_history_and_never_persists_private_values() {
    let (_temp, context) = context();
    let logs_dir = context.paths.data_dir.join("logs");
    fs::create_dir_all(&logs_dir).expect("legacy log directory");
    fs::write(
        logs_dir.join("legacy.json"),
        serde_json::to_vec_pretty(&json!({
            "id": "legacy",
            "timestamp": "2024-01-01T00:00:00",
            "type": "scan",
            "status": "infected",
            "summary": "Scanned /private/target",
            "details": "token=super-secret\n/private/target: Example.Threat FOUND",
            "path": "/private/target",
            "duration": "not-a-number",
        }))
        .expect("legacy JSON"),
    )
    .expect("legacy write");

    let entries = logs::dispatch(&context, "list", json!({"limit": 10})).expect("legacy list");
    let entry = entries
        .as_array()
        .expect("entry array")
        .first()
        .expect("legacy entry");
    assert_eq!(entry["path"], Value::Null);
    assert_eq!(entry["duration"], 0.0);
    assert!(!entry.to_string().contains("/private/target"));
    assert!(!entry.to_string().contains("super-secret"));
    assert!(entry.to_string().contains("Example.Threat"));
    assert_eq!(
        fs::read_to_string(logs_dir.join(".log-privacy-version")).expect("migration marker"),
        "1"
    );
    assert!(!fs::read_to_string(logs_dir.join("legacy.json"))
        .expect("migrated data")
        .contains("/private/target"));

    let saved = logs::save(&context, json!({
        "type": "scan", "status": "infected", "path": "/another/private/path",
        "summary": "Found /another/private/path", "details": "api_key=secret-value\n- Malware.Name",
        "infected_count": 1, "duration": 2.5,
    }))
    .expect("save privacy-safe history");
    assert_eq!(saved["path"], Value::Null);
    assert!(!saved.to_string().contains("/another/private/path"));
    assert!(!saved.to_string().contains("secret-value"));
    assert!(saved.to_string().contains("Malware.Name"));
}

#[test]
fn legacy_migration_preserves_chrono_numeric_timestamp_spellings() {
    const CHILD: &str = "CLAMUI_NUMERIC_TIMESTAMPS_TEST";
    if std::env::var_os(CHILD).is_none() {
        run_history_test_in_zone(
            "legacy_migration_preserves_chrono_numeric_timestamp_spellings",
            CHILD,
            "UTC",
        );
        return;
    }

    let (_temp, context) = context();
    let logs_dir = context.paths.data_dir.join("logs");
    fs::create_dir_all(&logs_dir).expect("legacy log directory");
    let timestamps = [
        "2026-03-29T00:\u{a0}30:00",
        "2026-3-29T1:2:3",
        "\t2026- 3-\u{2003}29",
    ];
    for (index, timestamp) in timestamps.iter().enumerate() {
        let id = format!("legacy-{index}");
        atomically_replace_json(
            &logs_dir.join(format!("{id}.json")),
            &history_entry(&id, timestamp, "scan", "legacy scan"),
        );
    }

    let unrepresentable = ["+10000-02-29T00:00:00", "9999-12-31T23:59:59-01:00"];
    for (index, timestamp) in unrepresentable.iter().enumerate() {
        let id = format!("unrepresentable-{index}");
        atomically_replace_json(
            &logs_dir.join(format!("{id}.json")),
            &history_entry(&id, timestamp, "scan", "legacy scan"),
        );
    }

    let entries = logs::dispatch(&context, "list", json!({"limit": 10})).expect("legacy list");
    for (index, timestamp) in unrepresentable.iter().enumerate() {
        let stored: Value = serde_json::from_slice(
            &fs::read(logs_dir.join(format!("unrepresentable-{index}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["timestamp"], *timestamp);
    }
    for (index, timestamp) in timestamps.iter().enumerate() {
        let id = format!("legacy-{index}");
        let stored: Value =
            serde_json::from_slice(&fs::read(logs_dir.join(format!("{id}.json"))).unwrap())
                .unwrap();
        assert_eq!(stored["timestamp"], *timestamp);
        assert!(entries
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| { entry["id"] == id && entry["timestamp"] == *timestamp }));
    }
}

fn run_history_test_in_zone(test: &str, child_flag: &str, zone: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(child_flag, "1")
        .env("TZ", zone)
        .output()
        .expect("run history test in child process");
    assert!(
        output.status.success(),
        "TZ={zone}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn history_migrates_dst_boundaries_like_chrono() {
    const CHILD: &str = "CLAMUI_DST_BOUNDARIES_TEST";
    if std::env::var_os(CHILD).is_none() {
        for zone in [
            "Europe/Berlin",
            "right/Europe/Berlin",
            "Australia/Lord_Howe",
            "Pacific/Chatham",
            "America/Santiago",
            "America/Nuuk",
            "Antarctica/Troll",
            "STD0DST,M3.2.0/2,J365/24",
            "STD0DST,M3.2.0/2,M3.4.0/2",
            "LHST-10:30LHDT-11,M10.1.0,M4.1.0",
            "EST5EDT,M3.2.0,M11.1.0",
            "IST-1GMT0,M10.5.0,M3.5.0/1",
            "Europe/Lisbon",
        ] {
            if zone.contains(',') || Path::new("/usr/share/zoneinfo").join(zone).is_file() {
                run_history_test_in_zone(
                    "history_migrates_dst_boundaries_like_chrono",
                    CHILD,
                    zone,
                );
            } else {
                eprintln!("{zone} zoneinfo is unavailable");
            }
        }
        return;
    }

    // Expected .single() results from Chrono 0.4.45, which compares whole seconds.
    let zone = std::env::var("TZ").unwrap();
    let cases: &[(&str, bool)] = match zone.as_str() {
        "Australia/Lord_Howe" => &[
            ("2024-10-06T01:59:59", true),
            ("2024-10-06T02:00:00", true),
            ("2024-10-06T02:00:01", false),
            ("2040-10-07T01:59:59", true),
            ("2040-10-07T02:00:00", false),
            ("2040-10-07T02:00:00.999999999", false),
            ("2040-10-07T02:00:01", false),
        ],
        "Pacific/Chatham" | "America/Santiago" | "America/Nuuk" | "Antarctica/Troll" => &[],
        "STD0DST,M3.2.0/2,J365/24" => &[
            ("2024-03-10T01:59:59", true),
            ("2024-03-10T02:00:00", true),
            ("2024-03-10T02:00:00.999999999", true),
            ("2024-03-10T02:00:01", false),
            ("2024-12-31T22:59:59", true),
            ("2024-12-31T23:00:00", false),
            ("2024-12-31T23:59:59", false),
            ("2025-01-01T00:00:00", true),
            ("2025-01-01T00:00:00.999", true),
        ],
        "STD0DST,M3.2.0/2,M3.4.0/2" => &[
            ("2024-03-10T01:59:59", true),
            ("2024-03-10T02:00:00", true),
            ("2024-03-10T02:00:01", true),
            ("2024-03-10T02:30:00", true),
            ("2024-03-10T03:00:00", true),
            ("2024-03-24T01:00:00", false),
            ("2024-03-24T02:00:00", false),
            ("2024-03-24T02:00:01", true),
        ],
        "LHST-10:30LHDT-11,M10.1.0,M4.1.0" => &[
            ("2024-10-06T01:59:59", true),
            ("2024-10-06T02:00:00", false),
            ("2024-10-06T02:00:01", false),
        ],
        "EST5EDT,M3.2.0,M11.1.0" => &[
            ("2024-03-10T01:59:59", true),
            ("2024-03-10T02:00:00", true),
            ("2024-03-10T02:00:00.999999999", true),
            ("2024-03-10T02:00:01", false),
        ],
        "IST-1GMT0,M10.5.0,M3.5.0/1" => &[
            ("2024-03-31T00:59:59", true),
            ("2024-03-31T01:00:00", true),
            ("2024-03-31T01:00:01", false),
        ],
        "Europe/Lisbon" => &[
            ("1992-09-27T01:59:59", true),
            ("1992-09-27T02:00:00", false),
            ("1992-09-27T02:00:00.999999999", false),
            ("1992-09-27T02:00:01", true),
            ("1996-03-31T01:59:59", true),
            ("1996-03-31T02:00:00", false),
            ("1996-03-31T02:00:01", true),
        ],
        "right/Europe/Berlin" => &[
            ("2024-03-31T02:00:26", true),
            ("2024-03-31T02:00:27", true),
            ("2024-03-31T02:00:27.999", true),
            ("2024-03-31T02:00:28", false),
            ("2024-03-31T03:00:26", false),
            ("2024-03-31T03:00:27", true),
            ("2024-03-31T03:00:28", true),
            ("2024-10-27T02:00:26", true),
            ("2024-10-27T02:00:27", false),
            ("2024-10-27T02:00:28", false),
            ("2024-10-27T03:00:26", false),
            ("2024-10-27T03:00:27", false),
            ("2024-10-27T03:00:27.999", false),
            ("2024-10-27T03:00:28", true),
        ],
        "Europe/Berlin" => &[
            ("2024-03-31T01:59:59", true),
            ("2024-03-31T02:00:00", true),
            ("2024-03-31T02:00:01", false),
            ("2024-03-31T02:59:59", false),
            ("2024-03-31T03:00:00", true),
            ("2024-03-31T03:00:01", true),
            ("2024-10-27T01:59:59", true),
            ("2024-10-27T02:00:00", false),
            ("2024-10-27T02:00:01", false),
            ("2024-10-27T02:59:59", false),
            ("2024-10-27T03:00:00", false),
            ("2024-10-27T03:00:01", true),
        ],
        _ => panic!("unexpected test zone {zone}"),
    };

    // Some TZif distributions retain a final explicit transition at i32::MAX.
    // Only assert that boundary when the host's file contains it.
    let last_transition = match zone.as_str() {
        "Australia/Lord_Howe" => Some("2038-01-19T14:14:07"),
        "Pacific/Chatham" => Some("2038-01-19T16:59:07"),
        "America/Santiago" => Some("2038-01-19T00:14:07"),
        "America/Nuuk" => Some("2038-01-19T01:14:07"),
        "Antarctica/Troll" => Some("2038-01-19T03:14:07"),
        _ => None,
    };
    let mut cases = cases.to_vec();
    if let Some(timestamp) = last_transition {
        let tzif = fs::read(Path::new("/usr/share/zoneinfo").join(&zone)).unwrap();
        let sentinel = i64::from(i32::MAX).to_be_bytes();
        if tzif.windows(sentinel.len()).any(|bytes| bytes == sentinel) {
            cases.push((timestamp, false));
        }
    }
    if !cases.is_empty() {
        assert_history_timestamps(&cases);
    }
}

#[test]
fn history_applies_tzif_footer_extensions_and_short_time_fields() {
    const CHILD: &str = "CLAMUI_TZ_TRANSITION_GRAMMAR_TEST";
    const TEST: &str = "history_applies_tzif_footer_extensions_and_short_time_fields";
    // Each timestamp falls into the DST gap of its rule.
    const FOOTER_RULES: [(&str, &str); 4] = [
        ("-1", "2024-03-09T23:30:00"),
        ("25", "2024-03-11T01:30:00"),
        ("+2", "2024-03-10T02:30:00"),
        ("2:3:4", "2024-03-10T02:30:00"),
    ];
    // Direct TZ values with signed or extended hours fall back to the system
    // zone, so only rules that stay valid are checked here. The fallback is
    // covered by the parser tests in common.rs.
    const DIRECT_RULES: [&str; 2] = ["2:3:4", "2:03:4"];
    const DIRECT_TIMESTAMP: &str = "2024-03-10T02:30:00";

    if std::env::var_os(CHILD).is_none() {
        let temp = TempDir::new().unwrap();
        // Both TZif blocks contain STD and DST types and no explicit transitions.
        let mut block = b"TZif3".to_vec();
        block.extend_from_slice(&[0; 15]);
        for count in [0_u32, 0, 0, 0, 2, 8] {
            block.extend_from_slice(&count.to_be_bytes());
        }
        block.extend_from_slice(&0_i32.to_be_bytes());
        block.extend_from_slice(&[0, 0]); // STD flag and abbreviation index
        block.extend_from_slice(&3600_i32.to_be_bytes());
        block.extend_from_slice(&[1, 4]); // DST flag and abbreviation index
        block.extend_from_slice(b"STD\0DST\0");
        let mut tzif = block.repeat(2);
        let footer_start = tzif.len();

        for (time, _) in FOOTER_RULES {
            tzif.truncate(footer_start);
            tzif.extend_from_slice(format!("\nSTD0DST,M3.2.0/{time},M11.1.0/2\n").as_bytes());
            let path = temp.path().join(time);
            fs::write(&path, &tzif).unwrap();
            run_history_test_in_zone(TEST, CHILD, path.to_str().unwrap());
        }
        for time in DIRECT_RULES {
            run_history_test_in_zone(TEST, CHILD, &format!("STD0DST,M3.2.0/{time},M11.1.0/2"));
        }
        return;
    }

    let setting = std::env::var("TZ").unwrap();
    let timestamp = if Path::new(&setting).is_absolute() {
        FOOTER_RULES
            .iter()
            .find(|(time, _)| Path::new(&setting).ends_with(time))
            .expect("test rule")
            .1
    } else {
        DIRECT_TIMESTAMP
    };
    assert_history_timestamps(&[(timestamp, false)]);
}

fn assert_history_timestamps(cases: &[(&str, bool)]) {
    let (_temp, context) = context();
    let logs_dir = context.paths.data_dir.join("logs");
    fs::create_dir_all(&logs_dir).expect("legacy log directory");

    for (index, (timestamp, _)) in cases.iter().enumerate() {
        let id = format!("legacy-{index}");
        atomically_replace_json(
            &logs_dir.join(format!("{id}.json")),
            &history_entry(&id, timestamp, "scan", "/private/target"),
        );
    }

    let output = Command::new(env!("CARGO_BIN_EXE_clamui-cli"))
        .args(["history", "--json", "--limit", &cases.len().to_string()])
        .env("HOME", &context.paths.home)
        .env(
            "XDG_CONFIG_HOME",
            context.paths.config_dir.parent().unwrap(),
        )
        .env("XDG_DATA_HOME", context.paths.data_dir.parent().unwrap())
        .output()
        .expect("run history CLI");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let entries: Value = serde_json::from_slice(&output.stdout).expect("JSON history");
    for (index, &(timestamp, accepted)) in cases.iter().enumerate() {
        let id = format!("legacy-{index}");
        let stored: Value =
            serde_json::from_slice(&fs::read(logs_dir.join(format!("{id}.json"))).unwrap())
                .unwrap();
        assert_eq!(stored["timestamp"], timestamp);
        assert!(!stored.to_string().contains("/private/target"));
        let entry = entries
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .expect("migrated entry");
        assert_eq!(entry["timestamp"] == timestamp, accepted, "{timestamp}");

        let saved = logs::save(
            &context,
            json!({"type": "scan", "status": "success", "timestamp": timestamp}),
        )
        .expect("save scan history");
        assert_eq!(saved["timestamp"] == timestamp, accepted, "{timestamp}");
    }
}

#[test]
fn statistics_uses_tzif_leap_correction_for_utc_scan_days() {
    const CHILD: &str = "CLAMUI_TZIF_LEAP_STATISTICS_TEST";
    const ZONE: &str = "right/America/Santiago";
    if std::env::var_os(CHILD).is_none() {
        if Path::new("/usr/share/zoneinfo").join(ZONE).is_file() {
            run_history_test_in_zone(
                "statistics_uses_tzif_leap_correction_for_utc_scan_days",
                CHILD,
                ZONE,
            );
        }
        return;
    }

    let (_temp, context) = context();
    let saved = logs::save(
        &context,
        json!({"type": "scan", "status": "clean", "timestamp": "2024-04-07T03:00:00Z"}),
    )
    .expect("save scan");
    assert_eq!(saved["timestamp"], "2024-04-07T03:00:00Z");
    let stats = logs::dispatch(&context, "statistics", json!({"timeframe": "all"}))
        .expect("calculate scan statistics");
    assert_eq!(
        stats["trends"][0],
        json!({"date": "2024-04-06", "scans": 1, "threats": 0})
    );
}

#[test]
fn list_returns_scan_counts_for_dashboard_history() {
    let (_temp, context) = context();
    logs::save(
        &context,
        json!({
            "type": "scan", "status": "infected",
            "summary": "Scan complete", "details": "Threats found: 2",
            "scanned_files": 42, "infected_count": 2,
        }),
    )
    .expect("save scan with counts");

    let entries = logs::dispatch(&context, "list", json!({"log_type": "scan", "limit": 1}))
        .expect("list scans");
    let latest = entries
        .as_array()
        .expect("entry array")
        .first()
        .expect("latest scan");
    assert_eq!(latest["scanned_files"], 42);
    assert_eq!(latest["infected_count"], 2);

    let fetched = logs::dispatch(&context, "get", json!({"id": latest["id"]})).expect("get scan");
    assert_eq!(fetched["scanned_files"], 42);
    assert_eq!(fetched["infected_count"], 2);
}

#[test]
fn list_recovers_from_missing_or_corrupt_index_and_skips_corrupt_entries() {
    let (_temp, context) = context();
    let saved = logs::save(
        &context,
        json!({"type":"update", "status":"success", "summary":"Updated", "details":"ok"}),
    )
    .expect("save");
    let logs_dir = context.paths.data_dir.join("logs");
    fs::write(logs_dir.join("log_index.json"), b"not JSON").expect("corrupt index");
    fs::write(logs_dir.join("broken.json"), b"{").expect("corrupt entry");

    let recovered =
        logs::dispatch(&context, "list", json!({"limit": 100})).expect("corrupt-index list");
    assert_eq!(
        recovered
            .as_array()
            .expect("entry array")
            .iter()
            .map(|entry| &entry["id"])
            .collect::<Vec<_>>(),
        vec![&saved["id"]]
    );

    let count = logs::dispatch(&context, "count", json!({})).expect("warm count");
    assert_eq!(count["total_entries"], 1);

    fs::remove_file(logs_dir.join("log_index.json")).expect("remove rebuilt index");
    let rebuilt =
        logs::dispatch(&context, "list", json!({"limit": 100})).expect("missing-index list");
    assert_eq!(
        rebuilt
            .as_array()
            .expect("entry array")
            .iter()
            .map(|entry| &entry["id"])
            .collect::<Vec<_>>(),
        vec![&saved["id"]]
    );
}

#[test]
fn list_returns_actual_entries_for_the_maximum_u64_limit_after_warming_index() {
    let (_temp, context) = context();
    let saved = logs::save(
        &context,
        history_entry(
            "max-limit-entry",
            "2024-01-01T00:00:00+00:00",
            "scan",
            "Maximum limit",
        ),
    )
    .expect("save entry");
    logs::dispatch(&context, "list", json!({"limit": 10})).expect("warm list");

    let entries =
        logs::dispatch(&context, "list", json!({"limit": u64::MAX})).expect("maximum-limit list");
    assert_eq!(
        entries
            .as_array()
            .expect("entry array")
            .iter()
            .map(|entry| &entry["id"])
            .collect::<Vec<_>>(),
        vec![&saved["id"]]
    );
}

#[test]
fn list_preserves_tied_timestamp_order_between_cold_and_warm_indexes() {
    let (_temp, context) = context();
    for id in ["z-created-first", "a-created-second", "m-created-third"] {
        logs::save(
            &context,
            history_entry(id, "2024-01-01T00:00:00+00:00", "scan", "Tied timestamp"),
        )
        .expect("save tied entry");
    }

    let logs_dir = context.paths.data_dir.join("logs");
    fs::remove_file(logs_dir.join("log_index.json")).expect("remove warm index");
    let cold = logs::dispatch(&context, "list", json!({"limit": 10})).expect("cold list");
    let cold_ids = cold
        .as_array()
        .expect("cold entries")
        .iter()
        .map(|entry| entry["id"].as_str().expect("id").to_owned())
        .collect::<Vec<_>>();

    let warm = logs::dispatch(&context, "list", json!({"limit": 10})).expect("warm list");
    let warm_ids = warm
        .as_array()
        .expect("warm entries")
        .iter()
        .map(|entry| entry["id"].as_str().expect("id").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(warm_ids, cold_ids);
}

#[test]
fn list_rebuilds_corrupted_cached_metadata_from_raw_scan_entries() {
    let (_temp, context) = context();
    let scan = logs::save(
        &context,
        history_entry(
            "raw-newest-scan",
            "2024-02-01T00:00:00+00:00",
            "scan",
            "Raw newest scan",
        ),
    )
    .expect("save scan");
    logs::save(
        &context,
        history_entry(
            "raw-older-update",
            "2024-01-01T00:00:00+00:00",
            "update",
            "Raw older update",
        ),
    )
    .expect("save update");
    logs::dispatch(&context, "list", json!({"limit": 10})).expect("warm list");

    let index_path = context.paths.data_dir.join("logs/log_index.json");
    let mut cache: Value =
        serde_json::from_slice(&fs::read(&index_path).expect("index")).expect("index JSON");
    let cached_scan = cache["entries"]
        .as_array_mut()
        .expect("cached entries")
        .iter_mut()
        .find(|entry| entry["id"] == scan["id"])
        .expect("cached scan");
    cached_scan["timestamp"] = json!("2099-01-01T00:00:00+00:00");
    cached_scan["log_type"] = json!("update");
    fs::write(
        &index_path,
        serde_json::to_vec_pretty(&cache).expect("corrupted cache JSON"),
    )
    .expect("write corrupted cache");

    let filtered = logs::dispatch(&context, "list", json!({"limit": 1, "log_type": "scan"}))
        .expect("filtered list");
    assert_eq!(filtered[0]["id"], scan["id"]);

    let newest = logs::dispatch(&context, "list", json!({"limit": 1})).expect("newest list");
    assert_eq!(newest[0]["id"], scan["id"]);
}

#[test]
fn list_refreshes_an_unselected_record_replaced_with_newer_metadata() {
    let (_temp, context) = context();
    let changed = logs::save(
        &context,
        history_entry(
            "changed-entry",
            "2024-01-01T00:00:00+00:00",
            "scan",
            "Original scan",
        ),
    )
    .expect("save old entry");
    let retained_scan = logs::save(
        &context,
        history_entry(
            "retained-scan",
            "2024-02-01T00:00:00+00:00",
            "scan",
            "Retained scan",
        ),
    )
    .expect("save retained scan");
    let selected_update = logs::save(
        &context,
        history_entry(
            "selected-update",
            "2024-03-01T00:00:00+00:00",
            "update",
            "Initially newest update",
        ),
    )
    .expect("save selected update");

    let initial = logs::dispatch(&context, "list", json!({"limit": 1})).expect("initial list");
    assert_eq!(initial[0]["id"], selected_update["id"]);

    let logs_dir = context.paths.data_dir.join("logs");
    atomically_replace_json(
        &logs_dir.join(format!(
            "{}.json",
            changed["id"].as_str().expect("changed id")
        )),
        &history_entry(
            changed["id"].as_str().expect("changed id"),
            "2024-04-01T00:00:00+00:00",
            "update",
            "Externally replaced record with deliberately longer metadata",
        ),
    );

    let newest =
        logs::dispatch(&context, "list", json!({"limit": 1})).expect("refreshed newest list");
    assert_eq!(newest[0]["id"], changed["id"]);

    let filtered = logs::dispatch(&context, "list", json!({"limit": 1, "log_type": "scan"}))
        .expect("filtered list");
    assert_eq!(filtered[0]["id"], retained_scan["id"]);
}

#[test]
fn list_refreshes_an_unselected_same_length_replacement_with_restored_mtime() {
    let (_temp, context) = context();
    let changed = logs::save(
        &context,
        history_entry(
            "time-preserved",
            "2024-01-01T00:00:00+00:00",
            "scan",
            "Older record",
        ),
    )
    .expect("save old entry");
    let retained_scan = logs::save(
        &context,
        history_entry(
            "current-scan",
            "2024-02-01T00:00:00+00:00",
            "scan",
            "Current scan",
        ),
    )
    .expect("save current scan");
    let initial = logs::dispatch(&context, "list", json!({"limit": 1, "log_type": "scan"}))
        .expect("initial filtered list");
    assert_eq!(initial[0]["id"], retained_scan["id"]);

    let path = context.paths.data_dir.join("logs").join(format!(
        "{}.json",
        changed["id"].as_str().expect("changed id")
    ));
    let mut replacement: Value =
        serde_json::from_slice(&fs::read(&path).expect("old entry")).expect("old entry JSON");
    replacement["timestamp"] = json!("2024-03-01T00:00:00+00:00");
    replacement["summary"] = json!("Newer record");
    atomically_replace_json_preserving_mtime(&path, &replacement);

    let newest = logs::dispatch(&context, "list", json!({"limit": 1, "log_type": "scan"}))
        .expect("refreshed filtered list");
    assert_eq!(newest[0]["id"], changed["id"]);
}

#[test]
fn list_detects_external_additions_and_deletions_with_legacy_filenames() {
    let (_temp, context) = context();
    let retained = logs::save(
        &context,
        history_entry(
            "retained-entry",
            "2024-01-01T00:00:00+00:00",
            "update",
            "Stored entry",
        ),
    )
    .expect("save retained entry");
    logs::dispatch(&context, "list", json!({"limit": 10})).expect("warm list");

    let logs_dir = context.paths.data_dir.join("logs");
    fs::write(
        logs_dir.join("external-record.json"),
        serde_json::to_vec_pretty(&history_entry(
            "external-entry",
            "2024-02-01T00:00:00+00:00",
            "scan",
            "Externally added entry",
        ))
        .expect("external entry JSON"),
    )
    .expect("write external entry");

    let after_addition =
        logs::dispatch(&context, "list", json!({"limit": 10})).expect("addition list");
    assert_eq!(
        after_addition
            .as_array()
            .expect("entry array")
            .iter()
            .map(|entry| entry["id"].as_str().expect("id"))
            .collect::<Vec<_>>(),
        vec![
            "external-entry",
            retained["id"].as_str().expect("retained id")
        ]
    );

    fs::remove_file(logs_dir.join(format!(
        "{}.json",
        retained["id"].as_str().expect("retained id")
    )))
    .expect("remove retained entry");
    let after_deletion =
        logs::dispatch(&context, "list", json!({"limit": 10})).expect("deletion list");
    assert_eq!(
        after_deletion
            .as_array()
            .expect("entry array")
            .iter()
            .map(|entry| entry["id"].as_str().expect("id"))
            .collect::<Vec<_>>(),
        vec!["external-entry"]
    );
}

#[test]
fn list_rebuilds_a_version_one_index_before_serving_private_legacy_entries() {
    let (_temp, context) = context();
    let logs_dir = context.paths.data_dir.join("logs");
    fs::create_dir_all(&logs_dir).expect("legacy log directory");
    let mut legacy = history_entry(
        "legacy-entry",
        "2024-01-01T00:00:00+00:00",
        "scan",
        "Scanned /private/index-target",
    );
    legacy["details"] = json!("token=index-secret /private/index-target");
    legacy["path"] = json!("/private/index-target");
    fs::write(
        logs_dir.join("unrelated-legacy-filename.json"),
        serde_json::to_vec_pretty(&legacy).expect("legacy JSON"),
    )
    .expect("legacy write");
    fs::write(
        logs_dir.join("log_index.json"),
        serde_json::to_vec_pretty(&json!({
            "version": 1,
            "entries": [{
                "id": "legacy-entry",
                "timestamp": "2024-01-01T00:00:00+00:00",
                "type": "scan",
            }],
        }))
        .expect("version-one index"),
    )
    .expect("write version-one index");

    let entries = logs::dispatch(&context, "list", json!({"limit": 1, "log_type": "scan"}))
        .expect("legacy-index list");
    assert_eq!(entries[0]["id"], "legacy-entry");
    assert!(!entries.to_string().contains("/private/index-target"));
    assert!(!entries.to_string().contains("index-secret"));
    assert!(
        !fs::read_to_string(logs_dir.join("unrelated-legacy-filename.json"))
            .expect("migrated data")
            .contains("/private/index-target")
    );
}
#[test]
fn exports_preserve_legacy_wrappers_without_private_paths() {
    let (_temp, context) = context();
    let saved = logs::save(&context, json!({
        "type":"scan", "status":"clean", "path":"/home/alice/private",
        "summary":"Clean scan", "details":"Scanned: 12 files, 3 directories", "duration":4.25, "scheduled":true,
    })).expect("save");

    let csv = logs::dispatch(
        &context,
        "export",
        json!({"format":"csv", "ids":[saved["id"]]}),
    )
    .expect("CSV export");
    let csv = csv.as_str().expect("CSV text");
    assert!(csv.starts_with("id,timestamp,type,status,path,summary,duration,scheduled\n"));
    assert!(csv.contains(",,Clean scan,4.25,true"));
    assert!(!csv.contains("/home/alice/private"));

    let json_export =
        logs::dispatch(&context, "export", json!({"format":"json"})).expect("JSON export");
    let export: Value =
        serde_json::from_str(json_export.as_str().expect("JSON text")).expect("export JSON");
    assert_eq!(export["count"], 1);
    assert_eq!(export["entries"][0]["path"], Value::Null);
    assert!(export.get("export_timestamp").is_some());

    let text = logs::dispatch(&context, "export", json!({"format":"text"})).expect("text export");
    assert!(text.as_str().expect("text").contains("Scanned: 12 files"));
}

#[test]
fn statistics_preserves_historical_localized_counts() {
    let (_temp, context) = context();
    let logs_dir = context.paths.data_dir.join("logs");
    fs::create_dir_all(&logs_dir).expect("logs directory");
    let timestamp = jiff::Timestamp::now().to_string();
    for (index, details) in [
        "Scanned: 1 file, 0 directories",
        "Gescannt: 2 Dateien, 0 Verzeichnisse",
        "Analizado: 3 archivos, 0 directorios",
        "Analyse\u{a0}: 4 fichiers, 0 dossiers",
        "Megvizsgálva: 5 fájl, 0 könyvtár",
        "Analizzati: 6 file, 0 directory",
        "Verificados: 7 arquivos, 0 diretórios",
        "已扫描 8 个文件，0 个目录",
        "Gescannte Dateien: 9",
        "Archivos escaneados: 10",
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(
            logs_dir.join(format!("legacy-{index}.json")),
            serde_json::to_vec(&json!({
                "id": format!("legacy-{index}"),
                "timestamp": timestamp,
                "type": "scan",
                "status": "clean",
                "summary": "Scan complete",
                "details": details,
                "path": null,
                "duration": 0.0,
                "scheduled": false,
            }))
            .expect("legacy scan"),
        )
        .expect("write legacy scan");
    }
    for (index, details) in [
        "Threats found: 1",
        "Bedrohungen gefunden: 2",
        "Amenazas detectadas: 3",
        "Menaces détectées\u{a0}: 4",
        "Talált fenyegetések: 5",
        "Minacce trovate: 6",
        "Ameaças encontradas: 7",
        "发现威胁：8 个",
        "Gefundene Bedrohungen: 9",
        "Ameaças encontradas: 10",
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(
            logs_dir.join(format!("legacy-threat-{index}.json")),
            serde_json::to_vec(&json!({
                "id": format!("legacy-threat-{index}"),
                "timestamp": timestamp,
                "type": "scan",
                "status": "infected",
                "summary": "Scan complete",
                "details": details,
                "path": null,
                "duration": 0.0,
                "scheduled": false,
            }))
            .expect("legacy threat scan"),
        )
        .expect("write legacy threat scan");
    }
    let saved = logs::save(
        &context,
        json!({
            "type": "scan",
            "status": "infected",
            "summary": "Scan complete",
            "details": "Threats found: 999",
            "scanned_files": 9,
            "infected_count": 3,
        }),
    )
    .expect("save structured scan");
    assert_eq!(saved["scanned_files"], 9);
    assert_eq!(saved["infected_count"], 3);

    let stats =
        logs::dispatch(&context, "statistics", json!({"timeframe":"all"})).expect("statistics");
    assert_eq!(stats["files_scanned"], 64);
    assert_eq!(stats["threats_detected"], 58);
}

#[test]
fn statistics_respects_timeframe_boundaries_and_reports_real_trends() {
    const CHILD: &str = "CLAMUI_STATISTICS_TIMEFRAME_TEST";
    if std::env::var_os(CHILD).is_none() {
        run_history_test_in_zone(
            "statistics_respects_timeframe_boundaries_and_reports_real_trends",
            CHILD,
            "UTC",
        );
        return;
    }

    let (_temp, context) = context();
    let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let manual_time = &now - jiff::SignedDuration::from_hours(11);
    let scheduled_time = &now - jiff::SignedDuration::from_hours(5);
    let old_time = &now - jiff::SignedDuration::from_hours(8 * 24);
    let future_time = &now + jiff::SignedDuration::from_hours(2 * 24);
    for (timestamp, status, scheduled, threats) in [
        (manual_time.timestamp().to_string(), "clean", false, 0),
        (scheduled_time.timestamp().to_string(), "infected", true, 2),
        (old_time.timestamp().to_string(), "error", false, 0),
        (future_time.timestamp().to_string(), "clean", false, 0),
    ] {
        logs::save(&context, json!({
            "type":"scan", "timestamp":timestamp, "status":status, "scheduled":scheduled,
            "summary":"Scan", "details":format!("Scanned: 10 files, 1 directories\nThreats found: {threats}"), "duration":10.0,
        })).expect("save scan");
    }

    let stats =
        logs::dispatch(&context, "statistics", json!({"timeframe":"day"})).expect("statistics");
    assert_eq!(stats["total_scans"], 2);
    assert_eq!(stats["files_scanned"], 20);
    assert_eq!(stats["threats_detected"], 2);
    assert_eq!(stats["infected_scans"], 1);
    assert_eq!(stats["scheduled_scans"], 1);
    assert_eq!(stats["manual_scans"], 1);
    let trends = stats["trends"].as_array().expect("trends");
    let today = now.date();
    let dates = [
        today.yesterday().expect("previous date").to_string(),
        today.to_string(),
    ];
    assert_eq!(
        trends
            .iter()
            .map(|trend| trend["date"].as_str().expect("date"))
            .collect::<Vec<_>>(),
        dates.iter().map(String::as_str).collect::<Vec<_>>()
    );
    for date in dates {
        let bucket = trends
            .iter()
            .find(|trend| trend["date"].as_str() == Some(date.as_str()))
            .expect("calendar trend bucket");
        let bucket_date = bucket["date"]
            .as_str()
            .expect("date")
            .parse::<jiff::civil::Date>()
            .expect("calendar date");
        let expected_scans = (manual_time.date() == bucket_date) as u64
            + (scheduled_time.date() == bucket_date) as u64;
        let expected_threats = if scheduled_time.date() == bucket_date {
            2
        } else {
            0
        };
        assert_eq!(bucket["scans"], expected_scans);
        assert_eq!(bucket["threats"], expected_threats);
        assert!(bucket_date <= today);
    }
    assert_eq!(stats["protection_status"]["level"], "protected");
    assert_eq!(stats["last_scan"]["type"], "scan");
}
#[test]
fn debug_rotation_honors_persisted_size_and_retention() {
    let (_temp, context) = context();
    context
        .update_settings(json!({
            "debug_log_level": "DEBUG",
            "debug_log_max_size_mb": 2,
            "debug_log_max_files": 1,
        }))
        .expect("debug settings");
    logs::write_debug(&context, "DEBUG", "test", "initial migration").expect("initial debug write");

    let debug_dir = context.paths.data_dir.join("debug");
    let current = debug_dir.join("clamui.log");
    fill_debug_log(&current, "first retained generation\n", 2 * 1024 * 1024);

    logs::write_debug(&context, "DEBUG", "test", "second generation")
        .expect("rotating debug write");

    let backup = debug_dir.join("clamui.log.1");
    assert_eq!(backup_names(&debug_dir), vec!["clamui.log.1"]);
    assert!(fs::read_to_string(&backup)
        .expect("retained debug backup")
        .starts_with("first retained generation\n"));
    assert!(fs::read_to_string(&current)
        .expect("current debug log")
        .contains("second generation"));
    assert_eq!(
        fs::metadata(&current)
            .expect("current debug permissions")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&backup)
            .expect("backup debug permissions")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn debug_rotation_applies_changed_settings_and_discards_excess_backups() {
    let (_temp, context) = context();
    context
        .update_settings(json!({
            "debug_log_level": "DEBUG",
            "debug_log_max_size_mb": 5,
            "debug_log_max_files": 3,
        }))
        .expect("initial debug settings");
    logs::write_debug(&context, "DEBUG", "test", "initial migration").expect("initial debug write");

    let debug_dir = context.paths.data_dir.join("debug");
    let current = debug_dir.join("clamui.log");
    fill_debug_log(&current, "before settings change\n", 2 * 1024 * 1024);
    fs::write(debug_dir.join("clamui.log.1"), "stale first backup\n").expect("first stale backup");
    fs::write(debug_dir.join("clamui.log.2"), "stale second backup\n")
        .expect("second stale backup");

    context
        .update_settings(json!({
            "debug_log_max_size_mb": 2,
            "debug_log_max_files": 1,
        }))
        .expect("changed debug settings");
    logs::write_debug(&context, "DEBUG", "test", "after settings change")
        .expect("rotating debug write");

    let backup = debug_dir.join("clamui.log.1");
    assert_eq!(backup_names(&debug_dir), vec!["clamui.log.1"]);
    assert!(fs::read_to_string(&backup)
        .expect("retained debug backup")
        .starts_with("before settings change\n"));
    assert!(fs::read_to_string(&current)
        .expect("current debug log")
        .contains("after settings change"));
}

#[test]
fn debug_rotation_uses_safe_defaults_for_unusable_values() {
    let (_temp, context) = context();
    context
        .update_settings(json!({
            "debug_log_level": "DEBUG",
            "debug_log_max_size_mb": u64::MAX,
            "debug_log_max_files": 0,
        }))
        .expect("invalid debug settings");
    logs::write_debug(&context, "DEBUG", "test", "initial migration").expect("initial debug write");

    let debug_dir = context.paths.data_dir.join("debug");
    let current = debug_dir.join("clamui.log");
    fill_debug_log(&current, "default-size generation\n", 5 * 1024 * 1024);
    fs::write(debug_dir.join("clamui.log.1"), "existing first backup\n")
        .expect("first existing backup");
    fs::write(debug_dir.join("clamui.log.2"), "existing second backup\n")
        .expect("second existing backup");

    logs::write_debug(&context, "DEBUG", "test", "after invalid settings")
        .expect("safe fallback debug write");

    assert_eq!(
        backup_names(&debug_dir),
        vec!["clamui.log.1", "clamui.log.2", "clamui.log.3"]
    );
    assert!(fs::read_to_string(debug_dir.join("clamui.log.1"))
        .expect("latest debug backup")
        .starts_with("default-size generation\n"));
    assert!(fs::read_to_string(debug_dir.join("clamui.log.3"))
        .expect("oldest debug backup")
        .starts_with("existing second backup\n"));
}

#[test]
fn debug_rotation_handles_enormous_retention_without_extra_work() {
    let (_temp, context) = context();
    context
        .update_settings(json!({
            "debug_log_level": "DEBUG",
            "debug_log_max_size_mb": u64::MAX,
            "debug_log_max_files": 0,
        }))
        .expect("invalid debug settings");
    logs::write_debug(&context, "DEBUG", "test", "initial migration").expect("initial debug write");

    let debug_dir = context.paths.data_dir.join("debug");
    let current = debug_dir.join("clamui.log");
    fill_debug_log(&current, "default-size generation\n", 5 * 1024 * 1024);
    fs::write(debug_dir.join("clamui.log.1"), "existing first backup\n")
        .expect("first existing backup");
    fs::write(debug_dir.join("clamui.log.2"), "existing second backup\n")
        .expect("second existing backup");

    logs::write_debug(&context, "DEBUG", "test", "after invalid settings")
        .expect("safe fallback debug write");
    assert_eq!(
        backup_names(&debug_dir),
        vec!["clamui.log.1", "clamui.log.2", "clamui.log.3"]
    );

    context
        .update_settings(json!({"debug_log_max_files": u64::MAX}))
        .expect("enormous debug retention");
    fill_debug_log(&current, "enormous-retention generation\n", 5 * 1024 * 1024);
    logs::write_debug(&context, "DEBUG", "test", "after enormous retention")
        .expect("bounded debug rotation");

    assert_eq!(
        backup_names(&debug_dir),
        vec![
            "clamui.log.1",
            "clamui.log.2",
            "clamui.log.3",
            "clamui.log.4"
        ]
    );
    assert!(fs::read_to_string(debug_dir.join("clamui.log.1"))
        .expect("latest enormous-retention backup")
        .starts_with("enormous-retention generation\n"));
    assert!(fs::read_to_string(debug_dir.join("clamui.log.4"))
        .expect("oldest enormous-retention backup")
        .starts_with("existing second backup\n"));
}

#[test]
fn debug_archive_contains_only_redacted_rotating_log_content() {
    let (_temp, context) = context();
    logs::write_debug(
        &context,
        "ERROR",
        "scanner",
        "failed /home/alice/document.txt api_key=top-secret",
    )
    .expect("debug write");
    let exported = logs::dispatch(&context, "debug_export", json!({})).expect("debug export");
    assert!(exported["filename"]
        .as_str()
        .expect("name")
        .starts_with("clamui-logs-"));
    let bytes = BASE64
        .decode(exported["content_base64"].as_str().expect("base64"))
        .expect("archive bytes");
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("ZIP archive");
    let mut content = String::new();
    archive
        .by_name("clamui.log")
        .expect("current debug log")
        .read_to_string(&mut content)
        .expect("debug content");
    assert!(content.contains("[REDACTED_PATH]"));
    assert!(content.contains("[REDACTED_SECRET]"));
    assert!(!content.contains("/home/alice/document.txt"));
    assert!(!content.contains("top-secret"));
}

#[test]
fn redaction_covers_paths_with_spaces_while_retaining_sanitized_threat_names() {
    let (_temp, context) = context();
    let saved = logs::save(
        &context,
        json!({
            "type": "scan",
            "status": "infected",
            "infected_count": 1,
            "threat_details": [{"threat_name": "Eicar-Test-Signature"}],
            "summary": "Scan completed",
            "details": "Result /home/alice/Private Folder/report.txt finished successfully",
        }),
    )
    .expect("save redacted scan");

    assert_eq!(
        saved["details"],
        "Result [REDACTED_PATH] finished successfully"
    );
    assert!(saved["details"]
        .as_str()
        .expect("details")
        .contains("finished successfully"));

    let generated = logs::save(&context, json!({
        "type": "scan", "status": "infected", "infected_count": 1,
        "threat_details": [{"threat_name": "Eicar-Test-Signature", "file_path": "/home/alice/Private Folder/eicar.txt"}],
    })).expect("save generated scan details");
    assert!(generated["details"]
        .as_str()
        .expect("generated details")
        .contains("Eicar-Test-Signature"));
    assert!(!generated
        .to_string()
        .contains("/home/alice/Private Folder/eicar.txt"));

    let preserved = logs::save(
        &context,
        json!({
            "type": "update",
            "status": "success",
            "summary": "Fetched update",
            "details": "Downloaded https://updates.example.test/file with checksum 0123456789abcdef0123456789abcdef; ordinary text remains.",
        }),
    )
    .expect("save URL and hash");
    let details = preserved["details"].as_str().expect("details");
    assert!(details.contains("[REDACTED_URL]"));
    assert!(details.contains("[REDACTED_HASH]"));
    assert!(details.contains("ordinary text remains."));
}

#[test]
fn ui_exports_use_legacy_ui_shapes_without_changing_cli_exports() {
    let (_temp, context) = context();
    let saved = logs::save(
        &context,
        json!({
            "type": "scan", "status": "clean", "summary": "Scan complete",
            "details": "Scanned: 3 files, 1 directories", "duration": 2.5,
        }),
    )
    .expect("save");

    let csv = logs::dispatch(&context, "export", json!({"schema": "ui", "format": "csv"}))
        .expect("UI CSV");
    assert!(csv
        .as_str()
        .expect("CSV")
        .starts_with("timestamp,type,status,path,summary,duration\n"));

    let selected = logs::dispatch(
        &context,
        "export",
        json!({"schema": "ui", "format": "json", "ids": [saved["id"]]}),
    )
    .expect("selected UI JSON");
    let selected: Value = serde_json::from_str(selected.as_str().expect("JSON")).expect("record");
    assert_eq!(selected["id"], saved["id"]);
    assert!(selected.get("entries").is_none());

    let all = logs::dispatch(
        &context,
        "export",
        json!({"schema": "ui", "format": "json"}),
    )
    .expect("all UI JSON");
    let all: Value = serde_json::from_str(all.as_str().expect("JSON")).expect("array");
    assert!(all.is_array());

    let text = logs::dispatch(
        &context,
        "export",
        json!({"schema": "ui", "format": "text", "ids": [saved["id"]]}),
    )
    .expect("UI text");
    assert!(!text.as_str().expect("text").is_empty());
}

#[test]
fn clear_removes_entries_and_reports_a_machine_readable_result() {
    let (_temp, context) = context();
    logs::save(
        &context,
        json!({"type":"update", "status":"success", "summary":"Updated", "details":"done"}),
    )
    .expect("save first log");
    logs::save(
        &context,
        json!({"type":"scan", "status":"clean", "summary":"Clean", "details":"Scanned: 1 files"}),
    )
    .expect("save second log");

    let result = logs::dispatch(&context, "clear", json!({})).expect("clear logs");
    assert_eq!(result["cleared"], 2);
    assert_eq!(result["success"], true);
    assert!(result["failures"]
        .as_array()
        .expect("failure list")
        .is_empty());
    assert_eq!(
        logs::dispatch(&context, "count", json!({})).expect("count")["total_entries"],
        0
    );
}

#[test]
fn regression_debug_export_accepts_only_regular_rotation_files() {
    let (temp, ctx) = context();
    let dir = ctx.paths.data_dir.join("debug");
    fs::create_dir_all(&dir).unwrap();
    let unrelated = temp.path().join("unrelated");
    fs::write(&unrelated, "unrelated fixture content").unwrap();
    fs::write(dir.join("clamui.log"), "current\n").unwrap();
    fs::write(dir.join("clamui.log.1"), "rotated\n").unwrap();
    fs::write(dir.join("clamui.log.notes"), "notes\n").unwrap();
    fs::write(dir.join("clamui.log.01"), "other\n").unwrap();
    std::os::unix::fs::symlink(&unrelated, dir.join("clamui.log.2")).unwrap();
    let result = logs::dispatch(&ctx, "debug_export", json!({})).unwrap();
    let bytes = BASE64
        .decode(result["content_base64"].as_str().unwrap())
        .unwrap();
    let archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
    let mut names = archive.file_names().map(Result::unwrap).collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(names, ["clamui.log", "clamui.log.1"]);
    assert!(dir
        .join("clamui.log.2")
        .symlink_metadata()
        .unwrap()
        .is_symlink());
}

#[test]
fn regression_debug_export_limits_total_input_size() {
    let (_temp, ctx) = context();
    let dir = ctx.paths.data_dir.join("debug");
    fs::create_dir_all(&dir).unwrap();
    for name in ["clamui.log", "clamui.log.1"] {
        fs::File::create(dir.join(name))
            .unwrap()
            .set_len(17 * 1024 * 1024)
            .unwrap();
    }
    let result = logs::dispatch(&ctx, "debug_export", json!({}));
    assert!(result.unwrap_err().contains("size limit"));
}
