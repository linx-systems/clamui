use crate::{
    common::{atomic_write, Paths},
    AppResult,
};
use fs2::FileExt;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

const SETTINGS_FILE: &str = "settings.json";
const SETTINGS_LOCK_FILE: &str = ".settings.lock";
const RETIRED_TRAY_KEY: &str = "minimize_to_tray";
const SECRET_SETTING_KEYS: &[&str] = &["virustotal_api_key", "portmaster_api_token"];
// These change only through config.save, which checks the path first.
const CONFIG_PATH_SETTING_KEYS: &[&str] = &[
    "clamd_conf_path",
    "freshclam_conf_path",
    "clamd_conf_target",
    "freshclam_conf_target",
];
const DEFAULT_UPDATE_INACTIVITY_TIMEOUT_MINUTES: u64 = 10;
const NETWORK_VIEW_KEY: &str = "network_view";
const DEFAULT_NETWORK_VIEW: &str = "table";
const SYSTEM_TITLEBAR_KEY: &str = "system_titlebar";
const UPDATE_INACTIVITY_TIMEOUT_KEY: &str = "update_inactivity_timeout_minutes";

pub(crate) fn update_inactivity_timeout_minutes(settings: &Value) -> u64 {
    settings
        .get(UPDATE_INACTIVITY_TIMEOUT_KEY)
        .and_then(Value::as_u64)
        .filter(|minutes| (1..=1440).contains(minutes))
        .unwrap_or(DEFAULT_UPDATE_INACTIVITY_TIMEOUT_MINUTES)
}

const VIRUSTOTAL_REQUESTS_PER_MINUTE_KEY: &str = "virustotal_requests_per_minute";
const VIRUSTOTAL_REQUESTS_PER_DAY_KEY: &str = "virustotal_requests_per_day";
const DEFAULT_VIRUSTOTAL_REQUESTS_PER_MINUTE: u64 = 4;
const DEFAULT_VIRUSTOTAL_REQUESTS_PER_DAY: u64 = 500;
const MAX_VIRUSTOTAL_REQUESTS_PER_MINUTE: u64 = 10_000;
const MAX_VIRUSTOTAL_REQUESTS_PER_DAY: u64 = 10_000_000;

/// The configured VirusTotal request budget as (per minute, per day). Zero
/// means no local limit; invalid values fall back to the free tier.
pub(crate) fn virustotal_rate_limits(settings: &Value) -> (u64, u64) {
    let limit = |key: &str, max: u64, default: u64| {
        settings
            .get(key)
            .and_then(Value::as_u64)
            .filter(|value| *value <= max)
            .unwrap_or(default)
    };
    (
        limit(
            VIRUSTOTAL_REQUESTS_PER_MINUTE_KEY,
            MAX_VIRUSTOTAL_REQUESTS_PER_MINUTE,
            DEFAULT_VIRUSTOTAL_REQUESTS_PER_MINUTE,
        ),
        limit(
            VIRUSTOTAL_REQUESTS_PER_DAY_KEY,
            MAX_VIRUSTOTAL_REQUESTS_PER_DAY,
            DEFAULT_VIRUSTOTAL_REQUESTS_PER_DAY,
        ),
    )
}

pub fn dispatch(ctx: &crate::common::Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "get" => Ok(frontend_settings(ctx.settings()?)),
        "update" => {
            let mut patch = args
                .as_object()
                .cloned()
                .ok_or_else(|| "settings update must be a JSON object".to_owned())?;
            for key in SECRET_SETTING_KEYS.iter().chain(CONFIG_PATH_SETTING_KEYS) {
                patch.remove(*key);
            }
            Ok(frontend_settings(
                ctx.update_settings(Value::Object(patch))?,
            ))
        }
        _ => Err(format!("unsupported settings action: {action}")),
    }
}

pub(crate) fn read(paths: &Paths) -> AppResult<Value> {
    with_settings_lock(paths, || {
        let (settings, normalized) = read_unlocked(paths)?;
        if normalized {
            write_unlocked(paths, &settings)?;
        }
        Ok(settings)
    })
}

pub(crate) fn update(paths: &Paths, patch: Value) -> AppResult<Value> {
    let patch = patch
        .as_object()
        .ok_or_else(|| "settings update must be a JSON object".to_owned())?;
    with_settings_lock(paths, || {
        let (mut settings, _) = read_unlocked(paths)?;
        let object = settings
            .as_object_mut()
            .ok_or_else(|| "settings storage is not an object".to_owned())?;
        for (key, value) in patch {
            object.insert(key.clone(), value.clone());
        }
        normalize_settings(&mut settings);
        write_unlocked(paths, &settings)?;
        Ok(settings)
    })
}

pub fn frontend_settings(mut settings: Value) -> Value {
    if let Some(object) = settings.as_object_mut() {
        for key in SECRET_SETTING_KEYS {
            object.remove(*key);
        }
    }
    settings
}

pub fn default_settings() -> Value {
    json!({
        "language": "auto",
        "notifications_enabled": true,
        "start_minimized": false,
        "start_at_login": false,
        "close_behavior": null,
        "system_titlebar": null,
        "network_view": DEFAULT_NETWORK_VIEW,
        "quarantine_directory": "",
        "scheduled_scans_enabled": false,
        "schedule_frequency": "weekly",
        "schedule_time": "02:00",
        "schedule_targets": [],
        "schedule_skip_on_battery": true,
        "schedule_auto_quarantine": false,
        "schedule_day_of_week": 0,
        "schedule_day_of_month": 1,
        "exclusion_patterns": default_exclusion_patterns(),
        "scan_backend": "auto",
        "daemon_socket_path": "",
        "clamd_conf_path": "",
        "freshclam_conf_path": "",
        "update_inactivity_timeout_minutes": DEFAULT_UPDATE_INACTIVITY_TIMEOUT_MINUTES,
        "clamd_size_limit_unit_migration_done": false,
        "privileged_helper_prompt_skipped_version": "",
        "virustotal_api_key": null,
        "allow_plaintext_api_key_fallback": false,
        "virustotal_remember_no_key_action": "none",
        "virustotal_requests_per_minute": DEFAULT_VIRUSTOTAL_REQUESTS_PER_MINUTE,
        "virustotal_requests_per_day": DEFAULT_VIRUSTOTAL_REQUESTS_PER_DAY,
        "debug_log_level": "WARNING",
        "debug_log_max_size_mb": 5,
        "debug_log_max_files": 3,
        "show_live_progress": true,
        "device_auto_scan_enabled": false,
        "device_auto_scan_types": ["removable", "external"],
        "device_auto_scan_notify": true,
        "device_auto_scan_max_size_gb": 32,
        "device_auto_scan_delay_seconds": 3,
        "device_auto_scan_auto_quarantine": false,
        "device_auto_scan_skip_on_battery": true,
        "yara_enabled": false,
        "yara_tier": "core"
    })
}

pub fn default_exclusion_patterns() -> Value {
    json!([
        {"pattern": "node_modules", "type": "directory", "enabled": true},
        {"pattern": ".git", "type": "directory", "enabled": true},
        {"pattern": ".venv", "type": "directory", "enabled": true},
        {"pattern": "build", "type": "directory", "enabled": true},
        {"pattern": "dist", "type": "directory", "enabled": true},
        {"pattern": "__pycache__", "type": "directory", "enabled": true}
    ])
}

pub fn normalize_exclusion_patterns(exclusions: Option<&Value>) -> Value {
    let Some(exclusions) = exclusions.and_then(Value::as_array) else {
        return default_exclusion_patterns();
    };
    let presets = default_exclusion_patterns()
        .as_array()
        .expect("preset exclusions are an array")
        .clone();
    let preset_names: HashSet<&str> = presets
        .iter()
        .filter_map(|value| value.get("pattern").and_then(Value::as_str))
        .collect();
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();

    for item in exclusions {
        let (pattern, kind, enabled) = match item {
            Value::String(pattern) if !pattern.is_empty() => {
                let kind = if Path::new(pattern).is_absolute() {
                    "file"
                } else {
                    "pattern"
                };
                (pattern.as_str(), kind, true)
            }
            Value::Object(object) => {
                let Some(pattern) = object
                    .get("pattern")
                    .and_then(Value::as_str)
                    .filter(|pattern| !pattern.is_empty())
                else {
                    continue;
                };
                let kind = object
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|kind| matches!(*kind, "directory" | "file" | "pattern"))
                    .unwrap_or_else(|| {
                        if Path::new(pattern).is_absolute() {
                            "file"
                        } else {
                            "pattern"
                        }
                    });
                let enabled = object
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                (pattern, kind, enabled)
            }
            _ => continue,
        };
        if !seen.insert(pattern.to_owned()) {
            continue;
        }
        if preset_names.contains(pattern) {
            normalized.push(json!({"pattern": pattern, "type": "directory", "enabled": enabled}));
        } else {
            normalized.push(json!({"pattern": pattern, "type": kind, "enabled": enabled}));
        }
    }

    for preset in presets {
        let pattern = preset
            .get("pattern")
            .and_then(Value::as_str)
            .expect("preset pattern");
        if !seen.contains(pattern) {
            normalized.push(preset);
        }
    }
    Value::Array(normalized)
}

fn read_unlocked(paths: &Paths) -> AppResult<(Value, bool)> {
    let settings_path = paths.config_dir.join(SETTINGS_FILE);
    let loaded = match fs::read(&settings_path) {
        Ok(contents) => match serde_json::from_slice::<Value>(&contents) {
            Ok(value) if value.is_object() => value,
            Ok(_) | Err(_) => {
                backup_corrupted_file(&settings_path)?;
                return Ok((default_settings(), false));
            }
        },
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok((default_settings(), false))
        }
        Err(error) => {
            return Err(format!(
                "failed to read {}: {error}",
                settings_path.display()
            ))
        }
    };
    let mut merged = default_settings();
    merged
        .as_object_mut()
        .expect("defaults are an object")
        .extend(loaded.as_object().expect("validated object").clone());
    let before = merged.get("exclusion_patterns").cloned();
    let timeout_before = merged.get(UPDATE_INACTIVITY_TIMEOUT_KEY).cloned();
    let network_view_before = merged.get(NETWORK_VIEW_KEY).cloned();
    let virustotal_limits_before = (
        merged.get(VIRUSTOTAL_REQUESTS_PER_MINUTE_KEY).cloned(),
        merged.get(VIRUSTOTAL_REQUESTS_PER_DAY_KEY).cloned(),
    );
    normalize_settings(&mut merged);
    let normalized = before.as_ref() != merged.get("exclusion_patterns")
        || timeout_before.as_ref() != merged.get(UPDATE_INACTIVITY_TIMEOUT_KEY)
        || network_view_before.as_ref() != merged.get(NETWORK_VIEW_KEY)
        || virustotal_limits_before
            != (
                merged.get(VIRUSTOTAL_REQUESTS_PER_MINUTE_KEY).cloned(),
                merged.get(VIRUSTOTAL_REQUESTS_PER_DAY_KEY).cloned(),
            );
    Ok((merged, normalized))
}

fn normalize_settings(settings: &mut Value) {
    let timeout = update_inactivity_timeout_minutes(settings);
    let (requests_per_minute, requests_per_day) = virustotal_rate_limits(settings);
    let Some(object) = settings.as_object_mut() else {
        return;
    };
    object.remove(RETIRED_TRAY_KEY);
    if !matches!(
        object.get(NETWORK_VIEW_KEY).and_then(Value::as_str),
        Some(DEFAULT_NETWORK_VIEW | "grouped")
    ) {
        object.insert(
            NETWORK_VIEW_KEY.to_owned(),
            Value::from(DEFAULT_NETWORK_VIEW),
        );
    }
    // `system_titlebar` is a tri-state: `null` follows the desktop default,
    // a boolean is the user's explicit choice. Anything else is reset.
    if object
        .get(SYSTEM_TITLEBAR_KEY)
        .is_some_and(|value| !value.is_null() && !value.is_boolean())
    {
        object.insert(SYSTEM_TITLEBAR_KEY.to_owned(), Value::Null);
    }
    let exclusions = normalize_exclusion_patterns(object.get("exclusion_patterns"));
    object.insert("exclusion_patterns".to_owned(), exclusions);
    object.insert(
        UPDATE_INACTIVITY_TIMEOUT_KEY.to_owned(),
        Value::from(timeout),
    );
    object.insert(
        VIRUSTOTAL_REQUESTS_PER_MINUTE_KEY.to_owned(),
        Value::from(requests_per_minute),
    );
    object.insert(
        VIRUSTOTAL_REQUESTS_PER_DAY_KEY.to_owned(),
        Value::from(requests_per_day),
    );
}

fn write_unlocked(paths: &Paths, settings: &Value) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(settings)
        .map_err(|error| format!("failed to encode settings: {error}"))?;
    atomic_write(&paths.config_dir.join(SETTINGS_FILE), &bytes, 0o600)
}

fn with_settings_lock<T>(paths: &Paths, operation: impl FnOnce() -> AppResult<T>) -> AppResult<T> {
    fs::create_dir_all(&paths.config_dir)
        .map_err(|error| format!("failed to create {}: {error}", paths.config_dir.display()))?;
    let lock_path = paths.config_dir.join(SETTINGS_LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|error| format!("failed to open settings lock: {error}"))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("failed to restrict settings lock: {error}"))?;
    file.lock_exclusive()
        .map_err(|error| format!("failed to lock settings: {error}"))?;
    let result = operation();
    let unlock_result =
        fs2::FileExt::unlock(&file).map_err(|error| format!("failed to unlock settings: {error}"));
    match (result, unlock_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), _) => Err(error),
        (_, Err(error)) => Err(error),
    }
}

fn backup_corrupted_file(path: &Path) -> AppResult<()> {
    let backup = Path::new(&format!("{}.corrupted", path.display())).to_path_buf();
    if backup.exists() {
        return Ok(());
    }
    fs::rename(path, &backup).map_err(|error| {
        format!(
            "failed to preserve corrupt settings {} as {}: {error}",
            path.display(),
            backup.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{Context, Paths};
    use std::{fs, sync::Arc, thread};
    use tempfile::TempDir;

    #[test]
    fn settings_update_cannot_change_secrets_or_config_paths() {
        let temp = TempDir::new().expect("temporary directory");
        let context = Context::with_paths(paths(&temp)).expect("context");
        let updated = dispatch(
            &context,
            "update",
            json!({
                "clamd_conf_path": "/home/user/.bashrc.conf",
                "freshclam_conf_path": "/home/user/.profile.conf",
                "clamd_conf_target": "/home/user/.bashrc.conf",
                "virustotal_api_key": "secret",
                "language": "de",
            }),
        )
        .expect("update");
        assert_eq!(updated["language"], "de");
        let stored = context.settings().expect("settings");
        assert_eq!(stored["clamd_conf_path"], "");
        assert_eq!(stored["freshclam_conf_path"], "");
        assert!(stored.get("clamd_conf_target").is_none());
        assert!(stored.get("virustotal_api_key").is_none_or(Value::is_null));
    }

    fn paths(temp: &TempDir) -> Paths {
        Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        }
    }

    #[test]
    fn normalizes_legacy_exclusions_without_losing_unknown_settings() {
        let temp = TempDir::new().expect("temporary directory");
        let context = Context::with_paths(paths(&temp)).expect("context");
        context.update_settings(json!({
            "exclusion_patterns": ["/tmp/cache", {"pattern":"node_modules", "enabled":false}, {"pattern":"node_modules"}, {"pattern":"ignored", "type":"invalid"}],
            "future_setting": {"retained": true}
        })).expect("settings saved");
        let settings = context.settings().expect("settings read");
        assert_eq!(settings["future_setting"]["retained"], true);
        assert_eq!(
            settings["exclusion_patterns"][0],
            json!({"pattern":"/tmp/cache", "type":"file", "enabled":true})
        );
        assert_eq!(
            settings["exclusion_patterns"][1],
            json!({"pattern":"node_modules", "type":"directory", "enabled":false})
        );
        assert_eq!(
            settings["exclusion_patterns"][2],
            json!({"pattern":"ignored", "type":"pattern", "enabled":true})
        );
    }

    #[test]
    fn update_inactivity_timeout_round_trips_and_preserves_unknown_settings() {
        let temp = TempDir::new().expect("temporary directory");
        let context = Context::with_paths(paths(&temp)).expect("context");
        for minutes in [1, 10, 1440] {
            context
                .update_settings(json!({
                    "update_inactivity_timeout_minutes": minutes,
                    "future_setting": {"retained": true}
                }))
                .expect("settings saved");
            let settings = context.settings().expect("settings read");
            assert_eq!(settings["update_inactivity_timeout_minutes"], minutes);
            assert_eq!(settings["future_setting"], json!({"retained": true}));
        }
    }

    #[test]
    fn system_titlebar_keeps_explicit_choice_and_resets_invalid_values() {
        let temp = TempDir::new().expect("temporary directory");
        let context = Context::with_paths(paths(&temp)).expect("context");
        for choice in [json!(true), json!(false), Value::Null] {
            context
                .update_settings(json!({ (SYSTEM_TITLEBAR_KEY): choice.clone() }))
                .expect("settings saved");
            assert_eq!(
                context.settings().expect("read")[SYSTEM_TITLEBAR_KEY],
                choice
            );
        }
        context
            .update_settings(json!({ (SYSTEM_TITLEBAR_KEY): "yes" }))
            .expect("settings saved");
        assert_eq!(
            context.settings().expect("read")[SYSTEM_TITLEBAR_KEY],
            Value::Null
        );
    }

    #[test]
    fn network_view_defaults_and_round_trips_valid_choices() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = paths(&temp);
        fs::create_dir_all(&paths.config_dir).expect("config directory");
        let settings_path = paths.config_dir.join(SETTINGS_FILE);
        fs::write(&settings_path, br#"{"future_setting":true}"#).expect("write legacy settings");
        assert_eq!(read(&paths).unwrap()[NETWORK_VIEW_KEY], "table");

        for view in [
            json!("grouped"),
            json!("table"),
            json!("unknown"),
            json!(42),
            Value::Null,
        ] {
            let expected = if view == "grouped" {
                "grouped"
            } else {
                "table"
            };
            assert_eq!(
                update(&paths, json!({(NETWORK_VIEW_KEY): view})).unwrap()[NETWORK_VIEW_KEY],
                expected
            );
            let settings = read(&paths).unwrap();
            assert_eq!(settings[NETWORK_VIEW_KEY], expected);
            assert_eq!(settings["future_setting"], true);
        }

        fs::write(&settings_path, br#"{"network_view":"invalid"}"#)
            .expect("write invalid settings");
        assert_eq!(read(&paths).unwrap()[NETWORK_VIEW_KEY], "table");
        let persisted: Value = serde_json::from_slice(&fs::read(settings_path).unwrap()).unwrap();
        assert_eq!(persisted[NETWORK_VIEW_KEY], "table");
    }

    #[test]
    fn retired_tray_setting_is_ignored_and_dropped_on_save() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = paths(&temp);
        fs::create_dir_all(&paths.config_dir).expect("config directory");
        let settings_path = paths.config_dir.join(SETTINGS_FILE);
        let legacy = json!({(RETIRED_TRAY_KEY): true, "future_setting": {"retained": true}});
        fs::write(&settings_path, serde_json::to_vec(&legacy).unwrap()).expect("write settings");

        let settings = read(&paths).expect("read legacy settings");
        assert!(settings.get(RETIRED_TRAY_KEY).is_none());
        let on_disk: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(on_disk, legacy);

        update(&paths, json!({"start_minimized": true})).expect("save settings");
        let saved: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
        assert!(saved.get(RETIRED_TRAY_KEY).is_none());
        assert_eq!(saved["future_setting"], legacy["future_setting"]);
        assert_eq!(saved["start_minimized"], true);
    }

    #[test]
    fn virustotal_rate_limits_default_to_the_free_tier_and_reject_invalid_values() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = paths(&temp);
        let settings = read(&paths).expect("read defaults");
        assert_eq!(settings["virustotal_requests_per_minute"], 4);
        assert_eq!(settings["virustotal_requests_per_day"], 500);
        assert_eq!(virustotal_rate_limits(&settings), (4, 500));

        let premium = update(
            &paths,
            json!({"virustotal_requests_per_minute": 0, "virustotal_requests_per_day": 30000}),
        )
        .expect("save limits");
        assert_eq!(virustotal_rate_limits(&premium), (0, 30000));

        for invalid in [
            json!(-1),
            json!(1.5),
            json!("10"),
            json!(null),
            json!(20_000_000),
        ] {
            let settings = update(
                &paths,
                json!({
                    "virustotal_requests_per_minute": invalid.clone(),
                    "virustotal_requests_per_day": invalid,
                }),
            )
            .expect("save invalid limits");
            assert_eq!(virustotal_rate_limits(&settings), (4, 500));
            assert_eq!(settings["virustotal_requests_per_minute"], 4);
            assert_eq!(settings["virustotal_requests_per_day"], 500);
        }
    }

    #[test]
    fn legacy_settings_without_update_inactivity_timeout_use_default() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = paths(&temp);
        fs::create_dir_all(&paths.config_dir).expect("config directory");
        fs::write(
            paths.config_dir.join(SETTINGS_FILE),
            br#"{"future_setting":{"retained":true}}"#,
        )
        .expect("write legacy settings");
        let settings = read(&paths).expect("read settings");
        assert_eq!(settings["update_inactivity_timeout_minutes"], 10);
        assert_eq!(settings["future_setting"], json!({"retained": true}));
    }

    #[test]
    fn invalid_update_inactivity_timeout_is_normalized_and_persisted() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = paths(&temp);
        fs::create_dir_all(&paths.config_dir).expect("config directory");
        let settings_path = paths.config_dir.join(SETTINGS_FILE);
        for invalid in [
            json!(null),
            json!(0),
            json!(-1),
            json!(1.5),
            json!(1441),
            json!("10"),
            json!([]),
        ] {
            fs::write(
                &settings_path,
                serde_json::to_vec(&json!({
                    "update_inactivity_timeout_minutes": invalid,
                    "future_setting": {"retained": true}
                }))
                .expect("encode settings"),
            )
            .expect("write settings");
            let settings = read(&paths).expect("read settings");
            let persisted: Value =
                serde_json::from_slice(&fs::read(&settings_path).expect("read file"))
                    .expect("decode settings");
            assert_eq!(settings["update_inactivity_timeout_minutes"], 10);
            assert_eq!(persisted["update_inactivity_timeout_minutes"], 10);
            assert_eq!(persisted["future_setting"], json!({"retained": true}));
        }
        let updated = update(&paths, json!({"update_inactivity_timeout_minutes": 0}))
            .expect("update settings");
        assert_eq!(updated["update_inactivity_timeout_minutes"], 10);
        assert_eq!(updated["future_setting"], json!({"retained": true}));
    }

    #[test]
    fn preserves_a_single_corrupt_backup_and_recovers_defaults() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = paths(&temp);
        fs::create_dir_all(&paths.config_dir).expect("config directory");
        fs::write(paths.config_dir.join(SETTINGS_FILE), b"not json").expect("corrupt settings");
        let context = Context::with_paths(paths.clone()).expect("context");
        assert_eq!(context.settings().expect("recovered")["language"], "auto");
        assert_eq!(
            fs::read(paths.config_dir.join("settings.json.corrupted")).expect("backup"),
            b"not json"
        );
    }

    #[test]
    fn concurrent_context_updates_preserve_each_patch() {
        let temp = TempDir::new().expect("temporary directory");
        let paths = Arc::new(paths(&temp));
        let mut threads = Vec::new();
        for index in 0..12 {
            let paths = Arc::clone(&paths);
            let mut patch = serde_json::Map::new();
            patch.insert(format!("writer_{index}"), Value::from(index));
            threads.push(thread::spawn(move || {
                Context::with_paths((*paths).clone())
                    .expect("context")
                    .update_settings(Value::Object(patch))
                    .expect("update");
            }));
        }
        for thread in threads {
            thread.join().expect("writer completed");
        }
        let settings = Context::with_paths((*paths).clone())
            .expect("context")
            .settings()
            .expect("read");
        for index in 0..12 {
            assert_eq!(settings[format!("writer_{index}")], index);
        }
    }
}
