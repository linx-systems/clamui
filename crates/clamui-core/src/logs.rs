use crate::{
    common::{
        format_rfc3339, is_legacy_civil_timestamp, local_now, local_time_zone, parse_naive_date,
        parse_naive_timestamp, parse_rfc3339, parse_rfc3339_parts, LocalTimeZone,
    },
    AppResult, Context,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use jiff::{
    civil::{Date, DateTime},
    tz::{AmbiguousOffset, TimeZone},
    SignedDuration, Span, Timestamp, ToSpan, ZonedDateTime,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Cursor, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    sync::LazyLock,
    time::UNIX_EPOCH,
};
use uuid::Uuid;
use zip::write::SimpleFileOptions;

const INDEX_FILE: &str = "log_index.json";
const LOG_PRIVACY_MARKER: &str = ".log-privacy-version";
const DEBUG_PRIVACY_MARKER: &str = ".debug-log-privacy-version";
const PRIVACY_VERSION: &str = "1";
const DEBUG_FILE: &str = "clamui.log";
const MAX_HISTORY: usize = 10_000;
const DEBUG_MAX_BYTES: u64 = 5 * 1024 * 1024;
const DEBUG_BACKUPS: u64 = 3;
const DEBUG_EXPORT_MAX_BYTES: u64 = 32 * 1024 * 1024;
const DEBUG_EXPORT_MAX_FILES: usize = 1024;
const DEBUG_EXPORT_SIZE_ERROR: &str = "debug log export exceeds size limit";

const INDEX_VERSION: u64 = 2;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct IndexedLogFile {
    name: String,
    length: u64,
    modified_seconds: u64,
    modified_nanoseconds: u32,
    device: u64,
    inode: u64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[derive(Clone, Deserialize, Serialize)]
struct IndexedLogEntry {
    file: IndexedLogFile,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    log_type: Option<String>,
    generated_timestamp: bool,
}

#[derive(Deserialize, Serialize)]
struct LogIndex {
    version: u64,
    entries: Vec<IndexedLogEntry>,
    checksum: String,
}

struct HashWriter(Sha256);

impl Write for HashWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.update(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

static FILES_SCANNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(\d+)\s*files?\s*scanned\b|\bscanned\s*:?\s*(\d+)\s*files?\b|\bfiles\s*:\s*(\d+)|\b(\d+)\s*files?\b)")
        .expect("valid file count pattern")
});
static THREATS_FOUND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(\d+)\s*(?:threats?|infections?|infected)\b|\b(?:found|detected)\s*:?\s*(\d+))",
    )
    .expect("valid threat count pattern")
});
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s<>'"]+"#).expect("valid URL pattern"));
static HASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[[:xdigit:]]{32,128}\b").expect("valid hash pattern"));

fn trn(ctx: &Context, singular: &str, plural: &str, count: u64) -> String {
    crate::i18n::translate_plural(ctx, singular, plural, count)
}

fn trnf(
    ctx: &Context,
    singular: &str,
    plural: &str,
    count: u64,
    replacements: &[(&str, &str)],
) -> String {
    let mut translated = trn(ctx, singular, plural, count);
    for (placeholder, value) in replacements {
        translated = translated.replace(placeholder, value);
    }
    translated
}

/// Dispatch history, statistics, daemon-log, and debug-log operations.
pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "save" | "create" => save(ctx, args),
        "list" => list(ctx, &args),
        "get" => get(ctx, &args),
        "delete" => delete(ctx, &args),
        "clear" => clear(ctx),
        "export" => export(ctx, &args),
        "statistics" => statistics(ctx, &args),
        "count" => Ok(json!({"total_entries": entry_count(ctx, &logs_dir(ctx))?})),
        "daemon" => daemon(ctx, &args),
        "debug_info" => debug_info(ctx),
        "debug_list" => debug_list(ctx),
        "debug_read" => debug_read(ctx, &args),
        "debug_delete" => debug_delete(ctx, &args),
        "debug_clear" => debug_clear(ctx),
        "debug_export" => debug_export(ctx),
        _ => Err(format!("unknown logs action: {action}")),
    }
}

/// Persist an old `LogEntry`-shaped value after privacy sanitization.
///
/// The established fields remain compatible with the Python implementation:
/// `{id,timestamp,type,status,summary,details,path,duration,scheduled}`.
/// Scan entries also retain optional structured `scanned_files` and `infected_count` values,
/// and VirusTotal entries the scanned file's `file_name` and `sha256`.
/// `path` is always persisted as null, even when callers provide it.
pub fn save(ctx: &Context, entry: Value) -> AppResult<Value> {
    let raw = entry
        .as_object()
        .ok_or_else(|| "log entry must be an object".to_owned())?;
    let id = raw
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let log_type = private_line(string_field(raw, "type", "unknown"));
    let status = private_line(string_field(raw, "status", "unknown"));
    let scheduled = raw
        .get("scheduled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let duration = raw.get("duration").and_then(Value::as_f64).unwrap_or(0.0);
    let timestamp = raw
        .get("timestamp")
        .and_then(Value::as_str)
        .filter(|value| parse_time(value, &local_time_zone()).is_some())
        .map(ToOwned::to_owned)
        .unwrap_or_else(now_iso);

    let scan_details = build_scan_fields(ctx, raw, &status);
    let summary = private_line(
        raw.get("summary")
            .and_then(Value::as_str)
            .unwrap_or(&scan_details.0),
    );
    let details = private_text(
        raw.get("details")
            .and_then(Value::as_str)
            .unwrap_or(&scan_details.1),
    );
    let scanned_files = (log_type == "scan")
        .then(|| raw.get("scanned_files").and_then(Value::as_u64))
        .flatten();
    let infected_count = (log_type == "scan")
        .then(|| raw.get("infected_count").and_then(Value::as_u64))
        .flatten();
    let mut stored = json!({
        "id": id,
        "timestamp": timestamp,
        "type": log_type,
        "status": status,
        "summary": summary,
        "details": details,
        "path": Value::Null,
        "duration": if duration.is_finite() { duration.max(0.0) } else { 0.0 },
        "scheduled": scheduled,
    });
    if let Some(scanned_files) = scanned_files {
        stored["scanned_files"] = json!(scanned_files);
    }
    if let Some(infected_count) = infected_count {
        stored["infected_count"] = json!(infected_count);
    }
    retain_virustotal_identity(&log_type, raw, &mut stored);
    let dir = logs_dir(ctx);
    fs::create_dir_all(&dir).map_err(|error| format!("creating log directory: {error}"))?;
    migrate_logs(ctx, &dir)?;
    let path = log_path(&dir, stored["id"].as_str().expect("generated id"))?;
    let bytes = serde_json::to_vec_pretty(&stored).map_err(|error| error.to_string())?;
    crate::common::atomic_write(&path, &bytes, 0o600)?;

    // The entry is durable even if an index update fails; future reads rebuild it.
    let _ = rebuild_index(&dir);
    Ok(public_entry(stored))
}

fn public_entry(entry: Value) -> Value {
    entry
}

/// Append a redacted diagnostic line. Settings are read on every call, so
/// persisted debug logging changes apply to all subsequent writes immediately.
pub fn write_debug(ctx: &Context, level: &str, target: &str, message: &str) -> AppResult<()> {
    let level = level.to_ascii_uppercase();
    let settings = ctx.settings()?;
    let configured = settings
        .get("debug_log_level")
        .and_then(Value::as_str)
        .unwrap_or("WARNING")
        .to_ascii_uppercase();
    if level_rank(&level) < level_rank(&configured) {
        return Ok(());
    }
    let (max_bytes, backups) = debug_rotation_settings(&settings);
    let dir = debug_dir(ctx);
    fs::create_dir_all(&dir).map_err(|error| format!("creating debug directory: {error}"))?;
    restrict_dir(&dir)?;
    migrate_debug(&dir)?;
    let line = format!(
        "{} - {} - {} - {}\n",
        local_now().strftime("%Y-%m-%d %H:%M:%S"),
        level,
        private_line(target),
        private_text(message).replace(['\n', '\r'], " ")
    );
    rotate_debug(&dir, line.len() as u64, max_bytes, backups)?;
    let path = dir.join(DEBUG_FILE);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| format!("opening debug log: {error}"))?;
    file.write_all(line.as_bytes())
        .and_then(|_| file.sync_data())
        .map_err(|error| format!("writing debug log: {error}"))?;
    restrict_file(&path)?;
    Ok(())
}

fn list(ctx: &Context, args: &Value) -> AppResult<Value> {
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let log_type = args.get("log_type").and_then(Value::as_str);
    let entries = load_list_entries(ctx, &logs_dir(ctx), log_type, limit)?
        .into_iter()
        .map(public_entry)
        .collect::<Vec<_>>();
    Ok(Value::Array(entries))
}

fn get(ctx: &Context, args: &Value) -> AppResult<Value> {
    let id = required_id(args)?;
    let dir = logs_dir(ctx);
    if dir.exists() {
        migrate_logs(ctx, &dir)?;
    }
    let path = log_path(&dir, id)?;
    if !path.exists() {
        return Err("log entry not found".to_owned());
    }
    read_entry(&path).map(public_entry)
}

fn delete(ctx: &Context, args: &Value) -> AppResult<Value> {
    let dir = logs_dir(ctx);
    let id = required_id(args)?;
    let path = log_path(&dir, id)?;
    if !path.exists() {
        return Err("log entry not found".to_owned());
    }
    fs::remove_file(path).map_err(|error| format!("deleting log: {error}"))?;
    let _ = rebuild_index(&dir);
    Ok(json!({"deleted": true, "id": id}))
}

fn clear(ctx: &Context) -> AppResult<Value> {
    let dir = logs_dir(ctx);
    let mut cleared = 0_u64;
    let mut failures = Vec::new();
    if dir.exists() {
        for entry in fs::read_dir(&dir).map_err(|error| format!("reading logs: {error}"))? {
            let path = entry.map_err(|error| error.to_string())?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
                && path.file_name().is_some_and(|name| name != INDEX_FILE)
            {
                match fs::remove_file(&path) {
                    Ok(()) => cleared += 1,
                    Err(error) => {
                        failures.push(json!({"name": safe_name(&path), "error": error.to_string()}))
                    }
                }
            }
        }
        let _ = fs::remove_file(dir.join(LOG_PRIVACY_MARKER));
        if failures.is_empty() {
            write_index(&dir, &[])?;
        } else {
            let _ = rebuild_index(&dir);
        }
    }
    Ok(json!({"cleared": cleared, "success": failures.is_empty(), "failures": failures}))
}

fn export(ctx: &Context, args: &Value) -> AppResult<Value> {
    let format = args.get("format").and_then(Value::as_str).unwrap_or("json");
    let ui_schema = args.get("schema").and_then(Value::as_str) == Some("ui");
    let mut entries = load_entries(ctx, &logs_dir(ctx))?
        .into_iter()
        .map(public_entry)
        .collect::<Vec<_>>();
    if let Some(ids) = args.get("ids").and_then(Value::as_array) {
        let wanted = ids.iter().filter_map(Value::as_str).collect::<Vec<_>>();
        entries.retain(|entry| entry["id"].as_str().is_some_and(|id| wanted.contains(&id)));
    }
    let content = match (ui_schema, format) {
        (false, "csv") => csv_export(&entries),
        (false, "json") => serde_json::to_string_pretty(
            &json!({"export_timestamp": now_iso(), "count": entries.len(), "entries": entries}),
        )
        .map_err(|error| error.to_string())?,
        (false, "text") => text_export(&entries),
        (true, "csv") => ui_csv_export(&entries),
        (true, "json") => {
            let value = if args
                .get("ids")
                .is_some_and(|ids| ids.as_array().is_some_and(|ids| ids.len() == 1))
            {
                entries.first().map(ui_entry).unwrap_or(Value::Null)
            } else {
                Value::Array(entries.iter().map(ui_entry).collect())
            };
            serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?
        }
        (true, "text") => entries
            .iter()
            .map(|entry| ui_detail_text(ctx, entry))
            .collect::<Vec<_>>()
            .join("\n\n"),
        (_, _) => return Err("export format must be csv, json, or text".to_owned()),
    };
    Ok(Value::String(content))
}

fn statistics(ctx: &Context, args: &Value) -> AppResult<Value> {
    let requested = args
        .get("timeframe")
        .and_then(Value::as_str)
        .unwrap_or("all");
    let reference = local_now();
    let (timeframe, period) = timeframe(requested, &reference, &local_time_zone())?;
    let all_scans = load_entries(ctx, &logs_dir(ctx))?
        .into_iter()
        .filter(|entry| entry["type"] == "scan")
        .take(MAX_HISTORY)
        .collect::<Vec<_>>();
    let local_zone = local_time_zone();
    let now = local_zone.to_zoned(Timestamp::now());
    let today = now.date();
    let mut trends = BTreeMap::<Date, (u64, u64)>::new();
    let mut earliest_trend_date: Option<Date> = None;
    let mut total = 0_u64;
    let mut files_scanned = 0_u64;
    let mut threats_detected = 0_u64;
    let mut total_duration = 0.0;
    let mut clean_scans = 0_u64;
    let mut infected_scans = 0_u64;
    let mut error_scans = 0_u64;
    let mut scheduled_scans = 0_u64;
    let mut first_scan_time = None;

    for (position, entry) in all_scans.iter().enumerate() {
        let Some(time) = parse_time(entry["timestamp"].as_str().unwrap_or_default(), &local_zone)
        else {
            continue;
        };
        if position == 0 {
            first_scan_time = Some(time.timestamp());
        }

        let threat_count = threats(entry);
        let date = time.date();
        if date <= today {
            let bucket = trends.entry(date).or_default();
            bucket.0 += 1;
            bucket.1 += threat_count;
            earliest_trend_date =
                Some(earliest_trend_date.map_or(date, |earliest| earliest.min(date)));
        }
        if !period
            .as_ref()
            .is_none_or(|start| &time >= start && time <= now)
        {
            continue;
        }
        total += 1;
        files_scanned += scanned_files(entry);
        threats_detected += threat_count;
        total_duration += entry["duration"].as_f64().unwrap_or(0.0);
        match entry["status"].as_str() {
            Some("clean") => clean_scans += 1,
            Some("infected") => infected_scans += 1,
            Some("error") => error_scans += 1,
            _ => {}
        }
        if entry["scheduled"] == true {
            scheduled_scans += 1;
        }
    }

    let definition = args.get("last_definition_update").and_then(Value::as_str);
    let last_scan = all_scans.first().cloned().unwrap_or(Value::Null);
    let protection = protection_status(
        all_scans.first(),
        first_scan_time,
        definition,
        &now,
        &local_zone,
    );
    Ok(json!({
        "timeframe": timeframe,
        "total_scans": total,
        "files_scanned": files_scanned,
        "threats_detected": threats_detected,
        "clean_scans": clean_scans,
        "infected_scans": infected_scans,
        "error_scans": error_scans,
        "average_duration": round2(if total == 0 { 0.0 } else { total_duration / total as f64 }),
        "total_duration": round2(total_duration),
        "scheduled_scans": scheduled_scans,
        "manual_scans": total - scheduled_scans,
        "start_date": period.as_ref().map(format_rfc3339),
        "end_date": format_rfc3339(&now),
        "trends": trend_data(&trends, earliest_trend_date, timeframe, today),
        "protection_status": protection,
        "last_scan": last_scan,
    }))
}

fn daemon(ctx: &Context, args: &Value) -> AppResult<Value> {
    let lines = args
        .get("lines")
        .and_then(Value::as_u64)
        .unwrap_or(100)
        .clamp(1, 10_000);
    let mut candidates = vec![
        "/var/log/clamav/clamd.log".to_owned(),
        "/var/log/clamd.log".to_owned(),
    ];
    let mut configs = vec![
        "/etc/clamav/clamd.conf".to_owned(),
        "/etc/clamd.conf".to_owned(),
        "/etc/clamd.d/scan.conf".to_owned(),
    ];
    if let Some(config) = ctx
        .settings()?
        .get("clamd_conf_path")
        .and_then(Value::as_str)
        .filter(|path| !path.is_empty())
    {
        configs.insert(0, config.to_owned());
    }
    configs.sort();
    configs.dedup();
    for config in configs {
        if let Ok(output) = crate::common::host_command("cat", &[config]).output() {
            if output.status.success() {
                candidates.extend(String::from_utf8_lossy(&output.stdout).lines().filter_map(
                    |line| {
                        let line = line.trim();
                        line.strip_prefix("LogFile")
                            .and_then(|value| value.split_whitespace().next())
                            .map(ToOwned::to_owned)
                    },
                ));
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    for path in candidates {
        let output = crate::common::host_command("tail", &["-n".into(), lines.to_string(), path])
            .output()
            .map_err(|error| format!("reading daemon log: {error}"))?;
        if output.status.success() {
            let content = private_text(&String::from_utf8_lossy(&output.stdout));
            return Ok(
                json!({"success": true, "content": if content.trim().is_empty() { "(Log file is empty)" } else { &content }, "source": "file"}),
            );
        }
    }
    for unit in ["clamav-daemon", "clamd", "clamd@scan"] {
        let output = crate::common::host_command(
            "journalctl",
            &[
                "-u".into(),
                unit.into(),
                "-n".into(),
                lines.to_string(),
                "--no-pager".into(),
                "-q".into(),
            ],
        )
        .output()
        .map_err(|error| format!("reading daemon journal: {error}"))?;
        if output.status.success() && !output.stdout.is_empty() {
            return Ok(
                json!({"success": true, "content": private_text(&String::from_utf8_lossy(&output.stdout)), "source": "journal"}),
            );
        }
    }
    Ok(json!({"success": false, "content": "Daemon log file not found.", "source": Value::Null}))
}

fn debug_info(ctx: &Context) -> AppResult<Value> {
    let dir = debug_dir(ctx);
    let files = debug_files(&dir)?;
    let total_bytes = files
        .iter()
        .filter_map(|path| fs::metadata(path).ok())
        .map(|metadata| metadata.len())
        .sum::<u64>();
    let level = ctx
        .settings()?
        .get("debug_log_level")
        .and_then(Value::as_str)
        .unwrap_or("WARNING")
        .to_ascii_uppercase();
    Ok(
        json!({"log_dir": dir.to_string_lossy(), "total_bytes": total_bytes, "file_count": files.len(), "files": files.iter().map(|path| safe_name(path)).collect::<Vec<_>>(), "level": level}),
    )
}

fn debug_list(ctx: &Context) -> AppResult<Value> {
    Ok(Value::Array(
        debug_files(&debug_dir(ctx))?
            .into_iter()
            .filter_map(|path| {
                fs::metadata(&path)
                    .ok()
                    .map(|metadata| json!({"name": safe_name(&path), "size": metadata.len()}))
            })
            .collect(),
    ))
}

fn debug_read(ctx: &Context, args: &Value) -> AppResult<Value> {
    let name = required_debug_name(args)?;
    let path = debug_dir(ctx).join(name);
    let content =
        fs::read_to_string(&path).map_err(|error| format!("reading debug log: {error}"))?;
    Ok(json!({"name": name, "content": private_text(&content)}))
}

fn debug_delete(ctx: &Context, args: &Value) -> AppResult<Value> {
    let name = required_debug_name(args)?;
    fs::remove_file(debug_dir(ctx).join(name))
        .map_err(|error| format!("deleting debug log: {error}"))?;
    Ok(json!({"deleted": true, "name": name}))
}

fn debug_clear(ctx: &Context) -> AppResult<Value> {
    let dir = debug_dir(ctx);
    let mut cleared = 0_u64;
    let mut failures = Vec::new();
    for path in debug_files(&dir)? {
        match fs::remove_file(&path) {
            Ok(()) => cleared += 1,
            Err(error) => {
                failures.push(json!({"name": safe_name(&path), "error": error.to_string()}))
            }
        }
    }
    let _ = fs::remove_file(dir.join(DEBUG_PRIVACY_MARKER));
    Ok(
        json!({"cleared": cleared, "success": failures.is_empty(), "message": if failures.is_empty() { "Debug logs cleared" } else { "Some debug logs could not be cleared" }, "failures": failures}),
    )
}

fn debug_export(ctx: &Context) -> AppResult<Value> {
    let dir = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(debug_dir(ctx))
    {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err("no debug logs available to export".into());
        }
        Err(error) => return Err(format!("opening debug log directory: {error}")),
    };
    let pinned_dir = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut input_remaining = DEBUG_EXPORT_MAX_BYTES;
    let mut output_remaining = DEBUG_EXPORT_MAX_BYTES;
    let mut file_count = 0;
    for entry in fs::read_dir(&pinned_dir).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| is_debug_rotation_name(name)) else {
            continue;
        };
        if !entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_file()
        {
            continue;
        }
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(pinned_dir.join(name))
        {
            Ok(file) => file,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ELOOP) =>
            {
                continue
            }
            Err(error) => return Err(format!("opening debug log: {error}")),
        };
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() {
            continue;
        }
        if file_count == DEBUG_EXPORT_MAX_FILES || metadata.len() > input_remaining {
            return Err(DEBUG_EXPORT_SIZE_ERROR.into());
        }
        let mut content = String::new();
        file.take(input_remaining + 1)
            .read_to_string(&mut content)
            .map_err(|error| format!("reading debug log: {error}"))?;
        input_remaining = input_remaining
            .checked_sub(content.len() as u64)
            .ok_or(DEBUG_EXPORT_SIZE_ERROR)?;
        let redacted = private_text(&content);
        output_remaining = output_remaining
            .checked_sub(redacted.len() as u64)
            .ok_or(DEBUG_EXPORT_SIZE_ERROR)?;
        archive
            .start_file(
                name,
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
            )
            .map_err(|error| error.to_string())?;
        archive
            .write_all(redacted.as_bytes())
            .map_err(|error| error.to_string())?;
        file_count += 1;
    }
    if file_count == 0 {
        return Err("no debug logs available to export".into());
    }
    let bytes = archive
        .finish()
        .map_err(|error| error.to_string())?
        .into_inner();
    Ok(
        json!({"content_base64": BASE64.encode(bytes), "filename": format!("clamui-logs-{}.zip", local_now().strftime("%Y-%m-%d-%H%M%S"))}),
    )
}

fn is_debug_rotation_name(name: &str) -> bool {
    name == DEBUG_FILE
        || name
            .strip_prefix(DEBUG_FILE)
            .and_then(|suffix| suffix.strip_prefix('.'))
            .is_some_and(|suffix| {
                !suffix.starts_with('0')
                    && suffix.bytes().all(|byte| byte.is_ascii_digit())
                    && suffix.parse::<u64>().is_ok()
            })
}

fn logs_dir(ctx: &Context) -> PathBuf {
    ctx.paths.data_dir.join("logs")
}
fn debug_dir(ctx: &Context) -> PathBuf {
    debug_log_dir(&ctx.paths)
}

/// Folder of the debug log files that Preferences offers to open.
pub fn debug_log_dir(paths: &crate::Paths) -> PathBuf {
    paths.data_dir.join("debug")
}

fn load_entries(ctx: &Context, dir: &Path) -> AppResult<Vec<Value>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    migrate_logs(ctx, dir)?;
    if let Some(index) = load_index(dir)? {
        if let Some(entries) = read_indexed_entries(dir, &index) {
            return Ok(entries);
        }
    }
    let (entries, index) = scan_entries(dir)?;
    if let Some(index) = index {
        let _ = write_index(dir, &index);
    }
    Ok(entries)
}

fn entry_count(ctx: &Context, dir: &Path) -> AppResult<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    migrate_logs(ctx, dir)?;
    if let Some(index) = load_index(dir)? {
        return Ok(index
            .iter()
            .filter(|entry| indexed_entry_is_usable(entry))
            .count());
    }
    Ok(load_entries(ctx, dir)?.len())
}

fn load_list_entries(
    ctx: &Context,
    dir: &Path,
    log_type: Option<&str>,
    limit: usize,
) -> AppResult<Vec<Value>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    migrate_logs(ctx, dir)?;
    if let Some(index) = load_index(dir)? {
        if let Some(entries) = read_indexed_page(dir, &index, log_type, limit) {
            return Ok(entries);
        }
    }
    Ok(load_entries(ctx, dir)?
        .into_iter()
        .filter(|entry| log_type.is_none_or(|kind| entry["type"] == kind))
        .take(limit)
        .collect())
}

fn read_entry(path: &Path) -> AppResult<Value> {
    read_entry_with_timestamp_source(path).map(|(entry, _)| entry)
}

fn read_entry_with_timestamp_source(path: &Path) -> AppResult<(Value, bool)> {
    sanitize_entry(&read_entry_json(path)?)
}

fn read_entry_json(path: &Path) -> AppResult<Value> {
    serde_json::from_slice(&fs::read(path).map_err(|error| format!("reading log: {error}"))?)
        .map_err(|error| format!("invalid log JSON: {error}"))
}

fn sanitize_entry(raw: &Value) -> AppResult<(Value, bool)> {
    let object = raw
        .as_object()
        .ok_or_else(|| "log entry is not an object".to_owned())?;
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .ok_or_else(|| "invalid log identifier".to_owned())?;
    let timestamp = object
        .get("timestamp")
        .and_then(Value::as_str)
        .filter(|value| parse_time(value, &local_time_zone()).is_some());
    let generated_timestamp = timestamp.is_none();
    let log_type = private_line(string_field(object, "type", "unknown"));
    let scanned_files = (log_type == "scan")
        .then(|| object.get("scanned_files").and_then(Value::as_u64))
        .flatten();
    let infected_count = (log_type == "scan")
        .then(|| object.get("infected_count").and_then(Value::as_u64))
        .flatten();
    let mut entry = json!({
        "id": id,
        "timestamp": timestamp.map(ToOwned::to_owned).unwrap_or_else(now_iso),
        "type": log_type,
        "status": private_line(string_field(object, "status", "unknown")),
        "summary": private_line(string_field(object, "summary", "")),
        "details": private_text(string_field(object, "details", "")),
        "path": Value::Null,
        "duration": object.get("duration").and_then(Value::as_f64).filter(|duration| duration.is_finite() && *duration >= 0.0).unwrap_or(0.0),
        "scheduled": object.get("scheduled").and_then(Value::as_bool).unwrap_or(false),
    });
    if let Some(scanned_files) = scanned_files {
        entry["scanned_files"] = json!(scanned_files);
    }
    if let Some(infected_count) = infected_count {
        entry["infected_count"] = json!(infected_count);
    }
    retain_virustotal_identity(&log_type, object, &mut entry);
    Ok((entry, generated_timestamp))
}

/// Keeps which file a VirusTotal entry is about without storing where it lives:
/// only a bare file name (no directory) and a well-formed SHA-256 survive.
/// The hash is a structured field because free text redacts hex runs as secrets.
fn retain_virustotal_identity(log_type: &str, raw: &Map<String, Value>, entry: &mut Value) {
    if log_type != "virustotal" {
        return;
    }
    if let Some(name) = raw
        .get("file_name")
        .and_then(Value::as_str)
        .filter(|name| !name.contains(['/', '\\']) && name.chars().count() <= 255)
        .map(private_line)
        .filter(|name| !name.trim().is_empty())
    {
        entry["file_name"] = json!(name);
    }
    if let Some(sha256) = raw
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|hash| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        entry["sha256"] = json!(sha256.to_ascii_lowercase());
    }
}

fn migrate_logs(ctx: &Context, dir: &Path) -> AppResult<()> {
    if fs::read_to_string(dir.join(LOG_PRIVACY_MARKER))
        .ok()
        .as_deref()
        == Some(PRIVACY_VERSION)
    {
        return Ok(());
    }
    let legacy_paths = fs::read_dir(dir)
        .map_err(|error| format!("reading legacy logs: {error}"))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
                && path.file_name().is_some_and(|name| name != INDEX_FILE)
        })
        .collect::<Vec<_>>();
    let had_legacy_entries = !legacy_paths.is_empty();
    if had_legacy_entries {
        ctx.emit(
            "privacy-activity",
            json!({"message": "Protecting existing scan history"}),
        );
    }
    for path in legacy_paths {
        let Ok(raw) = read_entry_json(&path) else {
            continue;
        };
        let Ok((mut value, generated_timestamp)) = sanitize_entry(&raw) else {
            continue;
        };
        if generated_timestamp {
            // Resolving a civil timestamp depends on the current time zone.
            // Preserve recognized timestamp strings so a failed lookup does not
            // permanently replace historical data with the current time.
            if let Some(original) = raw["timestamp"].as_str().filter(|timestamp| {
                is_legacy_civil_timestamp(timestamp) || parse_rfc3339_parts(timestamp).is_some()
            }) {
                value["timestamp"] = json!(original);
            }
        }
        let bytes = serde_json::to_vec_pretty(&value).map_err(|error| error.to_string())?;
        crate::common::atomic_write(&path, &bytes, 0o600)?;
    }
    crate::common::atomic_write(
        &dir.join(LOG_PRIVACY_MARKER),
        PRIVACY_VERSION.as_bytes(),
        0o600,
    )?;
    if had_legacy_entries {
        ctx.emit(
            "privacy-activity",
            json!({"message": "Existing scan history protected"}),
        );
    }
    Ok(())
}

struct LogFile {
    path: PathBuf,
    index: Option<IndexedLogFile>,
}

fn rebuild_index(dir: &Path) -> AppResult<()> {
    let (_, index) = scan_entries(dir)?;
    if let Some(index) = index {
        write_index(dir, &index)?;
    }
    Ok(())
}

fn scan_entries(dir: &Path) -> AppResult<(Vec<Value>, Option<Vec<IndexedLogEntry>>)> {
    let files = log_files(dir)?;
    let cacheable = files.iter().all(|file| file.index.is_some());
    let mut entries = Vec::new();
    let mut index = cacheable.then(|| Vec::with_capacity(files.len()));
    for file in files {
        let value = read_entry_with_timestamp_source(&file.path).ok();
        let generated_timestamp = value
            .as_ref()
            .is_some_and(|(_, generated_timestamp)| *generated_timestamp);
        if let (Some(index), Some(source)) = (&mut index, file.index) {
            index.push(indexed_entry(
                source,
                value.as_ref().map(|(entry, _)| entry),
                generated_timestamp,
            ));
        }
        if let Some((value, _)) = value {
            entries.push(value);
        }
    }
    entries.sort_by(|left, right| right["timestamp"].as_str().cmp(&left["timestamp"].as_str()));
    Ok((entries, index))
}

fn log_files(dir: &Path) -> AppResult<Vec<LogFile>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| format!("reading logs: {error}"))? {
        let path = entry.map_err(|error| error.to_string())?.path();
        if !path
            .extension()
            .is_some_and(|extension| extension == "json")
            || path.file_name().is_some_and(|name| name == INDEX_FILE)
        {
            continue;
        }
        let index = match fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => indexed_file(&path, &metadata),
            Ok(_) => continue,
            Err(_) => None,
        };
        files.push(LogFile { path, index });
    }
    Ok(files)
}

fn indexed_file(path: &Path, metadata: &fs::Metadata) -> Option<IndexedLogFile> {
    let name = path.file_name()?.to_str()?.to_owned();
    if !valid_index_file_name(&name) {
        return None;
    }
    let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(IndexedLogFile {
        name,
        length: metadata.len(),
        modified_seconds: modified.as_secs(),
        modified_nanoseconds: modified.subsec_nanos(),
        device: metadata.dev(),
        inode: metadata.ino(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    })
}

fn valid_index_file_name(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(components.next(), Some(Component::Normal(_)))
        && components.next().is_none()
        && name != INDEX_FILE
        && Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "json")
}

fn indexed_entry(
    file: IndexedLogFile,
    value: Option<&Value>,
    generated_timestamp: bool,
) -> IndexedLogEntry {
    IndexedLogEntry {
        file,
        id: value
            .and_then(|entry| entry["id"].as_str())
            .map(ToOwned::to_owned),
        timestamp: value
            .and_then(|entry| entry["timestamp"].as_str())
            .map(ToOwned::to_owned),
        log_type: value
            .and_then(|entry| entry["type"].as_str())
            .map(ToOwned::to_owned),
        generated_timestamp,
    }
}

fn load_index(dir: &Path) -> AppResult<Option<Vec<IndexedLogEntry>>> {
    let index = match fs::read(dir.join(INDEX_FILE)) {
        Ok(bytes) => serde_json::from_slice::<LogIndex>(&bytes).ok(),
        Err(_) => None,
    };
    let Some(index) = index else {
        return Ok(None);
    };
    if index.version != INDEX_VERSION
        || index.checksum != index_checksum(index.version, &index.entries)?
        || index.entries.iter().any(|entry| {
            !valid_index_file_name(&entry.file.name) || !indexed_entry_is_structurally_valid(entry)
        })
    {
        return Ok(None);
    }

    let files = log_files(dir)?;
    let Some(mut files) = files
        .into_iter()
        .map(|file| file.index)
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(None);
    };
    files.sort_by(|left, right| left.name.cmp(&right.name));
    let mut indexed_files = index
        .entries
        .iter()
        .map(|entry| entry.file.clone())
        .collect::<Vec<_>>();
    indexed_files.sort_by(|left, right| left.name.cmp(&right.name));
    if files != indexed_files {
        return Ok(None);
    }
    Ok(Some(index.entries))
}

fn indexed_entry_is_structurally_valid(entry: &IndexedLogEntry) -> bool {
    match (&entry.id, &entry.timestamp, &entry.log_type) {
        (None, None, None) => true,
        (Some(id), Some(timestamp), Some(log_type)) => {
            valid_id(id)
                && parse_time(timestamp, &local_time_zone()).is_some()
                && private_line(log_type) == log_type.as_str()
        }
        _ => false,
    }
}

fn index_checksum(version: u64, entries: &[IndexedLogEntry]) -> AppResult<String> {
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, &(version, entries)).map_err(|error| error.to_string())?;
    Ok(hex::encode(writer.0.finalize()))
}

fn indexed_entry_is_usable(entry: &IndexedLogEntry) -> bool {
    entry.id.is_some() && entry.timestamp.is_some() && entry.log_type.is_some()
}

fn read_indexed_entries(dir: &Path, index: &[IndexedLogEntry]) -> Option<Vec<Value>> {
    let mut entries = Vec::new();
    for entry in index.iter().filter(|entry| indexed_entry_is_usable(entry)) {
        let (value, generated_timestamp) =
            read_entry_with_timestamp_source(&dir.join(&entry.file.name)).ok()?;
        if !matches_index_entry(&value, entry, generated_timestamp) {
            return None;
        }
        entries.push(value);
    }
    entries.sort_by(|left, right| right["timestamp"].as_str().cmp(&left["timestamp"].as_str()));
    Some(entries)
}

fn read_indexed_page(
    dir: &Path,
    index: &[IndexedLogEntry],
    log_type: Option<&str>,
    limit: usize,
) -> Option<Vec<Value>> {
    if limit == 0 {
        return Some(Vec::new());
    }

    let mut candidates = Vec::new();
    for entry in index.iter().filter(|entry| indexed_entry_is_usable(entry)) {
        let value = if entry.generated_timestamp {
            let (value, generated_timestamp) =
                read_entry_with_timestamp_source(&dir.join(&entry.file.name)).ok()?;
            if !matches_index_entry(&value, entry, generated_timestamp) {
                return None;
            }
            Some(value)
        } else {
            None
        };
        candidates.push((entry, value));
    }
    candidates.sort_by(|(left, left_value), (right, right_value)| {
        let left_timestamp = left_value
            .as_ref()
            .and_then(|entry| entry["timestamp"].as_str())
            .or(left.timestamp.as_deref());
        let right_timestamp = right_value
            .as_ref()
            .and_then(|entry| entry["timestamp"].as_str())
            .or(right.timestamp.as_deref());
        right_timestamp.cmp(&left_timestamp)
    });

    let mut entries = Vec::with_capacity(limit.min(candidates.len()));
    for (entry, value) in candidates
        .into_iter()
        .filter(|(entry, _)| log_type.is_none_or(|kind| entry.log_type.as_deref() == Some(kind)))
    {
        let value = match value {
            Some(value) => value,
            None => {
                let (value, generated_timestamp) =
                    read_entry_with_timestamp_source(&dir.join(&entry.file.name)).ok()?;
                if !matches_index_entry(&value, entry, generated_timestamp) {
                    return None;
                }
                value
            }
        };
        entries.push(value);
        if entries.len() == limit {
            break;
        }
    }
    Some(entries)
}

fn matches_index_entry(value: &Value, index: &IndexedLogEntry, generated_timestamp: bool) -> bool {
    value["id"].as_str() == index.id.as_deref()
        && value["type"].as_str() == index.log_type.as_deref()
        && generated_timestamp == index.generated_timestamp
        && (generated_timestamp || value["timestamp"].as_str() == index.timestamp.as_deref())
}

fn write_index(dir: &Path, entries: &[IndexedLogEntry]) -> AppResult<()> {
    fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    let checksum = index_checksum(INDEX_VERSION, entries)?;
    let bytes = serde_json::to_vec_pretty(&LogIndex {
        version: INDEX_VERSION,
        entries: entries.to_vec(),
        checksum,
    })
    .map_err(|error| error.to_string())?;
    crate::common::atomic_write(&dir.join(INDEX_FILE), &bytes, 0o600)
}

fn csv_export(entries: &[Value]) -> String {
    let mut output = String::from("id,timestamp,type,status,path,summary,duration,scheduled\n");
    for entry in entries {
        let fields = [
            entry["id"].as_str().unwrap_or_default().to_owned(),
            entry["timestamp"].as_str().unwrap_or_default().to_owned(),
            entry["type"].as_str().unwrap_or_default().to_owned(),
            entry["status"].as_str().unwrap_or_default().to_owned(),
            String::new(),
            entry["summary"].as_str().unwrap_or_default().to_owned(),
            if entry["duration"].as_f64().unwrap_or(0.0) > 0.0 {
                format!("{:.2}", entry["duration"].as_f64().unwrap_or_default())
            } else {
                "0".into()
            },
            if entry["scheduled"] == true {
                "true".into()
            } else {
                "false".into()
            },
        ];
        output.push_str(
            &fields
                .iter()
                .map(|field| csv_field(field))
                .collect::<Vec<_>>()
                .join(","),
        );
        output.push('\n');
    }
    output
}

fn text_export(entries: &[Value]) -> String {
    entries.iter().map(|entry| format!("Timestamp: {}\nType: {}\nStatus: {}\nSummary: {}\nDuration: {}\nScheduled: {}\n\n{}\n", entry["timestamp"].as_str().unwrap_or_default(), entry["type"].as_str().unwrap_or_default(), entry["status"].as_str().unwrap_or_default(), entry["summary"].as_str().unwrap_or_default(), entry["duration"], entry["scheduled"], entry["details"].as_str().unwrap_or_default())).collect()
}

fn ui_csv_export(entries: &[Value]) -> String {
    let mut output = String::from("timestamp,type,status,path,summary,duration\n");
    for entry in entries {
        let fields = [
            entry["timestamp"].as_str().unwrap_or_default().to_owned(),
            entry["type"].as_str().unwrap_or_default().to_owned(),
            entry["status"].as_str().unwrap_or_default().to_owned(),
            String::new(),
            entry["summary"].as_str().unwrap_or_default().to_owned(),
            export_duration(entry),
        ];
        output.push_str(
            &fields
                .iter()
                .map(|field| csv_field(field))
                .collect::<Vec<_>>()
                .join(","),
        );
        output.push('\n');
    }
    output
}

fn ui_entry(entry: &Value) -> Value {
    json!({
        "id": entry["id"],
        "timestamp": entry["timestamp"],
        "type": entry["type"],
        "status": entry["status"],
        "path": Value::Null,
        "summary": entry["summary"],
        "duration": entry["duration"],
        "details": entry["details"],
    })
}

fn ui_detail_text(ctx: &Context, entry: &Value) -> String {
    let translate = |message| crate::i18n::translate(ctx, message);
    let heading = if entry["type"] == "scan" {
        translate("SCAN LOG")
    } else {
        translate("UPDATE LOG")
    };
    let mut metadata = vec![
        format!(
            "{}: {}",
            translate("ID"),
            entry["id"].as_str().unwrap_or_default()
        ),
        format!(
            "{}: {}",
            translate("Timestamp"),
            entry["timestamp"].as_str().unwrap_or_default()
        ),
        format!(
            "{}: {}",
            translate("Type"),
            entry["type"].as_str().unwrap_or_default()
        ),
        format!(
            "{}: {}",
            translate("Status"),
            entry["status"].as_str().unwrap_or_default()
        ),
    ];
    if let Some(duration) = visible_duration(ctx, entry["duration"].as_f64().unwrap_or(0.0)) {
        metadata.push(format!("{}: {duration}", translate("Duration")));
    }
    let details = entry["details"].as_str().unwrap_or_default();
    let output = if details.is_empty() {
        String::new()
    } else {
        format!(
            "\n--------------------------------------------------\n{}:\n--------------------------------------------------\n{details}",
            translate("Full Output")
        )
    };
    format!(
        "{heading}\n==================================================\n\n{}\n\n{}:\n  {}{output}",
        metadata.join("\n"),
        translate("Summary"),
        entry["summary"].as_str().unwrap_or_default()
    )
}
fn export_duration(entry: &Value) -> String {
    let duration = entry["duration"].as_f64().unwrap_or(0.0);
    if duration > 0.0 {
        format!("{duration:.2}")
    } else {
        "0".to_owned()
    }
}

fn visible_duration(ctx: &Context, seconds: f64) -> Option<String> {
    if seconds <= 0.0 {
        None
    } else if seconds < 60.0 {
        let count = format!("{seconds:.2}");
        let plural_count = if seconds == 1.0 {
            1
        } else if seconds > 1.0 {
            2
        } else {
            0
        };
        Some(trnf(
            ctx,
            "{count} second",
            "{count} seconds",
            plural_count,
            &[("{count}", &count)],
        ))
    } else if seconds < 3600.0 {
        Some(format!(
            "{}m {}s",
            (seconds / 60.0).floor(),
            (seconds % 60.0).round()
        ))
    } else {
        Some(format!(
            "{}h {}m",
            (seconds / 3600.0).floor(),
            ((seconds % 3600.0) / 60.0).floor()
        ))
    }
}

fn csv_field(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

fn timeframe(
    value: &str,
    now: &ZonedDateTime,
    local_zone: &LocalTimeZone,
) -> AppResult<(&'static str, Option<ZonedDateTime>)> {
    // The statistics cutoff is elapsed time. A local day can be 23 or 25 hours.
    let (name, hours) = match value {
        "day" | "daily" => ("day", 24),
        "week" | "weekly" => ("week", 7 * 24),
        "month" | "monthly" => ("month", 30 * 24),
        "all" => return Ok(("all", None)),
        _ => return Err("timeframe must be day, week, month, or all".to_owned()),
    };
    // Convert the start on its own. `now` may carry a fixed offset.
    let start = now
        .timestamp()
        .saturating_sub(SignedDuration::from_hours(hours))
        .map_err(|error| error.to_string())?;
    Ok((name, Some(local_zone.to_zoned(start))))
}

fn trend_data(
    scans: &BTreeMap<Date, (u64, u64)>,
    earliest: Option<Date>,
    timeframe: &str,
    today: Date,
) -> Vec<Value> {
    let (start, days_per_bucket) = match timeframe {
        "day" => (today.saturating_sub(1.day()), 1),
        "week" => (today.saturating_sub(6.days()), 1),
        "month" => (today.saturating_sub(29.days()), 3),
        _ => {
            let earliest = earliest.unwrap_or(today);
            let inclusive_days = today.duration_since(earliest).as_hours() / 24 + 1;
            (earliest, (inclusive_days + 11) / 12)
        }
    };
    let mut bucket = start;
    let mut trends = Vec::new();
    while bucket <= today {
        let end = bucket
            .saturating_add(Span::new().days(days_per_bucket - 1))
            .min(today);
        let mut scan_count = 0_u64;
        let mut threat_count = 0_u64;
        for (_, (count, threats)) in scans.range(bucket..=end) {
            scan_count += *count;
            threat_count += *threats;
        }
        trends.push(json!({
            "date": bucket.strftime("%Y-%m-%d").to_string(),
            "scans": scan_count,
            "threats": threat_count,
        }));
        if end == today {
            break;
        }
        bucket = end.saturating_add(1.day());
    }
    trends
}

fn protection_status(
    last: Option<&Value>,
    last_scan_time: Option<Timestamp>,
    definition: Option<&str>,
    now: &ZonedDateTime,
    local_zone: &LocalTimeZone,
) -> Value {
    let last_scan_timestamp = last.and_then(|entry| entry["timestamp"].as_str());
    let last_scan_age_hours =
        last_scan_time.map(|time| now.timestamp().duration_since(time).as_secs() as f64 / 3600.0);
    let definition_age_hours = definition
        .and_then(|date| parse_time(date, local_zone))
        .map(|time| time.timestamp())
        .map(|time| now.timestamp().duration_since(time).as_secs() as f64 / 3600.0);
    let (level, message, is_protected) = match last_scan_age_hours {
        None => ("unprotected", "No scans performed yet", false),
        Some(hours) if hours > 24.0 * 30.0 => {
            ("unprotected", "Last scan was over 30 days ago", false)
        }
        Some(hours) if hours > 24.0 * 7.0 => ("at_risk", "Last scan was over a week ago", false),
        _ if definition_age_hours.is_some_and(|hours| hours > 24.0 * 7.0) => {
            ("at_risk", "Virus definitions are over 7 days old", false)
        }
        _ if definition_age_hours.is_some_and(|hours| hours > 24.0) => {
            ("at_risk", "Virus definitions are over 1 day old", false)
        }
        _ => ("protected", "System is protected", true),
    };
    json!({"level": level, "last_scan_timestamp": last_scan_timestamp, "last_scan_age_hours": last_scan_age_hours.map(round2), "last_definition_update": definition, "definition_age_hours": definition_age_hours.map(round2), "message": message, "is_protected": is_protected})
}

fn scanned_files(entry: &Value) -> u64 {
    entry["scanned_files"]
        .as_u64()
        .or_else(|| {
            let summary = entry["summary"].as_str().unwrap_or_default();
            let details = entry["details"].as_str().unwrap_or_default();
            extracted_count(&FILES_SCANNED, summary)
                .or_else(|| extracted_count(&FILES_SCANNED, details))
                .or_else(|| localized_scanned_files(summary))
                .or_else(|| localized_scanned_files(details))
        })
        .unwrap_or(0)
}

fn localized_scanned_files(text: &str) -> Option<u64> {
    localized_count(
        text,
        "Scanned: {count} file",
        "Scanned: {count} files",
        "Files Scanned: {count}",
    )
}

fn extracted_template_count(template: &str, text: &str) -> Option<u64> {
    let (prefix, suffix) = template.split_once("{count}")?;
    let prefix = prefix.trim_end();
    let suffix = suffix.trim_start();
    if prefix.is_empty() {
        return None;
    }
    for (start, _) in text.match_indices(prefix) {
        let remainder = text[start + prefix.len()..]
            .trim_start_matches(|character: char| character.is_whitespace());
        let digits = remainder
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(remainder.len());
        if digits == 0 {
            continue;
        }
        let trailing = &remainder[digits..];
        let matches_suffix = if suffix.is_empty() {
            trailing
                .chars()
                .next()
                .is_none_or(|character| !character.is_alphanumeric())
        } else {
            trailing
                .trim_start_matches(|character: char| character.is_whitespace())
                .starts_with(suffix)
        };
        if matches_suffix {
            return remainder[..digits].parse().ok();
        }
    }
    None
}
fn threats(entry: &Value) -> u64 {
    if entry["status"] != "infected" {
        return 0;
    }
    entry["infected_count"]
        .as_u64()
        .or_else(|| {
            let summary = entry["summary"].as_str().unwrap_or_default();
            let details = entry["details"].as_str().unwrap_or_default();
            extracted_count(&THREATS_FOUND, summary)
                .or_else(|| extracted_count(&THREATS_FOUND, details))
                .or_else(|| localized_threats(summary))
                .or_else(|| localized_threats(details))
        })
        .unwrap_or(1)
}

fn localized_threats(text: &str) -> Option<u64> {
    localized_count(
        text,
        "Threat found: {count}",
        "Threats found: {count}",
        "Threats Found: {count}",
    )
}

fn localized_count(text: &str, singular: &str, plural: &str, label: &str) -> Option<u64> {
    let mut count = None;
    crate::i18n::visit_historical_plural_translations(singular, plural, |template| {
        if count.is_none() {
            count = extracted_template_count(template, text);
        }
    });
    if count.is_none() {
        crate::i18n::visit_historical_translations(label, |template| {
            if count.is_none() {
                count = extracted_template_count(template, text);
            }
        });
    }
    count
}
fn extracted_count(pattern: &Regex, text: &str) -> Option<u64> {
    pattern.captures(text).and_then(|captures| {
        captures
            .iter()
            .skip(1)
            .flatten()
            .find_map(|capture| capture.as_str().parse().ok())
    })
}

fn build_scan_fields(ctx: &Context, raw: &Map<String, Value>, status: &str) -> (String, String) {
    let infected = raw
        .get("infected_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let suffix = raw
        .get("backend_suffix")
        .and_then(Value::as_str)
        .map(private_line)
        .filter(|suffix| !suffix.is_empty())
        .map(|suffix| format!(" {suffix}"))
        .unwrap_or_default();
    let summary = match status {
        "clean" => format!("{}{}", crate::i18n::translate(ctx, "Scan Complete"), suffix),
        "infected" if infected > 0 => {
            let count = infected.to_string();
            trnf(
                ctx,
                "Found {count} threat{suffix}",
                "Found {count} threats{suffix}",
                infected,
                &[("{count}", &count), ("{suffix}", &suffix)],
            )
        }
        "infected" => format!(
            "{}{}",
            crate::i18n::translate(ctx, "Threats Detected"),
            suffix
        ),
        "cancelled" => format!(
            "{}{}",
            crate::i18n::translate(ctx, "Scan Cancelled"),
            suffix
        ),
        _ => format!("{}{}", crate::i18n::translate(ctx, "Scan Error"), suffix),
    };
    let files = raw
        .get("scanned_files")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let dirs = raw.get("scanned_dirs").and_then(Value::as_u64).unwrap_or(0);
    let mut details = Vec::new();
    if files > 0 || dirs > 0 {
        let file_count = files.to_string();
        let directory_count = dirs.to_string();
        let scanned_files = trnf(
            ctx,
            "Scanned: {count} file",
            "Scanned: {count} files",
            files,
            &[("{count}", &file_count)],
        );
        let scanned_directories = trnf(
            ctx,
            "{count} directory",
            "{count} directories",
            dirs,
            &[("{count}", &directory_count)],
        );
        details.push(format!("{scanned_files}, {scanned_directories}"));
    }
    if infected > 0 {
        let count = infected.to_string();
        details.push(trnf(
            ctx,
            "Threat found: {count}",
            "Threats found: {count}",
            infected,
            &[("{count}", &count)],
        ));
        if let Some(threats) = raw.get("threat_details").and_then(Value::as_array) {
            for threat in threats {
                let Some(name) = threat
                    .as_object()
                    .and_then(|threat| threat.get("threat_name").or_else(|| threat.get("name")))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let name = private_line(name);
                if !name.is_empty() {
                    details.push(format!("  - {name}"));
                }
            }
        }
    }
    if let Some(error) = raw.get("error_message").and_then(Value::as_str) {
        details.push(format!("Error: {}", private_line(error)));
    }
    (summary, details.join("\n"))
}

fn debug_files(dir: &Path) -> AppResult<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = fs::read_dir(dir)
        .map_err(|error| format!("reading debug logs: {error}"))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(DEBUG_FILE))
        })
        .collect::<Vec<_>>();
    files.sort();
    Ok(files)
}

fn migrate_debug(dir: &Path) -> AppResult<()> {
    if fs::read_to_string(dir.join(DEBUG_PRIVACY_MARKER))
        .ok()
        .as_deref()
        == Some(PRIVACY_VERSION)
    {
        return Ok(());
    }
    for path in debug_files(dir)? {
        let redacted = private_text(&fs::read_to_string(&path).map_err(|error| error.to_string())?);
        crate::common::atomic_write(&path, redacted.as_bytes(), 0o600)?;
    }
    crate::common::atomic_write(
        &dir.join(DEBUG_PRIVACY_MARKER),
        PRIVACY_VERSION.as_bytes(),
        0o600,
    )
}

fn debug_rotation_settings(settings: &Value) -> (u64, u64) {
    let max_bytes = settings
        .get("debug_log_max_size_mb")
        .and_then(Value::as_u64)
        .filter(|size_mb| *size_mb > 0)
        .and_then(|size_mb| size_mb.checked_mul(1024 * 1024))
        .unwrap_or(DEBUG_MAX_BYTES);
    let backups = settings
        .get("debug_log_max_files")
        .and_then(Value::as_u64)
        .filter(|backups| *backups > 0)
        .unwrap_or(DEBUG_BACKUPS);
    (max_bytes, backups)
}

fn rotate_debug(dir: &Path, incoming_bytes: u64, max_bytes: u64, backups: u64) -> AppResult<()> {
    let current = dir.join(DEBUG_FILE);
    if fs::metadata(&current)
        .map(|metadata| metadata.len().saturating_add(incoming_bytes) > max_bytes)
        .unwrap_or(false)
    {
        let prefix = format!("{DEBUG_FILE}.");
        let mut retained = fs::read_dir(dir)
            .map_err(|error| format!("reading debug logs: {error}"))?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let path = entry.path();
                let suffix = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix(&prefix))?;
                if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                let index = suffix.parse::<u64>().ok()?;
                (index > 0).then_some((index, path))
            })
            .collect::<Vec<_>>();
        retained.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.0));
        for (index, path) in retained {
            if index >= backups {
                let _ = fs::remove_file(path);
            } else {
                fs::rename(path, dir.join(format!("{DEBUG_FILE}.{}", index + 1)))
                    .map_err(|error| error.to_string())?;
            }
        }
        fs::rename(&current, dir.join(format!("{DEBUG_FILE}.1")))
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn private_line(value: &str) -> String {
    redact(&crate::common::sanitize_line(value))
}
fn private_text(value: &str) -> String {
    redact(&crate::common::sanitize_text(value))
}
fn redact(value: &str) -> String {
    let output = URL.replace_all(value, "[REDACTED_URL]");
    let output = HASH.replace_all(&output, "[REDACTED_HASH]");
    let mut output = redact_paths(&output);
    redact_secrets(&mut output);
    output
}

pub(crate) fn redact_secrets(output: &mut String) {
    for prefix in [
        "api_key=",
        "token=",
        "authorization:",
        "bearer ",
        "password=",
        "secret=",
        "key=",
        "x-api-key:",
    ] {
        let mut offset = 0;
        while let Some(relative) = find_ascii_case_insensitive(&output[offset..], prefix) {
            let index = offset + relative;
            let mut value_start = skip_whitespace(output, index + prefix.len());
            if prefix == "authorization:" {
                value_start = authorization_credential_start(output, value_start);
            }
            let end = output[value_start..]
                .find(char::is_whitespace)
                .map(|length| value_start + length)
                .unwrap_or(output.len());
            if value_start == end {
                offset = index + prefix.len();
                continue;
            }
            output.replace_range(value_start..end, "[REDACTED_SECRET]");
            offset = value_start + "[REDACTED_SECRET]".len();
        }
    }
}

fn find_ascii_case_insensitive(value: &str, needle: &str) -> Option<usize> {
    value.as_bytes().windows(needle.len()).position(|window| {
        window
            .iter()
            .zip(needle.bytes())
            .all(|(actual, expected)| actual.eq_ignore_ascii_case(&expected))
    })
}

fn skip_whitespace(value: &str, mut index: usize) -> usize {
    while let Some(character) = value[index..].chars().next() {
        if !character.is_whitespace() {
            break;
        }
        index += character.len_utf8();
    }
    index
}

fn authorization_credential_start(value: &str, start: usize) -> usize {
    for scheme in ["bearer", "basic"] {
        let end = start + scheme.len();
        if value
            .get(start..end)
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(scheme))
            && value.get(end..).is_some_and(|remaining| {
                remaining.is_empty() || remaining.chars().next().is_some_and(char::is_whitespace)
            })
        {
            return skip_whitespace(value, end);
        }
    }
    start
}

fn redact_paths(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut copied_until = 0;
    for (index, _) in value.char_indices() {
        if index < copied_until || !path_starts_at(value, index) {
            continue;
        }
        let end = path_end(value, index);
        if end > index {
            output.push_str(&value[copied_until..index]);
            output.push_str("[REDACTED_PATH]");
            copied_until = end;
        }
    }
    output.push_str(&value[copied_until..]);
    output
}

fn path_starts_at(value: &str, index: usize) -> bool {
    let boundary = value[..index].chars().next_back().is_none_or(|character| {
        character.is_whitespace()
            || matches!(character, '"' | '\'' | '(' | '[' | '{' | '=' | ',' | ':')
    });
    if !boundary {
        return false;
    }
    let rest = &value[index..];
    rest.starts_with("file://")
        || rest.starts_with("~/")
        || rest.starts_with('/')
        || (rest.len() >= 3
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
            && matches!(rest.as_bytes()[2], b'/' | b'\\'))
}

fn path_end(value: &str, start: usize) -> usize {
    let mut cursor = start;
    while cursor < value.len() {
        let character = value[cursor..]
            .chars()
            .next()
            .expect("cursor remains at character boundary");
        if character.is_whitespace() {
            let next = cursor + character.len_utf8();
            if path_continues_after_space(&value[next..]) {
                cursor = next;
                continue;
            }
            break;
        }
        if character == ':'
            && ((value[start..].starts_with("file://") && cursor == start + 4)
                || (cursor == start + 1
                    && value[start..]
                        .chars()
                        .next()
                        .is_some_and(|character| character.is_ascii_alphabetic())))
        {
            cursor += character.len_utf8();
            continue;
        }
        if matches!(
            character,
            '"' | '\'' | '<' | '>' | '|' | ',' | ';' | ':' | ')' | ']' | '}'
        ) {
            break;
        }
        cursor += character.len_utf8();
    }
    cursor
}

fn path_continues_after_space(value: &str) -> bool {
    value
        .split_whitespace()
        .take(2)
        .any(|segment| segment.contains(['/', '\\', '.', '~']))
}
fn string_field<'a>(object: &'a Map<String, Value>, field: &str, fallback: &'a str) -> &'a str {
    object
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or(fallback)
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}
fn required_id(args: &Value) -> AppResult<&str> {
    args.get("id")
        .and_then(Value::as_str)
        .filter(|id| valid_id(id))
        .ok_or_else(|| "a valid log id is required".to_owned())
}
fn log_path(dir: &Path, id: &str) -> AppResult<PathBuf> {
    if !valid_id(id) {
        return Err("invalid log identifier".to_owned());
    }
    let path = dir.join(format!("{id}.json"));
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err("invalid log identifier".to_owned());
    }
    Ok(path)
}
fn safe_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned()
}
fn required_debug_name(args: &Value) -> AppResult<&str> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "debug log name is required".to_owned())?;
    if name.starts_with(DEBUG_FILE)
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
    {
        Ok(name)
    } else {
        Err("invalid debug log name".to_owned())
    }
}
pub(crate) fn parse_time(value: &str, local_zone: &LocalTimeZone) -> Option<ZonedDateTime> {
    let zone = &local_zone.zone;
    let rules = local_zone.transition_rules();
    if let Some(value) = parse_rfc3339(value) {
        return Some(local_zone.to_zoned(value.timestamp()));
    }
    let local = parse_legacy_local_time(value)?;
    if let Some(offset) = rules.recurring_local_offset(local) {
        let offset = offset?;
        let instant = offset.to_timestamp(local).ok()?;
        let mapped_zone = if zone.to_offset(instant) == offset {
            zone.clone()
        } else {
            offset.to_time_zone()
        };
        return Some(instant.to_zoned_datetime(mapped_zone));
    }
    let whole_second = local.with().subsec_nanosecond(0).build().ok()?;
    let has_explicit_transition = |boundary| rules.has_explicit_transition(boundary);
    let offset = match zone.to_ambiguous_timestamp(local).offset() {
        AmbiguousOffset::Gap { before, .. } => {
            let boundary = before.to_timestamp(whole_second).ok()?;
            // Chrono accepts the first whole second of an explicit gap.
            if has_explicit_transition(boundary) {
                let instant = before.to_timestamp(local).ok()?;
                return Some(instant.to_zoned_datetime(before.to_time_zone()));
            }
            return None;
        }
        AmbiguousOffset::Fold { .. } => return None,
        AmbiguousOffset::Unambiguous { offset } => offset,
    };
    let instant = offset.to_timestamp(local).ok()?;
    let second = offset.to_timestamp(whole_second).ok()?;
    // The combined zone can hide the final explicit transition behind its
    // POSIX footer. Check the footer-free transition table at this second.
    if has_explicit_transition(second)
        && second
            .checked_sub(1.second())
            .is_ok_and(|prior| zone.to_offset(prior) == offset)
    {
        return None;
    }
    let next_second = second.checked_add(1.second()).unwrap_or(Timestamp::MAX);
    if let Some(transition) = zone.preceding(next_second).next() {
        let boundary = transition.timestamp();
        let before = zone.to_offset(boundary.checked_sub(1.second()).ok()?);
        // Chrono rejects the trailing second of a fold.
        let change = i64::from(before.seconds()) - i64::from(offset.seconds());
        if change > 0 && second.as_second() == boundary.as_second() + change {
            return None;
        }
    }
    Some(instant.to_zoned_datetime(zone.clone()))
}

/// Whether `value` is a local clock time without an offset that the zone
/// skipped. `parse_time` accepts the first second of such a gap, as Chrono
/// did; a caller that must not act on a time that never happened checks this
/// as well.
pub(crate) fn is_skipped_local_time(value: &str, local_zone: &LocalTimeZone) -> bool {
    parse_rfc3339(value).is_none()
        && parse_legacy_local_time(value).is_some_and(|local| {
            matches!(
                local_zone.zone.to_ambiguous_timestamp(local).offset(),
                AmbiguousOffset::Gap { .. }
            )
        })
}

fn parse_legacy_local_time(value: &str) -> Option<DateTime> {
    parse_naive_timestamp(value).or_else(|| parse_naive_date(value).map(|date| date.at(0, 0, 0, 0)))
}

fn now_iso() -> String {
    format_rfc3339(&Timestamp::now().to_zoned_datetime(TimeZone::UTC))
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}
fn level_rank(level: &str) -> u8 {
    match level {
        "DEBUG" => 0,
        "INFO" => 1,
        "WARNING" | "WARN" => 2,
        "ERROR" => 3,
        _ => 2,
    }
}
fn restrict_dir(path: &Path) -> AppResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
fn restrict_file(path: &Path) -> AppResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::resolve_time_zone;
    use jiff::civil::date;

    #[test]
    fn only_virustotal_entries_keep_a_bare_file_name_and_valid_hash() {
        let directory = tempfile::tempdir().unwrap();
        let ctx = Context::with_paths(crate::common::Paths {
            home: directory.path().to_owned(),
            config_dir: directory.path().join("config"),
            data_dir: directory.path().join("data"),
        })
        .unwrap();
        let hash = "AB".repeat(32);
        let saved = save(
            &ctx,
            json!({"type": "virustotal", "status": "clean", "summary": "s",
                   "path": "/home/user/a.exe", "file_name": "a.exe", "sha256": hash}),
        )
        .unwrap();
        assert_eq!(saved["file_name"], "a.exe");
        assert_eq!(saved["sha256"], "ab".repeat(32));
        assert_eq!(saved["path"], Value::Null);
        let reread = get(&ctx, &json!({"id": saved["id"]})).unwrap();
        assert_eq!(reread["file_name"], "a.exe");
        assert_eq!(reread["sha256"], "ab".repeat(32));

        for entry in [
            json!({"type": "virustotal", "file_name": "/home/user/a.exe", "sha256": "z".repeat(64)}),
            json!({"type": "virustotal", "file_name": "dir\\a.exe", "sha256": "ab".repeat(16)}),
            json!({"type": "scan", "file_name": "a.exe", "sha256": "ab".repeat(32)}),
        ] {
            let saved = save(&ctx, entry).unwrap();
            assert!(saved.get("file_name").is_none(), "{saved}");
            assert!(saved.get("sha256").is_none(), "{saved}");
        }
    }

    #[test]
    fn parse_time_interprets_offset_and_historical_local_formats() {
        let berlin = resolve_time_zone("Europe/Berlin").unwrap();
        for (input, expected) in [
            ("2026-03-29T00:30:00-04:00", "2026-03-29T04:30:00Z"),
            (
                "2026-03-29T03:30:00.12345678912",
                "2026-03-29T01:30:00.123456789Z",
            ),
            ("2026-03-29", "2026-03-28T23:00:00Z"),
            ("2026-10-25T02:30:00+02:00", "2026-10-25T00:30:00Z"),
            ("2026-10-25T02:30:00+01:00", "2026-10-25T01:30:00Z"),
        ] {
            let local = parse_time(input, &berlin).unwrap();
            assert_eq!(local.time_zone(), &berlin.zone);
            assert_eq!(local.timestamp(), expected.parse::<Timestamp>().unwrap());
        }
    }

    // Chrono 0.4.45 puts zero-based day 365 of a common year on 1 January of
    // the next year. Expected offsets come from chrono's Local (#431).
    fn assert_chrono_offsets(rule: &str, cases: &[(&str, i32)]) {
        let zone = resolve_time_zone(rule).unwrap();
        for &(input, expected) in cases {
            let local = parse_time(input, &zone).unwrap();
            assert_eq!(local.offset().seconds(), expected, "{rule} at {input}");
            assert_eq!(local.timestamp(), input.parse::<Timestamp>().unwrap());
        }
    }

    #[test]
    fn direct_tz_day_365_ends_dst_on_new_year_from_day_0() {
        assert_chrono_offsets(
            "STD0DST-1,0/0,365/0",
            &[
                ("2024-12-30T22:59:59Z", 3600),
                ("2024-12-30T23:00:00Z", 0),
                ("2025-12-31T22:59:59Z", 3600),
                ("2025-12-31T23:00:00Z", 0),
                ("2026-01-01T00:00:00Z", 3600),
            ],
        );
    }

    #[test]
    fn direct_tz_day_365_ends_dst_on_new_year_from_day_100() {
        assert_chrono_offsets(
            "STD0DST-1,100/0,365/0",
            &[
                ("2024-12-30T22:59:59Z", 3600),
                ("2024-12-30T23:00:00Z", 0),
                ("2025-12-31T22:59:59Z", 3600),
                ("2025-12-31T23:00:00Z", 0),
                ("2026-01-01T10:00:00Z", 0),
            ],
        );
    }

    #[test]
    fn direct_tz_day_365_keeps_dst_into_new_year_morning() {
        assert_chrono_offsets(
            "STD0DST-1,M3.2.0,365/12",
            &[
                ("2024-12-31T10:59:59Z", 3600),
                ("2024-12-31T11:00:00Z", 0),
                ("2026-01-01T00:00:00Z", 3600),
                ("2026-01-01T10:00:00Z", 3600),
                ("2026-01-01T10:59:59Z", 3600),
                ("2026-01-01T11:00:00Z", 0),
            ],
        );
    }

    #[test]
    fn direct_tz_rule_rounds_fractional_seconds_down_before_1970() {
        assert_chrono_offsets(
            "STD0DST-1,100/0,365/0",
            &[
                ("1967-04-10T23:59:59.500Z", 0),
                ("1967-04-11T00:00:00Z", 3600),
            ],
        );
    }

    #[test]
    fn statistics_cutoff_uses_local_offset_of_the_start() {
        let zone = resolve_time_zone("STD0DST-1,0/0,365/0").unwrap();
        let now = parse_time("2025-12-31T23:00:00Z", &zone).unwrap();
        let (_, start) = timeframe("day", &now, &zone).unwrap();
        assert_eq!(format_rfc3339(&start.unwrap()), "2025-12-31T00:00:00+01:00");
    }

    #[test]
    fn parse_time_rejects_dst_gaps_and_ambiguous_local_times() {
        let berlin = resolve_time_zone("Europe/Berlin").unwrap();
        assert!(parse_time("2026-03-29T02:30:00", &berlin).is_none());
        assert!(parse_time("2026-10-25T02:30:00", &berlin).is_none());
    }

    #[test]
    fn statistics_cutoff_uses_elapsed_hours_across_dst() {
        let berlin = resolve_time_zone("Europe/Berlin").unwrap();
        for (now, expected) in [
            ("2026-03-29T12:30:00", "2026-03-28T11:30:00+01:00"),
            ("2026-10-25T12:30:00", "2026-10-24T13:30:00+02:00"),
        ] {
            let now = parse_time(now, &berlin).unwrap();
            let (_, start) = timeframe("day", &now, &berlin).unwrap();
            assert_eq!(format_rfc3339(&start.unwrap()), expected);
        }
    }

    #[test]
    fn monthly_trend_buckets_follow_local_dates_across_dst_and_month_boundaries() {
        let berlin = resolve_time_zone("Europe/Berlin").unwrap();
        let today = parse_time("2026-04-02T08:00:00", &berlin).unwrap().date();
        let mut scans = BTreeMap::<Date, (u64, u64)>::new();
        for (input, threats) in [
            ("2026-03-27T22:59:59Z", 64), // March 27 locally, prior bucket.
            ("2026-03-27T23:00:00Z", 1),  // March 28 locally, bucket start.
            ("2026-03-29T01:00:00Z", 2),  // First instant after the DST gap.
            ("2026-03-30T21:59:59Z", 4),  // March 30 locally, bucket end.
            ("2026-03-30T22:00:00Z", 8),  // March 31 locally, next bucket.
            ("2026-03-31T22:00:00Z", 16), // April 1 locally, same bucket.
            ("2026-04-02T22:00:00Z", 32), // April 3 locally, outside the range.
        ] {
            let date = parse_time(input, &berlin).unwrap().date();
            let bucket = scans.entry(date).or_default();
            bucket.0 += 1;
            bucket.1 += threats;
        }
        let trends = trend_data(&scans, Some(date(2026, 3, 27)), "month", today);
        assert_eq!(trends.len(), 10);
        assert_eq!(
            trends[0],
            json!({"date": "2026-03-04", "scans": 0, "threats": 0})
        );
        assert_eq!(
            trends[7],
            json!({"date": "2026-03-25", "scans": 1, "threats": 64})
        );
        assert_eq!(
            trends[8],
            json!({"date": "2026-03-28", "scans": 3, "threats": 7})
        );
        assert_eq!(
            trends[9],
            json!({"date": "2026-03-31", "scans": 2, "threats": 24})
        );
    }
}
