use crate::common::{atomic_write, is_flatpak, local_now, Context};
use crate::{host, AppResult};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const SYSTEM_PATH_PREFIXES: [&str; 4] = ["/etc/", "/usr/", "/var/", "/opt/"];
const CLAMD_SIZE_DIRECTIVES: [&str; 3] = ["MaxFileSize", "MaxScanSize", "OnAccessMaxFileSize"];

static AUTHORIZED_DOCUMENTS: LazyLock<Mutex<BTreeMap<PathBuf, ConfigDocument>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
// `.conf` files picked in the native file dialog during this session.
static CHOSEN_CONFIG_PATHS: LazyLock<Mutex<BTreeSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));
const BOOLEAN_DIRECTIVES: &[&str] = &[
    "LogVerbose",
    "LogSyslog",
    "LogTime",
    "LogRotate",
    "Foreground",
    "ScanArchive",
    "ScanPDF",
    "ScanHTML",
    "ScanMail",
    "ScanOLE2",
    "ScanPE",
    "ScanELF",
    "ScanSWF",
    "DetectPUA",
    "AlertBrokenExecutables",
    "FollowDirectorySymlinks",
    "FollowFileSymlinks",
    "CrossFilesystems",
    "ScriptedUpdates",
    "OnAccessPrevention",
    "OnAccessExtraScanning",
    "OnAccessDenyOnError",
    "OnAccessDisableDDD",
    "OnAccessExcludeRootUID",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfigKind {
    Clamd,
    Freshclam,
    Onaccess,
}

impl ConfigKind {
    fn parse(value: &str) -> AppResult<Self> {
        match value {
            "clamd" => Ok(Self::Clamd),
            "freshclam" => Ok(Self::Freshclam),
            "onaccess" => Ok(Self::Onaccess),
            _ => Err(format!("Unknown configuration kind: {value}")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Clamd => "clamd",
            Self::Freshclam => "freshclam",
            Self::Onaccess => "onaccess",
        }
    }

    fn settings_key(self) -> &'static str {
        match self {
            Self::Freshclam => "freshclam_conf_path",
            Self::Clamd | Self::Onaccess => "clamd_conf_path",
        }
    }

    /// Where the configured path led when it was saved, after symlinks.
    fn target_settings_key(self) -> &'static str {
        match self {
            Self::Freshclam => "freshclam_conf_target",
            Self::Clamd | Self::Onaccess => "clamd_conf_target",
        }
    }

    fn resolved_kind(self) -> Self {
        match self {
            Self::Onaccess => Self::Clamd,
            other => other,
        }
    }
}

#[derive(Clone, Debug)]
struct ConfigDocument {
    raw_lines: Vec<String>,
    values: BTreeMap<String, Vec<String>>,
    line_numbers: BTreeMap<String, Vec<usize>>,
    key_order: Vec<String>,
    encoding: &'static str,
}

impl ConfigDocument {
    fn parse(bytes: &[u8]) -> Self {
        let (content, encoding) = match std::str::from_utf8(bytes) {
            Ok(content) => (content.to_owned(), "utf-8"),
            Err(_) => (
                bytes.iter().map(|byte| char::from(*byte)).collect(),
                "latin-1",
            ),
        };
        let raw_lines = content
            .split_inclusive('\n')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut values = BTreeMap::<String, Vec<String>>::new();
        let mut line_numbers = BTreeMap::<String, Vec<usize>>::new();
        let mut key_order = Vec::new();
        for (index, raw) in raw_lines.iter().enumerate() {
            let stripped = raw.trim();
            if stripped.is_empty() || stripped.starts_with('#') {
                continue;
            }
            let mut pieces = stripped.splitn(2, char::is_whitespace);
            let key = pieces.next().unwrap_or_default().to_owned();
            let value = pieces.next().unwrap_or_default().trim().to_owned();
            if !values.contains_key(&key) {
                key_order.push(key.clone());
            }
            values.entry(key.clone()).or_default().push(value);
            line_numbers.entry(key).or_default().push(index);
        }
        Self {
            raw_lines,
            values,
            line_numbers,
            key_order,
            encoding,
        }
    }

    fn values_json(&self) -> Value {
        let values = self
            .values
            .iter()
            .map(|(key, entries)| {
                (
                    key.clone(),
                    Value::Array(entries.iter().cloned().map(Value::String).collect()),
                )
            })
            .collect::<Map<String, Value>>();
        Value::Object(values)
    }

    fn replace_values(&self, proposed: BTreeMap<String, Vec<String>>) -> Self {
        let mut updated = self.clone();
        let existing = updated.values.keys().cloned().collect::<Vec<_>>();
        for key in existing {
            if !proposed.contains_key(&key) {
                for line in updated.line_numbers.get(&key).into_iter().flatten() {
                    retain_line_ending(&mut updated.raw_lines[*line], "");
                }
                updated.values.remove(&key);
                updated.line_numbers.remove(&key);
            }
        }
        for (key, entries) in proposed {
            let old_lines = updated.line_numbers.remove(&key).unwrap_or_default();
            if entries.is_empty() {
                for line in old_lines {
                    retain_line_ending(&mut updated.raw_lines[line], "");
                }
                updated.values.remove(&key);
                continue;
            }
            if !updated.key_order.iter().any(|known| known == &key) {
                updated.key_order.push(key.clone());
            }
            let mut new_lines = Vec::new();
            for (index, value) in entries.iter().enumerate() {
                if let Some(line) = old_lines.get(index) {
                    if self.values.get(&key).and_then(|values| values.get(index)) != Some(value) {
                        retain_line_ending(
                            &mut updated.raw_lines[*line],
                            &render_directive(&key, value),
                        );
                    }
                    new_lines.push(*line);
                } else {
                    new_lines.push(usize::MAX);
                }
            }
            for stale in old_lines.iter().skip(entries.len()) {
                retain_line_ending(&mut updated.raw_lines[*stale], "");
            }
            updated.values.insert(key.clone(), entries);
            updated.line_numbers.insert(key, new_lines);
        }
        updated
    }

    fn normalize_size_units(&mut self) -> bool {
        let mut changed = false;
        for directive in CLAMD_SIZE_DIRECTIVES {
            let Some(entries) = self.values.get(directive) else {
                continue;
            };
            if !entries.iter().any(|value| {
                let trimmed = value.trim();
                trimmed.parse::<u64>().is_ok_and(|size| size > 0)
            }) {
                continue;
            }
            let normalized = entries
                .iter()
                .map(|value| normalize_size_value(value))
                .collect();
            self.apply_entries(directive, normalized);
            changed = true;
        }
        changed
    }

    fn apply_entries(&mut self, key: &str, entries: Vec<String>) {
        let old_lines = self.line_numbers.remove(key).unwrap_or_default();
        let mut new_lines = Vec::new();
        for (index, value) in entries.iter().enumerate() {
            let rendered = render_directive(key, value);
            if let Some(line) = old_lines.get(index) {
                if self.values.get(key).and_then(|values| values.get(index)) != Some(value) {
                    retain_line_ending(&mut self.raw_lines[*line], &rendered);
                }
                new_lines.push(*line);
            } else {
                new_lines.push(usize::MAX);
            }
        }
        for stale in old_lines.iter().skip(entries.len()) {
            retain_line_ending(&mut self.raw_lines[*stale], "");
        }
        if entries.is_empty() {
            self.values.remove(key);
        } else {
            if !self.key_order.iter().any(|known| known == key) {
                self.key_order.push(key.to_owned());
            }
            self.values.insert(key.to_owned(), entries);
            self.line_numbers.insert(key.to_owned(), new_lines);
        }
    }

    fn serialize(&self) -> String {
        let mut content = self.raw_lines.concat();
        let mut additions = Vec::new();
        for key in &self.key_order {
            let Some(values) = self.values.get(key) else {
                continue;
            };
            let locations = self.line_numbers.get(key).cloned().unwrap_or_default();
            for (index, value) in values.iter().enumerate() {
                if locations.get(index).copied() == Some(usize::MAX) {
                    additions.push(render_directive(key, value));
                }
            }
        }
        if !additions.is_empty() {
            let ending = self
                .raw_lines
                .iter()
                .map(|line| line_ending(line))
                .find(|ending| !ending.is_empty())
                .unwrap_or("\n");
            if !content.is_empty() && !content.ends_with('\n') {
                content.push_str(ending);
            }
            if self
                .raw_lines
                .last()
                .is_some_and(|last| !last.trim().is_empty())
            {
                content.push_str(ending);
            }
            for addition in additions {
                content.push_str(&addition);
                content.push_str(ending);
            }
        }
        content
    }

    fn encode(&self, content: &str) -> AppResult<Vec<u8>> {
        if self.encoding == "utf-8" {
            return Ok(content.as_bytes().to_vec());
        }
        content
            .chars()
            .map(|character| {
                u8::try_from(character as u32).map_err(|_| {
                    "Configuration contains characters that cannot be encoded as Latin-1".to_owned()
                })
            })
            .collect()
    }
}

fn line_ending(line: &str) -> &'static str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

fn retain_line_ending(line: &mut String, updated: &str) {
    let ending = line_ending(line);
    line.clear();
    line.push_str(updated);
    line.push_str(ending);
}

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_config_round_trip(bytes: &[u8]) {
    let document = ConfigDocument::parse(bytes);
    let encoded = document
        .encode(&document.serialize())
        .expect("original encoding");
    assert_eq!(encoded, bytes);
    let reparsed = ConfigDocument::parse(&encoded);
    assert_eq!(document.values, reparsed.values);
    assert_eq!(document.key_order, reparsed.key_order);
}

#[derive(Debug)]
struct Proposal {
    kind: ConfigKind,
    path: PathBuf,
    /// Where the path led when it was checked, kept as the saved target.
    target: Option<PathBuf>,
    document: Option<ConfigDocument>,
    content: String,
    encoded: Vec<u8>,
    changed: bool,
}

#[derive(Clone, Debug)]
struct ConfigOutcome {
    kind: ConfigKind,
    path: PathBuf,
    target: Option<PathBuf>,
    changed: bool,
    written: bool,
    error: Option<String>,
}

impl ConfigOutcome {
    fn value(&self) -> Value {
        json!({
            "kind": self.kind.as_str(),
            "path": self.path,
            "changed": self.changed,
            "written": self.written,
            "error": self.error,
        })
    }
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "detect" => detect(ctx, args),
        "load" => load(ctx, args),
        "read_authorized" => read_authorized(ctx, args),
        "validate" => validate(ctx, args),
        "needs_elevation" => needs_elevation_check(ctx, args),
        "save" => save(ctx, args, false),
        "apply" => save(ctx, args, true),
        _ => Err(format!("Unknown config action: {action}")),
    }
}

/// Read-only probe so the frontend can decide, before proposing a write,
/// whether persisting a given destination would require the privileged
/// helper (pkexec). Used to flush drafts that are safely user-writable the
/// moment a settings section is left, while deferring anything that would
/// prompt for authorization to an explicit batched apply (Save button or
/// closing Preferences) so navigating between sections never triggers an
/// unexpected authorization prompt. Performs no write of its own.
fn needs_elevation_check(ctx: &Context, args: Value) -> AppResult<Value> {
    let object = object(args)?;
    let path = config_path(ctx, &required_string(&object, "path")?)?;
    Ok(json!({ "needs_elevation": needs_elevation(&path) }))
}

fn detect(ctx: &Context, args: Value) -> AppResult<Value> {
    let object = object(args)?;
    let kind = ConfigKind::parse(required_string(&object, "kind")?.as_str())?;
    let path = match optional_string(&object, "path")? {
        Some(path) => Some(config_path(ctx, &path)?),
        None => configured_path(ctx, kind)
            .ok()
            .flatten()
            .or_else(|| detected_path(kind))
            .map(PathBuf::from),
    };
    let Some(path) = path else {
        return Ok(
            json!({"kind": kind.as_str(), "path": Value::Null, "exists": false, "readable": false}),
        );
    };
    if let Err(error) = config_path(ctx, &path.to_string_lossy()) {
        return Ok(json!({
            "kind": kind.as_str(),
            "path": path,
            "exists": false,
            "readable": false,
            "error": error,
        }));
    }
    let exists = host::config_file_exists(path.to_string_lossy().as_ref());
    let read = if exists {
        read_config_bytes(ctx, &path)
    } else {
        Err(crate::i18n::translate(ctx, "Configuration file not found"))
    };
    Ok(json!({
        "kind": kind.as_str(),
        "path": path,
        "exists": exists,
        "readable": read.is_ok(),
        "error": read.err(),
    }))
}

fn load(ctx: &Context, args: Value) -> AppResult<Value> {
    let object = object(args)?;
    let kind = ConfigKind::parse(required_string(&object, "kind")?.as_str())?;
    let path = match optional_string(&object, "path")? {
        Some(path) => Some(config_path(ctx, &path)?),
        None => configured_path(ctx, kind)
            .ok()
            .flatten()
            .or_else(|| detected_path(kind))
            .map(PathBuf::from),
    };
    let Some(path) = path else {
        return Ok(
            json!({"kind": kind.as_str(), "path": Value::Null, "values": {}, "readable": false, "needs_size_unit_migration": false, "error": crate::i18n::translate(ctx, "Configuration file not found")}),
        );
    };
    // A stored path the rules refuse is shown as unreadable, so the person can
    // pick the file again or detect it.
    let path = match config_path(ctx, &path.to_string_lossy()) {
        Ok(path) => path,
        Err(error) => {
            return Ok(json!({
                "kind": kind.as_str(),
                "path": path,
                "values": {},
                "readable": false,
                "needs_size_unit_migration": false,
                "error": error,
            }))
        }
    };
    let managed = managed_by(&path);
    match read_config_bytes(ctx, &path) {
        Ok(bytes) => {
            let mut document = ConfigDocument::parse(&bytes);
            // A managed file is shown as read, since it is never rewritten here.
            let needs_size_unit_migration =
                if kind.resolved_kind() == ConfigKind::Clamd && managed.is_none() {
                    document.normalize_size_units()
                } else {
                    false
                };
            Ok(json!({
                "kind": kind.as_str(),
                "path": path,
                "values": document.values_json(),
                "readable": true,
                "encoding": document.encoding,
                "needs_size_unit_migration": needs_size_unit_migration,
                "managed_by": managed,
            }))
        }
        Err(error) => Ok(json!({
            "kind": kind.as_str(),
            "path": path,
            "values": {},
            "readable": false,
            "needs_size_unit_migration": false,
            "error": error,
            "managed_by": managed,
        })),
    }
}

fn read_authorized(ctx: &Context, args: Value) -> AppResult<Value> {
    let object = object(args)?;
    let path = absolute_path(&required_string(&object, "path")?)?;
    // This operation is intentionally the only config entry point that can request pkexec.
    let bytes = crate::privileged::read_config(ctx, &path)?;
    let document = ConfigDocument::parse(&bytes);
    cache_authorized_document(path.clone(), document.clone());
    let mut display_document = document;
    let needs_size_unit_migration =
        managed_by(&path).is_none() && display_document.normalize_size_units();
    Ok(json!({
        "path": path,
        "values": display_document.values_json(),
        "readable": true,
        "encoding": display_document.encoding,
        "needs_size_unit_migration": needs_size_unit_migration,
        "authorized": true,
    }))
}

fn validate(ctx: &Context, args: Value) -> AppResult<Value> {
    let object = object(args)?;
    let kind = ConfigKind::parse(required_string(&object, "kind")?.as_str())?;
    let values = values(&object)?;
    let errors = validate_values(ctx, kind, &values);
    Ok(json!({"valid": errors.is_empty(), "errors": errors}))
}

fn save(ctx: &Context, args: Value, apply_schedule: bool) -> AppResult<Value> {
    let object = object(args)?;
    let mut proposals = prepare_proposals(ctx, &object)?;
    let schedule = optional_object(&object, "schedule")?
        .map(|schedule| {
            crate::scheduler::normalize_schedule(&Value::Object(schedule)).map_err(|error| {
                crate::i18n::translate(ctx, "Invalid scheduled scan configuration: {error}")
                    .replace("{error}", &error)
            })
        })
        .transpose()?;
    let path_selection_changed = proposals.iter().any(|proposal| {
        configured_path(ctx, proposal.kind)
            .ok()
            .flatten()
            .as_deref()
            != Some(proposal.path.to_string_lossy().as_ref())
    });
    let mut outcomes = proposals
        .iter()
        .map(|proposal| ConfigOutcome {
            kind: proposal.kind,
            path: proposal.path.clone(),
            target: proposal.target.clone(),
            changed: proposal.changed,
            written: !proposal.changed,
            error: None,
        })
        .collect::<Vec<_>>();
    let mut durable_groups = Vec::<String>::new();
    let mut failures = Vec::<Value>::new();

    for proposal in proposals.iter().filter(|proposal| proposal.changed) {
        backup_config(&proposal.path);
    }

    let mut direct = Vec::new();
    let mut protected = Vec::new();
    for (index, proposal) in proposals.iter().enumerate() {
        if !proposal.changed {
            continue;
        }
        if needs_elevation(&proposal.path) {
            if let Err(error) = crate::privileged::validate_destination(&proposal.path) {
                outcomes[index].error = Some(error.clone());
                failures.push(failure("clamav_configs", &error, Some(&proposal.path)));
            } else {
                protected.push(index);
            }
        } else {
            direct.push(index);
        }
    }

    let mut direct_failed = !failures.is_empty();
    if !direct_failed {
        for position in 0..direct.len() {
            let index = direct[position];
            let proposal = &proposals[index];
            match write_direct(ctx, &proposal.path, &proposal.encoded) {
                Ok(()) => outcomes[index].written = true,
                Err(error) => {
                    outcomes[index].error = Some(error.clone());
                    failures.push(failure("clamav_configs", &error, Some(&proposal.path)));
                    direct_failed = true;
                    for skipped in direct.iter().skip(position + 1) {
                        let message = crate::i18n::translate(
                            ctx,
                            "Not attempted because an earlier direct configuration write failed",
                        );
                        outcomes[*skipped].error = Some(message.to_owned());
                        failures.push(failure(
                            "clamav_configs",
                            &message,
                            Some(&proposals[*skipped].path),
                        ));
                    }
                    break;
                }
            }
        }
    }

    let mut privileged_write_failed = false;
    if !direct_failed && !protected.is_empty() {
        let staged = protected
            .iter()
            .map(|index| {
                let proposal = &proposals[*index];
                crate::privileged::stage_config(&proposal.encoded, &proposal.path)
            })
            .collect::<AppResult<Vec<_>>>();
        match staged.and_then(|writes| crate::privileged::write_staged_configs(ctx, &writes)) {
            Ok(result) => {
                for index in protected {
                    let path = &proposals[index].path;
                    if result.applied_paths.iter().any(|applied| applied == path) {
                        outcomes[index].written = true;
                    } else {
                        privileged_write_failed = true;
                        let error = result
                            .failures
                            .iter()
                            .find(|failure| failure.destination == *path)
                            .map(|failure| failure.message.clone())
                            .unwrap_or_else(|| {
                                crate::i18n::translate(ctx, "Protected configuration write failed")
                            });
                        outcomes[index].error = Some(error.clone());
                        failures.push(failure("clamav_configs", &error, Some(path)));
                    }
                }
            }
            Err(error) => {
                privileged_write_failed = true;
                for index in protected {
                    outcomes[index].error = Some(error.clone());
                    failures.push(failure(
                        "clamav_configs",
                        &error,
                        Some(&proposals[index].path),
                    ));
                }
            }
        }
    } else if direct_failed {
        for index in protected {
            let error = crate::i18n::translate(
                ctx,
                "Not attempted because an earlier direct configuration write failed",
            );
            outcomes[index].error = Some(error.clone());
            failures.push(failure(
                "clamav_configs",
                &error,
                Some(&proposals[index].path),
            ));
        }
    }

    for (proposal, outcome) in proposals.iter_mut().zip(&outcomes) {
        if outcome.changed && outcome.written {
            if let Some(document) = proposal.document.take() {
                cache_authorized_document(outcome.path.clone(), document);
            }
        }
    }
    if outcomes
        .iter()
        .any(|outcome| outcome.written && outcome.changed)
    {
        durable_groups.push("clamav_configs".to_owned());
    }

    let mut config_paths_durable = false;
    let mut successful_paths = outcomes
        .iter()
        .filter(|outcome| outcome.error.is_none())
        .map(|outcome| {
            (
                outcome.kind.settings_key().to_owned(),
                Value::String(outcome.path.to_string_lossy().into_owned()),
            )
        })
        .collect::<Map<String, Value>>();
    let config_path_keys = successful_paths.keys().cloned().collect::<Vec<_>>();
    for outcome in outcomes.iter().filter(|outcome| outcome.error.is_none()) {
        let target = outcome
            .target
            .as_ref()
            // A target that is not valid UTF-8 cannot be stored exactly, so none is.
            .and_then(|target| target.to_str())
            .map(|target| Value::String(target.to_owned()))
            .unwrap_or(Value::Null);
        successful_paths.insert(outcome.kind.target_settings_key().to_owned(), target);
    }
    if outcomes.iter().any(|outcome| {
        outcome.kind.resolved_kind() == ConfigKind::Clamd && outcome.changed && outcome.written
    }) {
        successful_paths.insert(
            "clamd_size_limit_unit_migration_done".to_owned(),
            Value::Bool(true),
        );
    }
    if !successful_paths.is_empty() {
        match ctx.update_settings(Value::Object(successful_paths)) {
            Ok(_) => {
                config_paths_durable = true;
                durable_groups.push("config_paths".to_owned());
            }
            Err(error) => {
                let message =
                    crate::i18n::translate(ctx, "Cannot save configuration paths: {error}")
                        .replace("{error}", &error);
                failures.push(failure("config_paths", &message, None));
            }
        }
    }

    if let Some(schedule) = schedule {
        let schedule_value = serde_json::to_value(&schedule).map_err(|error| error.to_string())?;
        let settings_patch = schedule_settings(
            schedule_value
                .as_object()
                .ok_or_else(|| "Normalized schedule is not an object".to_owned())?,
        )?;
        if apply_schedule {
            match crate::scheduler::apply(ctx, &schedule) {
                Ok(scheduler_result) => {
                    let scheduler_success = scheduler_result
                        .get("success")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let scheduler_durable = scheduler_result
                        .get("durable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if scheduler_success && scheduler_durable {
                        durable_groups.push("scheduler".to_owned());
                        match ctx.update_settings(Value::Object(settings_patch)) {
                            Ok(_) => durable_groups.push("scheduled_preferences".to_owned()),
                            Err(error) => {
                                let message = crate::i18n::translate(
                                    ctx,
                                    "Cannot save scheduled scan preferences: {error}",
                                )
                                .replace("{error}", &error);
                                failures.push(failure("scheduled_preferences", &message, None));
                            }
                        }
                    } else {
                        let diagnostic = scheduler_result
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("No scheduler failure detail was provided");
                        let error = crate::i18n::translate(
                            ctx,
                            "Failed to apply scheduled scan configuration: {error}",
                        )
                        .replace("{error}", diagnostic);
                        failures.push(failure("scheduler", &error, None));
                    }
                }
                Err(error) => {
                    let message = crate::i18n::translate(
                        ctx,
                        "Failed to apply scheduled scan configuration: {error}",
                    )
                    .replace("{error}", &error);
                    failures.push(failure("scheduler", &message, None));
                }
            }
        } else {
            match ctx.update_settings(Value::Object(settings_patch)) {
                Ok(_) => durable_groups.push("scheduled_preferences".to_owned()),
                Err(error) => {
                    let message = crate::i18n::translate(
                        ctx,
                        "Cannot save scheduled scan preferences: {error}",
                    )
                    .replace("{error}", &error);
                    failures.push(failure("scheduled_preferences", &message, None));
                }
            }
        }
    }

    let changed = outcomes.iter().any(|outcome| outcome.changed)
        || path_selection_changed
        || object.contains_key("schedule");
    let status = if failures.is_empty() {
        if changed {
            "applied"
        } else {
            "no_changes"
        }
    } else if durable_groups.is_empty() {
        "failed"
    } else {
        "partially_applied"
    };
    let manual_configurations = manual_configurations(proposals, &outcomes);

    let mut response = json!({
        "status": status,
        "privileged_write_failed": privileged_write_failed,
        "durable_groups": durable_groups,
        "failures": failures,
        "configs": outcomes.iter().map(ConfigOutcome::value).collect::<Vec<_>>(),
        "config_paths": {
            "changed": path_selection_changed,
            "durable": config_paths_durable,
            "durable_keys": if config_paths_durable { config_path_keys } else { Vec::new() },
        },
    });
    response
        .as_object_mut()
        .expect("configuration save response is an object")
        .insert(
            "manual_configurations".to_owned(),
            Value::Array(manual_configurations),
        );
    Ok(response)
}
fn prepare_proposals(ctx: &Context, arguments: &Map<String, Value>) -> AppResult<Vec<Proposal>> {
    let configs = arguments
        .get("configs")
        .and_then(Value::as_array)
        .ok_or_else(|| "config.save requires configs array".to_owned())?;
    let mut unique_paths = BTreeSet::new();
    let mut selected_paths = BTreeMap::<&str, PathBuf>::new();
    let mut proposals = Vec::new();
    for config in configs {
        let config = config
            .as_object()
            .ok_or_else(|| "Each config proposal must be an object".to_owned())?;
        let kind = ConfigKind::parse(required_string(config, "kind")?.as_str())?;
        let (path, target) = checked_config_path(ctx, &required_string(config, "path")?)?;
        if !unique_paths.insert(path.clone()) {
            return Err(crate::i18n::translate(
                ctx,
                "Configuration path appears more than once: {path}",
            )
            .replace("{path}", &path.to_string_lossy()));
        }
        if let Some(selected) = selected_paths.insert(kind.settings_key(), path.clone()) {
            if selected != path {
                return Err(crate::i18n::translate(
                    ctx,
                    "Configuration kinds sharing {setting} must use the same path",
                )
                .replace("{setting}", kind.settings_key()));
            }
        }
        let proposed_values = values(config)?;
        if let Some(error) = invalid_value_characters(ctx, &proposed_values) {
            return Err(error);
        }
        let loaded = match read_config_bytes(ctx, &path) {
            Ok(bytes) => ConfigDocument::parse(&bytes),
            Err(error) => authorized_document(&path).ok_or(error).map_err(|error| {
                crate::i18n::translate(ctx, "Cannot prepare {path}: {error}")
                    .replace("{path}", &path.to_string_lossy())
                    .replace("{error}", &error)
            })?,
        };
        let managed = managed_by(&path).is_some();
        let (proposal, content, changed) =
            proposed_document(ctx, kind, &path, &loaded, proposed_values, managed)?;
        proposals.push(Proposal {
            kind,
            path,
            target,
            encoded: proposal.encode(&content)?,
            document: Some(proposal),
            content,
            changed,
        });
    }
    Ok(proposals)
}

/// Applies the proposed values to the file as loaded. A file the host
/// manages is never rewritten: only its current values pass, compared with
/// size units normalized on both sides, so switching to it stores just the path.
fn proposed_document(
    ctx: &Context,
    kind: ConfigKind,
    path: &Path,
    loaded: &ConfigDocument,
    proposed_values: BTreeMap<String, Vec<String>>,
    managed: bool,
) -> AppResult<(ConfigDocument, String, bool)> {
    let mut proposal = loaded.replace_values(proposed_values);
    if managed {
        let mut current = loaded.clone();
        current.normalize_size_units();
        proposal.normalize_size_units();
        if proposal.serialize() != current.serialize() {
            return Err(crate::i18n::translate(
                ctx,
                // Translators: Keep NixOS and services.clamav unchanged; services.clamav is a NixOS option name.
                "NixOS manages {path}. Change services.clamav in the NixOS configuration instead.",
            )
            .replace("{path}", &path.to_string_lossy()));
        }
        return Ok((loaded.clone(), loaded.serialize(), false));
    }
    proposal.normalize_size_units();
    let errors = validate_values(ctx, kind, &proposal.values);
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    let content = proposal.serialize();
    let changed = content != loaded.serialize();
    Ok((proposal, content, changed))
}

fn manual_configurations(proposals: Vec<Proposal>, outcomes: &[ConfigOutcome]) -> Vec<Value> {
    proposals
        .into_iter()
        .zip(outcomes)
        .filter_map(|(proposal, outcome)| {
            if proposal.changed && !outcome.written {
                let mut configuration = Map::new();
                configuration.insert(
                    "path".to_owned(),
                    Value::String(proposal.path.to_string_lossy().into_owned()),
                );
                configuration.insert("content".to_owned(), Value::String(proposal.content));
                Some(Value::Object(configuration))
            } else {
                None
            }
        })
        .collect()
}

fn schedule_settings(schedule: &Map<String, Value>) -> AppResult<Map<String, Value>> {
    let aliases = [
        ("enabled", "scheduled_scans_enabled"),
        ("frequency", "schedule_frequency"),
        ("time", "schedule_time"),
        ("targets", "schedule_targets"),
        ("skip_on_battery", "schedule_skip_on_battery"),
        ("auto_quarantine", "schedule_auto_quarantine"),
        ("day_of_week", "schedule_day_of_week"),
        ("day_of_month", "schedule_day_of_month"),
    ];
    let mut patch = Map::new();
    for (input, setting) in aliases {
        if let Some(value) = schedule.get(input).or_else(|| schedule.get(setting)) {
            patch.insert(setting.to_owned(), value.clone());
        }
    }
    if patch.is_empty() {
        return Err("Schedule must include at least one schedule field".to_owned());
    }
    Ok(patch)
}

fn configured_path(ctx: &Context, kind: ConfigKind) -> AppResult<Option<String>> {
    let settings = ctx.settings()?;
    Ok(settings
        .get(kind.settings_key())
        .and_then(Value::as_str)
        .filter(|path| !path.trim().is_empty())
        .map(str::to_owned))
}

fn detected_path(kind: ConfigKind) -> Option<String> {
    match kind.resolved_kind() {
        ConfigKind::Freshclam => host::detect_freshclam_conf_path(),
        ConfigKind::Clamd | ConfigKind::Onaccess => host::detect_clamd_conf_path(),
    }
}

pub(crate) fn read_config_bytes(ctx: &Context, path: &Path) -> AppResult<Vec<u8>> {
    let read = if is_flatpak() && is_system_path(path) {
        host::read_host_bytes(path.to_string_lossy().as_ref())
    } else {
        fs::read(path).map_err(|error| error.to_string())
    };
    read.map_err(|error| {
        crate::i18n::translate(ctx, "Cannot read {path}: {error}")
            .replace("{path}", &path.to_string_lossy())
            .replace("{error}", &error)
    })
}

fn write_direct(ctx: &Context, path: &Path, content: &[u8]) -> AppResult<()> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(
                crate::i18n::translate(ctx, "Configuration is not a regular file: {path}")
                    .replace("{path}", &path.to_string_lossy()),
            );
        }
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            crate::i18n::translate(ctx, "Cannot create {path}: {error}")
                .replace("{path}", &parent.to_string_lossy())
                .replace("{error}", &error.to_string())
        })?;
    }
    let mode = fs::metadata(path)
        .map(|metadata| permissions_mode(&metadata))
        .unwrap_or(0o600);
    atomic_write(path, content, mode).map_err(|error| {
        crate::i18n::translate(ctx, "Cannot write {path}: {error}")
            .replace("{path}", &path.to_string_lossy())
            .replace("{error}", &error)
    })
}

fn backup_config(path: &Path) {
    if (is_flatpak() && is_system_path(path))
        || !fs::symlink_metadata(path)
            .map(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
            .unwrap_or(false)
    {
        return;
    }
    let suffix = local_now().strftime("%Y%m%d_%H%M%S");
    let backup = path.with_extension(format!("bak.{suffix}"));
    let _ = fs::copy(path, backup);
}

fn cache_authorized_document(path: PathBuf, document: ConfigDocument) {
    if let Ok(mut documents) = AUTHORIZED_DOCUMENTS.lock() {
        documents.insert(path, document);
    }
}

fn authorized_document(path: &Path) -> Option<ConfigDocument> {
    AUTHORIZED_DOCUMENTS.lock().ok()?.get(path).cloned()
}

fn needs_elevation(path: &Path) -> bool {
    if is_flatpak() && is_system_path(path) {
        return true;
    }
    if path.exists() {
        return fs::OpenOptions::new().write(true).open(path).is_err();
    }
    crate::privileged::validate_destination(path).is_ok()
}

/// The system that owns a configuration file ClamUI must not change. On NixOS
/// the system ClamAV files come from services.clamav, and the next activation
/// would undo a change, so ClamUI shows them read-only.
fn managed_by(path: &Path) -> Option<&'static str> {
    managed_by_on(path, crate::host::nixos_host())
}

fn managed_by_on(path: &Path, nixos: bool) -> Option<&'static str> {
    (nixos && crate::privileged::is_clamav_config_destination(path)).then_some("nixos")
}

fn is_system_path(path: &Path) -> bool {
    SYSTEM_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// Records `.conf` files the person picked in the native file dialog for a ClamAV
/// configuration, so the config actions accept them later in this session.
pub fn remember_chosen_paths<'a>(paths: impl IntoIterator<Item = &'a Path>) {
    let Ok(mut chosen) = CHOSEN_CONFIG_PATHS.lock() else {
        return;
    };
    for path in paths {
        if path.is_absolute() && has_conf_name(path) {
            chosen.insert(path.to_path_buf());
            if let Some(real) = real_location(path) {
                chosen.insert(real);
            }
        }
    }
}

/// An absolute path the config actions may read or write: a known ClamAV
/// location, the configured file, or one picked in the dialog. Where it really
/// leads, after symlinks, must be allowed too.
fn config_path(ctx: &Context, raw: &str) -> AppResult<PathBuf> {
    checked_config_path(ctx, raw).map(|(path, _)| path)
}

/// The allowed path and where it led when it was checked, or None for a file
/// the system manages.
fn checked_config_path(ctx: &Context, raw: &str) -> AppResult<(PathBuf, Option<PathBuf>)> {
    let path: PathBuf = absolute_path(raw)?.components().collect();
    match approved_target(ctx, &path) {
        Some(target) => Ok((path, target)),
        None => {
            Err("Configuration path is not a ClamAV configuration file chosen in ClamUI".to_owned())
        }
    }
}

#[cfg(test)]
fn is_allowed_config_path(ctx: &Context, path: &Path) -> bool {
    approved_target(ctx, path).is_some()
}

fn approved_target(ctx: &Context, path: &Path) -> Option<Option<PathBuf>> {
    if !is_listed_config_path(ctx, path) {
        return None;
    }
    // A file NixOS manages is read-only and never written.
    if managed_by(path).is_some() {
        return Some(None);
    }
    let real = real_location(path)?;
    (real == path || is_listed_config_path(ctx, &real) || is_saved_target(ctx, path, &real))
        .then_some(Some(real))
}

/// The configured path still leads where it led when it was saved.
fn is_saved_target(ctx: &Context, path: &Path, real: &Path) -> bool {
    let Ok(settings) = ctx.settings() else {
        return false;
    };
    [ConfigKind::Clamd, ConfigKind::Freshclam]
        .into_iter()
        .any(|kind| {
            let setting = |key: &str| settings.get(key).and_then(Value::as_str).map(Path::new);
            setting(kind.settings_key()) == Some(path)
                && setting(kind.target_settings_key()) == Some(real)
        })
}

fn is_listed_config_path(ctx: &Context, path: &Path) -> bool {
    if !has_conf_name(path)
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return false;
    }
    // Detected paths come from these known locations.
    if crate::privileged::is_clamav_config_destination(path)
        || host::CLAMD_CONFIGS
            .iter()
            .chain(host::FRESHCLAM_CONFIGS.iter())
            .any(|known| path == Path::new(known))
    {
        return true;
    }
    if [ConfigKind::Clamd, ConfigKind::Freshclam]
        .into_iter()
        .filter_map(|kind| configured_path(ctx, kind).ok().flatten())
        .any(|configured| path == Path::new(&configured))
    {
        return true;
    }
    CHOSEN_CONFIG_PATHS
        .lock()
        .map(|chosen| chosen.contains(path))
        .unwrap_or(false)
}

/// The path with every symlink resolved. For a file that does not exist yet, its
/// nearest existing folder is resolved and the rest appended. Inside Flatpak a
/// system path is resolved on the host, where it is read and written.
fn real_location(path: &Path) -> Option<PathBuf> {
    if is_flatpak() && is_system_path(path) {
        let output = host::run_host(
            "readlink",
            &[
                "-fz".to_owned(),
                "--".to_owned(),
                path.to_string_lossy().into_owned(),
            ],
            Some(10),
        )
        .ok()?;
        let resolved = nul_terminated_path(output.stdout)?;
        return (output.status.success() && resolved.is_absolute()).then_some(resolved);
    }
    if let Ok(real) = fs::canonicalize(path) {
        return Some(real);
    }
    if fs::symlink_metadata(path).is_ok() {
        // A dangling symlink leads nowhere ClamUI can check.
        return None;
    }
    let mut missing = Vec::new();
    let mut ancestor = path;
    loop {
        missing.push(ancestor.file_name()?);
        ancestor = ancestor.parent()?;
        if let Ok(real) = fs::canonicalize(ancestor) {
            return Some(
                missing
                    .iter()
                    .rev()
                    .fold(real, |real, name| real.join(name)),
            );
        }
        if fs::symlink_metadata(ancestor).is_ok() {
            return None;
        }
    }
}

/// One path terminated by a single NUL byte, taken as it is. Newlines are valid
/// in file names, so nothing else is trimmed.
fn nul_terminated_path(mut bytes: Vec<u8>) -> Option<PathBuf> {
    if bytes.pop() != Some(0) || bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

fn has_conf_name(path: &Path) -> bool {
    path.extension().and_then(|extension| extension.to_str()) == Some("conf")
        && path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| !stem.is_empty())
}

fn absolute_path(raw: &str) -> AppResult<PathBuf> {
    let path = PathBuf::from(raw);
    if raw.trim().is_empty() || !path.is_absolute() {
        return Err("Configuration path must be absolute".to_owned());
    }
    Ok(path)
}

fn values(arguments: &Map<String, Value>) -> AppResult<BTreeMap<String, Vec<String>>> {
    let source = arguments
        .get("values")
        .and_then(Value::as_object)
        .ok_or_else(|| "Configuration values must be an object".to_owned())?;
    source
        .iter()
        .map(|(key, value)| {
            if key.contains(['\r', '\n', '\0']) {
                return Err(
                    "Configuration directives cannot contain CR, LF or NUL characters".into(),
                );
            }
            if key.trim().is_empty() || key.chars().any(char::is_whitespace) {
                return Err(format!("Invalid configuration directive: {key}"));
            }
            let entries = value
                .as_array()
                .ok_or_else(|| format!("Configuration directive {key} must be a string array"))?
                .iter()
                .map(|entry| {
                    entry.as_str().map(str::to_owned).ok_or_else(|| {
                        format!("Configuration directive {key} contains a non-string value")
                    })
                })
                .collect::<AppResult<Vec<_>>>()?;
            Ok((key.clone(), entries))
        })
        .collect()
}

fn validate_values(
    ctx: &Context,
    kind: ConfigKind,
    values: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(error) = invalid_value_characters(ctx, values) {
        return vec![error];
    }
    let mut errors = Vec::new();
    for (key, entries) in values {
        for value in entries {
            if let Some(error) = validate_option(ctx, key, value) {
                errors.push(error);
            }
        }
    }
    if kind.resolved_kind() == ConfigKind::Clamd
        && values
            .get("OnAccessIncludePath")
            .is_some_and(|paths| !paths.is_empty())
        && !has_onaccess_loop_prevention(values)
    {
        errors.push(crate::i18n::translate(
            ctx,
            "On-Access scanning requires at least one loop-prevention exclusion: Exclude Username, Exclude User ID, or Exclude Root User",
        ));
    }
    errors
}

fn has_onaccess_loop_prevention(values: &BTreeMap<String, Vec<String>>) -> bool {
    values
        .get("OnAccessExcludeUname")
        .is_some_and(|entries| entries.iter().any(|entry| !entry.trim().is_empty()))
        || values.get("OnAccessExcludeUID").is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry.trim().parse::<u32>().is_ok())
        })
        || values
            .get("OnAccessExcludeRootUID")
            .is_some_and(|entries| entries.iter().any(|entry| boolean(entry) == Some(true)))
}

fn invalid_value_characters(
    ctx: &Context,
    values: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    values
        .values()
        .flatten()
        .any(|value| value.contains(['\r', '\n', '\0']))
        .then(|| {
            crate::i18n::translate(ctx, "Invalid {kind}: contains invalid characters")
                .replace("{kind}", "ClamAV")
        })
}

fn validate_option(ctx: &Context, key: &str, value: &str) -> Option<String> {
    if BOOLEAN_DIRECTIVES.contains(&key) && boolean(value).is_none() {
        return Some(
            crate::i18n::translate(ctx, "{key}: invalid boolean value: {value}")
                .replace("{key}", key)
                .replace("{value}", value),
        );
    }
    let (minimum, maximum) = match key {
        "Checks" => (Some(0), Some(50)),
        "HTTPProxyPort" | "TCPSocket" => (Some(1), Some(65535)),
        "MaxRecursion" => (Some(1), Some(100)),
        "MaxFiles" => (Some(0), Some(1_000_000)),
        "MaxThreads" => (Some(1), Some(256)),
        "MaxDirectoryRecursion"
        | "MaxPartitions"
        | "MaxIconsPE"
        | "IdleTimeout"
        | "ReadTimeout"
        | "CommandReadTimeout"
        | "SendBufTimeout"
        | "MaxScanTime" => (Some(0), None),
        "OnAccessMaxThreads" => (Some(1), Some(64)),
        "OnAccessCurlTimeout" => (Some(0), Some(3600)),
        "OnAccessRetryAttempts" => (Some(0), Some(10)),
        "OnAccessExcludeUID" => (Some(0), Some(65534)),
        _ => (None, None),
    };
    if minimum.is_some() || maximum.is_some() {
        match value.parse::<i64>() {
            Ok(number) if minimum.is_some_and(|minimum| number < minimum) => {
                return Some(
                    crate::i18n::translate(ctx, "{key}: value {value} is below minimum {minimum}")
                        .replace("{key}", key)
                        .replace("{value}", &number.to_string())
                        .replace("{minimum}", &minimum.unwrap().to_string()),
                );
            }
            Ok(number) if maximum.is_some_and(|maximum| number > maximum) => {
                return Some(
                    crate::i18n::translate(ctx, "{key}: value {value} exceeds maximum {maximum}")
                        .replace("{key}", key)
                        .replace("{value}", &number.to_string())
                        .replace("{maximum}", &maximum.unwrap().to_string()),
                );
            }
            Ok(_) => {}
            Err(_) => {
                return Some(
                    crate::i18n::translate(ctx, "{key}: not a valid integer: {value}")
                        .replace("{key}", key)
                        .replace("{value}", value),
                );
            }
        }
    }
    if is_size_directive(key) && !valid_size(value) {
        return Some(
            crate::i18n::translate(ctx, "{key}: size must start with a number: {value}")
                .replace("{key}", key)
                .replace("{value}", value),
        );
    }
    if matches!(
        key,
        "DatabaseDirectory"
            | "UpdateLogFile"
            | "LogFile"
            | "NotifyClamd"
            | "PidFile"
            | "LocalSocket"
            | "TemporaryDirectory"
    ) && value.trim().is_empty()
    {
        return Some(
            crate::i18n::translate(ctx, "{key}: path cannot be empty").replace("{key}", key),
        );
    }
    if matches!(
        key,
        "HTTPProxyServer"
            | "HTTPProxyUsername"
            | "HTTPProxyPassword"
            | "DatabaseMirror"
            | "DatabaseOwner"
            | "User"
            | "OnAccessExcludeUname"
    ) && value.trim().is_empty()
    {
        return Some(
            crate::i18n::translate(ctx, "{key}: string value cannot be empty")
                .replace("{key}", key),
        );
    }
    if matches!(key, "DatabaseCustomURL" | "PrivateMirror")
        && !value.trim().is_empty()
        && !["http://", "https://", "ftp://", "ftps://", "file://"]
            .iter()
            .any(|scheme| value.to_ascii_lowercase().starts_with(scheme))
    {
        return Some(
            crate::i18n::translate(
                ctx,
                "{key}: URL must start with http(s)://, ftp(s)://, or file://",
            )
            .replace("{key}", key),
        );
    }
    None
}

fn boolean(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn is_size_directive(key: &str) -> bool {
    matches!(
        key,
        "MaxEmbeddedPE"
            | "MaxHTMLNormalize"
            | "MaxHTMLNoTags"
            | "MaxScriptNormalize"
            | "MaxZipTypeRcg"
            | "MaxScanSize"
            | "MaxFileSize"
            | "StreamMaxLength"
            | "OnAccessMaxFileSize"
    )
}

fn valid_size(value: &str) -> bool {
    let value = value.trim();
    let Some(first) = value.chars().next() else {
        return false;
    };
    first.is_ascii_digit()
}

fn normalize_size_value(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.parse::<u64>().is_ok_and(|size| size > 0) {
        format!("{trimmed}M")
    } else {
        trimmed.to_owned()
    }
}

fn render_directive(key: &str, value: &str) -> String {
    if value.is_empty() {
        key.to_owned()
    } else {
        format!("{key} {value}")
    }
}

fn object(value: Value) -> AppResult<Map<String, Value>> {
    value
        .as_object()
        .cloned()
        .ok_or_else(|| "Configuration arguments must be an object".to_owned())
}

fn optional_object(
    arguments: &Map<String, Value>,
    key: &str,
) -> AppResult<Option<Map<String, Value>>> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("{key} must be an object")),
    }
}

fn required_string(arguments: &Map<String, Value>, key: &str) -> AppResult<String> {
    optional_string(arguments, key)?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("{key} must be a non-empty string"))
}

fn optional_string(arguments: &Map<String, Value>, key: &str) -> AppResult<Option<String>> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

fn failure(group: &str, message: &str, path: Option<&Path>) -> Value {
    json!({"group": group, "message": message, "path": path.map(|path| path.to_string_lossy().into_owned())})
}

#[cfg(unix)]
fn permissions_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn permissions_mode(_metadata: &fs::Metadata) -> u32 {
    0o600
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[test]
    fn nixos_marks_only_clamav_configuration_files_as_managed() {
        assert_eq!(
            managed_by_on(Path::new("/etc/clamav/clamd.conf"), true),
            Some("nixos")
        );
        assert_eq!(
            managed_by_on(Path::new("/etc/clamav/freshclam.conf"), true),
            Some("nixos")
        );
        assert_eq!(
            managed_by_on(Path::new("/home/user/clamd.conf"), true),
            None
        );
        assert_eq!(
            managed_by_on(Path::new("/opt/clamav/clamd.conf"), true),
            None
        );
        assert_eq!(
            managed_by_on(Path::new("/etc/clamav/clamd.conf"), false),
            None
        );
    }

    #[test]
    fn manual_configurations_preserve_native_text_for_failed_or_unconfirmed_writes() {
        let failed_path = PathBuf::from("/etc/clamav/freshclam.conf");
        let failed_document = ConfigDocument::parse(
            b"# Preserve this native comment\nFutureClamavOption original\nDatabaseMirror first.example\n\nDatabaseMirror second.example\n",
        )
        .replace_values(BTreeMap::from([
            (
                "FutureClamavOption".to_owned(),
                vec!["retained".to_owned()],
            ),
            (
                "DatabaseMirror".to_owned(),
                vec!["first.example".to_owned(), "replacement.example".to_owned()],
            ),
        ]));
        let failed_content = failed_document.serialize();

        let unconfirmed_document = ConfigDocument::parse(b"Checks 12\n").replace_values(
            BTreeMap::from([("Checks".to_owned(), vec!["24".to_owned()])]),
        );
        let unconfirmed_content = unconfirmed_document.serialize();
        let written_document = ConfigDocument::parse(b"MaxThreads 2\n").replace_values(
            BTreeMap::from([("MaxThreads".to_owned(), vec!["4".to_owned()])]),
        );
        let written_content = written_document.serialize();
        let unchanged_document = ConfigDocument::parse(b"Checks 12\n");
        let unchanged_content = unchanged_document.serialize();

        let configurations = manual_configurations(
            vec![
                Proposal {
                    kind: ConfigKind::Freshclam,
                    path: failed_path.clone(),
                    target: None,
                    document: Some(failed_document),
                    encoded: failed_content.as_bytes().to_vec(),
                    content: failed_content,
                    changed: true,
                },
                Proposal {
                    kind: ConfigKind::Clamd,
                    path: PathBuf::from("/etc/clamav/clamd-unconfirmed.conf"),
                    target: None,
                    document: Some(unconfirmed_document),
                    encoded: unconfirmed_content.as_bytes().to_vec(),
                    content: unconfirmed_content,
                    changed: true,
                },
                Proposal {
                    kind: ConfigKind::Clamd,
                    path: PathBuf::from("/etc/clamav/clamd.conf"),
                    target: None,
                    document: Some(written_document),
                    encoded: written_content.as_bytes().to_vec(),
                    content: written_content,
                    changed: true,
                },
                Proposal {
                    kind: ConfigKind::Onaccess,
                    path: PathBuf::from("/etc/clamav/onaccess.conf"),
                    target: None,
                    document: Some(unchanged_document),
                    encoded: unchanged_content.as_bytes().to_vec(),
                    content: unchanged_content,
                    changed: false,
                },
            ],
            &[
                ConfigOutcome {
                    kind: ConfigKind::Freshclam,
                    path: failed_path.clone(),
                    target: None,
                    changed: true,
                    written: false,
                    error: Some(
                        "privileged helper failed; earlier replacements may have succeeded"
                            .to_owned(),
                    ),
                },
                ConfigOutcome {
                    kind: ConfigKind::Clamd,
                    path: PathBuf::from("/etc/clamav/clamd-unconfirmed.conf"),
                    target: None,
                    changed: true,
                    written: false,
                    error: None,
                },
                ConfigOutcome {
                    kind: ConfigKind::Clamd,
                    path: PathBuf::from("/etc/clamav/clamd.conf"),
                    target: None,
                    changed: true,
                    written: true,
                    error: None,
                },
                ConfigOutcome {
                    kind: ConfigKind::Onaccess,
                    path: PathBuf::from("/etc/clamav/onaccess.conf"),
                    target: None,
                    changed: false,
                    written: true,
                    error: None,
                },
            ],
        );

        assert_eq!(
            configurations,
            vec![
                serde_json::json!({
                    "path": failed_path,
                    "content": "# Preserve this native comment\nFutureClamavOption retained\nDatabaseMirror first.example\n\nDatabaseMirror replacement.example\n",
                }),
                serde_json::json!({
                    "path": "/etc/clamav/clamd-unconfirmed.conf",
                    "content": "Checks 24\n",
                }),
            ]
        );
    }

    #[test]
    fn a_managed_file_is_selected_as_read_and_never_rewritten() {
        let directory = tempfile::tempdir().expect("tempdir");
        let ctx = test_context(directory.path());
        let path = Path::new("/etc/clamav/clamd.conf");
        // Plain byte counts would get size units in a file ClamUI owns.
        let loaded = ConfigDocument::parse(b"MaxFileSize 104857600\nLogVerbose no\n");
        let proposed = loaded.values.clone();

        let (_, _, changed) = proposed_document(
            &ctx,
            ConfigKind::Clamd,
            path,
            &loaded,
            proposed.clone(),
            true,
        )
        .expect("selecting the managed file as read");
        assert!(!changed);
        // The GUI may hold the same values with size units added.
        let mut shown = proposed.clone();
        shown.insert("MaxFileSize".to_owned(), vec!["104857600M".to_owned()]);
        let (document, content, changed) =
            proposed_document(&ctx, ConfigKind::Clamd, path, &loaded, shown, true)
                .expect("selecting the managed file as shown");
        assert!(!changed);
        assert_eq!(content, loaded.serialize());
        assert_eq!(document.values, loaded.values);
        let (_, _, changed) = proposed_document(
            &ctx,
            ConfigKind::Clamd,
            path,
            &loaded,
            proposed.clone(),
            false,
        )
        .expect("an owned file");
        assert!(changed);

        let mut edited = proposed;
        edited.insert("LogVerbose".to_owned(), vec!["yes".to_owned()]);
        let refused = proposed_document(&ctx, ConfigKind::Clamd, path, &loaded, edited, true).err();
        assert!(refused.is_some_and(|error| error.contains("NixOS manages")));
    }

    fn test_context(directory: &std::path::Path) -> Context {
        Context::with_paths(crate::common::Paths {
            home: directory.to_path_buf(),
            config_dir: directory.join("config"),
            data_dir: directory.join("data"),
        })
        .expect("context")
    }

    #[test]
    fn needs_elevation_is_false_for_a_user_writable_existing_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("freshclam.conf");
        fs::write(&path, b"Checks 12\n").expect("write fixture file");

        assert!(!needs_elevation(&path));
    }

    #[test]
    fn needs_elevation_dispatch_reports_no_escalation_for_a_user_writable_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("clamd.conf");
        fs::write(&path, b"LogVerbose yes\n").expect("write fixture file");
        let ctx = test_context(directory.path());
        remember_chosen_paths([path.as_path()]);

        let result = dispatch(
            &ctx,
            "needs_elevation",
            json!({ "path": path.to_string_lossy() }),
        )
        .expect("dispatch succeeds");

        assert_eq!(result, json!({ "needs_elevation": false }));
    }

    #[test]
    fn known_clamav_locations_are_allowed_and_other_paths_are_not() {
        let directory = tempfile::tempdir().expect("tempdir");
        let ctx = test_context(directory.path());
        for allowed in [
            "/etc/clamav/clamd.conf",
            "/etc/clamav/onaccess.conf",
            "/etc/clamd.d/scan.conf",
            "/etc/clamd.conf",
            "/etc/freshclam.conf",
            "/usr/local/etc/freshclam.conf",
        ] {
            assert!(
                is_allowed_config_path(&ctx, Path::new(allowed)),
                "{allowed}"
            );
        }
        for refused in [
            "/etc/clamav/../shadow.conf",
            "/etc/clamav/clamd.conf.bak",
            "/etc/clamav/.conf",
            "/etc/ssh/sshd_config.conf",
            "/usr/local/etc/clamd.conf",
        ] {
            assert!(
                !is_allowed_config_path(&ctx, Path::new(refused)),
                "{refused}"
            );
        }
    }

    #[test]
    fn host_paths_are_read_up_to_a_single_nul() {
        assert_eq!(
            nul_terminated_path(b"/etc/clamav/clamd.conf\n\0".to_vec()),
            Some(PathBuf::from("/etc/clamav/clamd.conf\n"))
        );
        assert_eq!(
            nul_terminated_path(b"/etc/clamav/clamd.conf\0".to_vec()),
            Some(PathBuf::from("/etc/clamav/clamd.conf"))
        );
        for refused in [
            &b"/etc/clamav/clamd.conf\n"[..],
            b"/etc/clamav/a.conf\0/b.conf\0",
            b"\0",
            b"",
        ] {
            assert_eq!(nul_terminated_path(refused.to_vec()), None);
        }
    }

    #[test]
    fn system_paths_are_matched_by_component() {
        assert!(is_system_path(Path::new("/etc//clamav/clamd.conf")));
        assert!(is_system_path(Path::new("/usr/local/etc/freshclam.conf")));
        assert!(!is_system_path(Path::new("/etcetera/clamd.conf")));
        assert!(!is_system_path(Path::new("/home/user/clamd.conf")));
    }

    #[test]
    fn needs_elevation_dispatch_requires_a_path_argument() {
        let directory = tempfile::tempdir().expect("tempdir");
        let ctx = test_context(directory.path());

        let result = dispatch(&ctx, "needs_elevation", json!({}));

        assert!(result.is_err());
    }
}
