use crate::common::{host_app_command, host_command, is_flatpak, local_now, Context};
use crate::{host, i18n, logs, quarantine, scanner, AppResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SERVICE_NAME: &str = "clamui-scheduled-scan";
pub const TIMER_NAME: &str = "clamui-scheduled-scan";
pub const CRON_MARKER: &str = "# ClamUI Scheduled Scan";
const SERVICE_PREFIX: &str = "[Unit]\nDescription=ClamUI Scheduled Antivirus Scan\nAfter=network.target\n\n[Service]\nType=oneshot\nExecStart=";
const SERVICE_SUFFIX: &str =
    "\nNice=19\nIOSchedulingClass=idle\n\n[Install]\nWantedBy=default.target\n";
static SYSTEMD_SCHEDULE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SchedulerBackend {
    Systemd,
    Cron,
    None,
}

impl SchedulerBackend {
    fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Cron => "cron",
            Self::None => "none",
        }
    }
}
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleFrequency {
    Hourly,
    #[default]
    Daily,
    Weekly,
    Monthly,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScheduleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub frequency: ScheduleFrequency,
    #[serde(default = "default_time")]
    pub time: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default = "default_skip_on_battery")]
    pub skip_on_battery: bool,
    #[serde(default)]
    pub auto_quarantine: bool,
    #[serde(default)]
    pub day_of_week: i64,
    #[serde(default = "default_day_of_month")]
    pub day_of_month: i64,
}

fn default_time() -> String {
    "02:00".to_owned()
}
fn default_skip_on_battery() -> bool {
    true
}
fn default_day_of_month() -> i64 {
    1
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            frequency: ScheduleFrequency::Daily,
            time: default_time(),
            targets: Vec::new(),
            skip_on_battery: true,
            auto_quarantine: false,
            day_of_week: 0,
            day_of_month: 1,
        }
    }
}

impl ScheduleConfig {
    /// Accept the persisted Python setting names as well as the normalized IPC names.
    pub fn from_value(value: &Value) -> AppResult<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| "Schedule must be an object".to_string())?;
        let frequency = value_string(object, "frequency", "schedule_frequency")
            .unwrap_or_else(|| "daily".to_owned())
            .parse::<ScheduleFrequency>()?;
        Ok(Self {
            enabled: value_bool(object, "enabled", "scheduled_scans_enabled").unwrap_or(false),
            frequency,
            time: value_string(object, "time", "schedule_time").unwrap_or_else(default_time),
            targets: value_strings(object, "targets", "schedule_targets")?,
            skip_on_battery: value_bool(object, "skip_on_battery", "schedule_skip_on_battery")
                .unwrap_or(true),
            auto_quarantine: value_bool(object, "auto_quarantine", "schedule_auto_quarantine")
                .unwrap_or(false),
            day_of_week: value_integer(object, "day_of_week", "schedule_day_of_week").unwrap_or(0),
            day_of_month: value_integer(object, "day_of_month", "schedule_day_of_month")
                .unwrap_or(1),
        })
    }
}

impl std::str::FromStr for ScheduleFrequency {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "hourly" => Ok(Self::Hourly),
            "daily" => Ok(Self::Daily),
            "weekly" => Ok(Self::Weekly),
            "monthly" => Ok(Self::Monthly),
            _ => Err(format!("Invalid frequency: {value}")),
        }
    }
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "status" => status(ctx),
        "preview" => {
            let schedule = schedule_argument(&args)?;
            preview(ctx, &schedule)
        }
        "apply" => {
            let schedule = schedule_argument(&args)?;
            apply(ctx, &schedule)
        }
        _ => Err(format!("Unknown scheduler action: {action}")),
    }
}

/// Parse aliases and validate a detached schedule without reading or writing
/// settings, scheduler state, configuration files, or host paths. Config save
/// calls this before its first durable mutation and passes the same typed
/// proposal to `apply`.
pub fn normalize_schedule(value: &Value) -> AppResult<ScheduleConfig> {
    let mut schedule = ScheduleConfig::from_value(value)?;
    let (hour, minute) = parse_time(&schedule.time);
    schedule.time = format!("{hour:02}:{minute:02}");
    schedule.day_of_week = schedule.day_of_week.rem_euclid(7);
    schedule.day_of_month = schedule.day_of_month.clamp(1, 28);
    validate_schedule(&schedule)?;
    Ok(schedule)
}

fn schedule_argument(args: &Value) -> AppResult<ScheduleConfig> {
    let schedule = args
        .as_object()
        .and_then(|object| object.get("schedule"))
        .unwrap_or(args);
    normalize_schedule(schedule)
}

pub fn status(ctx: &Context) -> AppResult<Value> {
    let backend = detect_backend();
    let status = match backend {
        SchedulerBackend::Systemd => systemd_status(ctx),
        SchedulerBackend::Cron => cron_status(),
        SchedulerBackend::None => {
            return Ok(json!({
                "backend": "none", "available": false, "active": false, "next_run": Value::Null,
                "error": "No scheduler backend available"
            }));
        }
    };
    status.or_else(|error| Ok(json!({
        "backend": backend.as_str(), "available": true, "active": false, "next_run": Value::Null,
        "error": error
    })))
}

pub fn preview(_ctx: &Context, schedule: &ScheduleConfig) -> AppResult<Value> {
    validate_schedule(schedule)?;
    let backend = detect_backend();
    let command = launcher_command()
        .ok_or_else(|| "Could not find clamui-scheduled-scan command".to_string())?;
    let calendar = on_calendar(
        schedule.frequency,
        &schedule.time,
        schedule.day_of_week,
        schedule.day_of_month,
    );
    let cron = cron_expression(
        schedule.frequency,
        &schedule.time,
        schedule.day_of_week,
        schedule.day_of_month,
    );
    Ok(json!({
        "backend": backend.as_str(),
        "available": backend != SchedulerBackend::None,
        "enabled": schedule.enabled,
        "calendar": calendar,
        "cron": cron,
        "service": service_file(&command, schedule),
        "timer": timer_file(&calendar),
    }))
}

/// Provision only the operating-system schedule. Settings persistence belongs to config.save/apply,
/// so a failed systemd/cron operation can never silently claim a durable preference update.
pub fn apply(ctx: &Context, schedule: &ScheduleConfig) -> AppResult<Value> {
    validate_schedule(schedule)?;
    let _guard = SYSTEMD_SCHEDULE_LOCK
        .lock()
        .expect("schedule lock poisoned");
    let backend = detect_backend();
    if !schedule.enabled {
        return disable(ctx, backend);
    }
    if backend == SchedulerBackend::None {
        return Ok(provision_result(
            false,
            false,
            schedule.enabled,
            backend,
            Some("No scheduler backend available"),
        ));
    }
    let result = match backend {
        SchedulerBackend::Systemd => enable_systemd_and_remove_cron(ctx, schedule),
        SchedulerBackend::Cron => enable_cron_and_remove_systemd(ctx, schedule),
        SchedulerBackend::None => unreachable!(),
    };
    match result {
        Ok(()) => Ok(provision_result(true, true, true, backend, None)),
        Err(error) => Ok(provision_result(false, false, true, backend, Some(&error))),
    }
}

fn disable(ctx: &Context, backend: SchedulerBackend) -> AppResult<Value> {
    let systemd = disable_systemd(ctx);
    let cron = disable_cron();
    let result = systemd.and(cron);
    match result {
        Ok(()) => Ok(provision_result(true, true, false, backend, None)),
        Err(error) => Ok(provision_result(false, false, false, backend, Some(&error))),
    }
}

fn provision_result(
    success: bool,
    durable: bool,
    enabled: bool,
    backend: SchedulerBackend,
    error: Option<&str>,
) -> Value {
    let mut value = json!({"success": success, "durable": durable, "enabled": enabled, "backend": backend.as_str()});
    if let Some(error) = error {
        value["error"] = Value::String(error.to_owned());
    }
    value
}

fn systemd_dir(ctx: &Context) -> PathBuf {
    if is_flatpak() {
        ctx.paths.home.join(".config/systemd/user")
    } else {
        ctx.paths
            .config_dir
            .parent()
            .unwrap_or(ctx.paths.config_dir.as_path())
            .join("systemd/user")
    }
}

fn detect_backend() -> SchedulerBackend {
    if is_flatpak() || systemctl_available() {
        SchedulerBackend::Systemd
    } else if host_program_available("crontab") {
        SchedulerBackend::Cron
    } else {
        SchedulerBackend::None
    }
}

fn systemctl_available() -> bool {
    if !host_program_available("systemctl") {
        return false;
    }
    run_host("systemctl", &["--user", "status"]).is_ok_and(|output| output.status.success())
}

fn host_program_available(program: &str) -> bool {
    if is_flatpak() {
        return true;
    }
    find_on_path(program).is_some()
}

fn run_host(program: &str, args: &[&str]) -> AppResult<std::process::Output> {
    let owned = args
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    host_command(program, &owned)
        .stdin(Stdio::piped())
        .output()
        .map_err(|error| format!("Could not run {program}: {error}"))
}

fn enable_systemd_and_remove_cron(ctx: &Context, schedule: &ScheduleConfig) -> AppResult<()> {
    let timer = format!("{TIMER_NAME}.timer");
    let previous = SystemdTimerSnapshot::read(ctx, &timer)?;
    let result = match enable_systemd(ctx, schedule) {
        Ok(()) => disable_cron(),
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        let rollback = match previous {
            Some(snapshot) => snapshot.restore(&timer),
            None => disable_systemd(ctx),
        };
        if let Err(rollback) = rollback {
            return Err(format!(
                "{error}; failed to roll back systemd timer: {rollback}"
            ));
        }
        return Err(error);
    }
    Ok(())
}

fn enable_cron_and_remove_systemd(ctx: &Context, schedule: &ScheduleConfig) -> AppResult<()> {
    let timer = format!("{TIMER_NAME}.timer");
    let (units, link) = systemd_schedule_paths(ctx, &timer);
    if !has_owned_systemd_schedule(&units, &link)? {
        return enable_cron(schedule);
    }

    let previous = SystemdTimerSnapshot::read(ctx, &timer)?;
    let result = disable_systemd(ctx).and_then(|()| enable_cron(schedule));
    if let (Err(error), Some(snapshot)) = (&result, previous) {
        if let Err(rollback) = snapshot.restore(&timer) {
            return Err(format!(
                "{error}; failed to roll back systemd timer: {rollback}"
            ));
        }
    }
    result
}

struct SystemdTimerSnapshot {
    was_active: bool,
    units: Vec<(PathBuf, Option<Vec<u8>>)>,
    enablement_link: Option<PathBuf>,
    enablement_target: Option<PathBuf>,
}

impl SystemdTimerSnapshot {
    fn read(ctx: &Context, timer: &str) -> AppResult<Option<Self>> {
        let status = run_host("systemctl", &["--user", "is-active", timer])?;
        let was_active = match status.status.code() {
            Some(0) => true,
            // systemctl reports inactive units as 3 and unknown units as 4.
            Some(3 | 4) => false,
            _ => {
                return Err(format!(
                    "Failed to check timer state: {}",
                    output_message(&status)
                ))
            }
        };
        let (paths, enablement_path) = systemd_schedule_paths(ctx, timer);
        let mut units = Vec::new();
        for path in paths {
            let contents = match fs::read(&path) {
                Ok(contents) => Some(contents),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(format!("Error reading previous systemd files: {error}")),
            };
            units.push((path, contents));
        }
        let (enablement_link, enablement_target) = match fs::read_link(&enablement_path) {
            Ok(target) => (Some(enablement_path), Some(target)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (Some(enablement_path), None),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                let metadata = fs::symlink_metadata(&enablement_path).map_err(|error| {
                    format!("Error inspecting systemd timer enablement: {error}")
                })?;
                if !metadata.is_file() {
                    return Err("Systemd timer enablement is not a regular file or symlink".into());
                }
                let contents = fs::read(&enablement_path)
                    .map_err(|error| format!("Error reading systemd timer enablement: {error}"))?;
                units.push((enablement_path, Some(contents)));
                (None, None)
            }
            Err(error) => {
                return Err(format!(
                    "Error inspecting systemd timer enablement: {error}"
                ))
            }
        };
        if !was_active
            && enablement_target.is_none()
            && units.iter().all(|(_, bytes)| bytes.is_none())
        {
            return Ok(None);
        }
        Ok(Some(Self {
            was_active,
            units,
            enablement_link,
            enablement_target,
        }))
    }

    fn restore(self, timer: &str) -> AppResult<()> {
        for (path, contents) in self.units {
            match contents {
                Some(contents) => {
                    fs::create_dir_all(path.parent().expect("unit parent"))
                        .and_then(|()| fs::write(path, contents))
                        .map_err(|error| {
                            format!("Error restoring previous systemd files: {error}")
                        })?;
                }
                None => remove_systemd_file(&path)?,
            }
        }
        match (self.enablement_link, self.enablement_target) {
            (Some(link), Some(target)) if fs::read_link(&link).as_ref().ok() != Some(&target) => {
                remove_systemd_file(&link)?;
                let result = fs::create_dir_all(link.parent().expect("link parent"))
                    .and_then(|()| symlink(target, &link));
                result.map_err(|error| {
                    format!("Error restoring systemd timer enablement: {error}")
                })?;
            }
            (Some(link), None) => remove_systemd_file(&link)?,
            _ => {}
        }
        let restore_state = if self.was_active { "restart" } else { "stop" };
        for args in [
            &["--user", "daemon-reload"][..],
            &["--user", restore_state, timer],
        ] {
            let output = run_host("systemctl", args)?;
            if !output.status.success() {
                return Err(format!(
                    "Failed to {}: {}",
                    args[1],
                    output_message(&output)
                ));
            }
        }
        Ok(())
    }
}

fn remove_systemd_file(path: &std::path::Path) -> AppResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Error removing systemd files: {error}")),
    }
}

fn enable_systemd(ctx: &Context, schedule: &ScheduleConfig) -> AppResult<()> {
    let command = launcher_command()
        .ok_or_else(|| "Could not find clamui-scheduled-scan command".to_string())?;
    if command[0].contains(['\\', '"']) {
        return Err("Systemd launcher path cannot contain backslashes or double quotes".to_owned());
    }
    let dir = systemd_dir(ctx);
    fs::create_dir_all(&dir).map_err(|error| format!("Error creating systemd files: {error}"))?;
    fs::write(
        dir.join(format!("{SERVICE_NAME}.service")),
        service_file(&command, schedule),
    )
    .map_err(|error| format!("Error creating systemd files: {error}"))?;
    fs::write(
        dir.join(format!("{TIMER_NAME}.timer")),
        timer_file(&on_calendar(
            schedule.frequency,
            &schedule.time,
            schedule.day_of_week,
            schedule.day_of_month,
        )),
    )
    .map_err(|error| format!("Error creating systemd files: {error}"))?;
    let _ = run_host("systemctl", &["--user", "daemon-reload"])?;
    let timer = format!("{TIMER_NAME}.timer");
    let output = run_host("systemctl", &["--user", "enable", "--now", &timer])?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Failed to enable timer: {}",
            output_message(&output)
        ))
    }
}

fn systemd_schedule_paths(ctx: &Context, timer: &str) -> ([PathBuf; 2], PathBuf) {
    let dir = systemd_dir(ctx);
    (
        [dir.join(format!("{SERVICE_NAME}.service")), dir.join(timer)],
        dir.join("timers.target.wants").join(timer),
    )
}

fn has_owned_systemd_schedule(units: &[PathBuf; 2], enablement_link: &Path) -> AppResult<bool> {
    let mut owned_schedule = false;
    for path in units.iter().map(PathBuf::as_path).chain([enablement_link]) {
        match fs::symlink_metadata(path) {
            Ok(_) => owned_schedule = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("Error inspecting systemd files: {error}")),
        }
    }
    Ok(owned_schedule)
}

fn disable_systemd(ctx: &Context) -> AppResult<()> {
    let timer = format!("{TIMER_NAME}.timer");
    let (files, enablement_link) = systemd_schedule_paths(ctx, &timer);
    if !has_owned_systemd_schedule(&files, &enablement_link)? {
        return Ok(());
    }

    let output = run_host("systemctl", &["--user", "disable", "--now", &timer])?;
    if !output.status.success() {
        return Err(format!(
            "Failed to disable timer: {}",
            output_message(&output)
        ));
    }
    for path in files {
        remove_systemd_file(&path)?;
    }
    let output = run_host("systemctl", &["--user", "daemon-reload"])?;
    if !output.status.success() {
        return Err(format!(
            "Failed to reload systemd: {}",
            output_message(&output)
        ));
    }
    Ok(())
}

fn systemd_timer_active(timer: &str) -> bool {
    run_host("systemctl", &["--user", "is-active", timer])
        .is_ok_and(|output| output.status.success())
}

fn systemd_status(ctx: &Context) -> AppResult<Value> {
    let _guard = SYSTEMD_SCHEDULE_LOCK
        .lock()
        .expect("schedule lock poisoned");
    let timer = format!("{TIMER_NAME}.timer");
    if !systemd_timer_active(&timer) {
        return Ok(
            json!({"backend":"systemd", "available":true, "active":false, "next_run":Value::Null}),
        );
    }
    if let Some((_, unit, _)) = read_scheduled_service(ctx)? {
        if let Some((_, launcher)) = appimage_exec_start(&unit) {
            if !is_executable(Path::new(&launcher)) {
                return Err(i18n::translate(
                    ctx,
                    "The AppImage for scheduled scans is missing or cannot be executed.",
                ));
            }
        }
    }
    let next = run_host(
        "systemctl",
        &[
            "--user",
            "show",
            &timer,
            "--property=NextElapseUSecRealtime",
        ],
    )
    .ok()
    .filter(|output| output.status.success())
    .and_then(|output| String::from_utf8(output.stdout).ok())
    .and_then(|output| {
        output
            .trim()
            .split_once('=')
            .map(|(_, value)| value.to_owned())
    })
    .filter(|value| !value.is_empty());
    Ok(json!({"backend":"systemd", "available":true, "active":true, "next_run":next}))
}

fn read_scheduled_service(ctx: &Context) -> AppResult<Option<(PathBuf, String, u32)>> {
    let path = systemd_dir(ctx).join(format!("{SERVICE_NAME}.service"));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Could not inspect scheduled scan service: {error}")),
    };
    let unit = fs::read_to_string(&path)
        .map_err(|error| format!("Could not read scheduled scan service: {error}"))?;
    Ok(Some((path, unit, metadata.permissions().mode() & 0o777)))
}

// Match the generated service and its dispatcher flag before touching ExecStart.
fn appimage_exec_start(unit: &str) -> Option<(&str, String)> {
    let command = unit
        .strip_prefix(SERVICE_PREFIX)?
        .strip_suffix(SERVICE_SUFFIX)?;
    if command.contains(['\n', '\r']) {
        return None;
    }
    let (encoded, arguments) = command.strip_prefix('"')?.split_once('"')?;
    let rest = arguments.strip_prefix(" \"--scheduled-scan\"")?;
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    let mut launcher = String::new();
    let mut characters = encoded.chars();
    while let Some(character) = characters.next() {
        launcher.push(match character {
            '%' if characters.next()? == '%' => '%',
            '\\' if characters.next()? == 'x' => {
                let value =
                    characters.next()?.to_digit(16)? * 16 + characters.next()?.to_digit(16)?;
                char::from_u32(value)?
            }
            '%' | '\\' => return None,
            _ => character,
        });
    }
    let word = &command[..encoded.len() + 2];
    (Path::new(&launcher).is_absolute() && systemd_quote(&launcher, false) == word)
        .then_some((word, launcher))
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

fn is_persistent_appimage(path: &Path) -> bool {
    if !path.is_absolute() || !is_executable(path) {
        return false;
    }
    let Ok(resolved) = path.canonicalize() else {
        return false;
    };
    let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute());
    let resolved_runtime_dir = runtime_dir.as_ref().and_then(|dir| dir.canonicalize().ok());

    // Check both the stored path and its target so a symlink cannot hide a temporary launcher.
    let persistent = [Path::new("/tmp"), Path::new("/var/tmp")]
        .into_iter()
        .chain(runtime_dir.as_deref())
        .chain(resolved_runtime_dir.as_deref())
        .all(|dir| !path.starts_with(dir) && !resolved.starts_with(dir));
    persistent
}

/// Rebind a systemd schedule whose installed AppImage launcher no longer works.
pub fn rebind_appimage_schedule(ctx: &Context) -> AppResult<()> {
    let Some(appimage) = env::var("APPIMAGE")
        .ok()
        .filter(|path| is_persistent_appimage(Path::new(path)))
    else {
        return Ok(());
    };
    if is_flatpak() || crate::common::snap_root().is_some() || appimage.contains(['\\', '"']) {
        return Ok(());
    }

    let _guard = SYSTEMD_SCHEDULE_LOCK
        .lock()
        .expect("schedule lock poisoned");
    let Some((path, unit, mode)) = read_scheduled_service(ctx)? else {
        return Ok(());
    };
    let Some((word, old_path)) = appimage_exec_start(&unit) else {
        return Ok(());
    };
    if old_path == appimage || is_executable(Path::new(&old_path)) {
        return Ok(());
    }
    let mut updated = unit.clone();
    updated.replace_range(
        SERVICE_PREFIX.len()..SERVICE_PREFIX.len() + word.len(),
        &systemd_quote(&appimage, false),
    );
    crate::common::atomic_write(&path, updated.as_bytes(), mode)?;
    let reload = crate::host_probe::run_limited_command(
        "systemctl",
        &["--user", "daemon-reload"],
        Duration::from_secs(10),
        4096,
    );
    if reload.code != Some(0) {
        crate::common::atomic_write(&path, unit.as_bytes(), mode)?;
        return Err("Could not reload the updated scheduled scan service".to_owned());
    }
    Ok(())
}

fn read_crontab() -> AppResult<Option<String>> {
    let output = run_host("crontab", &["-l"])?;
    if output.status.success() {
        return String::from_utf8(output.stdout)
            .map(Some)
            .map_err(|_| "Crontab contains invalid UTF-8".into());
    }
    if output.status.code() == Some(1) && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = stderr.trim_end();
        let no_crontab = message
            .strip_prefix("no crontab for ")
            .is_some_and(|user| !user.is_empty() && !user.chars().any(char::is_whitespace));
        if no_crontab || missing_busybox_crontab(message) {
            return Ok(None);
        }
    }
    Err(format!(
        "Failed to read crontab: {}",
        output_message(&output)
    ))
}

// BusyBox changes to the spool directory before opening the current user's file.
fn missing_busybox_crontab(message: &str) -> bool {
    let Some(user) = message
        .strip_prefix("crontab: can't open '")
        .and_then(|message| message.strip_suffix("': No such file or directory"))
        .filter(|user| !user.is_empty() && !user.contains('/') && !user.contains('\n'))
    else {
        return false;
    };
    run_host("id", &["-run"]).is_ok_and(|output| {
        output.status.success() && output.stdout.strip_suffix(b"\n") == Some(user.as_bytes())
    })
}

fn cron_status() -> AppResult<Value> {
    let active = read_crontab()?
        .is_some_and(|existing| existing.lines().any(|line| line.trim() == CRON_MARKER));
    Ok(json!({"backend":"cron", "available":true, "active":active, "next_run":Value::Null}))
}

fn enable_cron(schedule: &ScheduleConfig) -> AppResult<()> {
    let command = launcher_command()
        .ok_or_else(|| "Could not find clamui-scheduled-scan command".to_string())?;
    let existing = read_crontab()?.unwrap_or_default();
    let lines = remove_our_cron_lines(&existing);
    let entry = format!(
        "{} {}",
        cron_expression(
            schedule.frequency,
            &schedule.time,
            schedule.day_of_week,
            schedule.day_of_month
        ),
        cron_command(&command, schedule)
    );
    let written_block = format!("{CRON_MARKER}\n{entry}\n");
    let mut updated = lines.join("\n");
    if !lines.is_empty() {
        updated.push('\n');
    }
    updated.push_str(&written_block);
    let output = write_crontab(&updated)?;
    let installed = read_crontab().map(Option::unwrap_or_default);
    let verification = match &installed {
        Ok(installed) => verify_crontab(&output, installed, Some(&entry)),
        Err(error) => Err(error.clone()),
    };
    if let Err(error) = verification {
        if installed
            .as_ref()
            .is_ok_and(|installed| installed == &existing)
        {
            return Err(error);
        }
        let rollback = restore_clamui_crontab(&existing, &written_block);
        if let Err(rollback) = rollback {
            return Err(format!("{error}; failed to roll back crontab: {rollback}"));
        }
        return Err(error);
    }
    Ok(())
}

fn restore_clamui_crontab(previous: &str, written_block: &str) -> AppResult<()> {
    const CONCURRENT_EDIT: &str = "Crontab changed concurrently. Check the ClamUI block manually.";

    let current = read_crontab()?;
    let current_parts = split_crontab(current.as_deref().unwrap_or_default());
    if current_parts.managed != written_block {
        return Err(CONCURRENT_EDIT.into());
    }
    let previous_parts = split_crontab(previous);
    let restored = if let Some((original_end, other_end)) = previous_parts.last_block_end {
        // The original prefix includes the environment of every restored job.
        // Leave the rollback to the user if that prefix can no longer be located.
        let suffix = current_parts
            .other
            .strip_prefix(&previous_parts.other[..other_end])
            .ok_or(CONCURRENT_EDIT)?;
        let mut restored = previous[..original_end].to_owned();
        if !suffix.is_empty() && !restored.ends_with('\n') {
            restored.push('\n');
        }
        restored.push_str(suffix);
        restored
    } else {
        current_parts.other
    };
    if restored == current.as_deref().unwrap_or_default() {
        return Ok(());
    }

    // crontab has no atomic compare-and-swap. Check for edits as late as possible.
    if read_crontab()? != current {
        return Err(CONCURRENT_EDIT.into());
    }
    write_crontab(&restored)?;
    if read_crontab()?.unwrap_or_default() != restored {
        return Err("Failed to verify restored ClamUI crontab entries".into());
    }
    Ok(())
}

fn disable_cron() -> AppResult<()> {
    let available = if is_flatpak() {
        host::host_binary("crontab").is_some()
    } else {
        host_program_available("crontab")
    };
    if !available {
        return Ok(());
    }
    let Some(existing) = read_crontab()? else {
        return Ok(());
    };
    if !existing.lines().any(|line| line.trim() == CRON_MARKER) {
        return Ok(());
    }
    let lines = remove_our_cron_lines(&existing);
    // Never invoke `crontab -r`: an unrelated/user-owned crontab must not be deleted.
    let output = write_crontab(&format!("{}\n", lines.join("\n")))?;
    verify_crontab(&output, &read_crontab()?.unwrap_or_default(), None)
}

fn write_crontab(content: &str) -> AppResult<Output> {
    let owned: Vec<String> = vec!["-".to_owned()];
    let output = host_command("crontab", &owned)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not run crontab: {error}"))?;
    let mut child = output;
    child
        .stdin
        .take()
        .ok_or_else(|| "Could not write crontab".to_string())?
        .write_all(content.as_bytes())
        .map_err(|error| format!("Could not write crontab: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("Could not update crontab: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "Failed to update crontab: {}",
            output_message(&output)
        ));
    }

    Ok(output)
}

fn verify_crontab(output: &Output, installed: &str, expected_entry: Option<&str>) -> AppResult<()> {
    // Some crontab implementations report a write error but still exit successfully.
    let mut lines = installed.lines();
    let marker = lines.find(|line| line.trim() == CRON_MARKER);
    let matches = match expected_entry {
        Some(entry) => marker.is_some() && lines.next() == Some(entry),
        None => marker.is_none(),
    };
    if matches {
        return Ok(());
    }

    let diagnostic = output_message(output);
    if diagnostic.is_empty() {
        Err("Failed to verify the ClamUI entry after updating crontab".into())
    } else {
        Err(format!("Failed to update crontab: {diagnostic}"))
    }
}

pub fn validate_target_paths(targets: &[String]) -> AppResult<()> {
    for target in targets {
        if target.contains('\n') || target.contains('\r') {
            return Err(format!(
                "Invalid path contains newline characters: {target}"
            ));
        }
        if target.contains('\0') {
            return Err(format!("Invalid path contains null bytes: {target}"));
        }
    }
    Ok(())
}

pub fn on_calendar(
    frequency: ScheduleFrequency,
    time: &str,
    day_of_week: i64,
    day_of_month: i64,
) -> String {
    let (hour, minute) = parse_time(time);
    match frequency {
        ScheduleFrequency::Hourly => "*-*-* *:00:00".to_owned(),
        ScheduleFrequency::Daily => format!("*-*-* {hour:02}:{minute:02}:00"),
        ScheduleFrequency::Weekly => {
            let days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
            format!(
                "{} *-*-* {hour:02}:{minute:02}:00",
                days[day_of_week.rem_euclid(7) as usize]
            )
        }
        ScheduleFrequency::Monthly => format!(
            "*-*-{:02} {hour:02}:{minute:02}:00",
            day_of_month.clamp(1, 28)
        ),
    }
}

pub fn cron_expression(
    frequency: ScheduleFrequency,
    time: &str,
    day_of_week: i64,
    day_of_month: i64,
) -> String {
    let (hour, minute) = parse_time(time);
    match frequency {
        ScheduleFrequency::Hourly => "0 * * * *".to_owned(),
        ScheduleFrequency::Daily => format!("{minute} {hour} * * *"),
        ScheduleFrequency::Weekly => {
            format!("{minute} {hour} * * {}", (day_of_week + 1).rem_euclid(7))
        }
        ScheduleFrequency::Monthly => format!("{minute} {hour} {} * *", day_of_month.clamp(1, 28)),
    }
}

fn parse_time(time: &str) -> (u8, u8) {
    let Some((hour, minute)) = time.split_once(':') else {
        return (2, 0);
    };
    let (Ok(hour), Ok(minute)) = (hour.parse::<u8>(), minute.parse::<u8>()) else {
        return (2, 0);
    };
    if hour <= 23 && minute <= 59 {
        (hour, minute)
    } else {
        (2, 0)
    }
}

fn validate_schedule(schedule: &ScheduleConfig) -> AppResult<()> {
    // Match the existing scheduler: malformed times fall back to 02:00 during
    // calendar generation rather than preventing a user from repairing a
    // previously persisted setting.
    validate_target_paths(&schedule.targets)
}

pub fn service_file(command: &[String], schedule: &ScheduleConfig) -> String {
    let mut command = command
        .iter()
        .enumerate()
        .map(|(index, part)| systemd_quote(part, index != 0))
        .collect::<Vec<_>>()
        .join(" ");
    if schedule.skip_on_battery {
        command.push_str(" --skip-on-battery");
    }
    if schedule.auto_quarantine {
        command.push_str(" --auto-quarantine");
    }
    for target in &schedule.targets {
        command.push_str(" --target ");
        command.push_str(&systemd_quote(target, true));
    }
    format!("{SERVICE_PREFIX}{command}{SERVICE_SUFFIX}")
}

fn systemd_quote(word: &str, expand_environment: bool) -> String {
    use std::fmt::Write as _;

    // systemd parses C escapes inside quoted words, then expands specifiers
    // and, for arguments after the executable, environment variables.
    let mut quoted = String::from("\"");
    for character in word.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' if expand_environment => quoted.push_str("$$"),
            control if control.is_ascii_control() => {
                let _ = write!(quoted, "\\x{:02x}", control as u32);
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

pub fn timer_file(calendar: &str) -> String {
    format!("[Unit]\nDescription=ClamUI Scheduled Scan Timer\n\n[Timer]\nOnCalendar={calendar}\nPersistent=true\nRandomizedDelaySec=300\n\n[Install]\nWantedBy=timers.target\n")
}

pub fn cron_command(command: &[String], schedule: &ScheduleConfig) -> String {
    let mut command = command
        .iter()
        .map(|part| cron_quote(part))
        .collect::<Vec<_>>()
        .join(" ");
    if schedule.skip_on_battery {
        command.push_str(" --skip-on-battery");
    }
    if schedule.auto_quarantine {
        command.push_str(" --auto-quarantine");
    }
    for target in &schedule.targets {
        command.push_str(" --target ");
        command.push_str(&cron_quote(target));
    }
    command
}

fn shell_quote(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@%_+=:,./-".contains(&byte))
    {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', "'\"'\"'"))
}

fn cron_quote(word: &str) -> String {
    word.split('%')
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join("\\%")
}

pub fn remove_our_cron_lines(existing: &str) -> Vec<String> {
    split_crontab(existing)
        .other
        .lines()
        .map(str::to_owned)
        .collect()
}

// The last owned block's end in the original and the corresponding position
// with owned lines removed let rollback recover every block in its original place.
struct CrontabParts {
    other: String,
    managed: String,
    last_block_end: Option<(usize, usize)>,
}

fn split_crontab(existing: &str) -> CrontabParts {
    let mut other = String::new();
    let mut managed = String::new();
    let mut last_block_end = None;
    let mut marker = false;
    let mut offset = 0;
    for line in existing.split_inclusive('\n') {
        offset += line.len();
        if line.trim() == CRON_MARKER {
            managed.push_str(line);
            marker = true;
            continue;
        }
        if std::mem::take(&mut marker) && is_clamui_cron_command(line) {
            managed.push_str(line);
            last_block_end = Some((offset, other.len()));
        } else {
            other.push_str(line);
        }
    }
    CrontabParts {
        other,
        managed,
        last_block_end,
    }
}

pub fn is_clamui_cron_command(line: &str) -> bool {
    let words = shell_words(line);
    if words.len() <= 5 {
        return false;
    }
    let command = &words[5..];
    // AppImage schedules the stable root dispatcher rather than the transient
    // helper mounted beneath /tmp/.mount*. Its original filename is user-owned,
    // so the explicit dispatcher flag is the durable identity.
    if command
        .get(1)
        .is_some_and(|argument| argument == "--scheduled-scan")
    {
        return true;
    }
    if Path::new(&command[0]).file_name() == Some(OsStr::new("clamui-scheduled-scan")) {
        return true;
    }
    if is_snap_scheduled_scan_command(&command[0]) {
        return true;
    }
    if command[0] == "flatpak"
        && command[1..]
            .iter()
            .any(|word| word == "--command=clamui-scheduled-scan")
    {
        return true;
    }
    let interpreter = Path::new(&command[0])
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    if interpreter != "python"
        && !(interpreter.starts_with("python")
            && interpreter[6..]
                .chars()
                .all(|character| character.is_ascii_digit() || character == '.'))
    {
        return false;
    }
    command.windows(2).any(|window| {
        window == ["-m", "src.cli.scheduled_scan"] || window == ["-m", "clamui.cli.scheduled_scan"]
    })
}

#[derive(Clone, Copy)]
enum ShellQuote {
    Single,
    Double,
}

fn shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in input.chars() {
        if escaped {
            word.push(character);
            escaped = false;
            continue;
        }
        match (quote, character) {
            (Some(ShellQuote::Single), '\'') => quote = None,
            (Some(ShellQuote::Single), _) => word.push(character),
            (Some(ShellQuote::Double), '\"') => quote = None,
            (Some(ShellQuote::Double), '\\') => escaped = true,
            (Some(ShellQuote::Double), _) => word.push(character),
            (None, '\'') => quote = Some(ShellQuote::Single),
            (None, '\"') => quote = Some(ShellQuote::Double),
            (None, '\\') => escaped = true,
            (None, character) if character.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            (None, _) => word.push(character),
        }
    }
    if escaped {
        word.push('\\');
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// The snap exports its command as `/snap/bin/clamui.scheduled-scan`. Parallel
/// snap instances (`clamui_<key>`) are unsupported: the bundled WebKitGTK and
/// pixbuf loaders are built for `/snap/clamui`.
fn is_snap_scheduled_scan_command(program: &str) -> bool {
    let path = Path::new(program);
    let in_snap_bin = path.parent().is_some_and(|parent| {
        parent == Path::new("/snap/bin") || parent == Path::new("/var/lib/snapd/snap/bin")
    });
    let Some(instance) = path
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|name| name.strip_suffix(".scheduled-scan"))
    else {
        return false;
    };
    in_snap_bin && instance == "clamui"
}

/// The revision-independent snap command. `$SNAP` contains the revision and
/// changes on every refresh, so timers must not point at the executable path.
fn snap_launcher_command() -> Option<Vec<String>> {
    crate::common::snap_root()?;
    let name = "clamui.scheduled-scan";
    let candidates = [
        PathBuf::from("/snap/bin"),
        PathBuf::from("/var/lib/snapd/snap/bin"),
    ];
    let command = candidates
        .iter()
        .map(|directory| directory.join(name))
        .find(|path| path.exists())
        .unwrap_or_else(|| candidates[0].join(name));
    Some(vec![command.display().to_string()])
}

fn launcher_command() -> Option<Vec<String>> {
    if is_flatpak() {
        let app_id =
            env::var("FLATPAK_ID").unwrap_or_else(|_| "io.github.linx_systems.ClamUI".to_owned());
        return Some(vec![
            "flatpak".to_owned(),
            "run".to_owned(),
            "--command=clamui-scheduled-scan".to_owned(),
            app_id,
        ]);
    }
    if let Some(command) = snap_launcher_command() {
        return Some(command);
    }
    if let Some(appimage) = env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        // The helper inside an AppImage lives below a transient /tmp/.mount*
        // path. Persist the original image and enter its root CLI dispatcher.
        return Some(vec![
            appimage.display().to_string(),
            "--scheduled-scan".to_owned(),
        ]);
    }
    if let Some(path) = find_on_path("clamui-scheduled-scan") {
        return Some(vec![path.display().to_string()]);
    }
    if let Ok(current) = env::current_exe() {
        if let Some(parent) = current.parent() {
            let sibling = parent.join("clamui-scheduled-scan");
            if sibling.is_file() {
                return Some(vec![sibling.display().to_string()]);
            }
        }
    }
    let home = env::var_os("HOME").map(PathBuf::from);
    let candidates = [
        home.map(|home| home.join(".local/bin/clamui-scheduled-scan")),
        Some(PathBuf::from("/usr/local/bin/clamui-scheduled-scan")),
        Some(PathBuf::from("/usr/bin/clamui-scheduled-scan")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|path| path.is_file())
        .map(|path| vec![path.display().to_string()])
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    env::var_os("PATH")?
        .to_string_lossy()
        .split(':')
        .map(PathBuf::from)
        .map(|directory| directory.join(program))
        .find(|path| path.is_file())
}

fn output_message(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

fn trn(ctx: &Context, singular: &str, plural: &str, count: u64) -> String {
    i18n::translate_plural(ctx, singular, plural, count)
}

fn trnf(
    ctx: &Context,
    singular: &str,
    plural: &str,
    count: u64,
    replacements: &[(&str, &str)],
) -> String {
    let mut rendered = trn(ctx, singular, plural, count);
    for (placeholder, value) in replacements {
        rendered = rendered.replace(placeholder, value);
    }
    rendered
}

/// Standalone `clamui-scheduled-scan` implementation. Arguments omit argv0.
pub fn run_scheduled(args: &[String]) -> i32 {
    let headless = match crate::headless::HeadlessContext::new() {
        Ok(headless) => headless,
        Err(error) => {
            scheduled_log(&error, false);
            return 2;
        }
    };
    let result = run_scheduled_inner(args, headless.context().clone());
    if let Some(code) = headless.signal_exit_code() {
        scheduled_log(
            &i18n::translate(headless.context(), "Scheduled scan cancelled"),
            false,
        );
        return code;
    }
    match result {
        Ok(code) => code,
        Err(error) => {
            scheduled_log(&error, false);
            2
        }
    }
}

fn run_scheduled_inner(args: &[String], ctx: Context) -> AppResult<i32> {
    let options = ScheduledOptions::parse(args)?;
    if options.help {
        let _ = writeln!(
            io::stdout().lock(),
            "{}",
            i18n::translate(
                &ctx,
                // Translators: Keep `clamui-scheduled-scan`, flags, `PATH`, and command syntax unchanged; translate the `Usage:` label.
                "Usage: clamui-scheduled-scan [--skip-on-battery] [--auto-quarantine] [--target PATH] [--dry-run] [--verbose|-v]",
            )
        );
        return Ok(0);
    }
    if ctx.interrupted() {
        return Ok(130);
    }
    let settings = ctx.settings()?;
    let skip_on_battery = options.skip_on_battery.unwrap_or_else(|| {
        settings
            .get("schedule_skip_on_battery")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    });
    let auto_quarantine = options.auto_quarantine.unwrap_or_else(|| {
        settings
            .get("schedule_auto_quarantine")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });
    let targets = if options.targets.is_empty() {
        settings
            .get("schedule_targets")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|values| !values.is_empty())
            .unwrap_or_else(|| vec![ctx.paths.home.display().to_string()])
    } else {
        options.targets
    };
    scheduled_log(
        &i18n::translate(
            &ctx,
            // Translators: The ellipsis indicates that the scheduled scan is starting.
            "ClamUI scheduled scan starting…",
        ),
        false,
    );
    let battery = host::battery_observation();
    if skip_on_battery && battery.on_battery {
        let skipped_summary = i18n::translate(&ctx, "Scheduled scan skipped (on battery power)");
        let skipped_details = battery_skip_details(&ctx, battery.charge_percent);
        let skip_message = battery_skip_message(&ctx, battery.charge_percent);
        let _ = logs::dispatch(
            &ctx,
            "create",
            json!({"type":"scan", "status":"skipped", "summary":skipped_summary, "details":skipped_details, "path":targets.join(", "), "scheduled":true}),
        );
        scheduled_log(&skip_message, false);
        return Ok(0);
    }
    let valid = targets
        .into_iter()
        .filter(|target| {
            let expanded = expand_target(target);
            if !expanded.exists() {
                scheduled_log(
                    &i18n::translate(&ctx, "Warning: Target does not exist: {target}")
                        .replace("{target}", target),
                    false,
                );
                false
            } else {
                true
            }
        })
        .map(|target| expand_target(&target).display().to_string())
        .collect::<Vec<_>>();
    if valid.is_empty() {
        return Err(i18n::translate(&ctx, "Error: No valid scan targets found"));
    }
    if options.dry_run {
        scheduled_log(
            &i18n::translate(
                &ctx,
                // Translators: The em dash separates the dry-run state from its consequence.
                "Dry run mode — scan not executed",
            ),
            false,
        );
        scheduled_log(
            &i18n::translate(&ctx, "  Skip on battery: {value}")
                .replace("{value}", &skip_on_battery.to_string()),
            false,
        );
        scheduled_log(
            &i18n::translate(&ctx, "  Auto quarantine: {value}")
                .replace("{value}", &auto_quarantine.to_string()),
            false,
        );
        let target_count = valid.len() as u64;
        let target_count_text = target_count.to_string();
        let target_list = format!("{valid:?}");
        scheduled_log(
            &trnf(
                &ctx,
                "  {count} target: {targets:?}",
                "  {count} targets: {targets:?}",
                target_count,
                &[
                    ("{count}", &target_count_text),
                    ("{targets:?}", &target_list),
                ],
            ),
            false,
        );
        return Ok(0);
    }
    let availability = scanner::dispatch(&ctx, "status", json!({}))?;
    if !availability
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let reason = availability
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("ClamAV is not installed or not accessible");
        let summary = i18n::translate(&ctx, "Scheduled scan failed: ClamAV not available");
        let _ = logs::dispatch(
            &ctx,
            "create",
            json!({
                "type": "scan", "status": "error", "summary": summary,
                "details": reason, "path": valid.join(", "), "scheduled": true,
            }),
        );
        scheduled_log(
            &i18n::translate(
                &ctx,
                // Translators: The em dash separates the unavailable component from `{error}`; preserve the raw diagnostic placeholder.
                "Error: ClamAV not available — {error}",
            )
            .replace("{error}", reason),
            false,
        );
        let _ = notify(
            &i18n::translate(&ctx, "Scheduled Scan Failed"),
            &i18n::translate(&ctx, "ClamAV is not available. Please install ClamAV."),
            "critical",
        );
        return Ok(2);
    }
    let target_summary = valid.join(", ");
    let result = scanner::scan_for_scheduler(&ctx, valid)?;
    let interrupted = ctx.interrupted();
    let infected = result
        .get("infected_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let status = result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("error");
    let mut quarantine_failures = Vec::new();
    let mut quarantined = 0_u64;
    if !interrupted && auto_quarantine && infected > 0 {
        for threat in result
            .get("threat_details")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|threat| !scanner::is_rule_match(threat))
        {
            let Some(path) = threat.get("file_path").and_then(Value::as_str) else {
                continue;
            };
            let Some(threat_name) = threat.get("threat_name").and_then(Value::as_str) else {
                continue;
            };
            match quarantine::dispatch(
                &ctx,
                "quarantine",
                json!({"path":path, "threat_name":threat_name}),
            ) {
                Ok(response) if response["status"] == "success" => quarantined += 1,
                Ok(response) => quarantine_failures.push(format!(
                    "{path}: {}",
                    response["error_message"]
                        .as_str()
                        .unwrap_or("quarantine failed")
                )),
                Err(error) => quarantine_failures.push(format!("{path}: {error}")),
            }
        }
    }
    let scanned = result
        .get("scanned_files")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let summary = if infected > 0 {
        let infected_text = infected.to_string();
        if quarantined > 0 {
            let quarantined_text = quarantined.to_string();
            trnf(
                &ctx,
                "Scheduled scan found {infected} threat, {quarantined} quarantined",
                "Scheduled scan found {infected} threats, {quarantined} quarantined",
                infected,
                &[
                    ("{infected}", &infected_text),
                    ("{quarantined}", &quarantined_text),
                ],
            )
        } else {
            trnf(
                &ctx,
                "Scheduled scan found {count} threat",
                "Scheduled scan found {count} threats",
                infected,
                &[("{count}", &infected_text)],
            )
        }
    } else if status == "error" || status == "cancelled" {
        i18n::translate(&ctx, "Scheduled scan completed with errors")
    } else {
        let scanned_text = scanned.to_string();
        trnf(
            &ctx,
            // Translators: The em dash separates the summary from the count; preserve `{count}`.
            "Scheduled scan completed — {count} file scanned, no threats",
            // Translators: The em dash separates the summary from the count; preserve `{count}`.
            "Scheduled scan completed — {count} files scanned, no threats",
            scanned,
            &[("{count}", &scanned_text)],
        )
    };
    let duration = result
        .get("duration_seconds")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let mut details = vec![
        i18n::translate(&ctx, "Scan Duration: {duration:.1f} seconds")
            .replace("{duration:.1f}", &format!("{duration:.1}")),
        i18n::translate(&ctx, "Files Scanned: {count}").replace("{count}", &scanned.to_string()),
        i18n::translate(&ctx, "Threats Found: {count}").replace("{count}", &infected.to_string()),
        i18n::translate(&ctx, "Targets: {targets}").replace("{targets}", &target_summary),
    ];
    if auto_quarantine && infected > 0 {
        details.push(
            i18n::translate(&ctx, "Quarantined: {count}")
                .replace("{count}", &quarantined.to_string()),
        );
        if !quarantine_failures.is_empty() {
            details.push(
                i18n::translate(&ctx, "Quarantine Failed: {count}")
                    .replace("{count}", &quarantine_failures.len().to_string()),
            );
        }
    }
    if let Some(threats) = result["threat_details"].as_array() {
        details.extend(threats.iter().filter_map(|threat| {
            threat["threat_name"]
                .as_str()
                .map(|name| format!("  - {name}"))
        }));
    }
    if let Some(error) = result["error_message"].as_str() {
        details.push(format!("Error: {error}"));
    }
    // The scheduler owns the single history entry, including quarantine results.
    let history = logs::dispatch(
        &ctx,
        "create",
        json!({
            "type": "scan",
            "status": if infected > 0 { "infected" } else if status == "error" { "error" } else { status },
            "summary": summary.clone(),
            "details": details.join("\n"),
            "path": target_summary,
            "duration": duration,
            "scanned_files": scanned,
            "infected_count": infected,
            "scheduled": true,
        }),
    );
    const HISTORY_SAVE_ERROR: &str = "Failed to save scheduled scan history";
    if let Err(error) = &history {
        let _ = writeln!(io::stderr().lock(), "{HISTORY_SAVE_ERROR}: {error}");
    }
    if interrupted {
        return Ok(130);
    }
    let history_failed = history.is_err();
    let completion = match (history_failed, infected > 0) {
        (true, true) => format!("{summary}\n{HISTORY_SAVE_ERROR}"),
        (true, false) => HISTORY_SAVE_ERROR.to_owned(),
        (false, _) => summary,
    };
    // scheduled_log tolerates a broken stderr, so the notification and exit code still follow.
    scheduled_log(&completion, false);
    if settings
        .get("notifications_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        let (title, body, urgency) = if infected > 0 {
            (
                i18n::translate(&ctx, "Scheduled Scan: Threats Detected!"),
                completion,
                "critical",
            )
        } else if history_failed {
            (
                i18n::translate(&ctx, "Scheduled Scan Failed"),
                completion,
                "normal",
            )
        } else if status == "error" || status == "cancelled" {
            (
                i18n::translate(&ctx, "Scheduled Scan Completed"),
                i18n::translate(
                    &ctx,
                    "Scan completed with some errors. Check logs for details.",
                ),
                "normal",
            )
        } else {
            (
                i18n::translate(&ctx, "Scheduled Scan Complete"),
                completion,
                "low",
            )
        };
        let _ = notify(&title, &body, urgency);
    }
    // Keep individual quarantine failure paths for verbose output.
    if !quarantine_failures.is_empty() {
        let failure_count = quarantine_failures.len() as u64;
        let failure_count_text = failure_count.to_string();
        scheduled_log(
            &trnf(
                &ctx,
                "Failed to quarantine: {count} file",
                "Failed to quarantine: {count} files",
                failure_count,
                &[("{count}", &failure_count_text)],
            ),
            false,
        );
        if options.verbose {
            for failure in quarantine_failures {
                scheduled_log(&format!("  - {failure}"), false);
            }
        }
    }
    // A detection keeps exit code 1 so callers still see it; the storage error is reported above.
    Ok(if infected > 0 {
        1
    } else if history_failed || status == "error" || status == "cancelled" {
        2
    } else {
        0
    })
}

fn battery_skip_details(ctx: &Context, charge_percent: Option<f64>) -> String {
    match charge_percent {
        Some(percent) => i18n::translate(
            ctx,
            "Battery level: {percent:.0f}%\nScan skipped due to battery-aware settings.",
        )
        .replace("{percent:.0f}", &format!("{percent:.0}")),
        None => i18n::translate(ctx, "Scan skipped due to battery-aware settings."),
    }
}

fn battery_skip_message(ctx: &Context, charge_percent: Option<f64>) -> String {
    match charge_percent {
        Some(percent) => i18n::translate(
            ctx,
            "Skipping scan: running on battery power ({percent:.0f}%)",
        )
        .replace("{percent:.0f}", &format!("{percent:.0}")),
        None => i18n::translate(ctx, "Skipping scan: running on battery power"),
    }
}

fn expand_target(target: &str) -> PathBuf {
    if target == "~" {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(target));
    }
    if let Some(rest) = target.strip_prefix("~/") {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("~"))
            .join(rest);
    }
    PathBuf::from(target)
}

struct ScheduledOptions {
    skip_on_battery: Option<bool>,
    auto_quarantine: Option<bool>,
    targets: Vec<String>,
    dry_run: bool,
    verbose: bool,
    help: bool,
}
impl ScheduledOptions {
    fn parse(args: &[String]) -> AppResult<Self> {
        let mut options = Self {
            skip_on_battery: None,
            auto_quarantine: None,
            targets: Vec::new(),
            dry_run: false,
            verbose: false,
            help: false,
        };
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "--skip-on-battery" => options.skip_on_battery = Some(true),
                "--auto-quarantine" => options.auto_quarantine = Some(true),
                "--dry-run" => options.dry_run = true,
                "--verbose" | "-v" => options.verbose = true,
                "--help" | "-h" => options.help = true,
                "--target" => {
                    index += 1;
                    options.targets.push(
                        args.get(index)
                            .ok_or_else(|| "--target requires a path".to_owned())?
                            .to_owned(),
                    );
                }
                value => return Err(format!("Unknown scheduled scan option: {value}")),
            }
            index += 1;
        }
        Ok(options)
    }
}
fn scheduled_log(message: &str, _verbose_only: bool) {
    let _ = writeln!(
        io::stderr().lock(),
        "[{}] {message}",
        local_now().strftime("%Y-%m-%d %H:%M:%S")
    );
}

/// notify-send converts its arguments from the locale's codeset, so it needs
/// the user's locale for translated, non-ASCII text.
fn notify_send_command(args: &[String]) -> std::process::Command {
    host_app_command("notify-send", args)
}

fn notify(title: &str, body: &str, urgency: &str) -> AppResult<()> {
    let mut args = vec![
        format!("--urgency={urgency}"),
        "--app-name=ClamUI".to_owned(),
    ];
    let user_icon = env::var_os("HOME").map(PathBuf::from).map(|home| {
        home.join(".local/share/icons/hicolor/scalable/apps/io.github.linx_systems.ClamUI.png")
    });
    let snap_icon = crate::common::snap_root().map(|root| {
        root.join("usr/share/icons/hicolor/128x128/apps/io.github.linx_systems.ClamUI.png")
    });
    let icon = snap_icon
        .into_iter()
        .chain([
            PathBuf::from(
                "/app/share/icons/hicolor/scalable/apps/io.github.linx_systems.ClamUI.png",
            ),
            PathBuf::from(
                "/usr/share/icons/hicolor/scalable/apps/io.github.linx_systems.ClamUI.png",
            ),
        ])
        .chain(user_icon)
        .find(|path| path.exists())
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "dialog-warning".to_owned());
    args.push(format!("--icon={icon}"));
    args.push(title.to_owned());
    args.push(body.to_owned());
    let mut child = notify_send_command(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("Could not send notification: {error}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("Could not send notification: {error}"))?
        {
            return if status.success() {
                Ok(())
            } else {
                Err("notify-send failed".to_owned())
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("notify-send timed out".to_owned());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn value_string(object: &Map<String, Value>, normalized: &str, persisted: &str) -> Option<String> {
    object
        .get(normalized)
        .or_else(|| object.get(persisted))
        .and_then(Value::as_str)
        .map(str::to_owned)
}
fn value_bool(object: &Map<String, Value>, normalized: &str, persisted: &str) -> Option<bool> {
    object
        .get(normalized)
        .or_else(|| object.get(persisted))
        .and_then(Value::as_bool)
}
fn value_integer(object: &Map<String, Value>, normalized: &str, persisted: &str) -> Option<i64> {
    object
        .get(normalized)
        .or_else(|| object.get(persisted))
        .and_then(Value::as_i64)
}
fn value_strings(
    object: &Map<String, Value>,
    normalized: &str,
    persisted: &str,
) -> AppResult<Vec<String>> {
    match object.get(normalized).or_else(|| object.get(persisted)) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "Schedule targets must be strings".to_owned())
            })
            .collect(),
        Some(_) => Err("Schedule targets must be an array".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{battery_skip_details, notify_send_command};
    use crate::common::{Context, Paths};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn battery_skip_detail_retains_an_observed_percentage_unit() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "clamui-scheduler-battery-detail-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("temporary root");
        let context = Context::with_paths(Paths {
            home: root.join("home"),
            config_dir: root.join("config/clamui"),
            data_dir: root.join("data/clamui"),
        })
        .expect("context");
        // The assertions below compare English text; keep the host locale out of it.
        context
            .update_settings(serde_json::json!({"language": "en"}))
            .expect("set test language");
        let observed_details = battery_skip_details(&context, Some(57.0));
        assert!(
            observed_details.contains("57%"),
            "observed battery charge must retain its percent unit"
        );
        let unknown_details = battery_skip_details(&context, None);
        assert!(
            !unknown_details.chars().any(char::is_numeric),
            "unknown battery charge must not fabricate a numeric percentage"
        );

        drop(context);
        fs::remove_dir_all(root).expect("temporary root cleanup");
    }

    #[test]
    fn notifications_keep_the_user_locale_for_translated_text() {
        let command = notify_send_command(&["Überprüfung abgeschlossen".to_owned()]);
        let locale_overrides = command
            .get_envs()
            .filter(|(name, _)| *name == "LC_ALL" || *name == "LANGUAGE")
            .count();
        let locale_args = command
            .get_args()
            .filter(|arg| arg.to_string_lossy().starts_with("--env=L"))
            .count();
        assert_eq!(locale_overrides, 0);
        assert_eq!(locale_args, 0);
    }
}
