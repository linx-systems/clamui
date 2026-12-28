use crate::common::{host_command, is_flatpak};
use crate::host_probe::run_limited_command;
use crate::AppResult;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const DATABASE_SUFFIXES: [&str; 3] = ["cvd", "cld", "cud"];
const DEFAULT_DATABASE_DIRS: [&str; 2] = ["/var/lib/clamav", "/usr/local/share/clamav"];
pub(crate) const CLAMD_CONFIGS: [&str; 3] = [
    "/etc/clamav/clamd.conf",
    "/etc/clamd.d/scan.conf",
    "/etc/clamd.conf",
];
pub(crate) const FRESHCLAM_CONFIGS: [&str; 3] = [
    "/etc/clamav/freshclam.conf",
    "/etc/freshclam.conf",
    "/usr/local/etc/freshclam.conf",
];

// `find` emits timestamp-only records, but the capture remains bounded rather
// than allowing an unexpected host directory to allocate unbounded memory.
const DATABASE_INVENTORY_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
const DATABASE_INVENTORY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DatabaseDirectoryInventory {
    pub files: u64,
    pub latest_modified_unix: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Probe {
    pub available: bool,
    pub detail: Option<String>,
    pub path: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ComponentRow {
    pub id: &'static str,
    pub name: &'static str,
    pub status: String,
    pub detail: Option<String>,
    pub version: Option<String>,
    pub install_command: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BatteryObservation {
    pub on_battery: bool,
    pub charge_percent: Option<f64>,
}

pub fn run_host(
    program: &str,
    args: &[String],
    timeout: Option<u64>,
) -> AppResult<std::process::Output> {
    let mut command = host_command(program, args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("Unable to run {program}: {error}"))?;
    let deadline = timeout.map(|seconds| Instant::now() + Duration::from_secs(seconds));
    loop {
        if child
            .try_wait()
            .map_err(|error| format!("Unable to wait for {program}: {error}"))?
            .is_some()
        {
            return child
                .wait_with_output()
                .map_err(|error| format!("Unable to read {program} output: {error}"));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{program} timed out"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn host_binary(binary: &str) -> Option<String> {
    if !binary
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_')
    {
        return None;
    }
    let args = vec![binary.to_owned()];
    // A missing `which` makes the spawn itself fail; fall through to the
    // fixed system directories instead of giving up.
    if let Ok(output) = run_host("which", &args, Some(5)) {
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !path.is_empty() {
                return Some(path);
            }
        }
    }
    fallback_binary_paths(binary, nixos_host())
        .into_iter()
        .find(|candidate| host_regular_executable(candidate))
}

/// Standard system directories probed when `which` is unavailable or fails.
///
/// Minimal installs (for example the openSUSE Tumbleweed Minimal VM image) do
/// not ship `which`, so package-manager binaries such as `/usr/bin/zypper`
/// must still be found without it. NixOS links its system tools from the
/// current system generation instead.
fn fallback_binary_paths(binary: &str, nixos_host: bool) -> Vec<String> {
    let mut paths = vec![
        format!("/usr/sbin/{binary}"),
        format!("/usr/bin/{binary}"),
        format!("/sbin/{binary}"),
        format!("/bin/{binary}"),
    ];
    if nixos_host {
        paths.push(format!("{}/{binary}", crate::host_probe::NIXOS_SYSTEM_BIN));
    }
    paths
}

fn host_regular_executable(path: &str) -> bool {
    let args = vec![
        "-f".to_owned(),
        path.to_owned(),
        "-a".to_owned(),
        "-x".to_owned(),
        path.to_owned(),
    ];
    run_host("test", &args, Some(5))
        .map(|output| output.status.success())
        .unwrap_or(false)
}

pub fn config_file_exists(path: &str) -> bool {
    if path.is_empty() || !Path::new(path).is_absolute() {
        return false;
    }
    if is_flatpak() {
        let args = vec!["-f".to_owned(), path.to_owned()];
        return run_host("test", &args, Some(5))
            .map(|output| output.status.success())
            .unwrap_or(false);
    }
    Path::new(path).is_file()
}

pub fn read_host_bytes(path: &str) -> AppResult<Vec<u8>> {
    if path.is_empty() || !Path::new(path).is_absolute() {
        return Err("Host path must be absolute".to_owned());
    }
    if !is_flatpak() {
        return fs::read(path).map_err(|error| format!("Cannot read {path}: {error}"));
    }
    let output = run_host("cat", &[path.to_owned()], Some(10))?;
    if !output.status.success() {
        return Err(format!(
            "Cannot read {path}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

pub fn read_host_file(path: &str) -> AppResult<String> {
    let bytes = read_host_bytes(path)?;
    match String::from_utf8(bytes) {
        Ok(content) => Ok(content),
        Err(error) => Ok(error.into_bytes().into_iter().map(char::from).collect()),
    }
}

fn directive(path: &str, key: &str) -> Option<String> {
    let content = read_host_file(path).ok()?;
    content.lines().find_map(|raw| {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let actual_key = parts.next()?;
        let value = parts.next()?.trim();
        (actual_key == key && !value.is_empty()).then(|| value.to_owned())
    })
}

pub fn detect_clamd_conf_path() -> Option<String> {
    CLAMD_CONFIGS
        .iter()
        .find(|path| config_file_exists(path))
        .map(|path| (*path).to_owned())
}

pub fn detect_freshclam_conf_path() -> Option<String> {
    FRESHCLAM_CONFIGS
        .iter()
        .find(|path| config_file_exists(path))
        .map(|path| (*path).to_owned())
}

pub fn resolve_clamd_conf_path(configured: Option<&str>) -> Option<String> {
    configured
        .filter(|path| !is_legacy_flatpak_config(path, "clamd.conf") && config_file_exists(path))
        .map(str::to_owned)
        .or_else(detect_clamd_conf_path)
}

pub fn is_legacy_flatpak_config(path: &str, name: &str) -> bool {
    is_flatpak()
        && std::env::var_os("HOME")
            .map(|home| Path::new(&home).join(".config/clamav").join(name) == Path::new(path))
            .unwrap_or(false)
}

pub(crate) fn configured_freshclam_conf_path(configured: Option<&str>) -> Option<&str> {
    configured.filter(|path| {
        !is_legacy_flatpak_config(path, "freshclam.conf") && config_file_exists(path)
    })
}

pub fn resolve_freshclam_conf_path(configured: Option<&str>) -> Option<String> {
    configured_freshclam_conf_path(configured)
        .map(str::to_owned)
        .or_else(detect_freshclam_conf_path)
}

pub fn freshclam_database_dir(config_path: Option<&str>) -> String {
    config_path
        .and_then(|path| directive(path, "DatabaseDirectory"))
        .filter(|path| Path::new(path).is_absolute())
        .unwrap_or_else(|| DEFAULT_DATABASE_DIRS[0].to_owned())
}

pub fn clamd_socket_path(config_path: Option<&str>) -> Option<String> {
    if let Some(path) = config_path.and_then(|path| directive(path, "LocalSocket")) {
        if host_path_exists(&path) {
            return Some(path);
        }
    }
    [
        "/var/run/clamav/clamd.ctl",
        "/run/clamav/clamd.ctl",
        "/run/clamd.scan/clamd.sock",
        "/var/run/clamd.scan/clamd.sock",
    ]
    .into_iter()
    .find(|path| host_path_exists(path))
    .map(str::to_owned)
}

fn host_path_exists(path: &str) -> bool {
    if is_flatpak() {
        return run_host("test", &["-e".to_owned(), path.to_owned()], Some(5))
            .map(|output| output.status.success())
            .unwrap_or(false);
    }
    Path::new(path).exists()
}

pub fn check_clamd_connection(config_path: Option<&str>) -> Probe {
    let Some(binary) = host_binary("clamdscan") else {
        return Probe {
            available: false,
            detail: Some(missing_tool_message("clamdscan")),
            path: None,
        };
    };
    if !is_flatpak() && clamd_socket_path(config_path).is_none() {
        return Probe {
            available: false,
            detail: Some("Could not find clamd socket. Is clamav-daemon installed?".to_owned()),
            path: Some(binary),
        };
    }
    let mut args = Vec::new();
    if let Some(config_path) = config_path {
        args.push(format!("--config-file={config_path}"));
    }
    args.extend(["--ping".to_owned(), "3".to_owned()]);
    match run_host("clamdscan", &args, Some(10)) {
        Ok(output)
            if output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("PONG") =>
        {
            Probe {
                available: true,
                detail: Some("PONG".to_owned()),
                path: Some(binary),
            }
        }
        Ok(output) => Probe {
            available: false,
            detail: Some(format!("Daemon not responding: {}", output_text(&output))),
            path: Some(binary),
        },
        Err(error) => Probe {
            available: false,
            detail: Some(error),
            path: Some(binary),
        },
    }
}

fn output_text(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !stderr.is_empty() {
        stderr
    } else {
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }
}

pub fn check_tool(binary: &str) -> Probe {
    let Some(path) = host_binary(binary) else {
        return Probe {
            available: false,
            detail: Some(missing_tool_message(binary)),
            path: None,
        };
    };
    let mut args = vec!["--version".to_owned()];
    if binary == "freshclam" {
        args.push("--config-file=/dev/null".to_owned());
    }
    match run_host(binary, &args, Some(10)) {
        Ok(output) if output.status.success() => Probe {
            available: true,
            detail: Some(String::from_utf8_lossy(&output.stdout).trim().to_owned()),
            path: Some(path),
        },
        Ok(output) => Probe {
            available: false,
            detail: Some(format!(
                "{binary} found but returned error: {}",
                output_text(&output)
            )),
            path: Some(path),
        },
        Err(error) => Probe {
            available: false,
            detail: Some(error),
            path: Some(path),
        },
    }
}

fn host_systemd_unit_exists(name: &str) -> bool {
    run_host(
        "systemctl",
        &[
            "show".to_owned(),
            "-p".to_owned(),
            "LoadState".to_owned(),
            "--value".to_owned(),
            name.to_owned(),
        ],
        Some(5),
    )
    .map(|output| {
        output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "loaded"
    })
    .unwrap_or(false)
}

fn clamd_daemon_status() -> (String, Option<String>) {
    let mut saw_service = false;
    for service in [
        "clamav-daemon.service",
        "clamd@scan.service",
        "clamd.service",
    ] {
        let Ok(output) = run_host(
            "systemctl",
            &["is-active".to_owned(), service.to_owned()],
            Some(5),
        ) else {
            continue;
        };
        let state = String::from_utf8_lossy(&output.stdout)
            .trim()
            .to_ascii_lowercase();
        if state == "active" {
            return ("running".to_owned(), Some(format!("{service} is active")));
        }
        if matches!(
            state.as_str(),
            "inactive" | "failed" | "activating" | "deactivating"
        ) && host_systemd_unit_exists(service)
        {
            saw_service = true;
        }
    }
    if run_host("pgrep", &["-x".to_owned(), "clamd".to_owned()], Some(5))
        .map(|output| output.status.success())
        .unwrap_or(false)
    {
        return (
            "running".to_owned(),
            Some("clamd daemon is running".to_owned()),
        );
    }
    if saw_service {
        return (
            "stopped".to_owned(),
            Some("clamd service is installed but not active".to_owned()),
        );
    }
    if host_binary("clamd").is_none() {
        return (
            "not_installed".to_owned(),
            Some("clamd is not installed".to_owned()),
        );
    }
    (
        "stopped".to_owned(),
        Some("clamd daemon is not running".to_owned()),
    )
}

pub fn database_available(config_path: Option<&str>, require_readable: bool) -> Probe {
    let configured_dir = config_path.and_then(|path| directive(path, "DatabaseDirectory"));
    let mut dirs = configured_dir.into_iter().collect::<Vec<_>>();
    dirs.extend(DEFAULT_DATABASE_DIRS.iter().map(|path| (*path).to_owned()));
    dirs.sort();
    dirs.dedup();
    let mut errors = Vec::new();
    for dir in dirs {
        match database_in_dir(&dir, require_readable) {
            Ok(true) => {
                return Probe {
                    available: true,
                    detail: None,
                    path: Some(dir),
                }
            }
            Ok(false) => errors.push(format!("No virus database files found in {dir}")),
            Err(error) => errors.push(error),
        }
    }
    Probe {
        available: false,
        detail: Some(errors.join("; ")),
        path: None,
    }
}

fn database_in_dir(dir: &str, require_readable: bool) -> AppResult<bool> {
    if is_flatpak() {
        let script = "found=0; for f in \"$1\"/*.cvd \"$1\"/*.cld \"$1\"/*.cud; do [ -f \"$f\" ] || continue; found=1; if [ \"$2\" = 1 ]; then [ -r \"$f\" ] || continue; fi; exit 0; done; [ \"$found\" = 1 ] && exit 2; exit 1";
        let output = run_host(
            "sh",
            &[
                "-c".to_owned(),
                script.to_owned(),
                "clamui-db-probe".to_owned(),
                dir.to_owned(),
                if require_readable { "1" } else { "0" }.to_owned(),
            ],
            Some(5),
        )?;
        if output.status.code() == Some(2) {
            return Err("Virus database files exist but are not readable by this user. Use the ClamAV daemon backend or grant this user read access through your system's ClamAV configuration.".to_owned());
        }
        return Ok(output.status.success());
    }
    let directory = Path::new(dir);
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("Error accessing database {dir}: {error}"))?;
    let mut unreadable = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    DATABASE_SUFFIXES.contains(&extension.to_ascii_lowercase().as_str())
                })
        {
            if !require_readable || fs::File::open(&path).is_ok() {
                return Ok(true);
            }
            unreadable = true;
        }
    }
    if unreadable {
        return Err("Virus database files exist but are not readable by this user. Use the ClamAV daemon backend or grant this user read access through your system's ClamAV configuration.".to_owned());
    }
    Ok(false)
}

/// Returns database-file metadata from the host filesystem.
///
/// Flatpak must not inspect its sandbox's `/var` directly. The host branch
/// emits timestamps only, so database filenames (which may contain arbitrary
/// bytes) never need to cross the process boundary.
pub(crate) fn database_directory_inventory(dir: &str) -> AppResult<DatabaseDirectoryInventory> {
    if is_flatpak() {
        let find_dir = if dir.starts_with('-') {
            format!("./{dir}")
        } else {
            dir.to_owned()
        };
        let directory = run_host("test", &["-d".to_owned(), find_dir.clone()], Some(5))?;
        if !directory.status.success() {
            return Err(format!(
                "Error accessing database {dir}: {}",
                String::from_utf8_lossy(&directory.stderr).trim()
            ));
        }
        return host_database_directory_inventory(&find_dir);
    }

    let entries =
        fs::read_dir(dir).map_err(|error| format!("Error accessing database {dir}: {error}"))?;
    let mut inventory = DatabaseDirectoryInventory::default();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".cvd") && !name.ends_with(".cld") && !name.ends_with(".cud") {
            continue;
        }
        inventory.files += 1;
        if let Ok(modified) = entry.metadata().and_then(|metadata| metadata.modified()) {
            if let Ok(modified) = modified.duration_since(std::time::UNIX_EPOCH) {
                let modified = modified.as_secs();
                inventory.latest_modified_unix = Some(
                    inventory
                        .latest_modified_unix
                        .map_or(modified, |current| current.max(modified)),
                );
            }
        }
    }
    Ok(inventory)
}

fn host_database_directory_inventory(dir: &str) -> AppResult<DatabaseDirectoryInventory> {
    let output = run_limited_command(
        "find",
        &[
            "-H",
            dir,
            "-mindepth",
            "1",
            "-maxdepth",
            "1",
            "(",
            "-name",
            "*.cvd",
            "-o",
            "-name",
            "*.cld",
            "-o",
            "-name",
            "*.cud",
            ")",
            "-printf",
            "%T@\n",
        ],
        DATABASE_INVENTORY_TIMEOUT,
        DATABASE_INVENTORY_OUTPUT_LIMIT,
    );
    if output.timed_out {
        return Err(format!("Timed out accessing database {dir}"));
    }
    if output.truncated {
        return Err(format!(
            "Database inventory output was incomplete for {dir}"
        ));
    }
    if output.invalid_utf8 {
        return Err(format!("Database inventory output was invalid for {dir}"));
    }
    if output.code != Some(0) {
        return Err(format!("Error accessing database {dir}"));
    }
    database_inventory_from_timestamps(&output.stdout)
}

fn database_inventory_from_timestamps(timestamps: &str) -> AppResult<DatabaseDirectoryInventory> {
    let mut inventory = DatabaseDirectoryInventory::default();
    for timestamp in timestamps.lines() {
        inventory.files += 1;
        if let Some(timestamp) = parse_database_timestamp(timestamp)? {
            inventory.latest_modified_unix = Some(
                inventory
                    .latest_modified_unix
                    .map_or(timestamp, |current| current.max(timestamp)),
            );
        }
    }
    Ok(inventory)
}

fn parse_database_timestamp(timestamp: &str) -> AppResult<Option<u64>> {
    let timestamp = timestamp.trim();
    if timestamp.starts_with('-') {
        return Ok(None);
    }
    let mut parts = timestamp.split('.');
    let seconds = parts.next().unwrap_or_default();
    let fraction = parts.next();
    if seconds.is_empty()
        || !seconds.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.is_some_and(|fraction| {
            fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        })
        || parts.next().is_some()
    {
        return Err(format!("Invalid database timestamp: {timestamp}"));
    }
    seconds
        .parse()
        .map(Some)
        .map_err(|error| format!("Invalid database timestamp {timestamp}: {error}"))
}

pub fn database_status(config_path: Option<&str>) -> Value {
    database_status_from_probe(database_available(config_path, true))
}

pub(crate) fn database_status_in_dir(dir: &str) -> Value {
    let (available, detail) = match database_in_dir(dir, true) {
        Ok(true) => (true, None),
        Ok(false) => (
            false,
            Some(format!("No virus database files found in {dir}")),
        ),
        Err(error) => (false, Some(error)),
    };
    database_status_from_probe(Probe {
        available,
        detail,
        path: Some(dir.to_owned()),
    })
}

fn database_status_from_probe(probe: Probe) -> Value {
    if !probe.available {
        return json!({"available": false, "detail": probe.detail, "path": probe.path, "age_days": Value::Null, "updated_at": Value::Null});
    }
    let Some(dir) = probe.path.clone() else {
        return json!({"available": true, "detail": probe.detail, "path": Value::Null, "age_days": Value::Null, "updated_at": Value::Null});
    };
    let newest = if is_flatpak() {
        let script = "find -H \"$1\" -maxdepth 1 -type f \\( -iname '*.cvd' -o -iname '*.cld' -o -iname '*.cud' \\) -printf '%T@ %p\\n' | sort -nr | head -n 1";
        run_host(
            "sh",
            &[
                "-c".to_owned(),
                script.to_owned(),
                "clamui-db-stat".to_owned(),
                dir.clone(),
            ],
            Some(5),
        )
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|line| {
            line.split_once(' ').and_then(|(timestamp, path)| {
                timestamp
                    .parse::<f64>()
                    .ok()
                    .map(|timestamp| (timestamp as i64, path.trim().to_owned()))
            })
        })
    } else {
        fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                let extension = path.extension()?.to_str()?.to_ascii_lowercase();
                DATABASE_SUFFIXES
                    .contains(&extension.as_str())
                    .then_some(path)
            })
            .filter_map(|path| {
                path.metadata().ok()?.modified().ok().and_then(|modified| {
                    modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|duration| (duration.as_secs() as i64, path.display().to_string()))
                })
            })
            .max_by_key(|(timestamp, _)| *timestamp)
    };
    match newest {
        Some((timestamp, path)) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs() as i64)
                .unwrap_or(timestamp);
            let age_days = ((now - timestamp).max(0) as f64 / 86_400.0).floor() as u64;
            let updated_at = jiff::Timestamp::new(timestamp, 0).ok().map(|time| {
                crate::common::format_rfc3339(&time.to_zoned_datetime(jiff::tz::TimeZone::UTC))
            });
            json!({"available": true, "detail": probe.detail, "path": path, "age_days": age_days, "updated_at": updated_at})
        }
        None => {
            json!({"available": true, "detail": probe.detail, "path": dir, "age_days": Value::Null, "updated_at": Value::Null})
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Distro {
    Debian,
    Fedora,
    FedoraAtomic,
    Arch,
    Suse,
}

pub(crate) fn distro() -> Option<Distro> {
    let source = read_host_file("/etc/os-release").ok()?;
    parse_distro(&source)
}

/// Removes one pair of matching quotes. A value with an unpaired quote stays
/// as it is, so an invalid ID does not pass as a valid one.
fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

fn os_release_values(source: &str) -> BTreeMap<&str, String> {
    source
        .lines()
        .filter_map(|line| {
            line.split_once('=')
                .map(|(key, value)| (key.trim(), unquote(value.trim()).to_ascii_lowercase()))
        })
        .collect()
}

/// What the host's os-release says about NixOS. Only the exact `ID` counts,
/// as in [`parse_distro`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostOs {
    NixOs,
    Other,
    /// No os-release could be read, so the host is not identified.
    Unknown,
}

pub(crate) fn host_os_from(source: Option<&str>) -> HostOs {
    let Some(source) = source else {
        return HostOs::Unknown;
    };
    match os_release_values(source).get("ID").map(|id| id.trim()) {
        Some("nixos") => HostOs::NixOs,
        // Without a usable ID the host is not identified.
        None | Some("") => HostOs::Unknown,
        Some(id)
            if !id.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            }) =>
        {
            HostOs::Unknown
        }
        Some(_) => HostOs::Other,
    }
}

/// The host system, read once from os-release (`/etc/os-release`, then
/// `/usr/lib/os-release`). In Flatpak the host's file is read, not the
/// runtime's.
pub fn host_os() -> HostOs {
    static HOST_OS: OnceLock<HostOs> = OnceLock::new();
    *HOST_OS.get_or_init(|| {
        let source = if is_flatpak() {
            fs::read_to_string("/run/host/os-release")
                .ok()
                .or_else(|| read_host_file("/etc/os-release").ok())
                .or_else(|| read_host_file("/usr/lib/os-release").ok())
        } else {
            fs::read_to_string("/etc/os-release")
                .ok()
                .or_else(|| fs::read_to_string("/usr/lib/os-release").ok())
        };
        host_os_from(source.as_deref())
    })
}

/// True when the host runs NixOS. There the ClamAV configuration comes from
/// the declarative system configuration (`services.clamav`), so ClamUI shows
/// it read-only and never offers to install a helper package.
pub fn nixos_host() -> bool {
    host_os() == HostOs::NixOs
}

/// Resolve a distribution family from an os-release document.
///
/// Only the exact `ID` is authoritative; `ID_LIKE` is deliberately ignored so
/// that derivatives sharing a package manager but not package names are not
/// misdetected (e.g. transactional openSUSE MicroOS/Aeon, which use
/// `transactional-update` instead of `zypper`).
pub(crate) fn parse_distro(source: &str) -> Option<Distro> {
    let values = os_release_values(source);
    match values.get("ID").map(String::as_str) {
        Some("debian" | "ubuntu" | "linuxmint" | "pop") => Some(Distro::Debian),
        Some("fedora")
            if values.get("VARIANT_ID").is_some_and(|variant| {
                matches!(
                    variant.as_str(),
                    "silverblue"
                        | "kinoite"
                        | "sericea"
                        | "onyx"
                        | "sway-atomic"
                        | "budgie-atomic"
                        | "cosmic-atomic"
                ) || variant.ends_with("-atomic")
            }) =>
        {
            Some(Distro::FedoraAtomic)
        }
        Some("fedora") => Some(Distro::Fedora),
        Some("arch" | "manjaro") => Some(Distro::Arch),
        Some("opensuse-tumbleweed" | "opensuse-leap") => Some(Distro::Suse),
        _ => None,
    }
}

pub fn install_command(target: &str) -> Option<String> {
    install_command_for(distro()?, target)
}

pub(crate) fn install_command_for(distro: Distro, target: &str) -> Option<String> {
    let command = match (distro, target) {
        (Distro::Debian, "clamav" | "clamscan") => "sudo apt install clamav clamav-daemon",
        (Distro::Debian, "freshclam") => "sudo apt install clamav-freshclam",
        (Distro::Debian, "clamdscan" | "clamd") => "sudo apt install clamav-daemon",
        (Distro::Debian, "firewall") => "sudo apt install ufw && sudo ufw enable",
        (Distro::Debian, "firewall_gui") => "sudo apt install gufw",
        (Distro::Debian, "automatic_updates") => "sudo apt install unattended-upgrades",
        (Distro::Debian, "intrusion_prevention") => "sudo apt install fail2ban",
        (Distro::Debian, "lynis") => "sudo apt install lynis",
        (Distro::Debian, "chkrootkit") => "sudo apt install chkrootkit",
        (Distro::Fedora, "clamav" | "clamscan") => "sudo dnf install clamav clamd",
        (Distro::Fedora, "freshclam") => "sudo dnf install clamav-freshclam",
        (Distro::Fedora, "clamdscan" | "clamd") => "sudo dnf install clamd",
        (Distro::Fedora, "firewall") => {
            "sudo dnf install firewalld && sudo systemctl enable --now firewalld"
        }
        (Distro::Fedora, "firewall_gui") => "sudo dnf install firewall-config",
        (Distro::Fedora, "automatic_updates") => "sudo dnf install dnf-automatic",
        (Distro::Fedora, "intrusion_prevention") => "sudo dnf install fail2ban",
        (Distro::Fedora, "lynis") => "sudo dnf install lynis",
        (Distro::Fedora, "chkrootkit") => "sudo dnf install chkrootkit",
        (Distro::Arch, "clamav" | "clamscan" | "freshclam" | "clamdscan" | "clamd") => {
            "sudo pacman -S clamav"
        }
        (Distro::Arch, "firewall") => {
            "sudo pacman -S firewalld && sudo systemctl enable --now firewalld"
        }
        (Distro::Arch, "firewall_gui") => "sudo pacman -S firewall-config",
        (Distro::Arch, "intrusion_prevention") => "sudo pacman -S fail2ban",
        (Distro::Arch, "lynis") => "sudo pacman -S lynis",
        (Distro::FedoraAtomic, "clamav" | "clamscan") => {
            "sudo rpm-ostree install clamav clamd\nsudo systemctl reboot"
        }
        (Distro::FedoraAtomic, "freshclam") => {
            "sudo rpm-ostree install clamav-freshclam\nsudo systemctl reboot"
        }
        (Distro::FedoraAtomic, "clamdscan" | "clamd") => {
            "sudo rpm-ostree install clamd\nsudo systemctl reboot"
        }
        (Distro::FedoraAtomic, "lynis") => "sudo rpm-ostree install lynis\nsudo systemctl reboot",
        (Distro::FedoraAtomic, "chkrootkit") => {
            "sudo rpm-ostree install chkrootkit\nsudo systemctl reboot"
        }
        (Distro::Suse, "clamav" | "clamscan" | "freshclam" | "clamdscan" | "clamd") => {
            "sudo zypper install clamav"
        }
        (Distro::Suse, "firewall") => {
            "sudo zypper install firewalld && sudo systemctl enable --now firewalld"
        }
        (Distro::Suse, "firewall_gui") => "sudo zypper install firewall-config",
        (Distro::Suse, "automatic_updates") => {
            "sudo zypper install os-update && sudo systemctl enable --now os-update.timer"
        }
        (Distro::Suse, "intrusion_prevention") => "sudo zypper install fail2ban",
        (Distro::Suse, "lynis") => "sudo zypper install lynis",
        _ => return None,
    };
    Some(command.to_owned())
}

fn missing_tool_message(binary: &str) -> String {
    match install_command(binary) {
        Some(command) => format!("{binary} is not installed. Please install it with: {command}"),
        None => format!(
            "{binary} is not installed. Install the required ClamAV package for your distribution."
        ),
    }
}

pub fn components_status(config_path: Option<&str>) -> Value {
    let clamscan = check_tool("clamscan");
    let freshclam = check_tool("freshclam");
    let clamdscan = check_tool("clamdscan");
    let (daemon_status, daemon_detail) = clamd_daemon_status();
    let mut rows = [
        ("clamscan", "ClamAV Scanner", clamscan),
        ("freshclam", "Virus Database Updater", freshclam),
        ("clamdscan", "ClamAV Daemon Scanner", clamdscan),
    ]
    .into_iter()
    .map(|(id, name, probe)| ComponentRow {
        id,
        name,
        status: if probe.available {
            "installed".to_owned()
        } else {
            "missing".to_owned()
        },
        version: probe.available.then(|| probe.detail.clone()).flatten(),
        detail: probe.detail,
        install_command: (!probe.available).then(|| install_command(id)).flatten(),
    })
    .collect::<Vec<_>>();
    rows.push(ComponentRow {
        id: "clamd",
        name: "ClamAV Daemon",
        status: daemon_status.clone(),
        detail: daemon_detail,
        version: None,
        install_command: (daemon_status != "running")
            .then(|| install_command("clamd"))
            .flatten(),
    });
    json!({"components": rows, "database": database_status(config_path)})
}

pub fn battery_observation() -> BatteryObservation {
    // Old psutil semantics are fail-open: no battery or unknown AC state means
    // "plugged in". A known online AC adapter always wins over a concurrently
    // stale Discharging battery status. Charge remains independently observed
    // so callers can accurately explain an actual battery skip.
    battery_observation_in(Path::new("/sys/class/power_supply"))
}

fn battery_observation_in(root: &Path) -> BatteryObservation {
    let Ok(entries) = fs::read_dir(root) else {
        return BatteryObservation {
            on_battery: false,
            charge_percent: None,
        };
    };
    let mut battery_discharging = false;
    let mut ac_online = false;
    let mut charge_total = 0.0;
    let mut charge_count = 0_u32;
    for entry in entries.flatten() {
        let path = entry.path();
        // Peripherals such as HID mice and keyboards report scope=Device and
        // say nothing about how the system itself is powered.
        if fs::read_to_string(path.join("scope"))
            .ok()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("device"))
        {
            continue;
        }
        let kind = fs::read_to_string(path.join("type"))
            .ok()
            .map(|value| value.trim().to_owned());
        match kind.as_deref() {
            Some("Mains" | "AC" | "USB") => {
                ac_online |= fs::read_to_string(path.join("online"))
                    .ok()
                    .is_some_and(|value| value.trim() == "1");
            }
            Some("Battery") => {
                battery_discharging |= fs::read_to_string(path.join("status"))
                    .ok()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("discharging"));
                if let Some(charge) = fs::read_to_string(path.join("capacity"))
                    .ok()
                    .and_then(|value| value.trim().parse::<f64>().ok())
                    .filter(|charge| charge.is_finite() && (0.0..=100.0).contains(charge))
                {
                    charge_total += charge;
                    charge_count += 1;
                }
            }
            _ => {}
        }
    }
    BatteryObservation {
        on_battery: battery_discharging && !ac_online,
        charge_percent: (charge_count > 0).then(|| charge_total / f64::from(charge_count)),
    }
}

pub fn on_battery() -> bool {
    battery_observation().on_battery
}

fn tr(ctx: &crate::common::Context, message: &str) -> String {
    crate::i18n::translate(ctx, message)
}

fn localize_detail(ctx: &crate::common::Context, text: &str) -> String {
    if let Some(error) = text.strip_prefix("Daemon not responding: ") {
        return tr(ctx, "Daemon not responding: {error}").replace("{error}", error);
    }
    if let Some((binary, error)) = text.split_once(" found but returned error: ") {
        return tr(ctx, "{binary} found but returned error: {error}")
            .replace("{binary}", binary)
            .replace("{error}", error);
    }
    if let Some(service) = text.strip_suffix(" is active") {
        return tr(ctx, "{service} is active").replace("{service}", service);
    }
    if let Some(path) = text.strip_prefix("No virus database files found in ") {
        return tr(ctx, "No virus database files found in {path}").replace("{path}", path);
    }
    if let Some((path, error)) = text
        .strip_prefix("Error accessing database ")
        .and_then(|detail| detail.split_once(": "))
    {
        return tr(ctx, "Error accessing database {path}: {error}")
            .replace("{path}", path)
            .replace("{error}", error);
    }
    if let Some((binary, command)) = text.split_once(" is not installed. Please install it with: ")
    {
        return tr(
            ctx,
            "{binary} is not installed. Please install it with: {command}",
        )
        .replace("{binary}", binary)
        .replace("{command}", command);
    }
    if let Some(binary) = text.strip_suffix(
        " is not installed. Install the required ClamAV package for your distribution.",
    ) {
        return tr(
            ctx,
            "{binary} is not installed. Install the required ClamAV package for your distribution.",
        )
        .replace("{binary}", binary);
    }
    tr(ctx, text)
}

fn localize_status(ctx: &crate::common::Context, value: &mut Value) {
    if let Some(rows) = value.get_mut("components").and_then(Value::as_array_mut) {
        for row in rows {
            for key in ["detail", "version"] {
                if let Some(text) = row.get(key).and_then(Value::as_str) {
                    row[key] = Value::String(localize_detail(ctx, text));
                }
            }
        }
    }
    if let Some(text) = value
        .get("database")
        .and_then(|database| database.get("detail"))
        .and_then(Value::as_str)
    {
        value["database"]["detail"] = Value::String(localize_detail(ctx, text));
    }
}

pub fn dispatch(ctx: &crate::common::Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "status" => {
            let config_path = args
                .get("config_path")
                .and_then(Value::as_str)
                .or_else(|| args.get("clamd_conf_path").and_then(Value::as_str));
            let mut status = components_status(config_path);
            localize_status(ctx, &mut status);
            Ok(status)
        }
        "install_commands" => {
            let commands: BTreeMap<&str, String> = [
                "clamav",
                "freshclam",
                "clamd",
                "firewall",
                "firewall_gui",
                "automatic_updates",
                "intrusion_prevention",
                "lynis",
                "chkrootkit",
            ]
            .into_iter()
            .filter_map(|target| install_command(target).map(|command| (target, command)))
            .collect();
            let distro = match distro() {
                Some(Distro::Debian) => "debian",
                Some(Distro::Fedora) => "fedora",
                Some(Distro::FedoraAtomic) => "fedora_atomic",
                Some(Distro::Arch) => "arch",
                Some(Distro::Suse) => "suse",
                None => "unknown",
            };
            Ok(json!({"distro":distro,"commands":commands}))
        }
        _ => Err(format!("Unknown components action: {action}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::time::{Duration, UNIX_EPOCH};

    const TUMBLEWEED_OS_RELEASE: &str = r#"NAME="openSUSE Tumbleweed"
# VERSION="20261124"
ID="opensuse-tumbleweed"
ID_LIKE="opensuse suse"
VERSION_ID="20261124"
PRETTY_NAME="openSUSE Tumbleweed"
ANSI_COLOR="0;32"
"#;

    const LEAP_OS_RELEASE: &str = r#"NAME="openSUSE Leap"
VERSION="16.0"
ID="opensuse-leap"
ID_LIKE="suse opensuse"
VERSION_ID="16.0"
PRETTY_NAME="openSUSE Leap 16.0"
"#;

    #[test]
    fn host_binary_fallback_covers_usr_bin_and_bin() {
        assert_eq!(
            fallback_binary_paths("zypper", false),
            [
                "/usr/sbin/zypper",
                "/usr/bin/zypper",
                "/sbin/zypper",
                "/bin/zypper",
            ]
        );
        assert_eq!(
            fallback_binary_paths("freshclam", true).last().unwrap(),
            "/run/current-system/sw/bin/freshclam"
        );
    }

    #[test]
    fn opensuse_tumbleweed_and_leap_resolve_to_suse_family() {
        assert_eq!(parse_distro(TUMBLEWEED_OS_RELEASE), Some(Distro::Suse));
        assert_eq!(parse_distro(LEAP_OS_RELEASE), Some(Distro::Suse));
    }

    #[test]
    fn suse_id_like_alone_does_not_select_suse_family() {
        let derivative =
            "ID=\"opensuse-microos\"\nID_LIKE=\"suse opensuse opensuse-tumbleweed microos\"\n";
        assert_eq!(parse_distro(derivative), None);
    }

    #[test]
    fn unreadable_os_release_leaves_the_host_unknown() {
        assert_eq!(host_os_from(None), HostOs::Unknown);
        assert_eq!(host_os_from(Some("ID=nixos\n")), HostOs::NixOs);
        assert_eq!(host_os_from(Some("ID=debian\n")), HostOs::Other);
        assert_eq!(host_os_from(Some("")), HostOs::Unknown);
        assert_eq!(host_os_from(Some("NAME=Linux\n")), HostOs::Unknown);
        assert_eq!(host_os_from(Some("ID=\n")), HostOs::Unknown);
        assert_eq!(host_os_from(Some("ID=\"Debian Linux\"\n")), HostOs::Unknown);
        assert_eq!(host_os_from(Some("ID=fedora\n")), HostOs::Other);
        assert_eq!(host_os_from(Some("ID='fedora'\n")), HostOs::Other);
        assert_eq!(host_os_from(Some("ID=\"fedora\n")), HostOs::Unknown);
        assert_eq!(host_os_from(Some("ID=nixos\"\n")), HostOs::Unknown);
    }

    #[test]
    fn nixos_is_detected_from_the_exact_os_release_id() {
        assert_eq!(
            host_os_from(Some("NAME=NixOS\nID=nixos\nVERSION_ID=\"26.05\"\n")),
            HostOs::NixOs
        );
        assert_eq!(host_os_from(Some("ID=\"nixos\"\n")), HostOs::NixOs);
        assert_eq!(
            host_os_from(Some("ID=debian\nID_LIKE=nixos\n")),
            HostOs::Other
        );
        assert_eq!(host_os_from(Some(TUMBLEWEED_OS_RELEASE)), HostOs::Other);
        assert_eq!(parse_distro("ID=nixos\n"), None);
    }

    #[test]
    fn suse_family_uses_zypper_commands() {
        for target in ["clamav", "clamscan", "freshclam", "clamdscan", "clamd"] {
            assert_eq!(
                install_command_for(Distro::Suse, target).as_deref(),
                Some("sudo zypper install clamav")
            );
        }
        assert_eq!(
            install_command_for(Distro::Suse, "firewall_gui").as_deref(),
            Some("sudo zypper install firewall-config")
        );
        assert!(install_command_for(Distro::Suse, "automatic_updates")
            .is_some_and(|command| command.contains("os-update.timer")));
        // chkrootkit is not packaged in the official openSUSE repositories.
        assert_eq!(install_command_for(Distro::Suse, "chkrootkit"), None);
        assert_eq!(install_command_for(Distro::Suse, "unknown_target"), None);
    }

    #[test]
    fn database_inventory_preserves_file_metadata_through_directory_symlinks() {
        let root = tempfile::tempdir().expect("create database root");
        let database = root.path().join("database");
        fs::create_dir(&database).expect("create database directory");
        let main = database.join("main.cvd");
        let daily = database.join("daily\ncopy.cld");
        let ignored = database.join("ignored.CLD");
        fs::write(&main, "main").expect("write main database");
        fs::write(&daily, "daily").expect("write daily database");
        fs::write(&ignored, "ignored").expect("write ignored database");
        for (path, timestamp) in [
            (&main, 1_700_000_100),
            (&daily, 1_700_000_200),
            (&ignored, 1_700_000_300),
        ] {
            fs::File::open(path)
                .expect("open database file")
                .set_modified(UNIX_EPOCH + Duration::from_secs(timestamp))
                .expect("set database modification time");
        }

        let direct = database_directory_inventory(database.to_str().expect("database path"))
            .expect("inventory database");
        assert_eq!(direct.files, 2);
        assert_eq!(direct.latest_modified_unix, Some(1_700_000_200));

        let linked = root.path().join("database-link");
        symlink(&database, &linked).expect("link database directory");
        assert_eq!(
            database_directory_inventory(linked.to_str().expect("linked database path"))
                .expect("inventory linked database"),
            direct
        );

        let empty = root.path().join("empty");
        fs::create_dir(&empty).expect("create empty database directory");
        assert_eq!(
            database_directory_inventory(empty.to_str().expect("empty database path"))
                .expect("inventory empty database"),
            DatabaseDirectoryInventory::default()
        );
        assert!(database_directory_inventory(
            root.path()
                .join("missing")
                .to_str()
                .expect("missing database path")
        )
        .is_err());
    }

    #[test]
    fn host_find_inventory_drains_large_database_directory() {
        let root = tempfile::tempdir().expect("create database root");
        for index in 0..6_000 {
            fs::File::create(root.path().join(format!("database-{index:05}.cvd")))
                .expect("create database file");
        }

        let inventory =
            host_database_directory_inventory(root.path().to_str().expect("database path"))
                .expect("inventory large database directory");
        assert_eq!(inventory.files, 6_000);
        assert!(inventory.latest_modified_unix.is_some());
    }
}

#[cfg(test)]
mod battery_tests {
    use super::battery_observation_in;
    use std::fs;
    use std::path::Path;

    fn supply(root: &Path, name: &str, fields: &[(&str, &str)]) {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        for (field, value) in fields {
            fs::write(dir.join(field), format!("{value}\n")).unwrap();
        }
    }

    #[test]
    fn regression_device_scoped_hid_battery_is_not_the_system_battery() {
        // A wireless mouse on a desktop without a Mains entry.
        let root = tempfile::tempdir().unwrap();
        supply(
            root.path(),
            "hid-00:11:22:33:44:55-battery",
            &[
                ("type", "Battery"),
                ("scope", "Device"),
                ("status", "Discharging"),
                ("capacity", "40"),
            ],
        );
        let observation = battery_observation_in(root.path());
        assert!(!observation.on_battery);
        assert_eq!(observation.charge_percent, None);
    }

    #[test]
    fn system_battery_still_counts_next_to_a_device_battery() {
        let root = tempfile::tempdir().unwrap();
        supply(
            root.path(),
            "BAT0",
            &[
                ("type", "Battery"),
                ("status", "Discharging"),
                ("capacity", "80"),
            ],
        );
        supply(
            root.path(),
            "hid-mouse-battery",
            &[
                ("type", "Battery"),
                ("scope", "Device"),
                ("status", "Discharging"),
                ("capacity", "10"),
            ],
        );
        supply(
            root.path(),
            "hid-dock-usb",
            &[("type", "USB"), ("scope", "Device"), ("online", "1")],
        );
        let observation = battery_observation_in(root.path());
        assert!(observation.on_battery);
        assert_eq!(observation.charge_percent, Some(80.0));
    }
}
