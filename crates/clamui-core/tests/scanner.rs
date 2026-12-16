use clamui_core::{scanner, Context, Event, Paths};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tempfile::TempDir;

static ENV_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn environment_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct EnvironmentGuard {
    saved: Vec<(OsString, Option<OsString>)>,
}

impl EnvironmentGuard {
    fn set(&mut self, key: &str, value: impl Into<OsString>) {
        let key = OsString::from(key);
        if !self.saved.iter().any(|(saved, _)| saved == &key) {
            self.saved.push((key.clone(), std::env::var_os(&key)));
        }
        std::env::set_var(&key, value.into());
    }
}

impl Drop for EnvironmentGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            if let Some(value) = value {
                std::env::set_var(key, value);
            } else {
                std::env::remove_var(key);
            }
        }
    }
}

fn prepend_fixture_path(bin: &std::path::Path) -> EnvironmentGuard {
    let mut environment = EnvironmentGuard { saved: Vec::new() };
    let old_path = std::env::var_os("PATH");
    let mut paths = vec![bin.to_path_buf()];
    paths.extend(std::env::split_paths(&old_path.unwrap_or_default()));
    environment.set(
        "PATH",
        std::env::join_paths(paths).expect("joined fixture path"),
    );
    environment
}

fn install_daemon_fixture(temp: &TempDir) -> EnvironmentGuard {
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin directory");
    let executable = bin.join("clamdscan");
    fs::write(
        &executable,
        r#"#!/bin/sh
LC_ALL=C
export LC_ALL
for argument in "$@"; do
    case "$argument" in
        --version) printf 'ClamAV fixture\n'; exit 0 ;;
        --ping) printf 'PONG\n'; exit 0 ;;
    esac
done

file_list=
config=
stream=0
previous=
for argument; do
    if [ "$previous" = "--file-list" ]; then
        file_list=$argument
    fi
    if [ "$previous" = "--config-file" ]; then
        config=$argument
    fi
    if [ "$argument" = "--stream" ]; then
        stream=1
    fi
    previous=$argument
done
# Over a TCP socket clamdscan streams even with --fdpass.
if [ -n "${CLAMUI_FIXTURE_TCP:-}" ]; then
    stream=1
fi
if [ -n "$file_list" ] && [ -n "${CLAMUI_FIXTURE_LIST_LOG:-}" ]; then
    cat -- "$file_list" >> "$CLAMUI_FIXTURE_LIST_LOG.$$"
fi

infected=0
errors=0
scanned=0
scan_file() {
    file=$1
    # clamd cannot fstat descriptors of FUSE files owned by another user.
    if [ "$stream" -ne 1 ] && [ -n "${CLAMUI_FIXTURE_FUSE_ROOT:-}" ]; then
        case "$file" in
            "$CLAMUI_FIXTURE_FUSE_ROOT"/*)
                printf '%s: Not a regular file ERROR\n' "$file"
                errors=$((errors + 1))
                scanned=$((scanned + 1))
                return
                ;;
        esac
    fi
    if [ ! -r "$file" ]; then
        printf '%s: Failed to open file ERROR\n' "$file"
        errors=$((errors + 1))
    elif grep -q INFECTED -- "$file"; then
        printf '%s: Fixture.Signature FOUND\n' "$file"
        infected=$((infected + 1))
    else
        printf '%s: OK\n' "$file"
    fi
    scanned=$((scanned + 1))
}

if [ -n "$file_list" ]; then
    while IFS= read -r file || [ -n "$file" ]; do
        if [ "${#file}" -eq 1023 ]; then
            scan_file "$file"
            printf 'file-list remainder: Failed to open file ERROR\n'
            errors=$((errors + 1))
        elif [ "${#file}" -ge 1024 ]; then
            printf 'file-list fragment: Failed to open file ERROR\n'
            errors=$((errors + 1))
        else
            scan_file "$file"
        fi
    done < "$file_list"
    if [ -n "${CLAMUI_FIXTURE_REPLACE_PATH:-}" ]; then
        rm -f -- "$CLAMUI_FIXTURE_REPLACE_PATH"
        mkfifo -- "$CLAMUI_FIXTURE_REPLACE_PATH"
    fi
else
    if [ -n "${CLAMUI_FIXTURE_REQUIRE_STREAM:-}" ] && [ "$stream" -ne 1 ]; then
        printf 'fixture requires stream mode\n' >&2
        exit 2
    fi
    if [ -n "${CLAMUI_FIXTURE_READY:-}" ]; then
        printf 'started\n' >> "$CLAMUI_FIXTURE_READY"
    fi
    if [ -n "${CLAMUI_FIXTURE_BLOCK:-}" ]; then
        while :; do sleep 1; done
    fi
    if [ -n "${CLAMUI_FIXTURE_STDIN_LOG:-}" ]; then
        if [ "$stream" -eq 1 ]; then mode=stream; else mode=fdpass; fi
        printf '%s\n' "$mode" >> "$CLAMUI_FIXTURE_STDIN_LOG"
    fi
    if [ "$stream" -ne 1 ] && [ -n "${CLAMUI_FIXTURE_FUSE_STDIN:-}" ]; then
        if [ -n "${CLAMUI_FIXTURE_REMOVE_AFTER_FDPASS:-}" ]; then
            rm -f -- "$CLAMUI_FIXTURE_REMOVE_AFTER_FDPASS"
        fi
        # The stdin route names the descriptor, not the file, and exits 0.
        printf 'fd[10]: Not a regular file ERROR\n'
        printf 'Scanned files: 1\nInfected files: 0\n'
        exit 0
    fi
    if [ "$stream" -eq 1 ] && [ -n "${CLAMUI_FIXTURE_GROW_STDIN:-}" ]; then
        head -c 4096 /dev/zero >> "$CLAMUI_FIXTURE_GROW_STDIN"
    fi
    if [ "$stream" -eq 1 ] && [ -n "${CLAMUI_FIXTURE_STREAM_FOUND_WITHOUT_DETAILS:-}" ]; then
        printf 'Scanned files: 1\nInfected files: 1\n'
        exit 1
    fi
    if [ "$stream" -eq 1 ] && [ -n "${CLAMUI_FIXTURE_STREAM_ERROR:-}" ]; then
        printf 'stream: %s ERROR\n' "$CLAMUI_FIXTURE_STREAM_ERROR"
        printf 'Scanned files: 1\nInfected files: 0\n'
        exit 2
    fi
    # Like clamdscan, a stream sends at most StreamMaxLength bytes.
    limit=104857600
    if [ "$stream" -eq 1 ] && [ -n "${CLAMUI_FIXTURE_LOWER_LIMIT_IN:-}" ]; then
        printf 'StreamMaxLength 1K\n' > "$CLAMUI_FIXTURE_LOWER_LIMIT_IN"
    fi
    if [ "$stream" -eq 1 ] && [ -n "$config" ]; then
        value=$(sed -n 's/^StreamMaxLength[[:space:]]\{1,\}"\{0,1\}\([0-9]\{1,\}[kKmM]\{0,1\}\)"\{0,1\}[[:space:]]*$/\1/p' "$config" | head -n 1)
        case "$value" in
            *[kK]) limit=$(( ${value%?} * 1024 )) ;;
            *[mM]) limit=$(( ${value%?} * 1048576 )) ;;
            ?*) limit=$value ;;
        esac
    fi
    if head -c "$limit" | grep -q INFECTED; then
        if [ "$stream" -eq 1 ]; then label=stream; else label=fd[0]; fi
        printf '%s: Fixture.Signature FOUND\n' "$label"
        infected=1
    else
        if [ "$stream" -eq 1 ]; then label=stream; else label=fd[0]; fi
        printf '%s: OK\n' "$label"
    fi
    scanned=1
fi

printf 'Scanned files: %s\nInfected files: %s\n' "$scanned" "$infected"
if [ "$errors" -gt 0 ]; then exit 2; fi
if [ "$infected" -gt 0 ]; then exit 1; fi
exit 0
"#,
    )
    .expect("daemon fixture scanner");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
        .expect("daemon fixture mode");
    prepend_fixture_path(&bin)
}

fn install_clamscan_progress_fixture(temp: &TempDir) {
    let executable = temp.path().join("bin/clamscan");
    fs::write(
        &executable,
        r#"#!/bin/sh
for target; do :; done
if [ "${CLAMUI_FIXTURE_GROW_TARGET:-}" = "$target" ]; then
    printf 'clean\n' > "$target/extra.txt"
fi
scanned=0
infected=0
for file in "$target"/*; do
    [ -f "$file" ] || continue
    printf 'Scanning %s\n' "$file"
    if grep -q INFECTED -- "$file"; then
        printf '%s: Fixture.Signature FOUND\n' "$file"
        infected=$((infected + 1))
    fi
    scanned=$((scanned + 1))
done
printf 'Scanned files: %s\nInfected files: %s\n' "$scanned" "$infected"
if [ "$infected" -gt 0 ]; then exit 1; fi
exit 0
"#,
    )
    .expect("clamscan fixture scanner");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
        .expect("clamscan fixture mode");
}

fn scan_progress(events: &[Event]) -> Vec<&Value> {
    let mut progress: Vec<&Value> = Vec::new();
    for event in events
        .iter()
        .filter(|event| event.event == "scan-progress")
        .map(|event| &event.data)
        .filter(|event| {
            event["current_file"]
                .as_str()
                .is_some_and(|path| !path.is_empty())
        })
    {
        let key = (
            event["target_index"].as_u64(),
            event["files_scanned"].as_u64(),
        );
        let has_threat = event["new_threats"]
            .as_array()
            .is_some_and(|threats| !threats.is_empty());
        if let Some(previous) = progress.last_mut().filter(|previous| {
            (
                previous["target_index"].as_u64(),
                previous["files_scanned"].as_u64(),
            ) == key
        }) {
            if has_threat {
                if previous["new_threats"]
                    .as_array()
                    .is_some_and(|threats| !threats.is_empty())
                {
                    progress.push(event);
                } else {
                    *previous = event;
                }
            }
        } else {
            progress.push(event);
        }
    }
    progress
}

fn progress_paths(events: &[Event]) -> BTreeSet<String> {
    scan_progress(events)
        .into_iter()
        .filter_map(|event| event["current_file"].as_str().map(str::to_owned))
        .collect()
}

fn wait_for_path(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "fixture did not become ready");
        thread::sleep(Duration::from_millis(10));
    }
}

fn disabled_default_exclusions() -> Value {
    json!([
        {"pattern": "node_modules", "type": "directory", "enabled": false},
        {"pattern": ".git", "type": "directory", "enabled": false},
        {"pattern": ".venv", "type": "directory", "enabled": false},
        {"pattern": "build", "type": "directory", "enabled": false},
        {"pattern": "dist", "type": "directory", "enabled": false},
        {"pattern": "__pycache__", "type": "directory", "enabled": false}
    ])
}

fn fixture_context() -> (TempDir, Context) {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let paths = Paths {
        home: temp.path().join("home"),
        config_dir: temp.path().join("config/clamui"),
        data_dir: temp.path().join("data/clamui"),
    };
    fs::create_dir_all(&paths.home).expect("home");
    let context = Context::with_paths(paths).expect("context");
    (temp, context)
}

fn file_with_path_length(root: &Path, length: usize, unicode: bool) -> std::path::PathBuf {
    let mut path = root.to_path_buf();
    let mut remaining = length - path.as_os_str().as_bytes().len();
    while remaining > 201 {
        path.push(if unicode {
            "é".repeat(90)
        } else {
            "d".repeat(180)
        });
        remaining -= 181;
    }
    path.push("x".repeat(remaining - 1));
    fs::create_dir_all(path.parent().expect("file parent")).expect("long path directories");
    assert_eq!(path.as_os_str().as_bytes().len(), length);
    path
}

fn install_status_probe_fixtures(temp: &TempDir) -> EnvironmentGuard {
    let bin = temp.path().join("status-bin");
    fs::create_dir_all(&bin).expect("status fixture directory");
    for (name, script) in [
        (
            "clamscan",
            "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { printf 'ClamAV fixture\\n'; exit 0; }\nexit 2\n",
        ),
        (
            "clamdscan",
            "#!/bin/sh\n[ \"$1\" = \"--version\" ] && { printf 'ClamAV fixture\\n'; exit 0; }\nprintf 'fixture daemon is offline\\n' >&2\nexit 1\n",
        ),
    ] {
        let executable = bin.join(name);
        fs::write(&executable, script).expect("status probe fixture");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
            .expect("status probe fixture mode");
    }
    prepend_fixture_path(&bin)
}

fn set_modified_unix(path: &Path, seconds: u64) {
    fs::File::open(path)
        .and_then(|file| file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds)))
        .expect("set fixture mtime");
}

fn write_database_directory_config(path: &Path, directory: &Path) {
    fs::write(path, format!("DatabaseDirectory {}\n", directory.display()))
        .expect("database directory config");
}

#[test]
fn scanner_status_aggregates_configured_database_directories_without_host_assumptions() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let _path = install_status_probe_fixtures(&temp);

    let clamd_config = temp.path().join("clamd.conf");
    let freshclam_config = temp.path().join("freshclam.conf");
    let empty_database = temp.path().join("empty-database");
    let missing_database = temp.path().join("missing-database");
    fs::create_dir_all(&empty_database).expect("empty database directory");
    write_database_directory_config(&clamd_config, &empty_database);
    write_database_directory_config(&freshclam_config, &missing_database);
    context
        .update_settings(json!({
            "clamd_conf_path": clamd_config,
            "freshclam_conf_path": freshclam_config,
        }))
        .expect("database configuration settings");

    let baseline = scanner::dispatch(&context, "status", json!({})).expect("baseline status");
    let baseline_files = baseline["database"]["files"]
        .as_u64()
        .expect("baseline database file count");
    let baseline_newest = baseline["database"]["latest_modified_unix"].as_u64();
    let fixture_newest = baseline_newest
        .unwrap_or(1_800_000_222)
        .max(1_800_000_222)
        .checked_add(1)
        .expect("fixture timestamp overflow");
    let clamd_database = temp.path().join("clamd-database");
    let freshclam_database = temp.path().join("freshclam-database");
    fs::create_dir_all(&clamd_database).expect("clamd database directory");
    fs::create_dir_all(&freshclam_database).expect("freshclam database directory");
    let main = clamd_database.join("main.cld");
    let bytecode = freshclam_database.join("bytecode.cud");
    let daily = freshclam_database.join("daily.cvd");
    fs::write(&main, b"main").expect("main database");
    fs::write(&bytecode, b"bytecode").expect("bytecode database");
    fs::write(&daily, b"daily").expect("daily database");
    fs::write(freshclam_database.join("ignored.txt"), b"not a database").expect("ignored fixture");
    set_modified_unix(&main, fixture_newest - 111);
    set_modified_unix(&bytecode, fixture_newest - 22);
    set_modified_unix(&daily, fixture_newest);
    write_database_directory_config(&clamd_config, &clamd_database);
    write_database_directory_config(&freshclam_config, &freshclam_database);

    let status = scanner::dispatch(&context, "status", json!({})).expect("configured status");
    let database = &status["database"];
    assert_eq!(database["available"], true);
    assert_eq!(status["database_available"], true);
    assert_eq!(
        database["files"],
        baseline_files
            .checked_add(3)
            .expect("database count overflow")
    );
    assert_eq!(database["latest_modified_unix"], fixture_newest);
    assert_eq!(
        database["path"],
        freshclam_database.to_string_lossy().as_ref()
    );
}

#[test]
fn standalone_scan_accepts_success_with_an_unreadable_daily_database_and_no_alternate() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let mut environment = install_daemon_fixture(&temp);

    let database = temp.path().join("host virus databases");
    fs::create_dir(&database).expect("database directory");
    fs::write(database.join("main.cvd"), b"main").expect("main database");
    let daily = database.join("daily.cld");
    fs::write(&daily, b"daily").expect("daily database");
    fs::set_permissions(&daily, fs::Permissions::from_mode(0o000))
        .expect("restrict daily database");
    environment.set("CLAMUI_FIXTURE_DATABASE", database);

    // Keep clamconf available to catch a reintroduced database preflight.
    let clamconf = temp.path().join("bin/clamconf");
    fs::write(
        &clamconf,
        r#"#!/bin/sh
touch "$CLAMUI_FIXTURE_CLAMCONF_CALLED"
printf 'Database information\n--------------------\nDatabase directory: %s\n' "$CLAMUI_FIXTURE_DATABASE"
"#,
    )
    .expect("clamconf fixture");
    fs::set_permissions(&clamconf, fs::Permissions::from_mode(0o700)).expect("clamconf mode");
    let clamconf_called = temp.path().join("clamconf-called");
    environment.set("CLAMUI_FIXTURE_CLAMCONF_CALLED", clamconf_called.clone());

    // ClamAV 1.4 and 1.5 skip an unreadable daily.cld in a database directory.
    install_clamscan_progress_fixture(&temp);
    let target = temp.path().join("scan");
    fs::create_dir(&target).expect("scan directory");
    fs::write(target.join("clean.txt"), b"clean").expect("clean target file");
    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"paths": [target], "backend_override": "clamscan"}),
    )
    .expect("standalone scan");
    assert_eq!(result["status"], "clean");
    assert_eq!(result["scanned_files"], 1);
    assert!(!clamconf_called.exists());
}

#[test]
fn standalone_database_open_failure_takes_precedence_over_an_empty_summary() {
    let summary = "----------- SCAN SUMMARY -----------\nKnown viruses: 0\nScanned directories: 0\nScanned files: 0\nInfected files: 0\n";
    for diagnostic in [
        "cli_load(): Can't open file /var/lib/clamav/main.cvd",
        "cli_loaddbdir: Can't open directory /var/lib/clamav",
        "cli_loaddbdir: No supported database files found in /var/lib/clamav",
        "cl_load: No such file or directory: /var/lib/clamav",
        "cl_load: Access denied for path: /var/lib/clamav",
        "cl_load: Access denied for path: /var/lib/Invalid offset arguments/daily.cld",
        "cl_load(): No such file or directory: /var/lib/clamav",
        "cl_load(): Access denied for path: /var/lib/clamav",
    ] {
        let stderr = format!("LibClamAV Error: {diagnostic}\n");
        let result = clamui_core::scan_parser::interpret_clamscan("/scan", summary, &stderr, 2, 0);
        assert_eq!(result.status, scanner::ScanStatus::Error);
        assert_eq!(result.scanned_files, 0);
        assert!(result.skipped_files.is_empty());
        assert_eq!(result.stderr, stderr);
        assert!(
            result.error_message.as_deref().is_some_and(
                |message| message.starts_with("ClamAV could not read its virus database.")
            ),
            "{diagnostic}: {:?}",
            result.error_message
        );
    }
}

#[test]
fn infection_wins_over_exit_two_and_preserves_warning_evidence() {
    let result = clamui_core::scan_parser::interpret_clamscan(
        "/scan",
        "/scan/eicar: Eicar-Test-Signature FOUND\n/root/locked: Failed to open file ERROR\nScanned files: 1\n",
        "",
        2,
        0,
    );
    assert_eq!(result.status, scanner::ScanStatus::Infected);
    assert_eq!(result.threat_details[0].category, "Test");
    assert_eq!(result.threat_details[0].severity, "low");
    assert_eq!(result.skipped_files, vec!["/root/locked"]);
}

#[test]
fn daemon_zero_precount_is_unknown_but_clamscan_zero_summary_is_all_failed() {
    let transcript = "WARNING: /scan/gone: Can't access file\nScanned files: 0\n";
    let daemon = clamui_core::scan_parser::interpret_daemon("/scan", transcript, "", 2, 0, 0);
    let standalone = clamui_core::scan_parser::interpret_clamscan("/scan", transcript, "", 2, 0);
    assert_eq!(daemon.status, scanner::ScanStatus::Clean);
    assert_eq!(standalone.status, scanner::ScanStatus::Error);
    assert_eq!(
        standalone.error_message.as_deref(),
        Some("No files could be scanned")
    );
}

#[test]
fn nonfatal_limit_warning_does_not_hide_a_real_error() {
    let result = clamui_core::scan_parser::interpret_clamscan(
        "/scan",
        "Scanned files: 4\n",
        "LibClamAV Warning: cli_scanxz: file size exceeds limits\nERROR: unable to initialize engine\n",
        2,
        0,
    );
    assert_eq!(result.status, scanner::ScanStatus::Error);
    assert_eq!(result.nonfatal_warnings.len(), 1);
    assert_eq!(result.error_message.as_deref(), Some("LibClamAV Warning: cli_scanxz: file size exceeds limits\nERROR: unable to initialize engine"));
}

#[test]
fn classifier_preserves_priority_and_all_user_visible_severity_levels() {
    for (name, category, severity) in [
        ("Trojan.Ransomware.Locky", "Trojan", "critical"),
        ("Ransomware.Trojan.Locky", "Ransomware", "critical"),
        ("Win.Trojan.Agent", "Trojan", "high"),
        ("PUA.Win.Adware.Generic", "Adware", "medium"),
        ("Eicar-Test-Signature", "Test", "low"),
        ("Unknown.Signature", "Virus", "medium"),
    ] {
        assert_eq!(clamui_core::threat::categorize(Some(name)), category);
        assert_eq!(
            clamui_core::threat::classify_severity(Some(name)).as_str(),
            severity
        );
    }
}

#[test]
fn scanner_process_fixture_drains_stderr_and_keeps_found_output() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin directory");
    let executable = bin.join("clamscan");
    fs::write(
        &executable,
        "#!/bin/sh\ni=1\nwhile [ \"$i\" -le 4096 ]; do printf 'diagnostic %s\\n' \"$i\" >&2; i=$((i + 1)); done\nfor last; do :; done\nprintf 'Scanning %s\\n' \"$last\"\nprintf '%s: Eicar-Test-Signature FOUND\\n' \"$last\"\nprintf 'Scanned files: 1\\nInfected files: 1\\n'\nexit 2\n",
    ).expect("fixture scanner");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).expect("fixture mode");
    let target = temp.path().join("target file");
    fs::write(&target, b"fixture").expect("target");
    context
        .update_settings(json!({"scan_backend": "clamscan"}))
        .expect("settings");

    let _path = prepend_fixture_path(&bin);
    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "fixture-scan", "paths": [target], "recursive": false}),
    );

    let result = result.expect("scan result");
    assert_eq!(result["status"], "infected");
    assert_eq!(result["infected_count"], 1);
    assert!(result["stderr"]
        .as_str()
        .expect("stderr")
        .contains("diagnostic 4096"));
    assert_eq!(
        result["per_target_results"][0]["threat_details"][0]["file_path"],
        target.to_string_lossy().as_ref()
    );
    let events = events.lock().expect("event lock");
    let progress = events
        .iter()
        .filter(|event| event.event == "scan-progress")
        .map(|event| &event.data)
        .collect::<Vec<_>>();
    let last = progress.last().expect("final progress");
    assert_eq!(last["target_index"], 1);
    assert_eq!(last["target_count"], 1);
    assert_eq!(last["files_scanned_total"], 1);
    assert_eq!(last["total_estimate"], 1);
    assert_eq!(last["percentage"], 100.0);
    assert_eq!(
        progress
            .iter()
            .map(|event| event["new_threats"].as_array().expect("threats").len())
            .sum::<usize>(),
        1
    );
}

#[test]
fn multiple_targets_report_cumulative_live_counts_without_changing_summaries() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin directory");
    let executable = bin.join("clamscan");
    fs::write(
        &executable,
        "#!/bin/sh\nfor last; do :; done\nprintf 'Scanning %s\\n' \"$last\"\ncase \"$last\" in *first) n=7 ;; *) n=11 ;; esac\nprintf 'Scanned files: %s\\nInfected files: 0\\n' \"$n\"\n",
    )
    .expect("fixture scanner");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).expect("fixture mode");
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    fs::write(&first, b"first").expect("first target");
    fs::write(&second, b"second").expect("second target");
    context
        .update_settings(json!({"scan_backend": "clamscan"}))
        .expect("settings");
    let _path = prepend_fixture_path(&bin);

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "multi-progress", "paths": [first, second]}),
    )
    .expect("scan result");

    assert_eq!(result["per_target_results"][0]["scanned_files"], 7);
    assert_eq!(result["per_target_results"][1]["scanned_files"], 11);
    assert_eq!(result["scanned_files"], 18);
    let events = events.lock().expect("event lock");
    let progress = events
        .iter()
        .filter(|event| event.event == "scan-progress")
        .map(|event| &event.data)
        .collect::<Vec<_>>();
    assert!(progress.iter().all(|event| {
        event["target_count"] == 2
            && event["total_estimate"].is_null()
            && ((event["target_index"] == 1 && event["path"] == first.to_string_lossy().as_ref())
                || (event["target_index"] == 2
                    && event["path"] == second.to_string_lossy().as_ref()))
    }));
    let totals = progress
        .iter()
        .map(|event| {
            event["files_scanned_total"]
                .as_u64()
                .expect("overall count")
        })
        .collect::<Vec<_>>();
    assert!(totals.windows(2).all(|pair| pair[0] <= pair[1]));
    let first_final = progress
        .iter()
        .rev()
        .find(|event| event["target_index"] == 1)
        .expect("first target event");
    let second_initial = progress
        .iter()
        .find(|event| event["target_index"] == 2)
        .expect("second target event");
    let last = progress.last().expect("final progress");
    assert_eq!(first_final["files_scanned"], 7);
    assert_eq!(first_final["files_scanned_total"], 7);
    assert_eq!(first_final["percentage"], Value::Null);
    assert_eq!(first_final["estimate_exceeded"], true);
    assert_eq!(first_final["estimate_approximate"], true);
    assert_eq!(second_initial["files_scanned"], 7);
    assert_eq!(second_initial["files_scanned_total"], 7);
    assert_eq!(last["files_scanned"], 18);
    assert_eq!(last["files_scanned_total"], 18);
    assert_eq!(last["percentage"], Value::Null);
    assert_eq!(last["estimate_exceeded"], true);
    assert_eq!(last["estimate_approximate"], true);
    assert_eq!(events.last().expect("last event").event, "scan-complete");
}

#[test]
fn hard_warnings_keep_exit_two_scans_in_error() {
    let result = clamui_core::scan_parser::interpret_clamscan(
        "/scan",
        "WARNING: database metadata could not be read\nTotal errors: 1\nScanned files: 4\n",
        "",
        2,
        0,
    );
    assert_eq!(result.status, scanner::ScanStatus::Error);
    assert_eq!(
        result.error_message.as_deref(),
        Some("WARNING: database metadata could not be read")
    );
}

#[test]
fn benign_exit_two_evidence_downgrades_to_clean() {
    let result = clamui_core::scan_parser::interpret_clamscan(
        "/scan",
        "WARNING: /scan/gone: Can't access file\nScanned files: 4\n",
        "",
        2,
        0,
    );
    assert_eq!(result.status, scanner::ScanStatus::Clean);
}

#[test]
fn home_target_is_expanded_after_lossless_wire_decoding() {
    let (_temp, context) = fixture_context();
    fs::create_dir_all(context.paths.home.join("Downloads")).expect("downloads");
    context
        .update_settings(json!({"scan_backend": "daemon"}))
        .expect("settings");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"paths": ["~", "file:~/Downloads"]}),
    )
    .expect("expanded home targets");

    assert_eq!(result["status"], "clean");
    assert_eq!(result["per_target_results"][0]["status"], "clean");
    assert_eq!(result["per_target_results"][1]["status"], "clean");
}

#[test]
fn directly_selected_daemon_file_respects_pattern_exclusions() {
    let (temp, context) = fixture_context();
    let target = temp.path().join("target.txt");
    fs::write(&target, b"fixture").expect("target");
    context
        .update_settings(json!({"scan_backend": "daemon"}))
        .expect("settings");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({
            "paths": [target],
            "exclusions": [{"type": "pattern", "pattern": "target[.]txt", "enabled": true}],
        }),
    )
    .expect("excluded direct target");

    assert_eq!(result["status"], "clean");
    assert_eq!(result["scanned_files"], 0);
}

#[test]
fn daemon_file_list_is_split_across_concurrent_clamdscan_workers() {
    let _environment = environment_lock();
    for force_stream in [false, true] {
        let (temp, context) = fixture_context();
        let mut environment = install_daemon_fixture(&temp);
        let log_dir = temp.path().join("lists");
        fs::create_dir_all(&log_dir).expect("list log directory");
        environment.set("CLAMUI_FIXTURE_LIST_LOG", log_dir.join("list").as_os_str());
        let events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let captured_events = Arc::clone(&events);
        let context = context.with_emitter(move |event| {
            captured_events.lock().expect("event lock").push(event);
        });
        context
            .update_settings(json!({"scan_backend": "daemon"}))
            .expect("settings");
        let target = temp.path().join("target");
        fs::create_dir_all(&target).expect("target directory");
        let mut expected = BTreeSet::new();
        for index in 0..96 {
            let file = target.join(format!("file-{index:03}.txt"));
            let body: &[u8] = if index == 41 { b"INFECTED" } else { b"clean" };
            fs::write(&file, body).expect("fixture file");
            expected.insert(file.to_string_lossy().into_owned());
        }

        let result = scanner::dispatch(
            &context,
            "scan",
            json!({
                "id": "parallel-daemon",
                "paths": [target],
                "backend_override": "daemon",
                "force_stream": force_stream,
            }),
        )
        .expect("scan result");

        assert_eq!(result["status"], "infected");
        assert_eq!(result["scanned_files"], 96);
        assert_eq!(result["infected_count"], 1);
        assert_eq!(result["skipped_count"], 0);

        let mut listed = Vec::new();
        let mut workers = 0;
        for entry in fs::read_dir(&log_dir).expect("list logs") {
            workers += 1;
            let text = fs::read_to_string(entry.expect("list log").path()).expect("list log");
            listed.extend(text.lines().map(str::to_owned));
        }
        let unique: BTreeSet<String> = listed.iter().cloned().collect();
        assert_eq!(listed.len(), 96, "every file is listed exactly once");
        assert_eq!(unique, expected);
        let cpus = thread::available_parallelism().map_or(1, usize::from);
        if cpus > 1 {
            assert!(
                workers > 1,
                "expected parallel clamdscan workers, got {workers}"
            );
        }

        let events = events.lock().expect("event lock");
        assert_eq!(progress_paths(&events), expected);
        let last = scan_progress(&events)
            .into_iter()
            .last()
            .expect("progress events");
        assert_eq!(last["files_scanned"], 96);
        assert_eq!(last["infected_count"], 1);
    }
}

#[test]
fn concurrent_clamdscan_workers_report_unreadable_files_for_the_whole_scan() {
    if thread::available_parallelism().map_or(1, usize::from) < 2 {
        return;
    }
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let _environment_guard = install_daemon_fixture(&temp);
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    context
        .update_settings(json!({"scan_backend": "daemon", "language": "en"}))
        .expect("settings");
    let target = temp.path().join("target");
    fs::create_dir_all(&target).expect("target directory");
    for index in 0..96 {
        fs::write(target.join(format!("file-{index:03}.txt")), b"clean").expect("fixture file");
    }
    // Neighbouring files land on different workers (round-robin sharding).
    for index in [10, 11] {
        fs::set_permissions(
            target.join(format!("file-{index:03}.txt")),
            fs::Permissions::from_mode(0o000),
        )
        .expect("unreadable fixture file");
    }

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "parallel-unreadable", "paths": [target], "backend_override": "daemon"}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "clean");
    assert_eq!(result["scanned_files"], 96);
    assert_eq!(result["skipped_count"], 2);
    assert_eq!(result["warning_message"], "2 files could not be accessed");
    let last = scan_progress(&events.lock().expect("event lock"))
        .into_iter()
        .last()
        .cloned()
        .expect("progress events");
    assert_eq!(last["files_scanned"], 96);
    assert_eq!(last["files_total"], 96);
}

#[test]
fn multi_target_progress_is_cumulative_for_both_backends() {
    let _environment = environment_lock();
    for backend in ["clamscan", "daemon"] {
        let (temp, context) = fixture_context();
        let mut environment = install_daemon_fixture(&temp);
        environment.set("CLAMUI_FIXTURE_GROW_TARGET", "");
        install_clamscan_progress_fixture(&temp);
        let events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let captured_events = Arc::clone(&events);
        let context = context.with_emitter(move |event| {
            captured_events.lock().expect("event lock").push(event);
        });
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir_all(&first).expect("first directory");
        fs::create_dir_all(&second).expect("second directory");
        let infected = first.join("infected.txt");
        let clean = second.join("clean.txt");
        fs::write(&infected, b"INFECTED").expect("infected target");
        fs::write(&clean, b"clean").expect("clean target");
        let first_wire = first.to_string_lossy();
        let second_wire = second.to_string_lossy();
        let infected_wire = infected.to_string_lossy();
        let clean_wire = clean.to_string_lossy();

        let result = scanner::dispatch(
            &context,
            "scan",
            json!({
                "id": "multi-target-progress",
                "paths": [first, second],
                "backend_override": backend,
            }),
        )
        .expect("scan result");

        assert_eq!(result["id"], "multi-target-progress");
        assert_eq!(result["status"], "infected");
        assert_eq!(result["scanned_files"], 2);
        assert_eq!(result["infected_count"], 1);
        assert_eq!(result["per_target_results"][0]["path"], first_wire.as_ref());
        assert_eq!(result["per_target_results"][0]["scanned_files"], 1);
        assert_eq!(result["per_target_results"][0]["infected_count"], 1);
        assert_eq!(
            result["per_target_results"][1]["path"],
            second_wire.as_ref()
        );
        assert_eq!(result["per_target_results"][1]["scanned_files"], 1);
        assert_eq!(result["per_target_results"][1]["infected_count"], 0);

        let events = events.lock().expect("event lock");
        let progress = scan_progress(&events);
        assert!(progress.iter().all(|event| {
            event["id"] == "multi-target-progress" && event["backend"] == backend
        }));
        let first_events: Vec<_> = progress
            .iter()
            .filter(|event| event["path"] == first_wire.as_ref())
            .collect();
        let second_events: Vec<_> = progress
            .iter()
            .filter(|event| event["path"] == second_wire.as_ref())
            .collect();
        assert!(
            !first_events.is_empty(),
            "{backend}: no first-target progress"
        );
        assert!(
            !second_events.is_empty(),
            "{backend}: no second-target progress"
        );
        assert_eq!(first_events.len() + second_events.len(), progress.len());
        assert!(progress.windows(2).all(|pair| {
            pair[0]["files_scanned"].as_u64() <= pair[1]["files_scanned"].as_u64()
                && pair[0]["infected_count"].as_u64() <= pair[1]["infected_count"].as_u64()
        }));
        assert!(first_events.iter().all(|event| {
            event["current_file"] == infected_wire.as_ref()
                && event["files_total"].is_null()
                && event["total_files"].is_null()
                && event["percentage"].is_null()
        }));
        let first_last = first_events.last().expect("first-target progress");
        assert_eq!(first_last["files_scanned"], 1);
        assert_eq!(first_last["infected_count"], 1);
        assert_eq!(
            first_last["new_threats"][0]["file_path"],
            infected_wire.as_ref()
        );
        assert!(second_events.iter().all(|event| {
            event["current_file"] == clean_wire.as_ref()
                && event["files_scanned"] == 2
                && event["infected_count"] == 1
                && event["files_total"] == 2
                && event["total_files"] == 2
                && event["percentage"] == 100.0
                && event["new_threats"] == json!([])
                && event["estimate_exceeded"] == false
        }));
        assert_eq!(
            progress
                .iter()
                .map(|event| event["new_threats"]
                    .as_array()
                    .expect("threat deltas")
                    .len())
                .sum::<usize>(),
            1
        );
    }
}

#[test]
fn multi_target_progress_retains_exceeded_estimate_from_earlier_target() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let mut environment = install_daemon_fixture(&temp);
    install_clamscan_progress_fixture(&temp);
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    fs::create_dir_all(&first).expect("first directory");
    fs::create_dir_all(&second).expect("second directory");
    fs::write(first.join("initial.txt"), b"clean").expect("initial target");
    fs::write(second.join("clean.txt"), b"clean").expect("second target");
    environment.set("CLAMUI_FIXTURE_GROW_TARGET", first.as_os_str());
    let first_wire = first.to_string_lossy();
    let second_wire = second.to_string_lossy();

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({
            "id": "multi-target-exceeded",
            "paths": [first, second],
            "backend_override": "clamscan",
        }),
    )
    .expect("scan result");

    assert_eq!(result["scanned_files"], 3);
    assert_eq!(result["per_target_results"][0]["scanned_files"], 2);
    assert_eq!(result["per_target_results"][1]["scanned_files"], 1);
    let events = events.lock().expect("event lock");
    let progress = scan_progress(&events);
    assert!(progress.iter().any(|event| {
        event["path"] == first_wire.as_ref() && event["estimate_exceeded"] == true
    }));
    let later = progress
        .iter()
        .find(|event| event["path"] == second_wire.as_ref())
        .expect("second-target progress");
    assert_eq!(later["files_scanned"], 3);
    assert_eq!(later["files_total"], 2);
    assert_eq!(later["total_files"], 2);
    assert_eq!(later["percentage"], Value::Null);
    assert_eq!(later["estimate_exceeded"], true);
}
#[test]
fn daemon_long_paths_preserve_detections_and_progress_across_batch_and_stdin() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let target = temp.path().join("scan");
    let clean = target.join("ordinary.txt");
    let excluded = target.join("ignored.infected");
    fs::create_dir_all(&target).expect("scan directory");
    fs::write(&clean, b"clean").expect("ordinary target");
    fs::write(&excluded, b"INFECTED").expect("excluded target");
    let boundary_1022 = file_with_path_length(&target.join("p1022"), 1022, false);
    let boundary_1023 = file_with_path_length(&target.join("p1023"), 1023, false);
    let boundary_1024 = file_with_path_length(&target.join("p1024"), 1024, false);
    let longer = file_with_path_length(&target.join("p1500"), 1500, false);
    let unicode = file_with_path_length(&target.join("unicode"), 1023, true);
    assert!(unicode.to_str().expect("UTF-8 path").chars().count() < 1023);
    let infected = [
        &boundary_1022,
        &boundary_1023,
        &boundary_1024,
        &longer,
        &unicode,
    ];
    for path in &infected {
        fs::write(path, b"INFECTED").expect("infected target");
    }
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let _path = install_daemon_fixture(&temp);

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({
            "id": "daemon-long-mixed",
            "paths": [target],
            "exclusions": [{"type": "pattern", "pattern": "*.infected", "enabled": true}],
        }),
    )
    .expect("daemon scan result");

    let expected_threats = infected
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect::<BTreeSet<_>>();
    let actual_threats = result["threat_details"]
        .as_array()
        .expect("threat details")
        .iter()
        .map(|threat| {
            threat["file_path"]
                .as_str()
                .expect("threat path")
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(result["status"], "infected");
    assert_eq!(result["scanned_files"], 6);
    assert_eq!(result["infected_count"], 5);
    assert_eq!(result["skipped_count"], 0);
    assert_eq!(result["skipped_files"], json!([]));
    assert!(result["error_message"].is_null());
    assert_eq!(actual_threats, expected_threats);
    assert_eq!(
        result["threat_details"]
            .as_array()
            .expect("threat details")
            .len(),
        5
    );

    let events = events.lock().expect("event lock");
    let progress = scan_progress(&events);
    assert_eq!(progress.len(), 6);
    assert_eq!(
        progress
            .iter()
            .map(|event| event["files_scanned"].as_u64().expect("progress count"))
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 6]
    );
    assert!(progress
        .iter()
        .all(|event| event["files_total"] == 6 && event["total_files"] == 6));
    let mut expected_paths = expected_threats;
    expected_paths.insert(clean.to_string_lossy().into_owned());
    assert_eq!(progress_paths(&events), expected_paths);
}

#[test]
fn daemon_all_long_paths_honor_force_stream_and_keep_original_identities() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let target = temp.path().join("scan");
    let clean = file_with_path_length(&target.join("clean"), 1023, false);
    let infected = file_with_path_length(&target.join("infected"), 1500, false);
    fs::write(&clean, b"clean").expect("clean target");
    fs::write(&infected, b"INFECTED").expect("infected target");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    environment.set("CLAMUI_FIXTURE_REQUIRE_STREAM", "1");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "daemon-long-stream", "paths": [target], "force_stream": true}),
    )
    .expect("stream scan result");

    assert_eq!(result["status"], "infected");
    assert_eq!(result["scanned_files"], 2);
    assert_eq!(result["infected_count"], 1);
    assert_eq!(result["skipped_count"], 0);
    assert_eq!(result["skipped_files"], json!([]));
    assert!(result["error_message"].is_null());
    assert_eq!(
        result["threat_details"]
            .as_array()
            .expect("threat details")
            .len(),
        1
    );
    assert_eq!(
        result["threat_details"][0]["file_path"],
        infected.to_string_lossy().as_ref()
    );
    let events = events.lock().expect("event lock");
    let progress = scan_progress(&events);
    assert_eq!(progress.len(), 2);
    assert_eq!(
        progress
            .iter()
            .map(|event| event["files_scanned"].as_u64().expect("progress count"))
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert!(progress
        .iter()
        .all(|event| event["files_total"] == 2 && event["total_files"] == 2));
    assert_eq!(
        progress_paths(&events),
        BTreeSet::from([
            clean.to_string_lossy().into_owned(),
            infected.to_string_lossy().into_owned(),
        ])
    );
}

#[test]
fn daemon_long_path_open_failure_keeps_other_results_and_exact_skip() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let target = temp.path().join("scan");
    let safe = target.join("safe.txt");
    let failed = file_with_path_length(&target.join("failed"), 1023, false);
    let infected = file_with_path_length(&target.join("infected"), 1024, false);
    fs::write(&safe, b"clean").expect("safe target");
    fs::write(&failed, b"clean").expect("replaceable target");
    fs::write(&infected, b"INFECTED").expect("infected target");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    environment.set(
        "CLAMUI_FIXTURE_REPLACE_PATH",
        failed.as_os_str().to_os_string(),
    );

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "daemon-long-open-failure", "paths": [target]}),
    )
    .expect("partial daemon scan result");

    assert_eq!(result["status"], "infected");
    assert_eq!(result["scanned_files"], 2);
    assert_eq!(result["infected_count"], 1);
    assert_eq!(
        result["threat_details"]
            .as_array()
            .expect("threat details")
            .len(),
        1
    );
    assert_eq!(
        result["threat_details"][0]["file_path"],
        infected.to_string_lossy().as_ref()
    );
    assert_eq!(result["skipped_count"], 1);
    assert_eq!(
        result["skipped_files"],
        json!([failed.to_string_lossy().as_ref()])
    );
    let events = events.lock().expect("event lock");
    let progress = scan_progress(&events);
    assert_eq!(progress.len(), 2);
    assert_eq!(
        progress
            .iter()
            .map(|event| event["files_scanned"].as_u64().expect("progress count"))
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert!(progress
        .iter()
        .all(|event| event["files_total"] == 3 && event["total_files"] == 3));
    assert_eq!(
        progress_paths(&events),
        BTreeSet::from([
            safe.to_string_lossy().into_owned(),
            infected.to_string_lossy().into_owned(),
        ])
    );
}

#[test]
fn daemon_crlf_paths_merge_file_list_and_stdin_results_losslessly() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let clean = target.join("clean.txt");
    let infected = target.join("infected.txt");
    let excluded = target.join("ignored.infected");
    let carriage_return = target.join("carriage\rinfected.txt");
    let fake_found = target.join("fake: Fake.Signature FOUND\nrest.txt");
    fs::write(&clean, b"clean").expect("clean target");
    fs::write(&infected, b"INFECTED").expect("infected target");
    fs::write(&excluded, b"INFECTED").expect("excluded target");
    fs::write(&carriage_return, b"INFECTED").expect("carriage-return target");
    fs::write(&fake_found, b"clean").expect("fake-found target");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let _path = install_daemon_fixture(&temp);

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({
            "id": "daemon-crlf-batch-and-stdin",
            "paths": [target],
            "exclusions": [{"type": "pattern", "pattern": "*.infected", "enabled": true}],
        }),
    )
    .expect("daemon scan result");

    let expected_threats = BTreeSet::from([
        infected.to_string_lossy().into_owned(),
        carriage_return.to_string_lossy().into_owned(),
    ]);
    let actual_threats = result["threat_details"]
        .as_array()
        .expect("threat details")
        .iter()
        .map(|threat| {
            threat["file_path"]
                .as_str()
                .expect("threat path")
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(result["status"], "infected");
    assert_eq!(result["scanned_files"], 4);
    assert_eq!(result["infected_count"], 2);
    assert_eq!(actual_threats, expected_threats);
    assert!(!result["threat_details"]
        .as_array()
        .expect("threat details")
        .iter()
        .any(|threat| threat["threat_name"] == "Fake.Signature"));

    let events = events.lock().expect("event lock");
    let progress = scan_progress(&events);
    assert_eq!(progress.len(), 4);
    assert_eq!(
        progress
            .iter()
            .map(|event| event["files_scanned"].as_u64().expect("progress count"))
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    assert!(progress
        .iter()
        .all(|event| event["files_total"] == 4 && event["total_files"] == 4));
    assert_eq!(
        progress_paths(&events),
        BTreeSet::from([
            clean.to_string_lossy().into_owned(),
            infected.to_string_lossy().into_owned(),
            carriage_return.to_string_lossy().into_owned(),
            fake_found.to_string_lossy().into_owned(),
        ])
    );
    assert!(progress.iter().all(|event| {
        let path = event["current_file"].as_str().expect("progress path");
        !path.starts_with("fd[") && path != "stream"
    }));
}

#[test]
fn daemon_crlf_all_unsafe_stream_paths_keep_original_progress_identity() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let clean = target.join("clean\rfile");
    let infected = target.join("infected\nfile");
    fs::write(&clean, b"clean").expect("clean target");
    fs::write(&infected, b"INFECTED").expect("infected target");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    environment.set("CLAMUI_FIXTURE_REQUIRE_STREAM", "1");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({
            "id": "daemon-crlf-stream",
            "paths": [target],
            "force_stream": true,
        }),
    )
    .expect("stream scan result");

    assert_eq!(result["status"], "infected");
    assert_eq!(result["scanned_files"], 2);
    assert_eq!(result["scanned_dirs"], 1);
    assert_eq!(result["infected_count"], 1);
    assert_eq!(
        result["threat_details"][0]["file_path"],
        infected.to_string_lossy().as_ref()
    );

    let events = events.lock().expect("event lock");
    let progress = scan_progress(&events);
    assert_eq!(progress.len(), 2);
    assert_eq!(
        progress
            .iter()
            .map(|event| event["files_scanned"].as_u64().expect("progress count"))
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert!(progress
        .iter()
        .all(|event| event["files_total"] == 2 && event["total_files"] == 2));
    assert_eq!(
        progress_paths(&events),
        BTreeSet::from([
            clean.to_string_lossy().into_owned(),
            infected.to_string_lossy().into_owned(),
        ])
    );
}

#[test]
fn daemon_crlf_open_failure_retains_partial_results_and_original_path() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let safe = target.join("safe.txt");
    let failed = target.join("replaced\rfifo");
    let infected = target.join("infected\nsibling");
    fs::write(&safe, b"clean").expect("safe target");
    fs::write(&failed, b"clean").expect("replaceable target");
    fs::write(&infected, b"INFECTED").expect("infected target");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    environment.set(
        "CLAMUI_FIXTURE_REPLACE_PATH",
        failed.as_os_str().to_os_string(),
    );

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "daemon-crlf-open-failure", "paths": [target]}),
    )
    .expect("partial daemon scan result");

    assert_eq!(result["status"], "infected");
    assert_eq!(result["scanned_files"], 2);
    assert_eq!(result["infected_count"], 1);
    assert_eq!(
        result["threat_details"][0]["file_path"],
        infected.to_string_lossy().as_ref()
    );
    assert!(result["error_message"]
        .as_str()
        .is_some_and(|message| !message.is_empty()));
    assert_eq!(result["skipped_count"], 1);
    assert_eq!(
        result["skipped_files"],
        json!([failed.to_string_lossy().as_ref()])
    );
}

#[test]
fn daemon_crlf_stdin_scan_cancels_before_later_unsafe_files() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("blocked-target");
    let batched = target.join("batched.txt");
    let first = target.join("first\nfile");
    let later = target.join("later\rfile");
    let independent = temp.path().join("independent.txt");
    let target_wire = target.to_string_lossy().into_owned();
    let batched_wire = batched.to_string_lossy().into_owned();
    fs::create_dir_all(&target).expect("blocked directory");
    fs::write(&batched, b"INFECTED").expect("batched target");
    fs::write(&first, b"clean").expect("first target");
    fs::write(&later, b"INFECTED").expect("later target");
    fs::write(&independent, b"INFECTED").expect("independent target");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    let ready = temp.path().join("fixture-ready");
    environment.set("CLAMUI_FIXTURE_READY", ready.as_os_str().to_os_string());
    environment.set("CLAMUI_FIXTURE_BLOCK", "1");

    let scan_context = context.clone();
    let scan = thread::spawn(move || {
        scanner::dispatch(
            &scan_context,
            "scan",
            json!({
                "id": "daemon-crlf-cancel",
                "paths": [target, independent],
            }),
        )
    });
    wait_for_path(&ready);
    assert_eq!(
        scanner::dispatch(&context, "cancel", json!({"id": "daemon-crlf-cancel"}),)
            .expect("cancel result")["cancelled"],
        true
    );
    let result = scan
        .join()
        .expect("scan worker")
        .expect("cancelled scan result");
    assert_eq!(
        fs::read_to_string(&ready).expect("fixture invocation record"),
        "started\n"
    );

    assert_eq!(result["status"], "cancelled");
    assert_eq!(result["scanned_files"], 1);
    assert_eq!(result["infected_count"], 1);
    assert_eq!(result["per_target_results"][0]["path"], target_wire);
    assert_eq!(result["per_target_results"][0]["status"], "cancelled");
    assert_eq!(result["per_target_results"][0]["infected_count"], 1);
    assert_eq!(
        result["per_target_results"][0]["threat_details"],
        json!([{
            "file_path": batched_wire,
            "threat_name": "Fixture.Signature",
            "category": "Virus",
            "severity": "medium",
        }])
    );
    assert_eq!(result["per_target_results"][1]["status"], "cancelled");
}

#[test]
fn daemon_crlf_rejects_invalid_nul_wire_target() {
    let (_temp, context) = fixture_context();
    context
        .update_settings(json!({"scan_backend": "daemon"}))
        .expect("settings");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "daemon-nul-target", "paths": ["/scan/invalid\0target"]}),
    )
    .expect("nul target result");

    assert_eq!(result["status"], "error");
    assert_eq!(result["scanned_files"], 0);
    assert_eq!(result["infected_count"], 0);
    assert_eq!(result["per_target_results"][0]["status"], "error");
}

/// A real user-owned FUSE mount (no `allow_other`), the situation of
/// squashfuse, AppImage and sshfs mounts.
struct FuseMount {
    mountpoint: std::path::PathBuf,
}

impl FuseMount {
    fn overlay(temp: &TempDir, populate: impl FnOnce(&Path)) -> Self {
        let lower = temp.path().join("fuse-lower");
        let mountpoint = temp.path().join("fuse-mnt");
        fs::create_dir_all(&lower).expect("create overlay lower directory");
        fs::create_dir_all(&mountpoint).expect("create overlay mountpoint");
        fs::write(lower.join("clean.txt"), b"clean").expect("write clean fixture");
        fs::write(lower.join("infected.txt"), b"INFECTED").expect("write detection fixture");
        populate(&lower);
        let mounted = std::process::Command::new("fuse-overlayfs")
            .arg("-o")
            .arg(format!("lowerdir={}", lower.display()))
            .arg(&mountpoint)
            .status()
            .expect("start fuse-overlayfs");
        assert!(mounted.success(), "fuse-overlayfs failed: {mounted}");
        Self { mountpoint }
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        let _ = std::process::Command::new("fusermount3")
            .arg("-u")
            .arg(&self.mountpoint)
            .status();
    }
}

fn fuse_context(temp: &TempDir, context: &Context, populate: impl FnOnce(&Path)) -> FuseMount {
    let mount = FuseMount::overlay(temp, populate);
    let magic = std::process::Command::new("stat")
        .args(["-f", "-c", "%t"])
        .arg(&mount.mountpoint)
        .output()
        .expect("read mount filesystem type");
    assert!(magic.status.success(), "stat failed: {}", magic.status);
    assert_eq!(
        String::from_utf8_lossy(&magic.stdout).trim(),
        "65735546",
        "expected a FUSE filesystem"
    );
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    mount
}

#[test]
#[ignore = "requires a working unprivileged FUSE mount and fuse-overlayfs"]
fn daemon_scans_files_on_a_fuse_mount_through_the_stream_transport() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let mount = fuse_context(&temp, &context, |_| {});
    let mut environment = install_daemon_fixture(&temp);
    environment.set("CLAMUI_FIXTURE_FUSE_ROOT", &mount.mountpoint);
    // A regular directory next to the mount must keep using --fdpass.
    let plain = temp.path().join("plain");
    fs::create_dir_all(&plain).expect("plain directory");
    fs::write(plain.join("clean.txt"), b"clean").expect("plain file");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "fuse-stream", "paths": [mount.mountpoint, plain]}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "infected", "{result}");
    assert_eq!(result["scanned_files"], 3);
    assert_eq!(result["infected_count"], 1);
    assert_eq!(result["skipped_count"], 0);
    assert!(result["error_message"].is_null(), "{result}");
    assert!(!result["stdout"]
        .as_str()
        .unwrap_or_default()
        .contains("Not a regular file"));
    assert_eq!(
        result["threat_details"][0]["file_path"],
        mount
            .mountpoint
            .join("infected.txt")
            .to_string_lossy()
            .as_ref()
    );
}

#[test]
#[ignore = "requires a working unprivileged FUSE mount and fuse-overlayfs"]
fn daemon_scans_a_single_file_on_a_fuse_mount_through_the_stream_transport() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let mount = fuse_context(&temp, &context, |_| {});
    let mut environment = install_daemon_fixture(&temp);
    environment.set("CLAMUI_FIXTURE_FUSE_ROOT", &mount.mountpoint);

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "fuse-file", "paths": [mount.mountpoint.join("clean.txt")]}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "clean", "{result}");
    assert_eq!(result["scanned_files"], 1);
}

#[test]
#[ignore = "requires a working unprivileged FUSE mount and fuse-overlayfs"]
fn daemon_fuse_files_with_long_paths_use_the_stream_transport_on_stdin() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    // The mount root is short, so a path above 1022 bytes needs deep directories
    // inside the lower layer that the overlay exposes.
    let relative = std::cell::RefCell::new(std::path::PathBuf::new());
    let mount = fuse_context(&temp, &context, |lower| {
        let long = file_with_path_length(&lower.join("long"), 1100, false);
        fs::write(&long, b"clean").expect("long file");
        *relative.borrow_mut() = long
            .strip_prefix(lower)
            .expect("relative path")
            .to_path_buf();
    });
    let mut environment = install_daemon_fixture(&temp);
    // Only a FUSE file sent over stdin with --fdpass would hit the fd[N] error.
    environment.set("CLAMUI_FIXTURE_FUSE_STDIN", "1");
    let target = mount.mountpoint.join(&*relative.borrow());
    assert!(target.as_os_str().as_bytes().len() > 1022);

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"id": "fuse-stdin", "paths": [target]}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "clean", "{result}");
    assert_eq!(result["scanned_files"], 1);
    assert!(result["error_message"].is_null(), "{result}");
}

#[test]
fn daemon_stdin_errors_without_a_path_are_attributed_to_the_scanned_file() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    // The stream retry reads its limit from this file, not from the host.
    let clamd_config = temp.path().join("clamd.conf");
    fs::write(&clamd_config, "LocalSocket /run/clamd.sock\n").expect("clamd config");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "clamd_conf_path": clamd_config,
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    environment.set("CLAMUI_FIXTURE_FUSE_STDIN", "1");
    environment.set(
        "CLAMUI_FIXTURE_STREAM_ERROR",
        "INSTREAM size limit exceeded.",
    );
    let long = file_with_path_length(&temp.path().join("scan"), 1100, false);
    fs::write(&long, b"clean").expect("long file");

    let result = scanner::dispatch(&context, "scan", json!({"id": "fd-error", "paths": [long]}))
        .expect("scan result");

    assert_eq!(result["status"], "error", "{result}");
    let expected = format!("{}: INSTREAM size limit exceeded. ERROR", long.display());
    assert_eq!(result["error_message"], expected.as_str());
    let stdout = result["stdout"].as_str().unwrap_or_default();
    assert!(
        !stdout.contains("fd[10]") && !stdout.contains("stream:"),
        "{result}"
    );
}

/// Writes a file whose name forces the stdin route, like the one from #451.
fn stdin_route_file(directory: &Path, name: &[u8], contents: &[u8]) -> std::path::PathBuf {
    let path = directory.join(std::ffi::OsStr::from_bytes(name));
    fs::write(&path, contents).expect("stdin-route file");
    path
}

#[test]
fn daemon_stdin_files_clamd_cannot_fstat_are_retried_as_streams() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let clean = stdin_route_file(&target, b"clean-\r", b"clean");
    let infected = stdin_route_file(&target, b"P-\x04\r\xa1U", b"INFECTED");
    let clamd_config = temp.path().join("clamd.conf");
    fs::write(&clamd_config, "LocalSocket /run/clamd.sock\n").expect("clamd config");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "clamd_conf_path": clamd_config,
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    // An AppArmor-confined clamd cannot fstat descriptors from the Flatpak
    // sandbox and answers "Not a regular file" for every passed file.
    environment.set("CLAMUI_FIXTURE_FUSE_STDIN", "1");
    let log = temp.path().join("stdin.log");
    environment.set("CLAMUI_FIXTURE_STDIN_LOG", log.to_str().expect("log path"));

    let result =
        scanner::dispatch(&context, "scan", json!({"paths": [target]})).expect("scan result");

    assert_eq!(result["status"], "infected", "{result}");
    assert_eq!(result["scanned_files"], 2, "{result}");
    assert_eq!(
        result["infected_files"],
        json!([clamui_core::common::path_to_wire(&infected)])
    );
    assert!(result["error_message"].is_null(), "{result}");
    assert!(!result["stdout"]
        .as_str()
        .unwrap_or_default()
        .contains("Not a regular file"));
    assert_eq!(
        fs::read_to_string(&log).expect("stdin log"),
        "fdpass\nstream\nfdpass\nstream\n"
    );
    assert!(clean.exists());
}

/// Scans `target` with a quoted 1 KiB `StreamMaxLength` while clamd rejects
/// every passed descriptor; returns the result and the clamdscan modes used.
fn scan_with_rejected_descriptors(
    temp: &TempDir,
    context: &clamui_core::Context,
    target: &Path,
    grow: Option<&Path>,
    extra: &[(&str, &str)],
) -> (Value, String) {
    // ClamAV strips the quotes; clamdscan would stream only the first 1 KiB.
    scan_with_config(
        temp,
        context,
        target,
        "StreamMaxLength \"1K\"\n",
        grow,
        extra,
    )
}

fn scan_with_config(
    temp: &TempDir,
    context: &clamui_core::Context,
    target: &Path,
    config: &str,
    grow: Option<&Path>,
    extra: &[(&str, &str)],
) -> (Value, String) {
    let clamd_config = temp.path().join("clamd.conf");
    fs::write(&clamd_config, config).expect("clamd config");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "language": "en",
            "clamd_conf_path": clamd_config,
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(temp);
    environment.set("CLAMUI_FIXTURE_FUSE_STDIN", "1");
    if let Some(grow) = grow {
        environment.set("CLAMUI_FIXTURE_GROW_STDIN", grow.as_os_str());
    }
    for (key, value) in extra {
        environment.set(key, value);
    }
    let log = temp.path().join("stdin.log");
    let _ = fs::remove_file(&log);
    environment.set("CLAMUI_FIXTURE_STDIN_LOG", log.as_os_str());
    let result =
        scanner::dispatch(context, "scan", json!({"paths": [target]})).expect("scan result");
    (result, fs::read_to_string(&log).unwrap_or_default())
}

fn oversized_contents() -> Vec<u8> {
    let mut contents = vec![b'x'; 2048];
    contents.extend_from_slice(b"INFECTED");
    contents
}

#[test]
fn daemon_stdin_retry_skips_files_larger_than_stream_max_length() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let large = stdin_route_file(&target, b"large-\r", &oversized_contents());
    fs::write(target.join("clean.txt"), b"clean").expect("clean file");

    let (result, log) = scan_with_rejected_descriptors(&temp, &context, &target, None, &[]);

    let wire = clamui_core::common::path_to_wire(&large);
    assert_eq!(result["status"], "clean", "{result}");
    assert_eq!(result["skipped_files"], json!([wire]), "{result}");
    assert_eq!(result["scanned_files"], 1, "{result}");
    assert!(result["warning_message"]
        .as_str()
        .is_some_and(|warning| warning.contains("too large")));
    assert_eq!(log, "fdpass\n");
}

#[test]
fn daemon_scan_of_only_an_oversized_stdin_file_is_an_error() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    stdin_route_file(&target, b"large-\r", &oversized_contents());

    let (result, log) = scan_with_rejected_descriptors(&temp, &context, &target, None, &[]);

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(result["scanned_files"], 0, "{result}");
    assert_eq!(result["scanned_dirs"], 1, "{result}");
    assert_eq!(
        result["error_message"], "1 file was too large to stream to clamd and was not scanned",
        "{result}"
    );
    assert_eq!(log, "fdpass\n");
}

#[test]
fn daemon_scan_of_several_oversized_stdin_files_counts_each_one() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    for name in [&b"large-a\r"[..], b"large-b\r", b"large-c\r"] {
        stdin_route_file(&target, name, &oversized_contents());
    }

    let (result, log) = scan_with_rejected_descriptors(&temp, &context, &target, None, &[]);

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(result["skipped_count"], 3, "{result}");
    assert_eq!(result["scanned_dirs"], 1, "{result}");
    assert_eq!(
        result["error_message"], "3 files were too large to stream to clamd and were not scanned",
        "{result}"
    );
    assert_eq!(log, "fdpass\nfdpass\nfdpass\n");
}

#[test]
fn daemon_scan_of_only_a_stdin_file_that_grows_too_large_keeps_its_directory() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let growing = stdin_route_file(&target, b"grow-\r", b"clean");

    let (result, log) =
        scan_with_rejected_descriptors(&temp, &context, &target, Some(&growing), &[]);

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(result["scanned_files"], 0, "{result}");
    assert_eq!(result["scanned_dirs"], 1, "{result}");
    assert_eq!(log, "fdpass\nstream\n");
}

#[test]
fn daemon_stream_retry_of_a_vanished_file_keeps_the_directory_count() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let file = stdin_route_file(&target, b"gone-\r", b"clean");

    let (result, log) = scan_with_rejected_descriptors(
        &temp,
        &context,
        &target,
        None,
        &[(
            "CLAMUI_FIXTURE_REMOVE_AFTER_FDPASS",
            file.to_str().expect("file path"),
        )],
    );

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(
        result["skipped_files"],
        json!([clamui_core::common::path_to_wire(&file)])
    );
    assert_eq!(result["scanned_dirs"], 1, "{result}");
    assert_eq!(log, "fdpass\n");
}

#[test]
fn daemon_stdin_file_that_grows_past_the_limit_while_streamed_is_skipped() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let captured_events = Arc::clone(&events);
    let context = context.with_emitter(move |event| {
        captured_events.lock().expect("event lock").push(event);
    });
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let growing = stdin_route_file(&target, b"grow-\r", b"clean");
    fs::write(target.join("clean.txt"), b"clean").expect("clean file");

    let (result, log) =
        scan_with_rejected_descriptors(&temp, &context, &target, Some(&growing), &[]);

    assert_eq!(
        result["skipped_files"],
        json!([clamui_core::common::path_to_wire(&growing)]),
        "{result}"
    );
    assert_eq!(result["scanned_files"], 1, "{result}");
    assert_eq!(log, "fdpass\nstream\n");
    // The skipped file never shows up as scanned, not even for a moment.
    let events = events.lock().expect("event lock");
    let progress = events
        .iter()
        .filter(|event| event.event == "scan-progress")
        .map(|event| &event.data)
        .collect::<Vec<_>>();
    assert!(
        progress
            .iter()
            .all(|event| event["files_scanned"].as_u64() <= Some(1)),
        "{progress:?}"
    );
    assert_eq!(
        progress.last().expect("final progress")["files_scanned_total"],
        1
    );
}

#[test]
fn daemon_stream_retry_uses_the_limit_it_checked_files_against() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let infected = stdin_route_file(&target, b"late-\r", &oversized_contents());

    // The settings change while clamdscan starts the retry. Reading the
    // changed file, it would stream only 1 KiB and miss the late signature.
    let clamd_config = temp.path().join("clamd.conf");
    let (result, log) = scan_with_config(
        &temp,
        &context,
        &target,
        "StreamMaxLength 4K\n",
        None,
        &[(
            "CLAMUI_FIXTURE_LOWER_LIMIT_IN",
            clamd_config.to_str().expect("config path"),
        )],
    );

    assert_eq!(result["status"], "infected", "{result}");
    assert_eq!(
        result["infected_files"],
        json!([clamui_core::common::path_to_wire(&infected)])
    );
    assert_eq!(log, "fdpass\nstream\n");
}

#[test]
fn daemon_stream_retry_uses_the_first_stream_max_length_like_clamav() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let large = stdin_route_file(&target, b"large-\r", &oversized_contents());

    // clamdscan keeps the first value and would stream only 1 KiB.
    let (result, log) = scan_with_config(
        &temp,
        &context,
        &target,
        "StreamMaxLength 1K\nStreamMaxLength 4K\n",
        None,
        &[],
    );

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(
        result["skipped_files"],
        json!([clamui_core::common::path_to_wire(&large)])
    );
    assert_eq!(log, "fdpass\n");
}

#[test]
fn daemon_stream_retry_without_a_valid_limit_is_an_error() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let file = stdin_route_file(&target, b"file-\r", b"clean");

    let (result, log) = scan_with_config(
        &temp,
        &context,
        &target,
        "StreamMaxLength lots\n",
        None,
        &[],
    );

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(
        result["skipped_files"],
        json!([clamui_core::common::path_to_wire(&file)])
    );
    assert!(result["error_message"]
        .as_str()
        .is_some_and(|error| error.contains("StreamMaxLength")));
    assert_eq!(result["scanned_dirs"], 1, "{result}");
    assert_eq!(log, "fdpass\n");
}

#[test]
fn daemon_stream_retry_without_a_valid_limit_still_scans_the_other_files() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let file = stdin_route_file(&target, b"file-\r", b"clean");
    fs::write(target.join("clean.txt"), b"clean").expect("clean file");

    // A missing or unreadable clamd.conf ends the same way: the file is not
    // scanned, which keeps the scan an error for scripts using the CLI.
    let (result, log) = scan_with_config(
        &temp,
        &context,
        &target,
        "StreamMaxLength lots\n",
        None,
        &[],
    );

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(result["scanned_files"], 1, "{result}");
    assert_eq!(
        result["skipped_files"],
        json!([clamui_core::common::path_to_wire(&file)])
    );
    assert!(result["error_message"]
        .as_str()
        .is_some_and(|error| error.contains("StreamMaxLength")));
    assert_eq!(log, "fdpass\n");
}

#[test]
fn a_detection_without_details_survives_the_size_recheck() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let growing = stdin_route_file(&target, b"grow-\r", b"clean");
    fs::write(target.join("clean.txt"), b"clean").expect("clean file");

    let (result, log) = scan_with_rejected_descriptors(
        &temp,
        &context,
        &target,
        Some(&growing),
        &[("CLAMUI_FIXTURE_STREAM_FOUND_WITHOUT_DETAILS", "1")],
    );

    assert_eq!(result["status"], "infected", "{result}");
    assert_eq!(result["skipped_files"], json!([]), "{result}");
    assert_eq!(log, "fdpass\nstream\n");
}

#[test]
fn daemon_stream_rejections_over_tcp_are_not_retried() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    stdin_route_file(&target, b"file-\r", b"clean");

    let (result, log) = scan_with_rejected_descriptors(
        &temp,
        &context,
        &target,
        None,
        &[
            ("CLAMUI_FIXTURE_TCP", "1"),
            ("CLAMUI_FIXTURE_STREAM_ERROR", "Not a regular file"),
        ],
    );

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(log, "stream\n");
}

#[test]
fn daemon_stream_errors_are_not_retried() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let mut environment = install_daemon_fixture(&temp);
    environment.set("CLAMUI_FIXTURE_STREAM_ERROR", "Not a regular file");
    let log = temp.path().join("stdin.log");
    environment.set("CLAMUI_FIXTURE_STDIN_LOG", log.as_os_str());
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    stdin_route_file(&target, b"file-\r", b"clean");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"paths": [target], "force_stream": true}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(fs::read_to_string(&log).expect("stdin log"), "stream\n");
}

#[test]
fn daemon_scan_honors_exclusions_copied_from_non_utf8_result_paths() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let target = temp.path().join("scan");
    fs::create_dir_all(&target).expect("scan directory");
    let clean = target.join("clean.txt");
    // The file from #451: control and non-UTF-8 bytes take the stdin route.
    let raw_file = target.join(std::ffi::OsStr::from_bytes(b"P-\x04\r\xa1U"));
    let raw_dir = target.join(std::ffi::OsStr::from_bytes(b"dir-\xff"));
    fs::create_dir_all(&raw_dir).expect("non-UTF-8 directory");
    fs::write(&clean, b"clean").expect("clean target");
    fs::write(&raw_file, b"INFECTED").expect("non-UTF-8 file");
    fs::write(raw_dir.join("inner.txt"), b"INFECTED").expect("file below non-UTF-8 directory");
    context
        .update_settings(json!({
            "scan_backend": "daemon",
            "exclusion_patterns": disabled_default_exclusions(),
        }))
        .expect("settings");
    let _path = install_daemon_fixture(&temp);

    // ClamUI displays these paths as `file:` URIs; rules copied from there
    // must exclude the raw path, both as a file and as a directory rule.
    let result = scanner::dispatch(
        &context,
        "scan",
        json!({
            "paths": [target],
            "exclusions": [
                {"type": "pattern", "pattern": clamui_core::common::path_to_wire(&raw_file), "enabled": true},
                {"type": "directory", "pattern": clamui_core::common::path_to_wire(&raw_dir), "enabled": true},
            ],
        }),
    )
    .expect("daemon scan result");

    assert_eq!(result["status"], "clean", "{result}");
    assert_eq!(result["scanned_files"], 1);
    assert_eq!(result["infected_count"], 0);
}

#[test]
fn regression_daemon_reports_an_unreadable_subdirectory() {
    if unsafe { libc::geteuid() } == 0 {
        return; // Root bypasses the file permissions being exercised.
    }
    let _lock = environment_lock();
    let (temp, ctx) = fixture_context();
    let root = temp.path().join("scan");
    let hidden = root.join("unreadable");
    fs::create_dir_all(&hidden).unwrap();
    fs::write(hidden.join("file"), b"clean").unwrap();
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
    let _fixture = install_daemon_fixture(&temp);
    let result = scanner::dispatch(
        &ctx,
        "scan",
        json!({"paths": [root], "backend_override": "daemon"}),
    );
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o700)).unwrap();
    let result = result.unwrap();
    assert_eq!(result["status"], "error", "{result}");
    assert_eq!(result["skipped_files"], json!([hidden]));
    assert_eq!(result["error_message"], "1 file could not be accessed");
}

#[test]
fn regression_daemon_respects_nonrecursive_scan() {
    let _lock = environment_lock();
    let (temp, ctx) = fixture_context();
    let root = temp.path().join("scan");
    let nested = root.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("file"), b"INFECTED").unwrap();
    fs::write(root.join("file"), b"clean").unwrap();
    let _fixture = install_daemon_fixture(&temp);
    let result = scanner::dispatch(
        &ctx,
        "scan",
        json!({"paths": [root], "recursive": false, "backend_override": "daemon"}),
    )
    .unwrap();
    assert_eq!(result["status"], "clean", "{result}");
    assert_eq!(result["scanned_files"], 1);
}

#[test]
fn regression_clamscan_preserves_raw_target_bytes() {
    let _lock = environment_lock();
    let (temp, ctx) = fixture_context();
    let root = temp.path().join(std::ffi::OsStr::from_bytes(b"scan-\xff"));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"INFECTED").unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    install_clamscan_progress_fixture(&temp);
    let _fixture = prepend_fixture_path(&bin);
    let result = scanner::dispatch(
        &ctx, "scan", json!({"paths": [clamui_core::common::path_to_wire(&root)], "backend_override": "clamscan"}),
    ).unwrap();
    assert_eq!(result["status"], "infected", "{result}");
}

#[test]
fn regression_history_failure_preserves_scan_result_and_completion() {
    let _lock = environment_lock();
    let (temp, ctx) = fixture_context();
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&events);
    let ctx = ctx.with_emitter(move |event| recorded.lock().unwrap().push(event));
    fs::create_dir_all(&ctx.paths.data_dir).unwrap();
    fs::write(ctx.paths.data_dir.join("logs"), b"blocks log directory").unwrap();
    let root = temp.path().join("scan");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"INFECTED").unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    install_clamscan_progress_fixture(&temp);
    let _fixture = prepend_fixture_path(&bin);
    let result = scanner::dispatch(
        &ctx,
        "scan",
        json!({"paths": [root], "backend_override": "clamscan"}),
    )
    .expect("scan result even when history is unavailable");
    assert_eq!(result["status"], "infected");
    assert_eq!(result["infected_count"], 1);
    let events = events.lock().unwrap();
    assert!(events
        .iter()
        .any(|event| event.event == "scan-complete" && event.data["result"] == result));
    assert!(result["history_error"].is_string());
}

#[cfg(feature = "yara")]
#[test]
fn enabled_yara_rules_add_rule_matches_to_the_clamav_result() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let _path = install_daemon_fixture(&temp);
    install_clamscan_progress_fixture(&temp);
    let target = temp.path().join("scan");
    fs::create_dir(&target).expect("scan directory");
    fs::write(target.join("clamav.txt"), b"INFECTED").expect("ClamAV target");
    fs::write(target.join("rule.txt"), b"EVILMARKER").expect("YARA target");
    fs::write(target.join("clean.txt"), b"clean").expect("clean target");
    context
        .update_settings(json!({
            "exclusion_patterns": disabled_default_exclusions(),
            "yara_enabled": true,
            "yara_tier": "core",
        }))
        .expect("settings");
    clamui_core::yara::install_source(
        &context,
        clamui_core::yara::Tier::Core,
        "fixture",
        "rule Fixture_Marker { meta: score = 95 strings: $a = \"EVILMARKER\" condition: $a }\n",
        "0".repeat(64),
        true,
    )
    .expect("installed rules");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"paths": [target], "backend_override": "clamscan"}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "infected");
    assert_eq!(result["infected_count"], 2);
    let details = result["threat_details"].as_array().expect("threat details");
    let yara = details
        .iter()
        .find(|detail| detail["engine"] == "yara")
        .expect("YARA match");
    assert_eq!(yara["threat_name"], "YARA.Fixture_Marker");
    assert_eq!(yara["category"], "YARA");
    assert_eq!(yara["severity"], "high");
    assert!(yara["file_path"].as_str().unwrap().ends_with("rule.txt"));
    let clamav = details
        .iter()
        .find(|detail| detail["threat_name"] == "Fixture.Signature")
        .expect("ClamAV detection");
    assert!(clamav.get("engine").is_none());
}

#[cfg(feature = "yara")]
#[test]
fn a_file_flagged_by_clamav_and_yara_counts_once() {
    let _environment = environment_lock();
    let (temp, context) = fixture_context();
    let _path = install_daemon_fixture(&temp);
    install_clamscan_progress_fixture(&temp);
    let target = temp.path().join("scan");
    fs::create_dir(&target).expect("scan directory");
    fs::write(target.join("both.txt"), b"INFECTED EVILMARKER").expect("shared target");
    context
        .update_settings(json!({
            "exclusion_patterns": disabled_default_exclusions(),
            "yara_enabled": true,
            "yara_tier": "core",
        }))
        .expect("settings");
    clamui_core::yara::install_source(
        &context,
        clamui_core::yara::Tier::Core,
        "fixture",
        "rule Fixture_Marker { meta: score = 95 strings: $a = \"EVILMARKER\" condition: $a }\n",
        "0".repeat(64),
        true,
    )
    .expect("installed rules");

    let result = scanner::dispatch(
        &context,
        "scan",
        json!({"paths": [target], "backend_override": "clamscan"}),
    )
    .expect("scan result");

    assert_eq!(result["status"], "infected");
    assert_eq!(result["infected_count"], 1);
    assert_eq!(result["threat_details"].as_array().unwrap().len(), 2);
}
