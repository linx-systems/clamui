use clamui_core::updater::{force_update_script, interpret_result, UpdateStatus};
use std::fs;
use std::process::Command;

#[test]
fn interprets_mixed_update_rate_limit_by_database() {
    let stdout = "daily.cvd updated (version: 1)\nmain.cvd database is up-to-date (version: 1)\nbytecode.cvd database available for download\nWARNING: FreshClam received error code 429 from the ClamAV CDN.\nWARNING: You are on cool-down until after: 2026-03-06 10:15:00\nWARNING: Can't download bytecode.cvd\n";
    let result = interpret_result(stdout.to_owned(), String::new(), 1);
    assert_eq!(result.status, UpdateStatus::Error);
    assert_eq!(result.updated_databases, vec!["daily.cvd".to_owned()]);
    assert_eq!(result.up_to_date_databases, vec!["main.cvd".to_owned()]);
    assert_eq!(
        result.rate_limited_databases.get("bytecode.cvd"),
        Some(&Some("2026-03-06 10:15:00".to_owned()))
    );
    assert!(result
        .error_message
        .as_deref()
        .is_some_and(|message| message.contains("partially completed")));
}

#[test]
fn rate_limit_uses_the_official_database_from_the_url_and_a_validated_cooldown() {
    let stdout = "main.cvd database is up-to-date (version: 1)";
    let stderr = "ERROR: downloadFile: Unexpected response (429) from https://mirror.example/private.cvd/daily.cvd?token=secret.cvd";
    for (value, expected) in [
        ("Fri Mar  6 10:15:00 2026", Some("Fri Mar  6 10:15:00 2026")),
        ("2026-03-06 10:15:00 extra-secret", None),
    ] {
        let result = interpret_result(
            stdout.to_owned(),
            format!("{stderr}\nWARNING: You are on cool-down until after: {value}"),
            1,
        );
        assert_eq!(result.rate_limited_databases.len(), 1);
        assert_eq!(
            result.rate_limited_databases["daily.cvd"].as_deref(),
            expected
        );
        let serialized = serde_json::to_string(&result).unwrap();
        assert!(!serialized.contains("private.cvd"));
        assert!(!serialized.contains("secret.cvd"));
        assert!(!serialized.contains("extra-secret"));
    }
}

#[test]
fn rate_limit_follows_an_explicit_official_download_attempt() {
    let result = interpret_result(
        "main.cvd database is up-to-date (version: 1)".to_owned(),
        "Trying to retrieve CVD header from https://mirror.example/daily.cvd\nWARNING: FreshClam received error code 429 from the ClamAV CDN.".to_owned(),
        1,
    );
    assert_eq!(result.up_to_date_databases, vec!["main.cvd"]);
    assert_eq!(
        result.rate_limited_databases.keys().collect::<Vec<_>>(),
        vec!["daily.cvd"]
    );
}

#[test]
fn full_official_download_keeps_the_cooldown_after_retrieving() {
    // FreshClam 1.5.4 --verbose, with a CVD header response of 206 followed
    // by a 429 for the full download. Only the relevant stdout lines are kept.
    let stdout = include_str!("fixtures/freshclam-1.5.4-full-429.stdout");
    let stderr = include_str!("fixtures/freshclam-1.5.4-full-429.stderr");
    for (stdout, stderr) in [
        (stdout.to_owned(), stderr),
        (format!("{stdout}{stderr}"), ""),
    ] {
        let result = interpret_result(stdout, stderr.to_owned(), 0);
        assert_eq!(result.status, UpdateStatus::Warning);
        assert_eq!(
            result.rate_limited_databases["daily.cvd"].as_deref(),
            Some("2026-11-30 15:06:42")
        );
        assert!(serde_json::to_value(&result)
            .unwrap()
            .get("other_rate_limits")
            .is_none());
    }
}

#[test]
fn a_custom_429_does_not_mark_the_previous_official_database_rate_limited() {
    let stderr = include_str!("fixtures/freshclam-1.5.4-custom-429.stderr");
    for stderr in [
        stderr.to_owned(),
        stderr.replace("test-filename.ndb?token=test-query-token", "daily.cvd"),
    ] {
        let result = interpret_result(
            "daily.cvd database is up-to-date (version: 1)\n".to_owned(),
            stderr,
            0,
        );
        assert_eq!(result.status, UpdateStatus::Warning);
        assert_eq!(result.databases_updated, 0);
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.up_to_date_databases, vec!["daily.cvd"]);
        assert!(result.rate_limited_databases.is_empty());
        let result = serde_json::to_value(&result).unwrap();
        assert_eq!(
            result["other_rate_limits"],
            serde_json::json!([{
                "origin": "http://127.0.0.1:43435",
                "cooldown": "2026-11-30 17:53:31",
            }])
        );
    }
}

#[test]
fn interleaved_official_and_custom_downloads_keep_their_own_cooldowns() {
    let result = interpret_result(
        concat!(
            "bytecode.cvd database available for download\n",
            "WARNING: FreshClam received error code 429 from the ClamAV CDN.\n",
            "WARNING: You are on cool-down until after: 2026-11-30 16:00:00\n",
            "Retrieving https://custom.example/private.ndb\n",
        )
        .to_owned(),
        concat!(
            "Trying to retrieve CVD header from https://database.clamav.net/daily.cvd\n",
            "WARNING: FreshClam received error code 429 from the ClamAV CDN.\n",
            "WARNING: You are on cool-down until after: 2026-11-30 17:00:00\n",
            "ERROR: Can't download private.ndb from https://custom.example/private.ndb\n",
            "WARNING: FreshClam received error code 429 from the ClamAV CDN.\n",
            "WARNING: You are on cool-down until after: 2026-11-30 18:00:00\n",
        )
        .to_owned(),
        0,
    );
    assert_eq!(result.status, UpdateStatus::Warning);
    let serialized = serde_json::to_value(&result).unwrap();
    assert_eq!(
        serialized["rate_limited_databases"],
        serde_json::json!({
            "bytecode.cvd": "2026-11-30 16:00:00",
            "daily.cvd": "2026-11-30 17:00:00",
        })
    );
    assert_eq!(
        serialized["other_rate_limits"],
        serde_json::json!([{"origin": "https://custom.example", "cooldown": "2026-11-30 18:00:00"}])
    );
}

#[test]
fn a_custom_url_named_like_an_official_database_is_matched_across_streams() {
    let result = interpret_result(
        "Retrieving https://custom.example/private/daily.cvd?token=test-secret\n".to_owned(),
        concat!(
            "ERROR: downloadFile: Unexpected response (429) from https://custom.example/private/daily.cvd?token=test-secret\n",
            "WARNING: You are on cool-down until after: 2026-11-30 19:00:00\n",
        )
        .to_owned(),
        0,
    );
    assert_eq!(result.status, UpdateStatus::Warning);
    assert!(result.rate_limited_databases.is_empty());
    assert_eq!(
        serde_json::to_value(&result).unwrap()["other_rate_limits"],
        serde_json::json!([{"origin": "https://custom.example", "cooldown": "2026-11-30 19:00:00"}])
    );
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .contains("test-secret"));
}

#[test]
fn split_streams_report_an_ambiguous_cooldown_without_guessing_the_source() {
    let result = interpret_result(
        "daily.cvd database available for download\nRetrieving https://custom.example/private.ndb\n"
            .to_owned(),
        "WARNING: FreshClam received error code 429 from the ClamAV CDN.\nWARNING: You are on cool-down until after: 2026-11-30 17:00:00\n".to_owned(),
        0,
    );
    assert_eq!(result.status, UpdateStatus::Warning);
    assert!(result.rate_limited_databases.is_empty());
    assert_eq!(
        serde_json::to_value(&result).unwrap()["other_rate_limits"],
        serde_json::json!([{"origin": null, "cooldown": "2026-11-30 17:00:00"}])
    );
}

#[test]
fn official_full_downloads_keep_the_cooldown_when_freshclam_splits_the_streams() {
    const RETRIEVAL: &str = "Retrieving http://mirror.example/daily.cvd\n";
    const RATE_LIMIT: &str = concat!(
        "ERROR: Can't download daily.cvd from http://mirror.example/daily.cvd\n",
        "WARNING: FreshClam received error code 429 from the ClamAV CDN.\n",
        "WARNING: You are on cool-down until after: 2026-11-30 17:00:00\n",
    );
    const FALLBACK: &str = "WARNING: Incremental update failed, trying to download daily.cvd\n";
    const UPDATE: &str =
        "daily database available for update (local version: 1, remote version: 4)\n";

    for (before, warning) in [
        ("daily database available for download (remote version: 4)\n".to_owned(), ""),
        (UPDATE.to_owned(), ""),
        (
            format!("{UPDATE}Retrieving http://mirror.example/daily-2.cdiff\n"),
            FALLBACK,
        ),
        (
            format!("{UPDATE}Retrieving http://mirror.example/daily-2.cdiff\nEmpty CDIFF found. Skip incremental updates for this version and download daily.cvd\n"),
            "",
        ),
    ] {
        for (stdout, stderr) in [
            (format!("{before}{warning}{RETRIEVAL}{RATE_LIMIT}"), String::new()),
            (format!("{before}{RETRIEVAL}"), format!("{warning}{RATE_LIMIT}")),
        ] {
            let result = interpret_result(stdout, stderr, 0);
            assert_eq!(result.status, UpdateStatus::Warning);
            assert_eq!(
                result.rate_limited_databases.get("daily.cvd"),
                Some(&Some("2026-11-30 17:00:00".to_owned())),
            );
            assert!(serde_json::to_value(result).unwrap()["other_rate_limits"].is_null());
        }
    }
}

#[test]
fn successful_exit_without_a_download_is_up_to_date() {
    let result = interpret_result(
        "main.cvd database is up-to-date".to_owned(),
        String::new(),
        0,
    );
    assert_eq!(result.status, UpdateStatus::UpToDate);
    assert_eq!(result.databases_updated, 0);
}

#[test]
fn a_successful_custom_only_update_is_counted_as_a_download() {
    let result = interpret_result(
        "community.ndb updated (version: custom database, sigs: 4)\n".to_owned(),
        String::new(),
        0,
    );
    assert_eq!(result.status, UpdateStatus::Success);
    assert_eq!(result.databases_updated, 1);
    assert!(result.updated_databases.is_empty());
}

#[cfg(unix)]
fn executable(path: &std::path::Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).unwrap();
}

#[cfg(unix)]
#[test]
fn manual_and_force_updates_pass_a_private_config_with_both_loggers_disabled() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("freshclam.conf");
    let original = concat!(
        "# Keep comments and unrelated settings\n",
        "LogSyslog yes\n",
        " \tLogSyslog true\n",
        "\tUpdateLogFile /tmp/native.log\n",
        "log /tmp/alias.log\n",
        "DatabaseMirror example.test\n",
        "HTTPProxyUsername test-user\n",
        "HTTPProxyPassword test-pass\n",
    );
    fs::write(&config, original).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let freshclam = temp.path().join("freshclam");
    executable(
        &freshclam,
        r#"#!/bin/sh
set -eu
effective=${1#--config-file=}
[ "$(stat -c '%a' "$effective")" = 600 ]
! printf '%s\n' "$@" | grep -q '^--log='
printf '%s\n' "$effective"
cat "$effective"
case "$2" in --datadir=*) printf staged > "${2#--datadir=}/daily.cvd";; esac
"#,
    );

    for force in ["0", "1"] {
        let output = Command::new("sh")
            .args(["-c", force_update_script(), "clamui-freshclam", force])
            .args([freshclam.as_path(), config.as_path()])
            .args(["", "", temp.path().to_str().unwrap()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let (effective, body) = stdout.split_once('\n').unwrap();
        let body = body
            .strip_suffix("ClamUI: promoted database files: 1\n")
            .unwrap_or(body);
        assert_eq!(
            body,
            concat!(
                "# Keep comments and unrelated settings\n",
                "DatabaseMirror example.test\n",
                "HTTPProxyUsername test-user\n",
                "HTTPProxyPassword test-pass\n",
                "LogSyslog no\n",
            )
        );
        assert!(!std::path::Path::new(effective).exists());
        assert_eq!(fs::read_to_string(&config).unwrap(), original);
    }
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    let output = Command::new("sh")
        .args(["-c", force_update_script(), "clamui-freshclam", "0"])
        .args([freshclam.as_path(), config.as_path()])
        .args(["", "", ""])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn unreadable_config_with_a_colon_reports_only_the_generic_error() {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};

    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("private:config.conf");
    fs::write(&config, "DatabaseMirror example.test\n").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();

    let mut command = Command::new("sh");
    command
        .args([
            "-c",
            force_update_script(),
            "clamui-freshclam",
            "0",
            "/bin/false",
        ])
        .arg(&config)
        .args(["", "", ""]);
    // Run without root's permission bypass so opening the file fails.
    if unsafe { libc::geteuid() } == 0 {
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o711)).unwrap();
        command.gid(65534).uid(65534);
    }

    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        b"Cannot prepare the FreshClam configuration file.\n"
    );
}

#[cfg(unix)]
#[test]
fn forced_update_keeps_all_live_databases_when_freshclam_exits_zero_after_a_429() {
    let temp = tempfile::tempdir().unwrap();
    let database_dir = temp.path();
    let daily = database_dir.join("daily.cvd");
    let custom = database_dir.join("existing.cud");
    fs::write(&daily, b"original daily data").unwrap();
    fs::write(&custom, b"original custom data").unwrap();
    let config = temp.path().join("freshclam.conf");
    fs::write(&config, "# Test configuration\n").unwrap();
    let freshclam = temp.path().join("freshclam");
    executable(
        &freshclam,
        r#"#!/bin/sh
set -eu
printf 'new daily data' > "${2#--datadir=}/daily.cvd"
printf '%s\n' 'daily.cvd updated (version: 2)'
case "$RATE_LIMIT_FD" in
  1) printf '%s' "$RATE_LIMIT_DIAGNOSTIC" ;;
  2) printf '%s' "$RATE_LIMIT_DIAGNOSTIC" >&2 ;;
esac
"#,
    );

    for fd in ["1", "2"] {
        let output = Command::new("sh")
            .args(["-c", force_update_script(), "clamui-freshclam", "1"])
            .args([freshclam.as_path(), config.as_path()])
            .args(["", ""])
            .arg(database_dir)
            .env("RATE_LIMIT_FD", fd)
            .env(
                "RATE_LIMIT_DIAGNOSTIC",
                include_str!("fixtures/freshclam-1.5.4-custom-429.stderr"),
            )
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stdout.ends_with("ClamUI: promoted database files: 0\n"));
        let result = interpret_result(stdout, stderr, 0);
        assert_eq!(result.status, UpdateStatus::Warning);
        assert_eq!(fs::read(&daily).unwrap(), b"original daily data");
        assert_eq!(fs::read(&custom).unwrap(), b"original custom data");
        assert!(fs::read_dir(database_dir).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".clamui-force-update.")));
    }
}

#[cfg(unix)]
#[test]
fn force_transaction_rolls_back_live_database_when_promotion_fails() {
    let temp = tempfile::tempdir().unwrap();
    let database_dir = temp.path().join("database");
    fs::create_dir(&database_dir).unwrap();
    let live = database_dir.join("main.cvd");
    fs::write(&live, b"original-live-database").unwrap();

    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let freshclam = bin.join("freshclam");
    executable(&freshclam, "#!/bin/sh\nset -eu\ndatadir=\nfor arg in \"$@\"; do case \"$arg\" in --datadir=*) datadir=${arg#--datadir=};; esac; done\n[ -n \"$datadir\" ]\nprintf staged > \"$datadir/main.cvd\"\n");
    let mv = bin.join("mv");
    executable(&mv, "#!/bin/sh\nset -eu\nif [ ! -e \"$FAIL_MARKER\" ] && printf '%s\\n' \"$@\" | grep -q '.clamui-force-update'; then : > \"$FAIL_MARKER\"; exit 1; fi\nexec /bin/mv \"$@\"\n");

    let marker = temp.path().join("promotion-failed");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let config = temp.path().join("freshclam.conf");
    fs::write(&config, "# Test configuration\n").unwrap();
    let status = Command::new("sh")
        .arg("-c")
        .arg(force_update_script())
        .args(["clamui-force-update", "1"])
        .args([&freshclam, &config])
        .args(["", ""])
        .arg(&database_dir)
        .env("PATH", path)
        .env("FAIL_MARKER", &marker)
        .status()
        .unwrap();

    assert!(!status.success());
    assert!(marker.exists());
    assert_eq!(fs::read(&live).unwrap(), b"original-live-database");
}

#[test]
fn freshclam_errors_distinguish_cdn_blocks_from_locks_and_version_numbers() {
    let error = |stdout: &str, stderr: &str| {
        interpret_result(stdout.to_owned(), stderr.to_owned(), 1)
            .error_message
            .unwrap()
    };
    assert!(error("", "ERROR: Forbidden; Blocked by CDN").starts_with("Update blocked by CDN."));
    assert_eq!(
        error(
            "daily.cvd updated (version: 27429)",
            "ERROR: database verification failed"
        ),
        "ERROR: database verification failed"
    );
    assert!(error(
        "",
        "ERROR: /var/log/freshclam.log is locked by another process"
    )
    .starts_with("Database is locked."));
    assert!(error(
        "",
        "ERROR: downloadFile: Unexpected response (429) from https://example.com/custom.ndb"
    )
    .starts_with("Update rate limited by mirror."));
}
