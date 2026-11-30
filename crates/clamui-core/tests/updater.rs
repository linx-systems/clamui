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
fn successful_exit_without_a_download_is_up_to_date() {
    let result = interpret_result(
        "main.cvd database is up-to-date".to_owned(),
        String::new(),
        0,
    );
    assert_eq!(result.status, UpdateStatus::UpToDate);
    assert_eq!(result.databases_updated, 0);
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
    let status = Command::new("sh")
        .arg("-c")
        .arg(force_update_script())
        .arg("clamui-force-update")
        .arg(&database_dir)
        .arg(&freshclam)
        .arg("")
        .env("PATH", path)
        .env("FAIL_MARKER", &marker)
        .status()
        .unwrap();

    assert!(!status.success());
    assert!(marker.exists());
    assert_eq!(fs::read(&live).unwrap(), b"original-live-database");
}
