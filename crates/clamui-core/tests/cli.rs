use rusqlite::{params, Connection};

use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_clamui-cli"))
}

fn scheduled() -> Command {
    Command::new(env!("CARGO_BIN_EXE_clamui-scheduled-scan"))
}

fn preferences_helper() -> Command {
    Command::new(env!("CARGO_BIN_EXE_clamui-apply-preferences"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn isolated_xdg(command: &mut Command) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "clamui-cli-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("current time")
            .as_nanos(),
    ));
    std::fs::create_dir_all(&root).expect("create isolated CLI root");
    command.env("XDG_CONFIG_HOME", root.join("config"));
    command.env("XDG_DATA_HOME", root.join("data"));
    command.env("LANGUAGE", "en");
    root
}

fn cli_with_xdg(root: &std::path::Path) -> Command {
    let mut command = cli();
    command.env("XDG_CONFIG_HOME", root.join("config"));
    command.env("XDG_DATA_HOME", root.join("data"));
    command.env("LANGUAGE", "en");
    command
}

#[test]
fn root_help_is_headless_and_lists_all_documented_commands() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let output = command
        .arg("--help")
        .output()
        .expect("run clamui-cli --help");
    assert!(output.status.success(), "{}", stderr(&output));
    let output = stdout(&output);
    for command in [
        "scan",
        "quarantine",
        "profile",
        "status",
        "history",
        "help",
        "install-privileged-helper",
    ] {
        assert!(
            output.contains(command),
            "root help omitted {command}: {output}"
        );
    }
    assert!(output.contains("clamui --open <path>..."));
    assert!(output.contains("clamui -- <path>..."));
    assert!(output.contains("current directory takes precedence"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn version_is_a_headless_success() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let output = command
        .arg("--version")
        .output()
        .expect("run clamui-cli --version");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains(env!("CARGO_PKG_VERSION")));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn unknown_headless_command_is_a_parse_error() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let output = command
        .arg("not-a-command")
        .output()
        .expect("run unknown clamui-cli command");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("Unknown command"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn each_cli_topic_has_a_subprocess_help_path() {
    for (args, required) in [
        (
            &["scan", "--help"][..],
            &["Usage: clamui scan", "--no-recursive"][..],
        ),
        (&["quarantine", "--help"][..], &["list|restore|delete"][..]),
        (&["profile", "--help"][..], &["list|show|export|import"][..]),
        (
            &["status", "--help"][..],
            &["Usage: clamui status", "--json"][..],
        ),
        (
            &["history", "--help"][..],
            &["Usage: clamui history", "--limit"][..],
        ),
        (
            &["install-privileged-helper", "--help"][..],
            &["Usage: clamui install-privileged-helper"][..],
        ),
    ] {
        let mut command = cli();
        let root = isolated_xdg(&mut command);
        let output = command.args(args).output().expect("run command help");
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        let rendered = stdout(&output);
        for expected in required {
            assert!(
                rendered.contains(expected),
                "{args:?} omitted documented help contract {expected}: {rendered}"
            );
        }
        assert!(stderr(&output).is_empty(), "{args:?}: {}", stderr(&output));
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn scan_rejects_only_missing_targets_before_clamav_invocation() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let nonexistent = root.join("missing-target");
    let output = command
        .arg("scan")
        .arg(&nonexistent)
        .output()
        .expect("run scan missing target");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("Path not found"));
    assert!(stderr(&output).contains("No valid paths to scan"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scan_consumes_profile_value_then_reaches_following_target() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let nonexistent = root.join("following-target");
    let target = nonexistent.display().to_string();
    let output = command
        .args(["scan", "--profile", "ignored-profile", target.as_str()])
        .output()
        .expect("run scan with profile and missing target");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains(&format!("Path not found: {}", target)),
        "following target was not parsed: {}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("Path not found: ignored-profile"),
        "profile value was parsed as a target: {}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn history_rejects_non_positive_limit() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let output = command
        .args(["history", "--limit", "0"])
        .output()
        .expect("run history invalid limit");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--limit must be a positive integer"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn history_short_options_and_oversized_limit_preserve_filtered_history() {
    let mut setup = cli();
    let root = isolated_xdg(&mut setup);
    let logs = root.join("data/clamui/logs");
    std::fs::create_dir_all(&logs).expect("create history directory");
    for (file_name, entry) in [
        (
            "scan-entry.json",
            serde_json::json!({
                "id": "scan-entry",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "type": "scan",
                "status": "clean",
                "summary": "Scan complete",
                "details": "",
                "duration": 0.0,
                "scheduled": false,
            }),
        ),
        (
            "update-entry.json",
            serde_json::json!({
                "id": "update-entry",
                "timestamp": "2026-01-02T00:00:00+00:00",
                "type": "update",
                "status": "success",
                "summary": "Update complete",
                "details": "",
                "duration": 0.0,
                "scheduled": false,
            }),
        ),
    ] {
        std::fs::write(
            logs.join(file_name),
            serde_json::to_vec(&entry).expect("serialize history entry"),
        )
        .expect("write history entry");
    }

    let output = cli_with_xdg(&root)
        .args(["history", "-n", " 1 ", "--json"])
        .output()
        .expect("run history short limit");
    assert!(output.status.success(), "{}", stderr(&output));
    let entries: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse limited history JSON");
    assert_eq!(entries.as_array().map(Vec::len), Some(1));
    assert_eq!(entries[0]["type"], "update");

    let output = cli_with_xdg(&root)
        .args(["history", "-tupdate", "--json"])
        .output()
        .expect("run history short type");
    assert!(output.status.success(), "{}", stderr(&output));
    let entries: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse filtered history JSON");
    assert_eq!(entries.as_array().map(Vec::len), Some(1));
    assert_eq!(entries[0]["type"], "update");

    let output = cli_with_xdg(&root)
        .args(["history", "-n", "0_2", "--json"])
        .output()
        .expect("run history separated limit");
    assert!(output.status.success(), "{}", stderr(&output));
    let entries: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse separated-limit history JSON");
    assert_eq!(entries.as_array().map(Vec::len), Some(2));

    let output = cli_with_xdg(&root)
        .args(["history", "--limit", "18446744073709551616", "--json"])
        .output()
        .expect("run oversized history limit");
    assert!(output.status.success(), "{}", stderr(&output));
    let entries: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse oversized-limit history JSON");
    assert_eq!(entries.as_array().map(Vec::len), Some(2));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn profile_actions_honor_terminators_and_literal_tilde_paths() {
    let mut setup = cli();
    let root = isolated_xdg(&mut setup);
    let working_dir = root.join("working");
    let home = root.join("home");
    std::fs::create_dir_all(working_dir.join("~/exports")).expect("create literal export path");
    std::fs::write(
        working_dir.join("--json"),
        serde_json::to_vec(&serde_json::json!({
            "profile": {
                "name": "--json",
                "targets": [],
                "exclusions": {"paths": [], "patterns": []},
                "description": "",
                "options": {},
            }
        }))
        .expect("serialize profile import"),
    )
    .expect("write literal import file");
    std::fs::write(working_dir.join("profile.json"), b"replaced").expect("seed export file");

    let output = cli_with_xdg(&root)
        .current_dir(&working_dir)
        .env("HOME", &home)
        .args(["profile", "import", "--", "--json"])
        .output()
        .expect("import literal profile file");
    assert!(output.status.success(), "{}", stderr(&output));

    let output = cli_with_xdg(&root)
        .current_dir(&working_dir)
        .env("HOME", &home)
        .args(["profile", "show", "--", "--json"])
        .output()
        .expect("show literal profile name");
    assert!(output.status.success(), "{}", stderr(&output));

    let output = cli_with_xdg(&root)
        .current_dir(&working_dir)
        .env("HOME", &home)
        .args(["profile", "export", "--", "--json", "profile.json"])
        .output()
        .expect("export ordinary relative file");
    assert!(output.status.success(), "{}", stderr(&output));

    let output = cli_with_xdg(&root)
        .current_dir(&working_dir)
        .env("HOME", &home)
        .args(["profile", "export", "--", "--json", "--json"])
        .output()
        .expect("export literal flag-like file");
    assert!(output.status.success(), "{}", stderr(&output));

    for file_name in ["profile.json", "--json"] {
        let path = working_dir.join(file_name);
        let exported: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read exported profile"))
                .expect("parse exported profile");
        assert_eq!(exported["profile"]["name"], "--json");
        assert_eq!(
            std::fs::metadata(path)
                .expect("inspect exported profile mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let output = cli_with_xdg(&root)
        .current_dir(&working_dir)
        .env("HOME", &home)
        .args([
            "profile",
            "export",
            "--",
            "--json",
            "~/exports/profile.json",
        ])
        .output()
        .expect("export literal tilde path");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(working_dir.join("~/exports/profile.json").is_file());
    assert!(!home.join("exports/profile.json").exists());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn quarantine_signed_or_oversized_ids_are_operational_failures_without_mutation() {
    let mut setup = cli();
    let root = isolated_xdg(&mut setup);
    let database = root.join("data/clamui/quarantine.db");
    std::fs::create_dir_all(database.parent().expect("quarantine data directory"))
        .expect("create quarantine data directory");
    let connection = Connection::open(&database).expect("open quarantine database");
    connection
        .execute_batch(
            "CREATE TABLE quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL UNIQUE,
                threat_name TEXT NOT NULL,
                detection_date TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                file_hash TEXT NOT NULL,
                original_permissions INTEGER NOT NULL DEFAULT 420,
                state TEXT NOT NULL DEFAULT 'active'
            );",
        )
        .expect("create quarantine table");
    connection
        .execute(
            "INSERT INTO quarantine (
                original_path, quarantine_path, threat_name, detection_date,
                file_size, file_hash, original_permissions, state
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                "/original/seeded-file",
                "/quarantine/seeded-file",
                "Test.Signature",
                "2000-01-01T00:00:00",
                1,
                "seeded",
                0o644,
                "active",
            ],
        )
        .expect("seed quarantine entry");
    drop(connection);

    for args in [
        &["quarantine", "restore", "-1"][..],
        &["quarantine", "restore", " -1 "][..],
        &["quarantine", "restore", "--", "-1"][..],
        &["quarantine", "delete", "18446744073709551616"][..],
        &["quarantine", "delete", "1_844_674_407_370_955_161_6"][..],
    ] {
        let output = cli_with_xdg(&root)
            .args(args)
            .output()
            .expect("run quarantine action");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr(&output)
        );
    }

    let output = cli_with_xdg(&root)
        .args(["quarantine", "restore", "not-a-number"])
        .output()
        .expect("run malformed quarantine ID");
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));

    let connection = Connection::open(&database).expect("reopen quarantine database");
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM quarantine", [], |row| row
                .get::<_, i64>(0))
            .expect("count seeded quarantine rows"),
        1
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scheduled_wrapper_preserves_its_standalone_help_contract() {
    let mut command = scheduled();
    let root = isolated_xdg(&mut command);
    let output = command
        .arg("--help")
        .output()
        .expect("run scheduled scan help");
    assert!(output.status.success(), "{}", stderr(&output));
    let rendered = format!("{}{}", stdout(&output), stderr(&output));
    for flag in [
        "--skip-on-battery",
        "--auto-quarantine",
        "--target",
        "--dry-run",
        "--verbose",
    ] {
        assert!(
            rendered.contains(flag),
            "scheduled help omitted {flag}: {rendered}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn persistent_cli_json_contracts_are_machine_readable() {
    for args in [
        &["profile", "list", "--json"][..],
        &["history", "--json"][..],
        &["status", "--json"][..],
    ] {
        let mut command = cli();
        let root = isolated_xdg(&mut command);
        let output = command.args(args).output().expect("run JSON command");
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("command emitted JSON");
        match args[0] {
            "profile" | "history" => assert!(json.is_array(), "{args:?}: {json}"),
            "status" => {
                for key in ["clamav", "quarantine", "logs", "settings"] {
                    assert!(json.get(key).is_some(), "status omitted {key}: {json}");
                }
                assert!(
                    json["clamav"]["daemon_status"].is_string(),
                    "status must project daemon status to the legacy string: {json}"
                );
                assert!(
                    json["quarantine"]["entries"].is_u64(),
                    "status must project entry_count to legacy entries: {json}"
                );
            }
            _ => unreachable!(),
        }
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn privileged_helper_rejects_missing_invalid_and_root_caller_ids() {
    for (case, uid) in [
        ("missing caller id", None),
        ("non-numeric caller id", Some("invalid")),
        ("root caller id", Some("0")),
    ] {
        let mut command = preferences_helper();
        command.arg("--protocol=4").env_remove("PKEXEC_UID");
        if let Some(uid) = uid {
            command.env("PKEXEC_UID", uid);
        }
        let output = command.output().expect("run clamui-apply-preferences");
        assert_eq!(output.status.code(), Some(3), "{case}");
        assert!(output.stdout.is_empty(), "{case}");
    }
}

#[test]
fn privileged_helper_wrapper_keeps_protocol_mismatch_exit_code() {
    let output = preferences_helper()
        .env("PKEXEC_UID", "1000")
        .output()
        .expect("run clamui-apply-preferences without protocol");
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn nested_command_help_exposes_its_action_operands() {
    for (args, required) in [
        (
            &["quarantine", "list", "--help"][..],
            "Usage: clamui quarantine list [--json]",
        ),
        (
            &["quarantine", "restore", "--help"][..],
            "Usage: clamui quarantine restore ID",
        ),
        (
            &["profile", "show", "--help"][..],
            "Usage: clamui profile show NAME [--json]",
        ),
        (
            &["profile", "export", "--help"][..],
            "Usage: clamui profile export NAME FILE",
        ),
    ] {
        let mut command = cli();
        let root = isolated_xdg(&mut command);
        let output = command.args(args).output().expect("run nested help");
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert!(
            stdout(&output).contains(required),
            "{args:?} omitted action operand contract {required}: {}",
            stdout(&output)
        );
        assert!(stderr(&output).is_empty(), "{args:?}: {}", stderr(&output));
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn scan_accepts_bare_dash_target_and_preserves_delimiter_paths() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let bin = root.join("bin");
    let target_root = root.join("targets");
    std::fs::create_dir_all(&bin).expect("create fake scanner directory");
    std::fs::create_dir_all(&target_root).expect("create target directory");
    let target = target_root.join("--help");
    let bare_dash_target = target_root.join("-");
    std::fs::write(&target, b"clean").expect("create literal help target");
    std::fs::write(&bare_dash_target, b"clean").expect("create bare dash target");

    let scanner = bin.join("clamscan");
    std::fs::write(
        &scanner,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'ClamAV 1.0\n'
  exit 0
fi
for argument do target="$argument"; done
printf '%s: OK\n' "$target"
printf 'Scanned files: 1\nScanned directories: 0\nInfected files: 0\nTotal errors: 0\n'
"#,
    )
    .expect("write fake scanner");
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755))
        .expect("make fake scanner executable");

    let output = command
        .current_dir(&target_root)
        .env("PATH", &bin)
        .args(["scan", "--json", "--", "--help"])
        .output()
        .expect("scan literal --help target");

    assert!(output.status.success(), "{}", stderr(&output));
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("literal target scan JSON");
    assert_eq!(result["status"], "clean");
    assert_eq!(result["scanned_files"], 1);
    assert_eq!(
        result["targets"],
        serde_json::json!([target.canonicalize().expect("canonical target")])
    );

    let mut bare_dash_command = cli();
    let output = bare_dash_command
        .current_dir(&target_root)
        .env("PATH", &bin)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("LANGUAGE", "en")
        .args(["scan", "--json", "-"])
        .output()
        .expect("scan bare dash target");
    assert!(output.status.success(), "{}", stderr(&output));
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("bare dash target scan JSON");
    assert_eq!(result["status"], "clean");
    assert_eq!(result["scanned_files"], 1);
    assert_eq!(
        result["targets"],
        serde_json::json!([bare_dash_target
            .canonicalize()
            .expect("canonical bare dash target")])
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scan_boolean_bundles_preserve_json_and_quarantine_behavior() {
    let mut setup = cli();
    let root = isolated_xdg(&mut setup);
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("create fake scanner directory");
    let scanner = bin.join("clamscan");
    std::fs::write(
        &scanner,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'ClamAV 1.0\n'
  exit 0
fi
for argument do target="$argument"; done
printf '%s: Eicar-Test-Signature FOUND\n' "$target"
printf 'Scanned files: 1\nScanned directories: 0\nInfected files: 1\nTotal errors: 0\n'
exit 1
"#,
    )
    .expect("write infected fixture scanner");
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755))
        .expect("make infected fixture scanner executable");

    for bundle in ["-vq", "-qv", "-vvq"] {
        let target = root.join(format!("infected-{bundle}"));
        std::fs::write(&target, b"infected").expect("create infected target");
        let mut command = cli_with_xdg(&root);
        let output = command
            .env("PATH", &bin)
            .args(["scan", bundle, "--json"])
            .arg(&target)
            .output()
            .expect("run bundled scan");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{bundle}: {}",
            stderr(&output)
        );
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("parse bundled scan JSON");
        assert_eq!(result["status"], "infected");
        assert_eq!(result["quarantined"], 1);
        assert!(!target.exists(), "{bundle} did not quarantine its target");
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scan_reports_infected_without_itemized_threats() {
    let mut setup = cli();
    let root = isolated_xdg(&mut setup);
    let bin = root.join("bin");
    let target = root.join("infected-target");
    let error_target = root.join("error-target");
    std::fs::create_dir_all(&bin).expect("create fake scanner directory");
    std::fs::write(&target, b"scan target").expect("create infected target");
    std::fs::write(&error_target, b"scan target").expect("create error target");

    let scanner = bin.join("clamscan");
    std::fs::write(
        &scanner,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'ClamAV 1.0\n'
  exit 0
fi
for argument do target="$argument"; done
case "$target" in
  */error-target)
    printf 'ERROR: scanner failure\n' >&2
    exit 2
    ;;
esac
printf 'Scanned files: 1\nScanned directories: 0\nInfected files: 0\nTotal errors: 0\n'
exit 1
"#,
    )
    .expect("write fixture scanner");
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755))
        .expect("make fixture scanner executable");

    let output = cli_with_xdg(&root)
        .env("PATH", &bin)
        .args(["scan", "--json", "--quarantine"])
        .arg(&target)
        .output()
        .expect("scan without itemized threats");
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse infected scan JSON");
    assert_eq!(result["status"], "infected");
    assert_eq!(result["infected_count"], 0);
    assert_eq!(result["threats"], serde_json::json!([]));
    assert!(result.get("quarantined").is_none());
    assert!(
        target.exists(),
        "no unidentified target should be quarantined"
    );

    let output = cli_with_xdg(&root)
        .env("PATH", &bin)
        .arg("scan")
        .arg(&target)
        .output()
        .expect("scan without itemized threats in text mode");
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));

    let output = cli_with_xdg(&root)
        .env("PATH", &bin)
        .args(["scan", "--json"])
        .arg(&error_target)
        .arg(&target)
        .output()
        .expect("scan mixed error and infected targets");
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse mixed scan JSON");
    assert_eq!(result["status"], "infected");
    assert_eq!(result["infected_count"], 0);
    assert_eq!(result["threats"], serde_json::json!([]));
    assert!(!result["errors"].as_array().expect("scan errors").is_empty());

    let output = cli_with_xdg(&root)
        .env("PATH", &bin)
        .args(["scan", "--json"])
        .arg(&error_target)
        .output()
        .expect("scan error target");
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse error scan JSON");
    assert_eq!(result["status"], "error");

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn sigint_cancels_a_live_headless_scan_with_cancelled_json() {
    assert_live_scan_cancelled("INT", 130, true, false);
}

#[test]
fn sigterm_cancels_a_live_headless_scan_with_cancelled_json() {
    assert_live_scan_cancelled("TERM", 143, true, false);
}

#[test]
fn sighup_cancels_a_live_headless_scan_with_cancelled_json() {
    assert_live_scan_cancelled("HUP", 129, true, false);
}

#[test]
fn cancelled_scan_text_reports_cancellation_and_retains_threats() {
    for infected in [false, true] {
        assert_live_scan_cancelled("INT", 130, false, infected);
    }
}

fn assert_live_scan_cancelled(signal: &str, expected_exit_code: i32, json: bool, infected: bool) {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let bin = root.join("bin");
    let target = root.join("large-target");
    std::fs::create_dir_all(&bin).expect("create fake scanner directory");
    std::fs::write(&target, b"clean").expect("create scan target");

    let scanner = bin.join("clamscan");
    std::fs::write(
        &scanner,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'ClamAV 1.0\n'
  exit 0
fi
if [ "$CLAMUI_TEST_INFECTED" = "1" ]; then
  for argument do target="$argument"; done
  printf '%s: Eicar-Test-Signature FOUND\n' "$target"
fi
printf '%s\n' "$$" > "$CLAMUI_TEST_SCANNER_PID"
exec /bin/sleep 15
"#,
    )
    .expect("write blocking fake scanner");
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755))
        .expect("make blocking fake scanner executable");

    let scanner_pid_file = root.join("scanner.pid");
    command.arg("scan");
    if json {
        command.arg("--json");
    }
    let mut child = command
        .env("CLAMUI_TEST_SCANNER_PID", &scanner_pid_file)
        .env("PATH", &bin)
        .env("CLAMUI_TEST_INFECTED", if infected { "1" } else { "0" })
        .arg(&target)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start cancellable CLI scan");
    let scanner_pid = (0..500).find_map(|_| {
        let pid = std::fs::read_to_string(&scanner_pid_file)
            .ok()
            .and_then(|contents| contents.trim().parse::<i32>().ok());
        if pid.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
        pid
    });
    let Some(scanner_pid) = scanner_pid else {
        let _ = child.kill();
        let output = child.wait_with_output().expect("reap CLI scan");
        panic!("fake scanner did not start: {}", stderr(&output));
    };
    let signal_status = Command::new("/bin/kill")
        .args([&format!("-{signal}"), &child.id().to_string()])
        .status()
        .expect("send signal to CLI scan");
    let output = child.wait_with_output().expect("reap CLI scan");

    // If cancellation regresses, clean up the orphan before asserting.
    let scanner_alive = unsafe { libc::kill(scanner_pid, 0) } == 0;
    if scanner_alive {
        unsafe { libc::kill(scanner_pid, libc::SIGKILL) };
    }
    assert!(signal_status.success(), "send SIG{signal}");
    assert!(!scanner_alive, "scanner survived SIG{signal}");
    assert_eq!(
        output.status.code(),
        Some(expected_exit_code),
        "{}",
        stderr(&output)
    );
    if json {
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("cancelled scan JSON");
        assert_eq!(result["status"], "cancelled");
        assert_eq!(
            result["targets"],
            serde_json::json!([target.canonicalize().expect("canonical target")])
        );
    } else {
        let text = stdout(&output);
        assert!(text.contains("Scan cancelled by user"), "{text}");
        assert!(!text.contains("No threats found."), "{text}");
        assert_eq!(text.contains("Eicar-Test-Signature"), infected, "{text}");
    }
    let _ = std::fs::remove_dir_all(root);
}

fn scheduled_scan_fixture(scan_script: &str) -> (Command, PathBuf) {
    let mut command = scheduled();
    let root = isolated_xdg(&mut command);
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let scanner = bin.join("clamscan");
    std::fs::write(
        &scanner,
        format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'ClamAV fixture'; exit 0; fi\n{scan_script}\n"),
    )
    .unwrap();
    std::fs::set_permissions(scanner, std::fs::Permissions::from_mode(0o700)).unwrap();
    let settings = root.join("config/clamui");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(settings.join("settings.json"), r#"{"scan_backend":"clamscan","schedule_skip_on_battery":false,"notifications_enabled":false}"#).unwrap();
    let target = root.join("scan.txt");
    std::fs::write(&target, b"fixture").unwrap();

    command.env("PATH", &bin).arg("--target").arg(&target);
    (command, root)
}

const CLEAN_SCHEDULED_SCAN: &str = "printf 'Scanned files: 1\nInfected files: 0\n'";

#[test]
fn regression_scheduled_scan_writes_one_history_entry_per_run() {
    let (mut command, root) = scheduled_scan_fixture(CLEAN_SCHEDULED_SCAN);
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        stdout(&output),
        stderr(&output)
    );
    let history = cli_with_xdg(&root)
        .args(["history", "--json"])
        .output()
        .unwrap();
    assert!(history.status.success(), "{}", stderr(&history));
    let entries: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    let _ = std::fs::remove_dir_all(&root);
    let entries = entries.as_array().unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["scheduled"], true);
    assert_eq!(entries[0]["scanned_files"], 1);
}

fn block_scheduled_scan_history(root: &std::path::Path) {
    let history_dir = root.join("data/clamui/logs");
    std::fs::create_dir_all(history_dir.parent().unwrap()).unwrap();
    // A regular file blocks directory creation even when tests run as root.
    std::fs::write(history_dir, b"blocked").unwrap();
}

fn scheduled_scan_with_blocked_history(scan_script: &str) -> Output {
    let (mut command, root) = scheduled_scan_fixture(scan_script);
    block_scheduled_scan_history(&root);
    let output = command.output().expect("run scheduled scan");
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        stderr(&output).contains("Failed to save scheduled scan history:"),
        "{}",
        stderr(&output)
    );
    output
}

#[test]
fn scheduled_scan_exits_2_when_history_write_fails() {
    let output = scheduled_scan_with_blocked_history(CLEAN_SCHEDULED_SCAN);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

const CANCEL_SCHEDULED_SCAN: &str = r#"/bin/kill -INT "$PPID" || exit 99
exec /bin/sleep 5"#;

#[test]
fn cancelled_scheduled_scan_exits_130_when_history_write_fails() {
    let output = scheduled_scan_with_blocked_history(CANCEL_SCHEDULED_SCAN);
    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
}

fn scheduled_scan_notification_fixture(scan_script: &str) -> (Command, PathBuf, PathBuf) {
    let (mut command, root) = scheduled_scan_fixture(scan_script);
    block_scheduled_scan_history(&root);
    std::fs::write(
        root.join("config/clamui/settings.json"),
        r#"{"scan_backend":"clamscan","schedule_skip_on_battery":false,"notifications_enabled":true}"#,
    )
    .unwrap();
    let notify = root.join("bin/notify-send");
    let captured = root.join("notification");
    std::fs::write(
        &notify,
        r#"#!/bin/sh
printf '%s\0' "$@" > "$CLAMUI_TEST_NOTIFICATION"
"#,
    )
    .unwrap();
    std::fs::set_permissions(notify, std::fs::Permissions::from_mode(0o700)).unwrap();

    command.env("CLAMUI_TEST_NOTIFICATION", &captured);
    (command, root, captured)
}

fn assert_scheduled_scan_reports_history_error(scan_script: &str, threat_found: bool) {
    let (mut command, root, captured) = scheduled_scan_notification_fixture(scan_script);
    let output = command.output().expect("run scheduled scan");
    let notification = std::fs::read_to_string(captured).expect("capture notify-send arguments");
    std::fs::remove_dir_all(root).unwrap();

    let args: Vec<_> = notification.split_terminator('\0').collect();
    let (title, body) = (args[3], args[4]);
    // The completion summary stays on stderr with the other scheduled scan log lines.
    let completion = stderr(&output);
    let diagnostics = stdout(&output);
    let storage_error = "Failed to save scheduled scan history";
    let expected_code = if threat_found { 1 } else { 2 };
    assert_eq!(output.status.code(), Some(expected_code), "{completion}");
    assert!(
        completion.contains(storage_error) && body.contains(storage_error),
        "stdout={completion:?}, stderr={diagnostics:?}, notification={args:?}"
    );
    assert!(!completion.contains("no threats"), "{completion}");
    assert!(!diagnostics.contains("no threats"), "{diagnostics}");
    if threat_found {
        assert_eq!(title, "Scheduled Scan: Threats Detected!");
        assert_eq!(args[0], "--urgency=critical");
        assert!(
            completion.contains("Scheduled scan found 1 threat"),
            "{completion}"
        );
        assert!(body.contains("Scheduled scan found 1 threat"), "{body}");
    } else {
        assert_eq!(title, "Scheduled Scan Failed");
    }
}

#[test]
fn scheduled_scan_reports_history_error_in_completion_and_notification() {
    assert_scheduled_scan_reports_history_error(CLEAN_SCHEDULED_SCAN, false);
}

const INFECTED_SCHEDULED_SCAN: &str = r#"for argument do target="$argument"; done
printf '%s: Eicar-Test-Signature FOUND\n' "$target"
printf 'Scanned files: 1\nInfected files: 1\n'
exit 1"#;

#[test]
fn scheduled_scan_keeps_threat_warning_when_history_write_fails() {
    assert_scheduled_scan_reports_history_error(INFECTED_SCHEDULED_SCAN, true);
}

#[test]
fn scheduled_scan_keeps_threat_warning_when_stderr_write_fails() {
    let (mut command, root, captured) =
        scheduled_scan_notification_fixture(INFECTED_SCHEDULED_SCAN);
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = command.stderr(full).output().expect("run scheduled scan");
    let notification = std::fs::read_to_string(captured);
    std::fs::remove_dir_all(root).unwrap();

    assert_eq!(
        output.status.code(),
        Some(1),
        "{:?}, {notification:?}",
        output.status
    );
    let notification = notification.expect("capture notify-send arguments");
    let args: Vec<_> = notification.split_terminator('\0').collect();
    assert_eq!(args[0], "--urgency=critical");
    assert_eq!(args[3], "Scheduled Scan: Threats Detected!");
    assert!(
        args[4].contains("Scheduled scan found 1 threat"),
        "{args:?}"
    );
    assert!(
        args[4].contains("Failed to save scheduled scan history"),
        "{args:?}"
    );
}

#[test]
fn global_options_work_before_commands_and_around_quarantine_ids() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let status = command
        .args(["--json", "status", "--verbose"])
        .output()
        .unwrap();
    assert!(status.status.success(), "{}", stderr(&status));
    let value: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(value["clamav"].is_object());
    let history = cli_with_xdg(&root)
        .args(["--verbose", "history", "--json"])
        .output()
        .unwrap();
    assert!(history.status.success(), "{}", stderr(&history));
    assert!(serde_json::from_slice::<serde_json::Value>(&history.stdout).is_ok());

    for args in [
        ["quarantine", "restore", "9999", "--json", "-v"],
        ["quarantine", "delete", "--json", "--verbose", "9999"],
        ["--json", "quarantine", "--verbose", "delete", "9999"],
    ] {
        let output = cli_with_xdg(&root).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert!(stderr(&output).contains("9999"));
    }

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cancelled_scheduled_scan_keeps_exit_130_when_stderr_write_fails() {
    let (mut command, root) = scheduled_scan_fixture(CANCEL_SCHEDULED_SCAN);
    block_scheduled_scan_history(&root);
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = command.stderr(full).output().expect("run scheduled scan");
    std::fs::remove_dir_all(root).unwrap();
    assert_eq!(output.status.code(), Some(130), "{:?}", output.status);
}

#[test]
fn scan_reports_unavailable_targets_in_json_and_exit_status() {
    let (_, root) = scheduled_scan_fixture(CLEAN_SCHEDULED_SCAN);
    let valid = root.join("scan.txt");
    let missing = root.join("not-visible");
    for (targets, scanned) in [(vec![&valid, &missing], 1), (vec![&missing], 0)] {
        let output = cli_with_xdg(&root)
            .env("PATH", root.join("bin"))
            .args(["scan", "--json"])
            .args(&targets)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["status"], "error");
        assert_eq!(result["scanned_files"], scanned);
        assert_eq!(result["targets"], serde_json::json!(targets));
        assert!(result["errors"][0]
            .as_str()
            .unwrap()
            .contains(missing.to_str().unwrap()));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn scan_text_reports_unavailable_target_with_clean_results() {
    let (_, root) = scheduled_scan_fixture(CLEAN_SCHEDULED_SCAN);
    let valid = root.join("scan.txt");
    let missing = root.join("not-visible");
    let output = cli_with_xdg(&root)
        .env("PATH", root.join("bin"))
        .arg("scan")
        .args([&valid, &missing])
        .output()
        .unwrap();
    let text = stdout(&output);
    std::fs::remove_dir_all(root).unwrap();

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let (_, errors) = text.split_once("Scan completed with errors:").unwrap();
    assert!(errors.contains(missing.to_str().unwrap()), "{text}");
}

#[test]
fn cli_preserves_non_utf8_scan_paths_and_rejects_non_utf8_text() {
    use std::os::unix::ffi::OsStrExt;

    let invalid = std::ffi::OsStr::from_bytes(b"raw-\xff");
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let target = root.join(invalid);
    std::fs::write(&target, b"clean").unwrap();
    let scanner = root.join("clamscan");
    std::fs::write(
        &scanner,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'ClamAV 1.0\n'
  exit 0
fi
for argument do target="$argument"; done
[ "$target" = "$EXPECTED_TARGET" ] || exit 2
printf '%s: OK\n' "$target"
printf 'Scanned files: 1\nInfected files: 0\nTotal errors: 0\n'
"#,
    )
    .unwrap();
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755)).unwrap();
    for args in [["scan", "--json"], ["--json", "scan"]] {
        let output = cli_with_xdg(&root)
            .env("PATH", &root)
            .env("EXPECTED_TARGET", target.canonicalize().unwrap())
            .args(args)
            .arg(&target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            result["targets"][0],
            clamui_core::common::path_to_wire(&target.canonicalize().unwrap())
        );
    }

    for (mut command, args) in [
        (cli_with_xdg(&root), &["scan", "--profile"][..]),
        (cli_with_xdg(&root), &["history"][..]),
        (scheduled(), &[][..]),
        (preferences_helper(), &[][..]),
    ] {
        let output = command.args(args).arg(invalid).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("valid Unicode"),
            "{}",
            stderr(&output)
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn history_and_quarantine_text_use_local_time() {
    let root = isolated_xdg(&mut cli());
    let logs = root.join("data/clamui/logs");
    std::fs::create_dir_all(&logs).unwrap();
    let timestamp = "2026-01-01T21:34:00Z";
    let entry = serde_json::json!({
        "id": "scan-entry", "timestamp": timestamp, "type": "scan",
        "status": "clean", "summary": "Scan complete", "details": "",
        "duration": 0.0, "scheduled": false,
    });
    std::fs::write(logs.join("scan-entry.json"), entry.to_string()).unwrap();
    let database = root.join("data/clamui/quarantine.db");
    std::fs::create_dir_all(database.parent().expect("quarantine data directory"))
        .expect("create quarantine data directory");
    let connection = Connection::open(&database).expect("open quarantine database");
    connection
        .execute_batch(
            "CREATE TABLE quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL UNIQUE,
                threat_name TEXT NOT NULL,
                detection_date TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                file_hash TEXT NOT NULL,
                original_permissions INTEGER NOT NULL DEFAULT 420,
                state TEXT NOT NULL DEFAULT 'active'
            );",
        )
        .expect("create quarantine table");
    connection
        .execute(
            "INSERT INTO quarantine (
                original_path, quarantine_path, threat_name, detection_date,
                file_size, file_hash, original_permissions, state
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                "/original/seeded-file",
                "/quarantine/seeded-file",
                "Test.Signature",
                timestamp,
                1,
                "seeded",
                0o644,
                "active",
            ],
        )
        .expect("seed quarantine entry");
    drop(connection);

    for (args, field) in [
        (&["history"][..], "timestamp"),
        (&["quarantine", "list"][..], "detection_date"),
    ] {
        let run = |json: bool| {
            let mut command = cli_with_xdg(&root);
            command.env("TZ", "Asia/Tokyo").args(args);
            if json {
                command.arg("--json");
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{args:?}: {}", stderr(&output));
            stdout(&output)
        };
        let details: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
        assert_eq!(details[0][field], timestamp);
        let text = run(false);
        assert!(text.contains("2026-01-02 06:34"), "{args:?}: {text}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

fn fake_xdg_user_dir(root: &std::path::Path, script: &str) -> std::ffi::OsString {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("create fake bin directory");
    let tool = bin.join("xdg-user-dir");
    std::fs::write(&tool, format!("#!/bin/sh\n{script}\n")).expect("write fake xdg-user-dir");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))
        .expect("make fake xdg-user-dir executable");
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    path
}

fn quick_scan_targets(
    root: &std::path::Path,
    home: &std::path::Path,
    path: &std::ffi::OsStr,
) -> serde_json::Value {
    let output = cli_with_xdg(root)
        .env("HOME", home)
        .env("PATH", path)
        .args(["profile", "show", "Quick Scan", "--json"])
        .output()
        .expect("show Quick Scan profile");
    assert!(output.status.success(), "{}", stderr(&output));
    serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("profile JSON")["targets"]
        .clone()
}

#[test]
fn quick_scan_ignores_the_home_directory_from_unconfigured_xdg_downloads() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let home = root.join("home");
    std::fs::create_dir_all(home.join("Downloads")).expect("create downloads");
    // xdg-user-dir prints $HOME when user-dirs.dirs has no download entry.
    let path = fake_xdg_user_dir(&root, "echo \"$HOME/\"");

    assert_eq!(
        quick_scan_targets(&root, &home, &path),
        serde_json::json!(["~/Downloads"])
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn quick_scan_keeps_a_configured_xdg_downloads_directory() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("create home");
    let path = fake_xdg_user_dir(&root, "echo \"$HOME/Herunterladen\"");

    let expected = format!("{}/Herunterladen", home.display());
    assert_eq!(
        quick_scan_targets(&root, &home, &path),
        serde_json::json!([expected])
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn quick_scan_migration_keeps_downloads_when_xdg_reports_the_home_directory() {
    let mut command = cli();
    let root = isolated_xdg(&mut command);
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("create home");
    let configured = fake_xdg_user_dir(&root, "echo \"$HOME/Downloads\"");
    quick_scan_targets(&root, &home, &configured);

    // Recreate a profile store from before the XDG migration.
    let settings_path = root.join("config/clamui/settings.json");
    let mut settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings_path).expect("read settings"))
            .expect("settings JSON");
    settings["_migrations"]["xdg_migration_version"] = serde_json::json!(0);
    std::fs::write(
        &settings_path,
        serde_json::to_vec(&settings).expect("serialize"),
    )
    .expect("write settings");
    let profiles_path = root.join("config/clamui/profiles.json");
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&profiles_path).expect("read profiles"))
            .expect("profiles JSON");
    for profile in stored["profiles"].as_array_mut().expect("profile list") {
        if profile["name"] == "Quick Scan" {
            profile["targets"] = serde_json::json!(["~/Downloads"]);
        }
    }
    std::fs::write(
        &profiles_path,
        serde_json::to_vec(&stored).expect("serialize"),
    )
    .expect("write profiles");

    let unconfigured = fake_xdg_user_dir(&root, "echo \"$HOME\"");
    assert_eq!(
        quick_scan_targets(&root, &home, &unconfigured),
        serde_json::json!(["~/Downloads"])
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn killed_scanner_reports_signal_in_text_and_history() {
    for (termination, expected) in [
        ("kill -KILL $$", "SIGKILL (9)"),
        ("exit 137", "possibly out of memory"),
        ("kill -TERM $$", "SIGTERM (15)"),
    ] {
        let (output, history) = terminated_scan("OK", termination);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{termination}: {}",
            stderr(&output)
        );
        assert!(
            stdout(&output).contains(expected),
            "{termination}: {}",
            stdout(&output)
        );
        assert!(history.status.success(), "{}", stderr(&history));
        let history: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
        let details = history[0]["details"].as_str().unwrap();
        assert!(details.contains(expected), "{termination}: {details}");
    }
}

#[test]
fn killed_scanner_keeps_partial_threats_and_reports_signal() {
    let (output, history) = terminated_scan("Eicar-Test-Signature FOUND", "kill -KILL $$");
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Eicar-Test-Signature"), "{text}");
    assert!(text.contains("SIGKILL (9)"), "{text}");

    assert!(history.status.success(), "{}", stderr(&history));
    let history: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    let details = history[0]["details"].as_str().unwrap();
    assert!(details.contains("Eicar-Test-Signature"), "{details}");
    assert!(details.contains("SIGKILL (9)"), "{details}");
}

fn terminated_scan(finding: &str, termination: &str) -> (Output, Output) {
    let root = isolated_xdg(&mut cli());
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let target = root.join("target");
    std::fs::write(&target, b"clean").unwrap();
    let scanner = bin.join("clamscan");
    std::fs::write(
        &scanner,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'ClamAV fixture'; exit 0; fi\nfor argument do target=\"$argument\"; done\nprintf '%s: %s\\n' \"$target\" '{finding}'; {termination}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = cli_with_xdg(&root)
        .env("PATH", &bin)
        .arg("scan")
        .arg(&target)
        .output()
        .unwrap();
    let history = cli_with_xdg(&root)
        .args(["history", "--json"])
        .output()
        .unwrap();
    std::fs::remove_dir_all(root).unwrap();

    (output, history)
}
