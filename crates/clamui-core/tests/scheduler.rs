use clamui_core::scheduler::{
    cron_command, cron_expression, is_clamui_cron_command, normalize_schedule, on_calendar,
    remove_our_cron_lines, service_file, timer_file, validate_target_paths, ScheduleConfig,
    ScheduleFrequency, CRON_MARKER,
};
use std::fs;
use std::process::Command;

use tempfile::tempdir;

fn schedule() -> ScheduleConfig {
    ScheduleConfig {
        enabled: true,
        frequency: ScheduleFrequency::Weekly,
        time: "14:30".to_owned(),
        targets: vec!["/home/alice/Documents".to_owned()],
        skip_on_battery: true,
        auto_quarantine: true,
        day_of_week: 2,
        day_of_month: 15,
    }
}

#[test]
fn calendar_and_cron_use_python_weekday_mapping_and_safe_month_days() {
    assert_eq!(
        on_calendar(ScheduleFrequency::Hourly, "bad", 0, 1),
        "*-*-* *:00:00"
    );
    assert_eq!(
        on_calendar(ScheduleFrequency::Daily, "bad", 0, 1),
        "*-*-* 02:00:00"
    );
    assert_eq!(
        on_calendar(ScheduleFrequency::Weekly, "14:30", 0, 1),
        "Mon *-*-* 14:30:00"
    );
    assert_eq!(
        on_calendar(ScheduleFrequency::Weekly, "14:30", 6, 1),
        "Sun *-*-* 14:30:00"
    );
    assert_eq!(
        on_calendar(ScheduleFrequency::Monthly, "14:30", 0, 99),
        "*-*-28 14:30:00"
    );
    assert_eq!(
        cron_expression(ScheduleFrequency::Weekly, "14:30", 0, 1),
        "30 14 * * 1"
    );
    assert_eq!(
        cron_expression(ScheduleFrequency::Weekly, "14:30", 6, 1),
        "30 14 * * 0"
    );
    assert_eq!(
        cron_expression(ScheduleFrequency::Monthly, "14:30", 0, 0),
        "30 14 1 * *"
    );
}

#[test]
fn service_escapes_systemd_specifiers_and_only_argument_dollars() {
    let mut schedule = schedule();
    schedule.targets = vec!["/scan/$HOME/%h/quote'file".to_owned()];
    let unit = service_file(
        &["/opt/$launcher/clamui-scheduled-scan".to_owned()],
        &schedule,
    );
    assert!(unit.contains("/opt/$launcher/clamui-scheduled-scan"));
    assert!(unit.contains("/scan/$$HOME/%%h/"));
    assert!(unit.contains("--skip-on-battery --auto-quarantine"));
    assert!(unit.contains("Nice=19\nIOSchedulingClass=idle"));
    assert!(timer_file("Mon *-*-* 02:00:00").contains("Persistent=true\nRandomizedDelaySec=300"));
}

fn cron_command_for_shell(command: &str) -> String {
    let mut result = String::new();
    let mut characters = command.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => match characters.next() {
                Some('%') => result.push('%'),
                Some(next) => {
                    result.push('\\');
                    result.push(next);
                }
                None => result.push('\\'),
            },
            '%' => panic!("generated cron command contains an unescaped percent"),
            _ => result.push(character),
        }
    }
    result
}

#[test]
fn cron_preserves_an_adversarial_target_as_one_shell_argument() {
    let directory = tempdir().unwrap();
    let recorder = directory.path().join("record-argv");
    let recorded = directory.path().join("argv.txt");
    let sentinel = directory.path().join("must-not-exist");
    fs::write(
        &recorder,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CLAMUI_ARGV_FILE\"\n",
    )
    .unwrap();

    let target = format!("/scan/a'b%c $HOME;$(touch {})", sentinel.display());
    let mut schedule = schedule();
    schedule.targets = vec![target.clone()];
    let command = cron_command(
        &["sh".to_owned(), recorder.display().to_string()],
        &schedule,
    );
    let status = Command::new("sh")
        .arg("-c")
        .arg(cron_command_for_shell(&command))
        .env("CLAMUI_ARGV_FILE", &recorded)
        .status()
        .unwrap();

    assert!(status.success());
    assert!(!sentinel.exists());
    let argv = fs::read_to_string(&recorded)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(
        argv,
        vec![
            "--skip-on-battery".to_owned(),
            "--auto-quarantine".to_owned(),
            "--target".to_owned(),
            target,
        ]
    );
}

#[test]
fn validation_rejects_only_cron_and_path_injection_controls() {
    assert!(validate_target_paths(&["/safe/$(not-executed)%file".to_owned()]).is_ok());
    assert!(validate_target_paths(&["/safe\ninjected".to_owned()]).is_err());
    assert!(validate_target_paths(&["/safe\rinjected".to_owned()]).is_err());
    assert!(validate_target_paths(&["/safe\0truncated".to_owned()]).is_err());
}

#[test]
fn cron_cleanup_removes_only_a_marker_with_a_recognized_clamui_command() {
    let cron = format!(
        "0 1 * * * /usr/bin/backup\n{CRON_MARKER}\n{CRON_MARKER}\n0 2 * * * /usr/bin/clamui-scheduled-scan --target /home\n{CRON_MARKER}\n0 3 * * * /usr/bin/user-task\n# {CRON_MARKER}\n"
    );
    assert!(is_clamui_cron_command(
        "0 2 * * * /usr/bin/clamui-scheduled-scan --target /home"
    ));
    assert!(is_clamui_cron_command(
        "0 2 * * * flatpak run --command=clamui-scheduled-scan io.github.linx_systems.ClamUI"
    ));
    assert!(is_clamui_cron_command(
        "0 2 * * * python3 -m src.cli.scheduled_scan"
    ));
    assert!(is_clamui_cron_command(
        "0 2 * * * /home/alice/ClamUI.AppImage --scheduled-scan --target /home"
    ));
    assert!(is_clamui_cron_command(
        "0 2 * * * /snap/bin/clamui.scheduled-scan --target /home"
    ));
    assert!(is_clamui_cron_command(
        "0 2 * * * /var/lib/snapd/snap/bin/clamui.scheduled-scan"
    ));
    assert!(!is_clamui_cron_command(
        "0 2 * * * /snap/bin/clamui_beta.scheduled-scan"
    ));
    assert!(!is_clamui_cron_command(
        "0 2 * * * /usr/bin/user-task clamui-scheduled-scan"
    ));
    assert!(!is_clamui_cron_command(
        "0 2 * * * /snap/bin/other.scheduled-scan"
    ));
    assert!(!is_clamui_cron_command(
        "0 2 * * * /home/alice/bin/clamui.scheduled-scan"
    ));
    assert_eq!(
        remove_our_cron_lines(&cron),
        vec![
            "0 1 * * * /usr/bin/backup".to_owned(),
            "0 3 * * * /usr/bin/user-task".to_owned(),
            format!("# {CRON_MARKER}"),
        ]
    );
}

#[test]
fn explicit_schedule_overrides_take_precedence_over_persisted_names() {
    let schedule = ScheduleConfig::from_value(&serde_json::json!({
        "scheduled_scans_enabled": false,
        "schedule_frequency": "monthly",
        "schedule_time": "02:00",
        "schedule_targets": ["/home/persisted"],
        "schedule_skip_on_battery": true,
        "schedule_auto_quarantine": false,
        "schedule_day_of_week": 0,
        "schedule_day_of_month": 1,
        "enabled": true,
        "frequency": "weekly",
        "time": "23:59",
        "targets": ["/home/explicit", "/srv"],
        "skip_on_battery": false,
        "auto_quarantine": true,
        "day_of_week": 6,
        "day_of_month": 30
    }))
    .unwrap();
    assert!(schedule.enabled);
    assert_eq!(schedule.frequency, ScheduleFrequency::Weekly);
    assert_eq!(schedule.time, "23:59");
    assert_eq!(
        schedule.targets,
        vec!["/home/explicit".to_owned(), "/srv".to_owned()]
    );
    assert!(!schedule.skip_on_battery);
    assert!(schedule.auto_quarantine);
    assert_eq!(schedule.day_of_week, 6);
    assert_eq!(schedule.day_of_month, 30);
}

#[test]
fn detached_schedule_preflight_rejects_invalid_input_without_context_or_host_io() {
    assert!(normalize_schedule(&serde_json::json!({
        "schedule_frequency": "annually",
        "schedule_targets": ["/home/alice"],
    }))
    .is_err());
    assert!(normalize_schedule(&serde_json::json!({
        "schedule_frequency": "daily",
        "schedule_targets": ["/home/alice\ninjected-cron"],
    }))
    .is_err());
    let normalized = normalize_schedule(&serde_json::json!({
        "schedule_frequency": "weekly",
        "schedule_time": "invalid-time",
        "schedule_targets": ["/home/alice"],
        "schedule_day_of_week": -1,
        "schedule_day_of_month": 35,
    }))
    .unwrap();
    assert_eq!(normalized.frequency, ScheduleFrequency::Weekly);
    assert_eq!(normalized.time, "02:00");
    assert_eq!(normalized.day_of_week, 6);
    assert_eq!(normalized.day_of_month, 28);
}

#[test]
fn regression_scheduler_preserves_crontab_on_failed_read() {
    use clamui_core::{Context, Paths};
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    // Isolate PATH changes from all other tests in this executable.
    if std::env::var_os("CLAMUI_CRON_FIXTURE").is_none() {
        let path = temp.path();
        for (name, body) in [
            ("systemctl", "exit 1"),
            ("clamui-scheduled-scan", "exit 0"),
            ("crontab", "if [ \"$1\" = '-l' ]; then echo 'unable to read crontab' >&2; exit 1; fi\n: > \"$CLAMUI_CRON_FIXTURE/write\""),
        ] {
            let program = path.join(name);
            fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "regression_scheduler_preserves_crontab_on_failed_read",
                "--nocapture",
            ])
            .env("PATH", path)
            .env("CLAMUI_CRON_FIXTURE", path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let path = std::path::PathBuf::from(std::env::var_os("CLAMUI_CRON_FIXTURE").unwrap());
    let ctx = Context::with_paths(Paths {
        home: path.clone(),
        config_dir: path.join("config"),
        data_dir: path.join("data"),
    })
    .unwrap();
    let mut schedule = schedule();
    schedule.targets = vec![path.display().to_string()];
    let enabled = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    schedule.enabled = false;
    let disabled = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    assert_eq!(
        (
            enabled["success"].as_bool(),
            disabled["success"].as_bool(),
            path.join("write").exists()
        ),
        (Some(false), Some(false), false),
        "enable={enabled} disable={disabled}"
    );
}

fn busybox_crontab_fixture(test_name: &str, retain_write: bool) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(path) = std::env::var_os("CLAMUI_CRON_FIXTURE") {
        return Some(path.into());
    }
    let temp = tempdir().unwrap();
    let path = temp.path();
    // Isolate PATH changes from all other tests in this executable.
    for (name, body) in [
        ("systemctl", "exit 1"),
        ("id", "echo clamui-test"),
        ("clamui-scheduled-scan", "exit 0"),
        (
            "crontab",
            r#"case "$1" in
-l)
    if [ -f "$CLAMUI_CRON_FIXTURE/fail-next-read" ]; then
        /bin/rm "$CLAMUI_CRON_FIXTURE/fail-next-read"
        : > "$CLAMUI_CRON_FIXTURE/rollback-read"
        echo "crontab read failed" >&2
        exit 1
    fi
    if [ -f "$CLAMUI_CRON_FIXTURE/rollback-read" ] &&
       [ -f "$CLAMUI_CRON_FIXTURE/concurrent-edit" ]; then
        /bin/cat "$CLAMUI_CRON_FIXTURE/installed"
        /bin/cat "$CLAMUI_CRON_FIXTURE/concurrent-edit" >> "$CLAMUI_CRON_FIXTURE/installed"
        /bin/rm "$CLAMUI_CRON_FIXTURE/concurrent-edit"
        exit 0
    fi
    if [ -f "$CLAMUI_CRON_FIXTURE/installed" ]; then
        exec /bin/cat "$CLAMUI_CRON_FIXTURE/installed"
    fi
    echo "crontab: can't open 'clamui-test': No such file or directory" >&2
    exit 1
    ;;
-)
    /bin/cat > "$CLAMUI_CRON_FIXTURE/write" || exit 1
    if [ "$CLAMUI_CRON_RETAIN_WRITE" = yes ]; then
        /bin/cp "$CLAMUI_CRON_FIXTURE/write" "$CLAMUI_CRON_FIXTURE/installed" || exit 1
        if [ -f "$CLAMUI_CRON_FIXTURE/replace-installed" ]; then
            /bin/mv "$CLAMUI_CRON_FIXTURE/replace-installed" "$CLAMUI_CRON_FIXTURE/installed"
        fi
        if [ -f "$CLAMUI_CRON_FIXTURE/fail-verification" ]; then
            /bin/rm "$CLAMUI_CRON_FIXTURE/fail-verification"
            : > "$CLAMUI_CRON_FIXTURE/fail-next-read"
        fi
        exit 0
    fi
    echo "crontab: cannot save crontab" >&2
    exit 0
    ;;
esac
exit 2"#,
        ),
    ] {
        let program = path.join(name);
        fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env("PATH", path)
        .env("CLAMUI_CRON_FIXTURE", path)
        .env(
            "CLAMUI_CRON_RETAIN_WRITE",
            if retain_write { "yes" } else { "no" },
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    None
}

fn busybox_schedule(path: &std::path::Path) -> (clamui_core::Context, ScheduleConfig) {
    let ctx = clamui_core::Context::with_paths(clamui_core::Paths {
        home: path.to_path_buf(),
        config_dir: path.join("config"),
        data_dir: path.join("data"),
    })
    .unwrap();
    let mut schedule = schedule();
    schedule.targets = vec![path.display().to_string()];
    (ctx, schedule)
}

#[test]
fn regression_scheduler_accepts_missing_busybox_crontab() {
    let Some(path) =
        busybox_crontab_fixture("regression_scheduler_accepts_missing_busybox_crontab", true)
    else {
        return;
    };
    let (ctx, mut schedule) = busybox_schedule(&path);
    let enabled = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    assert_eq!(enabled["success"].as_bool(), Some(true), "{enabled}");
    let command = cron_command(
        &[path.join("clamui-scheduled-scan").display().to_string()],
        &schedule,
    );
    let installed = fs::read_to_string(path.join("installed")).unwrap();
    assert_eq!(installed, format!("{CRON_MARKER}\n30 14 * * 3 {command}\n"));

    schedule.enabled = false;
    let disabled = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    assert_eq!(disabled["success"].as_bool(), Some(true), "{disabled}");
    assert!(fs::read_to_string(path.join("installed"))
        .unwrap()
        .trim()
        .is_empty());
}

#[test]
fn regression_scheduler_checks_crontab_after_install() {
    let Some(path) =
        busybox_crontab_fixture("regression_scheduler_checks_crontab_after_install", false)
    else {
        return;
    };
    let (ctx, mut schedule) = busybox_schedule(&path);
    let enabled = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    let attempted = fs::read(path.join("write")).unwrap();
    fs::write(path.join("installed"), attempted).unwrap();

    schedule.enabled = false;
    let disabled = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();

    assert_eq!(
        (enabled["success"].as_bool(), disabled["success"].as_bool()),
        (Some(false), Some(false)),
        "enable={enabled} disable={disabled}"
    );
}

#[test]
fn cron_rollback_refuses_concurrent_edit() {
    let Some(path) = busybox_crontab_fixture("cron_rollback_refuses_concurrent_edit", true) else {
        return;
    };
    let (ctx, schedule) = busybox_schedule(&path);
    let installed = path.join("installed");
    let foreign = "0 1 * * * /usr/bin/backup\n";
    fs::write(&installed, "").unwrap();
    fs::write(path.join("fail-verification"), "").unwrap();
    fs::write(path.join("concurrent-edit"), foreign).unwrap();

    let failed = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    let current = fs::read_to_string(&installed).unwrap();
    assert!(current.ends_with(foreign), "{current:?}");
    assert!(current.contains(CRON_MARKER), "{current:?}");
    assert_eq!(failed["success"], false, "{failed}");
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("Crontab changed concurrently. Check the ClamUI block manually."));
}

#[test]
fn cron_rollback_preserves_clamui_block_edited_before_verification() {
    let Some(path) = busybox_crontab_fixture(
        "cron_rollback_preserves_clamui_block_edited_before_verification",
        true,
    ) else {
        return;
    };
    let (ctx, schedule) = busybox_schedule(&path);
    let installed = path.join("installed");
    let foreign = "0 1 * * * /usr/bin/backup\n";
    let edited = format!("{foreign}{CRON_MARKER}\n0 4 * * * clamui-scheduled-scan\n");
    fs::write(&installed, foreign).unwrap();
    fs::write(path.join("replace-installed"), &edited).unwrap();

    let failed = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(fs::read_to_string(&installed).unwrap(), edited);
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("Crontab changed concurrently. Check the ClamUI block manually."));
}

#[test]
fn cron_rollback_preserves_environment_order() {
    let Some(path) = busybox_crontab_fixture("cron_rollback_preserves_environment_order", true)
    else {
        return;
    };
    let (ctx, schedule) = busybox_schedule(&path);
    let installed = path.join("installed");
    let previous = format!(
        "PATH=/opt/clamui/bin\n{CRON_MARKER}\n0 0 * * * clamui-scheduled-scan\nPATH=/usr/bin\n0 1 * * * backup\n"
    );
    fs::write(&installed, &previous).unwrap();
    fs::write(path.join("fail-verification"), "").unwrap();

    let failed = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(fs::read_to_string(&installed).unwrap(), previous);
}

#[test]
fn switching_backends_and_disabling_remove_stale_schedules() {
    use std::os::unix::fs::PermissionsExt;

    const FIXTURE: &str = "CLAMUI_BACKEND_SWITCH_FIXTURE";
    let Some(path) = std::env::var_os(FIXTURE).map(std::path::PathBuf::from) else {
        let temp = tempdir().unwrap();
        for (name, body) in [
            (
                "systemctl",
                r#"case "$2" in
status) test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/systemd-online";;
enable)
    if test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-enable"; then
        echo "timer activation failed" >&2
        exit 1
    fi
    wants="$CLAMUI_BACKEND_SWITCH_FIXTURE/systemd/user/timers.target.wants"
    /bin/mkdir -p "$wants"
    /bin/ln -sf ../clamui-scheduled-scan.timer "$wants/clamui-scheduled-scan.timer"
    if test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-active-enable"; then
        /bin/rm -f "$CLAMUI_BACKEND_SWITCH_FIXTURE/timer-active"
        echo "timer activation failed after enabling" >&2
        exit 1
    fi
    : > "$CLAMUI_BACKEND_SWITCH_FIXTURE/timer-active";;
disable)
    /bin/rm -f "$CLAMUI_BACKEND_SWITCH_FIXTURE/systemd/user/timers.target.wants/clamui-scheduled-scan.timer"
    /bin/rmdir "$CLAMUI_BACKEND_SWITCH_FIXTURE/systemd/user/timers.target.wants" 2>/dev/null || :
    if test "$3" = --now; then
        /bin/rm -f "$CLAMUI_BACKEND_SWITCH_FIXTURE/timer-active"
    fi;;
restart)
    /bin/cp "$CLAMUI_BACKEND_SWITCH_FIXTURE/systemd/user/clamui-scheduled-scan.timer" "$CLAMUI_BACKEND_SWITCH_FIXTURE/restarted-timer"
    : > "$CLAMUI_BACKEND_SWITCH_FIXTURE/timer-active";;
stop) /bin/rm -f "$CLAMUI_BACKEND_SWITCH_FIXTURE/timer-active";;
is-active)
    if test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-is-active"; then
        echo "timer status unavailable" >&2
        exit 1
    fi
    test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/timer-active" || exit 3;;
daemon-reload) exit 0;;
*) exit 1;;
esac"#,
            ),
            (
                "crontab",
                r#"case "$1" in
-l)
    if test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-next-read"; then
        /bin/rm "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-next-read"
        echo "crontab read failed" >&2
        exit 1
    fi
    exec /bin/cat "$CLAMUI_BACKEND_SWITCH_FIXTURE/installed";;
-)
    if test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-crontab"; then
        /bin/cat > /dev/null
        echo "crontab write failed" >&2
        exit 1
    fi
    /bin/cat > "$CLAMUI_BACKEND_SWITCH_FIXTURE/installed"
    if test -e "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-verification"; then
        /bin/rm "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-verification"
        printf '%s\n' '15 2 * * * /usr/bin/other-job' >> "$CLAMUI_BACKEND_SWITCH_FIXTURE/installed"
    : > "$CLAMUI_BACKEND_SWITCH_FIXTURE/fail-next-read"
    fi
    exit 0;;
*) exit 1;;
esac"#,
            ),
            ("clamui-scheduled-scan", "exit 0"),
        ] {
            let program = temp.path().join(name);
            fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "switching_backends_and_disabling_remove_stale_schedules",
            ])
            .env("PATH", temp.path())
            .env(FIXTURE, temp.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    };

    let (ctx, mut schedule) = busybox_schedule(&path);
    let installed = path.join("installed");
    let user_entry = "0 1 * * * /usr/bin/backup\n";
    fs::write(&installed, user_entry).unwrap();
    let apply = |schedule: &ScheduleConfig| clamui_core::scheduler::apply(&ctx, schedule).unwrap();
    assert_eq!(apply(&schedule)["backend"], "cron");
    let with_clamui = fs::read_to_string(&installed).unwrap();
    assert!(with_clamui.contains(CRON_MARKER));

    fs::write(path.join("systemd-online"), "").unwrap();
    let fail_enable = path.join("fail-enable");
    fs::write(&fail_enable, "").unwrap();
    let failed = apply(&schedule);
    assert_eq!(failed["success"], false, "{failed}");
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("timer activation failed"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_clamui);
    assert!(!path.join("timer-active").exists());
    fs::remove_file(fail_enable).unwrap();

    let fail_crontab = path.join("fail-crontab");
    fs::write(&fail_crontab, "").unwrap();
    let failed = apply(&schedule);
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(failed["durable"], false);
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("crontab write failed"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_clamui);
    assert!(!path.join("timer-active").exists());
    assert_eq!(fs::read_dir(path.join("systemd/user")).unwrap().count(), 0);
    fs::remove_file(&fail_crontab).unwrap();

    let switched = apply(&schedule);
    assert_eq!(switched["success"], true, "{switched}");
    assert!(path.join("timer-active").exists());
    assert_eq!(fs::read_to_string(&installed).unwrap(), user_entry);

    fs::write(&installed, &with_clamui).unwrap();
    let units = path.join("systemd/user");
    let timer = units.join("clamui-scheduled-scan.timer");
    let service = units.join("clamui-scheduled-scan.service");
    let enablement = units.join("timers.target.wants/clamui-scheduled-scan.timer");
    let old_timer = fs::read(&timer).unwrap();
    let old_service = fs::read(&service).unwrap();
    let mut changed = schedule.clone();
    changed.time = "15:31".into();
    changed.targets.push("/tmp/a-different-target".into());
    // An enabled timer can be stopped when the schedule is applied.
    let link_target = fs::read_link(&enablement).unwrap();
    fs::remove_file(path.join("timer-active")).unwrap();
    fs::write(&fail_crontab, "").unwrap();
    let failed = apply(&changed);
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(failed["durable"], false);
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_clamui);
    assert!(timer.is_file(), "keep the existing enabled timer");
    assert_eq!(fs::read(&timer).unwrap(), old_timer);
    assert_eq!(fs::read(&service).unwrap(), old_service);
    assert_eq!(fs::read_link(&enablement).unwrap(), link_target);
    assert!(!path.join("timer-active").exists());
    fs::remove_file(&fail_crontab).unwrap();

    let fail_is_active = path.join("fail-is-active");
    fs::write(&fail_is_active, "").unwrap();
    let failed = apply(&changed);
    assert_eq!(failed["success"], false, "{failed}");
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("timer status unavailable"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_clamui);
    assert_eq!(fs::read(&timer).unwrap(), old_timer);
    assert_eq!(fs::read(&service).unwrap(), old_service);
    assert_eq!(fs::read_link(&enablement).unwrap(), link_target);
    assert!(!path.join("timer-active").exists());
    fs::remove_file(fail_is_active).unwrap();

    // A manually started timer can be active without being enabled.
    fs::write(path.join("timer-active"), "").unwrap();
    fs::remove_file(&enablement).unwrap();
    let fail_active_enable = path.join("fail-active-enable");
    fs::write(&fail_active_enable, "").unwrap();
    let failed = apply(&changed);
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(failed["durable"], false);
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("timer activation failed after enabling"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_clamui);
    assert_eq!(fs::read(&timer).unwrap(), old_timer, "restore old timer");
    assert_eq!(fs::read(&service).unwrap(), old_service);
    assert!(path.join("timer-active").exists());
    let restarted_timer = path.join("restarted-timer");
    assert_eq!(fs::read(&restarted_timer).unwrap(), old_timer);
    assert!(!enablement.is_symlink());
    fs::remove_file(fail_active_enable).unwrap();
    fs::remove_file(restarted_timer).unwrap();

    fs::write(&fail_crontab, "").unwrap();
    let failed = apply(&changed);
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(failed["durable"], false);
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_clamui);
    assert!(path.join("timer-active").exists());
    assert_eq!(fs::read(&timer).unwrap(), old_timer, "restore old timer");
    assert_eq!(
        fs::read(&service).unwrap(),
        old_service,
        "restore old service"
    );
    assert_eq!(fs::read(path.join("restarted-timer")).unwrap(), old_timer);
    assert!(!enablement.is_symlink());
    fs::remove_file(fail_crontab).unwrap();

    // Switching in the other direction must also preserve the previous timer.
    assert_eq!(apply(&schedule)["success"], true);
    fs::remove_file(path.join("systemd-online")).unwrap();
    let fail_crontab = path.join("fail-crontab");
    fs::write(&fail_crontab, "").unwrap();
    let failed = apply(&schedule);
    assert_eq!(failed["backend"], "cron", "{failed}");
    assert_eq!(failed["success"], false, "{failed}");
    assert_eq!(failed["durable"], false);
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("crontab write failed"));
    assert_eq!(fs::read(&timer).unwrap(), old_timer);
    assert_eq!(fs::read(&service).unwrap(), old_service);
    assert_eq!(fs::read_link(&enablement).unwrap(), link_target);
    assert!(path.join("timer-active").exists());
    fs::remove_file(fail_crontab).unwrap();

    fs::write(path.join("fail-verification"), "").unwrap();
    let failed = apply(&schedule);
    assert_eq!(failed["backend"], "cron", "{failed}");
    assert_eq!(failed["success"], false, "{failed}");
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("crontab read failed"));
    let with_other_job = format!("{user_entry}15 2 * * * /usr/bin/other-job\n");
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_other_job);
    assert_eq!(fs::read(&timer).unwrap(), old_timer);
    assert_eq!(fs::read(&service).unwrap(), old_service);
    assert_eq!(fs::read_link(&enablement).unwrap(), link_target);
    assert!(path.join("timer-active").exists());

    fs::remove_file(&enablement).unwrap();
    fs::write(&enablement, "regular enablement file").unwrap();
    let fail_crontab = path.join("fail-crontab");
    fs::write(&fail_crontab, "").unwrap();
    let failed = apply(&schedule);
    assert_eq!(failed["success"], false, "{failed}");
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("crontab write failed"));
    assert_eq!(
        fs::read_to_string(&enablement).unwrap(),
        "regular enablement file"
    );
    assert!(path.join("timer-active").exists());
    fs::remove_file(fail_crontab).unwrap();

    schedule.enabled = false;
    let disabled = apply(&schedule);
    assert_eq!(disabled["success"], true, "{disabled}");
    assert!(!path.join("timer-active").exists());
    assert_eq!(fs::read_to_string(&installed).unwrap(), with_other_job);
}

#[test]
fn service_preserves_backslashes_and_quotes_in_exec_arguments() {
    let mut schedule = schedule();
    schedule.targets = vec![r#"/scan/\t and \q with "quotes" ' %h $HOME"#.to_owned()];
    let unit = service_file(
        &[r"/opt/ClamUI Tools/clamui-scheduled-scan".to_owned()],
        &schedule,
    );
    assert!(
        unit.contains(concat!(
            r#"ExecStart="/opt/ClamUI Tools/clamui-scheduled-scan" --skip-on-battery --auto-quarantine"#,
            r#" --target "/scan/\\t and \\q with \"quotes\" ' %%h $$HOME""#,
            "\n",
        )),
        "{unit}"
    );
}

#[test]
fn rejects_systemd_launcher_paths_that_cannot_be_parsed() {
    use std::os::unix::fs::PermissionsExt;

    const FIXTURE: &str = "CLAMUI_SYSTEMD_LAUNCHER_FIXTURE";
    if let Some(root) = std::env::var_os(FIXTURE) {
        let root = std::path::PathBuf::from(root);
        let (ctx, schedule) = busybox_schedule(&root);
        let result = clamui_core::scheduler::apply(&ctx, &schedule).unwrap();
        assert_eq!(result["success"], false, "{result}");
        assert!(result["error"]
            .as_str()
            .unwrap()
            .contains("Systemd launcher path"));
        // systemd_dir: <config parent>/systemd/user, or ~/.config/systemd/user in a Flatpak.
        assert!(!root.join("systemd/user").exists());
        assert!(!root.join(".config/systemd/user").exists());
        return;
    }

    let root = tempdir().unwrap();
    let systemctl = root.path().join("systemctl");
    fs::write(&systemctl, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(systemctl, fs::Permissions::from_mode(0o700)).unwrap();
    for filename in [r"clamui\launcher", "clamui\"launcher"] {
        let launcher = root.path().join(filename);
        fs::write(&launcher, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rejects_systemd_launcher_paths_that_cannot_be_parsed",
            ])
            .env("PATH", root.path())
            .env("APPIMAGE", launcher)
            .env(FIXTURE, root.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn active_timer_with_missing_appimage_reports_a_broken_schedule() {
    use std::os::unix::fs::PermissionsExt;

    const FIXTURE: &str = "CLAMUI_MISSING_APPIMAGE_FIXTURE";
    if let Some(root) = std::env::var_os(FIXTURE) {
        let root = std::path::PathBuf::from(root);
        let (ctx, schedule) = busybox_schedule(&root);
        let dir = root.join("systemd/user");
        fs::create_dir_all(&dir).unwrap();
        let launcher = root.join("ClamUI old 100%.AppImage").display().to_string();
        fs::write(
            dir.join("clamui-scheduled-scan.service"),
            service_file(&[launcher, "--scheduled-scan".to_owned()], &schedule),
        )
        .unwrap();
        let status = clamui_core::scheduler::status(&ctx).unwrap();
        assert_eq!(status["backend"], "systemd", "{status}");
        assert_eq!(status["available"], true, "{status}");
        assert_eq!(status["active"], false, "{status}");
        assert!(status["next_run"].is_null(), "{status}");
        let error = status["error"].as_str().expect("broken schedule detail");

        let report = clamui_core::audit::dispatch(&ctx, "run", serde_json::json!({})).unwrap();
        let report: clamui_core::audit::AuditReport = serde_json::from_value(report).unwrap();
        let check = report
            .sections
            .iter()
            .flat_map(|section| &section.checks)
            .find(|check| check.id == "scheduled_scans")
            .expect("scheduled scans audit check");
        assert_eq!(check.status, clamui_core::audit::AuditStatus::Warning);
        assert_eq!(check.detail, error);
        return;
    }

    let root = tempdir().unwrap();
    let systemctl = root.path().join("systemctl");
    fs::write(
        &systemctl,
        "#!/bin/sh\ncase \"$2\" in status|is-active|show) exit 0;; *) exit 1;; esac\n",
    )
    .unwrap();
    fs::set_permissions(systemctl, fs::Permissions::from_mode(0o700)).unwrap();
    // The audit skips schedule checks when ClamAV is absent.
    let clamscan = root.path().join("clamscan");
    fs::write(&clamscan, "#!/bin/sh\nprintf 'ClamAV 1.4.0\\n'\n").unwrap();
    fs::set_permissions(clamscan, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "active_timer_with_missing_appimage_reports_a_broken_schedule",
        ])
        .env("PATH", root.path())
        .env_remove("APPIMAGE")
        .env(FIXTURE, root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn appimage_rebind_preserves_the_timer_and_scan_arguments() {
    use std::os::unix::fs::PermissionsExt;

    const FIXTURE: &str = "CLAMUI_APPIMAGE_REBIND_FIXTURE";
    if let Some(root) = std::env::var_os(FIXTURE) {
        let root = std::path::PathBuf::from(root);
        let (ctx, schedule) = busybox_schedule(&root);
        let dir = root.join("systemd/user");
        fs::create_dir_all(&dir).unwrap();
        let service = dir.join("clamui-scheduled-scan.service");
        let timer = dir.join("clamui-scheduled-scan.timer");
        let timer_contents = timer_file("Tue *-*-* 14:30:00");
        fs::write(&timer, &timer_contents).unwrap();

        let make_unit = |name| {
            service_file(
                &[
                    root.join(name).display().to_string(),
                    "--scheduled-scan".to_owned(),
                ],
                &schedule,
            )
        };
        let old = make_unit("ClamUI old 100%.AppImage");
        let updated = make_unit("ClamUI new 100%.AppImage");
        fs::write(&service, &old).unwrap();
        let old_launcher = root.join("ClamUI old 100%.AppImage");
        fs::write(&old_launcher, "").unwrap();
        fs::set_permissions(&old_launcher, fs::Permissions::from_mode(0o700)).unwrap();
        clamui_core::scheduler::rebind_appimage_schedule(&ctx).unwrap();
        assert_eq!(fs::read_to_string(&service).unwrap(), old);
        assert!(!root.join("reloads").exists());
        fs::set_permissions(&old_launcher, fs::Permissions::from_mode(0o600)).unwrap();

        // A persistent-looking path can also point into a temporary directory.
        let temporary = tempfile::tempdir_in("/tmp").unwrap();
        let temporary_launcher = temporary.path().join("ClamUI.AppImage");
        fs::write(&temporary_launcher, "").unwrap();
        fs::set_permissions(&temporary_launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let launcher = root.join("ClamUI new 100%.AppImage");
        let saved = root.join("saved.AppImage");
        fs::rename(&launcher, &saved).unwrap();
        std::os::unix::fs::symlink(&temporary_launcher, &launcher).unwrap();
        clamui_core::scheduler::rebind_appimage_schedule(&ctx).unwrap();
        assert_eq!(fs::read_to_string(&service).unwrap(), old);
        assert!(!root.join("reloads").exists());
        fs::remove_file(&launcher).unwrap();
        fs::rename(&saved, &launcher).unwrap();

        fs::write(root.join("deny-reload"), "").unwrap();
        assert!(clamui_core::scheduler::rebind_appimage_schedule(&ctx).is_err());
        assert_eq!(fs::read_to_string(&service).unwrap(), old);
        fs::remove_file(root.join("deny-reload")).unwrap();

        clamui_core::scheduler::rebind_appimage_schedule(&ctx).unwrap();
        clamui_core::scheduler::rebind_appimage_schedule(&ctx).unwrap();
        assert_eq!(fs::read_to_string(&service).unwrap(), updated);
        assert_eq!(fs::read_to_string(&timer).unwrap(), timer_contents);
        assert_eq!(
            fs::read_to_string(root.join("reloads")).unwrap(),
            "reload\n"
        );
        assert_eq!(
            clamui_core::scheduler::status(&ctx).unwrap()["active"],
            true
        );

        let foreign = old.replace(
            "Description=ClamUI Scheduled Antivirus Scan",
            "Description=Foreign",
        );
        fs::write(&service, &foreign).unwrap();
        clamui_core::scheduler::rebind_appimage_schedule(&ctx).unwrap();
        assert_eq!(fs::read_to_string(&service).unwrap(), foreign);

        let external = root.join("external.service");
        fs::write(&external, &old).unwrap();
        fs::remove_file(&service).unwrap();
        std::os::unix::fs::symlink(&external, &service).unwrap();
        clamui_core::scheduler::rebind_appimage_schedule(&ctx).unwrap();
        assert!(fs::symlink_metadata(&service).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&external).unwrap(), old);
        return;
    }

    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let systemctl = root.path().join("systemctl");
    fs::write(
        &systemctl,
        r#"#!/bin/sh
case "$2" in
  daemon-reload)
    [ ! -e "$CLAMUI_APPIMAGE_REBIND_FIXTURE/deny-reload" ] || exit 1
    echo reload >> "$CLAMUI_APPIMAGE_REBIND_FIXTURE/reloads";;
  status|is-active|show) exit 0;;
  *) exit 1;;
esac
"#,
    )
    .unwrap();
    let appimage = root.path().join("ClamUI new 100%.AppImage");
    fs::write(&appimage, "").unwrap();
    for executable in [&systemctl, &appimage] {
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "appimage_rebind_preserves_the_timer_and_scan_arguments",
        ])
        .env("PATH", root.path())
        .env("APPIMAGE", appimage)
        .env(FIXTURE, root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
