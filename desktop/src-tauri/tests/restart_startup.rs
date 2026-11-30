#![cfg(target_os = "linux")]

use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

const APP_ID: &str = "io.github.linx_systems.ClamUI";
const SINGLE_INSTANCE: &str = "io.github.linx_systems.ClamUI.SingleInstance";

struct TestDirectory(PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct AppProcess {
    child: Child,
    trace: PathBuf,
}

impl AppProcess {
    fn start(directory: &Path, name: &str, restart: Option<(&str, u32)>) -> Self {
        let trace = directory.join(format!("{name}.log"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_clamui"));
        command
            .env("HOME", directory)
            .env("XDG_CONFIG_HOME", directory.join("config"))
            .env("XDG_DATA_HOME", directory.join("data"))
            .env("XDG_CACHE_HOME", directory.join("cache"))
            .env("XDG_RUNTIME_DIR", directory)
            .env("CLAMUI_STARTUP_TRACE", "1")
            .env_remove("CLAMUI_RESTARTED")
            .stderr(fs::File::create(&trace).unwrap());
        if let Some((token, previous_pid)) = restart {
            command
                .env("CLAMUI_RESTARTED", "1")
                .env("CLAMUI_RESTART_TOKEN", token)
                .env("CLAMUI_RESTART_WAIT_PID", previous_pid.to_string());
        }
        Self {
            child: command.spawn().unwrap(),
            trace,
        }
    }

    fn trace(&self) -> String {
        fs::read_to_string(&self.trace).unwrap()
    }

    fn until(&mut self, ready: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready(self) {
            let status = self.child.try_wait().unwrap();
            assert!(
                status.is_none() && Instant::now() < deadline,
                "startup condition failed ({status:?}):\n{}",
                self.trace()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for AppProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bus_owner_pid(bus: &zbus::Connection, name: &str) -> Option<u32> {
    tauri::async_runtime::block_on(async {
        bus.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetConnectionUnixProcessID",
            &name,
        )
        .await
        .ok()?
        .body()
        .deserialize()
        .ok()
    })
}

#[test]
#[ignore = "requires isolated GTK and session bus; run with xvfb-run -a dbus-run-session -- cargo test -p clamui --test restart_startup -- --ignored"]
fn a_replacement_mounts_react_before_acquiring_the_application_names() {
    let bus = tauri::async_runtime::block_on(zbus::Connection::session()).unwrap();
    assert_eq!(
        bus_owner_pid(&bus, APP_ID),
        None,
        "test needs an isolated bus"
    );
    let path = std::env::temp_dir().join(format!(
        "clamui-restart-startup-test-{}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let directory = TestDirectory(path);

    let mut old = AppProcess::start(&directory.0, "old", None);
    old.until(|old| old.trace().contains("frontend mounted"));
    assert_eq!(bus_owner_pid(&bus, APP_ID), Some(old.child.id()));

    let token = "rV2xIntegration";
    let mut replacement =
        AppProcess::start(&directory.0, "replacement", Some((token, old.child.id())));
    let ready = directory.0.join(format!("clamui-restart-v2-{token}"));
    let accepted = ready.with_extension("accepted");
    replacement.until(|_| ready.exists());
    assert!(replacement.trace().contains("main window created"));
    assert!(replacement.trace().contains("frontend mounted"));
    assert!(!replacement.trace().contains("restart handover complete"));
    assert_eq!(bus_owner_pid(&bus, SINGLE_INSTANCE), Some(old.child.id()));

    fs::rename(&ready, &accepted).unwrap();
    replacement.until(|_| !accepted.exists());
    assert_eq!(bus_owner_pid(&bus, APP_ID), Some(old.child.id()));
    assert!(!replacement.trace().contains("restart handover complete"));

    old.child.kill().unwrap();
    old.child.wait().unwrap();
    replacement.until(|replacement| replacement.trace().contains("restart handover complete"));
    assert_eq!(bus_owner_pid(&bus, APP_ID), Some(replacement.child.id()));
    assert_eq!(
        bus_owner_pid(&bus, SINGLE_INSTANCE),
        Some(replacement.child.id())
    );
}
