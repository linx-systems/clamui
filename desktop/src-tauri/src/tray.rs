use clamui_core::common::{expand_path, is_flatpak, path_to_wire, sanitize_line};
use ksni::{
    menu::{StandardItem, SubMenu},
    MenuItem, Status, ToolTip, Tray, TrayMethods,
};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

mod busy_icon;

pub type TrayEvent = Arc<dyn Fn(&str, Value) + Send + Sync>;

/// Time between busy animation frames and tooltip refreshes. Every step is a
/// D-Bus signal the tray host has to redraw, so keep it slow.
const FRAME_INTERVAL: Duration = Duration::from_millis(250);
/// Longest update output line shown in the tooltip, in characters.
const UPDATE_LINE_LIMIT: usize = 96;

#[derive(Clone)]
pub struct TrayLabels {
    pub show: String,
    pub quick_scan: String,
    pub full_scan: String,
    pub home_folder: String,
    pub update_database: String,
    pub scan_profile: String,
    pub quit: String,
    pub scanning: String,
    pub updating: String,
    /// Localized "{count} files scanned" with the count filled in.
    pub files_scanned: Arc<dyn Fn(u64) -> String + Send + Sync>,
}

pub struct TrayController {
    available: Arc<AtomicBool>,
    worker: Mutex<Option<TrayWorker>>,
    profiles: Mutex<Vec<Value>>,
    activity: Arc<Mutex<Activity>>,
    /// Progress changed without a status change; the worker picks it up on
    /// its next frame instead of on every scanner event.
    progress_dirty: Arc<AtomicBool>,
    animations: AtomicBool,
}

struct TrayWorker {
    sender: Sender<TrayUpdate>,
    join: thread::JoinHandle<()>,
}

enum TrayUpdate {
    Start(ksni::Handle<NativeTray>),
    Profiles(Vec<Value>),
    Activity,
    Animations(bool),
    Shutdown,
}

impl TrayController {
    pub fn start(
        emit: TrayEvent,
        labels: TrayLabels,
        quick_scan_fallback: String,
        protected_icon: &tauri::image::Image<'_>,
    ) -> Arc<Self> {
        let available = Arc::new(AtomicBool::new(false));
        let activity = Arc::new(Mutex::new(Activity::default()));
        let progress_dirty = Arc::new(AtomicBool::new(false));
        let tray = NativeTray {
            emit,
            available: available.clone(),
            labels,
            activity: Activity::default(),
            animations: true,
            frame: 0,
            profiles: Vec::new(),
            quick_scan_fallback,
            protected_icon: sni_icon(protected_icon),
            busy_frames: busy_frames(protected_icon),
        };
        let controller = Arc::new(Self {
            available,
            worker: Mutex::new(None),
            profiles: Mutex::new(Vec::new()),
            activity: activity.clone(),
            progress_dirty: progress_dirty.clone(),
            animations: AtomicBool::new(true),
        });
        let (sender, receiver) = mpsc::channel();
        let Ok(join) = thread::Builder::new()
            .name("clamui-tray-updates".into())
            .spawn(move || {
                let Ok(TrayUpdate::Start(handle)) = receiver.recv() else {
                    return;
                };
                let mut animations = true;
                let mut frame = 0;
                let mut busy = false;
                let mut next_frame = Instant::now();
                loop {
                    let update = if busy {
                        let wait = next_frame.saturating_duration_since(Instant::now());
                        match receiver.recv_timeout(wait) {
                            Ok(update) => Some(update),
                            Err(RecvTimeoutError::Timeout) => None,
                            Err(RecvTimeoutError::Disconnected) => break,
                        }
                    } else {
                        match receiver.recv() {
                            Ok(update) => Some(update),
                            Err(_) => break,
                        }
                    };
                    let refresh = match update {
                        Some(TrayUpdate::Profiles(profiles)) => {
                            if tauri::async_runtime::block_on(
                                handle.update(move |tray| tray.profiles = profiles),
                            )
                            .is_none()
                            {
                                break;
                            }
                            false
                        }
                        Some(TrayUpdate::Activity) => true,
                        Some(TrayUpdate::Animations(enabled)) => {
                            animations = enabled;
                            true
                        }
                        Some(TrayUpdate::Shutdown) => break,
                        Some(TrayUpdate::Start(_)) => false,
                        None => {
                            next_frame = Instant::now() + FRAME_INTERVAL;
                            if animations {
                                frame = (frame + 1) % busy_icon::FRAME_COUNT;
                            }
                            animations || progress_dirty.load(Ordering::Acquire)
                        }
                    };
                    if !refresh {
                        continue;
                    }
                    progress_dirty.store(false, Ordering::Release);
                    let snapshot = activity.lock().expect("tray activity poisoned").clone();
                    let now_busy = snapshot.status().is_busy();
                    if now_busy && !busy {
                        next_frame = Instant::now() + FRAME_INTERVAL;
                    }
                    busy = now_busy;
                    if !busy {
                        frame = 0;
                    }
                    if tauri::async_runtime::block_on(handle.update(move |tray| {
                        tray.activity = snapshot;
                        tray.animations = animations;
                        tray.frame = frame;
                    }))
                    .is_none()
                    {
                        break;
                    }
                }
                tauri::async_runtime::block_on(handle.shutdown());
            })
        else {
            return controller;
        };
        let tray_service = if is_flatpak() {
            tray.disable_dbus_name(true)
        } else {
            tray.assume_sni_available(false)
        };
        let Ok(handle) = tauri::async_runtime::block_on(tray_service.spawn()) else {
            drop(sender);
            match join.join() {
                Ok(()) | Err(_) => {}
            }
            return controller;
        };
        if let Err(error) = sender.send(TrayUpdate::Start(handle)) {
            if let TrayUpdate::Start(handle) = error.0 {
                tauri::async_runtime::block_on(handle.shutdown());
            }
            match join.join() {
                Ok(()) | Err(_) => {}
            }
            return controller;
        }
        // The async spawn completes only after SNI registration and host
        // readiness checks; service creation alone is not tray readiness.
        controller.available.store(true, Ordering::Release);
        *controller.worker.lock().expect("tray worker poisoned") =
            Some(TrayWorker { sender, join });
        controller
    }

    pub fn available(&self) -> bool {
        self.available.load(Ordering::Acquire)
    }

    pub fn update_profiles(&self, profiles: Vec<Value>) {
        let mut current = self.profiles.lock().expect("tray profiles poisoned");
        if *current == profiles {
            return;
        }
        *current = profiles.clone();
        drop(current);
        self.send(TrayUpdate::Profiles(profiles));
    }

    pub fn apply_event(&self, event: &str, data: &Value) {
        let mut activity = self.activity.lock().expect("tray activity poisoned");
        let before = activity.status();
        if !activity.apply(event, data) {
            return;
        }
        let after = activity.status();
        drop(activity);
        self.activity_changed(before, after);
    }

    /// Drops scans and updates whose core job has ended without a completion
    /// event, for example when saving the scan log failed. Call it after a
    /// request returns; `job_running` asks the core job registry.
    pub fn reconcile(&self, job_running: impl Fn(&str) -> bool) {
        let mut activity = self.activity.lock().expect("tray activity poisoned");
        let before = activity.status();
        if !activity.reconcile(job_running) {
            return;
        }
        let after = activity.status();
        drop(activity);
        self.activity_changed(before, after);
    }

    /// Follows the desktop's animation setting; off keeps a static busy icon.
    pub fn set_animations(&self, enabled: bool) {
        if self.animations.swap(enabled, Ordering::AcqRel) != enabled {
            self.send(TrayUpdate::Animations(enabled));
        }
    }

    fn activity_changed(&self, before: TrayStatus, after: TrayStatus) {
        if before == after && after.is_busy() {
            self.progress_dirty.store(true, Ordering::Release);
        } else {
            self.send(TrayUpdate::Activity);
        }
    }

    fn send(&self, update: TrayUpdate) {
        if let Some(worker) = self.worker.lock().expect("tray worker poisoned").as_ref() {
            if worker.sender.send(update).is_err() {
                self.available.store(false, Ordering::Release);
            }
        }
    }

    pub fn shutdown(&self) {
        self.available.store(false, Ordering::Release);
        if let Some(worker) = self.worker.lock().expect("tray worker poisoned").take() {
            if worker.sender.send(TrayUpdate::Shutdown).is_err() {
                self.available.store(false, Ordering::Release);
            }
            match worker.join.join() {
                Ok(()) | Err(_) => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TrayStatus {
    #[default]
    Protected,
    Warning,
    Scanning,
    Updating,
    Threat,
}

impl TrayStatus {
    fn is_busy(self) -> bool {
        matches!(self, Self::Scanning | Self::Updating)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScanActivity {
    id: String,
    /// Started by the device monitor, which always reports the end itself
    /// and may announce the scan before its core job exists.
    device: bool,
    target: String,
    target_index: u64,
    target_count: u64,
    files_scanned: u64,
    /// Whole percent, so the tooltip changes at most once per percent.
    percent: Option<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UpdateActivity {
    id: String,
    line: Option<String>,
}

/// What the tray shows: running scans and updates, and the outcome of the
/// last one that finished. Running work wins over the outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Activity {
    outcome: TrayStatus,
    /// Most recently reported scan last.
    scans: Vec<ScanActivity>,
    updates: Vec<UpdateActivity>,
}

impl Activity {
    fn status(&self) -> TrayStatus {
        if !self.scans.is_empty() {
            TrayStatus::Scanning
        } else if !self.updates.is_empty() {
            TrayStatus::Updating
        } else {
            self.outcome
        }
    }

    /// Applies a core event; returns whether anything the tray shows changed.
    fn apply(&mut self, event: &str, data: &Value) -> bool {
        let id = data.get("id").and_then(Value::as_str).unwrap_or_default();
        match event {
            "device-scan-start" => {
                if self.scans.iter().any(|scan| scan.id == id) {
                    return false;
                }
                self.scans.push(ScanActivity {
                    id: id.to_owned(),
                    device: true,
                    target: string_field(data, "mount_point"),
                    target_index: 1,
                    target_count: 1,
                    ..ScanActivity::default()
                });
                true
            }
            "scan-progress" => {
                let existing = self.scans.iter().position(|scan| scan.id == id);
                let device = existing.is_some_and(|index| self.scans[index].device);
                let scan = ScanActivity {
                    id: id.to_owned(),
                    device,
                    target: string_field(data, "path"),
                    target_index: data
                        .get("target_index")
                        .and_then(Value::as_u64)
                        .unwrap_or(1),
                    target_count: data
                        .get("target_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(1),
                    files_scanned: data
                        .get("files_scanned")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    percent: data
                        .get("percentage")
                        .and_then(Value::as_f64)
                        .filter(|percent| percent.is_finite())
                        .map(|percent| percent.clamp(0.0, 100.0).floor() as u8),
                };
                // Unchanged progress of the newest scan is no change.
                if existing
                    .is_some_and(|index| index + 1 == self.scans.len() && self.scans[index] == scan)
                {
                    return false;
                }
                if let Some(index) = existing {
                    self.scans.remove(index);
                }
                self.scans.push(scan);
                true
            }
            "scan-complete" => {
                let count = self.scans.len();
                self.finish_scan(data.get("id").and_then(Value::as_str));
                let outcome = scan_outcome(data);
                let changed = count != self.scans.len() || self.outcome != outcome;
                self.outcome = outcome;
                changed
            }
            // A device scan that failed before the scanner reported completion.
            "device-scan-complete" => {
                if !self.scans.iter().any(|scan| scan.id == id) {
                    return false;
                }
                self.finish_scan(Some(id));
                self.record_failure();
                true
            }
            "update-progress" => {
                let line = data
                    .get("line")
                    .and_then(Value::as_str)
                    .map(sanitize_line)
                    .map(|line| line.trim().to_owned())
                    .filter(|line| !line.is_empty())
                    .map(|line| truncate(&line, UPDATE_LINE_LIMIT));
                match self.updates.iter_mut().find(|update| update.id == id) {
                    Some(update) => {
                        if line.is_none() || update.line == line {
                            return false;
                        }
                        update.line = line;
                    }
                    None => self.updates.push(UpdateActivity {
                        id: id.to_owned(),
                        line,
                    }),
                }
                true
            }
            "update-complete" => {
                let count = self.updates.len();
                match data.get("id").and_then(Value::as_str) {
                    Some(id) => self.updates.retain(|update| update.id != id),
                    None => self.updates.clear(),
                }
                let outcome = update_outcome(data).unwrap_or(self.outcome);
                let changed = count != self.updates.len() || self.outcome != outcome;
                self.outcome = outcome;
                changed
            }
            _ => false,
        }
    }

    /// Removes entries whose core job is gone; device scans end through
    /// their own completion event instead.
    fn reconcile(&mut self, job_running: impl Fn(&str) -> bool) -> bool {
        let count = self.scans.len() + self.updates.len();
        self.scans
            .retain(|scan| scan.device || job_running(&scan.id));
        self.updates.retain(|update| job_running(&update.id));
        let removed = count != self.scans.len() + self.updates.len();
        if removed {
            self.record_failure();
        }
        removed
    }

    /// A failed run shows a warning, but never hides a threat another run
    /// reported in the meantime.
    fn record_failure(&mut self) {
        if self.outcome != TrayStatus::Threat {
            self.outcome = TrayStatus::Warning;
        }
    }

    fn finish_scan(&mut self, id: Option<&str>) {
        match id {
            Some(id) => self.scans.retain(|scan| scan.id != id),
            None => self.scans.clear(),
        }
    }

    /// Tooltip body: SNI descriptions may contain markup, so text is escaped.
    fn description(&self, labels: &TrayLabels) -> String {
        let mut lines = Vec::new();
        if let Some(scan) = self.scans.last() {
            lines.push(labels.scanning.clone());
            if !scan.target.is_empty() {
                if scan.target_count > 1 {
                    lines.push(format!(
                        "{} ({}/{})",
                        scan.target, scan.target_index, scan.target_count
                    ));
                } else {
                    lines.push(scan.target.clone());
                }
            }
            let files = (labels.files_scanned)(scan.files_scanned);
            lines.push(match scan.percent {
                Some(percent) => format!("{files} ({percent}%)"),
                None => files,
            });
        }
        if let Some(update) = self.updates.last() {
            lines.push(labels.updating.clone());
            if let Some(line) = &update.line {
                lines.push(line.clone());
            }
        }
        lines
            .iter()
            .map(|line| escape_markup(line))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Paths come from the file system, so line breaks and bidi controls in
/// them must not reshape the tooltip.
fn string_field(data: &Value, key: &str) -> String {
    data.get(key)
        .and_then(Value::as_str)
        .map(sanitize_line)
        .unwrap_or_default()
}

fn scan_outcome(data: &Value) -> TrayStatus {
    match data
        .get("result")
        .and_then(|result| result.get("status"))
        .and_then(Value::as_str)
    {
        Some("infected") => TrayStatus::Threat,
        Some("clean") => TrayStatus::Protected,
        Some("cancelled") | Some("error") | None => TrayStatus::Warning,
        Some(_) => TrayStatus::Warning,
    }
}

/// `None` keeps the current status: an unconfirmed service request on a
/// database of unknown age says nothing about protection. A stale database
/// that the service leaves unchanged arrives as "warning".
fn update_outcome(data: &Value) -> Option<TrayStatus> {
    let result = data.get("result").unwrap_or(data);
    let flag = |key| result.get(key).and_then(Value::as_bool).unwrap_or(false);
    match result.get("status").and_then(Value::as_str) {
        Some("success") | Some("up_to_date") => {
            let service_request =
                result.get("update_method").and_then(Value::as_str) == Some("service_signal");
            if service_request && !flag("service_confirmed") && !flag("service_database_current") {
                None
            } else {
                Some(TrayStatus::Protected)
            }
        }
        _ => Some(TrayStatus::Warning),
    }
}

fn truncate(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

fn escape_markup(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Whether a `tray-availability` event must bring back a window hidden in the
/// tray. A watcher that only left the bus usually returns: GNOME stops its
/// AppIndicator extension on the lock screen, also before standby, and the
/// lock can last for hours (#711). Starting ClamUI again shows the window if
/// the watcher stays away. A watcher that refuses the tray item will not show
/// the icon, so the window has to come back.
pub fn reveals_hidden_window(data: &Value) -> bool {
    data.get("registration_failed").and_then(Value::as_bool) == Some(true)
}

struct NativeTray {
    emit: TrayEvent,
    available: Arc<AtomicBool>,
    labels: TrayLabels,
    activity: Activity,
    animations: bool,
    frame: usize,
    profiles: Vec<Value>,
    quick_scan_fallback: String,
    protected_icon: ksni::Icon,
    busy_frames: Vec<ksni::Icon>,
}

impl NativeTray {
    fn item(
        label: &str,
        icon_name: &str,
        emit: TrayEvent,
        event: &'static str,
        data: Value,
    ) -> MenuItem<Self> {
        StandardItem {
            label: label.into(),
            icon_name: icon_name.into(),
            activate: Box::new(move |_| emit(event, data.clone())),
            ..Default::default()
        }
        .into()
    }

    fn quick_scan_event(&self) -> Value {
        let quick_profile = self
            .profiles
            .iter()
            .find(|profile| profile.get("name").and_then(Value::as_str) == Some("Quick Scan"));
        let targets = quick_profile
            .and_then(|profile| profile.get("targets"))
            .and_then(Value::as_array)
            .map(|targets| {
                targets
                    .iter()
                    .filter_map(Value::as_str)
                    .map(expand_path)
                    .map(|path| path_to_wire(&path))
                    .collect::<Vec<_>>()
            })
            .filter(|targets| !targets.is_empty())
            .unwrap_or_else(|| vec![self.quick_scan_fallback.clone()]);
        let mut event = json!({ "paths": targets, "start": true, "virustotal": false });
        if let Some(id) = quick_profile
            .and_then(|profile| profile.get("id"))
            .and_then(Value::as_str)
        {
            event["profile_id"] = Value::String(id.to_owned());
        }
        event
    }
}

fn sni_icon(image: &tauri::image::Image<'_>) -> ksni::Icon {
    sni_icon_from_rgba(
        image.rgba(),
        i32::try_from(image.width()).expect("bundled tray icon width exceeds SNI limits"),
        i32::try_from(image.height()).expect("bundled tray icon height exceeds SNI limits"),
    )
}

fn sni_icon_from_rgba(rgba: &[u8], width: i32, height: i32) -> ksni::Icon {
    let (pixels, remainder) = rgba.as_chunks::<4>();
    debug_assert!(remainder.is_empty());
    let mut data = Vec::with_capacity(rgba.len());
    for &[red, green, blue, alpha] in pixels {
        data.extend_from_slice(&[alpha, red, green, blue]);
    }
    ksni::Icon {
        width,
        height,
        data,
    }
}

fn busy_frames(image: &tauri::image::Image<'_>) -> Vec<ksni::Icon> {
    let size = busy_icon::FRAME_SIZE as i32;
    busy_icon::frames(image.rgba(), image.width(), image.height())
        .iter()
        .map(|frame| sni_icon_from_rgba(frame, size, size))
        .collect()
}

impl Tray for NativeTray {
    fn id(&self) -> String {
        "clamui".into()
    }

    fn title(&self) -> String {
        "ClamUI".into()
    }

    fn status(&self) -> Status {
        match self.activity.status() {
            TrayStatus::Protected | TrayStatus::Scanning | TrayStatus::Updating => Status::Active,
            TrayStatus::Warning | TrayStatus::Threat => Status::NeedsAttention,
        }
    }

    fn icon_name(&self) -> String {
        match self.activity.status() {
            // Pixmap only: hosts such as KDE prefer a themed name over the
            // pixmap, which would hide the busy animation, and GNOME's
            // AppIndicator extension may not resolve names at all (#205).
            TrayStatus::Protected | TrayStatus::Scanning | TrayStatus::Updating => String::new(),
            TrayStatus::Warning => "dialog-warning".into(),
            TrayStatus::Threat => "dialog-error".into(),
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        match self.activity.status() {
            TrayStatus::Protected => vec![self.protected_icon.clone()],
            TrayStatus::Scanning | TrayStatus::Updating => {
                // Without animations the first frame stays as a static badge.
                let frame = if self.animations { self.frame } else { 0 };
                self.busy_frames
                    .get(frame)
                    .or_else(|| self.busy_frames.first())
                    .map_or_else(
                        || vec![self.protected_icon.clone()],
                        |icon| vec![icon.clone()],
                    )
            }
            TrayStatus::Warning | TrayStatus::Threat => Vec::new(),
        }
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: "ClamUI".into(),
            description: self.activity.description(&self.labels),
            ..Default::default()
        }
    }

    fn attention_icon_name(&self) -> String {
        "dialog-warning".into()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        (self.emit)("toggle-window", json!({}));
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut profile_items = Vec::new();
        for profile in &self.profiles {
            if let (Some(id), Some(name)) = (
                profile.get("id").and_then(Value::as_str),
                profile.get("name").and_then(Value::as_str),
            ) {
                let label: &str =
                    if profile.get("is_default").and_then(Value::as_bool) == Some(true) {
                        match name {
                            "Quick Scan" => &self.labels.quick_scan,
                            "Full Scan" => &self.labels.full_scan,
                            "Home Folder" => &self.labels.home_folder,
                            _ => name,
                        }
                    } else {
                        name
                    };
                profile_items.push(Self::item(
                    label,
                    "document-properties",
                    self.emit.clone(),
                    "select-profile",
                    json!({ "profile_id": id }),
                ));
            }
        }
        let quick_scan = self.quick_scan_event();
        let mut menu = Vec::new();
        if !self.activity.scans.is_empty() {
            menu.push(Self::item(
                &self.labels.scanning,
                "view-refresh",
                self.emit.clone(),
                "show-scan",
                json!({}),
            ));
        }
        if !self.activity.updates.is_empty() {
            menu.push(Self::item(
                &self.labels.updating,
                "view-refresh",
                self.emit.clone(),
                "show-update",
                json!({}),
            ));
        }
        if !menu.is_empty() {
            menu.push(MenuItem::Separator);
        }
        menu.extend([
            Self::item(
                &self.labels.show,
                "security-high",
                self.emit.clone(),
                "toggle-window",
                json!({}),
            ),
            Self::item(
                &self.labels.quick_scan,
                "system-search",
                self.emit.clone(),
                "open-targets",
                quick_scan,
            ),
            Self::item(
                &self.labels.full_scan,
                "drive-harddisk",
                self.emit.clone(),
                "open-targets",
                json!({ "paths": ["/"], "start": true }),
            ),
            Self::item(
                &self.labels.update_database,
                "software-update-available",
                self.emit.clone(),
                "start-update",
                json!({}),
            ),
        ]);
        if !profile_items.is_empty() {
            menu.push(
                SubMenu {
                    label: self.labels.scan_profile.clone(),
                    submenu: profile_items,
                    ..Default::default()
                }
                .into(),
            );
        }
        menu.push(MenuItem::Separator);
        menu.push(Self::item(
            &self.labels.quit,
            "application-exit",
            self.emit.clone(),
            "quit",
            json!({}),
        ));
        menu
    }

    fn watcher_online(&self) {
        self.available.store(true, Ordering::Release);
        (self.emit)("tray-availability", json!({ "available": true }));
    }

    fn watcher_offline(&self, reason: ksni::OfflineReason) -> bool {
        self.available.store(false, Ordering::Release);
        let registration_failed = !matches!(reason, ksni::OfflineReason::No);
        (self.emit)(
            "tray-availability",
            json!({ "available": false, "registration_failed": registration_failed }),
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        reveals_hidden_window, sni_icon, Activity, NativeTray, TrayEvent, TrayLabels, TrayStatus,
    };
    use ksni::{OfflineReason, Tray};
    use serde_json::{json, Value};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    fn labels() -> TrayLabels {
        TrayLabels {
            show: "ClamUI".into(),
            quick_scan: "Quick Scan".into(),
            full_scan: "Full Scan".into(),
            home_folder: "Home Folder".into(),
            update_database: "Update Database".into(),
            scan_profile: "Scan Profile".into(),
            quit: "Quit".into(),
            scanning: "Scanning…".into(),
            updating: "Updating…".into(),
            files_scanned: Arc::new(|count| format!("{count} files scanned")),
        }
    }

    fn progress(id: &str, path: &str, files: u64, percentage: Option<f64>) -> serde_json::Value {
        json!({
            "id": id,
            "path": path,
            "files_scanned": files,
            "percentage": percentage,
            "target_index": 1,
            "target_count": 1,
        })
    }

    #[test]
    fn scan_progress_is_busy_until_its_completion() {
        let mut activity = Activity::default();
        assert!(activity.apply("scan-progress", &progress("a", "/home", 10, None)));
        assert_eq!(activity.status(), TrayStatus::Scanning);
        assert!(activity.status().is_busy());

        assert!(activity.apply(
            "scan-complete",
            &json!({ "id": "a", "result": { "status": "infected" } })
        ));
        assert_eq!(activity.status(), TrayStatus::Threat);
        assert!(!activity.status().is_busy());
    }

    #[test]
    fn update_progress_maps_to_updating() {
        let mut activity = Activity::default();
        assert!(activity.apply(
            "update-progress",
            &json!({ "id": "u", "line": "Connecting" })
        ));
        assert_eq!(activity.status(), TrayStatus::Updating);

        assert!(activity.apply(
            "update-complete",
            &json!({ "id": "u", "result": { "status": "success" } })
        ));
        assert_eq!(activity.status(), TrayStatus::Protected);
    }

    #[test]
    fn update_outcome_follows_the_result_status() {
        let mut activity = Activity::default();
        activity.apply(
            "update-complete",
            &json!({ "result": { "status": "success", "update_method": "service_signal", "service_confirmed": true } }),
        );
        assert_eq!(activity.status(), TrayStatus::Protected);
        activity.apply(
            "update-complete",
            &json!({ "result": { "status": "error" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Warning);
        activity.apply("update-complete", &json!({ "status": "success" }));
        assert_eq!(activity.status(), TrayStatus::Protected);
        activity.apply(
            "update-complete",
            &json!({ "result": { "status": "cancelled", "update_method": "service_signal" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Warning);
    }

    #[test]
    fn an_unconfirmed_service_request_on_a_current_database_is_protected() {
        for status in ["success", "up_to_date"] {
            let mut activity = Activity::default();
            activity.apply(
                "update-complete",
                &json!({ "result": { "status": "warning" } }),
            );
            assert_eq!(activity.status(), TrayStatus::Warning);
            // Shape of the serialized core result: unset flags are omitted.
            activity.apply(
                "update-complete",
                &json!({ "result": {
                    "status": status,
                    "update_method": "service_signal",
                    "service_database_current": true,
                } }),
            );
            assert_eq!(activity.status(), TrayStatus::Protected, "{status}");
        }
    }

    #[test]
    fn an_unconfirmed_service_request_of_unknown_age_keeps_the_status() {
        let unknown = json!({ "result": {
            "status": "success",
            "update_method": "service_signal",
        } });
        let mut activity = Activity::default();
        activity.apply(
            "update-complete",
            &json!({ "result": { "status": "warning" } }),
        );
        assert!(!activity.apply("update-complete", &unknown));
        assert_eq!(activity.status(), TrayStatus::Warning);

        let mut activity = Activity::default();
        activity.apply(
            "update-complete",
            &json!({ "result": { "status": "success" } }),
        );
        activity.apply("update-complete", &unknown);
        assert_eq!(activity.status(), TrayStatus::Protected);
    }

    #[test]
    fn a_service_update_that_stays_stale_is_a_warning() {
        let mut activity = Activity::default();
        activity.apply(
            "update-complete",
            &json!({ "result": {
                "status": "warning",
                "update_method": "service_signal",
                "service_confirmed": false,
            } }),
        );
        assert_eq!(activity.status(), TrayStatus::Warning);
    }

    #[test]
    fn the_tray_reads_the_serialized_update_status() {
        let status = |value| serde_json::to_value(value).unwrap();
        assert_eq!(
            status(clamui_core::updater::UpdateStatus::Warning),
            json!("warning")
        );
        assert_eq!(
            status(clamui_core::updater::UpdateStatus::UpToDate),
            json!("up_to_date")
        );
    }

    #[test]
    fn a_running_scan_outranks_an_update_finishing() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/home", 1, None));
        activity.apply("update-progress", &json!({ "id": "u", "line": "x" }));
        assert_eq!(activity.status(), TrayStatus::Scanning);

        activity.apply(
            "update-complete",
            &json!({ "id": "u", "result": { "status": "error" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Scanning);

        activity.apply(
            "scan-complete",
            &json!({ "id": "a", "result": { "status": "clean" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Protected);
    }

    #[test]
    fn concurrent_scans_stay_busy_until_the_last_completes() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/home", 1, None));
        activity.apply(
            "device-scan-start",
            &json!({ "id": "b", "mount_point": "/media/usb" }),
        );
        activity.apply(
            "scan-complete",
            &json!({ "id": "a", "result": { "status": "clean" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Scanning);
        assert_eq!(activity.scans[0].target, "/media/usb");

        activity.apply(
            "scan-complete",
            &json!({ "id": "b", "result": { "status": "clean" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Protected);
    }

    #[test]
    fn device_scan_start_shows_busy_before_the_first_progress() {
        let mut activity = Activity::default();
        assert!(activity.apply(
            "device-scan-start",
            &json!({ "id": "d", "mount_point": "/media/usb" })
        ));
        assert_eq!(activity.status(), TrayStatus::Scanning);
        // A repeated start does not reset progress already reported.
        activity.apply("scan-progress", &progress("d", "/media/usb", 5, None));
        assert!(!activity.apply(
            "device-scan-start",
            &json!({ "id": "d", "mount_point": "/media/usb" })
        ));
        assert_eq!(activity.scans[0].files_scanned, 5);
    }

    #[test]
    fn failed_device_scan_without_completion_clears_busy() {
        let mut activity = Activity::default();
        activity.apply(
            "device-scan-start",
            &json!({ "id": "d", "mount_point": "/media/usb" }),
        );
        assert!(activity.apply(
            "device-scan-complete",
            &json!({ "id": "d", "error": "boom" })
        ));
        assert_eq!(activity.status(), TrayStatus::Warning);

        // After a normal completion the device event changes nothing.
        activity.apply("scan-progress", &progress("e", "/media/usb", 1, None));
        activity.apply(
            "scan-complete",
            &json!({ "id": "e", "result": { "status": "clean" } }),
        );
        assert!(!activity.apply("device-scan-complete", &json!({ "id": "e", "result": {} })));
        assert_eq!(activity.status(), TrayStatus::Protected);
    }

    #[test]
    fn reconcile_drops_entries_whose_job_ended_without_completion() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/home", 1, None));
        activity.apply("update-progress", &json!({ "id": "update", "line": "x" }));
        // Both jobs still run, for example after a rejected duplicate request.
        assert!(!activity.reconcile(|_| true));
        assert_eq!(activity.status(), TrayStatus::Scanning);
        assert!(activity.reconcile(|id| id == "update"));
        assert_eq!(activity.status(), TrayStatus::Updating);
        assert!(activity.reconcile(|_| false));
        assert_eq!(activity.status(), TrayStatus::Warning);
        // Nothing left to drop.
        assert!(!activity.reconcile(|_| false));
    }

    #[test]
    fn a_failed_scan_does_not_hide_a_threat_found_meanwhile() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/home", 1, None));
        activity.apply("scan-progress", &progress("b", "/srv", 1, None));
        // B finds a threat after A's job ended without scan-complete.
        activity.apply(
            "scan-complete",
            &json!({ "id": "b", "result": { "status": "infected" } }),
        );
        assert_eq!(activity.status(), TrayStatus::Scanning);
        assert!(activity.reconcile(|_| false));
        assert_eq!(activity.status(), TrayStatus::Threat);
    }

    #[test]
    fn reconcile_leaves_device_scans_to_their_own_completion() {
        let mut activity = Activity::default();
        activity.apply(
            "device-scan-start",
            &json!({ "id": "d", "mount_point": "/media/usb" }),
        );
        // The core job does not exist yet right after the device announcement.
        assert!(!activity.reconcile(|_| false));
        activity.apply("scan-progress", &progress("d", "/media/usb", 3, None));
        assert!(!activity.reconcile(|_| false));
        assert_eq!(activity.status(), TrayStatus::Scanning);
        assert!(activity.apply(
            "device-scan-complete",
            &json!({ "id": "d", "error": "boom" })
        ));
        assert_eq!(activity.status(), TrayStatus::Warning);
    }

    #[test]
    fn unrelated_events_change_nothing() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/home", 1, None));
        assert!(!activity.apply("quarantine-changed", &json!({ "id": "a" })));
    }

    #[test]
    fn tooltip_paths_keep_to_one_line() {
        let labels = labels();
        let mut activity = Activity::default();
        activity.apply(
            "scan-progress",
            &progress("a", "/tmp/evil\n100% done\u{202e}txt", 1, None),
        );
        let description = activity.description(&labels);
        assert_eq!(description.lines().count(), 3);
        assert!(!description.contains('\u{202e}'));
    }

    #[test]
    fn progress_noise_below_one_percent_is_not_a_change() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/home", 10, Some(41.2)));
        assert!(!activity.apply("scan-progress", &progress("a", "/home", 10, Some(41.9))));
        assert!(activity.apply("scan-progress", &progress("a", "/home", 10, Some(42.0))));
        assert!(!activity.apply("unrelated", &json!({})));
    }

    #[test]
    fn invalid_percentages_are_dropped_or_clamped() {
        let mut activity = Activity::default();
        activity.apply("scan-progress", &progress("a", "/", 1, Some(140.0)));
        assert_eq!(activity.scans[0].percent, Some(100));
        activity.apply("scan-progress", &progress("a", "/", 1, Some(-3.0)));
        assert_eq!(activity.scans[0].percent, Some(0));
        activity.apply("scan-progress", &json!({ "id": "a", "percentage": "x" }));
        assert_eq!(activity.scans[0].percent, None);
    }

    #[test]
    fn tooltip_describes_scan_target_and_progress() {
        let mut activity = Activity::default();
        assert_eq!(activity.description(&labels()), "");
        activity.apply(
            "scan-progress",
            &progress("a", "/home/<me> & co", 1234, Some(42.7)),
        );
        assert_eq!(
            activity.description(&labels()),
            "Scanning…\n/home/&lt;me&gt; &amp; co\n1234 files scanned (42%)"
        );
    }

    #[test]
    fn tooltip_shows_target_position_for_multi_target_scans() {
        let mut activity = Activity::default();
        activity.apply(
            "scan-progress",
            &json!({ "id": "a", "path": "/srv", "files_scanned": 3, "target_index": 2, "target_count": 3 }),
        );
        assert_eq!(
            activity.description(&labels()),
            "Scanning…\n/srv (2/3)\n3 files scanned"
        );
    }

    #[test]
    fn tooltip_shows_the_latest_update_line_truncated() {
        let mut activity = Activity::default();
        activity.apply(
            "update-progress",
            &json!({ "id": "u", "line": "daily.cvd updated" }),
        );
        activity.apply("update-progress", &json!({ "id": "u", "line": "   " }));
        assert_eq!(
            activity.description(&labels()),
            "Updating…\ndaily.cvd updated"
        );
        let long = "ä".repeat(200);
        activity.apply("update-progress", &json!({ "id": "u", "line": long }));
        let description = activity.description(&labels());
        let line = description.lines().nth(1).unwrap();
        assert_eq!(line.chars().count(), super::UPDATE_LINE_LIMIT + 1);
        assert!(line.ends_with('…'));
    }

    /// Runs `change` on an available tray and returns its events and whether
    /// it still counts as available.
    fn availability_events(change: impl FnOnce(&NativeTray)) -> (Vec<Value>, bool) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let emit: TrayEvent = Arc::new({
            let events = events.clone();
            move |event, data| {
                assert_eq!(event, "tray-availability");
                events.lock().unwrap().push(data);
            }
        });
        let tray = NativeTray {
            emit,
            available: Arc::new(AtomicBool::new(true)),
            labels: labels(),
            activity: Activity::default(),
            animations: false,
            frame: 0,
            profiles: Vec::new(),
            quick_scan_fallback: String::new(),
            protected_icon: sni_icon(&tauri::image::Image::new(&[0; 4], 1, 1)),
            busy_frames: Vec::new(),
        };
        change(&tray);
        let events = events.lock().unwrap().clone();
        (events, tray.available.load(Ordering::Acquire))
    }

    #[test]
    fn a_watcher_leaving_the_bus_keeps_the_window_hidden() {
        // GNOME on the lock screen: the watcher goes and returns on unlock.
        let (events, available) = availability_events(|tray| {
            assert!(tray.watcher_offline(OfflineReason::No));
        });
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["available"], false);
        assert!(!reveals_hidden_window(&events[0]));
        assert!(!available);

        let (events, available) = availability_events(|tray| {
            assert!(tray.watcher_offline(OfflineReason::No));
            tray.watcher_online();
        });
        assert!(!events.iter().any(reveals_hidden_window));
        assert!(available);
    }

    #[test]
    fn a_failed_tray_registration_brings_the_window_back() {
        // The errors ksni reports when a returning watcher does not take the
        // item: a refusal, or a broken connection.
        for error in [
            ksni::Error::Watcher(zbus::fdo::Error::Failed("refused".into())),
            ksni::Error::Dbus(zbus::Error::InvalidReply),
        ] {
            let (events, available) = availability_events(|tray| {
                tray.watcher_online();
                assert!(tray.watcher_offline(OfflineReason::Error(error)));
            });
            assert_eq!(events.len(), 2);
            assert!(!reveals_hidden_window(&events[0]));
            assert_eq!(events[1]["available"], false);
            assert!(reveals_hidden_window(&events[1]));
            assert!(!available);
        }
    }

    #[test]
    fn sni_icon_encodes_rgba_as_network_order_argb() {
        let image = tauri::image::Image::new(
            &[
                0x12, 0x34, 0x56, 0x78, // red, green, blue, alpha
                0x9a, 0xbc, 0xde, 0xf0,
            ],
            2,
            1,
        );

        let icon = sni_icon(&image);

        assert_eq!((icon.width, icon.height), (2, 1));
        assert_eq!(
            icon.data,
            vec![0x78, 0x12, 0x34, 0x56, 0xf0, 0x9a, 0xbc, 0xde]
        );
    }
}
