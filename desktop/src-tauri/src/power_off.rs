//! "Shut down when the scan finishes" (#216).
//!
//! The option belongs to one scan run. The runtime tracks running scans, lets
//! the frontend arm or disarm a scan it started, and after a scan that ended
//! regularly moves its threats to quarantine on request, counts down with a
//! cancel button and asks logind to power off. A cancelled or failed scan never
//! powers off, and neither does a countdown that was cancelled or replaced.

use clamui_core::common::sanitize_line;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

/// Seconds between the end of the scan and the power-off request.
pub const COUNTDOWN_SECONDS: u64 = 60;
/// Set to `1` to run the whole flow without powering off (for manual tests).
pub const DRY_RUN_ENV: &str = "CLAMUI_POWER_OFF_DRY_RUN";
const LOGIND_TIMEOUT: Duration = Duration::from_secs(10);

/// What the user chose for one scan run.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub quarantine: bool,
}

/// Reasons the frontend can show in its own words.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum Refusal {
    /// The scan is not running (anymore), or the id is not a scan of this app.
    NotRunning,
    /// logind wants interactive authentication, which nobody gives at night.
    AuthenticationRequired,
    /// logind says power-off is not possible or not allowed.
    NotAllowed,
    /// logind could not be asked; carries a sanitized cause.
    Unavailable(String),
}

#[derive(Default)]
struct Running {
    plan: Option<Plan>,
    /// The user asked to cancel this scan. The core may still return a
    /// regular result when the cancel arrives while it saves the history.
    cancelled: bool,
    /// Scans started before this one started or was armed.
    since: u64,
}

struct Countdown {
    generation: u64,
    scan_id: String,
    /// The dialog with the cancel button confirmed that it shows this one.
    shown: bool,
}

#[derive(Default)]
struct Inner {
    running: HashMap<String, Running>,
    /// Running scans of newly connected devices, which the core starts itself.
    device_scans: HashSet<String>,
    /// How many scans were started; orders starts against arming.
    started: u64,
    /// The countdown that may still power off, if any.
    countdown: Option<Countdown>,
}

/// What follows a finished scan.
#[derive(Debug, Eq, PartialEq)]
pub enum Finished {
    /// Not armed, or the user cancelled the scan.
    Nothing,
    /// Armed, but the scan did not end regularly, so the computer stays on.
    Skipped,
    /// Armed and regular, but the result is not in the history. It exists only
    /// in the window, so the computer stays on.
    Unsaved,
    /// Armed and regular, but another scan started meanwhile or a device scan
    /// still runs, so the computer stays on.
    Busy,
    /// Armed and regular: a countdown with this generation was reserved.
    PowerOff { plan: Plan, generation: u64 },
}

#[derive(Default)]
pub struct PowerOff {
    inner: Mutex<Inner>,
    generation: AtomicU64,
}

impl PowerOff {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Records a scan before the core starts it, so it can be armed at once.
    /// Returns false for an id that is already running; the core refuses
    /// that duplicate, and it must not end the running scan's entry. A new
    /// scan also cancels a running countdown: someone is at the computer.
    pub fn scan_started(&self, id: &str) -> bool {
        let mut inner = self.lock();
        if inner.running.contains_key(id) {
            return false;
        }
        inner.started += 1;
        let since = inner.started;
        inner.running.insert(
            id.to_owned(),
            Running {
                since,
                ..Running::default()
            },
        );
        inner.countdown = None;
        true
    }

    /// The core started to scan a newly connected device. That cancels a
    /// running countdown, because someone just connected the device.
    pub fn device_scan_started(&self, id: &str) {
        let mut inner = self.lock();
        inner.device_scans.insert(id.to_owned());
        inner.countdown = None;
    }

    /// The device scan ended, including its quarantine step.
    pub fn device_scan_finished(&self, id: &str) {
        self.lock().device_scans.remove(id);
    }

    /// Arms (`Some`) or disarms (`None`) a running scan.
    /// Arming again after another scan started is a fresh decision.
    pub fn set_plan(&self, id: &str, plan: Option<Plan>) -> Result<(), Refusal> {
        let mut inner = self.lock();
        let started = inner.started;
        match inner.running.get_mut(id) {
            Some(running) if !running.cancelled => {
                running.plan = plan;
                running.since = started;
                Ok(())
            }
            _ => Err(Refusal::NotRunning),
        }
    }

    /// The user asked to cancel a scan: it never powers off, also when the
    /// cancel comes too late for the core or after its countdown started.
    /// Decided under the same lock as `scan_finished`.
    /// Returns whether the scan was armed.
    pub fn scan_cancelled(&self, id: &str) -> bool {
        let mut inner = self.lock();
        let armed = inner.running.get_mut(id).is_some_and(|running| {
            running.cancelled = true;
            running.plan.take().is_some()
        });
        if inner
            .countdown
            .as_ref()
            .is_some_and(|countdown| countdown.scan_id == id)
        {
            inner.countdown = None;
        }
        armed
    }

    /// Forgets the scan and, when it was armed, not cancelled and ended
    /// regularly, reserves the countdown that follows it. A newer countdown
    /// replaces an older one, which then never powers off.
    pub fn scan_finished(&self, id: &str, result: Option<&Value>) -> Finished {
        let mut inner = self.lock();
        let Some(Running {
            plan: Some(plan),
            cancelled: false,
            since,
        }) = inner.running.remove(id)
        else {
            return Finished::Nothing;
        };
        let Some(result) = result.filter(|result| finished_regularly(result)) else {
            return Finished::Skipped;
        };
        if result
            .get("history_error")
            .is_some_and(|error| !error.is_null())
        {
            return Finished::Unsaved;
        }
        // Decided under the lock that orders scan starts.
        if !inner.running.is_empty() || !inner.device_scans.is_empty() || inner.started > since {
            return Finished::Busy;
        }
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        inner.countdown = Some(Countdown {
            generation,
            scan_id: id.to_owned(),
            shown: false,
        });
        Finished::PowerOff { plan, generation }
    }

    /// The dialog confirms that it shows this countdown and its cancel button.
    pub fn shown(&self, generation: u64) -> bool {
        match self.lock().countdown.as_mut() {
            Some(countdown) if countdown.generation == generation => {
                countdown.shown = true;
                true
            }
            _ => false,
        }
    }

    /// Cancels the countdown with this generation. Returns whether it was
    /// still running; a newer countdown stays untouched.
    pub fn cancel(&self, generation: u64) -> bool {
        let mut inner = self.lock();
        if is(&inner, generation) {
            inner.countdown = None;
            true
        } else {
            false
        }
    }

    /// Cancels the countdown with this generation unless the dialog
    /// confirmed it meanwhile. Returns whether it was cancelled.
    fn cancel_unshown(&self, generation: u64) -> bool {
        let mut inner = self.lock();
        let unshown = inner
            .countdown
            .as_ref()
            .is_some_and(|countdown| countdown.generation == generation && !countdown.shown);
        if unshown {
            inner.countdown = None;
        }
        unshown
    }

    /// `None` once the countdown was cancelled or replaced, otherwise
    /// whether the dialog confirmed it.
    fn state(&self, generation: u64) -> Option<bool> {
        self.lock()
            .countdown
            .as_ref()
            .filter(|countdown| countdown.generation == generation)
            .map(|countdown| countdown.shown)
    }

    /// Ends the countdown and tells whether it may power off now. Checked and
    /// cleared under one lock, so a cancel either wins entirely or not at all.
    fn take_for_power_off(&self, generation: u64) -> bool {
        let mut inner = self.lock();
        let allowed = inner
            .countdown
            .as_ref()
            .is_some_and(|countdown| countdown.generation == generation && countdown.shown);
        if allowed {
            inner.countdown = None;
        }
        allowed
    }
}

fn is(inner: &Inner, generation: u64) -> bool {
    inner
        .countdown
        .as_ref()
        .is_some_and(|countdown| countdown.generation == generation)
}

/// Whether a scan result is a regular end: every target was scanned, clean or
/// infected, without an error. The status alone is not enough, because
/// "infected" outranks "cancelled" and "error" in the aggregate and outranks a
/// failed clamd phase inside one target, which keeps its `error_message`.
pub fn finished_regularly(result: &Value) -> bool {
    let regular = |value: &Value| {
        matches!(
            value.get("status").and_then(Value::as_str),
            Some("clean" | "infected")
        ) && value.get("error_message").is_none_or(Value::is_null)
    };
    regular(result)
        && result
            .get("errors")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
        && result
            .get("per_target_results")
            .and_then(Value::as_array)
            .is_none_or(|targets| targets.iter().all(regular))
}

/// How a countdown ended.
#[derive(Debug, Eq, PartialEq)]
pub enum CountdownOutcome {
    Cancelled,
    /// The dialog never confirmed the countdown, so nobody could cancel it.
    NotShown,
    PoweredOff,
    Failed(Refusal),
}

/// How long the runtime waits for the dialog to confirm a countdown.
pub const SHOW_TIMEOUT: Duration = Duration::from_secs(15);
const SHOW_STEP: Duration = Duration::from_millis(250);

/// Announces the countdown until the dialog confirms it, then counts down
/// from `seconds`, reporting each remaining second, and powers off unless the
/// countdown was cancelled or replaced. Without a confirmation within
/// `SHOW_TIMEOUT` the computer stays on. `wait` sleeps; tests pass their own
/// clock. `prepare` does the slow part, connecting to logind, while a cancel
/// or a new scan can still end the countdown; `power_off` only sends the
/// request.
pub fn run_countdown<T>(
    state: &PowerOff,
    generation: u64,
    seconds: u64,
    mut tick: impl FnMut(u64),
    mut wait: impl FnMut(Duration),
    prepare: impl FnOnce() -> Result<T, Refusal>,
    power_off: impl FnOnce(T) -> Result<(), Refusal>,
) -> CountdownOutcome {
    let mut waited = Duration::ZERO;
    loop {
        match state.state(generation) {
            None => return CountdownOutcome::Cancelled,
            Some(true) => break,
            // A confirmation that arrives just now still counts.
            Some(false) if waited >= SHOW_TIMEOUT && state.cancel_unshown(generation) => {
                return CountdownOutcome::NotShown;
            }
            Some(false) => {
                // Repeated so a dialog that subscribes late still sees it.
                tick(seconds);
                wait(SHOW_STEP);
                waited += SHOW_STEP;
            }
        }
    }
    for remaining in (1..=seconds).rev() {
        if state.state(generation).is_none() {
            return CountdownOutcome::Cancelled;
        }
        tick(remaining);
        wait(Duration::from_secs(1));
    }
    let prepared = prepare();
    if !state.take_for_power_off(generation) {
        return CountdownOutcome::Cancelled;
    }
    match prepared.and_then(power_off) {
        Ok(()) => CountdownOutcome::PoweredOff,
        Err(refusal) => CountdownOutcome::Failed(refusal),
    }
}

pub fn dry_run() -> bool {
    std::env::var(DRY_RUN_ENV).is_ok_and(|value| value == "1")
}

/// Maps logind's `CanPowerOff` answer to whether ClamUI may power off
/// unattended.
pub fn check_answer(answer: &str) -> Result<(), Refusal> {
    match answer {
        "yes" => Ok(()),
        "challenge" => Err(Refusal::AuthenticationRequired),
        _ => Err(Refusal::NotAllowed),
    }
}

fn refusal_from(error: &zbus::Error) -> Refusal {
    if let zbus::Error::MethodError(name, _, _) = error {
        if matches!(
            name.as_str(),
            "org.freedesktop.DBus.Error.AccessDenied"
                | "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"
        ) {
            return Refusal::AuthenticationRequired;
        }
    }
    Refusal::Unavailable(sanitize_line(&error.to_string()))
}

/// A connection to logind that is ready to send the power-off request.
pub type Manager = zbus::Proxy<'static>;

async fn manager() -> zbus::Result<Manager> {
    let connection = zbus::connection::Builder::system()?
        .method_timeout(LOGIND_TIMEOUT)
        .build()
        .await?;
    zbus::Proxy::new_owned(
        connection,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
}

async fn with_timeout<T>(
    future: impl std::future::Future<Output = zbus::Result<T>>,
) -> Result<T, Refusal> {
    tokio::time::timeout(LOGIND_TIMEOUT, future)
        .await
        .map_err(|_| Refusal::Unavailable("logind did not answer in time".to_owned()))?
        .map_err(|error| refusal_from(&error))
}

/// Asks logind whether this session may power off without a password prompt.
pub async fn can_power_off() -> Result<(), Refusal> {
    let answer = with_timeout(async {
        manager()
            .await?
            .call::<_, _, String>("CanPowerOff", &())
            .await
    })
    .await?;
    check_answer(&answer)
}

/// Connects to logind ahead of `power_off`.
pub async fn connect() -> Result<Manager, Refusal> {
    with_timeout(manager()).await
}

/// Asks logind to power off. Not interactive: an unattended run must not wait
/// on a password prompt.
pub async fn power_off(manager: Manager) -> Result<(), Refusal> {
    with_timeout(manager.call::<_, _, ()>("PowerOff", &(false,))).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::{Cell, RefCell};

    fn clean() -> Value {
        json!({"status": "clean", "errors": [], "per_target_results": [{"status": "clean", "error_message": null}]})
    }

    fn armed(state: &PowerOff, id: &str) {
        assert!(state.scan_started(id));
        state.set_plan(id, Some(Plan { quarantine: true })).unwrap();
    }

    /// Arms a scan, finishes it regularly and confirms the dialog.
    fn shown_countdown(state: &PowerOff, id: &str) -> u64 {
        armed(state, id);
        shown_countdown_of(state, id)
    }

    /// Finishes an armed scan regularly and confirms the dialog.
    fn shown_countdown_of(state: &PowerOff, id: &str) -> u64 {
        let Finished::PowerOff { generation, .. } = state.scan_finished(id, Some(&clean())) else {
            panic!("expected a countdown");
        };
        assert!(state.shown(generation));
        generation
    }

    #[test]
    fn another_scan_keeps_the_computer_on() {
        // Started after the armed scan and still running.
        let state = PowerOff::default();
        armed(&state, "scan-a");
        assert!(state.scan_started("scan-b"));
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::Busy
        );

        // Started after the armed scan and already finished.
        let state = PowerOff::default();
        armed(&state, "scan-a");
        assert!(state.scan_started("scan-b"));
        assert_eq!(
            state.scan_finished("scan-b", Some(&clean())),
            Finished::Nothing
        );
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::Busy
        );

        // Started before and still running.
        let state = PowerOff::default();
        assert!(state.scan_started("scan-b"));
        armed(&state, "scan-a");
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::Busy
        );

        // Armed again after the other scan ended: a fresh decision.
        let state = PowerOff::default();
        armed(&state, "scan-a");
        assert!(state.scan_started("scan-b"));
        assert_eq!(
            state.scan_finished("scan-b", Some(&clean())),
            Finished::Nothing
        );
        state
            .set_plan("scan-a", Some(Plan { quarantine: false }))
            .unwrap();
        assert!(matches!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::PowerOff { .. }
        ));
    }

    #[test]
    fn the_timeout_cancels_only_an_unconfirmed_countdown() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        assert!(!state.cancel_unshown(generation));
        assert_eq!(state.state(generation), Some(true));

        armed(&state, "scan-b");
        let Finished::PowerOff { generation, .. } = state.scan_finished("scan-b", Some(&clean()))
        else {
            panic!("expected a countdown");
        };
        assert!(state.cancel_unshown(generation));
        assert!(!state.shown(generation));
    }

    #[test]
    fn only_a_scan_that_ended_regularly_is_followed_by_a_power_off() {
        let finished = |result: Value| {
            let state = PowerOff::default();
            armed(&state, "scan-a");
            state.scan_finished("scan-a", Some(&result))
        };
        assert!(matches!(finished(clean()), Finished::PowerOff { .. }));
        assert!(matches!(
            finished(
                json!({"status": "infected", "per_target_results": [{"status": "infected"}, {"status": "clean"}]})
            ),
            Finished::PowerOff { .. }
        ));
        for result in [
            json!({"status": "cancelled", "per_target_results": [{"status": "cancelled"}]}),
            json!({"status": "error", "per_target_results": [{"status": "error"}]}),
            // Threats outrank a cancel or an error in the aggregate status.
            json!({"status": "infected", "per_target_results": [{"status": "infected"}, {"status": "cancelled"}]}),
            json!({"status": "infected", "per_target_results": [{"status": "infected"}, {"status": "error"}]}),
            // A failed clamd phase inside an infected target keeps its error.
            json!({"status": "infected", "errors": ["clamd failed"], "per_target_results": [{"status": "infected", "error_message": "clamd failed"}]}),
            json!({"status": "infected", "per_target_results": [{"status": "infected", "error_message": "clamd failed"}]}),
        ] {
            assert_eq!(finished(result.clone()), Finished::Skipped, "{result}");
        }

        let state = PowerOff::default();
        armed(&state, "scan-b");
        assert_eq!(
            state.scan_finished("scan-b", None),
            Finished::Skipped,
            "a failed request never powers off"
        );
    }

    #[test]
    fn an_unsaved_result_never_powers_off() {
        let finished = |error: Value| {
            let state = PowerOff::default();
            armed(&state, "scan-a");
            let mut result = clean();
            result["history_error"] = error;
            state.scan_finished("scan-a", Some(&result))
        };
        assert_eq!(finished(json!("disk full")), Finished::Unsaved);
        assert!(matches!(finished(Value::Null), Finished::PowerOff { .. }));
    }

    #[test]
    fn a_running_device_scan_keeps_the_computer_on() {
        let state = PowerOff::default();
        armed(&state, "scan-a");
        state.device_scan_started("device-a");
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::Busy
        );

        // One that ended in time does not block the shutdown.
        armed(&state, "scan-b");
        state.device_scan_finished("device-a");
        let generation = shown_countdown_of(&state, "scan-b");

        // One that starts during the countdown cancels it.
        state.device_scan_started("device-b");
        assert!(!state.take_for_power_off(generation));
    }

    #[test]
    fn a_device_scan_cannot_be_armed() {
        let state = PowerOff::default();
        state.device_scan_started("device-a");
        assert_eq!(
            state.set_plan("device-a", Some(Plan::default())),
            Err(Refusal::NotRunning)
        );
    }

    #[test]
    fn the_option_belongs_to_one_running_scan() {
        let state = PowerOff::default();
        assert_eq!(
            state.set_plan("scan-a", Some(Plan::default())),
            Err(Refusal::NotRunning)
        );

        assert!(state.scan_started("scan-a"));
        assert!(
            !state.scan_started("scan-a"),
            "a duplicate id is not a new scan"
        );
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::Nothing,
            "off unless armed"
        );

        armed(&state, "scan-b");
        state.set_plan("scan-b", None).unwrap();
        assert_eq!(
            state.scan_finished("scan-b", Some(&clean())),
            Finished::Nothing,
            "disarmed during the scan"
        );

        armed(&state, "scan-c");
        assert!(matches!(
            state.scan_finished("scan-c", Some(&clean())),
            Finished::PowerOff {
                plan: Plan { quarantine: true },
                ..
            }
        ));
        assert_eq!(
            state.scan_finished("scan-c", Some(&clean())),
            Finished::Nothing,
            "the next run starts off again"
        );
        assert_eq!(
            state.set_plan("scan-c", Some(Plan::default())),
            Err(Refusal::NotRunning)
        );
    }

    #[test]
    fn a_cancelled_scan_never_powers_off_even_with_a_regular_result() {
        // The cancel arrives while the core saves the history and still
        // returns a clean result.
        let state = PowerOff::default();
        armed(&state, "scan-a");
        state.scan_cancelled("scan-a");
        assert_eq!(
            state.set_plan("scan-a", Some(Plan::default())),
            Err(Refusal::NotRunning),
            "a cancelled scan cannot be armed again"
        );
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean())),
            Finished::Nothing
        );

        // The cancel arrives after the scan finished: it ends its countdown.
        let generation = shown_countdown(&state, "scan-b");
        state.scan_cancelled("scan-b");
        assert_eq!(
            run_countdown(
                &state,
                generation,
                3,
                |_| {},
                |_| {},
                || Ok(()),
                |()| panic!("cancelled")
            ),
            CountdownOutcome::Cancelled
        );
    }

    #[test]
    fn a_new_scan_cancels_a_running_countdown() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        assert!(state.scan_started("scan-b"));
        assert_eq!(
            run_countdown(
                &state,
                generation,
                3,
                |_| {},
                |_| {},
                || Ok(()),
                |()| panic!("cancelled")
            ),
            CountdownOutcome::Cancelled
        );
    }

    #[test]
    fn a_countdown_reports_every_second_and_then_powers_off() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        let ticks = RefCell::new(Vec::new());
        let waited = Cell::new(Duration::ZERO);
        let outcome = run_countdown(
            &state,
            generation,
            3,
            |remaining| ticks.borrow_mut().push(remaining),
            |step| waited.set(waited.get() + step),
            || Ok(()),
            |()| Ok(()),
        );
        assert_eq!(outcome, CountdownOutcome::PoweredOff);
        assert_eq!(*ticks.borrow(), [3, 2, 1]);
        assert_eq!(waited.get(), Duration::from_secs(3));
        assert!(
            !state.cancel(generation),
            "a finished countdown cannot be cancelled again"
        );
    }

    #[test]
    fn the_countdown_starts_only_once_the_dialog_shows_it() {
        let state = PowerOff::default();
        armed(&state, "scan-a");
        let Finished::PowerOff { generation, .. } = state.scan_finished("scan-a", Some(&clean()))
        else {
            panic!("expected a countdown");
        };
        let ticks = RefCell::new(Vec::new());
        let mut waits = 0;
        let outcome = run_countdown(
            &state,
            generation,
            2,
            |remaining| ticks.borrow_mut().push(remaining),
            |_| {
                waits += 1;
                if waits == 3 {
                    assert!(state.shown(generation));
                }
            },
            || Ok(()),
            |()| Ok(()),
        );
        assert_eq!(outcome, CountdownOutcome::PoweredOff);
        // Announced three times with the full time, then counted down.
        assert_eq!(*ticks.borrow(), [2, 2, 2, 2, 1]);
    }

    #[test]
    fn a_countdown_nobody_sees_never_powers_off() {
        let state = PowerOff::default();
        armed(&state, "scan-a");
        let Finished::PowerOff { generation, .. } = state.scan_finished("scan-a", Some(&clean()))
        else {
            panic!("expected a countdown");
        };
        let waited = Cell::new(Duration::ZERO);
        let outcome = run_countdown(
            &state,
            generation,
            COUNTDOWN_SECONDS,
            |_| {},
            |step| waited.set(waited.get() + step),
            || Ok(()),
            |()| panic!("an unseen countdown must not power off"),
        );
        assert_eq!(outcome, CountdownOutcome::NotShown);
        assert_eq!(waited.get(), SHOW_TIMEOUT);
        assert!(!state.shown(generation), "a late dialog cannot revive it");
    }

    #[test]
    fn a_cancelled_countdown_never_powers_off() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        let mut seconds = 0;
        let outcome = run_countdown(
            &state,
            generation,
            COUNTDOWN_SECONDS,
            |_| {},
            |_| {
                seconds += 1;
                if seconds == 10 {
                    assert!(state.cancel(generation));
                }
            },
            || Ok(()),
            |()| panic!("cancelled countdowns must not power off"),
        );
        assert_eq!(outcome, CountdownOutcome::Cancelled);
    }

    #[test]
    fn a_scan_that_starts_while_connecting_to_logind_still_wins() {
        for device in [false, true] {
            let state = PowerOff::default();
            let generation = shown_countdown(&state, "scan-a");
            let outcome = run_countdown(
                &state,
                generation,
                1,
                |_| {},
                |_| {},
                || {
                    if device {
                        state.device_scan_started("scan-b");
                    } else {
                        assert!(state.scan_started("scan-b"));
                    }
                    Ok(())
                },
                |()| panic!("a running scan must not be cut off"),
            );
            assert_eq!(outcome, CountdownOutcome::Cancelled);
        }
    }

    #[test]
    fn a_failed_connection_to_logind_ends_the_countdown() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        let outcome = run_countdown(
            &state,
            generation,
            1,
            |_| {},
            |_| {},
            || Err::<(), _>(Refusal::Unavailable("no bus".to_owned())),
            |()| panic!("nothing to send the request to"),
        );
        assert_eq!(
            outcome,
            CountdownOutcome::Failed(Refusal::Unavailable("no bus".to_owned()))
        );
        assert!(!state.cancel(generation));
    }

    #[test]
    fn a_cancel_in_the_last_second_still_wins() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        let outcome = run_countdown(
            &state,
            generation,
            1,
            |_| {},
            |_| assert!(state.cancel(generation)),
            || Ok(()),
            |()| panic!("cancelled countdowns must not power off"),
        );
        assert_eq!(outcome, CountdownOutcome::Cancelled);
    }

    #[test]
    fn a_cancel_only_ends_the_countdown_it_names() {
        let state = PowerOff::default();
        armed(&state, "scan-a");
        let Finished::PowerOff {
            generation: older, ..
        } = state.scan_finished("scan-a", Some(&clean()))
        else {
            panic!("expected a countdown");
        };
        // The next scan ends the older countdown and brings its own.
        armed(&state, "scan-b");
        let Finished::PowerOff {
            generation: newer, ..
        } = state.scan_finished("scan-b", Some(&clean()))
        else {
            panic!("expected a countdown");
        };
        assert!(!state.shown(older), "the newer countdown replaced it");
        assert!(
            !state.cancel(older),
            "a stale dialog cannot cancel the newer one"
        );
        assert!(state.shown(newer));
        assert!(state.take_for_power_off(newer));
    }

    #[test]
    fn a_refused_power_off_is_reported_instead_of_panicking() {
        let state = PowerOff::default();
        let generation = shown_countdown(&state, "scan-a");
        let outcome = run_countdown(
            &state,
            generation,
            1,
            |_| {},
            |_| {},
            || Ok(()),
            |()| Err(Refusal::AuthenticationRequired),
        );
        assert_eq!(
            outcome,
            CountdownOutcome::Failed(Refusal::AuthenticationRequired)
        );
    }

    #[test]
    fn only_an_unattended_yes_allows_a_power_off() {
        assert_eq!(check_answer("yes"), Ok(()));
        assert_eq!(
            check_answer("challenge"),
            Err(Refusal::AuthenticationRequired)
        );
        assert_eq!(check_answer("no"), Err(Refusal::NotAllowed));
        assert_eq!(check_answer("na"), Err(Refusal::NotAllowed));
    }

    #[test]
    fn logind_errors_become_refusals_with_sanitized_detail() {
        let denied = zbus::Error::MethodError(
            zbus::names::OwnedErrorName::try_from("org.freedesktop.DBus.Error.AccessDenied")
                .unwrap(),
            Some("Permission denied".into()),
            zbus::message::Message::method_call("/", "PowerOff")
                .unwrap()
                .build(&())
                .unwrap(),
        );
        assert_eq!(refusal_from(&denied), Refusal::AuthenticationRequired);
        let Refusal::Unavailable(detail) =
            refusal_from(&zbus::Error::Failure("bus\nclosed\u{1b}[31m".into()))
        else {
            panic!("unexpected refusal");
        };
        assert!(!detail.contains('\n') && !detail.contains('\u{1b}'));
    }

    #[test]
    fn refusals_serialize_to_reason_codes_for_the_frontend() {
        assert_eq!(
            serde_json::to_value(Refusal::AuthenticationRequired).unwrap(),
            json!({"reason": "authentication_required"})
        );
        assert_eq!(
            serde_json::to_value(Refusal::Unavailable("x".into())).unwrap(),
            json!({"reason": "unavailable", "detail": "x"})
        );
    }
}
