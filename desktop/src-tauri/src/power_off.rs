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
    collections::HashMap,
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
struct Inner {
    /// Running scans, with the plan of those that were armed.
    running: HashMap<String, Option<Plan>>,
    /// Generation of the countdown that may still power off, if any.
    countdown: Option<u64>,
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
    /// that duplicate, and it must not end the running scan's entry.
    pub fn scan_started(&self, id: &str, plan: Option<Plan>) -> bool {
        match self.lock().running.entry(id.to_owned()) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(plan);
                true
            }
        }
    }

    /// Arms (`Some`) or disarms (`None`) a running scan.
    pub fn set_plan(&self, id: &str, plan: Option<Plan>) -> Result<(), Refusal> {
        match self.lock().running.get_mut(id) {
            Some(slot) => {
                *slot = plan;
                Ok(())
            }
            None => Err(Refusal::NotRunning),
        }
    }

    /// Forgets the scan and returns its plan when it was armed and ended
    /// regularly; otherwise nothing happens after it.
    pub fn scan_finished(&self, id: &str, result: Option<&Value>) -> Option<Plan> {
        let plan = self.lock().running.remove(id).flatten()?;
        result.filter(|result| finished_regularly(result))?;
        Some(plan)
    }

    /// Starts a countdown and returns its generation. A newer countdown
    /// replaces an older one, which then never powers off.
    pub fn start_countdown(&self) -> u64 {
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.lock().countdown = Some(generation);
        generation
    }

    /// Cancels the running countdown. Returns whether one was running.
    pub fn cancel(&self) -> bool {
        self.lock().countdown.take().is_some()
    }

    pub fn is_current(&self, generation: u64) -> bool {
        self.lock().countdown == Some(generation)
    }

    /// Ends the countdown and tells whether it may power off now. Checked and
    /// cleared under one lock, so a cancel either wins entirely or not at all.
    pub fn take_for_power_off(&self, generation: u64) -> bool {
        let mut inner = self.lock();
        if inner.countdown == Some(generation) {
            inner.countdown = None;
            true
        } else {
            false
        }
    }
}

/// Whether a scan result is a regular end: every target was scanned, clean or
/// infected. The aggregate status alone is not enough, because "infected"
/// outranks "cancelled" and "error" there.
pub fn finished_regularly(result: &Value) -> bool {
    let regular = |value: &Value| {
        matches!(
            value.get("status").and_then(Value::as_str),
            Some("clean" | "infected")
        )
    };
    regular(result)
        && result
            .get("per_target_results")
            .and_then(Value::as_array)
            .is_none_or(|targets| targets.iter().all(regular))
}

/// How a countdown ended.
#[derive(Debug, Eq, PartialEq)]
pub enum CountdownOutcome {
    Cancelled,
    PoweredOff,
    Failed(Refusal),
}

/// Counts down from `seconds`, reporting each remaining second, then powers
/// off unless the countdown was cancelled or replaced. `wait` sleeps one
/// second; tests pass their own clock.
pub fn run_countdown(
    state: &PowerOff,
    generation: u64,
    seconds: u64,
    mut tick: impl FnMut(u64),
    mut wait: impl FnMut(Duration),
    power_off: impl FnOnce() -> Result<(), Refusal>,
) -> CountdownOutcome {
    for remaining in (1..=seconds).rev() {
        if !state.is_current(generation) {
            return CountdownOutcome::Cancelled;
        }
        tick(remaining);
        wait(Duration::from_secs(1));
    }
    if !state.take_for_power_off(generation) {
        return CountdownOutcome::Cancelled;
    }
    match power_off() {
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

async fn manager() -> zbus::Result<zbus::Proxy<'static>> {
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

/// Asks logind to power off. Not interactive: an unattended run must not wait
/// on a password prompt.
pub async fn power_off() -> Result<(), Refusal> {
    with_timeout(async {
        manager()
            .await?
            .call::<_, _, ()>("PowerOff", &(false,))
            .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::{Cell, RefCell};

    fn armed(state: &PowerOff, id: &str) {
        assert!(state.scan_started(id, None));
        state.set_plan(id, Some(Plan { quarantine: true })).unwrap();
    }

    #[test]
    fn only_a_scan_that_ended_regularly_is_followed_by_a_power_off() {
        let finished = |result: Value| {
            let state = PowerOff::default();
            armed(&state, "scan-a");
            state.scan_finished("scan-a", Some(&result)).is_some()
        };
        assert!(finished(
            json!({"status": "clean", "per_target_results": [{"status": "clean"}]})
        ));
        assert!(finished(
            json!({"status": "infected", "per_target_results": [{"status": "infected"}, {"status": "clean"}]})
        ));
        assert!(!finished(
            json!({"status": "cancelled", "per_target_results": [{"status": "cancelled"}]})
        ));
        assert!(!finished(
            json!({"status": "error", "per_target_results": [{"status": "error"}]})
        ));
        // Threats outrank a cancel or an error in the aggregate status.
        assert!(!finished(
            json!({"status": "infected", "per_target_results": [{"status": "infected"}, {"status": "cancelled"}]})
        ));
        assert!(!finished(
            json!({"status": "infected", "per_target_results": [{"status": "infected"}, {"status": "error"}]})
        ));

        let state = PowerOff::default();
        armed(&state, "scan-b");
        assert_eq!(
            state.scan_finished("scan-b", None),
            None,
            "a failed request never powers off"
        );
    }

    #[test]
    fn the_option_belongs_to_one_running_scan() {
        let state = PowerOff::default();
        assert_eq!(
            state.set_plan("scan-a", Some(Plan::default())),
            Err(Refusal::NotRunning)
        );

        assert!(state.scan_started("scan-a", None));
        assert!(
            !state.scan_started("scan-a", None),
            "a duplicate id is not a new scan"
        );
        let clean = json!({"status": "clean"});
        assert_eq!(
            state.scan_finished("scan-a", Some(&clean)),
            None,
            "off unless armed"
        );

        armed(&state, "scan-b");
        state.set_plan("scan-b", None).unwrap();
        assert_eq!(
            state.scan_finished("scan-b", Some(&clean)),
            None,
            "disarmed during the scan"
        );

        armed(&state, "scan-c");
        assert_eq!(
            state.scan_finished("scan-c", Some(&clean)),
            Some(Plan { quarantine: true })
        );
        assert_eq!(
            state.scan_finished("scan-c", Some(&clean)),
            None,
            "the next run starts off again"
        );
        assert_eq!(
            state.set_plan("scan-c", Some(Plan::default())),
            Err(Refusal::NotRunning)
        );
    }

    #[test]
    fn a_countdown_reports_every_second_and_then_powers_off() {
        let state = PowerOff::default();
        let generation = state.start_countdown();
        let ticks = RefCell::new(Vec::new());
        let waited = Cell::new(Duration::ZERO);
        let outcome = run_countdown(
            &state,
            generation,
            3,
            |remaining| ticks.borrow_mut().push(remaining),
            |step| waited.set(waited.get() + step),
            || Ok(()),
        );
        assert_eq!(outcome, CountdownOutcome::PoweredOff);
        assert_eq!(*ticks.borrow(), [3, 2, 1]);
        assert_eq!(waited.get(), Duration::from_secs(3));
        assert!(
            !state.cancel(),
            "a finished countdown cannot be cancelled again"
        );
    }

    #[test]
    fn a_cancelled_countdown_never_powers_off() {
        let state = PowerOff::default();
        let generation = state.start_countdown();
        let mut seconds = 0;
        let outcome = run_countdown(
            &state,
            generation,
            COUNTDOWN_SECONDS,
            |_| {},
            |_| {
                seconds += 1;
                if seconds == 10 {
                    assert!(state.cancel());
                }
            },
            || panic!("cancelled countdowns must not power off"),
        );
        assert_eq!(outcome, CountdownOutcome::Cancelled);
    }

    #[test]
    fn a_cancel_in_the_last_second_still_wins() {
        let state = PowerOff::default();
        let generation = state.start_countdown();
        let outcome = run_countdown(
            &state,
            generation,
            1,
            |_| {},
            |_| assert!(state.cancel()),
            || panic!("cancelled countdowns must not power off"),
        );
        assert_eq!(outcome, CountdownOutcome::Cancelled);
    }

    #[test]
    fn a_newer_countdown_replaces_the_older_one() {
        let state = PowerOff::default();
        let older = state.start_countdown();
        let newer = state.start_countdown();
        assert!(!state.take_for_power_off(older));
        assert!(state.take_for_power_off(newer));
    }

    #[test]
    fn a_refused_power_off_is_reported_instead_of_panicking() {
        let state = PowerOff::default();
        let generation = state.start_countdown();
        let outcome = run_countdown(
            &state,
            generation,
            1,
            |_| {},
            |_| {},
            || Err(Refusal::AuthenticationRequired),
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
