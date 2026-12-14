use clamui_core::common::path_from_wire;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    Prompt,
    Hide,
    Quit,
}

pub fn decode_open_target(raw: &str, cwd: &Path) -> Result<PathBuf, String> {
    let candidate = path_from_wire(raw)?;
    Ok(if candidate.is_absolute() {
        candidate
    } else {
        cwd.join(candidate)
    })
}

/// Resolves a close without a running scan: an explicit choice wins over the
/// configured close behavior.
pub fn select_close_action(
    tray_available: bool,
    configured: Option<&str>,
    requested: Option<&str>,
) -> Result<CloseAction, String> {
    let choice = requested.or(configured);
    match choice {
        Some("quit") => Ok(CloseAction::Quit),
        Some("minimize") if tray_available => Ok(CloseAction::Hide),
        Some("minimize") => Ok(CloseAction::Quit),
        Some("ask") | None if !tray_available => Ok(CloseAction::Quit),
        Some("ask") | None => Ok(CloseAction::Prompt),
        Some(_) => Err("invalid close choice".to_owned()),
    }
}

/// What a close asks for: the window closed (which may only hide it), or the
/// whole app quits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseIntent {
    Close,
    Quit,
}

/// Names one confirmation the runtime asked for. Answers carry it, so an
/// answer to a prompt that has since been replaced or ended is refused.
pub type PromptId = u64;

/// The close state. The runtime alone holds it; the window only shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloseState {
    #[default]
    Idle,
    /// The window asks the user to confirm.
    Prompting { intent: CloseIntent, id: PromptId },
    /// Confirmed while a scan runs; carried out once the scan has ended,
    /// unless that happens at or after `until`.
    Confirmed {
        intent: CloseIntent,
        id: PromptId,
        until: Instant,
    },
}

/// How long a confirmed close waits for its scan to end. A cancelled scan
/// normally ends within moments; past this, ClamUI stays open and says so.
pub const CLOSE_CONFIRM_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseEvent<'a> {
    /// The window's close button, Alt+F4, or a close without a choice.
    Window,
    /// Quit from the tray or from the app's own menu.
    Quit,
    /// An explicit "minimize" or "quit" from the close dialog.
    Choice(&'a str, PromptId),
    /// "Cancel Scan and Close", or "Close" once the scan has ended.
    Confirm(PromptId),
    /// The user dismissed the confirmation.
    Dismiss(PromptId),
    /// The window gave up on a confirmed close because cancelling the scan
    /// failed.
    Abort(PromptId),
    /// The deadline of a confirmed close has passed.
    Expire(PromptId),
    /// A scan request has returned.
    ScanEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseEffect {
    /// Show the confirmation `id`. A prompt still open is reported again
    /// with the same `id`, so a window that lost it shows it again.
    Prompt {
        intent: CloseIntent,
        id: PromptId,
    },
    Hide,
    Quit,
    /// Newly confirmed: the close follows once the scan has ended. The
    /// caller reports `Expire(id)` at `until`.
    Confirmed {
        id: PromptId,
        until: Instant,
    },
    /// Already confirmed; still waiting for the scan.
    Wait,
    /// The confirmed close ran out of time and was dropped; ClamUI stays open.
    Expired,
    /// The answer named a prompt that is no longer open and was ignored.
    Stale,
    Nothing,
}

#[derive(Debug, Clone, Copy)]
pub struct CloseContext<'a> {
    pub scan_active: bool,
    pub tray_available: bool,
    pub configured: Option<&'a str>,
}

/// The close state and the counter that names its prompts.
#[derive(Debug, Default)]
pub struct CloseMachine {
    state: CloseState,
    last_id: PromptId,
}

impl CloseMachine {
    #[cfg(test)]
    pub fn state(&self) -> CloseState {
        self.state
    }

    /// Whether `id` names the prompt that is open right now, so an answer to
    /// it would be taken.
    pub fn is_open(&self, id: PromptId) -> bool {
        matches!(self.state, CloseState::Prompting { id: open, .. } if open == id)
    }

    pub fn step(
        &mut self,
        event: CloseEvent<'_>,
        context: CloseContext<'_>,
    ) -> Result<CloseEffect, String> {
        self.step_at(event, context, Instant::now())
    }

    /// The one place that decides a close. A confirmed close is final:
    /// further close requests change nothing, except that a Quit raises it to
    /// quitting. Only its deadline, or an abort for it, drops it.
    pub fn step_at(
        &mut self,
        event: CloseEvent<'_>,
        context: CloseContext<'_>,
        now: Instant,
    ) -> Result<CloseEffect, String> {
        use CloseEffect as Effect;
        use CloseState::{Confirmed, Idle, Prompting};
        let fresh = self.last_id + 1;
        let ask = |intent| {
            (
                Prompting { intent, id: fresh },
                Effect::Prompt { intent, id: fresh },
            )
        };
        let resolve = |requested: Option<&str>| -> Result<(CloseState, CloseEffect), String> {
            Ok(
                match select_close_action(context.tray_available, context.configured, requested)? {
                    CloseAction::Hide => (Idle, Effect::Hide),
                    CloseAction::Quit => (Idle, Effect::Quit),
                    CloseAction::Prompt => ask(CloseIntent::Close),
                },
            )
        };
        let carry_out = |intent: CloseIntent| match intent {
            CloseIntent::Quit => Ok((Idle, Effect::Quit)),
            CloseIntent::Close => resolve(None),
        };
        let state = self.state;
        let (next, effect) = match (state, event) {
            (Confirmed { id, until, .. }, CloseEvent::Quit) => (
                Confirmed {
                    intent: CloseIntent::Quit,
                    id,
                    until,
                },
                Effect::Wait,
            ),
            (Confirmed { id, .. }, CloseEvent::Abort(given)) if given == id => {
                (Idle, Effect::Nothing)
            }
            (Confirmed { id, .. }, CloseEvent::Expire(given)) if given == id => {
                (Idle, Effect::Expired)
            }
            // A confirmed close that cannot be carried out must not stay
            // pending: ClamUI stays open and says so.
            // A scan that ends past the deadline is too late, however late
            // the deadline's own report arrives.
            (Confirmed { until, .. }, CloseEvent::ScanEnded) if now >= until => {
                (Idle, Effect::Expired)
            }
            (Confirmed { intent, .. }, CloseEvent::ScanEnded) if !context.scan_active => {
                carry_out(intent).unwrap_or((Idle, Effect::Expired))
            }
            (Confirmed { id, .. }, CloseEvent::Confirm(given)) if given == id => {
                (state, Effect::Wait)
            }
            (
                Idle | Confirmed { .. },
                CloseEvent::Confirm(_) | CloseEvent::Dismiss(_) | CloseEvent::Choice(..),
            ) => {
                if let CloseEvent::Choice(choice, _) = event {
                    select_close_action(context.tray_available, None, Some(choice))?;
                }
                (state, Effect::Stale)
            }
            (Confirmed { .. }, _) => (state, Effect::Nothing),
            (_, CloseEvent::Abort(_) | CloseEvent::Expire(_) | CloseEvent::ScanEnded) => {
                (state, Effect::Nothing)
            }
            (Prompting { id, .. }, CloseEvent::Dismiss(given)) if given == id => {
                (Idle, Effect::Nothing)
            }
            (Prompting { id, .. }, CloseEvent::Choice(choice, given)) if given == id => {
                resolve(Some(choice))?
            }
            (Prompting { intent, id }, CloseEvent::Confirm(given)) if given == id => {
                if context.scan_active {
                    let until = now + CLOSE_CONFIRM_DEADLINE;
                    (
                        Confirmed { intent, id, until },
                        Effect::Confirmed { id, until },
                    )
                } else {
                    carry_out(intent)?
                }
            }
            (Prompting { .. }, CloseEvent::Confirm(_) | CloseEvent::Dismiss(_)) => {
                (state, Effect::Stale)
            }
            (Prompting { .. }, CloseEvent::Choice(choice, _)) => {
                select_close_action(context.tray_available, None, Some(choice))?;
                (state, Effect::Stale)
            }
            (
                Prompting {
                    intent: CloseIntent::Quit,
                    id,
                },
                CloseEvent::Quit,
            ) => (
                state,
                Effect::Prompt {
                    intent: CloseIntent::Quit,
                    id,
                },
            ),
            (_, CloseEvent::Quit) if context.scan_active => ask(CloseIntent::Quit),
            (_, CloseEvent::Quit) => (Idle, Effect::Quit),
            (Prompting { intent, id }, CloseEvent::Window) => {
                (state, Effect::Prompt { intent, id })
            }
            (Idle, CloseEvent::Window) if context.scan_active => ask(CloseIntent::Close),
            (Idle, CloseEvent::Window) => resolve(None)?,
        };
        if let Prompting { id, .. } = next {
            self.last_id = self.last_id.max(id);
        }
        self.state = next;
        Ok(effect)
    }
}

pub fn is_safe_external_url(input: &str) -> Result<Url, String> {
    let url = Url::parse(input).map_err(|_| "invalid URL".to_owned())?;
    match url.scheme() {
        "https" | "http" if url.host_str().is_some() => Ok(url),
        _ => Err("only absolute HTTP(S) URLs may be opened".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_local_file_uris_without_losing_escaped_bytes() {
        let path = decode_open_target("file:///tmp/scan%20target", Path::new("/ignored")).unwrap();
        assert_eq!(path, Path::new("/tmp/scan target"));
    }

    #[test]
    fn refuses_non_local_file_uri_authorities() {
        assert!(decode_open_target("file://example.test/tmp/file", Path::new("/")).is_err());
    }

    #[test]
    fn external_opening_refuses_non_web_schemes() {
        assert!(is_safe_external_url("file:///etc/passwd").is_err());
        assert!(is_safe_external_url("javascript:alert(1)").is_err());
    }

    const MINIMIZE: CloseContext<'static> = CloseContext {
        scan_active: true,
        tray_available: true,
        configured: Some("minimize"),
    };
    const SCAN_OVER: CloseContext<'static> = CloseContext {
        scan_active: false,
        ..MINIMIZE
    };

    /// The moment every test run happens at, so deadlines can be compared.
    fn t0() -> Instant {
        static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *T0.get_or_init(Instant::now)
    }

    /// Runs events in order at `t0()` and returns the machine and every effect.
    fn run(steps: &[(CloseEvent<'_>, CloseContext<'_>)]) -> (CloseMachine, Vec<CloseEffect>) {
        let mut machine = CloseMachine::default();
        let effects = steps
            .iter()
            .map(|(event, context)| machine.step_at(*event, *context, t0()).unwrap())
            .collect();
        (machine, effects)
    }

    fn confirmed(id: PromptId) -> CloseEffect {
        CloseEffect::Confirmed {
            id,
            until: t0() + CLOSE_CONFIRM_DEADLINE,
        }
    }

    fn prompt(intent: CloseIntent, id: PromptId) -> CloseEffect {
        CloseEffect::Prompt { intent, id }
    }

    use CloseEvent::{Abort, Choice, Confirm, Dismiss, Expire, Quit, ScanEnded, Window};

    #[test]
    fn a_running_scan_asks_before_a_window_close_or_a_quit() {
        let (machine, effects) = run(&[(Window, MINIMIZE)]);
        assert_eq!(
            machine.state(),
            CloseState::Prompting {
                intent: CloseIntent::Close,
                id: 1
            }
        );
        assert_eq!(effects, [prompt(CloseIntent::Close, 1)]);
        let (_, effects) = run(&[(Quit, MINIMIZE)]);
        assert_eq!(effects, [prompt(CloseIntent::Quit, 1)]);
    }

    #[test]
    fn quit_without_a_scan_quits_at_once() {
        assert_eq!(run(&[(Quit, SCAN_OVER)]).1, [CloseEffect::Quit]);
    }

    #[test]
    fn a_quit_during_a_confirmed_close_raises_it_to_quitting_without_a_prompt() {
        // "Minimize to tray": the window is closed during a scan, the close is
        // confirmed, and the tray Quit arrives while the scan still stops.
        let (machine, effects) = run(&[
            (Window, MINIMIZE),
            (Confirm(1), MINIMIZE),
            (Quit, MINIMIZE),
            (ScanEnded, SCAN_OVER),
        ]);
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(
            effects,
            [
                prompt(CloseIntent::Close, 1),
                confirmed(1),
                CloseEffect::Wait,
                CloseEffect::Quit,
            ]
        );
    }

    #[test]
    fn a_confirmed_close_ignores_later_window_closes_and_answers() {
        let (mut machine, effects) = run(&[
            (Quit, MINIMIZE),
            (Confirm(1), MINIMIZE),
            (Dismiss(1), MINIMIZE),
            (Window, MINIMIZE),
            (Choice("minimize", 1), MINIMIZE),
            (Confirm(1), MINIMIZE),
        ]);
        assert_eq!(
            machine.state(),
            CloseState::Confirmed {
                intent: CloseIntent::Quit,
                id: 1,
                until: t0() + CLOSE_CONFIRM_DEADLINE,
            }
        );
        assert_eq!(
            effects[2..],
            [
                CloseEffect::Stale,
                CloseEffect::Nothing,
                CloseEffect::Stale,
                CloseEffect::Wait
            ]
        );
        assert_eq!(
            machine.step(ScanEnded, SCAN_OVER).unwrap(),
            CloseEffect::Quit
        );
    }

    #[test]
    fn a_confirmed_close_waits_for_the_last_scan() {
        let (mut machine, _) = run(&[(Window, MINIMIZE), (Confirm(1), MINIMIZE)]);
        assert_eq!(
            machine.step(ScanEnded, MINIMIZE).unwrap(),
            CloseEffect::Nothing
        );
        assert_eq!(
            machine.step(ScanEnded, SCAN_OVER).unwrap(),
            CloseEffect::Hide
        );
        assert_eq!(machine.state(), CloseState::Idle);
    }

    #[test]
    fn an_aborted_close_leaves_nothing_pending() {
        let (mut machine, effects) = run(&[
            (Quit, MINIMIZE),
            (Confirm(1), MINIMIZE),
            (Abort(1), MINIMIZE),
            (Expire(1), MINIMIZE),
        ]);
        assert_eq!(effects[2..], [CloseEffect::Nothing, CloseEffect::Nothing]);
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(machine.step(Window, SCAN_OVER).unwrap(), CloseEffect::Hide);
    }

    #[test]
    fn a_confirmed_close_whose_deadline_passes_returns_to_idle_and_never_closes() {
        // The window lost its abort, or the scan does not stop: the runtime
        // drops the close itself and tells the window, and the scan's late
        // end must not close what the window said stays open.
        let (mut machine, effects) = run(&[
            (Quit, MINIMIZE),
            (Confirm(1), MINIMIZE),
            (Abort(7), MINIMIZE),
            (Expire(1), MINIMIZE),
            (ScanEnded, SCAN_OVER),
        ]);
        assert_eq!(
            effects[2..],
            [
                CloseEffect::Nothing,
                CloseEffect::Expired,
                CloseEffect::Nothing
            ]
        );
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(machine.step(Window, SCAN_OVER).unwrap(), CloseEffect::Hide);
    }

    #[test]
    fn a_confirmed_close_that_cannot_be_carried_out_does_not_stay_pending() {
        let broken = CloseContext {
            configured: Some("later"),
            ..MINIMIZE
        };
        let (mut machine, _) = run(&[(Window, MINIMIZE), (Confirm(1), MINIMIZE)]);
        let scan_over = CloseContext {
            scan_active: false,
            ..broken
        };
        assert_eq!(
            machine.step(ScanEnded, scan_over).unwrap(),
            CloseEffect::Expired
        );
        assert_eq!(machine.state(), CloseState::Idle);
    }

    #[test]
    fn a_scan_that_ends_after_the_deadline_never_closes_even_before_its_report() {
        // The deadline's own report is late; the scan's end checks the time
        // itself.
        let (mut machine, _) = run(&[(Quit, MINIMIZE), (Confirm(1), MINIMIZE)]);
        let late = t0() + CLOSE_CONFIRM_DEADLINE;
        assert_eq!(
            machine.step_at(ScanEnded, SCAN_OVER, late).unwrap(),
            CloseEffect::Expired
        );
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(
            machine.step_at(Expire(1), SCAN_OVER, late).unwrap(),
            CloseEffect::Nothing
        );
    }

    #[test]
    fn a_scan_that_ends_just_before_the_deadline_still_closes() {
        let (mut machine, _) = run(&[(Quit, MINIMIZE), (Confirm(1), MINIMIZE)]);
        let almost = t0() + CLOSE_CONFIRM_DEADLINE - Duration::from_millis(1);
        assert_eq!(
            machine.step_at(ScanEnded, SCAN_OVER, almost).unwrap(),
            CloseEffect::Quit
        );
    }

    #[test]
    fn only_the_open_prompt_is_open_for_answers() {
        // A remembered choice is saved only for the open prompt.
        let (mut machine, _) = run(&[(Window, MINIMIZE)]);
        assert!(machine.is_open(1));
        assert!(!machine.is_open(2));
        machine.step(Quit, MINIMIZE).unwrap();
        assert!(!machine.is_open(1));
        assert!(machine.is_open(2));
        machine.step(Confirm(2), MINIMIZE).unwrap();
        assert!(!machine.is_open(2));
    }

    #[test]
    fn a_lost_dismissal_resent_on_the_next_close_ends_the_quit_prompt() {
        // Keep Scanning was lost; the window resends it for the prompt the
        // runtime reports again, then passes the window close on.
        let (machine, effects) = run(&[
            (Quit, MINIMIZE),
            (ScanEnded, SCAN_OVER),
            (Window, SCAN_OVER),
            (Dismiss(1), SCAN_OVER),
            (Window, SCAN_OVER),
        ]);
        assert_eq!(effects[2], prompt(CloseIntent::Quit, 1));
        assert_eq!(effects[3..], [CloseEffect::Nothing, CloseEffect::Hide]);
        assert_eq!(machine.state(), CloseState::Idle);
    }

    #[test]
    fn a_deadline_of_an_older_confirmation_leaves_a_newer_one() {
        let (mut machine, _) = run(&[
            (Quit, MINIMIZE),
            (Confirm(1), MINIMIZE),
            (Abort(1), MINIMIZE),
            (Quit, MINIMIZE),
            (Confirm(2), MINIMIZE),
        ]);
        assert_eq!(
            machine.step(Expire(1), MINIMIZE).unwrap(),
            CloseEffect::Nothing
        );
        assert_eq!(
            machine.step(ScanEnded, SCAN_OVER).unwrap(),
            CloseEffect::Quit
        );
    }

    #[test]
    fn a_window_close_during_a_confirmation_reports_the_same_prompt() {
        // Alt+F4 while "Cancel Scan and Close" is on its way: the window sees
        // the prompt it is confirming and ignores it, and the confirmation
        // still lands.
        let (machine, effects) = run(&[
            (Quit, MINIMIZE),
            (Window, MINIMIZE),
            (Confirm(1), MINIMIZE),
            (ScanEnded, SCAN_OVER),
        ]);
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(
            effects,
            [
                prompt(CloseIntent::Quit, 1),
                prompt(CloseIntent::Quit, 1),
                confirmed(1),
                CloseEffect::Quit,
            ]
        );
    }

    #[test]
    fn a_window_close_during_a_quit_prompt_keeps_the_quit() {
        let (machine, effects) = run(&[
            (Quit, MINIMIZE),
            (Window, MINIMIZE),
            (ScanEnded, SCAN_OVER),
            (Quit, SCAN_OVER),
            (Confirm(1), SCAN_OVER),
        ]);
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(
            effects,
            [
                prompt(CloseIntent::Quit, 1),
                prompt(CloseIntent::Quit, 1),
                CloseEffect::Nothing,
                prompt(CloseIntent::Quit, 1),
                CloseEffect::Quit,
            ]
        );
    }

    #[test]
    fn a_quit_replaces_an_open_window_close_prompt() {
        let (mut machine, effects) = run(&[(Window, MINIMIZE), (Quit, MINIMIZE)]);
        assert_eq!(effects[1], prompt(CloseIntent::Quit, 2));
        // Answers to the replaced prompt are refused.
        assert_eq!(
            machine.step(Dismiss(1), MINIMIZE).unwrap(),
            CloseEffect::Stale
        );
        assert_eq!(
            machine.step(Confirm(1), MINIMIZE).unwrap(),
            CloseEffect::Stale
        );
        assert_eq!(
            machine.state(),
            CloseState::Prompting {
                intent: CloseIntent::Quit,
                id: 2
            }
        );
    }

    #[test]
    fn a_dismissed_prompt_returns_to_plain_window_closes() {
        let (machine, effects) = run(&[
            (Quit, MINIMIZE),
            (Dismiss(1), MINIMIZE),
            (ScanEnded, SCAN_OVER),
            (Window, SCAN_OVER),
        ]);
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(effects[3], CloseEffect::Hide);
    }

    #[test]
    fn a_lost_dismissal_reports_the_same_prompt_again() {
        let (machine, effects) = run(&[
            (Quit, MINIMIZE),
            (ScanEnded, SCAN_OVER),
            (Window, SCAN_OVER),
        ]);
        assert_eq!(effects[2], prompt(CloseIntent::Quit, 1));
        assert_eq!(
            machine.state(),
            CloseState::Prompting {
                intent: CloseIntent::Quit,
                id: 1
            }
        );
    }

    #[test]
    fn every_new_prompt_gets_a_new_id() {
        let (_, effects) = run(&[(Quit, MINIMIZE), (Dismiss(1), MINIMIZE), (Window, MINIMIZE)]);
        assert_eq!(effects[2], prompt(CloseIntent::Close, 2));
    }

    #[test]
    fn a_close_choice_is_carried_out_and_ends_the_prompt() {
        let ask = CloseContext {
            configured: Some("ask"),
            ..SCAN_OVER
        };
        let (mut machine, effects) = run(&[(Window, ask), (Choice("minimize", 1), ask)]);
        assert_eq!(machine.state(), CloseState::Idle);
        assert_eq!(effects, [prompt(CloseIntent::Close, 1), CloseEffect::Hide]);
        assert!(machine.step(Choice("later", 1), ask).is_err());
        assert_eq!(
            machine.step(Choice("quit", 1), ask).unwrap(),
            CloseEffect::Stale
        );
    }

    #[test]
    fn minimize_requires_a_registered_tray_host() {
        assert_eq!(
            select_close_action(false, Some("minimize"), None).unwrap(),
            CloseAction::Quit
        );
    }

    #[test]
    fn default_close_quits_when_no_tray_host_exists() {
        assert_eq!(
            select_close_action(false, None, None).unwrap(),
            CloseAction::Quit
        );
    }
}
