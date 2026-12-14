use clamui_core::common::path_from_wire;
use std::path::{Path, PathBuf};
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

/// The close state. The runtime alone holds it; the window only shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloseState {
    #[default]
    Idle,
    /// The window asks the user to confirm.
    Prompting(CloseIntent),
    /// Confirmed while a scan runs; carried out once the scan has ended.
    Confirmed(CloseIntent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseEvent<'a> {
    /// The window's close button, Alt+F4, or a close without a choice.
    Window,
    /// Quit from the tray or from the app's own menu.
    Quit,
    /// An explicit "minimize" or "quit" from the close dialog.
    Choice(&'a str),
    /// "Cancel Scan and Close", or "Close" once the scan has ended.
    Confirm,
    /// The user dismissed the confirmation.
    Dismiss,
    /// The window gave up on a confirmed close: the scan did not stop in time
    /// or cancelling it failed.
    Abort,
    /// A scan request has returned.
    ScanEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseEffect {
    /// Show the confirmation. `repeat` is set when the window should already
    /// show it; a window that does not has missed a dismissal.
    Prompt {
        intent: CloseIntent,
        repeat: bool,
    },
    Hide,
    Quit,
    /// Confirmed; the close follows once the scan has ended.
    Wait,
    Nothing,
}

#[derive(Debug, Clone, Copy)]
pub struct CloseContext<'a> {
    pub scan_active: bool,
    pub tray_available: bool,
    pub configured: Option<&'a str>,
}

/// The one place that decides a close. A confirmed close is final: further
/// close requests change nothing, except that a Quit raises it to quitting.
pub fn close_step(
    state: CloseState,
    event: CloseEvent<'_>,
    context: CloseContext<'_>,
) -> Result<(CloseState, CloseEffect), String> {
    use CloseEffect as Effect;
    use CloseState::{Confirmed, Idle, Prompting};
    let resolve = |requested: Option<&str>| -> Result<(CloseState, CloseEffect), String> {
        Ok(
            match select_close_action(context.tray_available, context.configured, requested)? {
                CloseAction::Hide => (Idle, Effect::Hide),
                CloseAction::Quit => (Idle, Effect::Quit),
                CloseAction::Prompt => (
                    Prompting(CloseIntent::Close),
                    Effect::Prompt {
                        intent: CloseIntent::Close,
                        repeat: false,
                    },
                ),
            },
        )
    };
    let carry_out = |intent: CloseIntent| match intent {
        CloseIntent::Quit => Ok((Idle, Effect::Quit)),
        CloseIntent::Close => resolve(None),
    };
    match (state, event) {
        (Confirmed(_), CloseEvent::Quit) => Ok((Confirmed(CloseIntent::Quit), Effect::Wait)),
        (Confirmed(_), CloseEvent::Abort) => Ok((Idle, Effect::Nothing)),
        (Confirmed(intent), CloseEvent::ScanEnded) if !context.scan_active => carry_out(intent),
        (Confirmed(_), _) => Ok((state, Effect::Nothing)),
        (_, CloseEvent::Abort | CloseEvent::ScanEnded) => Ok((state, Effect::Nothing)),
        (_, CloseEvent::Dismiss) => Ok((Idle, Effect::Nothing)),
        (_, CloseEvent::Choice(choice)) => resolve(Some(choice)),
        (_, CloseEvent::Quit) if context.scan_active => Ok((
            Prompting(CloseIntent::Quit),
            Effect::Prompt {
                intent: CloseIntent::Quit,
                repeat: false,
            },
        )),
        (_, CloseEvent::Quit) => Ok((Idle, Effect::Quit)),
        (Prompting(intent), CloseEvent::Window) => Ok((
            state,
            Effect::Prompt {
                intent,
                repeat: true,
            },
        )),
        (Prompting(intent), CloseEvent::Confirm) if context.scan_active => {
            Ok((Confirmed(intent), Effect::Wait))
        }
        (Prompting(intent), CloseEvent::Confirm) => carry_out(intent),
        (Idle, CloseEvent::Confirm) => Ok((Idle, Effect::Nothing)),
        (Idle, CloseEvent::Window) if context.scan_active => Ok((
            Prompting(CloseIntent::Close),
            Effect::Prompt {
                intent: CloseIntent::Close,
                repeat: false,
            },
        )),
        (Idle, CloseEvent::Window) => resolve(None),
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

    /// Runs events in order and returns the final state and every effect.
    fn run(steps: &[(CloseEvent<'_>, CloseContext<'_>)]) -> (CloseState, Vec<CloseEffect>) {
        let mut state = CloseState::Idle;
        let mut effects = Vec::new();
        for (event, context) in steps {
            let (next, effect) = close_step(state, *event, *context).unwrap();
            state = next;
            effects.push(effect);
        }
        (state, effects)
    }

    fn prompt(intent: CloseIntent, repeat: bool) -> CloseEffect {
        CloseEffect::Prompt { intent, repeat }
    }

    #[test]
    fn a_running_scan_asks_before_a_window_close_or_a_quit() {
        let (state, effects) = run(&[(CloseEvent::Window, MINIMIZE)]);
        assert_eq!(state, CloseState::Prompting(CloseIntent::Close));
        assert_eq!(effects, [prompt(CloseIntent::Close, false)]);
        let (state, effects) = run(&[(CloseEvent::Quit, MINIMIZE)]);
        assert_eq!(state, CloseState::Prompting(CloseIntent::Quit));
        assert_eq!(effects, [prompt(CloseIntent::Quit, false)]);
    }

    #[test]
    fn quit_without_a_scan_quits_at_once() {
        assert_eq!(run(&[(CloseEvent::Quit, SCAN_OVER)]).1, [CloseEffect::Quit]);
    }

    #[test]
    fn a_quit_during_a_confirmed_close_raises_it_to_quitting_without_a_prompt() {
        // "Minimize to tray": the window is closed during a scan, the close is
        // confirmed, and the tray Quit arrives while the scan still stops.
        let (state, effects) = run(&[
            (CloseEvent::Window, MINIMIZE),
            (CloseEvent::Confirm, MINIMIZE),
            (CloseEvent::Quit, MINIMIZE),
            (CloseEvent::ScanEnded, SCAN_OVER),
        ]);
        assert_eq!(state, CloseState::Idle);
        assert_eq!(
            effects,
            [
                prompt(CloseIntent::Close, false),
                CloseEffect::Wait,
                CloseEffect::Wait,
                CloseEffect::Quit,
            ]
        );
    }

    #[test]
    fn a_confirmed_close_ignores_later_window_closes_and_dismissals() {
        let (state, effects) = run(&[
            (CloseEvent::Quit, MINIMIZE),
            (CloseEvent::Confirm, MINIMIZE),
            (CloseEvent::Dismiss, MINIMIZE),
            (CloseEvent::Window, MINIMIZE),
            (CloseEvent::Choice("minimize"), MINIMIZE),
            (CloseEvent::Confirm, MINIMIZE),
        ]);
        assert_eq!(state, CloseState::Confirmed(CloseIntent::Quit));
        assert!(effects[2..]
            .iter()
            .all(|effect| *effect == CloseEffect::Nothing));
        assert_eq!(
            close_step(state, CloseEvent::ScanEnded, SCAN_OVER).unwrap(),
            (CloseState::Idle, CloseEffect::Quit)
        );
    }

    #[test]
    fn a_confirmed_close_waits_for_the_last_scan() {
        let state = CloseState::Confirmed(CloseIntent::Close);
        assert_eq!(
            close_step(state, CloseEvent::ScanEnded, MINIMIZE).unwrap(),
            (state, CloseEffect::Nothing)
        );
        assert_eq!(
            close_step(state, CloseEvent::ScanEnded, SCAN_OVER).unwrap(),
            (CloseState::Idle, CloseEffect::Hide)
        );
    }

    #[test]
    fn an_aborted_close_leaves_nothing_pending() {
        let (state, _) = run(&[
            (CloseEvent::Quit, MINIMIZE),
            (CloseEvent::Confirm, MINIMIZE),
            (CloseEvent::Abort, MINIMIZE),
        ]);
        assert_eq!(state, CloseState::Idle);
        assert_eq!(
            close_step(state, CloseEvent::Window, SCAN_OVER).unwrap(),
            (CloseState::Idle, CloseEffect::Hide)
        );
    }

    #[test]
    fn a_window_close_during_a_quit_prompt_keeps_the_quit() {
        // Alt+F4 while the Quit confirmation is open, also after the scan ended.
        let (state, effects) = run(&[
            (CloseEvent::Quit, MINIMIZE),
            (CloseEvent::Window, MINIMIZE),
            (CloseEvent::ScanEnded, SCAN_OVER),
            (CloseEvent::Window, SCAN_OVER),
            (CloseEvent::Confirm, SCAN_OVER),
        ]);
        assert_eq!(state, CloseState::Idle);
        assert_eq!(
            effects,
            [
                prompt(CloseIntent::Quit, false),
                prompt(CloseIntent::Quit, true),
                CloseEffect::Nothing,
                prompt(CloseIntent::Quit, true),
                CloseEffect::Quit,
            ]
        );
    }

    #[test]
    fn a_quit_raises_an_open_window_close_prompt() {
        let (state, effects) = run(&[(CloseEvent::Window, MINIMIZE), (CloseEvent::Quit, MINIMIZE)]);
        assert_eq!(state, CloseState::Prompting(CloseIntent::Quit));
        assert_eq!(effects[1], prompt(CloseIntent::Quit, false));
    }

    #[test]
    fn a_dismissed_prompt_returns_to_plain_window_closes() {
        let (state, effects) = run(&[
            (CloseEvent::Quit, MINIMIZE),
            (CloseEvent::Dismiss, MINIMIZE),
            (CloseEvent::ScanEnded, SCAN_OVER),
            (CloseEvent::Window, SCAN_OVER),
        ]);
        assert_eq!(state, CloseState::Idle);
        assert_eq!(effects[3], CloseEffect::Hide);
    }

    #[test]
    fn a_missed_dismissal_is_reported_as_a_repeat_prompt() {
        // The window dropped the Quit, but its dismissal never arrived. The next
        // window close says the prompt should already be open, so the window can
        // send the dismissal again instead of asking the user.
        let (state, effects) = run(&[
            (CloseEvent::Quit, MINIMIZE),
            (CloseEvent::ScanEnded, SCAN_OVER),
            (CloseEvent::Window, SCAN_OVER),
            (CloseEvent::Dismiss, SCAN_OVER),
            (CloseEvent::Window, SCAN_OVER),
        ]);
        assert_eq!(state, CloseState::Idle);
        assert_eq!(effects[2], prompt(CloseIntent::Quit, true));
        assert_eq!(effects[4], CloseEffect::Hide);
    }

    #[test]
    fn a_close_choice_is_carried_out_and_ends_the_prompt() {
        let ask = CloseContext {
            configured: Some("ask"),
            ..SCAN_OVER
        };
        let (state, effects) = run(&[
            (CloseEvent::Window, ask),
            (CloseEvent::Choice("minimize"), ask),
        ]);
        assert_eq!(state, CloseState::Idle);
        assert_eq!(
            effects,
            [prompt(CloseIntent::Close, false), CloseEffect::Hide]
        );
        assert!(close_step(CloseState::Idle, CloseEvent::Choice("later"), ask).is_err());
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
