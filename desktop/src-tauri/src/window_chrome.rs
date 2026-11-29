//! Chooses between ClamUI's own headerbar window controls and the desktop's
//! native title bar.
//!
//! The `system_titlebar` setting is a tri-state: `true` and `false` are explicit
//! user choices, `null` (or a missing key) follows the desktop default computed
//! here. KDE Plasma and tiling window managers keep server-side decorations,
//! because their users expect the native title bar or none at all; every other
//! desktop gets the client-side headerbar.

use serde_json::Value;

const SETTING_KEY: &str = "system_titlebar";

/// Desktop names (as found in `XDG_CURRENT_DESKTOP`, `XDG_SESSION_DESKTOP` or
/// `DESKTOP_SESSION`) whose users expect native decorations.
const NATIVE_DECORATION_DESKTOPS: &[&str] = &[
    "kde",
    "plasma",
    "sway",
    "hyprland",
    "i3",
    "river",
    "niri",
    "bspwm",
    "awesome",
    "qtile",
    "dwm",
    "xmonad",
    "herbstluftwm",
    "leftwm",
    "spectrwm",
    "dwl",
];

/// Variables only set inside a running tiling compositor or window manager.
const TILING_SOCKET_VARIABLES: &[&str] = &[
    "SWAYSOCK",
    "I3SOCK",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "NIRI_SOCKET",
];

/// Whether the desktop described by `env` should get the native title bar by
/// default.
pub(crate) fn desktop_prefers_system_titlebar(env: impl Fn(&str) -> Option<String>) -> bool {
    let named = [
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_DESKTOP",
        "DESKTOP_SESSION",
    ]
    .into_iter()
    .filter_map(&env)
    .flat_map(|value| {
        value
            .split([':', ';'])
            .map(|part| part.trim().to_ascii_lowercase())
            .collect::<Vec<_>>()
    })
    .any(|desktop| NATIVE_DECORATION_DESKTOPS.contains(&desktop.as_str()));
    named
        || TILING_SOCKET_VARIABLES
            .iter()
            .any(|name| env(name).is_some_and(|value| !value.is_empty()))
}

pub(crate) fn desktop_default() -> bool {
    desktop_prefers_system_titlebar(|name| std::env::var(name).ok())
}

/// The effective choice: the user's explicit setting, otherwise the desktop
/// default.
pub(crate) fn use_system_titlebar(settings: &Value, desktop_default: bool) -> bool {
    settings
        .get(SETTING_KEY)
        .and_then(Value::as_bool)
        .unwrap_or(desktop_default)
}

/// Whether a `settings.update` patch touches the title bar choice.
pub(crate) fn patch_changes_titlebar(args: &Value) -> bool {
    args.get(SETTING_KEY).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn gnome_and_unknown_desktops_use_the_headerbar() {
        assert!(!desktop_prefers_system_titlebar(env(&[(
            "XDG_CURRENT_DESKTOP",
            "ubuntu:GNOME"
        )])));
        assert!(!desktop_prefers_system_titlebar(env(&[(
            "XDG_CURRENT_DESKTOP",
            "X-Cinnamon"
        )])));
        assert!(!desktop_prefers_system_titlebar(env(&[])));
    }

    #[test]
    fn kde_and_tiling_window_managers_use_the_system_title_bar() {
        assert!(desktop_prefers_system_titlebar(env(&[(
            "XDG_CURRENT_DESKTOP",
            "KDE"
        )])));
        assert!(desktop_prefers_system_titlebar(env(&[(
            "XDG_CURRENT_DESKTOP",
            "Hyprland"
        )])));
        assert!(desktop_prefers_system_titlebar(env(&[(
            "DESKTOP_SESSION",
            "sway"
        )])));
        assert!(desktop_prefers_system_titlebar(env(&[(
            "SWAYSOCK",
            "/run/user/1000/sway-ipc.sock"
        )])));
        assert!(!desktop_prefers_system_titlebar(env(&[("SWAYSOCK", "")])));
    }

    #[test]
    fn explicit_setting_overrides_the_desktop_default() {
        assert!(use_system_titlebar(
            &json!({ "system_titlebar": true }),
            false
        ));
        assert!(!use_system_titlebar(
            &json!({ "system_titlebar": false }),
            true
        ));
        assert!(use_system_titlebar(
            &json!({ "system_titlebar": null }),
            true
        ));
        assert!(!use_system_titlebar(&json!({}), false));
    }

    #[test]
    fn only_titlebar_patches_trigger_a_decoration_change() {
        assert!(patch_changes_titlebar(&json!({ "system_titlebar": null })));
        assert!(!patch_changes_titlebar(
            &json!({ "close_behavior": "quit" })
        ));
    }
}
