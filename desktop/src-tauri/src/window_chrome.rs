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

#[cfg(target_os = "linux")]
mod window_menu {
    use gtk::prelude::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};

    /// How long a secondary click stays usable for the menu request the
    /// frontend sends after its `contextmenu` event.
    const CLICK_LIFETIME: Duration = Duration::from_secs(2);
    /// Recent secondary clicks kept, so a quick second click elsewhere does not
    /// replace the one a pending request belongs to.
    const TRACKED_CLICKS: usize = 4;
    /// How far, in CSS pixels, the frontend's position may differ from the
    /// tracked click (rounding between GTK and the webview).
    const POSITION_TOLERANCE: f64 = 3.0;

    struct TrackedClick {
        event: gtk::gdk::Event,
        at: Instant,
        /// Position relative to the webview, in the same units as the DOM's
        /// `clientX` and `clientY`.
        x: f64,
        y: f64,
    }

    thread_local! {
        // GTK objects live on the main thread only.
        static GESTURE: RefCell<Option<gtk::GestureMultiPress>> = const { RefCell::new(None) };
        static CLICKS: RefCell<VecDeque<TrackedClick>> = const { RefCell::new(VecDeque::new()) };
    }

    /// The webview inside the window. Its origin is the DOM's client origin.
    fn find_webview(widget: &gtk::Widget) -> Option<gtk::Widget> {
        if widget.type_().name() == "WebKitWebView" {
            return Some(widget.clone());
        }
        widget
            .downcast_ref::<gtk::Container>()?
            .children()
            .iter()
            .find_map(find_webview)
    }

    /// Remembers each secondary click on the main window, without consuming it.
    /// The window manager needs the original input event (on Wayland its serial)
    /// to open the window menu, and the webview still gets the click, so the
    /// frontend can decide whether it landed on an empty part of the headerbar.
    pub(crate) fn track_secondary_clicks(window: &tauri::WebviewWindow) {
        let Ok(gtk_window) = window.gtk_window() else {
            return;
        };
        let gesture = gtk::GestureMultiPress::new(&gtk_window);
        gesture.set_button(3);
        gesture.set_propagation_phase(gtk::PropagationPhase::Capture);
        let window = gtk_window.clone();
        gesture.connect_pressed(move |gesture, _, x, y| {
            let Some(event) = gesture.last_event(gesture.current_sequence().as_ref()) else {
                return;
            };
            let (x, y) = find_webview(window.upcast_ref())
                .and_then(|webview| {
                    window.translate_coordinates(&webview, x.round() as i32, y.round() as i32)
                })
                .map_or((x, y), |(x, y)| (f64::from(x), f64::from(y)));
            CLICKS.with(|clicks| {
                let mut clicks = clicks.borrow_mut();
                if clicks.len() == TRACKED_CLICKS {
                    clicks.pop_front();
                }
                clicks.push_back(TrackedClick {
                    event,
                    at: Instant::now(),
                    x,
                    y,
                });
            });
        });
        GESTURE.with(|slot| *slot.borrow_mut() = Some(gesture));
    }

    /// Takes the newest recent click at (`x`, `y`) and drops it together with
    /// everything older, so no later request can reuse them.
    fn take_click_at(x: f64, y: f64) -> Option<gtk::gdk::Event> {
        CLICKS.with(|clicks| {
            let mut clicks = clicks.borrow_mut();
            let index = clicks.iter().rposition(|click| {
                click.at.elapsed() <= CLICK_LIFETIME
                    && (click.x - x).abs() <= POSITION_TOLERANCE
                    && (click.y - y).abs() <= POSITION_TOLERANCE
            })?;
            let click = clicks.drain(..=index).next_back()?;
            Some(click.event)
        })
    }

    /// Labels for the fallback menu, already translated by the caller.
    pub(crate) struct MenuLabels {
        pub(crate) minimize: String,
        pub(crate) maximize: String,
        pub(crate) restore: String,
        pub(crate) close: String,
    }

    /// Opens the window menu for the secondary click at (`x`, `y`), the
    /// position the frontend saw in its `contextmenu` event. Matching by
    /// position ties the request to its own click even when another secondary
    /// click (on a button, for example) arrived in between.
    pub(crate) fn show_window_menu(
        window: &tauri::WebviewWindow,
        labels: MenuLabels,
        x: f64,
        y: f64,
    ) {
        let Some(mut event) = take_click_at(x, y) else {
            return;
        };
        let Ok(gtk_window) = window.gtk_window() else {
            return;
        };
        let shown = gtk_window
            .window()
            .is_some_and(|gdk_window| gdk_window.show_window_menu(&mut event));
        if !shown {
            // X11 window managers without _GTK_SHOW_WINDOW_MENU (Openbox, for
            // example) have no menu to show; offer the basic actions instead.
            show_fallback_menu(&gtk_window, &event, labels);
        }
    }

    /// The fallback menu and its maximize item, built once and reused, so
    /// repeated clicks do not leave menus behind.
    struct FallbackMenu {
        menu: gtk::Menu,
        minimize: gtk::MenuItem,
        maximize: gtk::MenuItem,
        close: gtk::MenuItem,
    }

    thread_local! {
        static FALLBACK_MENU: RefCell<Option<FallbackMenu>> = const { RefCell::new(None) };
    }

    fn build_fallback_menu(gtk_window: &gtk::ApplicationWindow) -> FallbackMenu {
        let menu = gtk::Menu::new();
        let minimize = gtk::MenuItem::new();
        let window = gtk_window.clone();
        minimize.connect_activate(move |_| window.iconify());
        menu.append(&minimize);

        let maximize = gtk::MenuItem::new();
        let window = gtk_window.clone();
        maximize.connect_activate(move |_| {
            if window.is_maximized() {
                window.unmaximize();
            } else {
                window.maximize();
            }
        });
        menu.append(&maximize);

        menu.append(&gtk::SeparatorMenuItem::new());
        let close = gtk::MenuItem::new();
        let window = gtk_window.clone();
        // Goes through delete-event, so ClamUI's close handling still applies.
        close.connect_activate(move |_| window.close());
        menu.append(&close);

        menu.set_attach_widget(Some(gtk_window));
        menu.show_all();
        FallbackMenu {
            menu,
            minimize,
            maximize,
            close,
        }
    }

    fn show_fallback_menu(
        gtk_window: &gtk::ApplicationWindow,
        event: &gtk::gdk::Event,
        labels: MenuLabels,
    ) {
        FALLBACK_MENU.with(|slot| {
            let mut slot = slot.borrow_mut();
            let fallback = slot.get_or_insert_with(|| build_fallback_menu(gtk_window));
            fallback.minimize.set_label(&labels.minimize);
            fallback.maximize.set_label(if gtk_window.is_maximized() {
                &labels.restore
            } else {
                &labels.maximize
            });
            fallback.close.set_label(&labels.close);
            fallback.menu.popup_at_pointer(Some(event));
        });
    }
}

#[cfg(target_os = "linux")]
pub(crate) use window_menu::{show_window_menu, track_secondary_clicks, MenuLabels};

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
}
