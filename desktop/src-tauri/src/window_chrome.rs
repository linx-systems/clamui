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

/// Smallest main window size in CSS pixels that the frontend layout supports.
pub(crate) const MIN_CSS_SIZE: (f64, f64) = (360.0, 480.0);

/// Native minimum size in GTK units that keeps the page at least
/// [`MIN_CSS_SIZE`]. WebKitGTK zooms the page by the font DPI over 96, so at
/// 120 DPI a 360 unit wide window shows only 288 CSS pixels and the headerbar
/// would cut off the window controls. Smaller or unknown DPI keeps the plain
/// size, since the layout also fits a larger viewport.
pub(crate) fn min_window_size(font_dpi: f64) -> (f64, f64) {
    let dpi = if font_dpi.is_finite() && font_dpi > 96.0 {
        font_dpi
    } else {
        96.0
    };
    (
        (MIN_CSS_SIZE.0 * dpi / 96.0).ceil(),
        (MIN_CSS_SIZE.1 * dpi / 96.0).ceil(),
    )
}

#[cfg(target_os = "linux")]
mod min_size {
    use gtk::prelude::*;

    /// The font DPI WebKitGTK uses for its page zoom: `gtk-xft-dpi` (in
    /// 1024ths) when set, otherwise the screen resolution.
    fn font_dpi(settings: &gtk::Settings) -> f64 {
        let xft = settings.gtk_xft_dpi();
        if xft > 0 {
            return f64::from(xft) / 1024.0;
        }
        gtk::gdk::Screen::default()
            .map(|screen| screen.resolution())
            .filter(|dpi| *dpi > 0.0)
            .unwrap_or(96.0)
    }

    fn apply(window: &tauri::WebviewWindow, settings: &gtk::Settings) {
        let (width, height) = super::min_window_size(font_dpi(settings));
        // Best effort: without the hint the window keeps its earlier minimum.
        let _ = window.set_min_size(Some(tauri::LogicalSize::new(width, height)));
    }

    /// Scales the native minimum size with the font DPI now and whenever the
    /// desktop changes its text scaling.
    pub(crate) fn follow_font_dpi(window: &tauri::WebviewWindow) {
        let Some(settings) = gtk::Settings::default() else {
            return;
        };
        apply(window, &settings);
        let window = window.clone();
        settings.connect_gtk_xft_dpi_notify(move |settings| apply(&window, settings));
    }
}

#[cfg(target_os = "linux")]
pub(crate) use min_size::follow_font_dpi;

#[cfg(target_os = "linux")]
mod window_menu {
    use gtk::prelude::*;
    use std::cell::RefCell;
    use std::time::{Duration, Instant};

    /// How long a secondary click stays usable for the menu request the
    /// frontend sends after its `contextmenu` event.
    const CLICK_LIFETIME: Duration = Duration::from_secs(2);
    /// How far, in GTK units, the position the frontend reports may differ
    /// from the tracked click (rounding between GTK and the webview).
    const POSITION_TOLERANCE: f64 = 3.0;

    /// A point relative to the webview in GTK units, with the webview's size
    /// at that moment.
    struct WebviewPoint {
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    }

    /// The latest mouse button press on the main window.
    struct LastPress {
        event: gtk::gdk::Event,
        button: u32,
        at: Instant,
        /// `None` when the webview or the position in it could not be found.
        position: Option<WebviewPoint>,
    }

    thread_local! {
        // GTK objects live on the main thread only.
        static GESTURES: RefCell<Vec<gtk::GestureMultiPress>> = const { RefCell::new(Vec::new()) };
        static LAST_PRESS: RefCell<Option<LastPress>> = const { RefCell::new(None) };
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

    /// Mouse buttons tracked with a gesture each. GDK numbers the primary,
    /// middle and secondary button 1 to 3 and extra buttons from 8; 4 to 7
    /// arrive as scroll events.
    const TRACKED_BUTTONS: std::ops::RangeInclusive<u32> = 1..=12;

    /// Remembers the latest button press on the main window, without consuming
    /// it. The window manager needs the original input event to open the window
    /// menu, and on Wayland GTK takes the serial of the pointer's latest press,
    /// so only that press can be used. The webview still gets the click, so the
    /// frontend can decide whether it landed on an empty part of the headerbar.
    ///
    /// Each button gets its own gesture: a single gesture for every button
    /// ignores the press of another button while one is held, although GDK
    /// still moves the pointer serial to that press.
    pub(crate) fn track_presses(window: &tauri::WebviewWindow) {
        let Ok(gtk_window) = window.gtk_window() else {
            return;
        };
        let gestures = TRACKED_BUTTONS
            .map(|button| {
                let gesture = gtk::GestureMultiPress::new(&gtk_window);
                gesture.set_button(button);
                gesture.set_propagation_phase(gtk::PropagationPhase::Capture);
                let window = gtk_window.clone();
                gesture.connect_pressed(move |gesture, _, x, y| {
                    record_press(&window, gesture, button, x, y);
                });
                gesture
            })
            .collect();
        GESTURES.with(|slot| *slot.borrow_mut() = gestures);
    }

    /// Stores `gesture`'s current press as the latest one, replacing any
    /// earlier press of any button.
    fn record_press(
        window: &gtk::ApplicationWindow,
        gesture: &gtk::GestureMultiPress,
        button: u32,
        x: f64,
        y: f64,
    ) {
        let event = gesture.last_event(gesture.current_sequence().as_ref());
        let position = find_webview(window.upcast_ref()).and_then(|webview| {
            let (x, y) =
                window.translate_coordinates(&webview, x.round() as i32, y.round() as i32)?;
            let allocation = webview.allocation();
            Some(WebviewPoint {
                x: f64::from(x),
                y: f64::from(y),
                width: f64::from(allocation.width()),
                height: f64::from(allocation.height()),
            })
        });
        // A press without its event still replaces the earlier one, so a
        // stale secondary click is never shown with a newer serial.
        let press = event.map(|event| LastPress {
            event,
            button,
            at: Instant::now(),
            position,
        });
        LAST_PRESS.with(|last| *last.borrow_mut() = press);
    }

    /// Takes the latest press if it is a recent secondary click at the
    /// frontend's position. `x` and `y` are fractions of the viewport, so CSS
    /// pixels and GTK units need not agree (WebKitGTK scales the page with the
    /// system font size). Any other press in between means the request no
    /// longer belongs to the latest press, and nothing is shown.
    fn take_click_at(x: f64, y: f64) -> Option<gtk::gdk::Event> {
        if !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
            return None;
        }
        let press = LAST_PRESS.with(|last| last.borrow_mut().take())?;
        let point = press.position?;
        let matches = press.button == 3
            && press.at.elapsed() <= CLICK_LIFETIME
            && (point.x - x * point.width).abs() <= POSITION_TOLERANCE
            && (point.y - y * point.height).abs() <= POSITION_TOLERANCE;
        matches.then_some(press.event)
    }

    /// Labels for the fallback menu, already translated by the caller.
    pub(crate) struct MenuLabels {
        pub(crate) minimize: String,
        pub(crate) maximize: String,
        pub(crate) restore: String,
        pub(crate) close: String,
    }

    /// Opens the window menu for the secondary click at (`x`, `y`), the
    /// position the frontend saw in its `contextmenu` event as fractions of
    /// the viewport. Matching by position ties the request to its own click.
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
pub(crate) use window_menu::{show_window_menu, track_presses, MenuLabels};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_window_size_keeps_the_css_minimum_at_higher_font_dpi() {
        assert_eq!(min_window_size(96.0), (360.0, 480.0));
        assert_eq!(min_window_size(120.0), (450.0, 600.0));
        assert_eq!(min_window_size(144.0), (540.0, 720.0));
        assert_eq!(min_window_size(100.0), (375.0, 500.0));
        assert_eq!(min_window_size(98.0), (368.0, 490.0));
    }

    #[test]
    fn min_window_size_ignores_lower_or_invalid_font_dpi() {
        assert_eq!(min_window_size(72.0), (360.0, 480.0));
        assert_eq!(min_window_size(0.0), (360.0, 480.0));
        assert_eq!(min_window_size(-1.0), (360.0, 480.0));
        assert_eq!(min_window_size(f64::NAN), (360.0, 480.0));
        assert_eq!(min_window_size(f64::INFINITY), (360.0, 480.0));
    }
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
