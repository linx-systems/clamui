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

/// Space a native window frame (title bar and borders drawn by the window
/// manager) takes around the client area, from the outer frame size and the
/// inner window size. Without a frame, or with invalid sizes, it is zero.
pub(crate) fn frame_size(outer: (f64, f64), inner: (f64, f64)) -> (f64, f64) {
    let extra = |outer: f64, inner: f64| {
        let extra = outer - inner;
        if extra.is_finite() && extra > 0.0 {
            extra
        } else {
            0.0
        }
    };
    (extra(outer.0, inner.0), extra(outer.1, inner.1))
}

/// The work area left for the client area once the native frame is drawn
/// around it.
pub(crate) fn client_work_area(work_area: (f64, f64), frame: (f64, f64)) -> (f64, f64) {
    (work_area.0 - frame.0, work_area.1 - frame.1)
}

/// The smallest width and the smallest height among the given work areas.
/// Invalid or empty areas are skipped; `None` when none is left.
pub(crate) fn smallest_work_area(
    areas: impl IntoIterator<Item = (f64, f64)>,
) -> Option<(f64, f64)> {
    areas
        .into_iter()
        .filter(|(width, height)| {
            width.is_finite() && height.is_finite() && *width > 0.0 && *height > 0.0
        })
        .reduce(|a, b| (a.0.min(b.0), a.1.min(b.1)))
}

/// Remembers the minimum size last handed to the window, so frequent
/// configure events only touch the size hints when the result changes.
#[derive(Default)]
pub(crate) struct AppliedMinSize(Option<(f64, f64)>);

impl AppliedMinSize {
    /// Records `size` and reports whether it differs from the last one.
    pub(crate) fn update(&mut self, size: (f64, f64)) -> bool {
        if self.0 == Some(size) {
            return false;
        }
        self.0 = Some(size);
        true
    }
}

/// Caps a native minimum size at the monitor work area, so a large text
/// scale cannot push the window past the visible screen. The page then
/// scrolls inside the smaller viewport. A missing or invalid work area
/// leaves the size unchanged.
pub(crate) fn fit_work_area(size: (f64, f64), work_area: Option<(f64, f64)>) -> (f64, f64) {
    let cap = |value: f64, limit: f64| {
        if limit.is_finite() && limit > 0.0 {
            value.min(limit)
        } else {
            value
        }
    };
    match work_area {
        Some((width, height)) => (cap(size.0, width), cap(size.1, height)),
        None => size,
    }
}

#[cfg(target_os = "linux")]
mod min_size {
    use gtk::prelude::*;
    use std::cell::RefCell;

    thread_local! {
        // GTK objects and their signals live on the main thread only.
        static APPLIED: RefCell<super::AppliedMinSize> = RefCell::new(super::AppliedMinSize::default());
    }

    /// The font DPI WebKitGTK 2.52 uses for its page zoom. Under GTK 3 it
    /// reads the screen resolution first, which includes `GDK_DPI_SCALE`,
    /// and falls back to `gtk-xft-dpi` (in 1024ths).
    fn font_dpi(settings: &gtk::Settings) -> f64 {
        if let Some(dpi) = gtk::gdk::Screen::default()
            .map(|screen| screen.resolution())
            .filter(|dpi| *dpi > 0.0)
        {
            return dpi;
        }
        let xft = settings.gtk_xft_dpi();
        if xft > 0 {
            return f64::from(xft) / 1024.0;
        }
        96.0
    }

    fn is_wayland(display: &gtk::gdk::Display) -> bool {
        display.type_().name() == "GdkWaylandDisplay"
    }

    fn area_size(monitor: &gtk::gdk::Monitor) -> (f64, f64) {
        let area = monitor.workarea();
        (f64::from(area.width()), f64::from(area.height()))
    }

    /// Work area left for the client area, in GTK units.
    ///
    /// On X11 this is the monitor showing the window, and a native title bar
    /// and borders count against it once the window manager reports them.
    ///
    /// Wayland is an approximation: GTK 3 may not send a configure event
    /// when the window enters another output, so the smallest monitor is
    /// used, and the work area is the full monitor. `frame_extents()` equals
    /// the surface size there, so a server-side frame (KDE with the system
    /// title bar) is not subtracted; client-side shadows are already part of
    /// the surface and GDK removes them from the hints it sends.
    fn work_area(window: &tauri::WebviewWindow) -> Option<(f64, f64)> {
        let gdk_window = window.gtk_window().ok()?.window()?;
        let display = gdk_window.display();
        let area = if is_wayland(&display) {
            super::smallest_work_area(
                (0..display.n_monitors())
                    .filter_map(|index| display.monitor(index))
                    .map(|monitor| area_size(&monitor)),
            )?
        } else {
            area_size(&display.monitor_at_window(&gdk_window)?)
        };
        let frame = gdk_window.frame_extents();
        let frame = super::frame_size(
            (f64::from(frame.width()), f64::from(frame.height())),
            (
                f64::from(gdk_window.width()),
                f64::from(gdk_window.height()),
            ),
        );
        Some(super::client_work_area(area, frame))
    }

    fn apply(window: &tauri::WebviewWindow) {
        let Some(settings) = gtk::Settings::default() else {
            return;
        };
        let size = super::fit_work_area(
            super::min_window_size(font_dpi(&settings)),
            work_area(window),
        );
        if !APPLIED.with(|applied| applied.borrow_mut().update(size)) {
            return;
        }
        // Best effort: without the hint the window keeps its earlier minimum.
        let _ = window.set_min_size(Some(tauri::LogicalSize::new(size.0, size.1)));
    }

    /// Scales the native minimum size with the font DPI now and whenever the
    /// desktop changes its text scaling or monitor layout. On X11 it also
    /// follows the window to another monitor and picks up its native frame;
    /// Wayland uses the smallest monitor instead (see `work_area`).
    pub(crate) fn follow_font_dpi(window: &tauri::WebviewWindow) {
        apply(window);
        if let Ok(gtk_window) = window.gtk_window() {
            // The work area is known only once the window is on a monitor.
            let map_window = window.clone();
            gtk_window.connect_map(move |_| apply(&map_window));
            // On X11, moving to another monitor and the window manager adding
            // its frame both arrive as configure events. Wayland may not send
            // one for an output change, which `work_area` covers. `apply` only
            // updates the size hints when the result changes.
            let configure_window = window.clone();
            gtk_window.connect_configure_event(move |_, _| {
                apply(&configure_window);
                // Let GTK handle the event as well.
                false
            });
        }
        if let Some(settings) = gtk::Settings::default() {
            let window = window.clone();
            settings.connect_gtk_xft_dpi_notify(move |_| apply(&window));
        }
        if let Some(screen) = gtk::gdk::Screen::default() {
            let resolution_window = window.clone();
            screen.connect_resolution_notify(move |_| apply(&resolution_window));
            let monitors_window = window.clone();
            screen.connect_monitors_changed(move |_| apply(&monitors_window));
        }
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

    #[test]
    fn the_smallest_monitor_limits_both_dimensions() {
        // A wide but short monitor next to a narrow but tall one.
        assert_eq!(
            smallest_work_area([(1920.0, 1050.0), (1280.0, 1200.0)]),
            Some((1280.0, 1050.0))
        );
        assert_eq!(
            smallest_work_area([(0.0, 600.0), (f64::NAN, 400.0), (1024.0, 768.0)]),
            Some((1024.0, 768.0))
        );
        assert_eq!(smallest_work_area([]), None);
    }

    #[test]
    fn fit_work_area_caps_the_minimum_at_the_visible_screen() {
        // 150 % text scaling on a 1024x600 work area.
        assert_eq!(
            fit_work_area(min_window_size(144.0), Some((1024.0, 600.0))),
            (540.0, 600.0)
        );
        assert_eq!(
            fit_work_area((540.0, 720.0), Some((500.0, 700.0))),
            (500.0, 700.0)
        );
        assert_eq!(
            fit_work_area((450.0, 600.0), Some((1920.0, 1050.0))),
            (450.0, 600.0)
        );
    }

    #[test]
    fn a_native_frame_counts_against_the_work_area() {
        // Metacity title bar of 37 px at 150 % text scale on 1280 x 600.
        let frame = frame_size((540.0, 637.0), (540.0, 600.0));
        assert_eq!(frame, (0.0, 37.0));
        assert_eq!(
            fit_work_area(
                min_window_size(144.0),
                Some(client_work_area((1280.0, 600.0), frame))
            ),
            (540.0, 563.0)
        );
    }

    #[test]
    fn frame_size_is_zero_without_a_frame_or_with_invalid_sizes() {
        assert_eq!(frame_size((450.0, 600.0), (450.0, 600.0)), (0.0, 0.0));
        assert_eq!(frame_size((440.0, 590.0), (450.0, 600.0)), (0.0, 0.0));
        assert_eq!(
            frame_size((f64::NAN, f64::INFINITY), (450.0, 600.0)),
            (0.0, 0.0)
        );
    }

    #[test]
    fn the_minimum_size_is_only_reapplied_when_it_changes() {
        let mut applied = AppliedMinSize::default();
        assert!(applied.update((540.0, 720.0)));
        assert!(!applied.update((540.0, 720.0)));
        // Moving onto a smaller monitor lowers the cap.
        assert!(applied.update((540.0, 600.0)));
        assert!(!applied.update((540.0, 600.0)));
        assert!(applied.update((540.0, 720.0)));
    }

    #[test]
    fn fit_work_area_keeps_the_minimum_without_a_valid_work_area() {
        assert_eq!(fit_work_area((450.0, 600.0), None), (450.0, 600.0));
        assert_eq!(
            fit_work_area((450.0, 600.0), Some((0.0, -1.0))),
            (450.0, 600.0)
        );
        assert_eq!(
            fit_work_area((450.0, 600.0), Some((f64::NAN, f64::INFINITY))),
            (450.0, 600.0)
        );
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
