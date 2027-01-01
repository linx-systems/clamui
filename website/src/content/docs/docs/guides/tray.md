---
title: Use the system tray
description: Run ClamUI in the background when the desktop supports SNI.
---

The tray is optional. It needs a StatusNotifierItem (SNI) host on your desktop:

| Desktop | Tray support |
| --- | --- |
| KDE Plasma, Cinnamon, MATE, Budgie | Built in |
| GNOME | Install [AppIndicator Support](https://extensions.gnome.org/extension/615/appindicator-support/) |

The tray is built into ClamUI itself, so no GTK or `libdbusmenu` tray library is needed.

## Configure behavior

In **Preferences → Behavior**:

- **When closing window:** choose minimize to tray, quit, or ask. Without a tray, closing quits.
- **Start at Login:** starts ClamUI when you log in. See [autostart](#autostart).
- **Start in System Tray:** hides ordinary launches after the native SNI item is accepted. Launches with a scan target stay visible.

For direct JSON edits, see [`close_behavior` and `start_minimized`](/docs/reference/configuration/#general).

Verify that your desktop actually shows the icon before relying on background startup. A tray failure does not prevent normal GUI use.

If the tray disappears while ClamUI is hidden, for example because you turned off the GNOME extension, start ClamUI again to show the window. Releases up to 0.7.0 show it on their own, which also happens each time GNOME locks the screen or goes to standby ([#711](https://github.com/linx-systems/clamui/issues/711)).

## Tray actions

Right-click the icon to:

- show or hide the window
- run **Quick Scan** or **Full Scan**, or pick a saved profile
- update definitions
- **Quit**. While a scan runs, ClamUI asks first: **Cancel Scan and Quit** stops the scan and then quits. If the scan takes too long to stop, ClamUI stays open. Hiding the window does not stop a scan.

The icon is ClamUI's own logo in every package format. Warning, scanning, and threat states use your desktop's status icons.

## Autostart

Turn on **Preferences → Behavior → Start at Login**. At login ClamUI starts in the tray, also when **Start in System Tray** is off. Without a tray, the window opens.

| Install | How the entry is added |
| --- | --- |
| Debian, RPM, Snap, AppImage, source | ClamUI writes `~/.config/autostart/io.github.linx_systems.ClamUI.desktop` (`$XDG_CONFIG_HOME/autostart` if set). The entry starts the AppImage file, `/snap/bin/clamui` or the full path of the running ClamUI. After moving an AppImage or a source build, turn the switch off and on again. |
| Flatpak | ClamUI asks the desktop through the Background portal, which writes the entry. Some desktops ask for permission first; the switch stays busy until you answer. |

Turning the switch off removes the entry. An entry you copied by hand earlier shows as on and is removed by the switch as well. If your desktop's session settings disabled the entry, the switch shows it as off.

A launch with a file or folder always opens the window. Tray not showing? See [troubleshooting](/docs/troubleshooting/#file-manager-action-or-tray-icon-is-absent). Internals: [architecture](/docs/contributing/architecture/).
