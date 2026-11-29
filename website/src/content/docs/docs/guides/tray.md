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
- **Start in System Tray:** hides ordinary launches after the native SNI item is accepted. Launches with a scan target stay visible.

For direct JSON edits, see [`close_behavior` and `start_minimized`](/docs/reference/configuration/#application-settings).

Verify that your desktop actually shows the icon before relying on background startup. A tray failure does not prevent normal GUI use.

## Tray actions

Right-click the icon to:

- show or hide the window
- run **Quick Scan** or **Full Scan**, or pick a saved profile
- update definitions
- **Quit** (this cancels running scans; hiding the window does not)

The icon is ClamUI's own logo in every package format. Warning, scanning, and threat states use your desktop's status icons.

## Autostart

Enable **Start in System Tray**, then add ClamUI to your desktop's autostart list. For a native install you can copy its desktop entry:

```bash title="Start ClamUI at login"
mkdir -p ~/.config/autostart
cp /usr/share/applications/io.github.linx_systems.ClamUI.desktop ~/.config/autostart/
```

A launch with a file or folder always opens the window. Tray not showing? See [troubleshooting](/docs/troubleshooting/#file-manager-action-or-tray-icon-is-absent). Internals: [architecture](/docs/contributing/architecture/).
