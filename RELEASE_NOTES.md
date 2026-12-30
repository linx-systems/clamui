# ClamUI v0.7.0 release notes

ClamUI v0.7.0 adds YARA-X as an optional second scan engine, themes, start at login and shutdown after a scan. It also fixes scheduled scans that were skipped on desktops, the keyring in the Flatpak on Debian 12, and folder exclusions that could hide the scan target.

## Highlights

- **YARA-X engine:** scans you start can check files against YARA Forge rules after ClamAV. It is off by default, shows matches as rule matches with a false-positive notice, and never quarantines them automatically. Scheduled scans use ClamAV only. ([guide](https://clamui.com/docs/guides/yara/), [#655](https://github.com/linx-systems/clamui/issues/655))
- **Themes:** System, Light, Dark, High Contrast and Sepia, plus your own CSS themes. ([guide](https://clamui.com/docs/guides/appearance/), [#559](https://github.com/linx-systems/clamui/issues/559))
- **Start at login and shutdown after a scan:** ClamUI can start in the tray when you log in, and a running scan can shut down the computer when it finishes. ([#651](https://github.com/linx-systems/clamui/pull/651), [#216](https://github.com/linx-systems/clamui/issues/216))
- **VirusTotal:** ClamUI asks before it uploads a file, running requests can be cancelled, request limits can be set, and proxy settings are respected. ([#487](https://github.com/linx-systems/clamui/pull/487), [#488](https://github.com/linx-systems/clamui/pull/488), [#492](https://github.com/linx-systems/clamui/pull/492), [#493](https://github.com/linx-systems/clamui/pull/493))
- **Smaller sidebar:** Dashboard, Scan, Database and Quarantine stay visible, the other views are under **More**. A new button opens the documentation. ([#688](https://github.com/linx-systems/clamui/pull/688))
- **More systems and languages:** an AppImage for 64-bit ARM, a helper package for Arch Linux and Manjaro, a Nix flake for NixOS, and Swedish, Japanese and Turkish translations. ([#195](https://github.com/linx-systems/clamui/issues/195), [#705](https://github.com/linx-systems/clamui/issues/705), [#561](https://github.com/linx-systems/clamui/issues/561))

## Important fixes

- **Scheduled scans:** wireless mice and keyboards no longer count as a laptop battery, which made desktops skip scheduled scans. After an AppImage update, the schedule is repaired the next time ClamUI starts. ([#570](https://github.com/linx-systems/clamui/issues/570), [#572](https://github.com/linx-systems/clamui/issues/572))
- **Exclusions:** a scan target inside a folder named like a default exclusion, for example `build`, was reported as clean with 0 files scanned. Name exclusions now apply only below the target. ([#588](https://github.com/linx-systems/clamui/issues/588))
- **Keyring in the Flatpak:** works again on hosts with an older `xdg-dbus-proxy`, such as Debian 12. Stored VirusTotal keys are found again. ([#494](https://github.com/linx-systems/clamui/issues/494))
- **Fedora:** quarantined files can be restored into `/var/home`, file manager integrations install when `/home` is a symlink, and the Database page works with a root-only `freshclam.conf`. ([#568](https://github.com/linx-systems/clamui/issues/568), [#566](https://github.com/linx-systems/clamui/issues/566), [#549](https://github.com/linx-systems/clamui/issues/549))
- **Confirmations:** deleting old quarantine items and quitting from the tray during a scan now ask first. ([#542](https://github.com/linx-systems/clamui/issues/542), [#581](https://github.com/linx-systems/clamui/issues/581))

## Installation and upgrade guidance

All package formats use **host-installed ClamAV**: install `clamscan` and `freshclam`; daemon scans also require `clamd` and `clamdscan`. Flatpak calls the host tools through `flatpak-spawn --host` and does not bundle the ClamAV engine or database. Native builds use GTK 3 and WebKitGTK 4.1; the Flatpak targets GNOME Platform 51.

Download the v0.7.0 package for your architecture from [GitHub Releases](https://github.com/linx-systems/clamui/releases) and verify it using the [package-signing guide](https://clamui.com/docs/contributing/signing/). On Debian, install the application and privileged-helper packages matching your architecture and version. The Fedora RPM and the Arch Linux package contain only the helper, not the desktop or ClamAV; Arch's own `clamui` package already includes it. Protected host settings require a trusted protocol-v4 helper and graphical Polkit authorization.

If your ClamAV configuration path is a link to a file outside the usual ClamAV locations, ClamUI may show it as unreadable after the update. In that case, select the file the link points to under **Preferences**. ([#694](https://github.com/linx-systems/clamui/issues/694))

GitHub Flatpak bundles can be installed directly. The Flatpak has one new permission, access to `org.freedesktop.login1`, for the optional shutdown after a scan. Flathub is updated separately, so the version available there can differ from this release for a short time. The snaps are not in the Snap Store and do not update themselves. See the [installation guide](https://clamui.com/docs/installation/) for package names, platform requirements, and upgrade instructions.

For the full list of changes, see the [changelog](https://github.com/linx-systems/clamui/blob/master/CHANGELOG.md).
