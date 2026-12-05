# ClamUI v0.6.2 release notes

ClamUI v0.6.2 fixes the blank Flatpak window on hosts with WOFF fonts, adds window controls, a Restart Now button and a tray busy indicator, makes database update and scan errors easier to understand, and polishes the interface after the dashboard redesign.

## Highlights

- **Blank Flatpak window on hosts with WOFF fonts fixed:** fontconfig 2.17 in the GNOME 51 runtime lists WOFF and WOFF2 fonts (for example from `fonts-katex`) without a family name, which hangs WebKitGTK 2.54. The Flatpak now hides them from fontconfig. ([#361](https://github.com/linx-systems/clamui/issues/361))
- **Window controls and About button:** ClamUI draws its own minimize, maximize and close buttons in the header bar, with a setting to return to the system title bar (on by default on KDE Plasma and tiling window managers). The header bar menu is replaced by an About button. ([#397](https://github.com/linx-systems/clamui/issues/397), [#398](https://github.com/linx-systems/clamui/issues/398))
- **Restart Now:** after a language or title bar change, one button restarts ClamUI. The old window stays open until the new one is ready. ([#400](https://github.com/linx-systems/clamui/issues/400))
- **Tray busy indicator:** the tray icon, tooltip and menu show running scans and database updates. ([#411](https://github.com/linx-systems/clamui/issues/411))
- **Clearer errors:** an unreadable ClamAV database, a failing custom signature source and a freshclam service that did not update the database are now reported with their cause instead of a generic message. ([#172](https://github.com/linx-systems/clamui/issues/172), [#306](https://github.com/linx-systems/clamui/issues/306))
- **Network page:** a table view and a view grouped by program, plus an administrator snapshot of all processes. ([#448](https://github.com/linx-systems/clamui/pull/448))
- **Scanning fixes:** Flatpak daemon scans of files with line breaks or very long paths work again with AppArmor-confined clamd, and existing paths named like CLI subcommands open in the scan view. ([#451](https://github.com/linx-systems/clamui/issues/451), [#379](https://github.com/linx-systems/clamui/issues/379))
- **Interface polish:** modern dropdowns and number fields, focus outlines only where they help, one brand palette with AA contrast, and a helper recheck that offers the matching helper after a failed protected save. ([#396](https://github.com/linx-systems/clamui/issues/396), [#399](https://github.com/linx-systems/clamui/issues/399), [#401](https://github.com/linx-systems/clamui/issues/401))
- **Under the hood:** `chrono` is replaced by `jiff`, new CI checks (cargo-deny, gitleaks, zizmor, axe-core, Lighthouse, cargo-fuzz), and a CycloneDX SBOM with every release.

## Installation and upgrade guidance

All package formats use **host-installed ClamAV**: install `clamscan` and `freshclam`; daemon scans also require `clamd` and `clamdscan`. Flatpak calls the host tools through `flatpak-spawn --host` and does not bundle the ClamAV engine or database. Native builds use GTK 3 and WebKitGTK 4.1; the Flatpak targets GNOME Platform 51.

Download the v0.6.2 package for your architecture from [GitHub Releases](https://github.com/linx-systems/clamui/releases) and verify native packages using the [package-signing guide](https://clamui.com/docs/contributing/signing/). On Debian, install the application and privileged-helper packages matching your architecture and version. Fedora's helper-only RPM does not include the desktop or ClamAV. Protected host settings require a trusted protocol-v4 helper and graphical Polkit authorization.

GitHub Flatpak bundles can be installed directly. Flathub is updated separately, so the version available there can differ from this release for a short time. See the [installation guide](https://clamui.com/docs/installation/) for package names, platform requirements, and upgrade instructions.

For the full list of changes, see the [changelog](https://github.com/linx-systems/clamui/blob/master/CHANGELOG.md).
