---
title: ClamUI and the other ClamAV desktop apps for Linux, compared
description: An honest look at the Linux GUIs for ClamAV in late 2026, what each one does, how you install it, and which ones are still maintained.
date: 2026-12-08
authors: pdzly
cover:
  alt: "ClamUI logo beside a comparison grid of Linux ClamAV desktop apps"
  image: ../../../assets/blog/clamav-gui-comparison.svg
tags:
  - clamav
  - linux
  - comparison
excerpt: ClamTk is no longer maintained, and a handful of apps want to take its place. Here is what each Linux GUI for ClamAV offers today, including ours, and which one fits which desktop.
---

ClamAV itself has no graphical interface. It is a set of command-line tools: `clamscan` and `clamdscan` to scan, `freshclam` to update signatures, and `clamonacc` for on-access scanning. Desktop apps put a window on top of those tools.

For more than a decade the default answer was ClamTk. In March 2024 its author marked it "No longer maintained", and in March 2026 Flathub archived its package as end-of-life. Since then several projects have stepped in. We build one of them, ClamUI, so read this with that in mind. We have tried to keep the table factual and to link our sources.

## The apps in this comparison

- **ClamUI**: our app. Rust and Tauri with a React interface, MIT licensed.
- **ClamTk**: the long-time default. Perl and GTK3. Unmaintained since 2024, still in many distro repositories.
- **ClamAV-GUI**: by Jörg Zopes, C++ and Qt6, the most complete option for KDE Plasma users. Not an official KDE project despite the name.
- **KlamAV (Trinity)**: the KDE 3 era app, kept alive as part of the Trinity Desktop Environment.
- **ClamAV Desktop**: a cross-platform Tauri app, still marked as alpha.
- **ArsenTech ClamAV GUI**: a cross-platform Tauri and React app.
- **KlamAV-Py**: a new Python and Qt6 app, first published in August 2026.

ClamWin is often mentioned too, but it runs on Windows only, and its last release is from 2021.

## Status and installation

| App | Status | Latest release | Toolkit | License | How to install |
| --- | --- | --- | --- | --- | --- |
| ClamUI | Active | 0.6.2 (December 2026) | Rust, Tauri, React | MIT | Flathub, AppImage, `.deb`, Arch `extra` |
| ClamTk | Unmaintained since March 2024 | 6.18 (January 2024) | Perl, GTK3 | GPL or Artistic | Debian, Ubuntu, Fedora, Arch repos; Flathub package archived |
| ClamAV-GUI | Active | 1.5.1 (November 2026) | C++, Qt6 | GPL-3.0 | AUR, or build from source |
| KlamAV (Trinity) | Maintained inside Trinity | R14.1.7 (October 2026) | C++, TQt | GPL-2.0 | Trinity repositories |
| ClamAV Desktop | Alpha | 0.3.24 | Rust, Tauri, TypeScript | AGPL-3.0 | AUR |
| ArsenTech ClamAV GUI | Active | 1.0.7 (October 2026) | Rust, Tauri, React | GPL-3.0 | AppImage, `.deb`, `.rpm` |
| KlamAV-Py | Active, very new | 0.2.1 (December 2026) | Python, PySide6 | GPL-3.0 | AppImage, `.deb`, AUR |

Today ClamUI is the only ClamAV front end on Flathub.

## Features

| | ClamUI | ClamTk | ClamAV-GUI | KlamAV (Trinity) | ClamAV Desktop | ArsenTech | KlamAV-Py |
| --- | --- | --- | --- | --- | --- | --- | --- |
| On-demand scans | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Scheduled scans | Yes (systemd timer or cron) | Yes (cron) | Yes | Yes (cron) | No | Not on Linux yet | Yes |
| Signature updates | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Quarantine | Yes, with hash check on restore | Yes | Yes | Yes | Planned | Yes | Yes |
| On-access scanning (`clamonacc`) | Yes, configured in Preferences | No | Yes | Yes | No | Own file watcher, not `clamonacc` | Own file watcher, not `clamonacc` |
| Scan history and logs | Yes | Yes | Yes | Yes | No | Yes | Yes |
| VirusTotal lookups | Yes | Yes | No | No | No | No | No |
| Tray icon | Yes | No | Yes | Yes | Yes | Yes | Yes |
| Command line | Yes | Basic | No | No | No | Yes | Yes |
| File manager integration | Open files with ClamUI | Nautilus, Nemo, Thunar, Dolphin | Dolphin, Konqueror | Konqueror, Dolphin | No | No | Dolphin |
| Used AI in programming | **Yes, disclosed** | None disclosed | None disclosed | None disclosed | None disclosed | None disclosed | **Yes, disclosed** |

"No" means we could not find the feature in the app's code or documentation as of December 2026. If we got something wrong, [open an issue](https://github.com/linx-systems/clamui/issues) and we will fix the table.

## About the AI row

We added this row because people ask, and because they deserve a straight answer before they install a security tool.

**ClamUI is developed with the help of AI coding assistants, and we say so openly.** KlamAV-Py openly discloses its AI use as well.

"None disclosed" means exactly that: we found no public statement or sign of AI use in the project. It does not prove that no AI was used. Nobody can tell that from the code alone.

What matters more than the tool that wrote a line is what happens to it before it ships. For ClamUI that means public code review on GitHub, automated tests and checks in CI, signed release packages, and an [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/linx-systems/clamui) that anyone can check. The actual detection is done by ClamAV, which ClamUI calls on your system and does not change.

## Which one should you use?

- **You use GNOME or a GTK desktop and want a Flatpak:** ClamUI. It is the only maintained option on Flathub.
- **You use KDE Plasma and like native Qt apps:** ClamAV-GUI is mature and fits in well. ClamUI works on Plasma too.
- **You run the Trinity desktop:** KlamAV is already part of it.
- **You also need the same app on Windows or macOS:** ArsenTech ClamAV GUI or ClamAV Desktop, keeping in mind that the latter is still alpha.
- **You still run ClamTk:** it keeps working with current ClamAV for now, but it gets no fixes. Plan a move before it breaks with a new ClamAV or GTK release.

Whatever you pick, the scanner underneath is the same ClamAV. Our post [How ClamAV works on your desktop](/blog/how-clamav-works-on-your-desktop/) explains what that means, and [Do you need antivirus on Linux?](/blog/do-you-need-antivirus-on-linux/) helps you decide whether you need one at all.

## Sources

- ClamTk: [README and "No longer maintained" notice](https://github.com/dave-theunsub/clamtk/issues/163), [releases](https://github.com/dave-theunsub/clamtk/releases), [Flathub end-of-life](https://github.com/flathub/com.gitlab.davem.ClamTk)
- ClamAV-GUI: [repository](https://github.com/wusel1007/clamav-gui), [AUR](https://aur.archlinux.org/packages/clamav-gui)
- KlamAV: [Trinity repository](https://scm.trinitydesktop.org/gitea/TDE/klamav), [original SourceForge project](https://sourceforge.net/projects/klamav/)
- ClamAV Desktop: [repository](https://github.com/ivangabriele/clamav-desktop)
- ArsenTech ClamAV GUI: [repository](https://github.com/ArsenTech/clamav-gui)
- KlamAV-Py: [repository](https://github.com/gradia64/KlamAV-Py)
- ClamWin: [SourceForge](https://sourceforge.net/projects/clamwin/)
- ClamUI: [repository](https://github.com/linx-systems/clamui), [documentation](/docs/)

All checked on 8 December 2026.
