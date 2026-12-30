<div align="center">

<img src="https://raw.githubusercontent.com/linx-systems/clamui/master/icons/io.github.linx_systems.ClamUI.svg" alt="ClamUI logo" width="140" height="140">

# ClamUI

A modern Linux desktop interface for ClamAV, built with Rust, Tauri, and a React frontend.

[Website](https://clamui.com) · [Documentation](https://clamui.com/docs/) · [Blog](https://clamui.com/blog/) · [Issues](https://github.com/linx-systems/clamui/issues) · [Translate](https://hosted.weblate.org/engage/clamui/) · [Security](SECURITY.md)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/linx-systems/clamui/badge)](https://scorecard.dev/viewer/?uri=github.com/linx-systems/clamui)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17243/badge)](https://www.bestpractices.dev/projects/17243)
[![Translation status](https://hosted.weblate.org/widget/clamui/svg-badge.svg)](https://hosted.weblate.org/engage/clamui/)

[![Flathub](https://flathub.org/api/badge?locale=en)](https://flathub.org/en/apps/io.github.linx_systems.ClamUI)

[![Flathub version](https://img.shields.io/flathub/v/io.github.linx_systems.ClamUI)](https://flathub.org/en/apps/io.github.linx_systems.ClamUI)
[![Flathub installs](https://img.shields.io/flathub/downloads/io.github.linx_systems.ClamUI?label=Flathub%20installs)](https://flathub.org/en/apps/io.github.linx_systems.ClamUI)

<img src="screenshots/main_view.png" alt="ClamUI dashboard showing the scanner status, last scan time, files scanned, threats found and the latest scan result" width="720">

</div>

## Install

ClamUI uses **host** ClamAV in every package format, so install that first:

```bash
sudo apt install clamav clamav-freshclam      # Debian / Ubuntu
sudo dnf install clamav clamav-freshclam      # Fedora
sudo pacman -S clamav                         # Arch Linux
```

Then pick a package:

| Your system | Get ClamUI |
| --- | --- |
| Most desktops | [Flathub](https://flathub.org/apps/io.github.linx_systems.ClamUI) |
| Debian, Ubuntu, Mint, Pop!_OS | `.deb` app + helper pair from the [latest release](https://github.com/linx-systems/clamui/releases/latest) |
| Any distro | `ClamUI-<version>-x86_64.AppImage` (`aarch64` in releases after 0.6.2) from the [latest release](https://github.com/linx-systems/clamui/releases/latest) |
| Fedora | Flathub or AppImage, plus the helper RPM |
| Arch Linux | `sudo pacman -S clamui` from the official [extra repository](https://archlinux.org/packages/extra/x86_64/clamui/); it includes the helper. For Flathub or the AppImage, add the helper package |

```bash
flatpak install --user flathub io.github.linx_systems.ClamUI
```

Verify downloads with the [package-signing guide](https://clamui.com/docs/contributing/signing/). Full steps for every distro: [installation](https://clamui.com/docs/installation/).

## Documentation

- [First scan](https://clamui.com/docs/getting-started/)
- [User guides](https://clamui.com/docs/)
- [Optional YARA-X rules](https://clamui.com/docs/guides/yara/) as a second engine next to ClamAV
- [Troubleshooting](https://clamui.com/docs/troubleshooting/)
- [Development and packaging](https://clamui.com/docs/contributing/development/) · [Contributing](CONTRIBUTING.md)

## Community

Questions, ideas, or just want to chat? Join the [Linx Systems Discord](https://discord.gg/TT4zvgksZC). Bugs and feature requests still go to [GitHub Issues](https://github.com/linx-systems/clamui/issues).

## Translate ClamUI

ClamUI is translated by volunteers on [Weblate](https://hosted.weblate.org/engage/clamui/). You work right in the browser, no programming, Git or source code needed: pick your language, fill in missing strings or improve existing ones. The [translation guide](https://clamui.com/docs/contributing/translating/) explains the conventions.

[![Translation status per language](https://hosted.weblate.org/widget/clamui/multi-auto.svg)](https://hosted.weblate.org/engage/clamui/)

## License

MIT. See [LICENSE](LICENSE).