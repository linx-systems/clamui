# Contributing to ClamUI

Thanks for contributing. Report bugs and feature requests in [GitHub Issues](https://github.com/linx-systems/clamui/issues); report vulnerabilities privately through [SECURITY.md](SECURITY.md), never a public issue.

Read the canonical contributor guides before starting:

- [Development and packaging](https://clamui.com/docs/contributing/development/)
- [Rust/Tauri architecture and tray design](https://clamui.com/docs/contributing/architecture/)
- [Translation](https://clamui.com/docs/contributing/translating/), in the browser on [Weblate](https://hosted.weblate.org/engage/clamui/)
- [Package signing](https://clamui.com/docs/contributing/signing/)
- [Releasing](RELEASING.md), the checklist every release follows
- [Security policy](https://clamui.com/docs/contributing/security/)
- [Code of conduct](CODE_OF_CONDUCT.md)

Keep pull requests focused and include the tests and documentation needed for the change. The application is Rust core code plus the Tauri/React desktop; do not add a Python application or tray-runtime dependency. Preserve host ClamAV and the authenticated privileged-helper boundary.

Licensing follows [REUSE](https://reuse.software/): `REUSE.toml` declares MIT for all files. If you add or adapt third-party material (an asset, an icon, a text), keep its original copyright and license: add an entry with `precedence = "override"` to `REUSE.toml` (or SPDX snippet tags for a few embedded lines) and its license text to `LICENSES/`, and credit the source where the license requires it. CI runs `reuse lint`.

Install the repository hooks before contributing:

```bash
./scripts/hooks/install-hooks.sh
```

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).