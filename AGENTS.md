# ClamUI contributor guide

ClamUI is a Linux desktop frontend for **host-installed ClamAV**. The production application is Rust: a headless core, a Tauri 2 native runtime, and a React/TypeScript frontend. Preserve the public desktop, AppStream, and Flatpak ID `io.github.linx_systems.ClamUI`, persisted user data, and the `clamui` command family. Tauri's private bundle identifier is `io.github.linx-systems.ClamUI`; do not substitute it into public identity assets.

## Security first

Security takes precedence over convenience, performance, and package size.

- **Least privilege:** define explicit capabilities in `desktop/src-tauri/capabilities/` for each window or webview and select them in `tauri.conf.json`. Grant only required permissions; do not use broad default permission sets or wildcard grants.
- **CSP and navigation:** keep a restrictive CSP in `desktop/src-tauri/tauri.conf.json`, with `script-src`, `connect-src`, and other directives limited to required sources. Avoid `unsafe-inline` and `unsafe-eval`; reject untrusted webview/window navigation.
- **IPC trust boundary:** treat all frontend arguments as untrusted. Validate every argument in Rust before dispatch or side effects, including operation IDs, paths, URLs, and value bounds; sanitize untrusted text before display or logging. Frontend checks are not authorization.
- **Scoped native access:** scope filesystem, shell, and network plugin permissions narrowly. Custom commands must enforce their own allowlists and operation ownership. Keep native opening, exports, clipboard actions, and external URLs tied to explicit user requests; prefer maintained, scoped Tauri plugins where they fit the existing core and privileged-helper boundaries.
- **Isolation:** prefer Tauri's isolation pattern when frontend dependencies expand the attack surface; it supplements rather than replaces Rust-side validation and capability restrictions.

## Architecture and boundaries

| Area | Responsibility |
| --- | --- |
| `crates/clamui-core/` | Headless domain operations, XDG persistence, ClamAV host integration, scheduling, quarantine, i18n, and the privileged-helper protocol. It has no Tauri or widget dependency. |
| `desktop/src-tauri/` | Tauri commands, event bridge, native dialogs, single-instance handling, lifecycle, safe opening/export helpers, and the Rust SNI/DBusMenu tray. |
| `desktop/src/` | React pages, navigation, rendered translations, notifications, and the typed frontend API. |
| `data/` | Application identity, AppStream metadata, desktop integration, and icons. |
| `debian/`, `rpm/`, `arch/`, `flathub/`, `appimage/` | Distribution-specific packaging; keep the same app identity and host-ClamAV boundary in every format. |
| `website/` | The published Astro/Starlight documentation site. |

The frontend has one request path to the native runtime; the runtime forwards only allowlisted operations to the core. Core events use `{ event, data }` on `clamui-event`. Do not add arbitrary frontend filesystem, shell, process, remote-navigation, or generic IPC access. Keep slow work off the UI thread and scope cancellation to its operation ID.

The Rust core and desktop are the only application implementation. Make behavior changes in their owned source boundaries and preserve the established core-to-runtime-to-frontend contract.

## Native commands and state

- Expose IPC handlers with `#[tauri::command]` and register them only through `tauri::generate_handler!`. Return `Result<T, E>` with serializable errors; use `thiserror` for structured Rust errors and expose only sanitized frontend details.
- Use `async fn` for I/O-bound handlers; offload blocking core scans, SQLite operations, and process work rather than blocking the UI or async executor. Preserve the headless core boundary.
- Manage shared runtime state through `tauri::State`, with `Arc` and `Mutex`/`RwLock` where needed. Prefer `tokio::sync` primitives for asynchronous contention; never hold blocking lock guards across `.await`.
- Keep implementation details private or `pub(crate)`; export only APIs required across crate boundaries.

## Build and test entry points

Toolchain manifests are the source of truth. Typical local commands are:

```bash
cargo test --workspace --locked
cargo fmt --check --all
( cd desktop && bun install --frozen-lockfile )
bun run --cwd desktop check
bun run --cwd desktop test
bun run --cwd desktop build
cargo clippy --workspace --all-targets --locked -- -D warnings
bun run --cwd desktop tauri dev
cargo run -p clamui-core --bin clamui-cli -- help
```

`cargo clippy` compiles the production Tauri crate, whose `generate_context!` embeds `desktop/dist`; run the frozen frontend install and build first.

Rust core tests live under `crates/clamui-core/tests/` alongside module-local tests. Add focused consumer-visible, data-compatibility, or security invariants beside the owning module; avoid implementation-text or mock-only tests.

For gettext changes, validate extraction and catalogs with:

```bash
./scripts/update-pot.sh --check
./scripts/check-potfiles.sh
./scripts/check-translations.sh
```


The website is a separate Bun project:

```bash
cd website
bun install --frozen-lockfile
bun run check
bun run build
```

CI builds native artifacts on the Ubuntu 22.04-compatible baseline. A build on a newer host does not establish that compatibility.

## Release builds and dependency hygiene

- Configure workspace-root `[profile.release]` settings in `Cargo.toml` for size: `lto = true`, `codegen-units = 1`, `opt-level = "z"` (or `"s"` when measurements justify it), `panic = "abort"`, and `strip = true`. Check scan responsiveness and failure handling under the release profile.
- Set `build.removeUnusedCommands = true` in the Tauri configuration. Use the system WebKitGTK WebView; do not bundle a browser runtime.
- Keep Tauri, Rust dependencies, and frontend packages current through the repository's locked dependency workflows. When updating dependencies, run `cargo deny --locked check` and `bun audit` and address relevant advisories. The lockfiles in `fuzz/` and `website/` need the same care as the root ones. Keep advisory exceptions identical in `deny.toml` and `osv-scanner.toml` (OpenSSF Scorecard reads the latter), and remove one as soon as its crate leaves the lockfile.

## Runtime, data, and security rules

- **Host ClamAV:** every package format uses the host `clamscan` and `freshclam`; daemon scanning additionally needs host `clamd` and `clamdscan`. Flatpak reaches host tools through `flatpak-spawn --host`. Never bundle or substitute the engine or its definition database.
- **Durable data:** retain the existing XDG JSON and SQLite layouts, including settings, profiles, logs, quarantine records/payloads, debug logs, and scheduler-owned system state. Writes must be atomic where the existing contract requires it; preserve unknown settings and existing migration behavior.
- **Privileges:** protected host configuration goes only through `/usr/bin/clamui-apply-preferences`, its polkit policy, destination allowlists, and `PKEXEC_UID` checks. Maintain protocol-v4 compatibility with a trusted installed helper during upgrades. Do not weaken the boundary or bootstrap trust.
- **Secrets and untrusted input:** keep VirusTotal keys out of settings payloads, errors, events, and logs; use the established keyring contract. Sanitize external process text before persistence or presentation. Keep quarantine file operations no-follow, integrity-checked, and rollback-safe.

## User-facing compatibility

Preserve all seven `clamui` CLI subcommands, their flags, output schemas, stream destinations, and exit behavior. `clamui --help` and every CLI route must stay headless; `clamui-scheduled-scan` and `clamui-apply-preferences` are native entry points with their established contracts.

Reuse existing gettext message IDs and plural behavior from `po/`/`po/LINGUAS`; `po/en.po` is the source-language catalog and always ships; `po/LINGUAS` lists only the translations (`de`, `es`, `fr`, `hu`, `it`, `ja`, `nb`, `pt_BR`, `vi`, `zh_CN`, `sv`, `et`, `tr`), because Weblate's LINGUAS add-on drops the source language. Never add `en` back to it. `po/DRAFT_LINGUAS` lists translations Weblate already tracks in `po/LINGUAS` that do not ship yet (currently `et`); remove a code there only once its catalog is complete. A new language code also needs its display name in `crates/clamui-core/build.rs` and its date format in `crates/clamui-core/src/i18n.rs`. All user-facing gettext calls need static literal arguments: choose conditional translated branches outside helpers, then interpolate after translation or plural selection. Use the existing plural API, never new `file(s)`-style pseudo-plurals. Write `—` (prose break), `–` (range), and `…` directly; do not use ASCII ` - ` or `--` as prose separators. For a literal containing a dash, range, quotation, markup, or quoted UI label/command/key/package/file literal, put a `// Translators:` comment immediately above that literal argument—not above a lone call opener. State whether a quoted UI label must match its label translation or whether a protected literal stays unchanged. See the published [translation guide](https://clamui.com/docs/contributing/translating/) for the detailed translator conventions. Do not add a Python runtime requirement to build or load catalogs.

## Visual design

The UI should look modern, calm, and consistent: a plain GNOME/libadwaita-style desktop app, not a web page. Normalize controls instead of letting each one look different.

- **One look per control type.** Every select, text input, number field, button, and switch of the same kind shares height, radius, font weight, and spacing. Use the tokens in `desktop/src/styles.css` (`--bg`, `--surface`, `--control-bg`, `--control-border`, `--accent`, `--focus`, `--radius-control`, `--radius-group`, and the rest) and define new tokens there rather than hard-coding colors or sizes in components.
- **No raw WebKitGTK chrome.** Style form controls with `appearance: none` and app-drawn affordances (CSS chevron for selects, app-drawn −/+ steppers instead of native spin buttons). Controls are 32px tall and show values in normal weight; reserve bold text for headings and labels that need emphasis.
- **Flat surfaces.** Header and content share one surface; separate areas with spacing or a hairline that appears only when needed (for example when content scrolls under the header), not with stacked hard borders and contrasting bands.
- **One focus system.** Text inputs and selects show an accent edge on `:focus`; buttons and other controls show a hugging ring only on `:focus-visible`. Rings must not overlap neighbors or be clipped by scroll containers. Dialogs opened with the mouse must not paint a focus ring on their first button. Keep focus visible for keyboard users and in `forced-colors` mode.
- **Follow the system.** Support light and dark themes and the system accent color (`accentColor.ts`); never assume one fixed accent.
- **Keep it simple.** Prefer removing redundant UI (duplicate menus, extra borders, decorative effects) over adding more. New UI should reuse existing components and patterns before introducing new ones.
- **Show it.** PRs that change the UI include before/after screenshots in light and dark theme.

## Packaging and documentation

Keep Flatpak builds for x86_64 and aarch64 on GNOME 51, x86_64 and aarch64 AppImages, and architecture-specific Debian application and privileged-helper packages. Native Tauri packages require the system GTK 3 and WebKitGTK 4.1 runtime. Debian application and helper packages must have matching version and architecture. Use checked-in package scripts and manifests rather than copying packaging logic.

Every release follows [`RELEASING.md`](RELEASING.md) step by step: version bump, release notes, tag, draft release assets, Flathub, the `release` branch sync and the post-release checks. Update that file in the same pull request when the release process changes.

Published documentation lives in `website/src/content/docs/docs/`. Start with:

- [Installation](https://clamui.com/docs/installation/) for runtime and package requirements.
- [Development](https://clamui.com/docs/contributing/development/) for source, validation, and packaging workflows.
- [Architecture](https://clamui.com/docs/contributing/architecture/) for IPC, tray, and native-runtime boundaries.
- [Configuration](https://clamui.com/docs/reference/configuration/) for persistent data and privileged host settings.
- [Troubleshooting](https://clamui.com/docs/troubleshooting/) for user-facing recovery guidance.

Use root-relative `/docs/.../` links in website content. Keep root discoverability files concise, release content sourced from `CHANGELOG.md` and `RELEASE_NOTES.md`, and generated `website/public/` assets untouched.
