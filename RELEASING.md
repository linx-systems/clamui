# Releasing ClamUI

Follow this checklist for every release. It follows the process used for v0.6.1 and v0.6.2 (#380, #390, #476, #477). For those releases the AppImage (x86_64 only), the Flatpak bundles, the Flathub sources, `dependencies.txt` and `SHA256SUMS` were uploaded by hand and no snaps were published; `release.yml` now builds and uploads all of them, including both AppImage architectures (#524), the snaps and the SBOM. `X.Y.Z` is the new version, `vX.Y.Z` its tag.

## 1. Prepare the version bump

Open a `Prepare ClamUI vX.Y.Z` pull request against `master`. It changes only release metadata:

1. Set `X.Y.Z` in:
   - `Cargo.toml` (`[workspace.package] version`)
   - `desktop/src-tauri/Cargo.toml`
   - `desktop/src-tauri/tauri.conf.json`
   - `desktop/package.json`
   - `Cargo.lock` and `fuzz/Cargo.lock` (the workspace crate entries)
2. Run `./scripts/update-pot.sh` (needs gettext and, on a fresh checkout, `bun install --frozen-lockfile` in `desktop/`). It writes the version from `Cargo.toml` into `po/clamui.pot`. Set `Project-Id-Version: ClamUI X.Y.Z` in the header of every `po/*.po` by hand.
3. The AppImage, Debian, RPM, Arch Linux, Snap and Nix builds read the version from `Cargo.toml`; they need no separate bump.

## 2. Write the release notes

1. `CHANGELOG.md`: move the `[Unreleased]` entries into a new `## [X.Y.Z] - YYYY-MM-DD` section, add the missing changes since the last tag (`git log vPREV..master`), and update the compare links at the bottom (`[Unreleased]` and `[X.Y.Z]`).
2. `RELEASE_NOTES.md`: replace the whole file. The first line is the heading (`# ClamUI vX.Y.Z release notes`); everything after it becomes the GitHub release body (`release.yml` uses `tail -n +2`). Update the version in the installation section.
3. `data/io.github.linx_systems.ClamUI.metainfo.xml`: add a `<release version="X.Y.Z" date="YYYY-MM-DD">` entry at the top of `<releases>`.
4. `flathub/RELEASE_NOTES.md`: the same AppStream description as in the metainfo entry, plus the version in the heading and the closing note.
5. `dependencies.txt`: run `python3 scripts/generate-dependency-inventory.py --output dependencies.txt`. The version and the dependency lists come from `Cargo.toml`, the crate manifests, `desktop/package.json`, `Cargo.lock` and `desktop/bun.lock`; the date is the commit date. If runtimes, build tooling or packaging changed, update the prose in `scripts/dependencies.txt.in` first. `release.yml` generates the release asset from the tag the same way.

## 3. Check before the tag

1. The pull request is green, including the package builds (the `Cargo.toml` change makes `packages.yml` build all formats).
2. Locally: `./scripts/update-pot.sh --check`, `./scripts/check-translations.sh`, `./scripts/check-potfiles.sh`, `bun run --cwd desktop check`, `bun run --cwd desktop test`, `cargo metadata --locked`.
3. Merge the pull request (squash). The merge deploys the website because `CHANGELOG.md` and `RELEASE_NOTES.md` changed, so leave README and install docs untouched until the release is published (step 6).

## 4. Tag

Tag the merged `Prepare` commit on `master` with an annotated tag and push it:

```bash
git fetch origin
git tag -a vX.Y.Z -m "ClamUI vX.Y.Z" <prepare-commit>
git push origin vX.Y.Z
```

The tag starts `release.yml`. It builds every format, attests the files and creates a **draft** release with the `RELEASE_NOTES.md` body and these assets:

| Asset | Built by |
| --- | --- |
| Signed `.deb` pairs (amd64, arm64) | `build-deb.yml` |
| Signed helper RPMs with `.asc` (x86_64, aarch64) | `build-rpm.yml` |
| Arch Linux helper package with `.asc` (x86_64) | `build-arch.yml` |
| Signed AppImages with `.zsync` (x86_64, aarch64) | `build-appimage.yml` |
| Flatpak bundles `clamui-<arch>.flatpak` (x86_64, aarch64) | `build-flatpak.yml` |
| Snaps `clamui_X.Y.Z_<arch>.snap` (amd64, arm64), not in the Snap Store | `build-snap.yml` |
| CycloneDX SBOM `clamui.cdx.json` | `build-sbom.yml` |
| `dependencies.txt` | `scripts/generate-dependency-inventory.py` |
| `clamui-X.Y.Z-flathub-sources.tar.gz`: the Flathub manifest pinned to the tag commit with `scripts/flatpak-release-source.awk`, `flathub/cargo-sources.json`, `flathub/bun-sources.json` and `RELEASE_NOTES.md` | `release.yml` |
| `SHA256SUMS` over all assets above, written last | `release.yml` |

Every asset except the SBOM gets build provenance. The Flatpak tag build runs offline from the same sidecars, so a green run also shows they match the lockfiles. The package workflows have no tag trigger of their own.

## 5. Check and publish the draft release

The draft is only created when all builds pass. If a job fails for a transient reason, rerun the failed jobs (`gh run rerun <run-id> --failed`). If the fix needs a code change, follow the rollback steps in step 9 instead of moving the tag. Publishing stays manual so that a person checks the draft first.

1. Wait until the `Release` run for the tag, including any reruns, has finished successfully. A rerun replaces the draft's files, so check them only after the last run.
2. Check the draft:
   - It lists all assets from the table in step 4.
   - `sha256sum -c SHA256SUMS` passes in a directory with all downloaded assets.
   - `gh attestation verify <file> --repo linx-systems/clamui` passes for one file of each format.
   - The GPG checks from the [package-signing guide](https://clamui.com/docs/contributing/signing/) pass for the `.deb` pair, an RPM, the Arch Linux helper package and an AppImage.
   - Title and body are correct.
3. Publish. Do not start another `Release` run for the tag afterwards. Publishing starts `deploy-website.yml`.

## 6. Website and docs

1. The website resolves `@VERSION@` and the release tag in the navigation from the latest published GitHub release at build time, so the deploy started by publishing updates download links on its own. Check that the run succeeded.
2. In a follow-up pull request, as in #390, update anything that names a concrete version outside `@VERSION@` (README, `InstallTabs.astro`, installation and signing guides) and remove notes that only applied up to the previous release, for example "in releases after 0.6.2".

## 7. Flathub

Store releases go through [flathub/io.github.linx_systems.ClamUI](https://github.com/flathub/io.github.linx_systems.ClamUI); GitHub bundles do not update Flathub. This stays manual because it is a pull request in another repository, reviewed and built by Flathub.

1. Unpack `clamui-X.Y.Z-flathub-sources.tar.gz` from the release. CI builds the checkout manifest, not this manifest with its pinned Git source, so build it offline as described in [Immutable Flatpak release packaging](https://clamui.com/docs/contributing/development/#immutable-flatpak-release-packaging) before submitting.
2. Open a pull request `Update ClamUI to X.Y.Z` in the Flathub repository with `io.github.linx_systems.ClamUI.yml`, `cargo-sources.json` and `bun-sources.json` from the archive, unchanged. Name packaging changes, such as new `finish-args` or files, in the description (see Flathub PR #64).
3. Merge it once the Flathub build bot is green on x86_64 and aarch64.

## 8. Check after the release

1. The download links on [clamui.com/docs/installation](https://clamui.com/docs/installation/) point to `vX.Y.Z` and resolve.
2. After the Flathub merge, `flatpak remote-info flathub io.github.linx_systems.ClamUI` shows `X.Y.Z`.

## 9. Sync the `release` branch

`release` is the rollback target: it holds the tree of the last release that passed step 8. Sync it only after those checks pass.

`master` is squash-merged, so `release` cannot be fast-forwarded. Open a pull request `Sync release branch with vX.Y.Z` from a branch `sync/release-vX.Y.Z` with a merge commit whose parents are `release` and the tag and whose tree equals the tag (`git diff vX.Y.Z HEAD` is empty). Merge it with **Create a merge commit**, not squash (#477).

### Roll back a broken release

1. Set the broken release back to draft (`gh release edit vX.Y.Z --draft=true`). The latest release is then the previous one again; run `gh workflow run deploy-website.yml` so the website links follow. Keep the tag.
2. If Flathub already ships it, open a Flathub pull request that restores the files from the previous release's `clamui-*-flathub-sources.tar.gz`.
3. Do not sync `release`; it still holds the last good release.
4. Ship the fix as a new patch version, never by moving a tag. If `master` holds changes that are not ready to ship, branch from `release`, apply the fix and follow this checklist on that branch; `release.yml` runs for a `v*` tag on any branch, as for v0.6.0. Bring the fix to `master` too.

   While `release` still holds v0.6.2, a tag on it runs that version's pipeline. Its `release.yml` puts only the four `.deb` files, the two RPMs with their `.asc` signatures and the SBOM into the draft, with build provenance for the packages. The AppImage (signed, x86_64 only), Flatpak (x86_64, aarch64) and snap (amd64, arm64) workflows build on the tag themselves. Complete that draft by hand as for v0.6.2:
   - Download the draft's files (`gh release download vX.Y.Z`) into one folder. Add the AppImage with its `.zsync`, the Flatpak bundles and the snaps from the tag runs one artifact at a time, so they land in the same folder and not in subfolders: `gh run download <run-id> -n <artifact>` for `appimage-package`, `flatpak-bundle-x86_64`, `flatpak-bundle-aarch64`, `snap-amd64` and `snap-arm64`.
   - Copy `scripts/generate-dependency-inventory.py` and `scripts/dependencies.txt.in` from `master`. In the template, describe the AppImage as x86_64 only, as in v0.6.2's `dependencies.txt`, then run the generator for `dependencies.txt`.
   - Pack the Flathub sources as the `Pack Flathub sources` step in `release.yml` does.
   - Write `SHA256SUMS` over all files in the folder last, then upload the new files and `SHA256SUMS` to the draft.

   Leave out the aarch64 AppImage: it needs the launcher fix from #629, which also changes Rust code. In step 5, such a draft lists the assets above instead of the table in step 4, and `gh attestation verify` applies only to the `.deb` and `.rpm` files; check the other files with `SHA256SUMS` and the AppImage's GPG signature. Once `release` holds a release built by the current pipeline, none of this is needed.

The Arch Linux application package (`extra`) and other distribution packages are maintained outside this repository; `arch/` builds only the helper package.
