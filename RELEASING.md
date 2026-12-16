# Releasing ClamUI

Follow this checklist for every release. It follows the process used for v0.6.1 and v0.6.2 (#380, #390, #476, #477). Those releases shipped only the x86_64 AppImage, and v0.6.1 had no SBOM yet; from the next release on, both AppImage architectures (#524) and the SBOM are required. `X.Y.Z` is the new version, `vX.Y.Z` its tag.

## 1. Prepare the version bump

Open a `Prepare ClamUI vX.Y.Z` pull request against `master`. It changes only release metadata:

1. Set `X.Y.Z` in:
   - `Cargo.toml` (`[workspace.package] version`)
   - `desktop/src-tauri/Cargo.toml`
   - `desktop/src-tauri/tauri.conf.json`
   - `desktop/package.json`
   - `Cargo.lock` and `fuzz/Cargo.lock` (the workspace crate entries)
2. Run `./scripts/update-pot.sh` (needs gettext and, on a fresh checkout, `bun install --frozen-lockfile` in `desktop/`). It writes the version from `Cargo.toml` into `po/clamui.pot`. Set `Project-Id-Version: ClamUI X.Y.Z` in the header of every `po/*.po` by hand.
3. The AppImage, Debian, RPM, Snap and Nix builds read the version from `Cargo.toml`; they need no separate bump.

## 2. Write the release notes

1. `CHANGELOG.md`: move the `[Unreleased]` entries into a new `## [X.Y.Z] - YYYY-MM-DD` section, add the missing changes since the last tag (`git log vPREV..master`), and update the compare links at the bottom (`[Unreleased]` and `[X.Y.Z]`).
2. `RELEASE_NOTES.md`: replace the whole file. The first line is the heading (`# ClamUI vX.Y.Z release notes`); everything after it becomes the GitHub release body (`release.yml` uses `tail -n +2`). Update the version in the installation section.
3. `data/io.github.linx_systems.ClamUI.metainfo.xml`: add a `<release version="X.Y.Z" date="YYYY-MM-DD">` entry at the top of `<releases>`.
4. `flathub/RELEASE_NOTES.md`: the same AppStream description as in the metainfo entry, plus the version in the heading and the closing note.
5. `dependencies.txt`: refresh the inventory (version, date, changed crates and packages).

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

The `v*` tag starts these workflows:

| Workflow | Result |
| --- | --- |
| `release.yml` | Signed `.deb` pairs (amd64, arm64), signed helper RPMs with `.asc` (x86_64, aarch64), CycloneDX SBOM `clamui.cdx.json`, build provenance attestations for the `.deb` and `.rpm` files, and a **draft** release with these assets and the `RELEASE_NOTES.md` body |
| `build-appimage.yml` | Signed AppImages with `.zsync` (x86_64, aarch64) as run artifacts `appimage-package-<arch>` |
| `build-flatpak.yml` | Bundles `clamui-<arch>.flatpak` (x86_64, aarch64) as run artifacts `flatpak-bundle-<arch>` |
| `build-snap.yml` | Snaps as run artifacts `snap-<arch>` |

## 5. Complete, check and publish the draft release

CI does not upload the AppImages, the Flatpak bundles or the files below; for v0.6.1 and v0.6.2 they were added to the draft by hand.

1. Download the AppImage and Flatpak artifacts of the tag runs (`gh run download <run-id> -n <artifact>`) and upload `ClamUI-X.Y.Z-<arch>.AppImage`, `ClamUI-X.Y.Z-<arch>.AppImage.zsync` and `clamui-<arch>.flatpak` for x86_64 and aarch64.
2. Upload `dependencies.txt`.
3. From a clean checkout of the tag, generate the Flathub release manifest pinned to the full tag commit and its source sidecars, as described in [Immutable Flatpak release packaging](https://clamui.com/docs/contributing/development/#immutable-flatpak-release-packaging):

   ```bash
   ( cd desktop && bun install --frozen-lockfile --yarn )
   scripts/generate-flatpak-sources.sh \
     --release-url https://github.com/linx-systems/clamui.git \
     --release-commit "$(git rev-parse vX.Y.Z^{commit})" \
     --release-output flathub/io.github.linx_systems.ClamUI.release.yml
   ```

   The tag build in `build-flatpak.yml` uses the checkout manifest, so build this release manifest offline as the guide describes and validate it for x86_64 and aarch64. Then upload `clamui-X.Y.Z-flathub-sources.tar.gz` containing the release manifest as `io.github.linx_systems.ClamUI.yml`, `cargo-sources.json`, `bun-sources.json` and `RELEASE_NOTES.md` from `flathub/`. Step 7 uses exactly these files.
4. Download all assets into an empty directory, create `SHA256SUMS` over every asset (`sha256sum * > SHA256SUMS`) and upload it.
5. Check the draft before publishing:
   - It lists all assets: `.deb` pairs and helper RPMs with `.asc` for both architectures, AppImages with `.zsync` for both architectures, both Flatpak bundles, `clamui.cdx.json`, `dependencies.txt`, the Flathub sources tarball and `SHA256SUMS`.
   - `sha256sum -c SHA256SUMS` passes in a directory with all downloaded assets.
   - `gh attestation verify <file> --repo linx-systems/clamui` passes for one `.deb` and one `.rpm`.
   - The GPG checks from the [package-signing guide](https://clamui.com/docs/contributing/signing/) pass for the `.deb` pair, an RPM and an AppImage.
   - Title and body are correct.
6. Publish. Publishing starts `deploy-website.yml`.

## 6. Website and docs

1. The website resolves `@VERSION@` and the release tag in the navigation from the latest published GitHub release at build time, so the deploy started by publishing updates download links on its own. Check that the run succeeded.
2. In a follow-up pull request, as in #390, update anything that names a concrete version outside `@VERSION@` (README, `InstallTabs.astro`, installation and signing guides) and remove notes that only applied up to the previous release, for example "in releases after 0.6.2".

## 7. Flathub

Store releases go through [flathub/io.github.linx_systems.ClamUI](https://github.com/flathub/io.github.linx_systems.ClamUI); GitHub bundles do not update Flathub.

1. Open a pull request `Update ClamUI to X.Y.Z` in the Flathub repository with the release manifest from step 5.3 (`commit:` set to the tag commit), `cargo-sources.json` and `bun-sources.json`, identical to the files in `clamui-X.Y.Z-flathub-sources.tar.gz`. Name packaging changes, such as new `finish-args` or files, in the description (see Flathub PR #64).
2. Merge it once the Flathub build bot is green on x86_64 and aarch64.

## 8. Sync the `release` branch

`master` is squash-merged, so `release` cannot be fast-forwarded. Open a pull request `Sync release branch with vX.Y.Z` from a branch `sync/release-vX.Y.Z` with a merge commit whose parents are `release` and the tag and whose tree equals the tag (`git diff vX.Y.Z HEAD` is empty). Merge it with **Create a merge commit**, not squash (#477).

## 9. Check after the release

1. The download links on [clamui.com/docs/installation](https://clamui.com/docs/installation/) point to `vX.Y.Z` and resolve.
2. After the Flathub merge, `flatpak remote-info flathub io.github.linx_systems.ClamUI` shows `X.Y.Z`.

Arch Linux (`extra`) and other distribution packages are maintained outside this repository.
