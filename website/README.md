# ClamUI Website

[ClamUI](https://clamui.com)'s marketing site and documentation, published at **https://clamui.com**. It uses Astro, Tailwind CSS, and Starlight at `/docs/`; GitHub Pages deploys the static output through `.github/workflows/deploy-website.yml`.

## Work locally

Install Bun and Node.js 22.23.4 or newer before running the site locally.

```bash
cd website
bun install --frozen-lockfile
bun run dev
bun run check
bun run build
bun run a11y
bun run preview
```

`prebuild` and `predev` synchronize root icons and screenshots into `public/`. Do not edit those generated copies; `screenshots/ClamUI-Social-Preview-1280x640.png` becomes `public/og-image.png`.

That image is also the GitHub social preview, which has to be uploaded by hand in the repository settings. Its source is `screenshots/social-preview.svg`. With the Inter font installed, render it from `website/`, then raise `?v=` in `src/layouts/Base.astro` and `astro.config.mjs`:

```bash
bunx playwright screenshot --viewport-size=1280,640 "file://$(realpath ../screenshots/social-preview.svg)" ../screenshots/ClamUI-Social-Preview-1280x640.png
```

`bun run a11y` runs axe-core on the built site in `dist/` (build first) in light and dark mode. New WCAG A/AA violations fail it. `scripts/axe-exemptions.json` lists the ones left out, each with a reason. Run `bunx playwright install chromium` once beforehand.

## Write documentation

Write every published guide in `src/content/docs/docs/`. Use concise task-focused Markdown or MDX, canonical root-relative `/docs/.../` links, and add a sidebar entry in `astro.config.mjs`. The release reference pages import root `CHANGELOG.md` and `RELEASE_NOTES.md`; do not duplicate their content. Root `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md` are GitHub discoverability pointers, not a second documentation tree.

The `/docs/` site uses Starlight for navigation, full-text search, and copyable code blocks without a separate CMS, server, or search service.

## Deployment

Pushes to `master` that affect website sources, workflow configuration, screenshots, or icons trigger `deploy-website`; published releases, a weekly schedule, and manual dispatch do too. The workflow builds `website/dist` and deploys it as a GitHub Pages artifact. One-time Pages/DNS setup remains in repository settings: source GitHub Actions, custom domain `clamui.com`, HTTPS after DNS propagation, GitHub Pages A/AAAA records, `www` CNAME to `linx-systems.github.io`, and `public/CNAME` containing `clamui.com`.

## Structure

```text
website/
├── astro.config.mjs
├── scripts/copy-assets.mjs
├── public/
└── src/
    ├── components/
    ├── content/docs/docs/
    ├── layouts/
    ├── pages/
    └── styles/
```
