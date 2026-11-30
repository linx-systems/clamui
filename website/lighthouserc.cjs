// Lighthouse CI against the static build in dist/ (no live site, no second build).
// Runs in .github/workflows/website.yml after "Build Starlight site".
//
// Pages: landing page, the install page (download path) and one long docs page
// with Mermaid diagrams, which is the heaviest page type.
//
// Budgets, measured on the built site with headroom for CI noise:
// - performance >= 0.9 (1.0 on all three pages locally; one run per page to
//   save Actions minutes, so the margin absorbs runner variance)
// - accessibility >= 0.95 (0.97 to 1.0 today, color-contrast is the open finding)
// - best-practices >= 0.95, seo >= 0.95 (both 1.0 today)
// - resource sizes per page (transfer, KiB): scripts 100 (max today 30),
//   stylesheets 60 (18), images 600 (434 on the landing page screenshots),
//   fonts 100 (0, system fonts), total 750 (467).
// No upload: reports stay in .lighthouseci/ of the runner.
module.exports = {
  ci: {
    collect: {
      staticDistDir: "./dist",
      url: [
        "/index.html",
        "/docs/installation/index.html",
        "/docs/contributing/architecture/index.html",
      ],
      numberOfRuns: 1,
      settings: {
        preset: "desktop",
        // GitHub runners have no user namespace sandbox for Chromium.
        chromeFlags: "--no-sandbox --headless=new",
      },
    },
    assert: {
      assertions: {
        "categories:performance": ["error", { minScore: 0.9 }],
        "categories:accessibility": ["error", { minScore: 0.95 }],
        "categories:best-practices": ["error", { minScore: 0.95 }],
        "categories:seo": ["error", { minScore: 0.95 }],
        "resource-summary:script:size": ["error", { maxNumericValue: 100 * 1024 }],
        "resource-summary:stylesheet:size": ["error", { maxNumericValue: 60 * 1024 }],
        "resource-summary:image:size": ["error", { maxNumericValue: 600 * 1024 }],
        "resource-summary:font:size": ["error", { maxNumericValue: 100 * 1024 }],
        "resource-summary:total:size": ["error", { maxNumericValue: 750 * 1024 }],
      },
    },
  },
};
