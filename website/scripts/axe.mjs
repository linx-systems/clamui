// Runs axe-core against the static build in dist/ and fails on violations.
// Usage: node scripts/axe.mjs [dist-dir]
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";

import {
  AXE_TAGS,
  annotate,
  applyExemptions,
  formatViolations,
  serveStatic,
  validateExemptions,
} from "../../scripts/axe-support.mjs";

const root = resolve(process.argv[2] ?? "dist");
const exemptions = JSON.parse(await readFile(fileURLToPath(new URL("./axe-exemptions.json", import.meta.url)), "utf8"));
validateExemptions(exemptions);

// Landing page, the docs entry points and one page of each kind: tables, code,
// diagrams, long lists, the error page.
const pages = [
  "/",
  "/docs/",
  "/docs/installation/",
  "/docs/getting-started/",
  "/docs/troubleshooting/",
  "/docs/guides/scanning/",
  "/docs/guides/settings/",
  "/docs/guides/faq/",
  "/docs/reference/cli/",
  "/docs/reference/configuration/",
  "/docs/reference/changelog/",
  "/docs/contributing/architecture/",
  "/404.html",
];
const themes = ["light", "dark"];

const { origin, close: closeServer } = await serveStatic(root, "404.html");

const browser = await chromium.launch();
let failed = 0;
const usedExemptions = new Set();
try {
  for (const theme of themes) {
    const context = await browser.newContext({ colorScheme: theme, reducedMotion: "reduce" });
    // Starlight (docs) and the landing page read their theme from localStorage before the first paint.
    await context.addInitScript((value) => {
      localStorage.setItem("starlight-theme", value);
      localStorage.setItem("clamui-theme", value);
    }, theme);
    for (const path of pages) {
      const name = `${path} (${theme})`;
      const page = await context.newPage();
      const response = await page.goto(origin + path, { waitUntil: "load" });
      const expected = path === "/404.html" ? 404 : 200;
      if (response?.status() !== expected && path !== "/404.html") {
        throw new Error(`${name} answered ${response?.status()}`);
      }
      const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
      const { remaining, used } = applyExemptions(path, results.violations, exemptions);
      used.forEach((entry) => usedExemptions.add(entry));
      if (remaining.length > 0) {
        failed += 1;
        console.log(formatViolations(name, remaining));
        annotate(name, remaining);
      } else {
        console.log(`ok  ${name}`);
      }
      await page.close();
    }
    await context.close();
  }
} finally {
  await browser.close();
  closeServer();
}

for (const entry of exemptions) {
  if (!usedExemptions.has(entry)) console.log(`note: exemption for ${entry.rule} matched nothing and can be removed`);
}
if (failed > 0) {
  console.error(`\naxe found violations on ${failed} page run(s). Fix them or add a justified entry to scripts/axe-exemptions.json.`);
  process.exit(1);
}
console.log(`\naxe: ${pages.length * themes.length} page runs without violations`);
