// Runs axe-core against the built frontend (.a11y-dist, mocked native bridge).
// Usage: node a11y/axe.mjs [dist-dir]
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

const root = resolve(process.argv[2] ?? ".a11y-dist");
const exemptions = JSON.parse(await readFile(fileURLToPath(new URL("./axe-exemptions.json", import.meta.url)), "utf8"));
validateExemptions(exemptions);

// The sidebar button that opens each page. Logs to Profiles sit in the "More" group, Preferences at the bottom.
const pages = ["Dashboard", "Scan", "Database", "Logs", "Components", "Quarantine", "Statistics", "Audit", "Network", "Results", "Profiles", "Preferences"];
const preferenceCategories = ["Behavior", "Exclusions", "Database", "Scanner", "Scheduled", "Device Scan", "On-Access", "VirusTotal", "Debug"];
const schemes = ["light", "dark"];
// Built-in themes with their own palette; Light and Dark are the schemes above.
const themes = [{ id: "high-contrast", scheme: "dark" }, { id: "sepia", scheme: "light" }];

const { origin, close: closeServer } = await serveStatic(root);
const browser = await chromium.launch();
let failed = 0;
let runs = 0;
const usedExemptions = new Set();

// Pages other than the main ones sit in the sidebar's "More" group, collapsed at start.
async function nav(page, name) {
  const entry = page.getByRole("navigation").getByRole("button", { name, exact: true });
  if (!(await entry.isVisible())) {
    await page.getByRole("button", { name: "More", exact: true, expanded: false }).click();
  }
  await entry.click();
}

async function settle(page) {
  await page.mouse.move(1, 1);
  await page.waitForLoadState("networkidle");
  // Pages load their data after the click; wait for the busy markers and for
  // finished transitions, or axe measures colors halfway through a fade.
  await page.waitForFunction(() => document.querySelector("[aria-busy='true']") === null, undefined, { timeout: 10_000 });
  await page.evaluate(() =>
    Promise.all(document.getAnimations().filter((animation) => animation.effect?.getTiming().iterations !== Infinity).map((animation) => animation.finished.catch(() => undefined))),
  );
}

async function check(page, name) {
  const crashed = await page.locator("main.startup-error").count();
  if (crashed > 0) {
    failed += 1;
    console.log(`${name}\n  The page failed to render:\n${await page.locator("main.startup-error").innerText()}`);
    return;
  }
  const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  const { remaining, used } = applyExemptions(name, results.violations, exemptions);
  used.forEach((entry) => usedExemptions.add(entry));
  runs += 1;
  if (remaining.length > 0) {
    failed += 1;
    console.log(formatViolations(name, remaining));
    annotate(name, remaining);
  } else {
    console.log(`ok  ${name}`);
  }
}

try {
  for (const scheme of schemes) {
    const context = await browser.newContext({ colorScheme: scheme, reducedMotion: "reduce", viewport: { width: 1100, height: 760 } });
    const page = await context.newPage();
    const problems = [];
    page.on("pageerror", (error) => problems.push(error.message));
    await page.goto(`${origin}/index.html`);
    await page.getByRole("button", { name: "Dashboard", exact: true }).waitFor({ timeout: 15_000 });

    for (const name of pages) {
      await nav(page, name);
      await settle(page);
      await check(page, `${name} (${scheme})`);
    }

    // Preferences keeps its categories in a second navigation.
    await page.getByRole("button", { name: "Preferences", exact: true }).click();
    const categories = page.getByRole("navigation", { name: "Preference categories" });
    for (const name of preferenceCategories) {
      await categories.getByRole("button", { name, exact: true }).click();
      await settle(page);
      await check(page, `Preferences / ${name} (${scheme})`);
    }

    // States behind a click: a finished scan, its results, and dialogs.
    await page.getByRole("navigation").getByRole("button", { name: "Scan", exact: true }).click();
    await page.getByRole("button", { name: "Add Folders" }).click();
    await page.getByRole("button", { name: "Start Scan" }).click();
    await page.locator("#latest-scan-title").waitFor();
    await settle(page);
    await check(page, `Scan with a finished scan (${scheme})`);
    await page.getByRole("button", { name: "View Results" }).click();
    await settle(page);
    await check(page, `Results with a threat (${scheme})`);

    await nav(page, "Profiles");
    await page.getByRole("button", { name: "New Profile" }).click();
    await settle(page);
    await check(page, `New Profile dialog (${scheme})`);
    await page.keyboard.press("Escape");

    await page.getByRole("button", { name: "About", exact: true }).click();
    await page.getByRole("heading", { name: "About ClamUI" }).waitFor();
    await settle(page);
    await check(page, `About dialog (${scheme})`);
    await page.keyboard.press("Escape");

    // First start: the privileged helper prompt opens over the dashboard.
    const first = await context.newPage();
    first.on("pageerror", (error) => problems.push(error.message));
    await first.goto(`${origin}/index.html?scenario=onboarding`);
    await first.getByRole("dialog").waitFor({ timeout: 15_000 });
    await settle(first);
    await check(first, `Helper onboarding dialog (${scheme})`);
    const unmockedFirst = await first.evaluate(() => window.__a11yUnmocked ?? []);
    await first.close();

    // A host without an installer gets a notice instead of the dialog.
    const unavailable = await context.newPage();
    unavailable.on("pageerror", (error) => problems.push(error.message));
    await unavailable.goto(`${origin}/index.html?scenario=helper-unavailable`);
    await unavailable.locator(".helper-notice").waitFor({ timeout: 15_000 });
    await settle(unavailable);
    await check(unavailable, `Helper unavailable notice (${scheme})`);
    await unavailable.close();

    const unmocked = [...new Set([...(await page.evaluate(() => window.__a11yUnmocked ?? [])), ...unmockedFirst])];
    if (unmocked.length > 0) console.log(`note (${scheme}): operations without mock data: ${unmocked.join(", ")}`);
    if (problems.length > 0) {
      failed += 1;
      console.log(`Uncaught errors while rendering (${scheme}):\n  ${problems.join("\n  ")}`);
    }
    await context.close();
  }

  // The desktop scheme is the opposite one, so the theme has to win over it.
  for (const theme of themes) {
    const context = await browser.newContext({ colorScheme: theme.scheme === "dark" ? "light" : "dark", reducedMotion: "reduce", viewport: { width: 1100, height: 760 } });
    const page = await context.newPage();
    const problems = [];
    page.on("pageerror", (error) => problems.push(error.message));
    await page.goto(`${origin}/index.html`);
    await page.getByRole("button", { name: "Dashboard", exact: true }).waitFor({ timeout: 15_000 });
    await page.getByRole("button", { name: "Preferences", exact: true }).click();
    await page.locator(`select:has(option[value="${theme.id}"])`).selectOption(theme.id);
    await page.waitForFunction((id) => document.documentElement.dataset.theme === id, theme.id);

    for (const name of pages) {
      await nav(page, name);
      await settle(page);
      await check(page, `${name} (theme ${theme.id})`);
    }
    await page.getByRole("button", { name: "Preferences", exact: true }).click();
    const categories = page.getByRole("navigation", { name: "Preference categories" });
    for (const name of preferenceCategories) {
      await categories.getByRole("button", { name, exact: true }).click();
      await settle(page);
      await check(page, `Preferences / ${name} (theme ${theme.id})`);
    }
    if (problems.length > 0) {
      failed += 1;
      console.log(`Uncaught errors while rendering (theme ${theme.id}):\n  ${problems.join("\n  ")}`);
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
  console.error(`\naxe found problems in ${failed} run(s). Fix them or add a justified entry to a11y/axe-exemptions.json.`);
  process.exit(1);
}
console.log(`\naxe: ${runs} runs without violations`);
