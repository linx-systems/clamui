// UI flow checks: drive the real frontend build (.a11y-dist, mocked native
// bridge) through the paths a user depends on and check what the page shows
// and which native requests it sends.
// Usage: node --test a11y/flows.mjs   (from desktop/, after the a11y build)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { after, before, describe, test } from "node:test";

import { chromium } from "playwright";

import { serveStatic } from "../../scripts/axe-support.mjs";

const root = resolve(process.env.CLAMUI_A11Y_DIST ?? ".a11y-dist");
let server;
let browser;

before(async () => {
  server = await serveStatic(root);
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.close();
});

/**
 * Open the app. `overrides` runs in the page before the app starts and may set
 * window.__mockOverrides; native failures are thrown as strings, like Tauri does.
 */
async function openApp(overrides, arg, { clock = false, ready = "Dashboard" } = {}) {
  const context = await browser.newContext({ reducedMotion: "reduce", viewport: { width: 1100, height: 760 } });
  const page = await context.newPage();
  const consoleText = [];
  const pageErrors = [];
  page.on("console", (message) => consoleText.push(message.text()));
  page.on("pageerror", (error) => pageErrors.push(error.message));
  if (overrides) await page.addInitScript(overrides, arg);
  if (clock) await page.clock.install();
  await page.goto(`${server.origin}/index.html`);
  await page.getByRole("button", { name: ready, exact: true }).waitFor({ timeout: 15_000 });
  const calls = (action) => page.evaluate((name) => (window.__ipcCalls ?? []).filter((call) => call.action === name).map((call) => call.args), action);
  const close = async () => {
    assert.deepEqual(pageErrors, [], "uncaught errors in the page");
    await context.close();
  };
  return { page, calls, consoleText, close };
}

// Sidebar entries only: the header's scan button is also named "Scan" in a narrow window.
// Pages other than the main ones sit in the sidebar's "More" group, collapsed at start.
async function nav(page, name) {
  const entry = page.getByRole("navigation").getByRole("button", { name, exact: true });
  if (!(await entry.isVisible())) {
    await page.getByRole("button", { name: "More", exact: true, expanded: false }).click();
  }
  await entry.click();
}

async function startScan(page) {
  await nav(page, "Scan");
  await page.getByRole("button", { name: "Add Folders" }).click();
  await page.getByRole("button", { name: "Start Scan" }).click();
}

describe("scan", () => {
  test("a finished scan shows its outcome and the threat on the Results page", async () => {
    const app = await openApp();
    await startScan(app.page);
    await app.page.locator("#latest-scan-title").waitFor();
    assert.equal(await app.page.locator(".scan-page .notice").innerText(), "Scan complete — 1 threat detected");
    assert.match(await app.page.locator(".scan-result-summary").innerText(), /1280 files scanned\n1 threat/);
    const [scan] = await app.calls("scanner.scan");
    assert.deepEqual(scan.paths, ["/home/user/Downloads"]);
    await app.page.getByRole("button", { name: "View Results" }).click();
    await app.page.getByText("Win.Test.EICAR_HDB-1").first().waitFor();
    await app.close();
  });

  test("a native scan failure shows the runtime's message as is", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = { "scanner.scan": () => { throw "clamscan was not found on this system"; } };
    });
    await startScan(app.page);
    const notice = app.page.getByRole("alert");
    await notice.waitFor();
    assert.match(await notice.innerText(), /^Scan error/);
    assert.equal(await notice.locator("pre").textContent(), "clamscan was not found on this system");
    await app.close();
  });

  test("without ClamAV the page explains how to install it and starts no scan", async () => {
    const app = await openApp(() => {
      window.__clamavInstalled = false;
      const hint = "clamscan is not installed. Please install it with: sudo apt install clamav clamav-daemon";
      window.__mockOverrides = {
        "scanner.status": () => ({
          available: window.__clamavInstalled,
          backend: "clamscan",
          active_backend: "clamscan",
          configured_backend: "auto",
          database_available: window.__clamavInstalled,
          error: window.__clamavInstalled ? null : "clamscan: No such file or directory (os error 2)",
        }),
        "components.status": () => ({ components: [{ id: "clamscan", name: "ClamAV Scanner", status: "missing", detail: hint }] }),
      };
    });
    const { page } = app;
    await nav(page, "Scan");
    const missing = page.locator(".scanner-missing");
    await missing.waitFor();
    assert.match(await missing.innerText(), /sudo apt install clamav clamav-daemon/);
    assert.doesNotMatch(await page.locator(".scan-page").innerText(), /os error/);
    await page.getByRole("button", { name: "Add Folders" }).click();
    await page.locator(".target-row").waitFor();
    assert.equal(await page.getByRole("button", { name: "Start Scan" }).isDisabled(), true);
    assert.equal(await page.getByRole("button", { name: "Run EICAR Test" }).isDisabled(), true);
    // The tray and the keyboard shortcut reach the scan without the button.
    await page.evaluate(() => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event: "start-scan", data: null } })));
    await page.waitForTimeout(200);
    assert.deepEqual(await app.calls("scanner.scan"), []);

    await page.evaluate(() => { window.__clamavInstalled = true; });
    await page.getByRole("button", { name: "Refresh status" }).click();
    await missing.waitFor({ state: "detached" });
    await page.getByRole("button", { name: "Start Scan" }).click();
    await page.locator("#latest-scan-title").waitFor();
    await app.close();
  });

  test("a quick scan that starts with the page checks for ClamAV first", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "scanner.status": () => ({ available: false, configured_backend: "auto", database_available: true }),
        "components.status": () => ({ components: [{ id: "clamscan", status: "missing", detail: "clamscan is not installed." }] }),
      };
    });
    await nav(app.page, "Scan");
    await app.page.evaluate(() => window.dispatchEvent(new CustomEvent("clamui-event", {
      detail: { event: "open-targets", data: { paths: ["/home/user/a.txt"], start: true } },
    })));
    await app.page.locator(".scanner-missing").waitFor();
    await app.page.locator(".target-row").waitFor();
    await app.page.waitForTimeout(200);
    assert.deepEqual(await app.calls("scanner.scan"), []);
    await app.close();
  });

  test("a scan does not start when the missing component cannot be looked up", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "scanner.status": () => ({ available: false, configured_backend: "auto", database_available: true }),
        "components.status": () => { throw "component check failed"; },
      };
    });
    await startScan(app.page);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await app.calls("scanner.scan"), []);
    const notice = app.page.getByRole("alert");
    assert.match(await notice.innerText(), /^Unable to check scanner status/);
    assert.equal(await notice.locator("pre").textContent(), "component check failed");
    await app.close();
  });

  test("cancelling sends the running scan's id and reports the partial result", async () => {
    const app = await openApp(() => {
      let finish;
      window.__mockOverrides = {
        // The scan answers before the cancel request does, as when clamscan exits at once.
        "scanner.scan": () => new Promise((resolve) => { finish = resolve; }),
        "scanner.cancel": () => {
          finish({ status: "cancelled", scanned_files: 3, infected_count: 0, threat_details: [] });
          return { cancelled: true };
        },
      };
    });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).click();
    await app.page.locator("#latest-scan-title").waitFor();
    const [scan] = await app.calls("scanner.scan");
    const [cancel] = await app.calls("scanner.cancel");
    assert.equal(cancel.id, scan.id);
    assert.equal(await app.page.locator(".scan-page .notice").innerText(), "Scan cancelled — partial results are available");
    assert.equal(await app.page.getByRole("button", { name: "Start Scan" }).isEnabled(), true);
    await app.close();
  });

  test("a cancel that fails after the scan already finished keeps the scan's outcome", async () => {
    const app = await openApp(() => {
      let finish;
      window.__mockOverrides = {
        "scanner.scan": () => new Promise((resolve) => { finish = resolve; }),
        // The scan ends on its own, then the late cancel finds nothing left to stop.
        "scanner.cancel": () => {
          finish({ status: "clean", scanned_files: 12, infected_count: 0, threat_details: [] });
          return new Promise((_, reject) => setTimeout(() => reject("no running scan with that id"), 50));
        },
      };
    });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).click();
    await app.page.locator("#latest-scan-title").waitFor();
    await app.page.waitForTimeout(200);
    assert.equal(await app.page.getByRole("alert").count(), 0);
    assert.match(await app.page.locator(".scan-page .notice").innerText(), /^Scan complete/);
    await app.close();
  });
});

describe("closing during a scan", () => {
  test("a close after scan-complete waits until the scan request has returned", async () => {
    const app = await openApp(closeRuntime, { tray: false, cancel: "already-done" });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    const [scan] = await app.calls("scanner.scan");
    const result = { status: "clean", scanned_files: 12, infected_count: 0, threat_details: [] };
    await app.page.evaluate(({ id, result }) => window.__nativeEvent("scan-complete", { id, result }), { id: scan.id, result });
    await app.page.locator("#latest-scan-title").waitFor();
    // The user closes the window while the native request is still returning.
    await app.page.evaluate(() => window.__windowClose());
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.locator(".dialog-actions button").last().click();
    await app.page.waitForTimeout(200);
    assert.deepEqual(await closed(app), [], "closed while the scan request was still active");
    assert.equal(await dialog.count(), 0);
    await app.page.evaluate((result) => window.__releaseScan(result), result);
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await closed(app), ["quit"]);
    assert.equal(await dialog.count(), 0, "the close dialog appeared again");
    await app.close();
  });

  test("a scan that does not stop in time keeps the window open and says so", async () => {
    const app = await openApp(closeRuntime, { tray: false, cancel: "never-ends" }, { clock: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__windowClose());
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.locator(".dialog-actions button").last().click();
    await dialog.waitFor({ state: "detached" });
    await app.page.clock.runFor(11_000);
    await app.page.getByText("ClamUI stays open", { exact: false }).waitFor();
    assert.deepEqual(await closed(app), []);
    assert.equal(await dialog.count(), 0, "the close dialog appeared again");
    assert.equal(await app.page.evaluate(() => window.__closeState()), "idle");
    await app.close();
  });

  test("a cancel that never answers still releases the close after the timeout", async () => {
    const app = await openApp(closeRuntime, { tray: true, cancel: "never-answers" }, { clock: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__windowClose());
    await app.page.getByRole("dialog").getByRole("button", { name: "Cancel Scan and Close" }).click();
    await app.page.clock.runFor(11_000);
    await app.page.getByText("ClamUI stays open", { exact: false }).waitFor();
    assert.equal(await app.page.evaluate(() => window.__closeState()), "idle");
    assert.deepEqual(await closed(app), []);
    await app.close();
  });
});

/**
 * A stand-in for the native runtime's close state (policy.rs close_step): it
 * prompts, waits for a confirmed close's scan to end and records what it
 * carried out in window.__closeLog. "Minimize to tray" is on when `tray` is.
 * `cancel`: "stops" ends the scan at once, "slow" only on __releaseScan,
 * "already-done" reports nothing to cancel, "never-ends" accepts the cancel
 * but the scan never returns, "never-answers" never answers, "fails" throws.
 */
function closeRuntime({ tray, cancel = "stops", dismissFailsOnce = false, slowApply = false, abortFails = false }) {
  // Mirrors CloseMachine::step in desktop/src-tauri/src/policy.rs.
  let state = { name: "idle" };
  let lastId = 0;
  let scanActive = false;
  let finish;
  let dismissFailed = false;
  let request = "window";
  window.__closeLog = [];
  window.__closeState = () => (state.name === "idle" ? "idle" : `${state.name}:${state.intent}`);
  const nativeEvent = (event, data) => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
  window.__nativeEvent = nativeEvent;
  const carryOut = (effect) => {
    if (effect.prompt) {
      nativeEvent("close-requested", { scan_active: scanActive, tray_available: tray, intent: effect.prompt, prompt: effect.id, request });
      return "prompt";
    }
    if (effect.confirmed) {
      // The runtime's deadline for a confirmed close.
      const id = effect.confirmed;
      setTimeout(() => carryOut(step("expire", id)), 10_000);
      return "wait";
    }
    if (effect.expired) {
      nativeEvent("close-expired", {});
      return "none";
    }
    if (effect.done) window.__closeLog.push(effect.done);
    return effect.done ?? effect.other ?? "none";
  };
  const ask = (intent) => {
    lastId += 1;
    state = { name: "prompting", intent, id: lastId };
    return { prompt: intent, id: lastId };
  };
  const resolve = (requested) => {
    const choice = requested ?? (tray ? "minimize" : "quit");
    state = { name: "idle" };
    return { done: choice === "minimize" && tray ? "hide" : "quit" };
  };
  const carry = (intent) => (intent === "quit" ? (state = { name: "idle" }, { done: "quit" }) : resolve());
  const answers = ["confirm", "dismiss", "choice"];
  const step = (event, given, choice) => {
    if (event === "window" || event === "quit") request = event;
    const { name, intent, id } = state;
    if (name === "confirmed") {
      if (event === "quit") { state = { ...state, intent: "quit" }; return { other: "wait" }; }
      if (event === "abort" && given === id) { state = { name: "idle" }; return {}; }
      if (event === "expire" && given === id) { state = { name: "idle" }; return { expired: true }; }
      if (event === "scan-ended" && Date.now() >= state.until) { state = { name: "idle" }; return { expired: true }; }
      if (event === "scan-ended" && !scanActive) return carry(intent);
      if (event === "confirm" && given === id) return { other: "wait" };
      return answers.includes(event) ? { other: "stale" } : {};
    }
    if (["abort", "expire", "scan-ended"].includes(event)) return {};
    if (answers.includes(event)) {
      if (name !== "prompting" || given !== id) return { other: "stale" };
      if (event === "dismiss") { state = { name: "idle" }; return {}; }
      if (event === "choice") return resolve(choice);
      if (scanActive) { state = { name: "confirmed", intent, id, until: Date.now() + 10_000 }; return { confirmed: id }; }
      return carry(intent);
    }
    if (event === "quit") {
      if (name === "prompting" && intent === "quit") return { prompt: intent, id };
      if (!scanActive) { state = { name: "idle" }; return { done: "quit" }; }
      return ask("quit");
    }
    if (name === "prompting") return { prompt: intent, id };
    if (scanActive) return ask("close");
    return resolve();
  };
  const scanEnded = () => {
    scanActive = false;
    carryOut(step("scan-ended"));
  };
  window.__windowClose = () => carryOut(step("window"));
  window.__trayQuit = () => carryOut(step("quit"));
  window.__releaseScan = (result = { status: "cancelled", scanned_files: 0, infected_count: 0, threat_details: [] }) => finish?.(result);
  const choices = { "quit-request": "quit", confirm: "confirm", dismiss: "dismiss", abort: "abort", minimize: "choice", quit: "choice" };
  window.__mockOverrides = {
    "scanner.scan": () => {
      scanActive = true;
      return new Promise((resolve) => { finish = resolve; }).then((result) => {
        // The runtime counts the scan until its request has returned.
        setTimeout(scanEnded, 0);
        return result;
      });
    },
    "scanner.cancel": (args) => {
      if (cancel === "never-answers") return new Promise(() => undefined);
      if (cancel === "fails") throw "the scanner did not answer";
      if (cancel === "already-done") return { id: args.id, cancelled: false };
      if (cancel === "stops") window.__releaseScan();
      return { id: args.id, cancelled: true };
    },
    "config.apply": () => {
      if (!slowApply) return undefined;
      // Saving the preferences takes a while; the default answer follows.
      return new Promise((resolve) => { window.__releaseApply = () => resolve(undefined); });
    },
    app_close: (args) => {
      const choice = args?.choice;
      if (choice === "abort" && abortFails) throw "the runtime did not answer";
      if (choice === "dismiss" && dismissFailsOnce && !dismissFailed) {
        dismissFailed = true;
        throw "the runtime did not answer";
      }
      const event = choice === undefined ? "window" : choices[choice];
      if (!event) throw "invalid close choice";
      return { action: carryOut(step(event, args?.prompt, choice)) };
    },
  };
}

const closed = (app) => app.page.evaluate(() => window.__closeLog);

describe("closing and quitting during a scan", () => {
  test("tray Quit without a scan quits at once", async () => {
    const app = await openApp(closeRuntime, { tray: true });
    await app.page.evaluate(() => window.__trayQuit());
    assert.deepEqual(await closed(app), ["quit"]);
    assert.equal(await app.page.getByRole("dialog").count(), 0);
    await app.close();
  });

  test("closing the window while the Quit confirmation is open still quits", async () => {
    const app = await openApp(closeRuntime, { tray: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    // Alt+F4 while the dialog is open.
    await app.page.evaluate(() => window.__windowClose());
    await app.page.waitForTimeout(100);
    assert.equal(await app.page.getByRole("dialog").count(), 1);
    await dialog.getByRole("button", { name: "Cancel Scan and Quit" }).click();
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    assert.deepEqual(await closed(app), ["quit"]);
    await app.close();
  });

  test("a window close right after the tray Quit, before a render, still quits", async () => {
    const app = await openApp(closeRuntime, { tray: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    // Both events in one task, so React has no render in between.
    await app.page.evaluate(() => {
      window.__trayQuit();
      window.__windowClose();
    });
    await app.page.getByRole("dialog").getByRole("button", { name: "Cancel Scan and Quit" }).click();
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    assert.deepEqual(await closed(app), ["quit"]);
    await app.close();
  });

  test("keeping the scan drops the pending Quit, and the next window close hides", async () => {
    const app = await openApp(closeRuntime, { tray: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Keep Scanning" }).click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(await app.page.evaluate(() => window.__closeState()), "idle");
    await app.page.evaluate(() => window.__windowClose());
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    assert.deepEqual(await closed(app), ["hide"]);
    await app.close();
  });

  test("a scan that ends while the Quit confirmation is open still quits on confirm", async () => {
    const app = await openApp(closeRuntime, { tray: true, cancel: "slow" });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    const [scan] = await app.calls("scanner.scan");
    const result = { status: "clean", scanned_files: 12, infected_count: 0, threat_details: [] };
    await app.page.evaluate(({ id, result }) => window.__nativeEvent("scan-complete", { id, result }), { id: scan.id, result });
    await app.page.evaluate((result) => window.__releaseScan(result), result);
    const confirm = dialog.locator(".dialog-actions").getByRole("button", { name: "Quit", exact: true });
    await confirm.waitFor();
    // The window is closed after the scan ended, with the confirmation still open.
    await app.page.evaluate(() => window.__windowClose());
    await app.page.waitForTimeout(200);
    assert.equal(await app.page.getByRole("dialog").count(), 1, "a second close dialog opened over the Quit confirmation");
    await confirm.click();
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    assert.deepEqual(await closed(app), ["quit"]);
    await app.close();
  });

  test("a confirmed Quit holds while the scan stops, also against Escape and window closes", async () => {
    const app = await openApp(closeRuntime, { tray: true, cancel: "slow" });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Quit" }).click();
    await dialog.waitFor({ state: "detached" });
    // The scan is still stopping: Escape, then X or Alt+F4.
    await app.page.keyboard.press("Escape");
    await app.page.evaluate(() => window.__windowClose());
    await app.page.evaluate(() => window.__releaseScan());
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await closed(app), ["quit"]);
    assert.equal(await app.page.getByRole("dialog").count(), 0, "a close dialog opened while the confirmed Quit waited");
    await app.close();
  });

  test("a tray Quit while a confirmed window close stops the scan quits without asking", async () => {
    const app = await openApp(closeRuntime, { tray: true, cancel: "slow" });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__windowClose());
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await dialog.waitFor({ state: "detached" });
    await app.page.evaluate(() => window.__trayQuit());
    await app.page.waitForTimeout(100);
    assert.equal(await app.page.getByRole("dialog").count(), 0, "the tray Quit asked again");
    await app.page.evaluate(() => window.__releaseScan());
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await closed(app), ["quit"]);
    assert.equal(await app.page.getByRole("dialog").count(), 0);
    await app.close();
  });

  test("a window close while the confirmed Quit still saves the preferences keeps the Quit", async () => {
    const app = await openApp(closeRuntime, { tray: true, slowApply: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await nav(app.page, "Preferences");
    const categories = app.page.getByRole("navigation", { name: "Preference categories" });
    await categories.getByRole("button", { name: "Database", exact: true }).click();
    await app.page.getByLabel("Database Mirror").fill("mirror.example");
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Quit" }).click();
    await app.page.waitForFunction(() => typeof window.__releaseApply === "function");
    // Alt+F4 and Escape while the preferences are still being saved: the
    // dialog waits for the runtime's answer and nothing changes.
    await app.page.evaluate(() => window.__windowClose());
    await app.page.keyboard.press("Escape");
    await app.page.waitForTimeout(100);
    assert.equal(await dialog.count(), 1);
    assert.equal(await dialog.getByRole("button", { name: "Cancel Scan and Quit" }).getAttribute("aria-disabled"), "true");
    assert.equal(await app.page.evaluate(() => window.__closeState()), "prompting:quit");
    await app.page.evaluate(() => window.__releaseApply());
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await closed(app), ["quit"]);
    assert.equal(await app.page.getByRole("dialog").count(), 0);
    await app.close();
  });

  test("the runtime's own deadline decides that ClamUI stays open, also if abort is lost", async () => {
    const app = await openApp(closeRuntime, { tray: true, cancel: "slow", abortFails: true }, { clock: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    await app.page.getByRole("dialog").getByRole("button", { name: "Cancel Scan and Quit" }).click();
    await app.page.clock.runFor(11_000);
    await app.page.getByText("ClamUI stays open", { exact: false }).waitFor();
    // The scan ends late; what the window said must hold.
    await app.page.evaluate(() => window.__releaseScan());
    await app.page.clock.runFor(1_000);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await closed(app), [], "quit after the window said ClamUI stays open");
    assert.equal(await app.page.evaluate(() => window.__closeState()), "idle");
    await app.close();
  });

  test("a confirmed Quit whose scan cancel fails leaves nothing pending", async () => {
    const app = await openApp(closeRuntime, { tray: true, cancel: "fails" });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Quit" }).click();
    await app.page.getByText("the scanner did not answer", { exact: false }).first().waitFor();
    await app.page.waitForFunction(() => window.__closeState() === "idle");
    // A later window close asks as a plain close again.
    await app.page.evaluate(() => window.__windowClose());
    await dialog.getByRole("button", { name: "Keep Scanning" }).click();
    await dialog.waitFor({ state: "detached" });
    assert.deepEqual(await closed(app), []);
    assert.equal(await app.page.evaluate(() => window.__closeState()), "idle");
    await app.close();
  });

  test("Ctrl+Q saves the preferences first, also when the window still shows a scan that has ended", async () => {
    const app = await openApp(closeRuntime, { tray: true });
    await nav(app.page, "Preferences");
    const categories = app.page.getByRole("navigation", { name: "Preference categories" });
    await categories.getByRole("button", { name: "Database", exact: true }).click();
    await app.page.getByLabel("Database Mirror").fill("mirror.example");
    // The runtime has no scan any more; the window has not heard yet.
    await app.page.evaluate(() => window.__nativeEvent("scan-progress", { id: "scan-late" }));
    // Let the window render with that scan before the shortcut.
    await app.page.waitForTimeout(200);
    await app.page.keyboard.press("Control+q");
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    assert.deepEqual(await closed(app), ["quit"]);
    const configs = (await app.calls("config.apply")).map((call) => call.configs.map((config) => config.values.DatabaseMirror?.[0]));
    assert.deepEqual(configs, [["mirror.example"]], "quit without saving the preferences");
    await app.close();
  });

  test("a lost Keep Scanning never lets a later window close quit", async () => {
    // Minimize to tray: tray Quit during a scan, Keep Scanning, and that
    // dismissal is lost. Alt+F4 after the scan ended must only hide.
    const app = await openApp(closeRuntime, { tray: true, cancel: "slow", dismissFailsOnce: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__trayQuit());
    const dialog = app.page.getByRole("dialog");
    // The Quit prompt says Quit, never a plain Close.
    await dialog.getByRole("button", { name: "Cancel Scan and Quit" }).waitFor();
    assert.equal(await dialog.locator(".dialog-actions").getByRole("button", { name: /Close/ }).count(), 0);
    await dialog.getByRole("button", { name: "Keep Scanning" }).click();
    await dialog.waitFor({ state: "detached" });
    assert.equal(await app.page.evaluate(() => window.__closeState()), "prompting:quit");
    await app.page.evaluate(() => window.__releaseScan());
    await app.page.waitForFunction(() => window.__closeState() === "prompting:quit" && !document.querySelector(".page")?.textContent?.includes("Cancel scan"));
    await app.page.waitForTimeout(200);
    await app.page.evaluate(() => window.__windowClose());
    await app.page.waitForTimeout(300);
    // Argus' repro: a dialog here offered "Close", which confirmed the old Quit.
    assert.equal(await dialog.count(), 0, "the dropped Quit prompt came back as a dialog");
    await app.page.waitForFunction(() => window.__closeLog.length > 0);
    await app.page.waitForTimeout(100);
    assert.deepEqual(await closed(app), ["hide"]);
    const dismissals = (await app.calls("app_close")).filter((call) => call.choice === "dismiss").map((call) => call.prompt);
    assert.deepEqual(dismissals, [1, 1]);
    assert.equal(await app.page.evaluate(() => window.__closeState()), "idle");
    await app.close();
  });
});

describe("privileged helper", () => {
  test("a missing helper without installer is explained and leads to the repair instructions", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "privileged.status": () => ({
          version: "0.6.1",
          installed: false,
          installable: false,
          needs_onboarding: true,
          detail: "the canonical privileged helper is missing",
        }),
      };
    });
    const notice = app.page.locator(".helper-notice");
    await notice.waitFor();
    assert.equal(await app.page.getByRole("dialog").count(), 0, "a host without an installer gets the install dialog");
    const text = await notice.innerText();
    assert.doesNotMatch(text, /canonical/, "the notice shows the internal status text");
    assert.match(text, /the helper is not installed/);
    await notice.getByRole("button", { name: "How to get the helper" }).click();
    const [opened] = await app.calls("open_external");
    assert.equal(opened?.url, "https://clamui.com/docs/installation/#privileged-helper");
    await notice.getByRole("button", { name: "Dismiss" }).click();
    await notice.waitFor({ state: "detached" });
    await app.close();
  });

  test("an untrusted helper leads to the repair steps", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "privileged.status": () => { throw "the canonical privileged helper is not a root-owned immutable executable"; },
      };
    });
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    assert.match(await dialog.innerText(), /Protected settings are blocked/);
    await dialog.getByRole("button", { name: "Open repair instructions" }).click();
    const [opened] = await app.calls("open_external");
    assert.equal(opened?.url, "https://clamui.com/docs/troubleshooting/#privileged-helper-is-not-trusted");
    await app.close();
  });
});

describe("sidebar", () => {
  test("keeps the secondary pages in a collapsed More group", async () => {
    const app = await openApp();
    const sidebar = app.page.getByRole("navigation", { name: "Views" });
    const more = sidebar.getByRole("button", { name: "More", exact: true });
    assert.equal(await more.getAttribute("aria-expanded"), "false");
    assert.equal(await sidebar.getByRole("button", { name: "Statistics", exact: true }).count(), 0, "Statistics shows while More is collapsed");
    await more.focus();
    await app.page.keyboard.press("Enter");
    assert.equal(await more.getAttribute("aria-expanded"), "true");
    await sidebar.getByRole("button", { name: "Statistics", exact: true }).click();
    await more.click();
    assert.equal(await more.getAttribute("aria-expanded"), "false");
    await app.close();
  });

  test("a shortcut to a page in the More group opens the group", async () => {
    const app = await openApp();
    await app.page.keyboard.press("Control+7");
    const entry = app.page.getByRole("navigation", { name: "Views" }).getByRole("button", { name: "Statistics", exact: true });
    await entry.waitFor();
    assert.equal(await entry.getAttribute("aria-current"), "page");
    // Collapsed on the same page, the shortcut opens the group again.
    const more = app.page.getByRole("navigation", { name: "Views" }).getByRole("button", { name: "More", exact: true });
    await more.click();
    assert.equal(await more.getAttribute("aria-expanded"), "false");
    await app.page.keyboard.press("Control+7");
    assert.equal(await more.getAttribute("aria-expanded"), "true");
    await app.close();
  });

  test("the Documentation button opens the documentation site", async () => {
    const app = await openApp();
    await app.page.getByRole("navigation", { name: "Menu" }).getByRole("button", { name: "Documentation", exact: true }).click();
    const [opened] = await app.calls("open_external");
    assert.equal(opened?.url, "https://clamui.com/docs/");
    await app.close();
  });
});

describe("narrow window", () => {
  test("a page header is only as tall as its title in a narrow window", async () => {
    const app = await openApp();
    await app.page.setViewportSize({ width: 640, height: 700 });
    for (const name of ["Quarantine", "Logs", "Statistics"]) {
      await nav(app.page, name);
      const title = app.page.locator(".page-header:visible > div:first-child").first();
      await title.waitFor();
      const { box, content } = await title.evaluate((element) => {
        const children = [...element.children].map((child) => child.getBoundingClientRect());
        return { box: element.getBoundingClientRect().height, content: Math.max(...children.map((rect) => rect.bottom)) - element.getBoundingClientRect().top };
      });
      assert.ok(box - content < 8, `${name}: title block is ${Math.round(box)} px for ${Math.round(content)} px of text`);
    }
    await app.close();
  });
});

describe("quarantine", () => {
  test("restoring a file asks first, then restores that entry and refreshes the list", async () => {
    const app = await openApp(() => {
      let restored = false;
      const empty = { entries: [], totalSize: 0, entryCount: 0, matchedCount: 0, cursor: null, nextCursor: null };
      window.__mockOverrides = {
        "quarantine.restore": () => { restored = true; return { status: "success" }; },
        // After the restore the list is empty; before it the default entry is served.
        "quarantine.list": () => (restored ? empty : undefined),
      };
    });
    await nav(app.page, "Quarantine");
    await app.page.getByRole("button", { name: "Restore", exact: true }).click();
    const dialog = app.page.getByRole("dialog", { name: "Restore Quarantined File?" });
    assert.match(await dialog.innerText(), /restored to \/home\/user\/Downloads\/eicar\.com/);
    assert.deepEqual(await app.calls("quarantine.restore"), [], "nothing is restored before the confirmation");
    await dialog.getByRole("button", { name: "Restore Anyway" }).click();
    await app.page.getByText("File restored successfully.").waitFor();
    assert.deepEqual(await app.calls("quarantine.restore"), [{ id: 1 }]);
    await app.page.getByText("No Quarantined Files.", { exact: false }).waitFor();
    await app.close();
  });

  test("a focused Delete button shows an inner ring in the danger foreground colour", async () => {
    const app = await openApp();
    await nav(app.page, "Quarantine");
    const remove = app.page.getByRole("button", { name: "Delete", exact: true });
    await remove.waitFor();
    await app.page.keyboard.press("Shift");
    await remove.focus();
    // Let any box-shadow transition settle before reading the ring.
    await remove.evaluate((element) => Promise.all(element.getAnimations().map((animation) => animation.finished)));
    const ring = await remove.evaluate((element) => ({
      visible: element.matches(":focus-visible"),
      shadow: getComputedStyle(element).boxShadow,
      foreground: getComputedStyle(element).color,
    }));
    assert.ok(ring.visible, "keyboard focus is visible");
    assert.match(ring.shadow, /inset/, "the filled button has an inner ring");
    assert.ok(ring.shadow.includes(ring.foreground), `ring ${ring.shadow} uses ${ring.foreground}`);
    await app.close();
  });

  test("a failed delete keeps the entry and shows the runtime's reason", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = { "quarantine.delete": () => { throw "the quarantined payload failed its integrity check"; } };
    });
    await nav(app.page, "Quarantine");
    await app.page.getByRole("button", { name: "Delete", exact: true }).click();
    await app.page.getByRole("dialog").getByRole("button", { name: "Delete", exact: true }).click();
    await app.page.locator(".status-banner.error").waitFor();
    assert.equal(await app.page.locator(".status-banner.error span").innerText(), "Failed to delete quarantined file: the quarantined payload failed its integrity check");
    assert.equal(await app.page.getByRole("heading", { name: "Win.Test.EICAR_HDB-1" }).count(), 1);
    await app.close();
  });

  test("deleting old items asks first with their count, then deletes them", async () => {
    const app = await openApp(() => {
      let cleaned = false;
      const empty = { entries: [], totalSize: 0, entryCount: 0, matchedCount: 0, cursor: null, nextCursor: null };
      window.__mockOverrides = {
        "quarantine.count_old": () => ({ count: 3, ids: [4, 7, 9], unplaced: 1 }),
        "quarantine.cleanup": () => { cleaned = true; return { removed: 3, failed: [] }; },
        "quarantine.list": () => (cleaned ? empty : undefined),
      };
    });
    await nav(app.page, "Quarantine");
    await app.page.getByRole("button", { name: /Older Than 30 Days|Clear Old Items/ }).click();
    const dialog = app.page.getByRole("dialog", { name: "Delete 3 Items Older Than 30 Days?" });
    await dialog.waitFor({ timeout: 2_000 });
    assert.deepEqual(await app.calls("quarantine.cleanup"), [], "nothing is deleted before the confirmation");
    assert.match(await dialog.innerText(), /cannot be undone/);
    assert.match(await dialog.innerText(), /1 file with an unclear detection time is kept\./);
    await dialog.getByRole("button", { name: "Delete", exact: true }).click();
    await app.page.getByText("Removed 3 old quarantine entries.").waitFor();
    assert.deepEqual(await app.calls("quarantine.cleanup"), [{ ids: [4, 7, 9], days: 30 }], "the cleanup deletes the entries that were counted");
    await app.close();
  });

  test("deleting old items reports entries that could not be deleted", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "quarantine.count_old": () => ({ count: 3, ids: [4, 7, 9], unplaced: 0 }),
        "quarantine.cleanup": () => ({ removed: 1, failed: [7, 9] }),
      };
    });
    await nav(app.page, "Quarantine");
    await app.page.getByRole("button", { name: /Older Than 30 Days|Clear Old Items/ }).click();
    await app.page.getByRole("dialog").getByRole("button", { name: "Delete", exact: true }).click();
    await app.page.locator(".status-banner.error").getByText("2 old quarantine entries could not be deleted. They are still listed.").waitFor({ timeout: 2_000 });
    await app.close();
  });

  test("a count that arrives after leaving Quarantine opens no dialog", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "quarantine.count_old": () => new Promise((resolve) => { window.__releaseCount = () => resolve({ count: 2, ids: [1, 2], unplaced: 0 }); }),
      };
    });
    await nav(app.page, "Quarantine");
    await app.page.getByRole("button", { name: /Older Than 30 Days|Clear Old Items/ }).click();
    await app.page.waitForFunction(() => typeof window.__releaseCount === "function");
    await nav(app.page, "Dashboard");
    await app.page.evaluate(() => window.__releaseCount());
    await app.page.waitForTimeout(200);
    assert.equal(await app.page.getByRole("dialog").count(), 0, "no dialog over the Dashboard");
    await nav(app.page, "Quarantine");
    await app.page.waitForTimeout(200);
    assert.equal(await app.page.getByRole("dialog").count(), 0, "the late count is dropped, not shown on return");
    await app.close();
  });

  test("deleting old items with none older than 30 days says so and deletes nothing", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = { "quarantine.count_old": () => ({ count: 0, ids: [], unplaced: 0 }) };
    });
    await nav(app.page, "Quarantine");
    await app.page.getByRole("button", { name: /Older Than 30 Days|Clear Old Items/ }).click();
    await app.page.getByText("No quarantined files are older than 30 days.").waitFor({ timeout: 2_000 });
    assert.equal(await app.page.getByRole("dialog").count(), 0);
    assert.deepEqual(await app.calls("quarantine.cleanup"), []);
    await app.close();
  });
});

describe("database update", () => {
  test("an update reports its outcome and refreshes the status", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        "updater.update": () => ({
          status: "success", stdout: "", stderr: "", exit_code: 0, databases_updated: 1, error_message: null,
          update_method: "manual", updated_databases: ["daily.cld"], up_to_date_databases: [], rate_limited_databases: {},
        }),
      };
    });
    await nav(app.page, "Database");
    await app.page.getByRole("button", { name: "Update database" }).click();
    await app.page.locator(".toast.success").waitFor();
    assert.equal(await app.page.locator(".toast.success").getByText("Database update completed").count(), 1);
    assert.equal((await app.calls("updater.update")).length, 1);
    assert.ok((await app.calls("updater.status")).length >= 2, "status is read again after the update");
    await app.close();
  });

  test("a failed update shows the runtime's message", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = { "updater.update": () => { throw "freshclam could not reach the database mirror"; } };
    });
    await nav(app.page, "Database");
    await app.page.getByRole("button", { name: "Update database" }).click();
    const alert = app.page.locator(".page").getByRole("alert");
    await alert.waitFor();
    assert.equal(await alert.innerText(), "freshclam could not reach the database mirror");
    assert.equal(await app.page.getByRole("button", { name: "Update database" }).isEnabled(), true);
    await app.close();
  });
});

describe("preferences flush", () => {
  async function editMirror(page, value) {
    const categories = page.getByRole("navigation", { name: "Preference categories" });
    await categories.getByRole("button", { name: "Database", exact: true }).click();
    const mirror = page.getByLabel("Database Mirror");
    await mirror.fill(value);
    return categories;
  }
  const appliedConfigs = async (app) => (await app.calls("config.apply")).map((call) => call.configs.map((config) => [config.kind, config.values.DatabaseMirror?.[0]]));

  test("leaving a section saves directly writable files at once", async () => {
    const app = await openApp();
    await nav(app.page, "Preferences");
    const categories = await editMirror(app.page, "mirror.example");
    await categories.getByRole("button", { name: "Scanner", exact: true }).click();
    await app.page.locator(".toast.success").getByText("Changes saved.").waitFor();
    assert.deepEqual(await appliedConfigs(app), [[["freshclam", "mirror.example"]]]);
    await app.close();
  });

  test("a file that needs authorization waits for the full flush from Save", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = { "config.needs_elevation": () => ({ needs_elevation: true }) };
    });
    await nav(app.page, "Preferences");
    const categories = await editMirror(app.page, "mirror.example");
    await categories.getByRole("button", { name: "Scanner", exact: true }).click();
    await app.page.waitForFunction(() => window.__ipcCalls.some((call) => call.action === "config.needs_elevation"));
    await app.page.waitForTimeout(300);
    assert.deepEqual(await appliedConfigs(app), [], "leaving the section must not ask for authorization");
    await app.page.getByRole("button", { name: "Save", exact: true }).click();
    await app.page.locator(".toast.success").getByText("All settings saved.").waitFor();
    assert.deepEqual(await appliedConfigs(app), [[["freshclam", "mirror.example"]]]);
    await app.close();
  });

  test("a partly applied flush reports it and keeps the unsaved file pending", async () => {
    const app = await openApp(() => {
      let attempts = 0;
      window.__mockOverrides = {
        "config.apply": (args) => {
          attempts += 1;
          if (attempts > 1) return { status: "applied", manual_configurations: [], configs: args.configs.map((config) => ({ ...config, changed: true, written: true })) };
          return {
            status: "partially_applied",
            manual_configurations: [],
            configs: args.configs.map((config) => ({ kind: config.kind, path: config.path, changed: true, written: false, error: "permission denied" })),
          };
        },
      };
    });
    await nav(app.page, "Preferences");
    await editMirror(app.page, "mirror.example");
    await app.page.getByRole("button", { name: "Save", exact: true }).click();
    await app.page.getByText("Some changes could not be applied.").waitFor();
    assert.equal(await app.page.locator(".toast.success").count(), 0);
    // The edit stays pending, so the next flush sends it again.
    await app.page.getByRole("button", { name: "Save", exact: true }).click();
    await app.page.locator(".toast.success").getByText("All settings saved.").waitFor();
    assert.deepEqual(await appliedConfigs(app), [[["freshclam", "mirror.example"]], [["freshclam", "mirror.example"]]]);
    await app.close();
  });
});

describe("VirusTotal key", () => {
  const KEY = "0123456789abcdef".repeat(4);

  test("a saved key goes only to the keyring request and never stays in the page", async () => {
    const app = await openApp(() => {
      let saved = false;
      window.__mockOverrides = {
        "virustotal.key_save": () => { saved = true; return { present: true, masked: "0123…cdef", backend: "secret_service", status: "configured" }; },
        "virustotal.key_status": () => (saved
          ? { present: true, masked: "0123…cdef", backend: "secret_service", status: "configured" }
          : { present: false, backend: "none", status: "not_configured" }),
      };
    });
    await nav(app.page, "Preferences");
    await app.page.getByRole("navigation", { name: "Preference categories" }).getByRole("button", { name: "VirusTotal", exact: true }).click();
    const input = app.page.getByRole("textbox", { name: /^API Key/ });
    await input.fill(KEY);
    await app.page.getByRole("button", { name: "Save Key" }).click();
    await app.page.getByText("Configured (0123…cdef)", { exact: false }).waitFor();
    assert.equal(await input.inputValue(), "");
    const leaks = await app.page.evaluate((key) => {
      const found = [];
      if (document.documentElement.outerHTML.includes(key)) found.push("DOM");
      for (const store of [sessionStorage, localStorage]) {
        for (let index = 0; index < store.length; index += 1) {
          if (store.getItem(store.key(index))?.includes(key)) found.push(`storage ${store.key(index)}`);
        }
      }
      for (const input of document.querySelectorAll("input")) if (input.value.includes(key)) found.push("input value");
      for (const call of window.__ipcCalls) if (call.action !== "virustotal.key_save" && JSON.stringify(call.args).includes(key)) found.push(call.action);
      return found;
    }, KEY);
    assert.deepEqual(leaks, []);
    assert.deepEqual(app.consoleText.filter((line) => line.includes(KEY)), []);
    assert.deepEqual(await app.calls("virustotal.key_save"), [{ key: KEY }]);
    await app.close();
  });

  test("a failed save does not echo the runtime's error, which may quote the key", async () => {
    const app = await openApp((key) => {
      window.__mockOverrides = { "virustotal.key_save": () => { throw `keyring refused ${key}`; } };
    }, KEY);
    await nav(app.page, "Preferences");
    await app.page.getByRole("navigation", { name: "Preference categories" }).getByRole("button", { name: "VirusTotal", exact: true }).click();
    await app.page.getByRole("textbox", { name: /^API Key/ }).fill(KEY);
    await app.page.getByRole("button", { name: "Save Key" }).click();
    await app.page.locator(".toast.error").getByText("Unable to save the API key").waitFor();
    const html = await app.page.evaluate(() => document.body.innerText);
    assert.equal(html.includes(KEY), false);
    await app.close();
  });
});

describe("quarantine page", () => {
  test("names the page, the entry state and the search field once each", async () => {
    const app = await openApp();
    await nav(app.page, "Quarantine");
    await app.page.getByRole("heading", { name: "Win.Test.EICAR_HDB-1" }).waitFor();
    const page = app.page.getByRole("region", { name: "Quarantine" });
    assert.equal(await app.page.getByRole("heading", { name: "Quarantine", exact: true }).count(), 1, "one Quarantine title");
    assert.equal(await page.locator(".quarantine-entry").getByText("Quarantined", { exact: true }).count(), 1, "only the date label says Quarantined");
    const search = page.getByRole("searchbox", { name: "Search by threat name or path" });
    assert.equal(await search.getAttribute("placeholder"), null, "the visible label is not repeated as placeholder");
    await app.close();
  });
});

describe("quick scan", () => {
  test("each window width offers exactly one Quick Scan button on the dashboard", async () => {
    const app = await openApp();
    const quickScans = () => app.page.getByRole("button", { name: /Quick Scan/ }).count();
    await app.page.setViewportSize({ width: 1280, height: 760 });
    assert.equal(await quickScans(), 1, "1280 px dashboard");
    await app.page.getByRole("button", { name: "Quick Scan", exact: true }).waitFor();
    await app.page.setViewportSize({ width: 1000, height: 760 });
    assert.equal(await quickScans(), 1, "1000 px dashboard");
    await nav(app.page, "Scan");
    await app.page.setViewportSize({ width: 1280, height: 760 });
    assert.equal(await app.page.locator(".header-actions").getByRole("button", { name: /Quick Scan/ }).count(), 1, "other pages keep the header button");
    await app.close();
  });

  test("one Quick Scan on both sides of 1100 px, switched by one media query", async () => {
    const app = await openApp();
    const quickScans = () => app.page.getByRole("button", { name: /Quick Scan/ }).count();
    for (const width of [1100, 1101]) {
      await app.page.setViewportSize({ width, height: 760 });
      assert.equal(await quickScans(), 1, `${width} px dashboard`);
    }
    // Chromium rounds viewport widths, so a fractional width (1100.5 px under
    // display scaling) is checked through the rules: the header copy hides
    // under the exact negation of the query that hides the dashboard card.
    const queries = await app.page.evaluate(() => {
      const hiding = (selector) => [...document.styleSheets].flatMap((sheet) => [...sheet.cssRules])
        .filter((rule) => rule instanceof CSSMediaRule)
        .filter((rule) => [...rule.cssRules].some((inner) => inner.selectorText?.includes(selector) && inner.style.display === "none"))
        .map((rule) => rule.conditionText);
      return { card: hiding(".dashboard-quick-scan"), header: hiding(".header-quick-scan.on-dashboard") };
    });
    assert.equal(queries.card.length, 1);
    assert.deepEqual(queries.header, [`not all and ${queries.card[0]}`]);
    await app.close();
  });

  test("the dashboard card follows the header rule when the scanner status fails", async () => {
    const app = await openApp(() => { window.__mockOverrides = { "scanner.status": () => { throw new Error("status unavailable"); } }; });
    await app.page.setViewportSize({ width: 1280, height: 760 });
    const card = app.page.getByRole("button", { name: "Quick Scan", exact: true });
    assert.equal(await card.isEnabled(), true, "1280 px dashboard card");
    await app.page.setViewportSize({ width: 1000, height: 760 });
    assert.equal(await app.page.locator(".header-actions").getByRole("button", { name: "Quick Scan", exact: true }).isEnabled(), true, "1000 px header button");
    await app.close();
  });
});

// The shipped catalogs in the shape the core sends (msgid -> forms), so a flow
// can check a layout in every language.
function poCatalog(language) {
  const unquote = (line) => JSON.parse(line.slice(line.indexOf('"')));
  const messages = {};
  for (const block of readFileSync(resolve("..", "po", `${language}.po`), "utf8").split(/\n\n+/)) {
    if (/^msgctxt /m.test(block)) continue;
    let field = null;
    const values = { msgid: "", msgstr: "" };
    for (const line of block.split("\n")) {
      const head = /^(msgid|msgstr(?:\[0\])?) /.exec(line);
      if (head) { field = head[1].startsWith("msgstr") ? "msgstr" : "msgid"; values[field] = unquote(line); }
      else if (line.startsWith('"') && field) values[field] += unquote(line);
      else if (!line.startsWith("#")) field = null;
    }
    if (values.msgid && values.msgstr) messages[values.msgid] = [values.msgstr];
  }
  return { language, languages: [{ code: language, name: language }], messages, plural_rule: "nplurals=2; plural=(n != 1);" };
}

const shippedLanguages = ["en", ...readFileSync(resolve("..", "po", "LINGUAS"), "utf8").split("\n").map((line) => line.trim()).filter((line) => line && !line.startsWith("#"))];

describe("action labels", () => {
  test("the main scan actions show their names in the default 900 px window", async () => {
    const app = await openApp();
    await app.page.setViewportSize({ width: 900, height: 700 });
    const header = app.page.locator(".header-actions");
    assert.equal((await header.getByRole("button", { name: "Scan", exact: true }).innerText()).trim(), "Scan");
    assert.equal((await header.getByRole("button", { name: "Quick Scan", exact: true }).innerText()).trim(), "Quick Scan");
    await nav(app.page, "Scan");
    await app.page.getByRole("button", { name: "Add Folders" }).click();
    assert.equal((await app.page.getByRole("button", { name: "Start Scan" }).innerText()).trim(), "Start Scan");
    await app.close();
  });

  test("an icon-only button shows its name while it has keyboard focus", async () => {
    const app = await openApp();
    await app.page.setViewportSize({ width: 760, height: 700 });
    const button = app.page.locator(".header-actions").getByRole("button", { name: "Quick Scan", exact: true });
    const labelWidth = () => button.evaluate((element) => element.querySelector(".header-action-name")?.getBoundingClientRect().width ?? 0);
    assert.ok(await labelWidth() <= 1, "the label is hidden in a 760 px window");
    await button.focus();
    await app.page.keyboard.press("Shift+Tab");
    await app.page.keyboard.press("Tab");
    const bubble = await button.evaluate((element) => {
      const label = element.querySelector(".header-action-name");
      return label ? { text: label.textContent, width: label.getBoundingClientRect().width } : null;
    });
    assert.equal(bubble?.text, "Quick Scan");
    assert.ok(bubble.width > 20, "the label shows as a bubble while focused");
    await app.close();
  });

  for (const language of shippedLanguages) {
    test(`header names contain the visible text and focus bubbles stay inside a 360 px window (${language})`, async () => {
      const catalog = poCatalog(language);
      const app = await openApp((messages) => { window.__mockOverrides = { "i18n.catalog": () => messages }; }, catalog, { ready: catalog.messages.Dashboard?.[0] ?? "Dashboard" });
      const buttons = app.page.locator(".header-actions > .button, .header-actions > .application-menu > .button");
      for (const width of [1280, 900, 760]) {
        await app.page.setViewportSize({ width, height: 700 });
        for (const button of await buttons.all()) {
          if (!(await button.isVisible())) continue;
          const visible = (await button.innerText()).trim();
          if (!visible) continue;
          const name = /- button "(.*)"/.exec(await button.ariaSnapshot())?.[1] ?? "";
          assert.ok(name.includes(visible), `${width} px: name "${name}" contains the visible "${visible}"`);
        }
      }
      await app.page.setViewportSize({ width: 360, height: 640 });
      for (const button of await buttons.all()) {
        if (await button.isDisabled()) continue;
        await button.focus();
        await app.page.keyboard.press("Shift+Tab");
        await app.page.keyboard.press("Tab");
        const box = await button.evaluate((element) => {
          const label = element.querySelector(".header-action-name");
          if (label && getComputedStyle(label).position === "absolute" && label.getBoundingClientRect().width > 1) {
            const rect = label.getBoundingClientRect();
            return { text: label.textContent, left: rect.left, right: rect.right };
          }
          const after = getComputedStyle(element, "::after");
          if (after.content === "none") return null;
          const right = element.getBoundingClientRect().right;
          return { text: after.content, left: right - parseFloat(after.width), right };
        });
        if (!box) continue;
        assert.ok(box.left >= 0 && box.right <= 360, `bubble ${box.text} spans ${Math.round(box.left)} to ${Math.round(box.right)}`);
      }
      await app.close();
    });
  }
});

describe("VirusTotal button", () => {
  test("works only with one regular file and shows why otherwise", async () => {
    const app = await openApp(() => {
      window.__mockOverrides = {
        choose_paths: ({ options }) => ({ paths: options?.directory ? ["/home/user/Downloads"] : ["/home/user/Downloads/report.pdf"] }),
        "virustotal.can_scan": ({ path }) => ({ file: path === "/home/user/Downloads/report.pdf" }),
      };
    });
    await nav(app.page, "Scan");
    const button = app.page.getByRole("button", { name: "Scan with VirusTotal" });
    const state = () => button.evaluate((element) => ({
      unavailable: element.getAttribute("aria-disabled") === "true" || element.disabled,
      description: element.getAttribute("aria-describedby") ? document.getElementById(element.getAttribute("aria-describedby"))?.textContent ?? null : null,
    }));
    const visibleHint = async (text) => {
      await app.page.getByText(text, { exact: true }).waitFor();
      assert.deepEqual(await state(), { unavailable: true, description: text });
    };
    await visibleHint("Add one file to scan it with VirusTotal.");
    await button.focus();
    assert.equal(await button.evaluate((element) => document.activeElement === element), true, "keyboard focus reaches the unavailable button");

    await app.page.getByRole("button", { name: "Add Folders" }).click();
    await app.page.getByText("/home/user/Downloads", { exact: true }).waitFor();
    await visibleHint("VirusTotal scans files, not folders. Choose one file to use it.");
    await button.press("Enter");
    assert.equal(await app.page.getByRole("dialog").count(), 0, "a folder does not open VirusTotal");

    await app.page.getByRole("button", { name: "Add Files" }).click();
    await app.page.getByText("/home/user/Downloads/report.pdf").waitFor();
    await visibleHint("VirusTotal scans one file at a time. Remove the other targets to use it.");

    await app.page.getByRole("button", { name: "Clear All" }).click();
    await app.page.getByRole("button", { name: "Add Files" }).click();
    await app.page.getByText("/home/user/Downloads/report.pdf").waitFor();
    await app.page.waitForFunction(() => document.querySelector('[aria-label="Scan with VirusTotal"]')?.getAttribute("aria-disabled") === "false");
    assert.deepEqual(await state(), { unavailable: false, description: null }, "one file");
    await app.close();
  });

  test("a path chosen again waits for its own check, not the earlier answer", async () => {
    const app = await openApp(() => {
      // The first check finds a file. Then a folder takes that path, and its
      // check answers only on __answerCheck.
      let checks = 0;
      window.__mockOverrides = {
        choose_paths: () => ({ paths: ["/home/user/sample"] }),
        "virustotal.can_scan": () => {
          checks += 1;
          if (checks === 1) return { file: true };
          return new Promise((resolve) => { window.__answerCheck = () => resolve({ file: false }); });
        },
      };
    });
    await nav(app.page, "Scan");
    const button = app.page.getByRole("button", { name: "Scan with VirusTotal" });
    const unavailable = () => button.evaluate((element) => element.getAttribute("aria-disabled") === "true" || element.disabled);
    await app.page.getByRole("button", { name: "Add Files" }).click();
    await app.page.waitForFunction(() => document.querySelector('[aria-label="Scan with VirusTotal"]')?.getAttribute("aria-disabled") === "false");

    await app.page.getByRole("button", { name: "Remove" }).click();
    await app.page.getByText("No targets added").waitFor();
    await app.page.getByRole("button", { name: "Add Files" }).click();
    await app.page.getByText("/home/user/sample", { exact: true }).waitFor();
    await app.page.waitForFunction(() => typeof window.__answerCheck === "function");
    assert.equal(await unavailable(), true, "the earlier file answer still counts for the new selection");
    await button.press("Enter");
    await app.page.waitForTimeout(100);
    assert.equal(await app.page.getByRole("dialog").count(), 0, "VirusTotal opened before the new check answered");

    await app.page.evaluate(() => window.__answerCheck());
    await app.page.getByText("VirusTotal scans files, not folders. Choose one file to use it.", { exact: true }).waitFor();
    assert.equal(await unavailable(), true);
    await app.close();
  });

  test("a target that is neither a file nor a folder keeps the folder hint away", async () => {
    const app = await openApp(() => {
      // A symlink, a missing path or an unreadable one has no confirmed type.
      window.__mockOverrides = {
        choose_paths: () => ({ paths: ["/home/user/link-to-report"] }),
        "virustotal.can_scan": () => { window.__checked = true; return { file: null }; },
      };
    });
    await nav(app.page, "Scan");
    const button = app.page.getByRole("button", { name: "Scan with VirusTotal" });
    await app.page.getByRole("button", { name: "Add Files" }).click();
    await app.page.getByText("/home/user/link-to-report", { exact: true }).waitFor();
    await app.page.waitForFunction(() => window.__checked === true);
    await app.page.waitForTimeout(100);
    assert.equal(await button.evaluate((element) => element.getAttribute("aria-disabled") === "true" || element.disabled), true);
    assert.equal(await app.page.getByText("VirusTotal scans files, not folders. Choose one file to use it.", { exact: true }).count(), 0);
    await button.press("Enter");
    assert.equal(await app.page.getByRole("dialog").count(), 0);
    await app.close();
  });
});
