// UI flow checks: drive the real frontend build (.a11y-dist, mocked native
// bridge) through the paths a user depends on and check what the page shows
// and which native requests it sends.
// Usage: node --test a11y/flows.mjs   (from desktop/, after the a11y build)
import assert from "node:assert/strict";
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
async function openApp(overrides, arg, { clock = false } = {}) {
  const context = await browser.newContext({ reducedMotion: "reduce", viewport: { width: 1100, height: 760 } });
  const page = await context.newPage();
  const consoleText = [];
  const pageErrors = [];
  page.on("console", (message) => consoleText.push(message.text()));
  page.on("pageerror", (error) => pageErrors.push(error.message));
  if (overrides) await page.addInitScript(overrides, arg);
  if (clock) await page.clock.install();
  await page.goto(`${server.origin}/index.html`);
  await page.getByRole("button", { name: "Dashboard", exact: true }).waitFor({ timeout: 15_000 });
  const calls = (action) => page.evaluate((name) => (window.__ipcCalls ?? []).filter((call) => call.action === name).map((call) => call.args), action);
  const close = async () => {
    assert.deepEqual(pageErrors, [], "uncaught errors in the page");
    await context.close();
  };
  return { page, calls, consoleText, close };
}

const nav = (page, name) => page.getByRole("button", { name, exact: true }).click();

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
    const app = await openApp(() => {
      let finish;
      // Like the runtime: the scan job stays registered until the scan request
      // returns, and a close while it is registered asks again.
      window.__nativeScanActive = false;
      window.__releaseScan = (result) => {
        window.__nativeScanActive = false;
        finish(result);
      };
      const nativeEvent = (event, data) => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
      window.__nativeEvent = nativeEvent;
      window.__mockOverrides = {
        "scanner.scan": () => {
          window.__nativeScanActive = true;
          return new Promise((resolve) => { finish = resolve; });
        },
        // The job is already finishing, so there is nothing left to cancel.
        "scanner.cancel": (args) => ({ id: args.id, cancelled: false }),
        app_close: () => {
          if (!window.__nativeScanActive) return { action: "quit" };
          nativeEvent("close-requested", { scan_active: true, tray_available: false });
          return { action: "prompt" };
        },
      };
    });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    const [scan] = await app.calls("scanner.scan");
    const result = { status: "clean", scanned_files: 12, infected_count: 0, threat_details: [] };
    await app.page.evaluate(({ id, result }) => window.__nativeEvent("scan-complete", { id, result }), { id: scan.id, result });
    await app.page.locator("#latest-scan-title").waitFor();
    // The user closes the window while the native request is still returning.
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: false }));
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.locator(".dialog-actions button").last().click();
    await app.page.waitForTimeout(200);
    assert.deepEqual(await app.calls("app_close"), [], "closed while the scan request was still active");
    assert.equal(await dialog.count(), 0);
    await app.page.evaluate((result) => window.__releaseScan(result), result);
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).some((call) => call.action === "app_close"));
    await app.page.waitForTimeout(200);
    assert.equal((await app.calls("app_close")).length, 1);
    assert.equal(await dialog.count(), 0, "the close dialog appeared again");
    await app.close();
  });

  test("a scan that does not stop in time keeps the window open and says so", async () => {
    const app = await openApp(() => {
      // Like the runtime: the scan stays registered because its request never
      // returns, and a close while it is registered asks again.
      const nativeEvent = (event, data) => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
      window.__nativeEvent = nativeEvent;
      window.__mockOverrides = {
        "scanner.scan": () => new Promise(() => undefined),
        "scanner.cancel": (args) => ({ id: args.id, cancelled: true }),
        app_close: (args) => {
          if (args?.choice === "quit") return { action: "quit" };
          nativeEvent("close-requested", { scan_active: true, tray_available: false });
          return { action: "prompt" };
        },
      };
    }, undefined, { clock: true });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: false }));
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    await dialog.locator(".dialog-actions button").last().click();
    await dialog.waitFor({ state: "detached" });
    await app.page.clock.runFor(11_000);
    await app.page.waitForTimeout(200);
    assert.deepEqual(await app.calls("app_close"), [], "asked the runtime to close while it still holds the scan");
    assert.equal(await dialog.count(), 0, "the close dialog appeared again");
    await app.page.getByText("ClamUI stays open", { exact: false }).waitFor();
    await app.close();
  });
});

describe("tray quit", () => {
  // Like the runtime with "Minimize to tray" on: a plain window close hides,
  // only an explicit quit ends the app. A cancel ends the scan request.
  const trayRuntime = () => {
    let finish;
    const nativeEvent = (event, data) => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
    window.__nativeEvent = nativeEvent;
    window.__releaseScan = (result) => finish?.(result);
    window.__mockOverrides = {
      "scanner.scan": () => new Promise((resolve) => { finish = resolve; }),
      "scanner.cancel": (args) => {
        finish?.({ status: "cancelled", scanned_files: 0, infected_count: 0, threat_details: [] });
        return { id: args.id, cancelled: true };
      },
      app_close: (args) => ({ action: args?.choice === "quit" ? "quit" : "hide" }),
    };
  };

  test("closing the window while the Quit confirmation is open still quits", async () => {
    const app = await openApp(trayRuntime);
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true, intent: "quit" }));
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    // Alt+F4 while the dialog is open.
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true }));
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).some((call) => call.action === "app_close"));
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["quit"]);
    await app.close();
  });

  test("a window close right after the tray Quit, before a render, still quits", async () => {
    const app = await openApp(trayRuntime);
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    // Both events in one task, so React has no render in between.
    await app.page.evaluate(() => {
      window.__nativeEvent("close-requested", { scan_active: true, tray_available: true, intent: "quit" });
      window.__nativeEvent("close-requested", { scan_active: true, tray_available: true });
    });
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).some((call) => call.action === "app_close"));
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["quit"]);
    await app.close();
  });

  test("keeping the scan drops the pending Quit, also for the runtime", async () => {
    const app = await openApp(trayRuntime);
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true, intent: "quit" }));
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Keep Scanning" }).click();
    await dialog.waitFor({ state: "detached" });
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["cancel"]);
    // A later window close is a plain window close again.
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true }));
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).filter((call) => call.action === "app_close").length === 2);
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["cancel", undefined]);
    await app.close();
  });

  // Like trayRuntime, but the scan only ends when the test releases it, so the
  // app waits for the scan end after the cancel was confirmed.
  const slowStopTrayRuntime = () => {
    let finish;
    const nativeEvent = (event, data) => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
    window.__nativeEvent = nativeEvent;
    window.__releaseScan = () => finish?.({ status: "cancelled", scanned_files: 0, infected_count: 0, threat_details: [] });
    window.__mockOverrides = {
      "scanner.scan": () => new Promise((resolve) => { finish = resolve; }),
      "scanner.cancel": (args) => ({ id: args.id, cancelled: true }),
      app_close: (args) => ({ action: args?.choice === "quit" ? "quit" : "hide" }),
    };
  };

  test("a confirmed Quit holds while the scan stops, also against Escape and window closes", async () => {
    const app = await openApp(slowStopTrayRuntime);
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true, intent: "quit" }));
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await dialog.waitFor({ state: "detached" });
    // The scan is still stopping: Escape, then X or Alt+F4.
    await app.page.keyboard.press("Escape");
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true }));
    await app.page.evaluate(() => window.__releaseScan());
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).some((call) => call.action === "app_close" && call.args?.choice !== "cancel"));
    await app.page.waitForTimeout(200);
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["quit"]);
    assert.equal(await app.page.getByRole("dialog").count(), 0, "a close dialog opened while the confirmed Quit waited");
    await app.close();
  });

  test("a confirmed Quit whose scan cancel fails leaves nothing pending", async () => {
    const app = await openApp(() => {
      const nativeEvent = (event, data) => window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
      window.__nativeEvent = nativeEvent;
      window.__mockOverrides = {
        "scanner.scan": () => new Promise(() => undefined),
        "scanner.cancel": () => { throw "the scanner did not answer"; },
        app_close: (args) => ({ action: args?.choice === "quit" ? "quit" : "hide" }),
      };
    });
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true, intent: "quit" }));
    const dialog = app.page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Cancel Scan and Close" }).click();
    await app.page.getByText("the scanner did not answer", { exact: false }).first().waitFor();
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).some((call) => call.action === "app_close"));
    // The runtime is told the Quit is off, and a later window close asks as a plain close again.
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["cancel"]);
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true }));
    await dialog.getByRole("button", { name: "Keep Scanning" }).click();
    await dialog.waitFor({ state: "detached" });
    await app.page.waitForTimeout(200);
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["cancel"]);
    await app.close();
  });

  test("a scan that ends while the Quit confirmation is open still quits on confirm", async () => {
    const app = await openApp(trayRuntime);
    await startScan(app.page);
    await app.page.getByRole("button", { name: "Cancel", exact: true }).waitFor();
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: true, tray_available: true, intent: "quit" }));
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    const [scan] = await app.calls("scanner.scan");
    const result = { status: "clean", scanned_files: 12, infected_count: 0, threat_details: [] };
    await app.page.evaluate(({ id, result }) => window.__nativeEvent("scan-complete", { id, result }), { id: scan.id, result });
    await app.page.evaluate((result) => window.__releaseScan(result), result);
    const confirm = dialog.locator(".dialog-actions").getByRole("button", { name: "Close", exact: true });
    await confirm.waitFor();
    // The window is closed after the scan ended, with the confirmation still open.
    await app.page.evaluate(() => window.__nativeEvent("close-requested", { scan_active: false, tray_available: true }));
    await app.page.waitForTimeout(200);
    assert.equal(await app.page.getByRole("dialog").count(), 1, "a second close dialog opened over the Quit confirmation");
    await confirm.click();
    await app.page.waitForFunction(() => (window.__ipcCalls ?? []).some((call) => call.action === "app_close"));
    assert.deepEqual((await app.calls("app_close")).map((args) => args?.choice), ["quit"]);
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
    const dialog = app.page.getByRole("dialog");
    await dialog.waitFor();
    const text = await dialog.innerText();
    assert.doesNotMatch(text, /canonical/, "the dialog shows the internal status text");
    assert.match(text, /the helper is not installed/);
    await dialog.locator(".dialog-actions .button.primary").click();
    const [opened] = await app.calls("open_external");
    assert.equal(opened?.url, "https://clamui.com/docs/troubleshooting/#privileged-helper-is-not-trusted");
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
