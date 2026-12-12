import { describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { countdownEvent, eventGeneration, powerOffRefusal, refusalText } from "../src/powerOff";
import { PowerOffCountdownView } from "../src/PowerOffDialog";
import { ScanProgressPanel, type PowerOffControl } from "../src/ScanProgressPanel";

function renderPanel(powerOff?: PowerOffControl): string {
  return renderToStaticMarkup(createElement(ScanProgressPanel, {
    progress: { files_scanned: 1, files_total: 2, percentage: 50 },
    liveThreats: [],
    showLiveProgress: true,
    multipleTargets: false,
    onCancel: () => {},
    powerOff,
  }));
}

describe("power off after scan", () => {
  test("parses countdown events and rejects malformed ones", () => {
    expect(countdownEvent({ generation: 2, remaining: 59, total: 60, quarantined: 1, quarantine_failed: 0, dry_run: true })).toEqual({
      generation: 2, remaining: 59, total: 60, quarantined: 1, quarantineFailed: 0, dryRun: true,
    });
    expect(countdownEvent({ generation: 1, remaining: 61, total: 60 })).toBeNull();
    expect(countdownEvent({ generation: -1, remaining: 1, total: 60 })).toBeNull();
    expect(countdownEvent({ remaining: 1, total: 60 })).toBeNull();
    expect(countdownEvent(null)).toBeNull();
    expect(eventGeneration({ generation: 3 })).toBe(3);
    expect(eventGeneration("3")).toBeNull();
  });

  test("maps runtime refusals and falls back to unavailable", () => {
    expect(powerOffRefusal({ reason: "authentication_required" })).toEqual({ reason: "authentication_required", detail: undefined });
    expect(powerOffRefusal({ reason: "unavailable", detail: "no bus" })).toEqual({ reason: "unavailable", detail: "no bus" });
    expect(powerOffRefusal("boom")).toEqual({ reason: "unavailable", detail: "boom" });
    expect(powerOffRefusal({ reason: "reboot" }).reason).toBe("unavailable");
    expect(refusalText({ reason: "not_allowed" })).toBe("This system does not allow ClamUI to shut it down.");
  });

  test("shows the countdown with a cancel button, saved history and test mode", () => {
    const markup = renderToStaticMarkup(createElement(PowerOffCountdownView, {
      countdown: { generation: 1, remaining: 42, total: 60, quarantined: 2, quarantineFailed: 1, dryRun: true },
      cancelling: false,
      onCancel: () => {},
    }));
    expect(markup).toContain("The computer shuts down in 42 seconds.");
    expect(markup).toContain('value="18"');
    expect(markup).toContain("Cancel Shutdown");
    expect(markup).toContain("2 threats were moved to quarantine.");
    expect(markup).toContain("1 threat could not be moved to quarantine.");
    expect(markup).toContain("The scan result is saved in the history.");
    expect(markup).toContain("Test mode: the computer will not actually shut down.");
  });

  test("offers the option per run, off by default, with quarantine only once enabled", () => {
    expect(renderPanel()).not.toContain("Shut down the computer");
    const off = renderPanel({ choice: { enabled: false, quarantine: true }, busy: false, onChange: () => {} });
    expect(off).toContain("Shut down the computer when the scan finishes");
    expect(off).not.toContain("Move threats to quarantine");
    const on = renderPanel({ choice: { enabled: true, quarantine: false }, busy: false, error: "Nope", onChange: () => {} });
    expect(on).toContain("Move threats to quarantine before shutting down");
    expect(on).toContain("A cancelled or failed scan does not shut down the computer.");
    expect(on).toContain("Nope");
  });
});
