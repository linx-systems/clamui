import { describe, expect, test } from "bun:test";
import { deliverScanResult, dequeueVirusTotalPath, discardAfterCancel, enqueueVirusTotalPath, noKeyAction, saveKeyThenScan, virusTotalPhase, virusTotalPhaseLabel } from "../src/virusTotal";

describe("noKeyAction", () => {
  test("a stored key always opens the scan dialog", () => {
    expect(noKeyAction("configured", "open_website")).toBe("dialog");
    expect(noKeyAction("configured", "prompt")).toBe("dialog");
  });

  test("without a configured key the saved preference decides", () => {
    expect(noKeyAction("not_configured", "none")).toBe("dialog");
    expect(noKeyAction("not_configured", "open_website")).toBe("open_website");
    expect(noKeyAction("not_configured", "prompt")).toBe("notify");
  });

  test("a locked or unavailable keyring opens the dialog instead of applying the preference", () => {
    expect(noKeyAction("locked", "open_website")).toBe("dialog");
    expect(noKeyAction("unavailable", "prompt")).toBe("dialog");
    expect(noKeyAction(undefined, "prompt")).toBe("dialog");
  });

  test("a missing or unknown preference falls back to asking", () => {
    expect(noKeyAction("not_configured", undefined)).toBe("dialog");
    expect(noKeyAction("not_configured", "upload_anyway")).toBe("dialog");
  });
});

describe("saveKeyThenScan", () => {
  test("starts the scan after the key is saved", async () => {
    let started = 0;
    const result = await saveKeyThenScan(async () => undefined, () => false, async () => { started += 1; });
    expect(result).toBe(true);
    expect(started).toBe(1);
  });

  test("does not start a scan when the dialog closed while the key was saving", async () => {
    let closed = false;
    let started = 0;
    const result = await saveKeyThenScan(
      async () => { closed = true; },
      () => closed,
      async () => { started += 1; },
    );
    expect(result).toBe(false);
    expect(started).toBe(0);
  });

  test("a failed save never starts a scan", async () => {
    let started = 0;
    await expect(saveKeyThenScan(async () => { throw new Error("keyring locked"); }, () => false, async () => { started += 1; })).rejects.toThrow("keyring locked");
    expect(started).toBe(0);
  });
});

describe("virusTotalPhase", () => {
  test("accepts only progress events for the running scan", () => {
    const event = { event: "virustotal-progress", data: { id: "vt-1", phase: "uploading" } };
    expect(virusTotalPhase(event, "vt-1")).toBe("uploading");
    expect(virusTotalPhase(event, "vt-2")).toBeNull();
    expect(virusTotalPhase(event, null)).toBeNull();
    expect(virusTotalPhase({ event: "scan-progress", data: { id: "vt-1", phase: "uploading" } }, "vt-1")).toBeNull();
  });

  test("ignores unknown phases and malformed payloads", () => {
    expect(virusTotalPhase({ event: "virustotal-progress", data: { id: "vt-1", phase: "exfiltrating" } }, "vt-1")).toBeNull();
    expect(virusTotalPhase({ event: "virustotal-progress", data: ["vt-1"] }, "vt-1")).toBeNull();
    expect(virusTotalPhase({ event: "virustotal-progress", data: null }, "vt-1")).toBeNull();
  });

  test("every phase has its own label", () => {
    const labels = (["hashing", "lookup", "rate_limit", "uploading", "analyzing"] as const).map(virusTotalPhaseLabel);
    expect(new Set(labels).size).toBe(labels.length);
    expect(virusTotalPhaseLabel("rate_limit")).toContain("rate limit");
    expect(virusTotalPhaseLabel(null)).toBe("Starting VirusTotal scan…");
  });
});

describe("discardAfterCancel", () => {
  test("keeps the result of a scan that was not cancelled", async () => {
    expect(await discardAfterCancel(false, null)).toBe(false);
  });

  test("drops the result when the core confirmed the cancel", async () => {
    expect(await discardAfterCancel(true, Promise.resolve(true))).toBe(true);
    expect(await discardAfterCancel(true, null)).toBe(true);
  });

  test("keeps the result when the scan finished before the cancel arrived", async () => {
    expect(await discardAfterCancel(true, Promise.resolve(false))).toBe(false);
  });
});

describe("deliverScanResult", () => {
  test("keeps the result and closes the open dialog", () => {
    const kept: string[] = [];
    let closes = 0;
    deliverScanResult("result", () => false, (result) => kept.push(result), () => { closes += 1; });
    expect(kept).toEqual(["result"]);
    expect(closes).toBe(1);
  });

  test("keeps a late result without closing a dialog opened since", () => {
    const kept: string[] = [];
    let closes = 0;
    deliverScanResult("late", () => true, (result) => kept.push(result), () => { closes += 1; });
    expect(kept).toEqual(["late"]);
    expect(closes).toBe(0);
  });
});

describe("VirusTotal dialog queue", () => {
  test("a second file waits until the first dialog closes", () => {
    let queue = enqueueVirusTotalPath([], "/tmp/a");
    queue = enqueueVirusTotalPath(queue, "/tmp/b");
    expect(queue[0]).toBe("/tmp/a");
    queue = dequeueVirusTotalPath(queue);
    expect(queue).toEqual(["/tmp/b"]);
    expect(dequeueVirusTotalPath(queue)).toEqual([]);
  });

  test("a file already waiting is not queued twice", () => {
    expect(enqueueVirusTotalPath(["/tmp/a", "/tmp/b"], "/tmp/a")).toEqual(["/tmp/a", "/tmp/b"]);
  });

  test("a late result of the first file does not close the second dialog", () => {
    let queue = enqueueVirusTotalPath(enqueueVirusTotalPath([], "/tmp/a"), "/tmp/b");
    let firstClosed = false;
    const closeFirst = () => { firstClosed = true; queue = dequeueVirusTotalPath(queue); };
    closeFirst();
    deliverScanResult("late", () => firstClosed, () => undefined, closeFirst);
    expect(queue).toEqual(["/tmp/b"]);
  });
});
