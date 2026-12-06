import { describe, expect, test } from "bun:test";
import { afterListening, deliverScanResult, startOnce, discardAfterCancel, enqueueVirusTotalPath, removeVirusTotalRequest, noKeyAction, saveKeyThenScan, virusTotalPhase, virusTotalPhaseLabel } from "../src/virusTotal";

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
    let queue = enqueueVirusTotalPath([], "/tmp/a", 1);
    queue = enqueueVirusTotalPath(queue, "/tmp/b", 2);
    expect(queue[0]).toEqual({ id: 1, path: "/tmp/a" });
    queue = removeVirusTotalRequest(queue, 1);
    expect(queue).toEqual([{ id: 2, path: "/tmp/b" }]);
  });

  test("a file already waiting is not queued twice", () => {
    const queue = enqueueVirusTotalPath([{ id: 1, path: "/tmp/a" }], "/tmp/a", 2);
    expect(queue).toEqual([{ id: 1, path: "/tmp/a" }]);
  });

  test("closing the first dialog twice keeps the second file", () => {
    let queue = enqueueVirusTotalPath(enqueueVirusTotalPath([], "/tmp/a", 1), "/tmp/b", 2);
    queue = removeVirusTotalRequest(queue, 1);
    queue = removeVirusTotalRequest(queue, 1);
    expect(queue).toEqual([{ id: 2, path: "/tmp/b" }]);
  });

  test("a late result of the first file does not close the second dialog", () => {
    let queue = enqueueVirusTotalPath(enqueueVirusTotalPath([], "/tmp/a", 1), "/tmp/b", 2);
    let firstClosed = false;
    const closeFirst = () => { firstClosed = true; queue = removeVirusTotalRequest(queue, 1); };
    closeFirst();
    deliverScanResult("late", () => firstClosed, () => undefined, closeFirst);
    expect(queue).toEqual([{ id: 2, path: "/tmp/b" }]);
  });
});

describe("afterListening", () => {
  test("the scan request waits until the progress listener is registered", async () => {
    const order: string[] = [];
    let register!: () => void;
    const listening = new Promise<void>((resolve) => { register = () => { order.push("listening"); resolve(); }; });
    const sent = afterListening(listening).then(() => order.push("scan sent"));
    await Promise.resolve();
    expect(order).toEqual([]);
    register();
    await sent;
    expect(order).toEqual(["listening", "scan sent"]);
  });

  test("a listener that failed to register does not block the scan", async () => {
    await expect(afterListening(Promise.reject(new Error("no event bus")))).resolves.toBeUndefined();
    await expect(afterListening(null)).resolves.toBeUndefined();
  });
});

describe("startOnce", () => {
  const delayed = () => {
    let register!: () => void;
    const listening = new Promise<void>((resolve) => { register = resolve; });
    return { listening, register };
  };

  test("a second click while the listener registers does not start a second scan", async () => {
    const lock = { current: false };
    const { listening, register } = delayed();
    const sent: string[] = [];
    const first = startOnce(lock, listening, () => false, async () => { sent.push("first"); });
    const second = startOnce(lock, listening, () => false, async () => { sent.push("second"); });
    expect(await second).toBe(false);
    expect(sent).toEqual([]);
    register();
    expect(await first).toBe(true);
    expect(sent).toEqual(["first"]);
    expect(lock.current).toBe(false);
  });

  test("closing the dialog while the listener registers starts nothing", async () => {
    const lock = { current: false };
    const { listening, register } = delayed();
    let closed = false;
    let ran = false;
    const started = startOnce(lock, listening, () => closed, async () => { ran = true; });
    closed = true;
    register();
    expect(await started).toBe(false);
    expect(ran).toBe(false);
    expect(lock.current).toBe(false);
  });

  test("a finished or failed scan releases the lock for the next start", async () => {
    const lock = { current: false };
    await expect(startOnce(lock, null, () => false, async () => { throw new Error("scan failed"); })).rejects.toThrow("scan failed");
    expect(lock.current).toBe(false);
    expect(await startOnce(lock, null, () => false, async () => undefined)).toBe(true);
  });
});
