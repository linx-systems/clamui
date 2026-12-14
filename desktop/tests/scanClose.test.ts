import { describe, expect, test } from "bun:test";
import { cancelScanThenClose, runScanRequest, ScanEndWaiters } from "../src/scanClose";

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("cancel scan and close", () => {
  test("closes only after the cancelled scan has ended", async () => {
    const waiters = new ScanEndWaiters();
    const steps: string[] = [];
    const done = cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => {
        steps.push(`cancel ${id}`);
        return { id, cancelled: true };
      },
      waitForEnd: (id) => waiters.wait(id),
      close: async () => {
        steps.push("close");
      },
    });
    await tick();
    // The runtime still counts the scan as active, so closing now would ask again.
    expect(steps).toEqual(["cancel scan-1"]);
    waiters.settle("scan-other");
    await tick();
    expect(steps).toEqual(["cancel scan-1"]);
    waiters.settle("scan-1");
    await done;
    expect(steps).toEqual(["cancel scan-1", "close"]);
  });

  test("does not miss a scan that ends before the cancel answers", async () => {
    const waiters = new ScanEndWaiters();
    let closed = false;
    await cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => {
        waiters.settle(id);
        return { id, cancelled: true };
      },
      waitForEnd: (id) => waiters.wait(id),
      close: async () => {
        closed = true;
      },
    });
    expect(closed).toBe(true);
  });

  test("gives up after the timeout when the cancel never answers", async () => {
    let closed = false;
    const outcome = await Promise.race([
      cancelScanThenClose({
        id: "scan-1",
        cancel: () => new Promise(() => undefined),
        waitForEnd: () => new Promise(() => undefined),
        endTimeoutMs: 20,
        close: async () => {
          closed = true;
        },
      }),
      new Promise((resolve) => setTimeout(() => resolve("hung"), 500)),
    ]);
    expect(outcome).toBe("still-running");
    expect(closed).toBe(false);
  });

  test("closes at once when the scan was already gone", async () => {
    let closed = false;
    await cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => ({ id, cancelled: false }),
      waitForEnd: () => new Promise(() => undefined),
      close: async () => {
        closed = true;
      },
    });
    expect(closed).toBe(true);
  });

  test("closes only after the scan request returned, not on scan-complete", async () => {
    const waiters = new ScanEndWaiters();
    const steps: string[] = [];
    let completeEvent = (): void => undefined;
    let returnRequest = (): void => undefined;
    const scan = runScanRequest("scan-1", async () => {
      // The core sends scan-complete first and releases the job afterwards.
      await new Promise<void>((resolve) => {
        completeEvent = resolve;
      });
      steps.push("scan-complete");
      await new Promise<void>((resolve) => {
        returnRequest = resolve;
      });
      steps.push("request returned");
    }, (id) => waiters.settle(id));
    const closing = cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => ({ id, cancelled: true }),
      waitForEnd: (id) => waiters.wait(id),
      close: async () => {
        steps.push("close");
      },
    });
    await tick();
    completeEvent();
    await tick();
    // The native request is still active, so closing now would ask again.
    expect(steps).toEqual(["scan-complete"]);
    returnRequest();
    await scan;
    await closing;
    expect(steps).toEqual(["scan-complete", "request returned", "close"]);
  });

  test("reports the end when the scan request fails", async () => {
    const ended: string[] = [];
    await expect(runScanRequest("scan-1", async () => {
      throw new Error("lost");
    }, (id) => ended.push(id))).rejects.toThrow("lost");
    expect(ended).toEqual(["scan-1"]);
  });

  test("waits for a finishing scan whose cancel found nothing to stop", async () => {
    const waiters = new ScanEndWaiters();
    let closed = false;
    const done = cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => ({ id, cancelled: false }),
      waitForEnd: (id) => waiters.wait(id),
      requestRunning: () => true,
      close: async () => {
        closed = true;
      },
    });
    await tick();
    expect(closed).toBe(false);
    waiters.settle("scan-1");
    await done;
    expect(closed).toBe(true);
  });

  test("does not close and reports it when the scan never ends", async () => {
    let closed = false;
    const outcome = await cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => ({ id, cancelled: true }),
      waitForEnd: () => new Promise(() => undefined),
      requestRunning: () => true,
      endTimeoutMs: 20,
      close: async () => {
        closed = true;
      },
    });
    expect(outcome).toBe("still-running");
    expect(closed).toBe(false);
  });

  test("reports a close once the scan has ended", async () => {
    const outcome = await cancelScanThenClose({
      id: "scan-1",
      cancel: async (id) => ({ id, cancelled: true }),
      waitForEnd: async () => undefined,
      endTimeoutMs: 20,
      close: async () => undefined,
    });
    expect(outcome).toBe("closed");
  });
});
