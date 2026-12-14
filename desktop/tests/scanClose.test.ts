import { describe, expect, test } from "bun:test";
import { runScanRequest } from "../src/scanClose";

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("scan end", () => {
  test("is reported once the scan request returned, not on scan-complete", async () => {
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
    }, (id) => steps.push(`ended ${id}`));
    await tick();
    completeEvent();
    await tick();
    expect(steps).toEqual(["scan-complete"]);
    returnRequest();
    await scan;
    expect(steps).toEqual(["scan-complete", "request returned", "ended scan-1"]);
  });

  test("is reported when the scan request fails", async () => {
    const ended: string[] = [];
    await expect(runScanRequest("scan-1", async () => {
      throw new Error("lost");
    }, (id) => ended.push(id))).rejects.toThrow("lost");
    expect(ended).toEqual(["scan-1"]);
  });
});
