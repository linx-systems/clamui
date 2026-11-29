import { describe, expect, test } from "bun:test";

import { restartFailureMessage } from "../src/restart";

describe("restartFailureMessage", () => {
  test("explains a refused restart while a scan is running", () => {
    expect(restartFailureMessage("scan_active")).toBe("A scan is running. Restart ClamUI after it has finished.");
    expect(restartFailureMessage(new Error("scan_active"))).toBe("A scan is running. Restart ClamUI after it has finished.");
  });

  test("passes other failures through", () => {
    expect(restartFailureMessage("could not start the new ClamUI process: boom")).toBe(
      "Could not restart ClamUI: could not start the new ClamUI process: boom",
    );
  });
});
