import { describe, expect, test } from "bun:test";

import { isRestartRefusal, restartFailureMessage } from "../src/restart";

describe("restartFailureMessage", () => {
  test("explains a refused restart when outstanding operations take too long", () => {
    expect(restartFailureMessage("restart_jobs_active")).toBe(
      "ClamUI is still working. Try restarting again in a moment.",
    );
    expect(isRestartRefusal("restart_jobs_active")).toBe(true);
  });

  test("explains a refused restart while a scan is running", () => {
    expect(restartFailureMessage("scan_active")).toBe("A scan is running. Restart ClamUI after it has finished.");
    expect(restartFailureMessage(new Error("scan_active"))).toBe("A scan is running. Restart ClamUI after it has finished.");
  });

  test("explains a refused restart during an update or a helper installation", () => {
    expect(restartFailureMessage("update_active")).toBe(
      "A virus definition update is running. Restart ClamUI after it has finished.",
    );
    expect(restartFailureMessage("helper_install_active")).toBe(
      "The privileged helper is being installed. Restart ClamUI after the installation has finished.",
    );
  });

  test("explains an unconfirmed start and an unclear Flatpak installation", () => {
    expect(restartFailureMessage("start_unconfirmed")).toBe(
      "The new ClamUI window did not report that it started, so this window stays open. Try again, or close and reopen ClamUI.",
    );
    expect(restartFailureMessage(new Error("flatpak_target_unknown"))).toBe(
      "ClamUI could not tell which Flatpak installation it runs from, so it did not restart. Close and reopen ClamUI to apply the change.",
    );
  });

  test("passes other failures through", () => {
    expect(restartFailureMessage("could not start the new ClamUI process: boom")).toBe(
      "Could not restart ClamUI: could not start the new ClamUI process: boom",
    );
  });
});

describe("isRestartRefusal", () => {
  test("tells refusals from failures", () => {
    for (const reason of ["scan_active", "update_active", "helper_install_active"]) {
      expect(isRestartRefusal(reason)).toBe(true);
      expect(isRestartRefusal(new Error(reason))).toBe(true);
    }
    expect(isRestartRefusal("the new ClamUI process exited before it started (exit status: 1)")).toBe(false);
    expect(isRestartRefusal("start_unconfirmed")).toBe(false);
    expect(isRestartRefusal("flatpak_target_unknown")).toBe(false);
  });
});
