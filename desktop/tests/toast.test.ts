import { describe, expect, test } from "bun:test";

import { runToastAction, TOAST_TIMEOUT_MS, toastRequestFrom, toastTimeout } from "../src/toast";

describe("toastRequestFrom", () => {
  test("accepts a plain notification", () => {
    expect(toastRequestFrom({ message: "Saved", type: "success" })).toEqual({ message: "Saved", type: "success" });
  });

  test("keeps a notification action", () => {
    const onClick = (): void => {};
    const request = toastRequestFrom({ message: "Restart", type: "info", action: { label: "Restart Now", onClick } });
    expect(request?.action).toEqual({ label: "Restart Now", onClick });
  });

  test("treats a missing or null action as a plain notification", () => {
    expect(toastRequestFrom({ message: "a", type: "info", action: undefined })?.action).toBeUndefined();
    expect(toastRequestFrom({ message: "a", type: "info", action: null })?.action).toBeUndefined();
  });

  test("rejects malformed details and actions", () => {
    expect(toastRequestFrom(null)).toBeNull();
    expect(toastRequestFrom({ message: "a" })).toBeNull();
    expect(toastRequestFrom({ message: 1, type: "info" })).toBeNull();
    expect(toastRequestFrom({ message: "a", type: "fatal" })).toBeNull();
    expect(toastRequestFrom({ message: "a", type: "info", action: "restart" })).toBeNull();
    expect(toastRequestFrom({ message: "a", type: "info", action: { label: "Go" } })).toBeNull();
    expect(toastRequestFrom({ message: "a", type: "info", action: { label: " ", onClick: () => {} } })).toBeNull();
    expect(toastRequestFrom({ message: "a", type: "info", action: { label: "Go", onClick: "x" } })).toBeNull();
  });
});

describe("toastTimeout", () => {
  test("plain toasts expire", () => {
    expect(toastTimeout({ message: "a", type: "info" })).toBe(TOAST_TIMEOUT_MS);
  });

  test("a toast with an action never expires before it can be used", () => {
    expect(toastTimeout({ message: "a", type: "info", action: { label: "Go", onClick: () => {} } })).toBeNull();
  });
});

describe("runToastAction", () => {
  test("closes the toast after a plain or successful action", async () => {
    expect(await runToastAction({ label: "Go", onClick: () => {} })).toBe(true);
    expect(await runToastAction({ label: "Go", onClick: async () => true })).toBe(true);
  });

  test("keeps the toast when the action is refused or fails", async () => {
    expect(await runToastAction({ label: "Go", onClick: async () => false })).toBe(false);
    expect(await runToastAction({ label: "Go", onClick: async () => { throw new Error("boom"); } })).toBe(false);
  });

  test("does not settle before the action does", async () => {
    let finish: (value: boolean) => void = () => {};
    let settled = false;
    const running = runToastAction({ label: "Go", onClick: () => new Promise<boolean>((resolve) => { finish = resolve; }) })
      .then((result) => { settled = true; return result; });
    await Promise.resolve();
    expect(settled).toBe(false);
    finish(false);
    expect(await running).toBe(false);
  });
});
