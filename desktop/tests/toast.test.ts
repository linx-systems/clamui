import { describe, expect, test } from "bun:test";

import { TOAST_TIMEOUT_MS, toastRequestFrom, toastTimeout } from "../src/toast";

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
