import { describe, expect, mock, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// bun keeps module mocks for the whole run, and other tests replace
// @tauri-apps/api/core with a partial mock. Mock the window module itself so
// this test does not depend on file order. Register it before the import.
mock.module("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({
    isMaximized: async () => false,
    onResized: async () => () => undefined,
  }),
}));

const { openHeaderbarWindowMenu, WindowControls } = await import("../src/WindowControls");

describe("WindowControls", () => {
  test("renders labelled minimize, maximize and close buttons", () => {
    const markup = renderToStaticMarkup(createElement(WindowControls, { onError: () => undefined }));
    expect(markup).toContain('aria-label="Minimize"');
    expect(markup).toContain('aria-label="Maximize"');
    expect(markup).toContain('aria-label="Close"');
    expect(markup.match(/<button\b[^>]*type="button"/g)?.length).toBe(3);
  });

  test("opens the window menu only for empty headerbar areas", async () => {
    // bun test has no DOM; a minimal Element stands in for headerbar nodes.
    const previousElement = (globalThis as { Element?: unknown }).Element;
    class FakeElement {
      constructor(private readonly interactive: boolean) {}
      closest(): FakeElement | null { return this.interactive ? this : null; }
    }
    (globalThis as { Element?: unknown }).Element = FakeElement;
    try {
      const press = (target: unknown, enabled: boolean) => {
        let prevented = false;
        let opened = 0;
        let position: number[] = [];
        openHeaderbarWindowMenu(
          { target: target as EventTarget, preventDefault: () => { prevented = true; }, clientX: 120, clientY: 18 },
          enabled,
          () => undefined,
          async (x, y) => { opened += 1; position = [x, y]; },
          () => ({ width: 960, height: 600 }),
        );
        return { prevented, opened: () => opened, position: () => position };
      };
      const empty = press(new FakeElement(false), true);
      await Promise.resolve();
      await Promise.resolve();
      expect(empty.prevented).toBe(true);
      expect(empty.opened()).toBe(1);
      expect(empty.position()).toEqual([0.125, 0.03]);

      const button = press(new FakeElement(true), true);
      const native = press(new FakeElement(false), false);
      await Promise.resolve();
      expect([button.prevented, button.opened(), native.prevented, native.opened()]).toEqual([false, 0, false, 0]);
    } finally {
      (globalThis as { Element?: unknown }).Element = previousElement;
    }
  });
});
