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

const { WindowControls } = await import("../src/WindowControls");

describe("WindowControls", () => {
  test("renders labelled minimize, maximize and close buttons", () => {
    const markup = renderToStaticMarkup(createElement(WindowControls, { onError: () => undefined }));
    expect(markup).toContain('aria-label="Minimize"');
    expect(markup).toContain('aria-label="Maximize"');
    expect(markup).toContain('aria-label="Close"');
    expect(markup.match(/<button\b[^>]*type="button"/g)?.length).toBe(3);
  });
});
