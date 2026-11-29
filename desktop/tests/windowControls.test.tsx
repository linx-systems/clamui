import { describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { WindowControls } from "../src/WindowControls";

describe("WindowControls", () => {
  test("renders labelled minimize, maximize and close buttons", () => {
    const markup = renderToStaticMarkup(createElement(WindowControls));
    expect(markup).toContain('aria-label="Minimize"');
    expect(markup).toContain('aria-label="Maximize"');
    expect(markup).toContain('aria-label="Close"');
    expect(markup.match(/<button\b[^>]*type="button"/g)?.length).toBe(3);
  });
});
