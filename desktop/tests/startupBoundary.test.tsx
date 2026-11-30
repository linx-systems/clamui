import { afterAll, describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// src/startup touches window when it is first evaluated. Provide a stub for that import only
// and restore the previous global afterwards, because bun runs all test files in one process.
// No module mocks: those are process-wide in bun and leak into other test files.
const hadWindow = "window" in globalThis;
const previousWindow = (globalThis as { window?: unknown }).window;
if (!hadWindow) {
  Object.assign(globalThis, { window: {} });
}

const { StartupFailure, describeFailure } = await import("../src/StartupBoundary");

afterAll(() => {
  if (hadWindow) {
    Object.assign(globalThis, { window: previousWindow });
  } else {
    delete (globalThis as { window?: unknown }).window;
  }
});

describe("startup failure display", () => {
  test("describes an Error with its name, message and component stack", () => {
    const text = describeFailure(new TypeError("x is undefined"), "\n    at App");
    expect(text).toContain("TypeError: x is undefined");
    expect(text).toContain("Component stack:\n    at App");
  });

  test("describes a thrown non-Error value", () => {
    expect(describeFailure("boom")).toBe("boom");
  });

  test("renders the details as text, never as markup", () => {
    const markup = renderToStaticMarkup(
      createElement(StartupFailure, { details: "<img src=x onerror=alert(1)>" }),
    );
    expect(markup).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(markup).not.toContain("<img");
    expect(markup).toContain('class="startup-error-details"');
  });
});
