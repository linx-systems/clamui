import { describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// src/startup touches window when it is first evaluated. Provide a stub for that import only and
// remove it right away, because bun runs all test files in one process. An existing window global
// is left alone. No module mocks: those are process-wide in bun and leak into other test files.
const stubWindow = !("window" in globalThis);
if (stubWindow) {
  Object.assign(globalThis, { window: {} });
}

let startupBoundary: typeof import("../src/StartupBoundary");
try {
  startupBoundary = await import("../src/StartupBoundary");
} finally {
  if (stubWindow) {
    delete (globalThis as { window?: unknown }).window;
  }
}
const { StartupFailure, describeFailure } = startupBoundary;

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
