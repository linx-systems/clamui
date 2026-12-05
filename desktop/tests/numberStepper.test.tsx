import { describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { NumberStepper } from "../src/NumberStepper";

function render(value: number | string, disabled = false): string {
  return renderToStaticMarkup(createElement(NumberStepper, { id: "n", min: 0, max: 10, step: "1", value, disabled, onChange: () => {} }));
}

function buttons(markup: string): string[] {
  return markup.match(/<button\b[^>]*>/g) ?? [];
}

describe("NumberStepper", () => {
  test("keeps the native number input as the labelled control", () => {
    const markup = render(5);
    expect(markup).toMatch(/<input[^>]*id="n"[^>]*type="number"[^>]*min="0"[^>]*max="10"[^>]*value="5"/);
  });

  test("renders pointer-only step buttons outside the tab order and accessibility tree", () => {
    const tags = buttons(render(5));
    expect(tags).toHaveLength(2);
    for (const tag of tags) {
      expect(tag).toContain('tabindex="-1"');
      expect(tag).toContain('aria-hidden="true"');
      expect(tag).toContain('type="button"');
      expect(tag).not.toContain("disabled");
    }
  });

  test("disables the step button that would leave the allowed range", () => {
    const [atMinDown, atMinUp] = buttons(render(0));
    expect(atMinDown).toContain("disabled");
    expect(atMinUp).not.toContain("disabled");
    const [atMaxDown, atMaxUp] = buttons(render(10));
    expect(atMaxDown).not.toContain("disabled");
    expect(atMaxUp).toContain("disabled");
  });

  test("keeps both buttons usable while a draft is empty and disables them with the input", () => {
    for (const tag of buttons(render(""))) expect(tag).not.toContain("disabled");
    for (const tag of buttons(render(5, true))) expect(tag).toContain("disabled");
  });
});
