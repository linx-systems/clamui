import { describe, expect, test } from "bun:test";

import { countSummary, heroState, overallOf, parseLastReport } from "../src/pages/Audit";

const check = { id: "lynis", fingerprint: "[\"v2\",\"warning\"]", acknowledged: true, name: "Lynis", status: "warning", detail: "Score: 60/100" };
const section = (category: string) => ({ category, title: "Title", icon_name: "audit", checks: [check], overall_status: "pass" });

describe("parseLastReport", () => {
  test("restores valid sections in display order", () => {
    const sections = parseLastReport({ timestamp: 1, sections: [section("deep_scan_rootkit"), section("firewall"), section("deep_scan_lynis")] });
    expect(sections.map((entry) => entry.category)).toEqual(["firewall", "deep_scan_lynis", "deep_scan_rootkit"]);
    expect(sections[1].checks[0].acknowledged).toBe(true);
  });

  test("drops invalid sections and ignores a missing report", () => {
    expect(parseLastReport({ sections: [section("unknown_category"), { category: "firewall" }, section("deep_scan_lynis")] }).map((entry) => entry.category)).toEqual(["deep_scan_lynis"]);
    expect(parseLastReport(null)).toEqual([]);
    expect(parseLastReport({ sections: "nope" })).toEqual([]);
  });
});

describe("overallOf", () => {
  test("a saved earlier result never counts toward the status", () => {
    const current = { ...check, id: "ufw", acknowledged: false, status: "pass" as const };
    const previous = { ...check, id: "ufw_previous", acknowledged: false, status: "warning" as const, previous_result: true };
    expect(overallOf([current, previous])).toBe("pass");
    expect(overallOf([previous])).toBe("unknown");
    expect(parseLastReport({ sections: [{ ...section("firewall"), checks: [current, previous] }] })[0].checks[1].previous_result).toBe(true);
    expect(parseLastReport({ sections: [{ ...section("firewall"), checks: [{ ...previous, previous_result: "yes" }] }] })).toEqual([]);
  });

  test("a saved earlier warning never adds to the summary counts", () => {
    const current = { ...check, id: "ufw", acknowledged: false, status: "pass" as const };
    const previous = { ...check, id: "ufw_previous", acknowledged: false, status: "warning" as const, previous_result: true };
    const firewall = { ...section("firewall"), checks: [current, previous] } as Parameters<typeof countSummary>[0][number];
    expect(countSummary([firewall])).toEqual({ pass: 1, warning: 0, fail: 0, unknown: 0 });
    expect(countSummary([{ ...firewall, checks: [current, { ...previous, acknowledged: true }] }])).toEqual({ pass: 1, warning: 0, fail: 0, unknown: 0 });
  });
});

describe("heroState", () => {
  const essential = (status: string) => ({ ...check, id: `id-${status}`, acknowledged: false, status, essential: true });
  const withChecks = (category: string, checks: object[]) => ({ ...section(category), checks });

  test("does not report protected while essential checks are still running", () => {
    const partial = [withChecks("clamav_health", [essential("pass")])];
    expect(heroState(partial as never, true, false)).toBe("checking");
    expect(heroState(partial as never, false, true)).toBe("protected");
  });

  test("does not report protected when the audit stopped before finishing", () => {
    const partial = [withChecks("clamav_health", [essential("pass")])];
    expect(heroState(partial as never, false, false)).toBe("incomplete");
  });

  test("reports attention right away and checking without results", () => {
    expect(heroState([withChecks("clamav_health", [essential("fail")])] as never, true, false)).toBe("attention");
    expect(heroState([], true, false)).toBe("checking");
  });

  test("shows no verdict when no essential check produced a result", () => {
    expect(heroState([], false, false)).toBe("incomplete");
    expect(heroState([], false, true)).toBe("incomplete");
  });
});
