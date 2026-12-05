import { describe, expect, test } from "bun:test";
import { noKeyAction, virusTotalPhase, virusTotalPhaseLabel } from "../src/virusTotal";

describe("noKeyAction", () => {
  test("a stored key always opens the scan dialog", () => {
    expect(noKeyAction(true, "open_website")).toBe("dialog");
    expect(noKeyAction(true, "prompt")).toBe("dialog");
  });

  test("without a key the saved preference decides", () => {
    expect(noKeyAction(false, "none")).toBe("dialog");
    expect(noKeyAction(false, "open_website")).toBe("open_website");
    expect(noKeyAction(undefined, "prompt")).toBe("notify");
  });

  test("a missing or unknown preference falls back to asking", () => {
    expect(noKeyAction(false, undefined)).toBe("dialog");
    expect(noKeyAction(false, "upload_anyway")).toBe("dialog");
  });
});

describe("virusTotalPhase", () => {
  test("accepts only progress events for the running scan", () => {
    const event = { event: "virustotal-progress", data: { id: "vt-1", phase: "uploading" } };
    expect(virusTotalPhase(event, "vt-1")).toBe("uploading");
    expect(virusTotalPhase(event, "vt-2")).toBeNull();
    expect(virusTotalPhase(event, null)).toBeNull();
    expect(virusTotalPhase({ event: "scan-progress", data: { id: "vt-1", phase: "uploading" } }, "vt-1")).toBeNull();
  });

  test("ignores unknown phases and malformed payloads", () => {
    expect(virusTotalPhase({ event: "virustotal-progress", data: { id: "vt-1", phase: "exfiltrating" } }, "vt-1")).toBeNull();
    expect(virusTotalPhase({ event: "virustotal-progress", data: ["vt-1"] }, "vt-1")).toBeNull();
    expect(virusTotalPhase({ event: "virustotal-progress", data: null }, "vt-1")).toBeNull();
  });

  test("every phase has its own label", () => {
    const labels = (["hashing", "lookup", "rate_limit", "uploading", "analyzing"] as const).map(virusTotalPhaseLabel);
    expect(new Set(labels).size).toBe(labels.length);
    expect(virusTotalPhaseLabel("rate_limit")).toContain("rate limit");
    expect(virusTotalPhaseLabel(null)).toBe("Starting VirusTotal scan…");
  });
});
