import { describe, expect, test } from "bun:test";
import {
  DOCUMENTATION_URL,
  destinationForShortcut,
  destinations,
  isMorePage,
  moreDestinations,
  primaryDestinations,
} from "../src/sidebarNavigation";

describe("sidebar navigation", () => {
  test("keeps the main pages visible and the rest in the More group", () => {
    expect(primaryDestinations.map((destination) => destination.id)).toEqual(["dashboard", "scan", "database", "quarantine"]);
    expect(moreDestinations.map((destination) => destination.id)).toEqual(["logs", "components", "statistics", "audit", "network", "results", "profiles"]);
  });

  test("lists every page once, Preferences aside", () => {
    const ids = destinations.map((destination) => destination.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).not.toContain("preferences");
  });

  test("keeps the Ctrl+1..9 shortcuts", () => {
    expect(destinationForShortcut("Ctrl+1")?.id).toBe("dashboard");
    expect(destinationForShortcut("Ctrl+4")?.id).toBe("logs");
    expect(destinationForShortcut("Ctrl+6")?.id).toBe("quarantine");
    expect(destinationForShortcut("Ctrl+9")?.id).toBe("network");
    expect(destinationForShortcut("Ctrl+0")).toBeUndefined();
  });

  test("tells which pages open the More group", () => {
    expect(isMorePage("statistics")).toBe(true);
    expect(isMorePage("results")).toBe(true);
    expect(isMorePage("scan")).toBe(false);
    expect(isMorePage("preferences")).toBe(false);
  });

  test("links to the documentation site over HTTPS", () => {
    expect(new URL(DOCUMENTATION_URL).protocol).toBe("https:");
  });
});
