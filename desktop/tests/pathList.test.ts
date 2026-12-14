import { describe, expect, test } from "bun:test";
import { addNewestFirst, localPath, moveEntry, parseListDraft } from "../src/pathList";

describe("path list", () => {
  test("parses comma-separated drafts", () => {
    expect(parseListDraft(" /home , ,/srv ")).toEqual(["/home", "/srv"]);
  });

  test("adds new entries at the top in typed order", () => {
    expect(addNewestFirst(["/var"], ["/home", "/srv"])).toEqual(["/home", "/srv", "/var"]);
  });

  test("skips entries that already exist or repeat", () => {
    const values = ["/var"];
    expect(addNewestFirst(values, ["/var"])).toBe(values);
    expect(addNewestFirst(values, ["/home", "/home", "/var"])).toEqual(["/home", "/var"]);
  });

  test("moves entries up and down", () => {
    expect(moveEntry(["a", "b", "c"], 2, 0)).toEqual(["c", "a", "b"]);
    expect(moveEntry(["a", "b", "c"], 0, 1)).toEqual(["b", "a", "c"]);
  });

  test("ignores moves outside the list", () => {
    const values = ["a", "b"];
    expect(moveEntry(values, 0, -1)).toBe(values);
    expect(moveEntry(values, 1, 2)).toBe(values);
    expect(moveEntry(values, 1, 1)).toBe(values);
  });

  test("keeps file URIs with non-UTF-8 names byte-exact", () => {
    expect(localPath("file:///tmp/%FF")).toBe("file:///tmp/%FF");
    expect(localPath("file://localhost/tmp/a%20b%FE")).toBe("file:///tmp/a%20b%FE");
  });

  test("refuses file URIs with malformed percent escapes", () => {
    expect(localPath("file:///tmp/%ZZ")).toBeNull();
    expect(localPath("file:///tmp/a%FF%2")).toBeNull();
    expect(localPath("file:///tmp/%")).toBeNull();
  });

  test("decodes UTF-8 file URIs and refuses non-local ones", () => {
    expect(localPath("file:///tmp/scan%20target")).toBe("/tmp/scan target");
    expect(localPath("file:///tmp/%C3%A4")).toBe("/tmp/\u00e4");
    expect(localPath("/tmp/plain")).toBe("/tmp/plain");
    expect(localPath("file://example.test/tmp/file")).toBeNull();
    expect(localPath("relative")).toBeNull();
  });
});
