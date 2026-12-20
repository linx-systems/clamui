// Regression tests for scripts/check-translations.sh and its draft handling.
// Run from the repository root: bun test scripts/tests (needs gettext).
import { afterEach, describe, expect, test } from "bun:test";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { findPartialPlurals } from "../check-po-plurals";

const root = resolve(import.meta.dir, "../..");
const header = `msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\\n"
"Plural-Forms: nplurals=2; plural=n != 1;\\n"
`;

function plural(first: string, second: string, flags = ""): string {
  return `${header}
${flags}msgid "{n} file"
msgid_plural "{n} files"
msgstr[0] "${first}"
msgstr[1] "${second}"
`;
}

describe("findPartialPlurals", () => {
  test("reports a plural with only the second form", () => {
    expect(findPartialPlurals(plural("", "{n} failid"))).toEqual([{ line: 6, msgid: "{n} file", filled: 1, expected: 2, outOfRange: [] }]);
  });

  test("reports a plural with only the first form", () => {
    expect(findPartialPlurals(plural("{n} fail", ""))).toHaveLength(1);
  });

  test("accepts complete and untranslated plurals", () => {
    expect(findPartialPlurals(plural("{n} fail", "{n} faili"))).toEqual([]);
    expect(findPartialPlurals(plural("", ""))).toEqual([]);
  });

  test("reads msgstr[N] without a space before the string and with spaces in the index", () => {
    const text = plural("", "{n} failid").replace('msgstr[0] ""', 'msgstr [ 0 ] ""').replace('msgstr[1] "', 'msgstr[1]"');
    expect(findPartialPlurals(text)).toHaveLength(1);
  });

  test("reports a filled form beyond nplurals", () => {
    const text = plural("", "").replace('msgstr[1] ""', 'msgstr[1] ""\nmsgstr[2] "{n} failid"');
    expect(findPartialPlurals(text)).toEqual([{ line: 6, msgid: "{n} file", filled: 0, expected: 2, outOfRange: [2] }]);
  });

  test("ignores fuzzy entries, which never compile", () => {
    expect(findPartialPlurals(plural("", "{n} failid", "#, fuzzy\n"))).toEqual([]);
    expect(findPartialPlurals(plural("", "{n} failid", "#, c-format, fuzzy\n"))).toEqual([]);
  });

  test("reads fuzzy as an exact flag of its own entry", () => {
    expect(findPartialPlurals(plural("", "{n} failid", "#, no-fuzzy\n"))).toHaveLength(1);
    const obsolete = `${header}
#, fuzzy
#~ msgid "old"
#~ msgstr "vana"
msgid "{n} file"
msgid_plural "{n} files"
msgstr[0] ""
msgstr[1] "{n} failid"
`;
    expect(findPartialPlurals(obsolete)).toHaveLength(1);
  });

  test("reads blank lines the way gettext does", () => {
    const continued = plural("", "").replace('msgstr[1] ""', 'msgstr[1] ""\n\n"{n} failid"');
    expect(findPartialPlurals(continued)).toHaveLength(1);
    expect(findPartialPlurals(plural("", "{n} failid", "#, fuzzy\n\n"))).toEqual([]);
  });

  test("reads continued strings, contexts and the plural count", () => {
    const text = `${header.replace("nplurals=2", "nplurals=3")}
msgctxt "size"
msgid "{n} file"
msgid_plural "{n} files"
msgstr[0] ""
"{n} plik"
msgstr[1] "{n} pliki"
msgstr[2] ""
`;
    expect(findPartialPlurals(text)).toEqual([{ line: 6, msgid: "{n} file", filled: 2, expected: 3, outOfRange: [] }]);
  });
});

describe("check-translations.sh", () => {
  let project: string | undefined;

  afterEach(() => {
    if (project) rmSync(project, { recursive: true, force: true });
    project = undefined;
  });

  // A copy of everything the check reads, so each test can break one file.
  function copyProject(): string {
    project = mkdtempSync(join(tmpdir(), "clamui-translations-"));
    for (const path of [
      "scripts/check-translations.sh",
      "scripts/check-compiled-catalogs.ts",
      "scripts/check-po-plurals.ts",
      "crates/clamui-core/build.rs",
      "po",
    ]) {
      cpSync(join(root, path), join(project, path), { recursive: true });
    }
    return project;
  }

  function edit(dir: string, path: string, change: (text: string) => string): void {
    const file = join(dir, path);
    const before = readFileSync(file, "utf8");
    const after = change(before);
    expect(after).not.toBe(before);
    writeFileSync(file, after);
  }

  // Fills the plural forms of the first plural entry in a catalog.
  function setFirstPlural(dir: string, path: string, first: string, second: string): void {
    edit(dir, path, (text) =>
      text.replace(/(msgid_plural "[^\n]*"\n)msgstr\[0\] "[^\n]*"\nmsgstr\[1\] "[^\n]*"\n/, `$1msgstr[0] "${first}"\nmsgstr[1] "${second}"\n`));
  }

  // Rewrites the Estonian "Up to date" plural whatever its current
  // translation, so these tests do not depend on Weblate progress.
  function setUpToDate(dir: string, flags: string, first: string, second: string, after = ""): void {
    edit(dir, "po/et.po", (text) =>
      text.replace(
        /\n(msgid "Up to date \(\{days\} day old[^\n]*"\nmsgid_plural "[^\n]*"\n)msgstr\[0\] "[^\n]*"\nmsgstr\[1\] "[^\n]*"\n/,
        `\n${flags}$1msgstr[0] "${first}"\nmsgstr[1] "${second}"\n${after}`,
      ));
  }

  function run(dir: string): { code: number; output: string } {
    const result = Bun.spawnSync(["bash", join(dir, "scripts/check-translations.sh")], { cwd: dir, stdout: "pipe", stderr: "pipe" });
    return { code: result.exitCode, output: `${result.stdout.toString()}${result.stderr.toString()}` };
  }

  test("passes on the committed catalogs", () => {
    const result = run(copyProject());
    expect(result.output).toContain("All translation checks passed.");
    expect(result.code).toBe(0);
  });

  test("rejects a draft plural with only the second form", () => {
    const dir = copyProject();
    setFirstPlural(dir, "po/et.po", "", "Ajakohane ({days} päeva vana)");
    const result = run(dir);
    expect(result.code).toBe(1);
    expect(result.output).toContain("fills 1 of 2 forms");
  });

  test("rejects a draft plural with only the first form", () => {
    const dir = copyProject();
    setFirstPlural(dir, "po/et.po", "Ajakohane ({days} päev vana)", "");
    const result = run(dir);
    expect(result.code).toBe(1);
    expect(result.output).toContain("fills 1 of 2 forms");
  });

  test("rejects a shipped plural with only the second form", () => {
    const dir = copyProject();
    setFirstPlural(dir, "po/de.po", "", "Aktuell ({days} Tage alt, erstellt am {date})");
    const result = run(dir);
    expect(result.code).toBe(1);
    expect(result.output).toContain("fills 1 of 2 forms");
  });

  test("accepts a fuzzy entry in a draft", () => {
    const dir = copyProject();
    // Wrong placeholders pass only because compiling skips fuzzy entries.
    setUpToDate(dir, "#, fuzzy\n", "Ajakohane ({päevad} päev vana)", "Ajakohane ({päevad} päeva vana)");
    const result = run(dir);
    expect(result.output).toContain("All translation checks passed.");
    expect(result.code).toBe(0);
  });

  test("rejects a draft plural continued after a blank line", () => {
    const dir = copyProject();
    setUpToDate(dir, "", "", "", '\n"Ajakohane ({days} päeva vana)"\n');
    const result = run(dir);
    expect(result.code).toBe(1);
    expect(result.output).toContain("fills 1 of 2 forms");
  });

  test("accepts a fuzzy draft entry with a blank line after its flags", () => {
    const dir = copyProject();
    setUpToDate(dir, "#, fuzzy\n\n", "", "Ajakohane ({days} päeva vana, {date})");
    const result = run(dir);
    expect(result.output).toContain("All translation checks passed.");
    expect(result.code).toBe(0);
  });

  for (const [name, code] of [["a space", "e t"], ["a no-break space", "e\u00a0t"]]) {
    test(`rejects a draft language code with ${name} inside`, () => {
      const dir = copyProject();
      edit(dir, "po/DRAFT_LINGUAS", (text) => text.replace(/^et$/m, code));
      const result = run(dir);
      expect(result.code).toBe(1);
      expect(result.output).toContain(`Not a language code: '${code}'`);
    });
  }

  test("rejects whitespace inside a shipped language code", () => {
    const dir = copyProject();
    edit(dir, "po/LINGUAS", (text) => text.replace(/^sv$/m, "s v"));
    const result = run(dir);
    expect(result.code).toBe(1);
    expect(result.output).toContain("Not a language code: 's v'");
  });
});
