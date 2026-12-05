import { describe, expect, test } from "bun:test";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { HelperTrustErrorDialog } from "../src/HelperTrustErrorDialog";
import { helperTrustFailure, isHelperTrustError, recheckHelperAfterSave } from "../src/helperTrustError";

describe("helperTrustFailure", () => {
  test("classifies current, legacy, and unavailable helper diagnostics", () => {
    expect(helperTrustFailure("the canonical privileged helper is missing")).toBe("missing");
    expect(helperTrustFailure("Error: the canonical host privileged helper is unavailable")).toBe("missing");
    expect(helperTrustFailure("the canonical privileged helper is not a root-owned immutable executable")).toBe("untrusted");
    expect(helperTrustFailure("legacy privileged helper libraries are not root-owned and immutable")).toBe("untrusted");
  });

  test("only recognizes an exact raw diagnostic", () => {
    expect(isHelperTrustError("freshclam (/etc/freshclam.conf): the canonical privileged helper is missing")).toBe(false);
    expect(isHelperTrustError("the canonical privileged helper was repaired")).toBe(false);
    expect(isHelperTrustError("constructor")).toBe(false);
    expect(isHelperTrustError("toString")).toBe(false);
    expect(isHelperTrustError("__proto__")).toBe(false);
  });
});

describe("recheckHelperAfterSave", () => {
  const toolError = "required trusted tool is unavailable: /usr/bin/chown or /bin/chown";
  const outdatedStatus = {
    version: "0.6.1",
    mismatched_installed_version: "0.6.0",
    installed: false,
    installable: true,
    needs_onboarding: true,
  };

  test("checks a failed privileged write and offers an explicit update with both versions", async () => {
    let statusRequests = 0;
    let installs = 0;
    const failure = await recheckHelperAfterSave(true, [toolError], async () => {
      statusRequests += 1;
      return outdatedStatus;
    });

    expect(statusRequests).toBe(1);
    if (!failure) throw new Error("Expected a helper recovery prompt");
    const html = renderToStaticMarkup(createElement(HelperTrustErrorDialog, {
      ...failure,
      installing: false,
      installError: null,
      onInstall: () => { installs += 1; },
      onClose: () => {},
    }));
    expect(html).toContain("Installed helper version: 0.6.0. Expected version: 0.6.1.");
    expect(html).toContain(">Update Helper</button>");
    expect(html).toContain(toolError);
    expect(installs).toBe(0);
  });

  test("skips direct-write errors and preserves normal reporting without a confirmed mismatch", async () => {
    let statusRequests = 0;
    expect(await recheckHelperAfterSave(false, [toolError], async () => {
      statusRequests += 1;
      return outdatedStatus;
    })).toBeNull();
    expect(statusRequests).toBe(0);

    const matchingStatus = { ...outdatedStatus, installed: true, installable: false, mismatched_installed_version: undefined };
    expect(await recheckHelperAfterSave(true, [toolError], async () => matchingStatus)).toBeNull();
    expect(await recheckHelperAfterSave(true, [toolError], async () => {
      throw new Error("Status probe failed");
    })).toBeNull();
  });

  test("shows a confirmed mismatch on hosts that require a manual update", async () => {
    const failure = await recheckHelperAfterSave(true, [toolError], async () => ({
      ...outdatedStatus, installable: false,
    }));
    if (!failure) throw new Error("Expected a helper recovery prompt");
    const html = renderToStaticMarkup(createElement(HelperTrustErrorDialog, {
      ...failure,
      installing: false,
      installError: null,
      onInstall: () => {},
      onClose: () => {},
    }));
    expect(html).toContain("Installed helper version: 0.6.0. Expected version: 0.6.1.");
    expect(html).not.toContain(">Update Helper</button>");
  });
});
