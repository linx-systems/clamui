import { describe, expect, test } from "bun:test";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { helperStatusSentence, HelperTrustErrorDialog } from "../src/HelperTrustErrorDialog";
import { helperStatusFrom, helperTrustFailure, isHelperTrustError, recheckHelperAfterSave } from "../src/helperTrustError";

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

describe("helper location", () => {
  const nixStatus = {
    version: "0.6.2",
    installed: false,
    installable: false,
    needs_onboarding: false,
    helper_path: "/nix/store/0000000000000000000000000000000-clamui-0.6.2/bin/clamui-apply-preferences",
  };

  test("shows the helper path the running build trusts", () => {
    const status = helperStatusFrom(nixStatus);
    expect(status?.helperPath).toBe(nixStatus.helper_path);
    const html = renderToStaticMarkup(createElement(HelperTrustErrorDialog, {
      rawError: "the canonical privileged helper is missing",
      status,
      installing: false,
      installError: null,
      onInstall: () => {},
      onClose: () => {},
    }));
    expect(html).toContain(`<code>${nixStatus.helper_path}</code>`);
    expect(html).not.toContain(">Install Helper</button>");
  });

  test("falls back to the standard path for relative or missing values", () => {
    expect(helperStatusFrom({ ...nixStatus, helper_path: "bin/clamui-apply-preferences" })?.helperPath).toBeNull();
    expect(helperStatusFrom({ ...nixStatus, helper_path: undefined })?.helperPath).toBeNull();
  });
});

describe("helperStatusSentence", () => {
  test("explains a missing helper instead of the internal status text", () => {
    const sentence = helperStatusSentence("the canonical privileged helper is missing");
    expect(sentence).toBe("ClamUI needs its system helper to save protected ClamAV settings, but the helper is not installed.");
    expect(helperStatusSentence("Error: the canonical host privileged helper is unavailable")).toBe(sentence);
  });

  test("explains a helper that is not securely installed", () => {
    const sentence = helperStatusSentence("the canonical privileged helper is not a root-owned immutable executable");
    expect(sentence).toBe("ClamUI needs its system helper to save protected ClamAV settings, but the installed helper is not securely set up.");
    expect(helperStatusSentence("legacy privileged helper libraries are not root-owned and immutable")).toBe(sentence);
  });

  test("keeps an unknown status text and falls back without one", () => {
    const nixos = "Enable programs.clamui.enable to install the helper on NixOS.";
    expect(helperStatusSentence(nixos)).toBe(nixos);
    const fallback = "ClamUI needs its matching privileged helper to save system configuration.";
    expect(helperStatusSentence(null)).toBe(fallback);
    expect(helperStatusSentence(undefined)).toBe(fallback);
  });
});
