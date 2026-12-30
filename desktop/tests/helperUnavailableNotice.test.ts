import { describe, expect, test } from "bun:test";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { helperStatusFrom } from "../src/helperTrustError";
import { helperOnboardingView, HelperUnavailableNotice } from "../src/HelperUnavailableNotice";

const unsupported = helperStatusFrom({
  state: "unsupported",
  version: "0.6.2",
  detail: "Automatic privileged-helper installation is currently supported only on Debian, Fedora, and Arch Linux hosts.",
  installed: false,
  installable: false,
  needs_onboarding: true,
});

const installable = helperStatusFrom({
  state: "installable",
  version: "0.6.2",
  installed: false,
  installable: true,
  needs_onboarding: true,
});

describe("helper onboarding on a host without an installer", () => {
  test("shows a notice instead of the install dialog", () => {
    expect(helperOnboardingView(unsupported)).toBe("notice");
  });

  test("shows nothing until the helper status has loaded", () => {
    expect(helperOnboardingView(null)).toBeNull();
    expect(helperOnboardingView(undefined)).toBeNull();
  });

  test("keeps the install dialog where ClamUI can install the helper", () => {
    expect(helperOnboardingView(installable)).toBe("dialog");
  });

  test("explains what needs the helper and can be dismissed", () => {
    let dismissed = false;
    const markup = renderToStaticMarkup(createElement(HelperUnavailableNotice, { status: unsupported, onDismiss: () => { dismissed = true; } }));
    expect(markup).toContain("supported only on Debian, Fedora, and Arch Linux hosts");
    expect(markup).toContain("Database, Scanner and On-Access");
    expect(markup).toContain("distribution&#x27;s ClamUI package");
    expect(markup).toContain('aria-label="Dismiss"');
    expect(markup).not.toContain("Install Helper");
    expect(dismissed).toBe(false);
  });
});
