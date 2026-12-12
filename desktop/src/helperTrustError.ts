export type HelperTrustFailure = "missing" | "untrusted";

const HELPER_FAILURES: Record<string, HelperTrustFailure> = {
  "the canonical privileged helper is missing": "missing",
  "the canonical host privileged helper is unavailable": "missing",
  "the canonical privileged helper is not a root-owned immutable executable": "untrusted",
  "legacy privileged helper libraries are not root-owned and immutable": "untrusted",
};

function normalizedTrustFailure(message: string): string {
  let normalized = message.trim();
  while (normalized.startsWith("Error:")) {
    normalized = normalized.slice("Error:".length).trimStart();
  }
  return normalized.trim();
}

/** Classifies exact native helper failures without broad text matching. */
export function helperTrustFailure(message: string): HelperTrustFailure | null {
  const normalized = normalizedTrustFailure(message);
  return Object.hasOwn(HELPER_FAILURES, normalized) ? HELPER_FAILURES[normalized] : null;
}

/** Recognizes exact native helper failures without changing their fail-closed behavior. */
export function isHelperTrustError(message: string): boolean {
  return helperTrustFailure(message) !== null;
}

export type HelperStatus = {
  version: string;
  mismatchedInstalledVersion: string | null;
  detail: string | null;
  installed: boolean;
  installable: boolean;
  needsOnboarding: boolean;
  /** Absolute helper path this build trusts; differs from /usr/bin on NixOS. */
  helperPath: string | null;
};

export function helperStatusFrom(value: unknown): HelperStatus | null {
  if (
    typeof value !== "object" ||
    value === null ||
    !("version" in value) ||
    typeof value.version !== "string" ||
    !("installed" in value) ||
    typeof value.installed !== "boolean" ||
    !("installable" in value) ||
    typeof value.installable !== "boolean" ||
    !("needs_onboarding" in value) ||
    typeof value.needs_onboarding !== "boolean"
  ) {
    return null;
  }
  return {
    version: value.version,
    mismatchedInstalledVersion: !value.installed
      && "mismatched_installed_version" in value
      && typeof value.mismatched_installed_version === "string"
      && value.mismatched_installed_version.length > 0
      ? value.mismatched_installed_version
      : null,
    detail: "detail" in value && typeof value.detail === "string" ? value.detail : null,
    installed: value.installed,
    installable: value.installable,
    needsOnboarding: value.needs_onboarding,
    helperPath: "helper_path" in value && typeof value.helper_path === "string" && value.helper_path.startsWith("/")
      ? value.helper_path
      : null,
  };
}

export type HelperSaveFailure = { rawError: string; status: HelperStatus | null };

export async function recheckHelperAfterSave(
  privilegedWriteFailed: boolean,
  errors: readonly string[],
  loadStatus: () => Promise<unknown>,
): Promise<HelperSaveFailure | null> {
  const trustError = errors.find(isHelperTrustError);
  if (!privilegedWriteFailed && !trustError) {
    return null;
  }

  const rawError = trustError ?? errors[0];
  if (rawError === undefined) {
    return null;
  }

  let status: HelperStatus | null = null;
  try {
    status = helperStatusFrom(await loadStatus());
  } catch {
    // Keep the original save error available even when the status probe fails.
  }
  return trustError || status?.mismatchedInstalledVersion ? { rawError, status } : null;
}
