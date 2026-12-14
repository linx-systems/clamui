import { type ReactNode } from "react";

import { notify, openExternal, errorMessage } from "./api";
import { helperTrustFailure, type HelperStatus } from "./helperTrustError";
import { Icon } from "./Icon";
import { _ } from "./i18n";
import { Modal } from "./Modal";

const DEFAULT_HELPER_PATH = "/usr/bin/clamui-apply-preferences";
/** The helper section of the installation guide: each package's way to get the helper. */
export const HELPER_INSTALL_GUIDE_URL = "https://clamui.com/docs/installation/#privileged-helper";
/** The troubleshooting steps for a helper that is missing or not trusted. */
export const HELPER_REPAIR_GUIDE_URL = "https://clamui.com/docs/troubleshooting/#privileged-helper-is-not-trusted";

function openHelperDocs(url: string): void {
  void openExternal(url).catch((error: unknown) => {
    notify(_("Could not open documentation: {error}", { error: errorMessage(error) }), "error");
  });
}

/** Opens the repair steps for a helper that is missing or not trusted. */
export function openHelperRepairGuide(): void {
  openHelperDocs(HELPER_REPAIR_GUIDE_URL);
}

/** Opens how each package gets the helper. */
export function openHelperInstallGuide(): void {
  openHelperDocs(HELPER_INSTALL_GUIDE_URL);
}

/**
 * The sentence the startup dialog shows for the helper's status. Known native
 * trust failures are internal texts, so they get a plain sentence instead.
 */
export function helperStatusSentence(detail: string | null | undefined): string {
  const failure = detail ? helperTrustFailure(detail) : null;
  if (failure === "missing") {
    return _("ClamUI needs its system helper to save protected ClamAV settings, but the helper is not installed.");
  }
  if (failure === "untrusted") {
    return _("ClamUI needs its system helper to save protected ClamAV settings, but the installed helper is not securely set up.");
  }
  return detail ?? _("ClamUI needs its matching privileged helper to save system configuration.");
}

type HelperTrustErrorDialogProps = {
  rawError: string;
  status: HelperStatus | null;
  installing: boolean;
  installError: string | null;
  onInstall: () => void;
  onSeeConfiguration?: () => void;
  onClose: () => void;
};

export function HelperTrustErrorDialog({
  rawError,
  status,
  installing,
  installError,
  onInstall,
  onSeeConfiguration,
  onClose,
}: HelperTrustErrorDialogProps): ReactNode {
  const failure = helperTrustFailure(rawError);
  const missing = failure === "missing";
  const mismatch = failure === "untrusted" ? null : status?.mismatchedInstalledVersion;
  const untrusted = !mismatch && !missing;
  const canOfferInstall = !untrusted && status?.installed === false && status.installable;
  let description: string;
  if (mismatch) {
    description = _("The installed privileged helper does not match this ClamUI release.");
  } else if (missing) {
    description = _("ClamUI could not save protected settings because its system helper is not installed.");
  } else {
    description = _("ClamUI blocked this operation because its system helper is missing or is not securely installed.");
  }

  let installLabel = mismatch ? _("Update Helper") : _("Install Helper");
  if (installing) {
    installLabel = _("Installing…");
  } else if (installError) {
    installLabel = _("Try Again");
  }

  return <Modal title={_("Protected settings are blocked")} busy={installing} onClose={onClose} className="helper-trust-error-dialog">
    <section className="helper-trust-error-content">
      <div className="helper-trust-error-intro">
        <Icon name="warning" className="helper-trust-error-icon" />
        <div>
          <p>{description}</p>
          <p>{_("The helper provides administrator-authorized access to protected ClamAV settings.")}</p>
        </div>
      </div>
      {mismatch && status ? <p>{_("Installed helper version: {installed}. Expected version: {expected}.", {
        installed: mismatch,
        expected: status.version,
      })}</p> : null}
      {canOfferInstall ? <>
        <p>{_("Installing the helper requires administrator authorization.")}</p>
        <p>{_(
          // Translators: Keep Fedora, DNF, and ClamUI unchanged; DNF is Fedora's package manager.
          "On Fedora with DNF, installation also adds the ClamUI signing key to the system RPM keyring.",
        )}</p>
      </> : null}
      <div className="helper-trust-error-location">
        <strong>{_("Helper location")}</strong>
        <code>{status?.helperPath ?? DEFAULT_HELPER_PATH}</code>
      </div>
      {untrusted && <p className="helper-trust-error-requirement">{_("The helper must be an executable file owned by root, not a symbolic link, and other users must not be able to change it.")}</p>}
      <h3>{_("How to fix it")}</h3>
      <ol className="helper-trust-error-steps">
        <li>{!untrusted
          ? _("Install the matching helper from the same trusted ClamUI release.")
          : _("Reinstall the matching helper from the same trusted ClamUI release.")}</li>
        <li>{_("Then return to Preferences and repeat the action.")}</li>
      </ol>
      {untrusted && <p className="helper-trust-error-caution"><Icon name="shield" />{_("Do not change the permissions of an unknown executable to bypass this check.")}</p>}
      <details className="helper-trust-error-details">
        <summary tabIndex={0}><Icon name="chevron-down" />{_("Technical details")}</summary>
        <pre>{rawError}</pre>
      </details>
    </section>
    {installing ? <p className="notice" role="status">{_("Installing privileged helper…")}</p> : null}
    {installError ? <p className="error" role="alert">{installError}</p> : null}
    <div className="dialog-actions helper-trust-error-actions">
      <button className="button" type="button" disabled={installing} onClick={openHelperRepairGuide}><Icon name="external-link" />{_("Open repair instructions")}</button>
      {onSeeConfiguration ? <button className="button" type="button" disabled={installing} onClick={onSeeConfiguration}>{_(
        // Translators: This button opens the failed native configuration snapshot.
        "See Configuration",
      )}</button> : null}
      {canOfferInstall ? <button className="button primary" type="button" disabled={installing} onClick={onInstall}>{installLabel}</button> : null}
      <button className="button primary" type="button" disabled={installing} onClick={onClose}>{_("Close")}</button>
    </div>
  </Modal>;
}
