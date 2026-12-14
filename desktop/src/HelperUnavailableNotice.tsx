import { type ReactNode } from "react";

import { errorMessage, notify, openExternal } from "./api";
import { helperStatusSentence } from "./HelperTrustErrorDialog";
import type { HelperStatus } from "./helperTrustError";
import { Icon } from "./Icon";
import { _ } from "./i18n";

const HELPER_GUIDE_URL = "https://clamui.com/docs/installation/#privileged-helper";

/**
 * How the startup onboarding presents the helper. Only a host where ClamUI can
 * install the helper gets the install dialog; elsewhere neither of its buttons
 * leads anywhere, so a dismissible notice explains the gap instead.
 */
export function helperOnboardingView(status: HelperStatus | null | undefined): "dialog" | "notice" {
  return status?.installable ? "dialog" : "notice";
}

function openHelperGuide(): void {
  void openExternal(HELPER_GUIDE_URL).catch((error: unknown) => {
    notify(_("Could not open documentation: {error}", { error: errorMessage(error) }), "error");
  });
}

type HelperUnavailableNoticeProps = {
  status: HelperStatus | null;
  onDismiss: () => void;
};

export function HelperUnavailableNotice({ status, onDismiss }: HelperUnavailableNoticeProps): ReactNode {
  return <section className="helper-notice notice" role="status">
    <Icon name="info" />
    <div className="helper-notice-copy">
      <p>{helperStatusSentence(status?.detail)}</p>
      <p>{_("Without the helper, Preferences cannot change the host's Database, Scanner and On-Access settings. Everything else in ClamUI works.")}</p>
      <p>{_("Install the helper with your distribution's ClamUI package. The instructions list each distribution.")}</p>
    </div>
    <div className="helper-notice-actions">
      <button className="button" type="button" onClick={openHelperGuide}><Icon name="external-link" />{_("How to get the helper")}</button>
      <button className="icon-button" type="button" aria-label={_("Dismiss")} title={_("Dismiss")} onClick={onDismiss}><Icon name="close" /></button>
    </div>
  </section>;
}
