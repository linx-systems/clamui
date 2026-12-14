import { type ReactNode } from "react";

import { helperStatusSentence, openHelperInstallGuide } from "./HelperTrustErrorDialog";
import type { HelperStatus } from "./helperTrustError";
import { Icon } from "./Icon";
import { _ } from "./i18n";

/**
 * How the startup onboarding presents the helper. Only a host where ClamUI can
 * install the helper gets the install dialog; elsewhere neither of its buttons
 * leads anywhere, so a dismissible notice explains the gap instead. Until the
 * status has loaded nothing is shown, so an installable host never sees the
 * notice first.
 */
export function helperOnboardingView(status: HelperStatus | null | undefined): "dialog" | "notice" | null {
  if (!status) return null;
  return status.installable ? "dialog" : "notice";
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
      <button className="button" type="button" onClick={openHelperInstallGuide}><Icon name="external-link" />{_("How to get the helper")}</button>
      <button className="icon-button" type="button" aria-label={_("Dismiss")} title={_("Dismiss")} onClick={onDismiss}><Icon name="close" /></button>
    </div>
  </section>;
}
