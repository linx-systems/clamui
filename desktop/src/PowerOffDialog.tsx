import { useEffect, useState, type ReactNode } from "react";
import { notify, onEvent } from "./api";
import { _, ngettext } from "./i18n";
import { Modal } from "./Modal";
import { cancelPowerOff, countdownEvent, eventGeneration, powerOffRefusal, refusalMessage, type PowerOffCountdown } from "./powerOff";

export function PowerOffCountdownView({ countdown, cancelling, onCancel }: { countdown: PowerOffCountdown; cancelling: boolean; onCancel: () => void }): ReactNode {
  return <Modal title={_("Shutting Down")} busy={cancelling} onClose={onCancel}>
    <p role="timer" aria-live="off">{ngettext(
      "The scan has finished. The computer shuts down in {count} second.",
      "The scan has finished. The computer shuts down in {count} seconds.",
      countdown.remaining,
      { count: countdown.remaining },
    )}</p>
    <progress className="progress" value={countdown.total - countdown.remaining} max={countdown.total} aria-label={_("Time until shutdown")} />
    {countdown.quarantined > 0 && <p>{ngettext("{count} threat was moved to quarantine.", "{count} threats were moved to quarantine.", countdown.quarantined, { count: countdown.quarantined })}</p>}
    {countdown.quarantineFailed > 0 && <p className="notice warning" role="status">{ngettext("{count} threat could not be moved to quarantine.", "{count} threats could not be moved to quarantine.", countdown.quarantineFailed, { count: countdown.quarantineFailed })}</p>}
    <p className="muted">{_("The scan result is saved in the history.")}</p>
    {countdown.dryRun && <p className="muted">{_("Test mode: the computer will not actually shut down.")}</p>}
    <div className="dialog-actions"><button className="button primary" type="button" disabled={cancelling} onClick={onCancel}>{_("Cancel Shutdown")}</button></div>
  </Modal>;
}

/** Shows the countdown the runtime runs after a scan armed for shutdown. */
export function PowerOffDialog(): ReactNode {
  const [countdown, setCountdown] = useState<PowerOffCountdown | null>(null);
  const [cancelling, setCancelling] = useState(false);

  useEffect(() => {
    const unlisten = onEvent((event) => {
      if (event.event === "power-off-countdown") {
        const next = countdownEvent(event.data);
        if (next) setCountdown((current) => !current || next.generation >= current.generation ? next : current);
        return;
      }
      const generation = eventGeneration(event.data);
      const ended = (current: PowerOffCountdown | null) => current && generation !== null && generation >= current.generation ? null : current;
      if (event.event === "power-off-cancelled") {
        setCountdown(ended);
      } else if (event.event === "power-off-started") {
        setCountdown(ended);
        const data = event.data as Record<string, unknown> | null;
        if (data?.dry_run === true) notify(_("Test mode: ClamUI would shut down the computer now."), "info");
      } else if (event.event === "power-off-failed") {
        setCountdown(ended);
        const refusal = powerOffRefusal((event.data as Record<string, unknown> | null)?.error);
        notify(_("The computer was not shut down: {reason}", { reason: refusalMessage(refusal) }), "error");
      }
    });
    return () => {
      void unlisten.then((dispose) => dispose());
    };
  }, []);

  if (!countdown) return null;
  const cancel = async () => {
    setCancelling(true);
    try {
      // False means the countdown already ended; its started or failed
      // event follows and closes the dialog.
      if (await cancelPowerOff()) {
        setCountdown(null);
        notify(_("Shutdown cancelled."), "info");
      }
    } catch (reason) {
      notify(String(reason), "error");
    } finally {
      setCancelling(false);
    }
  };
  return <PowerOffCountdownView countdown={countdown} cancelling={cancelling} onCancel={() => void cancel()} />;
}
