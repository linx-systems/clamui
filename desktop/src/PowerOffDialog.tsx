import { useEffect, useRef, useState, type ReactNode } from "react";
import { errorMessage, notify, onEvent } from "./api";
import { _, ngettext } from "./i18n";
import { Modal } from "./Modal";
import { cancelPowerOff, countdownEvent, eventGeneration, powerOffCountdownShown, powerOffRefusal, refusalText, type PowerOffCountdown } from "./powerOff";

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
  const [visible, setVisible] = useState(() => document.visibilityState === "visible");
  // Read by the event listener: the generation on screen, the newest one
  // that ended, so a late tick cannot reopen it, and the one the user is
  // cancelling, so its toast appears once.
  const shownRef = useRef<number | null>(null);
  const endedRef = useRef(0);
  const userCancelRef = useRef<number | null>(null);
  const confirmedRef = useRef<number | null>(null);
  const generation = countdown?.generation ?? null;

  useEffect(() => {
    const update = () => setVisible(document.visibilityState === "visible");
    document.addEventListener("visibilitychange", update);
    return () => document.removeEventListener("visibilitychange", update);
  }, []);

  useEffect(() => {
    shownRef.current = generation;
    // Confirmed once the dialog can be seen; the runtime counts down only
    // then and keeps the computer on without it. Runs on every tick, so a
    // failed confirmation is retried with the next one.
    if (generation === null || !visible || confirmedRef.current === generation) return;
    confirmedRef.current = generation;
    powerOffCountdownShown(generation).catch(() => {
      if (confirmedRef.current === generation) confirmedRef.current = null;
    });
  }, [countdown, generation, visible]);

  useEffect(() => {
    const end = (ended: number) => {
      endedRef.current = Math.max(endedRef.current, ended);
      setCountdown((current) => current && ended >= current.generation ? null : current);
    };
    const unlisten = onEvent((event) => {
      if (event.event === "power-off-countdown") {
        const next = countdownEvent(event.data);
        if (next && next.generation > endedRef.current) {
          setCountdown((current) => !current || next.generation >= current.generation ? next : current);
        }
        return;
      }
      if (event.event === "power-off-skipped") {
        const reason = (event.data as Record<string, unknown> | null)?.reason;
        notify(reason === "busy"
          ? _("Another scan was running, so the computer was not shut down.")
          : reason === "unsaved"
          ? _("The scan result could not be saved, so the computer was not shut down.")
          : _("The scan did not finish regularly, so the computer was not shut down."), "warning");
        return;
      }
      const ended = eventGeneration(event.data);
      if (ended === null) return;
      const onScreen = shownRef.current === ended && userCancelRef.current !== ended;
      end(ended);
      if (event.event === "power-off-cancelled") {
        // Cancelled by the runtime, for example by a new scan.
        if (onScreen) notify(_("Shutdown cancelled."), "info");
      } else if (event.event === "power-off-not-shown") {
        notify(_("The shutdown countdown could not be shown, so the computer was not shut down."), "warning");
      } else if (event.event === "power-off-started") {
        const data = event.data as Record<string, unknown> | null;
        if (data?.dry_run === true) notify(_("Test mode: ClamUI would shut down the computer now."), "info");
      } else if (event.event === "power-off-failed") {
        const refusal = powerOffRefusal((event.data as Record<string, unknown> | null)?.error);
        notify(_("The computer was not shut down: {reason}", { reason: refusalText(refusal) }), "error");
      }
    });
    return () => {
      void unlisten.then((dispose) => dispose());
    };
  }, []);

  if (!countdown) return null;
  const cancel = async () => {
    const { generation: cancelled } = countdown;
    userCancelRef.current = cancelled;
    setCancelling(true);
    try {
      // False means this countdown already ended; its own event closes the
      // dialog.
      if (await cancelPowerOff(cancelled)) {
        endedRef.current = Math.max(endedRef.current, cancelled);
        setCountdown((current) => current && cancelled >= current.generation ? null : current);
        notify(_("Shutdown cancelled."), "info");
      }
    } catch (reason) {
      userCancelRef.current = null;
      notify(errorMessage(reason), "error");
    } finally {
      setCancelling(false);
    }
  };
  return <PowerOffCountdownView countdown={countdown} cancelling={cancelling} onCancel={() => void cancel()} />;
}
