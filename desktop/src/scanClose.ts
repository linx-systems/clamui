/**
 * Waiters for the end of a scan, keyed by operation ID.
 *
 * The native runtime reports a scan as active until its request has returned,
 * which is after the `scan-complete` event. A close that waits for the scan
 * must therefore resume on the signal that follows the request, not on the
 * event, or the close policy still sees the scan and asks again.
 */
export class ScanEndWaiters {
  private readonly waiters = new Map<string, Array<() => void>>();

  wait(id: string): Promise<void> {
    return new Promise((resolve) => {
      const pending = this.waiters.get(id) ?? [];
      pending.push(resolve);
      this.waiters.set(id, pending);
    });
  }

  settle(id: string): void {
    const pending = this.waiters.get(id);
    this.waiters.delete(id);
    pending?.forEach((resolve) => resolve());
  }
}

/**
 * Runs a scan request and reports the scan's end only once the request has
 * returned. The `scan-complete` event arrives earlier, while the native
 * runtime still holds the scan job, so it must not count as the end.
 */
export async function runScanRequest(id: string, send: () => Promise<void>, ended: (id: string) => void): Promise<void> {
  try {
    await send();
  } finally {
    ended(id);
  }
}

type CancelThenClose = {
  id: string | null;
  cancel: (id: string) => Promise<unknown>;
  waitForEnd: (id: string) => Promise<void>;
  /** True while the scan's own request has not returned yet. */
  requestRunning?: (id: string) => boolean;
  /** How long to wait for the scan to end before closing anyway. */
  endTimeoutMs?: number;
  close: () => Promise<unknown>;
};

/** A cancelled scan normally ends within moments; a request that never returns must not keep the window open. */
export const SCAN_END_TIMEOUT_MS = 10_000;

/**
 * Cancels the running scan and closes only after it has ended, so the close
 * is no longer blocked by the scan the user just chose to cancel.
 */
export async function cancelScanThenClose({
  id,
  cancel,
  waitForEnd,
  requestRunning,
  endTimeoutMs = SCAN_END_TIMEOUT_MS,
  close,
}: CancelThenClose): Promise<void> {
  if (id) {
    const ended = waitForEnd(id);
    const response = await cancel(id);
    const cancelled = typeof response === "object" && response !== null && "cancelled" in response
      ? response.cancelled === true
      : false;
    // A cancel that finds nothing left to stop can come from a job that is
    // still finishing; it has ended only once its request has returned.
    // The wait is bounded, so the close still happens if the request never returns.
    if (cancelled || requestRunning?.(id)) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timedOut = new Promise<void>((resolve) => {
        timer = setTimeout(resolve, endTimeoutMs);
      });
      await Promise.race([ended, timedOut]);
      clearTimeout(timer);
    }
  }
  await close();
}
