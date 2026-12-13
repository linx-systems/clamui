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

type CancelThenClose = {
  id: string | null;
  cancel: (id: string) => Promise<unknown>;
  waitForEnd: (id: string) => Promise<void>;
  close: () => Promise<unknown>;
};

/**
 * Cancels the running scan and closes only after it has ended, so the close
 * is no longer blocked by the scan the user just chose to cancel.
 */
export async function cancelScanThenClose({ id, cancel, waitForEnd, close }: CancelThenClose): Promise<void> {
  if (id) {
    const ended = waitForEnd(id);
    const response = await cancel(id);
    const cancelled = typeof response === "object" && response !== null && "cancelled" in response
      ? response.cancelled === true
      : false;
    // A scan the core no longer knows has already ended.
    if (cancelled) await ended;
  }
  await close();
}
