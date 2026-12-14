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
