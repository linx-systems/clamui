/** Splits a comma-separated draft into trimmed, non-empty entries. */
export function parseListDraft(draft: string): string[] {
  return draft.split(",").map((candidate) => candidate.trim()).filter(Boolean);
}

/** Puts new entries at the top, in the order they were typed, and skips duplicates. */
export function addNewestFirst(values: string[], candidates: string[]): string[] {
  const fresh: string[] = [];
  for (const candidate of candidates) {
    if (!values.includes(candidate) && !fresh.includes(candidate)) fresh.push(candidate);
  }
  return fresh.length === 0 ? values : [...fresh, ...values];
}

/** Moves the entry at `from` to position `to`; out-of-range moves leave the list unchanged. */
export function moveEntry<T>(values: T[], from: number, to: number): T[] {
  if (from === to || from < 0 || from >= values.length || to < 0 || to >= values.length) return values;
  const next = values.slice();
  const [item] = next.splice(from, 1);
  next.splice(to, 0, item);
  return next;
}

/**
 * Turns a dropped or forwarded scan target into the path the scan request
 * takes, or null when it is not local. A file URI whose name is UTF-8 is
 * decoded; any other name stays a byte-preserving file URI, the form the
 * native side uses for such paths. Malformed percent escapes are refused.
 */
export function localPath(value: string): string | null {
  if (!value) return null;
  if (!value.startsWith("file:")) return value.startsWith("/") ? value : null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "file:" || (url.hostname && url.hostname !== "localhost")) return null;
  // Only well-formed escapes may reach the byte-preserving fallback.
  if (/%(?![0-9A-Fa-f]{2})/.test(url.pathname)) return null;
  try {
    return decodeURIComponent(url.pathname);
  } catch {
    return `file://${url.pathname}`;
  }
}
