// Pure logic for the Network page: strict response parsing, VirusTotal URL
// checks, sorting, grouping and the administrator snapshot outcome. Kept free
// of React and i18n so tests can exercise it directly.
import type { NetworkEndpoint, NetworkProcess, NetworkReachability, NetworkSnapshot, NetworkSocket } from "./api";
import { errorMessage } from "./api";

export type NetworkView = "table" | "grouped";
export type SortKey = "protocol" | "port" | "service" | "local" | "remote" | "process";
export type SortDirection = "ascending" | "descending";
export type SocketSort = { key: SortKey; direction: SortDirection };
export type ProcessGroup = {
  /** Stable key; `null` process means the group of sockets without process information. */
  key: string;
  process: NetworkProcess | null;
  sockets: NetworkSocket[];
  networkCount: number;
};
export type PrivilegedOutcome =
  | { kind: "snapshot"; snapshot: NetworkSnapshot }
  | { kind: "cancelled" }
  | { kind: "error"; message: string };

export const DEFAULT_NETWORK_VIEW: NetworkView = "table";
export const DEFAULT_SORT: SocketSort = { key: "port", direction: "ascending" };

const VIRUSTOTAL_PREFIX = "https://www.virustotal.com/gui/ip-address/";
const VIRUSTOTAL_SUFFIX = "/detection";
const OCTET = /^(0|[1-9]\d{0,2})$/;
const HEX_HEXTET = /^[0-9a-fA-F]{1,4}$/;
// Mirrors the backend: interface names as the kernel allows them, without separators.
const SCOPE_NAME = /^[A-Za-z0-9_.-]{1,15}$/;
const REACHABILITY: readonly NetworkReachability[] = ["network", "local", "connection"];

type Obj = Record<string, unknown>;

function isObject(value: unknown): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function has<K extends string>(value: Obj, ...keys: K[]): value is Obj & Record<K, unknown> {
  return keys.every((key) => key in value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isCanonicalIpAddress(address: string): boolean {
  if (!address || address.includes("%") || address.includes("[") || address.includes("]")) {
    return false;
  }
  const ipv4 = address.split(".");
  if (ipv4.length === 4) {
    return ipv4.every((part) => OCTET.test(part) && Number(part) <= 255 && String(Number(part)) === part);
  }
  if (address.includes(".") || !address.includes(":")) {
    return false;
  }
  const halves = address.split("::");
  if (halves.length > 2) {
    return false;
  }
  const hextets = halves.flatMap((half) => half ? half.split(":") : []);
  if (!hextets.every((hextet) => HEX_HEXTET.test(hextet))) {
    return false;
  }
  return halves.length === 2 ? hextets.length < 8 : hextets.length === 8;
}

/** Whether an address is a public unicast IP that VirusTotal can report on. */
export function isVirusTotalIpAddress(address: string): boolean {
  if (!isCanonicalIpAddress(address)) {
    return false;
  }
  const ipv4 = address.split(".");
  if (ipv4.length === 4) {
    const [first, second, third] = ipv4.map(Number);
    return first !== 0 &&
      first !== 10 &&
      first !== 127 &&
      first < 224 &&
      !(first === 100 && second >= 64 && second <= 127) &&
      !(first === 169 && second === 254) &&
      !(first === 172 && second >= 16 && second <= 31) &&
      !(first === 192 && ((second === 0 && (third === 0 || third === 2)) || (second === 88 && third === 99) || second === 168)) &&
      !(first === 198 && ((second === 18 || second === 19) || (second === 51 && third === 100))) &&
      !(first === 203 && second === 0 && third === 113);
  }
  const halves = address.split("::");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const hextets = [...left, ...Array(8 - left.length - right.length).fill("0"), ...right].map((hextet) => Number.parseInt(hextet, 16));
  const [first, second] = hextets;
  return first >= 0x2000 &&
    first < 0x4000 &&
    !(first === 0x2001 && second <= 0x01ff) &&
    !(first === 0x2001 && second === 0x0db8) &&
    first !== 0x2002 &&
    first !== 0x3ffe &&
    !(first === 0x3fff && second <= 0x0fff);
}

/** The VirusTotal report URL for an endpoint, or null unless it is exactly the expected URL for a public IP. */
export function virustotalUrl(endpoint: Pick<NetworkEndpoint, "address" | "virustotal_url">): string | null {
  if (!endpoint.virustotal_url || !isVirusTotalIpAddress(endpoint.address)) {
    return null;
  }
  const expected = `${VIRUSTOTAL_PREFIX}${endpoint.address}${VIRUSTOTAL_SUFFIX}`;
  if (endpoint.virustotal_url !== expected) {
    return null;
  }
  try {
    const parsed = new URL(endpoint.virustotal_url);
    return parsed.protocol === "https:" &&
      parsed.hostname === "www.virustotal.com" &&
      parsed.port === "" &&
      parsed.username === "" &&
      parsed.password === "" &&
      parsed.search === "" &&
      parsed.hash === "" &&
      parsed.pathname === `/gui/ip-address/${endpoint.address}/detection`
      ? expected
      : null;
  } catch {
    return null;
  }
}

export function endpointFrom(value: unknown): NetworkEndpoint | null {
  if (
    !isObject(value) ||
    !has(value, "address", "ip", "scope", "port", "virustotal_url") ||
    typeof value.address !== "string" ||
    typeof value.ip !== "string" ||
    !isNullableString(value.scope) ||
    (value.port !== null && (typeof value.port !== "number" || !Number.isSafeInteger(value.port) || value.port < 0 || value.port > 65535)) ||
    !isNullableString(value.virustotal_url) ||
    !isIpAddress(value.ip) ||
    (value.scope !== null && !SCOPE_NAME.test(value.scope)) ||
    value.address !== (value.scope === null ? value.ip : `${value.ip}%${value.scope}`)
  ) {
    return null;
  }
  return { address: value.address, ip: value.ip, scope: value.scope, port: value.port, virustotal_url: value.virustotal_url };
}

export function socketFrom(value: unknown): NetworkSocket | null {
  if (
    !isObject(value) ||
    !has(value, "protocol", "kind", "state", "local", "remote", "processes", "reachability", "service", "port") ||
    (value.protocol !== "tcp" && value.protocol !== "udp") ||
    (value.kind !== "listener" && value.kind !== "connection") ||
    typeof value.state !== "string" ||
    !Array.isArray(value.processes) ||
    !REACHABILITY.includes(value.reachability as NetworkReachability) ||
    !isNullableString(value.service) ||
    (value.port !== null && (typeof value.port !== "number" || !Number.isSafeInteger(value.port) || value.port < 0 || value.port > 65535))
  ) {
    return null;
  }
  const local = endpointFrom(value.local);
  const remote = value.remote === null ? null : endpointFrom(value.remote);
  if (!local || (value.remote !== null && !remote)) {
    return null;
  }
  const processes: NetworkProcess[] = [];
  for (const process of value.processes) {
    if (
      !isObject(process) ||
      !has(process, "name", "pid") ||
      typeof process.name !== "string" ||
      typeof process.pid !== "number" ||
      !Number.isSafeInteger(process.pid) ||
      process.pid <= 0
    ) {
      return null;
    }
    processes.push({ name: process.name, pid: process.pid });
  }
  return {
    protocol: value.protocol,
    state: value.state,
    kind: value.kind,
    local,
    remote,
    processes,
    reachability: value.reachability as NetworkReachability,
    service: value.service || null,
    port: value.port,
  };
}

export function snapshotFrom(value: unknown): NetworkSnapshot | null {
  if (
    !isObject(value) ||
    !has(value, "status", "captured_at", "sockets", "unparsed_lines", "limited", "message", "privileged", "privileged_available", "privileged_unavailable_reason") ||
    (value.status !== "available" && value.status !== "partial" && value.status !== "unavailable") ||
    typeof value.captured_at !== "string" ||
    !Array.isArray(value.sockets) ||
    typeof value.unparsed_lines !== "number" ||
    !Number.isSafeInteger(value.unparsed_lines) ||
    value.unparsed_lines < 0 ||
    typeof value.limited !== "boolean" ||
    !isNullableString(value.message) ||
    typeof value.privileged !== "boolean" ||
    typeof value.privileged_available !== "boolean" ||
    !isNullableString(value.privileged_unavailable_reason)
  ) {
    return null;
  }
  const sockets: NetworkSocket[] = [];
  for (const socket of value.sockets) {
    const parsed = socketFrom(socket);
    if (!parsed) {
      return null;
    }
    sockets.push(parsed);
  }
  return {
    status: value.status,
    captured_at: value.captured_at,
    sockets,
    unparsed_lines: value.unparsed_lines,
    limited: value.limited,
    message: value.message,
    privileged: value.privileged,
    privileged_available: value.privileged_available,
    privileged_unavailable_reason: value.privileged_unavailable_reason || null,
  };
}

/** Parse a `network.snapshot_privileged` response. Returns null when it is malformed. */
export function privilegedResponseFrom(value: unknown): { cancelled: true } | { cancelled: false; snapshot: NetworkSnapshot } | null {
  if (!isObject(value) || typeof value.cancelled !== "boolean") {
    return null;
  }
  if (value.cancelled) {
    return { cancelled: true };
  }
  const snapshot = snapshotFrom(value.snapshot);
  return snapshot?.privileged === true ? { cancelled: false, snapshot } : null;
}

/**
 * Request an administrator snapshot and reduce every result to one outcome.
 * The caller keeps its current snapshot unless the outcome is `snapshot`.
 */
export async function requestPrivilegedSnapshot(fetch: () => Promise<unknown>): Promise<PrivilegedOutcome> {
  try {
    const response = privilegedResponseFrom(await fetch());
    if (!response) {
      return { kind: "error", message: "invalid network snapshot" };
    }
    return response.cancelled ? { kind: "cancelled" } : { kind: "snapshot", snapshot: response.snapshot };
  } catch (error) {
    return { kind: "error", message: errorMessage(error) };
  }
}

export function networkViewFrom(value: unknown): NetworkView {
  return value === "grouped" || value === "table" ? value : DEFAULT_NETWORK_VIEW;
}

/** `host:port`, with brackets around IPv6. Uses the bare IP so the scope never ends up in the address. */
export function formatEndpoint(endpoint: Pick<NetworkEndpoint, "ip" | "port">): string {
  if (endpoint.port === null) {
    return endpoint.ip;
  }
  return endpoint.ip.includes(":") ? `[${endpoint.ip}]:${endpoint.port}` : `${endpoint.ip}:${endpoint.port}`;
}

/** The full endpoint for the clipboard: the address including its interface scope, plus the port. */
export function copyableEndpoint(endpoint: Pick<NetworkEndpoint, "address" | "port">): string {
  if (endpoint.port === null) {
    return endpoint.address;
  }
  return endpoint.address.includes(":") ? `[${endpoint.address}]:${endpoint.port}` : `${endpoint.address}:${endpoint.port}`;
}

/** The endpoint a VirusTotal check makes sense for: the peer of a connection, or a public local address. */
export function virusTotalEndpoint(socket: NetworkSocket): NetworkEndpoint | null {
  for (const endpoint of [socket.remote, socket.local]) {
    if (endpoint && virustotalUrl(endpoint)) {
      return endpoint;
    }
  }
  return null;
}

export function socketMatches(socket: NetworkSocket, query: string): boolean {
  if (!query) {
    return true;
  }
  const details = [
    socket.protocol,
    socket.service ?? "",
    formatEndpoint(socket.local),
    socket.local.scope ?? "",
    socket.remote ? formatEndpoint(socket.remote) : "",
    ...socket.processes.flatMap((process) => [process.name, String(process.pid)]),
  ].join(" ").toLocaleLowerCase();
  return details.includes(query);
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

function ipv4Octets(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4 || !parts.every((part) => OCTET.test(part) && Number(part) <= 255)) {
    return null;
  }
  return parts.map(Number);
}

function ipv6Hextets(ip: string): number[] | null {
  let text = ip.toLowerCase();
  if (text.includes(".")) {
    // An embedded IPv4 address such as ::ffff:192.0.2.1 fills the last two hextets.
    const lastColon = text.lastIndexOf(":");
    const octets = lastColon < 0 ? null : ipv4Octets(text.slice(lastColon + 1));
    if (!octets) {
      return null;
    }
    const hex = (high: number, low: number): string => ((high << 8) | low).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hex(octets[0], octets[1])}:${hex(octets[2], octets[3])}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) {
    return null;
  }
  const parse = (half: string): number[] | null => {
    if (!half) {
      return [];
    }
    const parts = half.split(":");
    return parts.every((part) => HEX_HEXTET.test(part)) ? parts.map((part) => parseInt(part, 16)) : null;
  };
  const head = parse(halves[0]);
  const rest = halves.length === 2 ? parse(halves[1]) : [];
  if (!head || !rest) {
    return null;
  }
  const known = head.length + rest.length;
  if (halves.length === 2 ? known >= 8 : known !== 8) {
    return null;
  }
  return [...head, ...Array<number>(8 - known).fill(0), ...rest];
}

/** Only a well-formed IPv4 or IPv6 address, or the `*` wildcard, is a socket IP. */
function isIpAddress(ip: string): boolean {
  return ip === "*" || ipv4Octets(ip) !== null || ipv6Hextets(ip) !== null;
}

/** Family rank and numeric parts of an IP: IPv4 before IPv6, anything unparsable (such as `*`) last. */
function ipSortKey(ip: string): [number, number[]] {
  const ipv4 = ipv4Octets(ip);
  if (ipv4) {
    return [0, ipv4];
  }
  const ipv6 = ipv6Hextets(ip);
  return ipv6 ? [1, ipv6] : [2, []];
}

export function compareIp(left: string, right: string): number {
  const [leftFamily, leftParts] = ipSortKey(left);
  const [rightFamily, rightParts] = ipSortKey(right);
  if (leftFamily !== rightFamily) {
    return leftFamily - rightFamily;
  }
  for (let index = 0; index < leftParts.length; index += 1) {
    if (leftParts[index] !== rightParts[index]) {
      return leftParts[index] - rightParts[index];
    }
  }
  return leftFamily === 2 ? collator.compare(left, right) : 0;
}

function compareEndpoint(left: NetworkEndpoint | null, right: NetworkEndpoint | null): number {
  if (!left || !right) {
    return left ? -1 : right ? 1 : 0;
  }
  return compareIp(left.ip, right.ip) || (left.port ?? -1) - (right.port ?? -1);
}

function compareText(left: string | null, right: string | null): number {
  if (!left || !right) {
    return left ? -1 : right ? 1 : 0;
  }
  return collator.compare(left, right);
}

function compareBy(key: SortKey, left: NetworkSocket, right: NetworkSocket): number {
  switch (key) {
    case "protocol":
      return left.protocol.localeCompare(right.protocol);
    case "port":
      return (left.port ?? -1) - (right.port ?? -1);
    case "service":
      return compareText(left.service, right.service);
    case "local":
      return compareEndpoint(left.local, right.local);
    case "remote":
      return compareEndpoint(left.remote, right.remote);
    case "process":
      return compareText(left.processes[0]?.name ?? null, right.processes[0]?.name ?? null) ||
        (left.processes[0]?.pid ?? 0) - (right.processes[0]?.pid ?? 0);
  }
}

/**
 * Sort a copy of the sockets. Empty values (no service, no peer, no process)
 * stay at the end in both directions; ties fall back to the port and then the
 * original order so rows do not jump between refreshes.
 */
export function sortSockets(sockets: readonly NetworkSocket[], sort: SocketSort): NetworkSocket[] {
  const sign = sort.direction === "ascending" ? 1 : -1;
  const isEmpty = (socket: NetworkSocket): boolean =>
    (sort.key === "service" && !socket.service) ||
    (sort.key === "remote" && !socket.remote) ||
    (sort.key === "process" && socket.processes.length === 0);
  return sockets
    .map((socket, index) => ({ socket, index }))
    .sort((left, right) => {
      const leftEmpty = isEmpty(left.socket);
      const rightEmpty = isEmpty(right.socket);
      if (leftEmpty !== rightEmpty) {
        return leftEmpty ? 1 : -1;
      }
      return sign * compareBy(sort.key, left.socket, right.socket) ||
        compareBy("port", left.socket, right.socket) ||
        left.index - right.index;
    })
    .map(({ socket }) => socket);
}

export function nextSort(current: SocketSort, key: SortKey): SocketSort {
  return current.key === key
    ? { key, direction: current.direction === "ascending" ? "descending" : "ascending" }
    : { key, direction: "ascending" };
}

/**
 * Group sockets by owning process, sorted by name and PID. A socket shared by
 * several processes appears in each of their groups. Sockets without process
 * information form one last group.
 */
export function groupByProcess(sockets: readonly NetworkSocket[]): ProcessGroup[] {
  const groups = new Map<string, ProcessGroup>();
  const orphan: ProcessGroup = { key: "none", process: null, sockets: [], networkCount: 0 };
  const add = (group: ProcessGroup, socket: NetworkSocket): void => {
    group.sockets.push(socket);
    if (socket.reachability === "network") {
      group.networkCount += 1;
    }
  };
  for (const socket of sockets) {
    if (socket.processes.length === 0) {
      add(orphan, socket);
      continue;
    }
    for (const process of socket.processes) {
      const key = `pid:${process.pid}:${process.name}`;
      let group = groups.get(key);
      if (!group) {
        group = { key, process, sockets: [], networkCount: 0 };
        groups.set(key, group);
      }
      add(group, socket);
    }
  }
  const sorted = [...groups.values()].sort((left, right) =>
    collator.compare(left.process?.name ?? "", right.process?.name ?? "") || (left.process?.pid ?? 0) - (right.process?.pid ?? 0));
  return orphan.sockets.length > 0 ? [...sorted, orphan] : sorted;
}

export function hasSocketsWithoutProcess(snapshot: NetworkSnapshot): boolean {
  return snapshot.sockets.some((socket) => socket.processes.length === 0);
}

/** Snapshot time in the app's locale and the computer's time zone; the raw text if it cannot be read. */
export function formatCapturedAt(value: string, locale?: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  try {
    return new Intl.DateTimeFormat(locale || undefined, { dateStyle: "medium", timeStyle: "medium" }).format(date);
  } catch {
    return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" }).format(date);
  }
}

/**
 * Keeps the layout choice: the stored value applies only until the person picks one,
 * and saves run one at a time with only the newest pending value written.
 */
export function createLayoutPreference(
  save: (view: NetworkView) => Promise<unknown>,
  onChange: (view: NetworkView) => void,
  onError: (error: unknown) => void,
): { loaded: (value: unknown) => void; choose: (view: NetworkView) => Promise<void> } {
  let chosen = false;
  let pending: NetworkView | null = null;
  let running: Promise<void> | null = null;

  const drain = async (): Promise<void> => {
    while (pending !== null) {
      const next = pending;
      pending = null;
      try {
        await save(next);
      } catch (error) {
        onError(error);
      }
    }
    running = null;
  };

  return {
    loaded(value) {
      if (!chosen) {
        onChange(networkViewFrom(value));
      }
    },
    choose(view) {
      chosen = true;
      onChange(view);
      pending = view;
      running ??= drain();
      return running;
    },
  };
}
