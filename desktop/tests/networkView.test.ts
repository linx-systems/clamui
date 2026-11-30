import { describe, expect, test } from "bun:test";

import {
  formatCapturedAt,
  formatEndpoint,
  groupByProcess,
  hasSocketsWithoutProcess,
  networkViewFrom,
  nextSort,
  requestPrivilegedSnapshot,
  snapshotFrom,
  sortSockets,
  virusTotalEndpoint,
  virustotalUrl,
} from "../src/networkView";
import { rawSnapshot, rawSockets } from "./fixtures/networkSnapshot";

function parsed() {
  const snapshot = snapshotFrom(rawSnapshot());
  if (!snapshot) throw new Error("fixture did not parse");
  return snapshot;
}

describe("network snapshot parser", () => {
  test("reads the new endpoint, socket and snapshot fields", () => {
    const snapshot = parsed();
    expect(snapshot.privileged).toBe(false);
    expect(snapshot.privileged_available).toBe(true);
    expect(snapshot.privileged_unavailable_reason).toBeNull();
    const resolver = snapshot.sockets[1];
    expect(resolver.local).toEqual({ address: "127.0.0.53%lo", ip: "127.0.0.53", scope: "lo", port: 53, virustotal_url: null });
    expect(resolver.reachability).toBe("local");
    expect(resolver.service).toBe("DNS");
    expect(snapshot.sockets[4].service).toBeNull();
  });

  test("rejects a snapshot when a new field is missing or has the wrong type", () => {
    const socket = rawSockets[0];
    const badSockets = [
      { ...socket, reachability: "LISTEN" },
      { ...socket, reachability: undefined },
      { ...socket, service: 53 },
      (({ service: _service, ...rest }) => rest)(socket),
      { ...socket, local: { ...socket.local, ip: null } },
      { ...socket, local: { ...socket.local, scope: 1 } },
      (({ scope: _scope, ...rest }) => ({ ...socket, local: rest }))(socket.local),
    ];
    for (const bad of badSockets) {
      expect(snapshotFrom(rawSnapshot({ sockets: [bad] }))).toBeNull();
    }
    for (const overrides of [
      { privileged: "no" },
      { privileged_available: null },
      { privileged_unavailable_reason: 0 },
    ]) {
      expect(snapshotFrom(rawSnapshot(overrides))).toBeNull();
    }
    const { privileged: _privileged, ...withoutPrivileged } = rawSnapshot();
    expect(snapshotFrom(withoutPrivileged)).toBeNull();
  });

  test("keeps the scope out of the formatted address", () => {
    const snapshot = parsed();
    expect(formatEndpoint(snapshot.sockets[1].local)).toBe("127.0.0.53:53");
    expect(formatEndpoint(snapshot.sockets[2].local)).toBe("0.0.0.0:67");
    expect(formatEndpoint({ ip: "fe80::1", port: 546 })).toBe("[fe80::1]:546");
  });

  test("falls back to the table view for unknown settings", () => {
    expect(networkViewFrom("grouped")).toBe("grouped");
    expect(networkViewFrom("table")).toBe("table");
    for (const value of [undefined, null, "cards", 1]) {
      expect(networkViewFrom(value)).toBe("table");
    }
  });

  test("shows the capture time in local time, or the raw text when unreadable", () => {
    const formatted = formatCapturedAt("2026-11-30T17:12:05Z", "en-US");
    expect(formatted).not.toContain("T17:12:05Z");
    expect(formatted).toContain("2026");
    expect(formatCapturedAt("not a date", "de")).toBe("not a date");
  });
});

describe("network sorting", () => {
  test("sorts by port ascending and descending", () => {
    const sockets = parsed().sockets;
    expect(sortSockets(sockets, { key: "port", direction: "ascending" }).map((socket) => socket.local.port)).toEqual([53, 53, 67, 68, 2021, 5353, 51234]);
    expect(sortSockets(sockets, { key: "port", direction: "descending" }).map((socket) => socket.local.port)).toEqual([51234, 5353, 2021, 68, 67, 53, 53]);
  });

  test("keeps empty values last in both directions", () => {
    const sockets = parsed().sockets;
    for (const direction of ["ascending", "descending"] as const) {
      const byProcess = sortSockets(sockets, { key: "process", direction });
      expect(byProcess.slice(3).every((socket) => socket.processes.length === 0)).toBe(true);
      const byService = sortSockets(sockets, { key: "service", direction });
      expect(byService.at(-1)?.service).toBeNull();
      const byRemote = sortSockets(sockets, { key: "remote", direction });
      expect(byRemote.slice(2).every((socket) => socket.remote === null)).toBe(true);
    }
    expect(sortSockets(sockets, { key: "process", direction: "ascending" }).slice(0, 3).map((socket) => socket.processes[0].name)).toEqual(["bambustu_main", "firefox", "openmausbot"]);
  });

  test("sorts addresses numerically, not as text", () => {
    const sockets = parsed().sockets;
    const ips = sortSockets(sockets, { key: "local", direction: "ascending" }).map((socket) => socket.local.ip);
    expect(ips.indexOf("127.0.0.53")).toBeLessThan(ips.indexOf("192.168.1.35"));
    expect(ips.indexOf("192.168.1.35")).toBeLessThan(ips.indexOf("192.168.122.1"));
  });

  test("toggles direction on the same column and resets on a new one", () => {
    expect(nextSort({ key: "port", direction: "ascending" }, "port")).toEqual({ key: "port", direction: "descending" });
    expect(nextSort({ key: "port", direction: "descending" }, "port")).toEqual({ key: "port", direction: "ascending" });
    expect(nextSort({ key: "port", direction: "descending" }, "service")).toEqual({ key: "service", direction: "ascending" });
  });
});

describe("network grouping", () => {
  test("groups by program and puts sockets without a program last", () => {
    const groups = groupByProcess(parsed().sockets);
    expect(groups.map((group) => group.process?.name ?? null)).toEqual(["bambustu_main", "firefox", "openmausbot", null]);
    const orphans = groups.at(-1);
    expect(orphans?.key).toBe("none");
    expect(orphans?.sockets).toHaveLength(4);
    expect(orphans?.networkCount).toBe(2);
    expect(groups[0].networkCount).toBe(1);
    expect(groups[1].networkCount).toBe(0);
  });

  test("lists a shared socket under each owning program and omits an empty orphan group", () => {
    const shared = { ...rawSockets[4], processes: [{ name: "sshd", pid: 900 }, { name: "sshd", pid: 901 }] };
    const snapshot = snapshotFrom(rawSnapshot({ sockets: [shared] }));
    const groups = groupByProcess(snapshot?.sockets ?? []);
    expect(groups.map((group) => group.process?.pid)).toEqual([900, 901]);
    expect(groups.every((group) => group.sockets.length === 1)).toBe(true);
    expect(snapshot && hasSocketsWithoutProcess(snapshot)).toBe(false);
    expect(hasSocketsWithoutProcess(parsed())).toBe(true);
  });
});

describe("VirusTotal button", () => {
  test("offers a report only for public addresses", () => {
    const sockets = parsed().sockets;
    const offered = sockets.filter((socket) => virusTotalEndpoint(socket) !== null);
    expect(offered).toHaveLength(1);
    expect(virusTotalEndpoint(offered[0])?.ip).toBe("140.82.121.4");
    expect(virustotalUrl(offered[0].remote!)).toBe("https://www.virustotal.com/gui/ip-address/140.82.121.4/detection");
  });

  test("refuses private, loopback, scoped or mismatched URLs even when the backend sent one", () => {
    for (const address of ["192.168.1.1", "127.0.0.53", "10.0.0.1", "0.0.0.0", "fe80::1", "140.82.121.4%eth0"]) {
      expect(virustotalUrl({ address, virustotal_url: `https://www.virustotal.com/gui/ip-address/${address}/detection` })).toBeNull();
    }
    expect(virustotalUrl({ address: "140.82.121.4", virustotal_url: "https://evil.example/gui/ip-address/140.82.121.4/detection" })).toBeNull();
    expect(virustotalUrl({ address: "140.82.121.4", virustotal_url: null })).toBeNull();
  });
});

describe("administrator snapshot", () => {
  test("returns the privileged snapshot when authorized", async () => {
    const outcome = await requestPrivilegedSnapshot(async () => ({ cancelled: false, snapshot: rawSnapshot({ privileged: true }) }));
    expect(outcome.kind).toBe("snapshot");
    if (outcome.kind === "snapshot") expect(outcome.snapshot.privileged).toBe(true);
  });

  test("falls back to the current view after cancelling", async () => {
    expect(await requestPrivilegedSnapshot(async () => ({ cancelled: true }))).toEqual({ kind: "cancelled" });
  });

  test("reports request errors and malformed responses as errors", async () => {
    expect(await requestPrivilegedSnapshot(async () => { throw new Error("pkexec failed"); })).toEqual({ kind: "error", message: "pkexec failed" });
    for (const response of [null, {}, { cancelled: "no" }, { cancelled: false }, { cancelled: false, snapshot: { status: "available" } }]) {
      expect((await requestPrivilegedSnapshot(async () => response)).kind).toBe("error");
    }
  });
});
