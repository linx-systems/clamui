import { describe, expect, test } from "bun:test";

import {
  compareIp,
  copyableEndpoint,
  createLayoutPreference,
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
import type { NetworkView } from "../src/networkView";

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
      { ...socket, port: "53" },
      { ...socket, port: 70000 },
      (({ port: _port, ...rest }) => rest)(socket),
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

  test("copies the full endpoint including its interface scope", () => {
    expect(copyableEndpoint({ address: "fe80::1%eth0", port: 546 })).toBe("[fe80::1%eth0]:546");
    expect(copyableEndpoint({ address: "127.0.0.53%lo", port: 53 })).toBe("127.0.0.53%lo:53");
    expect(copyableEndpoint({ address: "2001:db8::1", port: null })).toBe("2001:db8::1");
    expect(copyableEndpoint({ address: "*", port: 5353 })).toBe("*:5353");
  });

  test("rejects endpoints whose address does not match ip and scope", () => {
    const withLocal = (local: Record<string, unknown>) => rawSnapshot({ sockets: [{ ...rawSockets[1], local: { ...rawSockets[1].local, ...local } }] });
    expect(snapshotFrom(withLocal({}))).not.toBeNull();
    for (const local of [
      { address: "127.0.0.1%lo" },
      { address: "127.0.0.53" },
      { scope: null },
      { scope: "", address: "127.0.0.53%" },
      { scope: "eth/0", address: "127.0.0.53%eth/0" },
      { scope: "a-very-long-interface", address: "127.0.0.53%a-very-long-interface" },
      { ip: "127.0.0.53%lo", address: "127.0.0.53%lo%lo" },
      { ip: "", scope: null, address: "" },
    ]) {
      expect(snapshotFrom(withLocal(local))).toBeNull();
    }
  });

  test("accepts only real IPv4 or IPv6 addresses and the wildcard as ip", () => {
    const withIp = (ip: string) => rawSnapshot({ sockets: [{ ...rawSockets[1], local: { ...rawSockets[1].local, ip, scope: null, address: ip } }] });
    for (const ip of ["127.0.0.53", "0.0.0.0", "::", "::1", "fe80::1", "2001:db8::a:b", "::ffff:192.0.2.1", "1:2:3:4:5:6:7:8", "*"]) {
      expect(snapshotFrom(withIp(ip))).not.toBeNull();
    }
    for (const ip of ["localhost", "256.0.0.1", "1.2.3", "01.2.3.4", "1.2.3.4.5", "fe80:::1", "1::2::3", "12345::1", "1:2:3:4:5:6:7:8:9", "::ffff:1.2.3", "g::1", "**", " 127.0.0.1"]) {
      expect(snapshotFrom(withIp(ip))).toBeNull();
    }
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
    expect(sortSockets(sockets, { key: "port", direction: "ascending" }).map((socket) => socket.port)).toEqual([53, 53, 67, 67, 443, 2021, 5353]);
    expect(sortSockets(sockets, { key: "port", direction: "descending" }).map((socket) => socket.port)).toEqual([5353, 2021, 443, 67, 67, 53, 53]);
  });

  test("uses the service port of a connection, not its ephemeral local port", () => {
    const firefox = parsed().sockets.find((socket) => socket.processes[0]?.name === "firefox");
    expect(firefox?.local.port).toBe(51234);
    expect(firefox?.port).toBe(443);
    expect(firefox?.service).toBe("HTTPS");
    const byPort = sortSockets(parsed().sockets, { key: "port", direction: "ascending" });
    expect(byPort[4].processes[0]?.name).toBe("firefox");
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

  test("sorts IPv6 by expanded segments and IPv4 by octets, IPv4 first", () => {
    const ips = ["2001:10::1", "*", "fe80::1", "::ffff:192.0.2.1", "10.0.0.2", "2001:2::1", "::1", "9.255.255.255", "2001:2::"];
    expect([...ips].sort(compareIp)).toEqual(["9.255.255.255", "10.0.0.2", "::1", "::ffff:192.0.2.1", "2001:2::", "2001:2::1", "2001:10::1", "fe80::1", "*"]);
    expect(compareIp("2001:db8::1", "2001:0db8:0:0:0:0:0:1")).toBe(0);
    const v6 = (ip: string) => ({ ...rawSockets[0], local: { address: ip, ip, scope: null, port: 53, virustotal_url: null } });
    const snapshot = snapshotFrom(rawSnapshot({ sockets: [v6("2001:10::1"), v6("2001:2::1")] }));
    if (!snapshot) throw new Error("did not parse");
    expect(sortSockets(snapshot.sockets, { key: "local", direction: "ascending" }).map((socket) => socket.local.ip)).toEqual(["2001:2::1", "2001:10::1"]);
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
    for (const response of [null, {}, { cancelled: "no" }, { cancelled: false }, { cancelled: false, snapshot: { status: "available" } }, { cancelled: false, snapshot: rawSnapshot({ privileged: false }) }]) {
      expect((await requestPrivilegedSnapshot(async () => response)).kind).toBe("error");
    }
  });
});

describe("network layout preference", () => {
  function setup() {
    const saves: { view: NetworkView; resolve: () => void; reject: (error: Error) => void }[] = [];
    const shown: NetworkView[] = [];
    const errors: unknown[] = [];
    const preference = createLayoutPreference(
      (view) => new Promise<void>((resolve, reject) => saves.push({ view, resolve, reject })),
      (view) => shown.push(view),
      (error) => errors.push(error),
    );
    return { preference, saves, shown, errors };
  }
  const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

  test("applies the stored layout until the person picks one", () => {
    const { preference, shown } = setup();
    preference.loaded("grouped");
    preference.loaded("nonsense");
    expect(shown).toEqual(["grouped", "table"]);
    void preference.choose("grouped");
    preference.loaded("table");
    expect(shown).toEqual(["grouped", "table", "grouped"]);
  });

  test("counts a click on the layout already shown before the stored value arrives", () => {
    const { preference, saves, shown } = setup();
    void preference.choose("table");
    preference.loaded("grouped");
    expect(shown).toEqual(["table"]);
    expect(saves.map((save) => save.view)).toEqual(["table"]);
  });

  test("saves one at a time and writes only the newest pending choice", async () => {
    const { preference, saves, shown, errors } = setup();
    const done = preference.choose("grouped");
    void preference.choose("table");
    void preference.choose("grouped");
    void preference.choose("table");
    expect(shown).toEqual(["grouped", "table", "grouped", "table"]);
    expect(saves.map((save) => save.view)).toEqual(["grouped"]);
    saves[0].reject(new Error("disk full"));
    await tick();
    expect(saves.map((save) => save.view)).toEqual(["grouped", "table"]);
    saves[1].resolve();
    await done;
    expect(saves).toHaveLength(2);
    expect(errors.map(String)).toEqual(["Error: disk full"]);
    void preference.choose("grouped");
    expect(saves.map((save) => save.view)).toEqual(["grouped", "table", "grouped"]);
  });
});
