// Raw `network.snapshot` response modelled on a real desktop with libvirt,
// systemd-resolved and a few user programs. Used by tests and screenshots.

type Endpoint = { address: string; ip: string; scope: string | null; port: number | null; virustotal_url: string | null };

function endpoint(ip: string, port: number | null, scope: string | null = null, virustotal = false): Endpoint {
  return {
    address: scope ? `${ip}%${scope}` : ip,
    ip,
    scope,
    port,
    virustotal_url: virustotal ? `https://www.virustotal.com/gui/ip-address/${ip}/detection` : null,
  };
}

export const rawSockets = [
  { protocol: "udp", kind: "listener", state: "UNCONN", local: endpoint("192.168.122.1", 53), remote: null, processes: [], reachability: "network", service: "DNS", port: 53 },
  { protocol: "udp", kind: "listener", state: "UNCONN", local: endpoint("127.0.0.53", 53, "lo"), remote: null, processes: [], reachability: "local", service: "DNS", port: 53 },
  { protocol: "udp", kind: "listener", state: "UNCONN", local: endpoint("0.0.0.0", 67, "virbr0"), remote: null, processes: [], reachability: "network", service: "DHCP", port: 67 },
  { protocol: "udp", kind: "connection", state: "ESTAB", local: endpoint("192.168.1.35", 68, "enp191s0"), remote: endpoint("192.168.1.1", 67), processes: [], reachability: "connection", service: "DHCP", port: 67 },
  { protocol: "tcp", kind: "listener", state: "LISTEN", local: endpoint("0.0.0.0", 2021), remote: null, processes: [{ name: "bambustu_main", pid: 48211 }], reachability: "network", service: null, port: 2021 },
  { protocol: "udp", kind: "listener", state: "UNCONN", local: endpoint("0.0.0.0", 5353), remote: null, processes: [{ name: "openmausbot", pid: 3170 }], reachability: "network", service: "mDNS", port: 5353 },
  { protocol: "tcp", kind: "connection", state: "ESTAB", local: endpoint("192.168.1.35", 51234), remote: endpoint("140.82.121.4", 443, null, true), processes: [{ name: "firefox", pid: 2954 }], reachability: "connection", service: "HTTPS", port: 443 },
];

export function rawSnapshot(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    status: "available",
    captured_at: "2026-11-30T17:12:05Z",
    sockets: rawSockets,
    unparsed_lines: 0,
    limited: false,
    message: null,
    privileged: false,
    privileged_available: true,
    privileged_unavailable_reason: null,
    ...overrides,
  };
}
