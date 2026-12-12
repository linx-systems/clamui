use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::common::{new_operation_id, now_iso, sanitize_line, Context};
use crate::host_probe::{
    nixos_tool, privileged_probe_error, run_limited_command, run_privileged_probe,
    timeout_unavailable, trusted_host_executable, trusted_system_tool, trusted_timeout_path,
    LimitedCommandOutput, PKEXEC_PATH,
};
use crate::AppResult;

mod public_ip;

const SOCKET_TIMEOUT: Duration = Duration::from_secs(3);
const TRUSTED_SS_PATHS: [&str; 4] = ["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"];
const SOCKET_OUTPUT_LIMIT: usize = 2 * 1024 * 1024;
const MAX_SOCKETS: usize = 4096;
const SS_ARGUMENTS: [&str; 7] = [
    "--no-header",
    "--numeric",
    "--all",
    "--tcp",
    "--udp",
    "--processes",
    "--oneline",
];

const SS_LISTENER_ARGUMENTS: [&str; 7] = [
    "--no-header",
    "--numeric",
    "--listening",
    "--tcp",
    "--udp",
    "--processes",
    "--oneline",
];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSnapshotStatus {
    Available,
    Partial,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkEndpoint {
    pub address: String,
    pub ip: String,
    pub scope: Option<String>,
    pub port: Option<u16>,
    pub virustotal_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkProcess {
    pub name: String,
    pub pid: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSocketKind {
    Listener,
    Connection,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkReachability {
    Network,
    Local,
    Connection,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkSocket {
    pub protocol: NetworkProtocol,
    pub state: String,
    pub kind: NetworkSocketKind,
    pub reachability: NetworkReachability,
    pub service: Option<String>,
    /// Port that identifies the socket: the local port of a listener, and for
    /// a connection the port that `service` names, otherwise the peer's port.
    pub port: Option<u16>,
    pub local: NetworkEndpoint,
    pub remote: Option<NetworkEndpoint>,
    pub processes: Vec<NetworkProcess>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NetworkSnapshot {
    pub status: NetworkSnapshotStatus,
    pub captured_at: String,
    pub sockets: Vec<NetworkSocket>,
    pub unparsed_lines: usize,
    pub limited: bool,
    pub message: Option<String>,
    pub privileged: bool,
    pub privileged_available: bool,
    pub privileged_unavailable_reason: Option<String>,
}

fn tr(ctx: &Context, message: &str) -> String {
    crate::i18n::translate(ctx, message)
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    if !matches!(action, "snapshot" | "snapshot_privileged") {
        let message = tr(ctx, "Network action is not supported.");
        return Err(message);
    }
    if !args.as_object().is_some_and(|object| object.is_empty()) {
        let message = tr(ctx, "Network snapshot accepts no arguments.");
        return Err(message);
    }

    if action == "snapshot_privileged" {
        return snapshot_privileged(ctx);
    }
    serde_json::to_value(snapshot(ctx)).map_err(|error| error.to_string())
}

#[derive(Clone, Copy, Debug)]
enum PrivilegeUnavailable {
    Pkexec,
    SocketTool,
    Timeout,
}

impl PrivilegeUnavailable {
    fn message(self, ctx: &Context) -> String {
        match self {
            Self::Pkexec => tr(
                ctx,
                // Translators: Keep the executable name pkexec unchanged.
                "Administrator access requires pkexec at a trusted system path.",
            ),
            Self::SocketTool => tr(
                ctx,
                // Translators: Keep the executable name ss unchanged.
                "Administrator access requires ss at a trusted system path.",
            ),
            Self::Timeout => timeout_unavailable(ctx),
        }
    }
}

static PRIVILEGE_AVAILABLE: AtomicBool = AtomicBool::new(false);

fn snapshot(ctx: &Context) -> NetworkSnapshot {
    let output = run_limited_command("ss", &SS_ARGUMENTS, SOCKET_TIMEOUT, SOCKET_OUTPUT_LIMIT);
    let mut snapshot = snapshot_from_output(ctx, &output);
    set_privileged_availability(ctx, &mut snapshot, &PRIVILEGE_AVAILABLE, || {
        privileged_tools(None).map(|_| ())
    });
    snapshot
}

fn set_privileged_availability(
    ctx: &Context,
    snapshot: &mut NetworkSnapshot,
    available: &AtomicBool,
    probe: impl FnOnce() -> Result<(), PrivilegeUnavailable>,
) {
    if !available.load(Ordering::Acquire) {
        // Failures can be temporary, so try again on the next refresh.
        if let Err(reason) = probe() {
            snapshot.privileged_unavailable_reason = Some(reason.message(ctx));
            return;
        }
        available.store(true, Ordering::Release);
    }
    snapshot.privileged_available = true;
}

fn privileged_tools(
    cancelled: Option<&AtomicBool>,
) -> Result<(&'static str, &'static str), PrivilegeUnavailable> {
    if !trusted_host_executable(PKEXEC_PATH, cancelled) {
        return Err(PrivilegeUnavailable::Pkexec);
    }
    let socket_tool = trusted_system_tool(&TRUSTED_SS_PATHS, nixos_tool!("ss"), cancelled)
        .ok_or(PrivilegeUnavailable::SocketTool)?;
    let timeout = trusted_timeout_path(cancelled).ok_or(PrivilegeUnavailable::Timeout)?;
    Ok((socket_tool, timeout))
}

fn snapshot_privileged(ctx: &Context) -> AppResult<Value> {
    let job = ctx.job(&new_operation_id(None))?;
    let tools = privileged_tools(Some(&job.cancelled));
    if job.cancelled.load(Ordering::Acquire) {
        return Ok(serde_json::json!({"cancelled": true}));
    }
    let (socket_tool, timeout) = tools.map_err(|reason| reason.message(ctx))?;
    let output = run_privileged_probe(
        timeout,
        socket_tool,
        &SS_ARGUMENTS,
        SOCKET_OUTPUT_LIMIT,
        &job.cancelled,
    );
    finish_privileged_snapshot(ctx, &output)
}

fn finish_privileged_snapshot(ctx: &Context, output: &LimitedCommandOutput) -> AppResult<Value> {
    if output.cancelled {
        return Ok(serde_json::json!({"cancelled": true}));
    }
    if let Some(message) = privileged_probe_error(ctx, output) {
        return Err(message);
    }
    if !output.timed_out && !output.truncated && !output.invalid_utf8 && output.code == Some(127) {
        return Err(tr(
            ctx,
            "Administrator authorization for the network socket listing was denied or unavailable.",
        ));
    }

    if let Some(message) = unavailable_message(ctx, output) {
        return Err(message);
    }
    let mut snapshot = snapshot_from_output(ctx, output);
    snapshot.privileged = true;
    snapshot.privileged_available = true;
    Ok(serde_json::json!({"cancelled": false, "snapshot": snapshot}))
}

pub(crate) fn listener_snapshot(ctx: &Context) -> NetworkSnapshot {
    let output = run_limited_command(
        "ss",
        &SS_LISTENER_ARGUMENTS,
        SOCKET_TIMEOUT,
        SOCKET_OUTPUT_LIMIT,
    );
    listener_snapshot_from_output(ctx, &output)
}

pub(crate) fn listener_snapshot_from_output(
    ctx: &Context,
    output: &LimitedCommandOutput,
) -> NetworkSnapshot {
    let mut snapshot = snapshot_from_output(ctx, output);
    if snapshot.status == NetworkSnapshotStatus::Unavailable && !output.invalid_utf8 {
        if let Some(end) = output.stdout.rfind('\n') {
            let parsed = parse_sockets(&output.stdout[..end]);
            if !parsed.sockets.is_empty() {
                snapshot.status = NetworkSnapshotStatus::Partial;
                snapshot.sockets = parsed.sockets;
                snapshot.unparsed_lines = parsed.unparsed_lines
                    + usize::from(!output.stdout[end + 1..].trim().is_empty());
                snapshot.limited = parsed.limited;
            }
        }
    }
    let mut unexpected = 0;
    snapshot.sockets.retain(|socket| {
        if socket.kind != NetworkSocketKind::Listener {
            unexpected += 1;
            return false;
        }
        if socket.local.port.is_none() {
            unexpected += 1;
        }
        true
    });
    if unexpected > 0 {
        snapshot.unparsed_lines += unexpected;
        snapshot.status = NetworkSnapshotStatus::Partial;
        if snapshot.message.is_none()
            || !output.timed_out
                && !output.truncated
                && !output.invalid_utf8
                && output.code == Some(0)
        {
            snapshot.message = partial_message(ctx, snapshot.unparsed_lines, snapshot.limited);
        }
    }
    snapshot.sockets.sort_by(|a, b| {
        let protocol_order = |protocol| match protocol {
            NetworkProtocol::Tcp => 0,
            NetworkProtocol::Udp => 1,
        };
        (
            a.local.port.is_none(),
            a.local.port,
            protocol_order(a.protocol),
            &a.local.address,
        )
            .cmp(&(
                b.local.port.is_none(),
                b.local.port,
                protocol_order(b.protocol),
                &b.local.address,
            ))
    });
    snapshot
}

fn snapshot_from_output(ctx: &Context, output: &LimitedCommandOutput) -> NetworkSnapshot {
    let captured_at = now_iso();
    if let Some(message) = unavailable_message(ctx, output) {
        return NetworkSnapshot {
            status: NetworkSnapshotStatus::Unavailable,
            captured_at,
            sockets: Vec::new(),
            unparsed_lines: 0,
            limited: false,
            message: Some(message),
            privileged: false,
            privileged_available: false,
            privileged_unavailable_reason: None,
        };
    }

    let parsed = parse_sockets(&output.stdout);
    let message = partial_message(ctx, parsed.unparsed_lines, parsed.limited);
    let status = if message.is_some() {
        NetworkSnapshotStatus::Partial
    } else {
        NetworkSnapshotStatus::Available
    };

    NetworkSnapshot {
        status,
        captured_at,
        sockets: parsed.sockets,
        unparsed_lines: parsed.unparsed_lines,
        limited: parsed.limited,
        message,
        privileged: false,
        privileged_available: false,
        privileged_unavailable_reason: None,
    }
}

fn partial_message(ctx: &Context, unparsed_lines: usize, limited: bool) -> Option<String> {
    match (unparsed_lines > 0, limited) {
        (true, true) => Some(tr(
            ctx,
            "Some network socket rows could not be read, and the list was limited to 4096 rows.",
        )),
        (true, false) => Some(tr(ctx, "Some network socket rows could not be read.")),
        (false, true) => Some(tr(ctx, "Network socket list was limited to 4096 rows.")),
        (false, false) => None,
    }
}

fn unavailable_message(ctx: &Context, output: &LimitedCommandOutput) -> Option<String> {
    if output.timed_out {
        let message = tr(ctx, "Network socket listing timed out. Try again.");
        return Some(message);
    }
    if output.truncated {
        let message = tr(
            ctx,
            "Network socket listing could not be completed safely. Try again.",
        );
        return Some(message);
    }
    if output.invalid_utf8 {
        let message = tr(
            ctx,
            "Network socket listing returned invalid text and could not be read safely.",
        );
        return Some(message);
    }
    if output.code != Some(0) {
        let message = tr(
            ctx,
            "Network socket listing is unavailable. Check that the system socket tool is installed and try again.",
        );
        return Some(message);
    }
    None
}

#[derive(Debug)]
struct ParsedSockets {
    sockets: Vec<NetworkSocket>,
    unparsed_lines: usize,
    limited: bool,
}

fn parse_sockets(output: &str) -> ParsedSockets {
    let mut sockets = Vec::new();
    let mut unparsed_lines = 0;
    let mut limited = false;

    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let Some(socket) = parse_socket_line(line) else {
            unparsed_lines += 1;
            continue;
        };
        if sockets.len() == MAX_SOCKETS {
            limited = true;
            continue;
        }
        sockets.push(socket);
    }

    ParsedSockets {
        sockets,
        unparsed_lines,
        limited,
    }
}

fn parse_socket_line(line: &str) -> Option<NetworkSocket> {
    let mut remainder = line;
    let netid = next_column(&mut remainder)?;
    let state = next_column(&mut remainder)?;
    next_column(&mut remainder)?;
    next_column(&mut remainder)?;
    let local = parse_endpoint(next_column(&mut remainder)?)?;
    let peer = parse_endpoint(next_column(&mut remainder)?)?;

    let protocol = match netid {
        "tcp" | "tcp6" => NetworkProtocol::Tcp,
        "udp" | "udp6" => NetworkProtocol::Udp,
        _ => return None,
    };
    if !supported_state(protocol, state) {
        return None;
    }

    let remote = (!peer.is_wildcard).then_some(peer.endpoint);
    let kind = match (protocol, state, remote.is_some()) {
        (NetworkProtocol::Tcp, "LISTEN", false) => NetworkSocketKind::Listener,
        (NetworkProtocol::Udp, "UNCONN", false) => NetworkSocketKind::Listener,
        (NetworkProtocol::Tcp, _, true) if state != "LISTEN" => NetworkSocketKind::Connection,
        (NetworkProtocol::Udp, _, true) if state != "UNCONN" => NetworkSocketKind::Connection,
        _ => return None,
    };

    let reachability = match kind {
        NetworkSocketKind::Connection => NetworkReachability::Connection,
        NetworkSocketKind::Listener if local.is_loopback => NetworkReachability::Local,
        NetworkSocketKind::Listener => NetworkReachability::Network,
    };
    let local_port = local.endpoint.port;
    let remote_port = remote.as_ref().and_then(|endpoint| endpoint.port);
    let named =
        |port: Option<u16>| port.and_then(|port| Some((port, service_name(protocol, port)?)));
    // A connection's ephemeral port says nothing about the service, so show
    // the side whose port is well known, preferring the peer.
    let (port, service) = match kind {
        NetworkSocketKind::Listener => (local_port, named(local_port).map(|(_, name)| name)),
        NetworkSocketKind::Connection => match named(remote_port).or_else(|| named(local_port)) {
            Some((port, name)) => (Some(port), Some(name)),
            None => (remote_port.or(local_port), None),
        },
    };
    let service = service.map(str::to_owned);

    Some(NetworkSocket {
        protocol,
        state: state.to_owned(),
        kind,
        reachability,
        service,
        port,
        local: local.endpoint,
        remote,
        processes: parse_processes(remainder),
    })
}

fn service_name(protocol: NetworkProtocol, port: u16) -> Option<&'static str> {
    use NetworkProtocol::{Tcp, Udp};

    Some(match (protocol, port) {
        (Tcp, 21) => "FTP",
        (Tcp, 22) => "SSH",
        (Tcp, 23) => "Telnet",
        (Tcp, 25 | 465 | 587) => "SMTP",
        (_, 53) => "DNS",
        (Udp, 67 | 68) => "DHCP",
        (Tcp, 80) => "HTTP",
        (Tcp, 110) => "POP3",
        (Udp, 123) => "NTP",
        (Udp, 137 | 138) | (Tcp, 139) => "NetBIOS",
        (Tcp, 143) => "IMAP",
        (Udp, 161 | 162) => "SNMP",
        (_, 389) => "LDAP",
        (_, 443) => "HTTPS",
        (Tcp, 445) => "SMB",
        (Udp, 546 | 547) => "DHCPv6",
        (Tcp, 631) => "IPP",
        (Tcp, 636) => "LDAPS",
        (Tcp, 993) => "IMAPS",
        (Tcp, 995) => "POP3S",
        (_, 1194) => "OpenVPN",
        (Udp, 1900) => "SSDP",
        (_, 3389) => "RDP",
        (Udp, 5353) => "mDNS",
        (_, 5355) => "LLMNR",
        (Tcp, 5900) => "VNC",
        (Tcp, 8080) => "HTTP-Alt",
        (Udp, 51820) => "WireGuard",
        _ => return None,
    })
}

fn next_column<'a>(remainder: &mut &'a str) -> Option<&'a str> {
    *remainder = remainder.trim_start_matches(char::is_whitespace);
    let end = remainder
        .find(char::is_whitespace)
        .unwrap_or(remainder.len());
    if end == 0 {
        return None;
    }
    let (column, tail) = remainder.split_at(end);
    *remainder = tail;
    Some(column)
}

fn supported_state(protocol: NetworkProtocol, state: &str) -> bool {
    match protocol {
        NetworkProtocol::Tcp => matches!(
            state,
            "ESTAB"
                | "SYN-SENT"
                | "SYN-RECV"
                | "FIN-WAIT-1"
                | "FIN-WAIT-2"
                | "TIME-WAIT"
                | "CLOSE"
                | "CLOSE-WAIT"
                | "LAST-ACK"
                | "LISTEN"
                | "CLOSING"
                | "NEW-SYN-RECV"
        ),
        NetworkProtocol::Udp => matches!(state, "UNCONN" | "ESTAB" | "CLOSE"),
    }
}

struct EndpointParts<'a> {
    address: &'a str,
    scope: Option<&'a str>,
    port: &'a str,
}

#[derive(Debug)]
struct ParsedEndpoint {
    endpoint: NetworkEndpoint,
    is_wildcard: bool,
    is_loopback: bool,
}

fn parse_endpoint(value: &str) -> Option<ParsedEndpoint> {
    let parts = split_endpoint(value)?;
    let port = parse_port(parts.port)?;
    let (raw_ip, legacy_scope) = match parts.address.split_once('%') {
        Some((ip, scope)) if !scope.is_empty() && !scope.contains('%') => (ip, Some(scope)),
        Some(_) => return None,
        None => (parts.address, None),
    };
    if legacy_scope.is_some() && parts.scope.is_some() {
        return None;
    }
    let scope = parts.scope.or(legacy_scope);
    if !scope.is_none_or(valid_scope) {
        return None;
    }

    let ip = if raw_ip == "*" {
        None
    } else {
        Some(raw_ip.parse::<IpAddr>().ok()?)
    };
    let numeric_ip = ip.map_or_else(|| "*".to_owned(), |ip| ip.to_string());
    let address = match scope {
        Some(scope) => format!("{numeric_ip}%{scope}"),
        None => numeric_ip.clone(),
    };
    let is_wildcard = ip.is_none_or(|ip| ip.is_unspecified());
    let virustotal_url = ip
        .filter(|_| !is_wildcard && scope.is_none())
        .and_then(public_ip::virustotal_url);
    Some(ParsedEndpoint {
        endpoint: NetworkEndpoint {
            address,
            ip: numeric_ip,
            scope: scope.map(str::to_owned),
            port,
            virustotal_url,
        },
        is_wildcard,
        is_loopback: scope == Some("lo") || ip.is_some_and(|ip| ip.to_canonical().is_loopback()),
    })
}

fn split_endpoint(value: &str) -> Option<EndpointParts<'_>> {
    if let Some(value) = value.strip_prefix('[') {
        let (address, suffix) = value.split_once(']')?;
        if address.is_empty() {
            return None;
        }
        if let Some(port) = suffix.strip_prefix(':') {
            return Some(EndpointParts {
                address,
                scope: None,
                port,
            });
        }
        let suffix = suffix.strip_prefix('%')?;
        let (scope, port) = suffix.split_once(':')?;
        return Some(EndpointParts {
            address,
            scope: Some(scope),
            port,
        });
    }
    let (address, port) = value.rsplit_once(':')?;
    Some(EndpointParts {
        address,
        scope: None,
        port,
    })
}

fn parse_port(value: &str) -> Option<Option<u16>> {
    if value == "*" {
        return Some(None);
    }
    value.parse::<u16>().ok().map(Some)
}

fn valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 15
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn parse_processes(suffix: &str) -> Vec<NetworkProcess> {
    let suffix = suffix.trim();
    let Some(rest) = suffix.strip_prefix("users:(") else {
        return Vec::new();
    };
    let bytes = rest.as_bytes();
    let mut position = 0;
    let mut processes = Vec::new();
    let mut seen_pids = HashSet::new();

    loop {
        if bytes.get(position) != Some(&b'(') || bytes.get(position + 1) != Some(&b'\"') {
            return Vec::new();
        }
        position += 2;
        let name_start = position;
        let name_end = loop {
            match bytes.get(position) {
                Some(b'\\') => {
                    position += 2;
                    if position > bytes.len() {
                        return Vec::new();
                    }
                }
                Some(b'\"') => break position,
                Some(_) => position += 1,
                None => return Vec::new(),
            }
        };
        let raw_name = &rest[name_start..name_end];
        position += 1;
        if !rest[position..].starts_with(",pid=") {
            return Vec::new();
        }
        position += ",pid=".len();
        let pid_start = position;
        while bytes.get(position).is_some_and(u8::is_ascii_digit) {
            position += 1;
        }
        if pid_start == position {
            return Vec::new();
        }
        let Ok(pid) = rest[pid_start..position].parse::<u32>() else {
            return Vec::new();
        };
        if pid == 0 || pid > i32::MAX as u32 {
            return Vec::new();
        }
        while bytes.get(position) == Some(&b',') {
            position += 1;
            let field_start = position;
            while bytes.get(position).is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'=' | b'.' | b'-')
            }) {
                position += 1;
            }
            if field_start == position {
                return Vec::new();
            }
        }
        if bytes.get(position) != Some(&b')') {
            return Vec::new();
        }
        position += 1;

        let name = sanitize_line(raw_name).trim().to_owned();
        if name.is_empty() {
            return Vec::new();
        }
        if seen_pids.insert(pid) {
            processes.push(NetworkProcess { name, pid });
        }

        match bytes.get(position) {
            Some(b',') => position += 1,
            Some(b')') if position + 1 == bytes.len() => return processes,
            _ => return Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> NetworkSocket {
        parse_socket_line(line).expect("valid socket row")
    }

    #[test]
    fn parses_numeric_ipv4_ipv6_scopes_wildcards_and_port_boundaries() {
        let ipv4 = parse("tcp LISTEN 0 128 0.0.0.0:0 0.0.0.0:*");
        assert_eq!(ipv4.local.address, "0.0.0.0");
        assert_eq!(ipv4.local.port, Some(0));
        assert!(ipv4.remote.is_none());

        let ipv6 = parse("tcp ESTAB 0 0 [2001:4860::1]:65535 [2606:4700::1]:443");
        assert_eq!(ipv6.local.address, "2001:4860::1");
        assert_eq!(ipv6.local.port, Some(65535));
        assert_eq!(ipv6.remote.as_ref().unwrap().address, "2606:4700::1");

        let scoped = parse("udp UNCONN 0 0 [2001:4860::1%eth0]:53 [::]:*");
        assert_eq!(scoped.local.address, "2001:4860::1%eth0");
        assert!(scoped.local.virustotal_url.is_none());
        assert!(scoped.remote.is_none());

        let device_bound = parse(
            "udp ESTAB 0 0 192.0.2.35%enp191s0:68 198.51.100.1%wan0:67 users:((\"dhcp\",pid=42,fd=3))",
        );
        assert_eq!(device_bound.state, "ESTAB");
        assert_eq!(device_bound.local.address, "192.0.2.35%enp191s0");
        assert_eq!(device_bound.local.port, Some(68));
        assert!(device_bound.local.virustotal_url.is_none());
        let peer = device_bound.remote.as_ref().expect("peer endpoint");
        assert_eq!(peer.address, "198.51.100.1%wan0");
        assert_eq!(peer.port, Some(67));
        assert!(peer.virustotal_url.is_none());
        assert_eq!(
            device_bound.processes,
            vec![NetworkProcess {
                name: "dhcp".to_owned(),
                pid: 42
            }]
        );

        let native_listener = parse("udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:*");
        assert_eq!(native_listener.state, "UNCONN");
        assert_eq!(native_listener.local.address, "fe80::1%eth0");
        assert_eq!(native_listener.local.port, Some(546));
        assert!(native_listener.local.virustotal_url.is_none());
        assert!(native_listener.remote.is_none());

        let scoped_peer = parse("tcp ESTAB 0 0 [fe80::1]%eth0:80 [fe80::2]%eth1:443");
        assert_eq!(scoped_peer.state, "ESTAB");
        assert_eq!(scoped_peer.local.address, "fe80::1%eth0");
        assert_eq!(scoped_peer.local.port, Some(80));
        assert!(scoped_peer.local.virustotal_url.is_none());
        let peer = scoped_peer.remote.as_ref().expect("peer endpoint");
        assert_eq!(peer.address, "fe80::2%eth1");
        assert_eq!(peer.port, Some(443));
        assert!(peer.virustotal_url.is_none());

        let wildcard = parse("udp UNCONN 0 0 *:* *:*");
        assert_eq!(wildcard.local.address, "*");
        assert_eq!(wildcard.local.port, None);
        assert!(wildcard.remote.is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 [::1%bad/scope]:80 [::]:*").is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 [::1]%bad/scope:80 [::]:*").is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 [::1]%eth0%extra:80 [::]:*").is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 [::1%eth0]%wan0:80 [::]:*").is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 [::1]eth0:80 [::]:*").is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 192.0.2.35%:80 0.0.0.0:*").is_none());
        assert!(parse_socket_line("tcp LISTEN 0 0 192.0.2.35%bad%scope:80 0.0.0.0:*").is_none());
        assert!(
            parse_socket_line("tcp LISTEN 0 0 192.0.2.35%scope-name-too-long:80 0.0.0.0:*")
                .is_none()
        );
        assert!(parse_socket_line("tcp LISTEN 0 0 127.0.0.1:65536 0.0.0.0:*").is_none());
    }

    #[test]
    fn distinguishes_tcp_udp_bound_sockets_from_connections_without_direction_claims() {
        let tcp_listener = parse("tcp LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:*");
        assert_eq!(tcp_listener.kind, NetworkSocketKind::Listener);
        assert!(tcp_listener.remote.is_none());

        let tcp_connection = parse("tcp ESTAB 0 0 127.0.0.1:8080 192.0.2.1:55432");
        assert_eq!(tcp_connection.kind, NetworkSocketKind::Connection);
        assert_eq!(tcp_connection.remote.as_ref().unwrap().port, Some(55432));

        let udp_bound = parse("udp UNCONN 0 0 127.0.0.1:5353 0.0.0.0:*");
        assert_eq!(udp_bound.kind, NetworkSocketKind::Listener);
        let udp_connection = parse("udp ESTAB 0 0 192.0.2.2:5353 192.0.2.3:5354");
        assert_eq!(udp_connection.kind, NetworkSocketKind::Connection);
        assert!(parse_socket_line("tcp ESTAB 0 0 127.0.0.1:1 0.0.0.0:*").is_none());
    }

    #[test]
    fn reports_reachability_and_services_for_scoped_and_unscoped_sockets() {
        use NetworkReachability::{Connection, Local, Network};

        let cases = [
            (
                "udp UNCONN 0 0 192.168.122.1:53 0.0.0.0:*",
                Network,
                Some("DNS"),
            ),
            (
                "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*",
                Local,
                Some("DNS"),
            ),
            (
                "udp UNCONN 0 0 0.0.0.0%virbr0:67 0.0.0.0:*",
                Network,
                Some("DHCP"),
            ),
            (
                "udp ESTAB 0 0 192.168.1.35%enp191s0:68 192.168.1.1:67",
                Connection,
                Some("DHCP"),
            ),
            (
                "tcp LISTEN 0 1 0.0.0.0:2021 0.0.0.0:* users:((\"bambustu_main\",pid=12,fd=3))",
                Network,
                None,
            ),
            (
                "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"openmausbot\",pid=13,fd=4))",
                Network,
                Some("mDNS"),
            ),
            ("tcp LISTEN 0 1 [::1]:631 [::]:*", Local, Some("IPP")),
            (
                "tcp LISTEN 0 1 [::ffff:127.0.0.2]:53 [::]:*",
                Local,
                Some("DNS"),
            ),
            (
                "tcp LISTEN 0 1 [fe80::1]%eth0:80 [::]:*",
                Network,
                Some("HTTP"),
            ),
            ("udp UNCONN 0 0 *:* *:*", Network, None),
            ("tcp LISTEN 0 1 [::]:67 [::]:*", Network, None),
            (
                "tcp ESTAB 0 0 192.0.2.1:80 192.0.2.2:443",
                Connection,
                Some("HTTPS"),
            ),
            (
                "tcp ESTAB 0 0 192.0.2.1:80 192.0.2.2:49152",
                Connection,
                Some("HTTP"),
            ),
        ];
        for (row, reachability, service) in cases {
            let socket = parse(row);
            assert_eq!(socket.reachability, reachability, "{row}");
            assert_eq!(socket.service.as_deref(), service, "{row}");
        }
    }

    #[test]
    fn shows_the_service_port_of_connections_and_the_local_port_of_listeners() {
        for (row, port, service) in [
            (
                "tcp ESTAB 0 0 192.168.1.35:51234 140.82.121.4:443 users:((\"firefox\",pid=9,fd=7))",
                Some(443),
                Some("HTTPS"),
            ),
            (
                "tcp ESTAB 0 0 192.168.1.35:22 192.168.1.20:51234",
                Some(22),
                Some("SSH"),
            ),
            (
                "tcp ESTAB 0 0 192.168.1.35:51234 192.0.2.7:40000",
                Some(40000),
                None,
            ),
            ("tcp LISTEN 0 1 0.0.0.0:443 0.0.0.0:*", Some(443), Some("HTTPS")),
            ("tcp LISTEN 0 1 0.0.0.0:2021 0.0.0.0:*", Some(2021), None),
            ("udp UNCONN 0 0 *:* *:*", None, None),
        ] {
            let socket = parse(row);
            assert_eq!(socket.port, port, "{row}");
            assert_eq!(socket.service.as_deref(), service, "{row}");
        }
        let wire =
            serde_json::to_value(parse("tcp ESTAB 0 0 10.0.0.2:51234 192.0.2.9:443")).unwrap();
        assert_eq!(wire["port"], 443);
        assert_eq!(wire["local"]["port"], 51234);
    }

    #[test]
    fn classifies_interface_bound_wildcards_and_preserves_the_scope() {
        use NetworkReachability::{Local, Network};

        for (endpoint, ip, scope, reachability) in [
            ("0.0.0.0%lo:53", "0.0.0.0", "lo", Local),
            ("*%lo:53", "*", "lo", Local),
            ("[::]%lo:53", "::", "lo", Local),
            ("0.0.0.0%virbr0:67", "0.0.0.0", "virbr0", Network),
            ("*%lo0:53", "*", "lo0", Network),
        ] {
            let row = parse(&format!("udp UNCONN 0 0 {endpoint} *:*"));
            assert_eq!(row.reachability, reachability, "{endpoint}");
            assert_eq!(row.local.ip, ip);
            assert_eq!(row.local.scope.as_deref(), Some(scope));
            assert_eq!(row.local.address, format!("{ip}%{scope}"));
            assert!(row.local.virustotal_url.is_none());
        }
        assert!(parse_socket_line("udp UNCONN 0 0 *%bad/scope:53 *:*").is_none());
    }

    #[test]
    fn reports_privilege_availability_for_every_snapshot_and_caches_the_probe() {
        let ctx = test_context();
        let cache = AtomicBool::new(false);
        let mut empty = snapshot_from_output(&ctx, &output(Some(0), false, false, false));
        set_privileged_availability(&ctx, &mut empty, &cache, || Ok(()));
        assert!(empty.privileged_available);
        assert!(empty.privileged_unavailable_reason.is_none());

        let mut owned = snapshot_from_output(&ctx, &output(Some(0), false, false, false));
        owned.sockets.push(parse(
            r#"tcp LISTEN 0 128 127.0.0.1:80 *:* users:(("worker",pid=41,fd=3))"#,
        ));
        set_privileged_availability(&ctx, &mut owned, &cache, || panic!("already probed"));
        assert!(owned.privileged_available);
        assert!(owned.privileged_unavailable_reason.is_none());
    }

    #[test]
    fn retries_availability_on_the_next_snapshot_after_a_failed_probe() {
        let ctx = test_context();
        let cache = AtomicBool::new(false);
        let mut first = snapshot_from_output(&ctx, &output(Some(0), false, false, false));
        let mut next = snapshot_from_output(&ctx, &output(Some(0), false, false, false));

        set_privileged_availability(&ctx, &mut first, &cache, || {
            Err(PrivilegeUnavailable::Timeout)
        });
        assert!(!first.privileged_available);
        assert_eq!(
            first.privileged_unavailable_reason,
            Some(timeout_unavailable(&ctx))
        );

        set_privileged_availability(&ctx, &mut next, &cache, || Ok(()));
        assert!(next.privileged_available);
        assert!(next.privileged_unavailable_reason.is_none());
    }

    #[test]
    fn socket_processes_keep_one_entry_per_pid_in_first_seen_order() {
        let socket = parse(
            r#"tcp LISTEN 0 128 127.0.0.1:80 *:* users:(("first",pid=42,fd=3),("second",pid=41,fd=4),("duplicate",pid=42,fd=5))"#,
        );
        assert_eq!(
            socket.processes,
            vec![
                NetworkProcess {
                    name: "first".into(),
                    pid: 42
                },
                NetworkProcess {
                    name: "second".into(),
                    pid: 41
                },
            ],
        );
    }

    #[test]
    fn queued_admin_snapshot_returns_cancelled_after_shutdown() {
        let ctx = test_context();
        ctx.shutdown_jobs();
        assert_eq!(
            dispatch(&ctx, "snapshot_privileged", serde_json::json!({})).unwrap(),
            serde_json::json!({"cancelled": true}),
        );
    }

    #[test]
    fn serializes_endpoint_scope_and_reachability_additively() {
        let socket = parse("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*");
        let wire = serde_json::to_value(socket).unwrap();
        assert_eq!(
            wire["local"],
            serde_json::json!({
                "address": "127.0.0.53%lo",
                "ip": "127.0.0.53",
                "scope": "lo",
                "port": 53,
                "virustotal_url": null,
            })
        );
        assert_eq!(wire["reachability"], "local");
        assert_eq!(wire["service"], "DNS");

        let socket = parse("udp UNCONN 0 0 *:* *:*");
        let wire = serde_json::to_value(socket).unwrap();
        assert_eq!(wire["local"]["ip"], "*");
        assert!(wire["local"]["scope"].is_null());
        assert!(wire["service"].is_null());
    }

    #[test]
    fn privileged_snapshot_reports_cancellation_and_success() {
        let ctx = test_context();
        let mut interrupted = output(None, false, false, false);
        interrupted.cancelled = true;
        assert_eq!(
            finish_privileged_snapshot(&ctx, &interrupted).unwrap(),
            serde_json::json!({"cancelled": true}),
        );

        let response =
            finish_privileged_snapshot(&ctx, &output(Some(0), false, false, false)).unwrap();
        assert_eq!(response["cancelled"], false);
        assert_eq!(response["snapshot"]["status"], "available");
        assert_eq!(response["snapshot"]["privileged"], true);
        assert_eq!(response["snapshot"]["privileged_available"], true);
        assert!(response["snapshot"]["privileged_unavailable_reason"].is_null());
    }

    #[test]
    fn privileged_snapshot_distinguishes_timeout_and_ambiguous_exit_codes() {
        let ctx = test_context();
        for (code, expected) in [
            (124, "The administrator command timed out."),
            (125, "The administrator command failed or was stopped."),
            (126, "Administrator authorization was cancelled or the system command could not start."),
            (127, "Administrator authorization for the network socket listing was denied or unavailable."),
            (137, "The administrator command failed or was stopped."),
        ] {
            let actual = finish_privileged_snapshot(&ctx, &output(Some(code), false, false, false));
            assert_eq!(actual.unwrap_err(), expected, "exit {code}");
        }
    }

    #[test]
    fn privileged_snapshot_reports_signal_without_an_exit_code_as_stopped() {
        let ctx = test_context();
        let stopped = output(None, false, false, false);
        assert_eq!(
            finish_privileged_snapshot(&ctx, &stopped).unwrap_err(),
            "The administrator command failed or was stopped.",
        );
    }

    #[test]
    fn privileged_snapshot_rejects_failed_or_incomplete_command_output() {
        let ctx = test_context();
        for failure in [
            output(Some(1), false, false, false),
            output(None, true, false, false),
            output(None, false, true, false),
            output(Some(0), false, false, true),
        ] {
            assert!(finish_privileged_snapshot(&ctx, &failure).is_err());
        }
    }

    #[test]
    fn preserves_only_complete_unambiguous_process_owners() {
        let missing = parse("tcp LISTEN 0 128 127.0.0.1:80 0.0.0.0:*");
        assert!(missing.processes.is_empty());

        let multiple = parse("tcp LISTEN 0 128 127.0.0.1:80 0.0.0.0:* users:((\"worker one\",pid=41,fd=3),(\"worker two\",pid=42,fd=4))");
        assert_eq!(multiple.processes.len(), 2);
        assert_eq!(multiple.processes[0].name, "worker one");
        assert_eq!(multiple.processes[1].pid, 42);

        let malformed =
            parse("tcp LISTEN 0 128 127.0.0.1:80 0.0.0.0:* users:((\"name pid=999\",fd=3))");
        assert!(malformed.processes.is_empty());
        let ambiguous =
            parse("tcp LISTEN 0 128 127.0.0.1:80 0.0.0.0:* users:((\"name\",pid=0,fd=3))");
        assert!(ambiguous.processes.is_empty());
    }

    #[test]
    fn classifies_empty_malformed_and_capped_data_for_snapshot_consumers() {
        let ctx = test_context();
        let empty = snapshot_from_output(&ctx, &output(Some(0), false, false, false));
        assert_eq!(empty.status, NetworkSnapshotStatus::Available);
        assert!(empty.sockets.is_empty());
        assert_eq!(empty.unparsed_lines, 0);
        assert!(empty.message.is_none());
        assert!(!empty.privileged);

        let malformed = snapshot_from_output(
            &ctx,
            &LimitedCommandOutput {
                code: Some(0),
                stdout: "not an ss row\n".to_owned(),
                timed_out: false,
                cancelled: false,
                truncated: false,
                invalid_utf8: false,
                signal: None,
            },
        );
        assert_eq!(malformed.status, NetworkSnapshotStatus::Partial);
        assert!(malformed.sockets.is_empty());
        assert_eq!(malformed.unparsed_lines, 1);
        assert!(malformed.message.is_some());

        let capped_input = "tcp LISTEN 0 1 127.0.0.1:80 0.0.0.0:*\n".repeat(MAX_SOCKETS + 1);
        let capped = snapshot_from_output(
            &ctx,
            &LimitedCommandOutput {
                code: Some(0),
                stdout: capped_input,
                timed_out: false,
                cancelled: false,
                truncated: false,
                invalid_utf8: false,
                signal: None,
            },
        );
        assert_eq!(capped.status, NetworkSnapshotStatus::Partial);
        assert_eq!(capped.sockets.len(), MAX_SOCKETS);
        assert!(capped.limited);
    }

    #[test]
    fn reports_success_and_failed_probe_results_to_snapshot_consumers() {
        let ctx = test_context();
        assert_eq!(
            snapshot_from_output(&ctx, &output(Some(0), false, false, false)).status,
            NetworkSnapshotStatus::Available
        );
        for failed in [
            output(Some(1), false, false, false),
            output(Some(0), true, false, false),
            output(Some(0), false, true, false),
            output(Some(0), false, false, true),
        ] {
            let snapshot = snapshot_from_output(&ctx, &failed);
            assert_eq!(snapshot.status, NetworkSnapshotStatus::Unavailable);
            assert!(snapshot.sockets.is_empty());
            assert!(snapshot.message.is_some());
        }
    }

    #[test]
    fn snapshot_wire_rejects_unknown_actions_and_nonempty_arguments() {
        let ctx = test_context();
        assert!(dispatch(&ctx, "other", serde_json::json!({})).is_err());
        for action in ["snapshot", "snapshot_privileged"] {
            assert!(dispatch(&ctx, action, serde_json::Value::Null).is_err());
            assert!(dispatch(&ctx, action, serde_json::json!({"ignored": true})).is_err());
        }
    }

    fn test_context() -> Context {
        Context::with_paths(crate::common::Paths {
            home: "/tmp/clamui-network-test-home".into(),
            config_dir: "/tmp/clamui-network-test-config".into(),
            data_dir: "/tmp/clamui-network-test-data".into(),
        })
        .expect("test context")
    }

    fn output(
        code: Option<i32>,
        timed_out: bool,
        truncated: bool,
        invalid_utf8: bool,
    ) -> LimitedCommandOutput {
        LimitedCommandOutput {
            code,
            stdout: String::new(),
            timed_out,
            cancelled: false,
            truncated,
            invalid_utf8,
            signal: None,
        }
    }
}
