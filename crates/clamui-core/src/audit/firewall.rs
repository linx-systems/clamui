use super::{
    text, tr, AuditCategory, AuditCheck, AuditSection, AuditStatus, Context, UNVERIFIED_CAUSE,
    URL_FIREWALLD, URL_NFTABLES, URL_UFW,
};
use crate::common::{atomic_write, format_rfc3339, local_now, new_operation_id, parse_rfc3339};
use crate::host_probe::{
    nixos_tool, privileged_probe_error, run_limited_command, run_privileged_probe,
    timeout_unavailable, trusted_host_executable, trusted_system_tool, trusted_timeout_path,
    LimitedCommandOutput, PKEXEC_PATH,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_OUTPUT_LIMIT: usize = 256 * 1024;
const UFW_PATHS: [&str; 3] = ["/usr/sbin/ufw", "/usr/bin/ufw", "/sbin/ufw"];
const VERIFIED_UFW_FILE: &str = "audit_ufw_status.json";

/// Id of the row that shows the saved result of the last UFW check with
/// administrator access. Its acknowledgement is stored under "ufw".
pub(super) const PREVIOUS_UFW_ID: &str = "ufw_previous";

pub(super) fn check_firewall(ctx: &Context) -> AuditSection {
    let ufw = inspect_ufw(&probe("ufw", &["status", "verbose"]));
    let ufw_service_active = ufw == UfwState::Unknown && ufw_unprivileged_signal();
    let mut section = build_firewall(ctx, ufw, ufw_service_active);
    // A saved result says nothing once UFW is no longer installed.
    if ufw == UfwState::Unknown && trusted_ufw_path(None).is_some() {
        if let Some(verified) = load_verified_ufw(ctx, ufw_service_active) {
            add_previous_ufw(ctx, &mut section, &verified);
        }
    }
    section
}

/// The last UFW status read with administrator access. Without root the
/// quick check cannot read it again, so it is shown as its own dated row
/// that keeps its acknowledgement but never counts toward any status. A new
/// check with administrator access replaces it.
#[derive(Debug, Deserialize, Serialize)]
struct VerifiedUfw {
    state: UfwState,
    /// Whether another firewall manager made an inactive UFW a pass.
    #[serde(default)]
    other_manager_active: bool,
    checked_at: String,
}

fn store_verified_ufw(ctx: &Context, state: UfwState, other_manager_active: bool) {
    let record = VerifiedUfw {
        state,
        other_manager_active,
        checked_at: format_rfc3339(&local_now()),
    };
    let result = serde_json::to_vec(&record)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            std::fs::create_dir_all(&ctx.paths.data_dir).map_err(|error| error.to_string())?;
            atomic_write(&ctx.paths.data_dir.join(VERIFIED_UFW_FILE), &bytes, 0o600)
        });
    if let Err(error) = result {
        let _ = crate::logs::write_debug(
            ctx,
            "WARNING",
            "clamui-core.audit",
            &format!("The verified UFW status was not saved: {error}"),
        );
    }
}

/// The stored result while it still agrees with what can be seen without
/// root: an active UFW must still be running and an inactive one must not.
fn load_verified_ufw(ctx: &Context, service_active: bool) -> Option<VerifiedUfw> {
    let bytes = std::fs::read(ctx.paths.data_dir.join(VERIFIED_UFW_FILE)).ok()?;
    let mut verified = serde_json::from_slice::<VerifiedUfw>(&bytes).ok()?;
    let consistent = match verified.state {
        UfwState::Active {
            incoming: InputPolicy::Deny | InputPolicy::Reject | InputPolicy::Allow,
            ..
        } => service_active,
        UfwState::Inactive => !service_active,
        _ => false,
    };
    let checked_at = parse_rfc3339(&verified.checked_at)?;
    verified.checked_at = crate::i18n::format_local_date_time(ctx, &checked_at);
    consistent.then_some(verified)
}

/// Shows the saved result as its own row with the status, cause and
/// fingerprint the check with administrator access had, so its
/// acknowledgement is shown and can be revoked.
fn add_previous_ufw(ctx: &Context, section: &mut AuditSection, verified: &VerifiedUfw) {
    // Translators: UFW is the name of the firewall application.
    let name = tr(ctx, "UFW Firewall (last administrator check)");
    let mut row = ufw_status_check(
        ctx,
        name,
        verified.state,
        verified.other_manager_active,
        false,
    );
    row.id = PREVIOUS_UFW_ID.to_owned();
    row.detail = text(
        ctx,
        // Translators: {date} is a date and time, {result} the earlier UFW result sentence.
        "Last check with administrator access on {date}: {result}",
        &[
            ("{date}", verified.checked_at.clone()),
            ("{result}", std::mem::take(&mut row.detail)),
        ],
    );
    row.recommendation = Some(tr(
        ctx,
        // Translators: UFW is the name of the firewall application.
        "This saved result does not count toward the current status until UFW is checked again with administrator access.",
    ));
    row.info_url = Some(URL_UFW.to_owned());
    row.previous_result = true;
    section.push(row);
}

/// Without root, `ufw status` itself cannot be read, but UFW's active/enabled
/// state can still be observed: `systemctl is-active ufw` and
/// `/etc/ufw/ufw.conf`'s `ENABLED=` line are both world-readable.
fn ufw_unprivileged_signal() -> bool {
    systemctl_reports_active(&probe("systemctl", &["is-active", "ufw"]))
        || ufw_conf_reports_enabled(
            &std::fs::read_to_string("/etc/ufw/ufw.conf").unwrap_or_default(),
        )
}

fn systemctl_reports_active(output: &LimitedCommandOutput) -> bool {
    usable(output) && output.stdout.trim() == "active"
}

fn ufw_conf_reports_enabled(text: &str) -> bool {
    text.lines().any(|line| line.trim() == "ENABLED=yes")
}

fn build_firewall(ctx: &Context, ufw: UfwState, ufw_service_active: bool) -> AuditSection {
    let mut section = AuditSection::new(
        ctx,
        AuditCategory::Firewall,
        "Firewall",
        "security-medium-symbolic",
    );

    let firewalld = inspect_firewalld_owner(&probe(
        "busctl",
        &[
            "--system",
            "--auto-start=no",
            "--allow-interactive-authorization=no",
            "--timeout=2",
            "--json=short",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            "s",
            "org.fedoraproject.FirewallD1",
        ],
    ));

    add_active_firewall(ctx, &mut section, ufw, firewalld, ufw_service_active);

    add_ufw(
        ctx,
        &mut section,
        ufw,
        firewalld == FirewalldOwner::Present,
        ufw_service_active,
        || trusted_ufw_path(None).is_some(),
    );
    add_firewalld(ctx, &mut section, firewalld);
    add_firewalld_command(ctx, &mut section, command_available("firewall-cmd"));

    let nft = probe("nft", &["--json", "list", "ruleset"]);
    add_nftables(ctx, &mut section, inspect_nft(&nft));

    let iptables4 = probe("iptables-save", &[]);
    add_iptables4(ctx, &mut section, inspect_iptables(&iptables4));
    let iptables6 = probe("ip6tables-save", &[]);
    add_iptables6(ctx, &mut section, inspect_iptables(&iptables6));

    if manager_overlap(ufw, firewalld) {
        let name = tr(ctx, "Firewall manager overlap");
        section.push(AuditCheck::new("firewall_manager_overlap", name, AuditStatus::Warning, tr(
            ctx,
            "UFW is active while Firewalld owns its D-Bus name; their rule interaction was not evaluated.",
        )));
    }

    super::check_open_ports(ctx, &mut section);
    add_gufw(ctx, &mut section, command_available("gufw"));
    add_firewall_config(ctx, &mut section, command_available("firewall-config"));
    add_plasma_firewall(ctx, &mut section, plasma_firewall_installed());
    section
}

fn probe(program: &str, args: &[&str]) -> LimitedCommandOutput {
    run_limited_command(program, args, PROBE_TIMEOUT, PROBE_OUTPUT_LIMIT)
}

fn trusted_ufw_path(cancelled: Option<&AtomicBool>) -> Option<&'static str> {
    trusted_system_tool(&UFW_PATHS, nixos_tool!("ufw"), cancelled)
}

pub(super) fn request_ufw_status(ctx: &Context) -> crate::AppResult<Value> {
    let job = ctx.job(&new_operation_id(None))?;
    let path = trusted_ufw_path(Some(&job.cancelled));
    if job.cancelled.load(Ordering::Acquire) {
        return Ok(serde_json::json!({"cancelled": true}));
    }
    let Some(path) = path else {
        // Translators: UFW is the name of the firewall application.
        return Err(tr(ctx, "UFW was not found at a trusted system path."));
    };
    let pkexec_available = trusted_host_executable(PKEXEC_PATH, Some(&job.cancelled));
    if job.cancelled.load(Ordering::Acquire) {
        return Ok(serde_json::json!({"cancelled": true}));
    }
    if !pkexec_available {
        return Err(tr(
            ctx,
            // Translators: UFW is the name of the firewall application.
            "Administrator authorization for the UFW status check was denied or unavailable.",
        ));
    }
    let timeout = trusted_timeout_path(Some(&job.cancelled));
    if job.cancelled.load(Ordering::Acquire) {
        return Ok(serde_json::json!({"cancelled": true}));
    }
    let timeout = timeout.ok_or_else(|| timeout_unavailable(ctx))?;
    let output = run_privileged_probe(
        timeout,
        path,
        &["status", "verbose"],
        PROBE_OUTPUT_LIMIT,
        &job.cancelled,
    );
    finish_ufw_status(ctx, &output, |state| {
        let mut section = build_firewall(ctx, state, false);
        // Keep the check available, also once its warning is acknowledged.
        if let Some(row) = section.checks.iter_mut().find(|row| row.id == "ufw") {
            offer_ufw_check(ctx, row);
        }
        section
    })
}

fn finish_ufw_status(
    ctx: &Context,
    output: &LimitedCommandOutput,
    build: impl FnOnce(UfwState) -> AuditSection,
) -> crate::AppResult<Value> {
    if output.cancelled {
        return Ok(serde_json::json!({"cancelled": true}));
    }
    if output.timed_out {
        // Translators: UFW is the name of the firewall application.
        return Err(tr(ctx, "The UFW status check timed out."));
    }
    if output.truncated || output.invalid_utf8 {
        return Err(tr(
            ctx,
            // Translators: UFW is the name of the firewall application.
            "The UFW status check returned incomplete or invalid output.",
        ));
    }
    if let Some(message) = privileged_probe_error(ctx, output) {
        return Err(message);
    }
    match output.code {
        Some(127) => {
            return Err(tr(
                ctx,
                // Translators: UFW is the name of the firewall application.
                "Administrator authorization for the UFW status check was denied or unavailable.",
            ));
        }
        Some(0) => {}
        _ => {
            // Translators: UFW is the name of the firewall application.
            return Err(tr(ctx, "The UFW status check failed."));
        }
    }
    let state = inspect_ufw(output);
    if matches!(
        state,
        UfwState::Unknown
            | UfwState::Active {
                incoming: InputPolicy::Unverified,
                ..
            }
    ) {
        return Err(tr(
            ctx,
            // Translators: UFW is the name of the firewall application.
            "The UFW status check returned incomplete or invalid output.",
        ));
    }
    let mut section = build(state);
    // An inactive UFW passes only when another firewall manager is active.
    let other_manager_active = state == UfwState::Inactive
        && section
            .checks
            .iter()
            .any(|row| row.id == "ufw" && row.status == AuditStatus::Pass);
    store_verified_ufw(ctx, state, other_manager_active);
    super::acknowledgements::apply(ctx, &mut section);
    ctx.emit(
        "audit-progress",
        serde_json::json!({"section": section, "index": 0, "total": 1}),
    );
    Ok(serde_json::json!({"cancelled": false, "section": section}))
}

fn usable(output: &LimitedCommandOutput) -> bool {
    probe_is_usable(
        output.code,
        output.timed_out,
        output.truncated,
        output.invalid_utf8,
    )
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum InputPolicy {
    Deny,
    Reject,
    Allow,
    Unverified,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum UfwState {
    Active {
        incoming: InputPolicy,
        listed_exceptions: bool,
    },
    Inactive,
    Unknown,
}

fn inspect_ufw(output: &LimitedCommandOutput) -> UfwState {
    if !usable(output)
        || output
            .stdout
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return UfwState::Unknown;
    }
    parse_ufw_status(&output.stdout)
}

fn parse_ufw_status(text: &str) -> UfwState {
    let mut active = None;
    for line in text.lines() {
        let status = match line {
            "Status: active" => true,
            "Status: inactive" => false,
            _ => continue,
        };
        if active.replace(status).is_some() {
            return UfwState::Unknown;
        }
    }
    let Some(active) = active else {
        return UfwState::Unknown;
    };
    if !active {
        return UfwState::Inactive;
    }
    let mut defaults = text
        .lines()
        .filter_map(|line| line.strip_prefix("Default: "));
    let incoming = match (defaults.next(), defaults.next()) {
        (Some(line), None) => {
            let mut policies = line
                .split(',')
                .filter_map(|part| part.trim().strip_suffix(" (incoming)"));
            match (policies.next(), policies.next()) {
                (Some("deny"), None) => InputPolicy::Deny,
                (Some("reject"), None) => InputPolicy::Reject,
                (Some("allow"), None) => InputPolicy::Allow,
                _ => InputPolicy::Unverified,
            }
        }
        _ => InputPolicy::Unverified,
    };
    let listed_exceptions = text.lines().any(|line| {
        let mut action_seen = false;
        for field in line.split_whitespace() {
            if matches!(field, "ALLOW" | "DENY" | "REJECT") {
                action_seen = true;
            } else if action_seen && field == "IN" {
                return true;
            }
        }
        false
    });
    UfwState::Active {
        incoming,
        listed_exceptions,
    }
}

fn ufw_status_check(
    ctx: &Context,
    name: String,
    state: UfwState,
    other_manager_active: bool,
    service_active: bool,
) -> AuditCheck {
    match state {
        UfwState::Active {
            incoming: InputPolicy::Deny,
            listed_exceptions: true,
        } => AuditCheck::new("ufw", name, AuditStatus::Pass, tr(
            ctx,
            "UFW is active; the default incoming policy is deny. Listed rules may allow exceptions.",
        )),
        UfwState::Active {
            incoming: InputPolicy::Reject,
            listed_exceptions: true,
        } => AuditCheck::new("ufw", name, AuditStatus::Pass, tr(
            ctx,
            "UFW is active; the default incoming policy is reject. Listed rules may allow exceptions.",
        )),
        UfwState::Active {
            incoming: InputPolicy::Deny,
            listed_exceptions: false,
        } => AuditCheck::new("ufw", name, AuditStatus::Pass, tr(ctx, "UFW is active; the default incoming policy is deny.")),
        UfwState::Active {
            incoming: InputPolicy::Reject,
            listed_exceptions: false,
        } => AuditCheck::new("ufw", name, AuditStatus::Pass, tr(ctx, "UFW is active; the default incoming policy is reject.")),
        UfwState::Active {
            incoming: InputPolicy::Allow,
            ..
        } => AuditCheck::new("ufw", name, AuditStatus::Warning, tr(
            ctx,
            "UFW is active, but the default incoming policy allows traffic.",
        ))
        .with_cause("incoming_allowed"),
        UfwState::Active {
            incoming: InputPolicy::Unverified,
            ..
        } => AuditCheck::new("ufw", name, AuditStatus::Unknown, tr(
            ctx,
            "UFW is active, but its default incoming policy could not be verified.",
        )),
        UfwState::Inactive if other_manager_active => AuditCheck::new("ufw", name, AuditStatus::Pass, tr(
            ctx,
            "UFW is inactive, but another firewall manager is active and protecting the system.",
        )),
        UfwState::Inactive => AuditCheck::new("ufw", name, AuditStatus::Warning, tr(ctx, "UFW reports inactive.")).with_cause("inactive"),
        UfwState::Unknown if service_active => AuditCheck::new("ufw", name, AuditStatus::Pass, tr(
            ctx,
            "UFW's service is active, but its default firewall policy could not be verified without administrator access.",
        ))
        .with_cause(UNVERIFIED_CAUSE),
        UfwState::Unknown => AuditCheck::new("ufw", name, AuditStatus::Unknown, tr(ctx, "UFW status could not be inspected safely.")),
    }
}

fn add_ufw(
    ctx: &Context,
    section: &mut AuditSection,
    state: UfwState,
    other_manager_active: bool,
    service_active: bool,
    trusted_available: impl FnOnce() -> bool,
) {
    let name = tr(ctx, "UFW Firewall");
    let mut row = ufw_status_check(ctx, name, state, other_manager_active, service_active);
    if state == UfwState::Unknown && trusted_available() {
        offer_ufw_check(ctx, &mut row);
        // Translators: UFW is the name of the firewall application.
        row.recommendation = Some(tr(ctx, "Administrator access may be required to read UFW status. This check does not change firewall settings."));
    }
    row.info_url = Some(URL_UFW.to_owned());
    section.push(row);
}

fn offer_ufw_check(ctx: &Context, row: &mut AuditCheck) {
    row.launch_command = Some("__ufw_status__".to_owned());
    // Translators: UFW is the name of the firewall application.
    row.launch_label = Some(tr(ctx, "Check UFW with administrator access"));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirewalldOwner {
    Present,
    Absent,
    Unknown,
}

fn inspect_firewalld_owner(output: &LimitedCommandOutput) -> FirewalldOwner {
    if !usable(output) {
        return FirewalldOwner::Unknown;
    }
    parse_firewalld_owner(&output.stdout)
}

fn parse_firewalld_owner(text: &str) -> FirewalldOwner {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return FirewalldOwner::Unknown;
    };
    let Some(data) = value.get("data").and_then(Value::as_array) else {
        return FirewalldOwner::Unknown;
    };
    if value.get("type").and_then(Value::as_str) != Some("b") || data.len() != 1 {
        return FirewalldOwner::Unknown;
    }
    match data.first().and_then(Value::as_bool) {
        Some(true) => FirewalldOwner::Present,
        Some(false) => FirewalldOwner::Absent,
        None => FirewalldOwner::Unknown,
    }
}

fn add_firewalld(ctx: &Context, section: &mut AuditSection, owner: FirewalldOwner) {
    let name = tr(ctx, "Firewalld");
    let mut row = match owner {
        FirewalldOwner::Present => AuditCheck::new("firewalld", name, AuditStatus::Unknown, tr(
            ctx,
            "Firewalld owns its D-Bus name; readiness and firewall policy were not queried.",
        )),
        FirewalldOwner::Absent => AuditCheck::new("firewalld", name, AuditStatus::Unknown, tr(
            ctx,
            "No Firewalld D-Bus owner was observed; this does not establish kernel firewall policy.",
        )),
        FirewalldOwner::Unknown => AuditCheck::new("firewalld", name, AuditStatus::Unknown, tr(
            ctx,
            "Firewalld ownership could not be verified; readiness and firewall policy were not queried.",
        )),
    };
    row.info_url = Some(URL_FIREWALLD.to_owned());
    section.push(row);
}

fn command_available(program: &str) -> bool {
    let output = probe("which", &[program]);
    usable(&output) && !output.stdout.trim().is_empty()
}

fn add_firewalld_command(ctx: &Context, section: &mut AuditSection, present: bool) {
    let name = tr(ctx, "firewall-cmd");
    let row = if present {
        AuditCheck::new(
            "firewall_cmd",
            name,
            AuditStatus::Pass,
            tr(ctx, "firewall-cmd is installed; it was not executed."),
        )
    } else {
        AuditCheck::new(
            "firewall_cmd",
            name,
            AuditStatus::Unknown,
            tr(
                ctx,
                "firewall-cmd could not be confirmed without executing it.",
            ),
        )
    };
    section.push(row);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FamilyEvidence {
    Restrictive,
    Permissive,
    Absent,
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NativeAssessment {
    ipv4: FamilyEvidence,
    ipv6: FamilyEvidence,
}

fn inspect_nft(output: &LimitedCommandOutput) -> Option<NativeAssessment> {
    usable(output)
        .then(|| parse_nft_ruleset(&output.stdout))
        .flatten()
}

fn parse_nft_ruleset(text: &str) -> Option<NativeAssessment> {
    let value = serde_json::from_str::<Value>(text).ok()?;
    let records = value.get("nftables")?.as_array()?;
    let mut tables = BTreeMap::new();
    for record in records {
        let record = record.as_object()?;
        let Some(table) = record.get("table") else {
            continue;
        };
        let table = table.as_object()?;
        let family = table
            .get("family")?
            .as_str()
            .filter(|value| !value.is_empty())?;
        let name = table
            .get("name")?
            .as_str()
            .filter(|value| !value.is_empty())?;
        let dormant = dormant_flag(table)?;
        if tables.insert((family, name), dormant).is_some() {
            return None;
        }
    }

    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for record in records {
        let record = record.as_object()?;
        let Some(chain) = record.get("chain") else {
            continue;
        };
        let chain = chain.as_object()?;
        if chain.get("hook").and_then(Value::as_str) != Some("input") {
            continue;
        }
        let family = chain
            .get("family")?
            .as_str()
            .filter(|value| !value.is_empty())?;
        if !matches!(family, "ip" | "ip6" | "inet") {
            continue;
        }
        let table = chain
            .get("table")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let evidence = match table.and_then(|table| tables.get(&(family, table))) {
            Some(true) => continue,
            Some(false) if dormant_flag(chain)? => continue,
            Some(false)
                if chain
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.is_empty())
                    && chain.get("type").and_then(Value::as_str) == Some("filter")
                    && chain.get("prio").is_some_and(|priority| {
                        priority.as_i64().is_some() || priority.as_u64().is_some()
                    }) =>
            {
                match chain.get("policy").and_then(Value::as_str) {
                    Some("drop") => FamilyEvidence::Restrictive,
                    Some("accept") => FamilyEvidence::Permissive,
                    _ => FamilyEvidence::Incomplete,
                }
            }
            _ => FamilyEvidence::Incomplete,
        };
        match family {
            "ip" => ipv4.push(evidence),
            "ip6" => ipv6.push(evidence),
            "inet" => {
                ipv4.push(evidence);
                ipv6.push(evidence);
            }
            _ => unreachable!("relevant nft families are filtered above"),
        }
    }
    Some(NativeAssessment {
        ipv4: combine_family_evidence(&ipv4),
        ipv6: combine_family_evidence(&ipv6),
    })
}

fn dormant_flag(value: &serde_json::Map<String, Value>) -> Option<bool> {
    let Some(flags) = value.get("flags") else {
        return Some(false);
    };
    let flags = flags.as_array()?;
    let mut dormant = false;
    for flag in flags {
        dormant |= flag.as_str()? == "dormant";
    }
    Some(dormant)
}

fn combine_family_evidence(policies: &[FamilyEvidence]) -> FamilyEvidence {
    let Some(first) = policies.first().copied() else {
        return FamilyEvidence::Absent;
    };
    if policies.contains(&FamilyEvidence::Incomplete)
        || policies.iter().any(|policy| *policy != first)
    {
        FamilyEvidence::Incomplete
    } else {
        first
    }
}

fn add_nftables(ctx: &Context, section: &mut AuditSection, assessment: Option<NativeAssessment>) {
    let name = tr(ctx, "nftables (native rules)");
    let mut row = match assessment.map(nft_status) {
        Some(AuditStatus::Pass) => AuditCheck::new("nftables", name, AuditStatus::Pass, tr(
            ctx,
            "nftables has restrictive default input policies for IPv4 and IPv6; individual rules may allow exceptions.",
        )),
        Some(AuditStatus::Warning) => AuditCheck::new("nftables", name, AuditStatus::Warning, tr(
            ctx,
            "nftables reports a permissive default input policy; remaining coverage may be incomplete",
        )),
        _ => AuditCheck::new("nftables", name, AuditStatus::Unknown, tr(
            ctx,
            "nftables input policy coverage could not be verified for both IPv4 and IPv6",
        )),
    };
    row.info_url = Some(URL_NFTABLES.to_owned());
    section.push(row);
}

fn inspect_iptables(output: &LimitedCommandOutput) -> Option<FamilyEvidence> {
    usable(output)
        .then(|| parse_iptables_save(&output.stdout))
        .flatten()
}

fn parse_iptables_save(text: &str) -> Option<FamilyEvidence> {
    let mut in_filter = false;
    let mut filter_seen = false;
    let mut filter_complete = false;
    let mut input_policy = None;
    for line in text.lines() {
        if line == "*filter" {
            if filter_seen || in_filter {
                return None;
            }
            filter_seen = true;
            in_filter = true;
            continue;
        }
        if !in_filter {
            continue;
        }
        if line == "COMMIT" {
            filter_complete = true;
            in_filter = false;
            continue;
        }
        if line.starts_with('*') {
            return None;
        }
        if !line.starts_with(":INPUT") {
            continue;
        }
        if input_policy.is_some() {
            return None;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        input_policy = match fields.as_slice() {
            [":INPUT", "DROP", _] => Some(FamilyEvidence::Restrictive),
            [":INPUT", "ACCEPT", _] => Some(FamilyEvidence::Permissive),
            _ => return None,
        };
    }
    if !filter_seen || !filter_complete {
        return None;
    }
    input_policy
}

fn add_iptables4(ctx: &Context, section: &mut AuditSection, evidence: Option<FamilyEvidence>) {
    let name = tr(ctx, "iptables (IPv4)");
    let row = match evidence {
        Some(FamilyEvidence::Restrictive) => AuditCheck::new("iptables_ipv4", name, AuditStatus::Pass, tr(
            ctx,
            "iptables has a restrictive INPUT default policy; individual rules may allow exceptions.",
        )),
        Some(FamilyEvidence::Permissive) => AuditCheck::new("iptables_ipv4", name, AuditStatus::Warning, tr(ctx, "iptables has a permissive INPUT default policy")),
        _ => AuditCheck::new("iptables_ipv4", name, AuditStatus::Unknown, tr(ctx, "iptables INPUT policy could not be verified")),
    };
    section.push(row);
}

fn add_iptables6(ctx: &Context, section: &mut AuditSection, evidence: Option<FamilyEvidence>) {
    let name = tr(ctx, "iptables (IPv6)");
    let row = match evidence {
        Some(FamilyEvidence::Restrictive) => AuditCheck::new("iptables_ipv6", name, AuditStatus::Pass, tr(
            ctx,
            "ip6tables has a restrictive INPUT default policy; individual rules may allow exceptions.",
        )),
        Some(FamilyEvidence::Permissive) => AuditCheck::new("iptables_ipv6", name, AuditStatus::Warning, tr(ctx, "ip6tables has a permissive INPUT default policy")),
        _ => AuditCheck::new("iptables_ipv6", name, AuditStatus::Unknown, tr(ctx, "ip6tables INPUT policy could not be verified")),
    };
    section.push(row);
}

fn manager_overlap(ufw: UfwState, firewalld: FirewalldOwner) -> bool {
    matches!(ufw, UfwState::Active { .. }) && firewalld == FirewalldOwner::Present
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ActiveManager {
    Ufw,
    Firewalld,
    Both,
    None,
    Unknown,
}

fn active_manager(
    ufw: UfwState,
    firewalld: FirewalldOwner,
    ufw_service_active: bool,
) -> ActiveManager {
    match (ufw, firewalld) {
        (UfwState::Active { .. }, FirewalldOwner::Present) => ActiveManager::Both,
        (UfwState::Active { .. }, _) => ActiveManager::Ufw,
        (_, FirewalldOwner::Present) => ActiveManager::Firewalld,
        (UfwState::Inactive, FirewalldOwner::Absent) => ActiveManager::None,
        (UfwState::Inactive, FirewalldOwner::Unknown) => ActiveManager::Unknown,
        (UfwState::Unknown, _) if ufw_service_active => ActiveManager::Ufw,
        (UfwState::Unknown, _) => ActiveManager::Unknown,
    }
}

/// A single synthesized row for the Essentials summary: exactly one active
/// firewall manager, instead of per-backend rows that would otherwise
/// compete with each other (see the detailed, non-essential rows below).
fn add_active_firewall(
    ctx: &Context,
    section: &mut AuditSection,
    ufw: UfwState,
    firewalld: FirewalldOwner,
    ufw_service_active: bool,
) {
    let name = tr(ctx, "Firewall");
    let manager = active_manager(ufw, firewalld, ufw_service_active);
    let mut row = match manager {
        ActiveManager::Both => AuditCheck::new("firewall", name, AuditStatus::Warning, tr(
            ctx,
            "UFW and Firewalld are both active; review which one is meant to control your firewall rules.",
        ))
        .with_cause("both_managers_active"),
        ActiveManager::Ufw => ufw_status_check(ctx, name, ufw, false, ufw_service_active),
        ActiveManager::Firewalld => AuditCheck::new("firewall", name, AuditStatus::Pass, tr(
            ctx,
            "Firewalld is active and managing the firewall.",
        )),
        ActiveManager::None => {
            let mut row = AuditCheck::new("firewall", name, AuditStatus::Warning, tr(
                ctx,
                "No active firewall manager was detected.",
            ))
            .with_cause("no_active_manager");
            row.recommendation = Some(tr(ctx, "Enable UFW or Firewalld to protect the system."));
            row
        }
        ActiveManager::Unknown => AuditCheck::new("firewall", name, AuditStatus::Unknown, tr(
            ctx,
            "The active firewall manager could not be verified.",
        )),
    };
    row.id = "firewall".to_owned();
    row.essential = true;
    row.info_url = Some(if manager == ActiveManager::Firewalld {
        URL_FIREWALLD.to_owned()
    } else {
        URL_UFW.to_owned()
    });
    section.push(row);
}

fn add_gufw(ctx: &Context, section: &mut AuditSection, present: bool) {
    let name = tr(ctx, "Gufw");
    let mut row = if present {
        AuditCheck::new(
            "gufw",
            name,
            AuditStatus::Pass,
            tr(ctx, "Gufw is available."),
        )
    } else {
        AuditCheck::new("gufw", name, AuditStatus::Skipped, tr(
            ctx,
            "Gufw was not confirmed; this optional inventory does not affect firewall policy analysis.",
        ))
    };
    row.optional_missing = !present;
    if present {
        row.launch_command = Some("gufw".to_owned());
        row.launch_label = Some(tr(ctx, "Open Gufw"));
    }
    section.push(row);
}

fn add_firewall_config(ctx: &Context, section: &mut AuditSection, present: bool) {
    let name = tr(ctx, "Firewall Config");
    let mut row = if present {
        AuditCheck::new(
            "firewall_config",
            name,
            AuditStatus::Pass,
            tr(ctx, "Firewall Config is available."),
        )
    } else {
        AuditCheck::new("firewall_config", name, AuditStatus::Skipped, tr(
            ctx,
            "Firewall Config was not confirmed; this optional inventory does not affect firewall policy analysis.",
        ))
    };
    row.optional_missing = !present;
    if present {
        row.launch_command = Some("firewall-config".to_owned());
        row.launch_label = Some(tr(ctx, "Open Firewall Config"));
    }
    section.push(row);
}

fn plasma_firewall_installed() -> bool {
    ["plasma-firewall", "plasma5-firewall", "plasma6-firewall"]
        .into_iter()
        .any(package_installed)
}

fn package_installed(package: &str) -> bool {
    let dpkg = probe("dpkg", &["-s", package]);
    if usable(&dpkg) && dpkg_status_installed(&dpkg.stdout) {
        return true;
    }
    let rpm = probe("rpm", &["-q", "--", package]);
    if usable(&rpm) {
        return true;
    }
    let pacman = probe("pacman", &["-Q", "--", package]);
    usable(&pacman)
}

fn dpkg_status_installed(text: &str) -> bool {
    text.lines().any(|line| {
        let Some(status) = line.strip_prefix("Status: ") else {
            return false;
        };
        let mut fields = status.split_whitespace();
        let _want = fields.next();
        let error = fields.next();
        let state = fields.next();
        error == Some("ok") && state == Some("installed") && fields.next().is_none()
    })
}

fn add_plasma_firewall(ctx: &Context, section: &mut AuditSection, installed: bool) {
    let name = tr(ctx, "Plasma Firewall");
    let mut row = if installed {
        AuditCheck::new(
            "plasma_firewall",
            name,
            AuditStatus::Pass,
            tr(
                ctx,
                "Plasma Firewall is installed; it manages an existing firewall backend.",
            ),
        )
    } else {
        AuditCheck::new(
            "plasma_firewall",
            name,
            AuditStatus::Skipped,
            tr(
                ctx,
                "Plasma Firewall was not confirmed; it is only a management module.",
            ),
        )
    };
    row.optional_missing = !installed;
    section.push(row);
}

fn nft_status(assessment: NativeAssessment) -> AuditStatus {
    if assessment.ipv4 == FamilyEvidence::Restrictive
        && assessment.ipv6 == FamilyEvidence::Restrictive
    {
        AuditStatus::Pass
    } else if matches!(assessment.ipv4, FamilyEvidence::Permissive)
        || matches!(assessment.ipv6, FamilyEvidence::Permissive)
    {
        AuditStatus::Warning
    } else {
        AuditStatus::Unknown
    }
}

fn probe_is_usable(
    code: Option<i32>,
    timed_out: bool,
    truncated: bool,
    invalid_utf8: bool,
) -> bool {
    code == Some(0) && !timed_out && !truncated && !invalid_utf8
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::common::Paths;
    use tempfile::TempDir;

    fn completed_output(bytes: Vec<u8>) -> LimitedCommandOutput {
        let (stdout, invalid_utf8) = crate::host_probe::limited_output_text(bytes);
        LimitedCommandOutput {
            code: Some(0),
            stdout,
            timed_out: false,
            cancelled: false,
            truncated: false,
            invalid_utf8,
            signal: None,
        }
    }

    fn test_context(temp: &TempDir) -> Context {
        let ctx = Context::with_paths(Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config"),
            data_dir: temp.path().join("data"),
        })
        .expect("create test context");
        ctx.update_settings(serde_json::json!({"language": "en"}))
            .expect("set test language");
        ctx
    }

    fn nft_consumer_status(ctx: &Context, assessment: Option<NativeAssessment>) -> AuditStatus {
        let mut section = AuditSection::new(
            ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_nftables(ctx, &mut section, assessment);
        section.checks.pop().expect("nftables row").status
    }

    #[test]
    fn ufw_admin_action_requires_unknown_state_and_trusted_executable() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let mut section = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_ufw(&ctx, &mut section, UfwState::Unknown, false, false, || {
            false
        });
        add_ufw(&ctx, &mut section, UfwState::Unknown, false, false, || true);
        add_ufw(&ctx, &mut section, UfwState::Inactive, false, false, || {
            true
        });

        assert_eq!(section.checks[0].launch_command, None);
        assert_eq!(section.checks[0].recommendation, None);
        assert_eq!(
            section.checks[1].launch_command.as_deref(),
            Some("__ufw_status__")
        );
        assert_eq!(
            section.checks[1].launch_label.as_deref(),
            Some("Check UFW with administrator access")
        );
        assert_eq!(section.checks[2].launch_command, None);
    }

    #[test]
    fn authenticated_ufw_output_controls_returned_and_emitted_firewall_rows() {
        use std::sync::{Arc, Mutex};

        let temp = TempDir::new().expect("create temporary context root");
        let events = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&events);
        let ctx = test_context(&temp).with_emitter(move |event| {
            received.lock().expect("event lock").push(event);
        });
        for (output, expected) in [
            (
                "Status: active\nDefault: deny (incoming), allow (outgoing)\n",
                AuditStatus::Pass,
            ),
            (
                "Status: active\nDefault: reject (incoming), allow (outgoing)\n",
                AuditStatus::Pass,
            ),
            (
                "Status: active\nDefault: allow (incoming), allow (outgoing)\n",
                AuditStatus::Warning,
            ),
            ("Status: inactive\n", AuditStatus::Warning),
        ] {
            let result = finish_ufw_status(
                &ctx,
                &completed_output(output.as_bytes().to_vec()),
                |state| {
                    let mut section = AuditSection::new(
                        &ctx,
                        AuditCategory::Firewall,
                        "Firewall",
                        "security-medium-symbolic",
                    );
                    add_ufw(&ctx, &mut section, state, false, false, || false);
                    section
                },
            )
            .expect("valid UFW status");
            assert_eq!(result["cancelled"], false);
            let section: AuditSection =
                serde_json::from_value(result["section"].clone()).expect("section");
            assert_eq!(section.category, AuditCategory::Firewall);
            assert_eq!(section.checks[0].status, expected);
            assert_eq!(section.overall_status, expected);
            let mut events = events.lock().expect("event lock");
            let event = events.pop().expect("progress event");
            assert_eq!(event.event, "audit-progress");
            assert_eq!(event.data["section"], result["section"]);
            assert!(events.is_empty());
        }
    }

    #[test]
    fn verified_ufw_status_is_kept_while_it_agrees_with_the_service() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        assert!(load_verified_ufw(&ctx, true).is_none());
        let output = completed_output(b"Status: active\nDefault: allow (incoming)\n".to_vec());
        finish_ufw_status(&ctx, &output, |state| {
            let mut section =
                AuditSection::new(&ctx, AuditCategory::Firewall, "Firewall", "firewall");
            add_ufw(&ctx, &mut section, state, false, false, || false);
            section
        })
        .expect("valid UFW status");
        let verified = load_verified_ufw(&ctx, true).expect("stored UFW status");
        assert_eq!(
            verified.state,
            UfwState::Active {
                incoming: InputPolicy::Allow,
                listed_exceptions: false,
            }
        );
        assert!(!verified.checked_at.is_empty());
        // UFW was stopped since: the stored result no longer applies.
        assert!(load_verified_ufw(&ctx, false).is_none());

        store_verified_ufw(&ctx, UfwState::Inactive, false);
        assert_eq!(
            load_verified_ufw(&ctx, false).map(|verified| verified.state),
            Some(UfwState::Inactive)
        );
        assert!(load_verified_ufw(&ctx, true).is_none());
    }

    fn admin_check(ctx: &Context, output: &str, other_manager_active: bool) -> AuditSection {
        let result = finish_ufw_status(
            ctx,
            &completed_output(output.as_bytes().to_vec()),
            |state| {
                let mut section =
                    AuditSection::new(ctx, AuditCategory::Firewall, "Firewall", "firewall");
                add_ufw(
                    ctx,
                    &mut section,
                    state,
                    other_manager_active,
                    false,
                    || false,
                );
                section
            },
        )
        .expect("valid UFW status");
        serde_json::from_value(result["section"].clone()).expect("section")
    }

    /// The quick check after a restart: UFW's service runs, its status
    /// cannot be read without root.
    fn quick_check(ctx: &Context, service_active: bool) -> AuditSection {
        let mut section = AuditSection::new(ctx, AuditCategory::Firewall, "Firewall", "firewall");
        add_ufw(
            ctx,
            &mut section,
            UfwState::Unknown,
            false,
            service_active,
            || false,
        );
        if let Some(verified) = load_verified_ufw(ctx, service_active) {
            add_previous_ufw(ctx, &mut section, &verified);
        }
        crate::audit::acknowledgements::apply(ctx, &mut section);
        section
    }

    fn acknowledgement(ctx: &Context, action: &str, row: &AuditCheck) {
        crate::audit::dispatch(
            ctx,
            action,
            serde_json::json!({"id": row.id, "fingerprint": row.fingerprint}),
        )
        .expect("acknowledgement action");
    }

    #[test]
    fn the_last_admin_check_returns_as_its_own_acknowledged_row() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let allow = "Status: active\nDefault: allow (incoming)\n";
        let section = admin_check(&ctx, allow, false);
        assert_eq!(section.checks[0].status, AuditStatus::Warning);
        acknowledgement(&ctx, "acknowledge", &section.checks[0]);

        let section = quick_check(&ctx, true);
        let [current, previous] = section.checks.as_slice() else {
            panic!("expected the current and the saved UFW row");
        };
        assert_eq!(current.id, "ufw");
        assert_eq!(current.cause, crate::audit::UNVERIFIED_CAUSE);
        assert_eq!(previous.id, PREVIOUS_UFW_ID);
        assert!(previous.previous_result);
        assert_eq!(previous.status, AuditStatus::Warning);
        assert!(previous.acknowledged);
        assert!(previous
            .detail
            .starts_with("Last check with administrator access on "));
        assert!(previous
            .detail
            .ends_with(": UFW is active, but the default incoming policy allows traffic."));
        // Only the current result counts.
        assert_eq!(section.overall_status, AuditStatus::Pass);

        // Revoking from the saved row withdraws the consent itself.
        acknowledgement(&ctx, "revoke", previous);
        let section = quick_check(&ctx, true);
        assert!(!section.checks[1].acknowledged);
        assert_eq!(section.overall_status, AuditStatus::Pass);
        assert!(!admin_check(&ctx, allow, false).checks[0].acknowledged);

        // Consent given on the saved row holds for the next admin check.
        let section = quick_check(&ctx, true);
        acknowledgement(&ctx, "acknowledge", &section.checks[1]);
        assert!(quick_check(&ctx, true).checks[1].acknowledged);
        assert!(admin_check(&ctx, allow, false).checks[0].acknowledged);

        // A new admin check replaces the saved result and its consent.
        let section = admin_check(&ctx, "Status: active\nDefault: deny (incoming)\n", false);
        assert_eq!(section.checks.len(), 1);
        assert_eq!(section.checks[0].status, AuditStatus::Pass);
        let section = quick_check(&ctx, true);
        assert_eq!(section.checks[1].status, AuditStatus::Pass);
        assert!(!section.checks[1].acknowledged);
        assert_eq!(
            section.checks[1].detail,
            format!(
                "Last check with administrator access on {}: UFW is active; the default incoming policy is deny.",
                load_verified_ufw(&ctx, true).expect("saved result").checked_at
            )
        );
        assert!(!admin_check(&ctx, allow, false).checks[0].acknowledged);
    }

    #[test]
    fn the_saved_row_keeps_the_result_another_firewall_manager_gave() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        admin_check(&ctx, "Status: inactive\n", true);
        let section = quick_check(&ctx, false);
        assert_eq!(section.checks[1].status, AuditStatus::Pass);
        admin_check(&ctx, "Status: inactive\n", false);
        let section = quick_check(&ctx, false);
        assert_eq!(section.checks[1].status, AuditStatus::Warning);
        assert_eq!(section.checks[1].cause, "inactive");
        // A saved warning never makes the section warn.
        assert_eq!(section.overall_status, AuditStatus::Unknown);
        // Once UFW runs again the saved inactive result no longer applies.
        assert_eq!(quick_check(&ctx, true).checks.len(), 1);
    }

    #[test]
    fn a_failed_ufw_check_keeps_the_stored_status() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        store_verified_ufw(&ctx, UfwState::Inactive, false);
        let mut output = completed_output(b"Status: active\nDefault: deny (incoming)\n".to_vec());
        output.code = Some(1);
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        assert_eq!(
            load_verified_ufw(&ctx, false).map(|verified| verified.state),
            Some(UfwState::Inactive)
        );
    }

    #[test]
    fn authenticated_ufw_cancellation_denial_and_bad_output_never_emit_sections() {
        use std::sync::{Arc, Mutex};

        let temp = TempDir::new().expect("create temporary context root");
        let events = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&events);
        let ctx = test_context(&temp).with_emitter(move |event| {
            received.lock().expect("event lock").push(event);
        });
        let mut output = completed_output(b"Status: active\nDefault: deny (incoming)\n".to_vec());
        output.code = None;
        output.cancelled = true;
        assert_eq!(
            finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).unwrap(),
            serde_json::json!({"cancelled": true}),
        );
        output.cancelled = false;

        for (code, expected) in [
            (124, "The administrator command timed out."),
            (125, "The administrator command failed or was stopped."),
            (
                126,
                "Administrator authorization was cancelled or the system command could not start.",
            ),
            (
                127,
                "Administrator authorization for the UFW status check was denied or unavailable.",
            ),
            (137, "The administrator command failed or was stopped."),
        ] {
            output.code = Some(code);
            let result = finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild"));
            assert_eq!(result.unwrap_err(), expected, "exit {code}");
        }
        output.code = Some(1);
        assert_eq!(
            finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).unwrap_err(),
            "The UFW status check failed."
        );
        output.code = Some(0);
        output.timed_out = true;
        assert_eq!(
            finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).unwrap_err(),
            "The UFW status check timed out."
        );
        output.timed_out = false;
        output.truncated = true;
        assert_eq!(
            finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).unwrap_err(),
            "The UFW status check returned incomplete or invalid output."
        );
        output.truncated = false;
        output.invalid_utf8 = true;
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        output.invalid_utf8 = false;
        output.code = None;
        assert_eq!(
            finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).unwrap_err(),
            "The administrator command failed or was stopped.",
        );
        output.code = Some(0);
        output.stdout = "Status: active-ish\n".to_owned();
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        output.stdout = "Status: active\n".to_owned();
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        output.stdout = "Status: active\nDefault: deny (incoming)\n\0".to_owned();
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        output.stdout =
            "Status: active\nDefault: deny (incoming)\nDefault: allow (incoming)\n".to_owned();
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        output.stdout = "Status: active\nDefault: deny (incoming), allow (incoming)\n".to_owned();
        assert!(finish_ufw_status(&ctx, &output, |_| panic!("must not rebuild")).is_err());
        assert!(events.lock().expect("event lock").is_empty());
    }

    #[test]
    fn queued_ufw_status_returns_cancelled_after_shutdown() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        ctx.shutdown_jobs();
        assert_eq!(
            request_ufw_status(&ctx).unwrap(),
            serde_json::json!({"cancelled": true}),
        );
    }

    #[test]
    fn optional_missing_marks_only_unconfirmed_management_inventory() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let mut section = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );

        for present in [false, true] {
            add_gufw(&ctx, &mut section, present);
            add_firewall_config(&ctx, &mut section, present);
            add_plasma_firewall(&ctx, &mut section, present);
        }
        add_ufw(&ctx, &mut section, UfwState::Inactive, false, false, || {
            false
        });
        add_ufw(&ctx, &mut section, UfwState::Unknown, false, false, || {
            false
        });
        add_nftables(&ctx, &mut section, None);

        assert!(section.checks[..3].iter().all(|row| row.optional_missing));
        assert!(section.checks[3..].iter().all(|row| !row.optional_missing));
    }

    #[test]
    fn ufw_requires_an_exact_successful_status_header() {
        assert_eq!(
            parse_ufw_status("Status: active\nDefault: deny (incoming), allow (outgoing)\n"),
            UfwState::Active {
                incoming: InputPolicy::Deny,
                listed_exceptions: false,
            }
        );
        assert_eq!(parse_ufw_status("Status: inactive\n"), UfwState::Inactive);
        assert_eq!(
            parse_ufw_status("Status: active-ish\nDefault: deny (incoming)\n"),
            UfwState::Unknown
        );
        assert_eq!(
            parse_ufw_status("Status: active\nStatus: inactive\n"),
            UfwState::Unknown
        );
    }

    #[test]
    fn active_ufw_without_default_policy_is_not_a_pass() {
        assert_eq!(
            parse_ufw_status("Status: active\nTo Action From\n22/tcp ALLOW IN Anywhere\n"),
            UfwState::Active {
                incoming: InputPolicy::Unverified,
                listed_exceptions: true,
            }
        );
    }

    #[test]
    fn ipv6_only_ufw_exception_qualifies_the_consumer_row() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let with_ipv6_exception = inspect_ufw(&completed_output(
            b"Status: active\nDefault: deny (incoming), allow (outgoing)\nTo Action From\n22/tcp (v6) ALLOW IN Anywhere (v6)\n"
                .to_vec(),
        ));
        let without_exception = inspect_ufw(&completed_output(
            b"Status: active\nDefault: deny (incoming), allow (outgoing)\n".to_vec(),
        ));

        let mut qualified = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_ufw(
            &ctx,
            &mut qualified,
            with_ipv6_exception,
            false,
            false,
            || false,
        );
        let qualified = qualified.checks.pop().expect("qualified UFW row");

        let mut unqualified = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_ufw(
            &ctx,
            &mut unqualified,
            without_exception,
            false,
            false,
            || false,
        );
        let unqualified = unqualified.checks.pop().expect("unqualified UFW row");

        assert_eq!(qualified.status, AuditStatus::Pass);
        assert_eq!(unqualified.status, AuditStatus::Pass);
        assert_ne!(qualified.detail, unqualified.detail);
    }

    #[test]
    fn raw_control_or_invalid_utf8_output_cannot_be_repaired_into_firewall_evidence() {
        let ufw = completed_output(
            b"Status: ac\0tive\nDefault: deny (incoming), allow (outgoing)\n".to_vec(),
        );
        assert_eq!(inspect_ufw(&ufw), UfwState::Unknown);

        let mut nft = br#"{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}}]}"#.to_vec();
        nft.push(0);
        assert!(inspect_nft(&completed_output(nft)).is_none());

        let invalid_utf8 = completed_output(b"Status: active\n\xff".to_vec());
        assert_eq!(inspect_ufw(&invalid_utf8), UfwState::Unknown);
    }

    #[test]
    fn firewalld_bus_owner_requires_the_verified_boolean_shape() {
        assert_eq!(
            parse_firewalld_owner(r#"{"type":"b","data":[true]}"#),
            FirewalldOwner::Present
        );
        assert_eq!(
            parse_firewalld_owner(r#"{"type":"b","data":[false]}"#),
            FirewalldOwner::Absent
        );
        assert_eq!(
            parse_firewalld_owner(r#"{"type":"b","data":true}"#),
            FirewalldOwner::Unknown
        );
        assert_eq!(
            parse_firewalld_owner(r#"{"type":"s","data":["true"]}"#),
            FirewalldOwner::Unknown
        );
    }

    #[test]
    fn overlap_is_only_a_potential_manager_warning() {
        let active = UfwState::Active {
            incoming: InputPolicy::Deny,
            listed_exceptions: false,
        };
        assert!(manager_overlap(active, FirewalldOwner::Present));
        assert!(!manager_overlap(
            UfwState::Inactive,
            FirewalldOwner::Present
        ));
        assert!(!manager_overlap(active, FirewalldOwner::Absent));
    }

    #[test]
    fn active_manager_picks_exactly_one_backend_or_flags_the_unclear_cases() {
        let active = UfwState::Active {
            incoming: InputPolicy::Deny,
            listed_exceptions: false,
        };
        // None active: no protection at all.
        assert_eq!(
            active_manager(UfwState::Inactive, FirewalldOwner::Absent, false),
            ActiveManager::None
        );
        // UFW only.
        assert_eq!(
            active_manager(active, FirewalldOwner::Absent, false),
            ActiveManager::Ufw
        );
        // Firewalld only.
        assert_eq!(
            active_manager(UfwState::Inactive, FirewalldOwner::Present, false),
            ActiveManager::Firewalld
        );
        // Both active.
        assert_eq!(
            active_manager(active, FirewalldOwner::Present, false),
            ActiveManager::Both
        );
        // Unknown: neither backend could be verified.
        assert_eq!(
            active_manager(UfwState::Unknown, FirewalldOwner::Absent, false),
            ActiveManager::Unknown
        );
        assert_eq!(
            active_manager(UfwState::Unknown, FirewalldOwner::Unknown, false),
            ActiveManager::Unknown
        );
        assert_eq!(
            active_manager(UfwState::Inactive, FirewalldOwner::Unknown, false),
            ActiveManager::Unknown
        );
    }

    #[test]
    fn active_manager_trusts_the_unprivileged_ufw_service_signal_when_status_is_unreadable() {
        // `ufw status` requires root, but systemd/ufw.conf still confirm UFW is on.
        assert_eq!(
            active_manager(UfwState::Unknown, FirewalldOwner::Absent, true),
            ActiveManager::Ufw
        );
        assert_eq!(
            active_manager(UfwState::Unknown, FirewalldOwner::Unknown, true),
            ActiveManager::Ufw
        );
        // Firewalld's D-Bus ownership is itself an unprivileged signal and still wins.
        assert_eq!(
            active_manager(UfwState::Unknown, FirewalldOwner::Present, true),
            ActiveManager::Firewalld
        );
    }

    #[test]
    fn add_active_firewall_produces_one_essential_row_per_case() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let active = UfwState::Active {
            incoming: InputPolicy::Deny,
            listed_exceptions: false,
        };
        let cases = [
            (
                UfwState::Inactive,
                FirewalldOwner::Absent,
                AuditStatus::Warning,
            ),
            (active, FirewalldOwner::Absent, AuditStatus::Pass),
            (
                UfwState::Inactive,
                FirewalldOwner::Present,
                AuditStatus::Pass,
            ),
            (active, FirewalldOwner::Present, AuditStatus::Warning),
            (
                UfwState::Unknown,
                FirewalldOwner::Absent,
                AuditStatus::Unknown,
            ),
        ];
        for (ufw, firewalld, expected) in cases {
            let mut section = AuditSection::new(
                &ctx,
                AuditCategory::Firewall,
                "Firewall",
                "security-medium-symbolic",
            );
            add_active_firewall(&ctx, &mut section, ufw, firewalld, false);
            assert_eq!(section.checks.len(), 1);
            assert!(section.checks[0].essential);
            assert_eq!(section.checks[0].status, expected);
        }
    }

    /// Mint-style host: `systemctl is-active ufw` (or ufw.conf) confirms UFW
    /// is on, but `ufw status` itself cannot be read without root. The
    /// Firewall essential row must report UFW as active, not "unclear".
    #[test]
    fn essential_firewall_row_trusts_ufw_service_signal_when_status_is_unreadable() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let mut section = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_active_firewall(
            &ctx,
            &mut section,
            UfwState::Unknown,
            FirewalldOwner::Absent,
            true,
        );
        assert_eq!(section.checks.len(), 1);
        assert!(section.checks[0].essential);
        assert_eq!(section.checks[0].status, AuditStatus::Pass);

        let mut unsignaled = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_active_firewall(
            &ctx,
            &mut unsignaled,
            UfwState::Unknown,
            FirewalldOwner::Absent,
            false,
        );
        assert_eq!(unsignaled.checks[0].status, AuditStatus::Unknown);
    }

    /// Same unreadable-without-root scenario, but for the detailed "UFW
    /// Firewall" row: it must still offer the administrator-access check for
    /// the (still unverified) default policy.
    #[test]
    fn ufw_detail_row_reports_active_but_keeps_the_admin_check_for_default_policy() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let mut section = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_ufw(&ctx, &mut section, UfwState::Unknown, false, true, || true);
        assert_eq!(section.checks[0].status, AuditStatus::Pass);
        assert_eq!(
            section.checks[0].launch_command.as_deref(),
            Some("__ufw_status__")
        );
    }

    #[test]
    fn inactive_ufw_does_not_warn_when_firewalld_is_protecting_the_system() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        let mut protected = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_ufw(
            &ctx,
            &mut protected,
            UfwState::Inactive,
            true,
            false,
            || false,
        );
        assert_eq!(protected.checks[0].status, AuditStatus::Pass);

        let mut unprotected = AuditSection::new(
            &ctx,
            AuditCategory::Firewall,
            "Firewall",
            "security-medium-symbolic",
        );
        add_ufw(
            &ctx,
            &mut unprotected,
            UfwState::Inactive,
            false,
            false,
            || false,
        );
        assert_eq!(unprotected.checks[0].status, AuditStatus::Warning);
    }

    #[test]
    fn nft_ignores_nat_forward_named_input_and_dormant_chains() {
        let assessment = parse_nft_ruleset(
            r#"{"nftables":[
                {"table":{"family":"ip","name":"filter"}},
                {"table":{"family":"ip","name":"sleep","flags":["dormant"]}},
                {"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","policy":"accept"}},
                {"chain":{"family":"ip","table":"filter","name":"forward","type":"filter","hook":"forward","policy":"accept"}},
                {"chain":{"family":"ip","table":"filter","name":"input","policy":"drop"}},
                {"chain":{"family":"ip","table":"sleep","name":"sleeping","type":"filter","hook":"input","policy":"drop"}},
                {"chain":{"family":"ip","table":"filter","name":"live","type":"filter","hook":"input","prio":0,"policy":"drop"}}
            ]}"#,
        )
        .expect("valid nft JSON");
        assert_eq!(assessment.ipv4, FamilyEvidence::Restrictive);
        assert_eq!(assessment.ipv6, FamilyEvidence::Absent);
    }

    #[test]
    fn nft_complete_inet_base_chain_covers_both_families() {
        let ruleset = r#"{"nftables":[
            {"table":{"family":"inet","name":"filter"}},
            {"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}}
        ]}"#;
        let assessment = parse_nft_ruleset(ruleset).expect("complete nft base chain");
        assert_eq!(assessment.ipv4, FamilyEvidence::Restrictive);
        assert_eq!(assessment.ipv6, FamilyEvidence::Restrictive);

        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        assert_eq!(
            nft_consumer_status(
                &ctx,
                inspect_nft(&completed_output(ruleset.as_bytes().to_vec()))
            ),
            AuditStatus::Pass
        );
    }

    #[test]
    fn nft_incomplete_base_chain_evidence_is_unknown_to_consumers() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        for ruleset in [
            r#"{"nftables":[{"chain":{"family":"inet","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}"#,
            r#"{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}"#,
            r#"{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}"#,
            r#"{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","policy":"drop"}}]}"#,
            r#"{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"reject"}}]}"#,
            r#"{"nftables":[{"table":{"family":"inet","name":"filter"}},{"chain":{"family":"inet","table":"filter","name":"valid","type":"filter","hook":"input","prio":0,"policy":"drop"}},{"chain":{"family":"inet","table":"filter","name":"invalid","type":"filter","hook":"input","policy":"drop"}}]}"#,
        ] {
            let assessment = inspect_nft(&completed_output(ruleset.as_bytes().to_vec()));
            assert_eq!(
                nft_consumer_status(&ctx, assessment),
                AuditStatus::Unknown,
                "incomplete base-chain evidence must not be reported as protected"
            );
        }
    }

    #[test]
    fn nft_malformed_or_single_family_evidence_never_claims_full_coverage() {
        let temp = TempDir::new().expect("create temporary context root");
        let ctx = test_context(&temp);
        assert_eq!(
            nft_consumer_status(&ctx, inspect_nft(&completed_output(b"not json".to_vec()))),
            AuditStatus::Unknown
        );
        assert_eq!(
            nft_consumer_status(
                &ctx,
                inspect_nft(&completed_output(
                    br#"{"nftables":[{"chain":"malformed"}]}"#.to_vec()
                ))
            ),
            AuditStatus::Unknown
        );
        let single = NativeAssessment {
            ipv4: FamilyEvidence::Restrictive,
            ipv6: FamilyEvidence::Absent,
        };
        assert_ne!(
            nft_consumer_status(&ctx, Some(single)),
            AuditStatus::Pass,
            "single-family evidence cannot establish IPv4 and IPv6 coverage"
        );
    }

    #[test]
    fn iptables_requires_a_complete_filter_table_and_a_valid_input_policy() {
        assert_eq!(
            parse_iptables_save("*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\nCOMMIT\n"),
            Some(FamilyEvidence::Restrictive)
        );
        assert_eq!(
            parse_iptables_save("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\nCOMMIT\n"),
            Some(FamilyEvidence::Permissive)
        );
        assert_eq!(
            parse_iptables_save(
                "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n*filter\n:FORWARD DROP [0:0]\nCOMMIT\n"
            ),
            None
        );
        assert_eq!(parse_iptables_save("*filter\n:INPUT DROP [0:0]\n"), None);
        assert_eq!(
            parse_iptables_save("*filter\n:INPUT REJECT [0:0]\nCOMMIT\n"),
            None
        );
        assert_eq!(
            parse_iptables_save("*filter\n:INPUT DROP [0:0]\n:INPUT DROP [0:0]\nCOMMIT\n"),
            None
        );
        let ipv4 = parse_iptables_save("*filter\n:INPUT DROP [0:0]\nCOMMIT\n");
        let ipv6 = parse_iptables_save("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n");
        assert_eq!(ipv4, Some(FamilyEvidence::Restrictive));
        assert_eq!(ipv6, Some(FamilyEvidence::Permissive));
    }
    #[test]
    fn incomplete_probe_evidence_is_not_accepted() {
        assert!(!probe_is_usable(Some(1), false, false, false));
        assert!(!probe_is_usable(Some(0), true, false, false));
        assert!(!probe_is_usable(Some(0), false, true, false));
        assert!(!probe_is_usable(Some(0), false, false, true));
        assert!(probe_is_usable(Some(0), false, false, false));
    }

    #[test]
    fn systemctl_reports_active_requires_an_exact_unprivileged_active_result() {
        assert!(systemctl_reports_active(&completed_output(
            b"active\n".to_vec()
        )));
        assert!(!systemctl_reports_active(&completed_output(
            b"inactive\n".to_vec()
        )));
        let mut failed = completed_output(b"active\n".to_vec());
        failed.code = Some(3);
        assert!(!systemctl_reports_active(&failed));
    }

    #[test]
    fn ufw_conf_reports_enabled_requires_an_exact_enabled_line() {
        assert!(ufw_conf_reports_enabled("ENABLED=yes\nLOGLEVEL=low\n"));
        assert!(!ufw_conf_reports_enabled("ENABLED=no\n"));
        assert!(!ufw_conf_reports_enabled("# ENABLED=yes\n"));
        assert!(!ufw_conf_reports_enabled(""));
    }

    #[test]
    fn plasma_package_inventory_accepts_held_installs_only_with_ok_installed_state() {
        assert!(dpkg_status_installed(
            "Package: plasma-firewall\nStatus: hold ok installed\n"
        ));
        assert!(dpkg_status_installed(
            "Package: plasma-firewall\nStatus: install ok installed\n"
        ));
        assert!(!dpkg_status_installed(
            "Package: plasma-firewall\nStatus: deinstall ok config-files\n"
        ));
        assert!(!dpkg_status_installed(
            "Package: plasma-firewall\nStatus: install reinstreq installed\n"
        ));
        assert!(!dpkg_status_installed("Status: install ok\n"));
    }
}
