use super::{overall_status, AuditSection, AuditStatus};
use crate::common::{atomic_write, now_iso, Context};
use crate::AppResult;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const FILE_NAME: &str = "audit_acknowledgements.json";

#[derive(Deserialize, Serialize)]
struct Acknowledgement {
    fingerprint: String,
    acknowledged_at: String,
}

type Records = BTreeMap<String, Acknowledgement>;

// Lock the read-modify-write transaction across contexts and processes. Atomic
// replacement alone would allow a scan to overwrite a concurrent user action.
fn update<T>(
    ctx: &Context,
    operation: impl FnOnce(&mut Records) -> AppResult<(T, bool)>,
) -> AppResult<T> {
    fs::create_dir_all(&ctx.paths.config_dir).map_err(|error| error.to_string())?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(ctx.paths.config_dir.join("audit_acknowledgements.lock"))
        .map_err(|error| format!("Failed to open audit acknowledgements lock: {error}"))?;
    lock.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| error.to_string())?;
    lock.lock_exclusive()
        .map_err(|error| format!("Failed to lock audit acknowledgements: {error}"))?;
    let path = ctx.paths.config_dir.join(FILE_NAME);
    let mut records = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<Records>(&bytes)
            .map_err(|error| format!("Failed to parse audit acknowledgements: {error}"))?,
        Err(error) if error.kind() == ErrorKind::NotFound => Records::new(),
        Err(error) => return Err(format!("Failed to read audit acknowledgements: {error}")),
    };
    let (result, changed) = operation(&mut records)?;
    if changed {
        let bytes = serde_json::to_vec_pretty(&records).map_err(|error| error.to_string())?;
        atomic_write(&path, &bytes, 0o600)?;
    }
    Ok(result)
}

/// Marks checks whose acknowledged result is unchanged and forgets
/// acknowledgements once the check fails or warns for another reason. A pass,
/// an unknown or a skipped result keeps them: a quick check without
/// administrator rights must not undo consent given to a privileged result.
/// A missing, unreadable or corrupt
/// store never aborts the audit: every check is then reported as outstanding
/// and the store is left untouched for the user to repair.
pub(super) fn apply(ctx: &Context, section: &mut AuditSection) {
    mark(ctx, section, true);
}

/// Marks acknowledged checks in a stored report without forgetting any
/// acknowledgement: an old report must not drop consent for a newer result.
pub(super) fn apply_stored(ctx: &Context, section: &mut AuditSection) {
    mark(ctx, section, false);
}

fn mark(ctx: &Context, section: &mut AuditSection, prune: bool) {
    for check in &mut section.checks {
        // Recompute after construction so later changes are covered.
        check.fingerprint = check.result_fingerprint();
        check.acknowledged = false;
    }
    let result = update(ctx, |records| {
        let mut changed = false;
        for check in &mut section.checks {
            let key = record_key(&check.id);
            let record = records.get_mut(key);
            let legacy = !check.previous_result
                && record.as_ref().is_some_and(|record| {
                    record.fingerprint != check.fingerprint
                        && check.matches_legacy_fingerprint(&record.fingerprint)
                });
            // Only warnings can be acknowledged; the frontend is not trusted
            // to have offered the action on a warning row.
            check.acknowledged = check.status == AuditStatus::Warning
                && record
                    .as_ref()
                    .is_some_and(|record| legacy || record.fingerprint == check.fingerprint);
            if let Some(record) = record.filter(|_| check.acknowledged && legacy) {
                // Keep consent given before the detail text left the
                // fingerprint, in the current format from now on.
                record.fingerprint.clone_from(&check.fingerprint);
                changed = true;
            }
            // A verified result replaces the record; an unverified one
            // (unknown, skipped, an unverified pass or a scan that timed out)
            // says nothing about the earlier warning.
            let replaced = match check.status {
                AuditStatus::Pass => check.cause != super::UNVERIFIED_CAUSE,
                AuditStatus::Warning | AuditStatus::Fail => {
                    check.cause != super::last_report::TIMEOUT_CAUSE
                }
                AuditStatus::Unknown | AuditStatus::Skipped | AuditStatus::Checking => false,
            };
            // A saved earlier result is not a new one and never replaces it.
            if prune
                && replaced
                && !check.previous_result
                && !check.acknowledged
                && records.remove(key).is_some()
            {
                changed = true;
            }
        }
        Ok(((), changed))
    });
    if let Err(error) = result {
        for check in &mut section.checks {
            check.acknowledged = false;
        }
        let _ = crate::logs::write_debug(
            ctx,
            "WARNING",
            "clamui-core.audit",
            &format!("Audit acknowledgements were not applied: {error}"),
        );
    }
    section.overall_status = overall_status(&section.checks);
}

/// The record a check's acknowledgement is stored under. The saved earlier
/// UFW result shares its record with the UFW check, so consent given to
/// either carries over and a new check with administrator access decides.
fn record_key(id: &str) -> &str {
    if id == super::firewall::PREVIOUS_UFW_ID {
        "ufw"
    } else {
        id
    }
}

pub(super) fn dispatch(ctx: &Context, action: &str, args: &Value) -> AppResult<Value> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 8192
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
        .map(record_key)
        .ok_or_else(|| "Audit acknowledgement requires a snake_case id".to_owned())?;
    let fingerprint = if action == "acknowledge" {
        Some(
            args.get("fingerprint")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 131_072)
                .ok_or_else(|| {
                    "Audit acknowledgement requires a nonempty fingerprint".to_owned()
                })?,
        )
    } else {
        None
    };
    update(ctx, |records| {
        let changed = if let Some(fingerprint) = fingerprint {
            records.insert(
                id.to_owned(),
                Acknowledgement {
                    fingerprint: fingerprint.to_owned(),
                    acknowledged_at: now_iso(),
                },
            );
            true
        } else {
            records.remove(id).is_some()
        };
        Ok((json!({"acknowledged": fingerprint.is_some()}), changed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{self, AuditCategory, AuditCheck, AuditStatus};
    use crate::common::Paths;
    use tempfile::TempDir;

    fn context(temp: &TempDir) -> Context {
        Context::with_paths(Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config"),
            data_dir: temp.path().join("data"),
        })
        .expect("test context")
    }

    fn section(ctx: &Context, status: AuditStatus, detail: &str) -> AuditSection {
        let mut section = AuditSection::new(ctx, AuditCategory::Firewall, "Firewall", "firewall");
        let mut row = AuditCheck::new("firewall", "Firewall".into(), status, detail.into());
        row.essential = true;
        section.push(row);
        section
    }

    fn acknowledge(ctx: &Context, section: &AuditSection) {
        assert_eq!(
            audit::dispatch(
                ctx,
                "acknowledge",
                json!({
                    "id": section.checks[0].id,
                    "fingerprint": section.checks[0].fingerprint,
                })
            )
            .expect("acknowledge"),
            json!({"acknowledged": true})
        );
    }

    #[test]
    fn acknowledgement_survives_reload_and_revoke_round_trip() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        let mut report = section(&ctx, AuditStatus::Warning, "Disabled");
        acknowledge(&ctx, &report);
        let reloaded = context(&temp);
        apply(&reloaded, &mut report);
        assert!(report.checks[0].acknowledged);
        assert_eq!(report.overall_status, AuditStatus::Pass);
        let path = ctx.paths.config_dir.join(FILE_NAME);
        assert_eq!(
            fs::metadata(&path).expect("metadata").permissions().mode() & 0o777,
            0o600
        );
        let records: Records =
            serde_json::from_slice(&fs::read(path).expect("records")).expect("JSON");
        assert!(!records["firewall"].acknowledged_at.is_empty());
        for _ in 0..2 {
            assert_eq!(
                audit::dispatch(&reloaded, "revoke", json!({"id": "firewall"})).expect("revoke"),
                json!({"acknowledged": false})
            );
        }
        apply(&context(&temp), &mut report);
        assert!(!report.checks[0].acknowledged);
        assert_eq!(report.overall_status, AuditStatus::Warning);
    }

    #[test]
    fn a_failure_or_another_warning_clears_the_record() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        for (status, cause) in [(AuditStatus::Fail, ""), (AuditStatus::Warning, "other")] {
            let mut original = section(&ctx, AuditStatus::Warning, "Disabled");
            acknowledge(&ctx, &original);
            let mut changed = section(&ctx, status, "Disabled");
            changed.checks[0] = changed.checks[0].clone().with_cause(cause);
            apply(&ctx, &mut changed);
            assert!(!changed.checks[0].acknowledged);
            let records: Records = serde_json::from_slice(
                &fs::read(ctx.paths.config_dir.join(FILE_NAME)).expect("records"),
            )
            .expect("JSON");
            assert!(records.is_empty());
            apply(&context(&temp), &mut original);
            assert!(!original.checks[0].acknowledged);
        }
    }

    #[test]
    fn a_pass_drops_the_record_and_an_unverified_result_keeps_it() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        let mut original = section(&ctx, AuditStatus::Warning, "Disabled");
        acknowledge(&ctx, &original);
        for status in [AuditStatus::Unknown, AuditStatus::Skipped] {
            let mut later = section(&ctx, status, "Could not be checked");
            apply(&ctx, &mut later);
            assert!(!later.checks[0].acknowledged, "{status:?}");
        }
        apply(&context(&temp), &mut original);
        assert!(original.checks[0].acknowledged);
        let mut unverified = section(&ctx, AuditStatus::Pass, "Service active");
        unverified.checks[0].cause = audit::UNVERIFIED_CAUSE.to_owned();
        apply(&ctx, &mut unverified);
        apply(&context(&temp), &mut original);
        assert!(original.checks[0].acknowledged);
        let mut timed_out = section(&ctx, AuditStatus::Fail, "Timed out");
        timed_out.checks[0] = timed_out.checks[0]
            .clone()
            .with_cause(audit::last_report::TIMEOUT_CAUSE);
        apply(&ctx, &mut timed_out);
        apply(&context(&temp), &mut original);
        assert!(original.checks[0].acknowledged);
        // A verified pass ends the warning; when it returns, it is new.
        let mut fixed = section(&ctx, AuditStatus::Pass, "Enabled");
        apply(&ctx, &mut fixed);
        apply(&context(&temp), &mut original);
        assert!(!original.checks[0].acknowledged);
    }

    #[test]
    fn a_new_detail_text_keeps_the_acknowledgement() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        let original = section(&ctx, AuditStatus::Warning, "Database is 3 days old");
        acknowledge(&ctx, &original);
        // New numbers, new wording after an update or another language must
        // not ask the user to confirm the same result again.
        for detail in ["Database is 4 days old", "Die Datenbank ist 4 Tage alt"] {
            let mut later = section(&context(&temp), AuditStatus::Warning, detail);
            apply(&context(&temp), &mut later);
            assert!(later.checks[0].acknowledged, "{detail}");
            assert_eq!(later.overall_status, AuditStatus::Pass);
        }
    }

    fn store_records(ctx: &Context, records: Value) {
        fs::create_dir_all(&ctx.paths.config_dir).expect("config directory");
        fs::write(
            ctx.paths.config_dir.join(FILE_NAME),
            serde_json::to_vec(&records).expect("JSON"),
        )
        .expect("records fixture");
    }

    #[test]
    fn acknowledgements_from_earlier_versions_are_kept_and_migrated() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        let legacy = json!(["warning", "Database is 3 days old"]).to_string();
        store_records(
            &ctx,
            json!({"firewall": {"fingerprint": legacy, "acknowledged_at": "2026-12-01T10:00:00Z"}}),
        );
        let mut report = section(&ctx, AuditStatus::Warning, "Database is 9 days old");
        apply(&ctx, &mut report);
        assert!(report.checks[0].acknowledged);
        let records: Records = serde_json::from_slice(
            &fs::read(ctx.paths.config_dir.join(FILE_NAME)).expect("records"),
        )
        .expect("JSON");
        assert_eq!(
            records["firewall"].fingerprint,
            report.checks[0].fingerprint
        );
        assert_eq!(records["firewall"].acknowledged_at, "2026-12-01T10:00:00Z");
        apply(&context(&temp), &mut report);
        assert!(report.checks[0].acknowledged);
    }

    #[test]
    fn earlier_acknowledgements_migrate_only_for_the_same_cause() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        for (stored, migrated) in [
            ("UFW reports inactive.", true),
            ("Incoming allowed.", false),
        ] {
            store_records(
                &ctx,
                json!({"firewall": {"fingerprint": json!(["warning", stored]).to_string(), "acknowledged_at": "2026-12-01T10:00:00Z"}}),
            );
            let mut report =
                AuditSection::new(&ctx, AuditCategory::Firewall, "Firewall", "firewall");
            report.push(
                AuditCheck::new(
                    "firewall",
                    "Firewall".into(),
                    AuditStatus::Warning,
                    "UFW reports inactive.".into(),
                )
                .with_cause("inactive"),
            );
            apply(&ctx, &mut report);
            assert_eq!(report.checks[0].acknowledged, migrated, "{stored}");
        }
    }

    #[test]
    fn earlier_acknowledgements_of_another_result_are_not_migrated() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        for legacy in [
            json!(["fail", "Disabled"]).to_string(),
            json!(["warning"]).to_string(),
            json!(["warning", "Disabled", ["tcp"]]).to_string(),
            json!(["v2", "fail"]).to_string(),
            "not json".to_owned(),
        ] {
            store_records(
                &ctx,
                json!({"firewall": {"fingerprint": legacy, "acknowledged_at": "2026-12-01T10:00:00Z"}}),
            );
            let mut report = section(&ctx, AuditStatus::Warning, "Disabled");
            apply(&ctx, &mut report);
            assert!(!report.checks[0].acknowledged, "{legacy}");
        }
    }

    #[test]
    fn partial_report_preserves_other_sections_and_corrupt_records_are_not_overwritten() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        let mut report = section(&ctx, AuditStatus::Warning, "Disabled");
        acknowledge(&ctx, &report);
        let mut other = section(&ctx, AuditStatus::Warning, "Other");
        other.checks[0].id = "ssh_hardening".into();
        apply(&ctx, &mut other);
        apply(&ctx, &mut report);
        assert!(report.checks[0].acknowledged);
        let path = ctx.paths.config_dir.join(FILE_NAME);
        fs::write(&path, b"invalid").expect("corrupt fixture");
        assert!(audit::dispatch(&ctx, "revoke", json!({"id": "firewall"})).is_err());
        assert_eq!(fs::read(&path).expect("read corrupt fixture"), b"invalid");
        // A corrupt store must not abort the audit: the result stays
        // outstanding and the file is left for the user to repair.
        apply(&ctx, &mut report);
        assert!(!report.checks[0].acknowledged);
        assert_eq!(report.overall_status, AuditStatus::Warning);
        assert_eq!(fs::read(&path).expect("read corrupt fixture"), b"invalid");
    }

    #[test]
    fn only_warnings_honor_a_matching_acknowledgement() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        for status in [AuditStatus::Fail, AuditStatus::Unknown, AuditStatus::Pass] {
            let mut report = section(&ctx, status, "Disabled");
            // The fingerprint is client-supplied, so a forged request can
            // match a non-warning result exactly.
            apply(&ctx, &mut report);
            acknowledge(&ctx, &report);
            apply(&ctx, &mut report);
            assert!(!report.checks[0].acknowledged, "{status:?}");
            assert_eq!(report.overall_status, status);
        }
    }

    #[test]
    fn dispatch_rejects_invalid_arguments_without_creating_records() {
        let temp = TempDir::new().expect("temporary directory");
        let ctx = context(&temp);
        for args in [
            json!({}),
            json!({"id": "../audit"}),
            json!({"id": ""}),
            json!({"id": 1}),
            json!({"id": "firewall"}),
            json!({"id": "firewall", "fingerprint": ""}),
            json!({"id": "firewall", "fingerprint": false}),
        ] {
            assert!(audit::dispatch(&ctx, "acknowledge", args).is_err());
        }
        assert!(!ctx.paths.config_dir.join(FILE_NAME).exists());
    }
}
