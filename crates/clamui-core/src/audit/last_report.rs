//! Keeps the most recent deep scan results, so the page can show them again
//! after a restart instead of losing the scans the user ran by hand. The quick
//! checks run again each time the page opens and are not stored.

use super::{acknowledgements, AuditReport, AuditSection, AuditStatus};
use crate::common::{atomic_write, Context};
use crate::AppResult;
use std::fs;
use std::io::ErrorKind;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const FILE_NAME: &str = "audit_deep_scans.json";

/// Cause of a deep scan row that hit its time limit. Such a scan did not
/// finish, so it keeps the earlier result like a cancelled one.
pub(super) const TIMEOUT_CAUSE: &str = "timeout";

// Serializes the read-merge-write of the stored report within this process.
static STORE_LOCK: Mutex<()> = Mutex::new(());

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or_default()
}

fn read(ctx: &Context) -> AppResult<Option<AuditReport>> {
    match fs::read(ctx.paths.data_dir.join(FILE_NAME)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| format!("Failed to parse the last audit report: {error}")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("Failed to read the last audit report: {error}")),
    }
}

/// Stores `sections` in the last report, replacing sections of the same
/// category and keeping the others, such as an earlier deep scan.
fn merge(ctx: &Context, sections: &[AuditSection]) -> AppResult<()> {
    let _guard = STORE_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    // An unreadable earlier report is replaced rather than blocking new results.
    let mut report = read(ctx).ok().flatten().unwrap_or(AuditReport {
        sections: Vec::new(),
        timestamp: 0.0,
    });
    for section in sections {
        report
            .sections
            .retain(|stored| stored.category != section.category);
        report.sections.push(section.clone());
    }
    report.timestamp = now();
    let bytes = serde_json::to_vec(&report).map_err(|error| error.to_string())?;
    fs::create_dir_all(&ctx.paths.data_dir).map_err(|error| error.to_string())?;
    atomic_write(&ctx.paths.data_dir.join(FILE_NAME), &bytes, 0o600)
}

/// Stores new results. A scan that was cancelled or could not run keeps the
/// earlier result, and failing to store never fails the audit itself.
pub(super) fn store(ctx: &Context, sections: &[AuditSection]) {
    let sections = sections
        .iter()
        .filter(|section| {
            section.checks.iter().any(|check| {
                !matches!(check.status, AuditStatus::Unknown | AuditStatus::Skipped)
                    && check.cause != TIMEOUT_CAUSE
            })
        })
        .cloned()
        .collect::<Vec<_>>();
    if sections.is_empty() {
        return;
    }
    let sections = sections.as_slice();
    if let Err(error) = merge(ctx, sections) {
        let _ = crate::logs::write_debug(
            ctx,
            "WARNING",
            "clamui-core.audit",
            &format!("The last audit report was not saved: {error}"),
        );
    }
}

/// The last stored report with the current acknowledgements, or `None` when
/// no audit ran yet or the stored report cannot be read.
pub(super) fn load(ctx: &Context) -> Option<AuditReport> {
    let mut report = match read(ctx) {
        Ok(report) => report?,
        Err(error) => {
            let _ = crate::logs::write_debug(ctx, "WARNING", "clamui-core.audit", &error);
            return None;
        }
    };
    for section in &mut report.sections {
        acknowledgements::apply_stored(ctx, section);
    }
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{self, AuditCategory, AuditCheck};
    use crate::common::Paths;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn context(temp: &TempDir) -> Context {
        Context::with_paths(Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config"),
            data_dir: temp.path().join("data"),
        })
        .expect("test context")
    }

    fn section(ctx: &Context, category: AuditCategory, id: &str, detail: &str) -> AuditSection {
        let mut section = AuditSection::new(ctx, category, "Title", "icon");
        section.push(AuditCheck::new(
            id,
            "Check".into(),
            AuditStatus::Warning,
            detail.into(),
        ));
        section
    }

    #[test]
    fn nothing_is_shown_before_the_first_audit_or_for_a_corrupt_report() {
        let temp = TempDir::new().unwrap();
        let ctx = context(&temp);
        assert_eq!(
            audit::dispatch(&ctx, "last", json!({})).unwrap(),
            json!(null)
        );
        fs::create_dir_all(&ctx.paths.data_dir).unwrap();
        fs::write(ctx.paths.data_dir.join(FILE_NAME), b"invalid").unwrap();
        assert_eq!(
            audit::dispatch(&ctx, "last", json!({})).unwrap(),
            json!(null)
        );
        // New results replace a report that can no longer be read.
        store(
            &ctx,
            &[section(&ctx, AuditCategory::Firewall, "ufw", "Off")],
        );
        assert_eq!(load(&ctx).unwrap().sections.len(), 1);
    }

    #[test]
    fn a_scan_that_could_not_run_keeps_the_earlier_result() {
        let temp = TempDir::new().unwrap();
        let ctx = context(&temp);
        store(
            &ctx,
            &[section(
                &ctx,
                AuditCategory::DeepScanLynis,
                "lynis",
                "Score: 60/100",
            )],
        );
        for status in [AuditStatus::Unknown, AuditStatus::Skipped] {
            let mut cancelled = section(&ctx, AuditCategory::DeepScanLynis, "lynis", "Cancelled");
            cancelled.checks[0].status = status;
            store(&ctx, &[cancelled]);
        }
        let mut timed_out = section(&ctx, AuditCategory::DeepScanLynis, "lynis", "Timed out");
        timed_out.checks[0] = timed_out.checks[0].clone().with_cause(TIMEOUT_CAUSE);
        timed_out.checks[0].status = AuditStatus::Fail;
        store(&ctx, &[timed_out]);
        assert_eq!(
            load(&ctx).unwrap().sections[0].checks[0].detail,
            "Score: 60/100"
        );
    }

    #[test]
    fn new_sections_replace_their_category_and_keep_the_others() {
        let temp = TempDir::new().unwrap();
        let ctx = context(&temp);
        store(
            &ctx,
            &[
                section(&ctx, AuditCategory::Firewall, "ufw", "Old"),
                section(&ctx, AuditCategory::DeepScanLynis, "lynis", "Score: 60/100"),
            ],
        );
        store(
            &ctx,
            &[section(&ctx, AuditCategory::Firewall, "ufw", "New")],
        );
        let report = load(&context(&temp)).unwrap();
        assert!(report.timestamp > 0.0);
        let details = report
            .sections
            .iter()
            .map(|section| (section.category, section.checks[0].detail.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            details,
            [
                (AuditCategory::DeepScanLynis, "Score: 60/100"),
                (AuditCategory::Firewall, "New"),
            ]
        );
        let path = ctx.paths.data_dir.join(FILE_NAME);
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn a_stored_report_shows_current_acknowledgements_without_dropping_them() {
        let temp = TempDir::new().unwrap();
        let ctx = context(&temp);
        let lynis = section(&ctx, AuditCategory::DeepScanLynis, "lynis", "Score: 60/100");
        store(&ctx, std::slice::from_ref(&lynis));
        audit::dispatch(
            &ctx,
            "acknowledge",
            json!({"id": "lynis", "fingerprint": lynis.checks[0].fingerprint}),
        )
        .unwrap();
        let shown = audit::dispatch(&context(&temp), "last", json!({})).unwrap();
        assert_eq!(
            shown["sections"][0]["checks"][0]["acknowledged"],
            json!(true)
        );
        assert_eq!(shown["sections"][0]["overall_status"], json!("pass"));

        // A stored result that no longer matches is shown as outstanding but
        // must not remove the acknowledgement of the newer result.
        let mut failed = lynis.clone();
        failed.checks[0].status = AuditStatus::Fail;
        store(&ctx, &[failed]);
        let shown = load(&ctx).unwrap();
        assert!(!shown.sections[0].checks[0].acknowledged);
        let mut current = lynis;
        acknowledgements::apply(&ctx, &mut current);
        assert!(current.checks[0].acknowledged);
    }
}
