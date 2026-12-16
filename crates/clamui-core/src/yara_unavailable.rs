//! Stand-in for builds without the `yara` feature: the engine reports itself
//! as unavailable and never runs.

use crate::{AppResult, Context};
use serde_json::{json, Value};

const UNAVAILABLE: &str = "This build of ClamUI does not include the YARA-X engine";

pub fn dispatch(ctx: &Context, action: &str, _args: Value) -> AppResult<Value> {
    match action {
        "status" => {
            let settings = ctx.settings()?;
            Ok(json!({
                "available": false,
                "enabled": false,
                "tier": settings.get("yara_tier").and_then(Value::as_str).unwrap_or("core"),
                "installed": false,
                "update_due": false,
            }))
        }
        "auto_update" => auto_update(ctx),
        "update" => Err(UNAVAILABLE.into()),
        _ => Err(format!("Unknown yara action: {action}")),
    }
}

pub fn auto_update(_ctx: &Context) -> AppResult<Value> {
    Ok(json!({"updated": false, "reason": "unavailable"}))
}
