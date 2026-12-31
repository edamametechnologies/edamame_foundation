//! A start that does not refresh its models (a process that never asks the
//! origin for the published params) holds nothing: there is no refresh to
//! wait for, so its switches read as the params in force from the first
//! read, and its status reports no hold.
//!
//! A test binary of its own, so a process of its own: the hold is armed at
//! most once per process.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;
use edamame_foundation::switch_hold::{self, HOLD};
use edamame_foundation::vuln_detector_params;

#[tokio::test]
async fn a_start_that_does_not_refresh_holds_nothing() {
    edamame_foundation::model_copies::start_in(None, "main", false).await;
    assert!(
        !HOLD.armed(),
        "a process that does not refresh never arms the hold"
    );
    assert!(!switch_hold::held());
    assert!(HOLD.status().is_unset(), "no hold to report");

    // The params in force turn every switch on: read on at once.
    let mut json: serde_json::Value = serde_json::from_str(&CVE_DETECTION_PARAMS_DB).unwrap();
    json["transcript_write_trust_enabled"] = serde_json::Value::Bool(false);
    // Switched on by the platform lists alone, on every desktop platform:
    // the 2.3.3 booleans stay false, as they are published.
    json["transcript_write_trust_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
    json["session_binding_tool_call_enabled"] = serde_json::Value::Bool(false);
    json["session_binding_tool_call_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
    json["destination_history"]["established_enabled"] = serde_json::Value::Bool(true);
    vuln_detector_params::install_params_snapshot_from_json(&json.to_string()).unwrap();
    assert!(vuln_detector_params::transcript_write_trust_enabled());
    assert!(vuln_detector_params::session_binding_tool_call_enabled());
    assert!(vuln_detector_params::destination_history().established_enabled);
    assert!(!vuln_detector_params::params()
        .session_binding_tool_call_platforms
        .is_empty());
}
