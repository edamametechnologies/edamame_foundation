//! A start with no kept copy of the params: the switches read off until the
//! first refresh attempt of both params models ended, and a failed attempt
//! releases them onto the params in force (`switch_hold`).
//!
//! A test binary of its own, so a process of its own: the hold is armed
//! once per process, as at a real start. The refresh asks the threatmodels
//! origin for a branch that does not exist: it fails whether or not the
//! network answers.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;
use edamame_foundation::switch_hold::{self, Release, HOLD};
use edamame_foundation::{agent_visibility_params, vuln_detector_params};

const NO_SUCH_BRANCH: &str = "edamame-switch-hold-test-no-such-branch";

fn all_on() -> bool {
    vuln_detector_params::transcript_write_trust_enabled()
        && vuln_detector_params::session_binding_tool_call_enabled()
        && vuln_detector_params::destination_history().established_enabled
}

fn any_on() -> bool {
    vuln_detector_params::transcript_write_trust_enabled()
        || vuln_detector_params::session_binding_tool_call_enabled()
        || vuln_detector_params::destination_history().established_enabled
}

#[tokio::test]
async fn without_kept_copies_the_switches_hold_until_the_first_refresh_attempt_even_a_failed_one() {
    edamame_foundation::model_copies::start_in(None, "main", true).await;
    assert!(switch_hold::held());

    // The params in force turn every switch on (a build that embeds them on).
    let mut json: serde_json::Value = serde_json::from_str(&CVE_DETECTION_PARAMS_DB).unwrap();
    json["transcript_write_trust_enabled"] = serde_json::Value::Bool(false);
    // Switched on by the platform lists alone, on every desktop platform:
    // the 2.3.3 booleans stay false, as they are published.
    json["transcript_write_trust_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
    json["session_binding_tool_call_enabled"] = serde_json::Value::Bool(false);
    json["session_binding_tool_call_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
    json["destination_history"]["established_enabled"] = serde_json::Value::Bool(true);
    vuln_detector_params::install_params_snapshot_from_json(&json.to_string()).unwrap();
    assert!(!any_on(), "held: every switch reads off");

    // The detector params' first refresh fails: the stores' model is not
    // known yet, still held.
    let _ = vuln_detector_params::update(NO_SUCH_BRANCH, false).await;
    assert!(switch_hold::held());
    assert!(!any_on());

    // The agent visibility params' fails too: released onto the params in
    // force.
    let _ = agent_visibility_params::update(NO_SUCH_BRANCH, false).await;
    assert!(!switch_hold::held());
    assert_eq!(HOLD.release(), Some(Release::Known));
    assert!(all_on(), "released: the params in force apply");
}
