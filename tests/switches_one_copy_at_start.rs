//! A start with the kept copy of one params model only: the detector params
//! (the switches) were kept, the agent visibility params (the stores and
//! their roots per platform, the switches' scope) were not. The switches
//! read off until the other model's first refresh attempt ended, a failed
//! one included, though the kept copy turns them on (`switch_hold`).
//!
//! A test binary of its own, so a process of its own: the store and the hold
//! are once per process. The refresh asks for a branch that does not exist:
//! it fails whether or not the network answers.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::agent_visibility_params::{self, AGENT_VISIBILITY_PARAMS};
use edamame_foundation::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;
use edamame_foundation::switch_hold::{self, Release, HOLD};
use edamame_foundation::vuln_detector_params::{self, CVE_PARAMS};
use threatmodels_rs::authenticity::{sha256_hex, ManifestScope};
use threatmodels_rs::testing::{plant_copy, PlantedCopy, TestSigner};
use threatmodels_rs::{CopyLoad, ModelProvenance, VerifiedCopyStore};

const NO_SUCH_BRANCH: &str = "edamame-switch-hold-test-no-such-branch";

fn any_on() -> bool {
    vuln_detector_params::transcript_write_trust_enabled()
        || vuln_detector_params::session_binding_tool_call_enabled()
        || vuln_detector_params::destination_history().established_enabled
}

#[tokio::test]
async fn a_kept_copy_of_the_switches_alone_holds_them_until_the_stores_model_is_known() {
    let _ = CVE_PARAMS.provenance();
    let _ = AGENT_VISIBILITY_PARAMS.provenance();
    let embedded: &str = &CVE_DETECTION_PARAMS_DB;
    let mut json: serde_json::Value = serde_json::from_str(embedded).unwrap();
    json["date"] = serde_json::Value::String("December 31st 2099".to_string());
    json["transcript_write_trust_enabled"] = serde_json::Value::Bool(false);
    // Switched on by the platform lists alone, on every desktop platform:
    // the 2.3.3 booleans stay false, as they are published.
    json["transcript_write_trust_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
    json["session_binding_tool_call_enabled"] = serde_json::Value::Bool(false);
    json["session_binding_tool_call_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
    json["destination_history"]["established_enabled"] = serde_json::Value::Bool(true);
    let published = json.to_string();
    let file = "cve-detection-params-db.json";

    let dir = std::env::temp_dir().join(format!("foundation-one-copy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = VerifiedCopyStore::new(&dir, "main");
    plant_copy(
        &store,
        PlantedCopy {
            file_name: file,
            signature: &sha256_hex(published.as_bytes()),
            embedded,
            model: &published,
            evidence: TestSigner::from_seed(1).signed_manifest(
                ManifestScope::Data,
                "main",
                10,
                &[(file, published.as_bytes())],
            ),
        },
    );

    edamame_foundation::model_copies::start_with_for_tests(
        store,
        &TestSigner::from_seed(1).authenticator(0, 0),
        true,
    )
    .await;

    // The switches' model started from its copy, the scope's from its
    // embedded data: held.
    assert_eq!(CVE_PARAMS.provenance(), ModelProvenance::StoredVerified);
    assert_eq!(
        AGENT_VISIBILITY_PARAMS.copy_load(),
        Some(CopyLoad::Absent),
        "no copy of the stores' model"
    );
    assert!(switch_hold::held());
    assert!(!any_on(), "held: the copy's switches read off");

    // The stores' model's first refresh fails: released onto the params in
    // force.
    let _ = agent_visibility_params::update(NO_SUCH_BRANCH, false).await;
    assert!(!switch_hold::held());
    assert_eq!(HOLD.release(), Some(Release::Known));
    assert!(vuln_detector_params::transcript_write_trust_enabled());
    assert!(vuln_detector_params::session_binding_tool_call_enabled());
    assert!(vuln_detector_params::destination_history().established_enabled);
    let _ = std::fs::remove_dir_all(&dir);
}
