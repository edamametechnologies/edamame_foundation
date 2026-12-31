//! A restart with the last verified downloads of the params on disk: the
//! switches read the downloaded values from their first read, before any
//! refresh, and nothing is held (`model_copies`, `switch_hold`).
//!
//! A test binary of its own, so a process of its own: the store and the hold
//! are once per process, as at a real start. The copies are signed by a test
//! key the test hands to the start (the production keys are offline).
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::agent_visibility_params::AGENT_VISIBILITY_PARAMS;
use edamame_foundation::agent_visibility_params_db::AGENT_VISIBILITY_PARAMS_DB;
use edamame_foundation::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;
use edamame_foundation::switch_hold::{self, Release, HOLD};
use edamame_foundation::vuln_detector_params::{self, CVE_PARAMS};
use threatmodels_rs::authenticity::{sha256_hex, ManifestScope};
use threatmodels_rs::testing::{plant_copy, PlantedCopy, TestSigner};
use threatmodels_rs::{ModelProvenance, VerifiedCopyStore};

/// A later publication of `embedded`: dated after any build, with `edit`.
fn published(embedded: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut json: serde_json::Value = serde_json::from_str(embedded).unwrap();
    json["date"] = serde_json::Value::String("December 31st 2099".to_string());
    edit(&mut json);
    serde_json::to_string(&json).unwrap()
}

fn plant(store: &VerifiedCopyStore, file: &str, embedded: &str, model: &str) {
    plant_copy(
        store,
        PlantedCopy {
            file_name: file,
            signature: &sha256_hex(model.as_bytes()),
            embedded,
            model,
            evidence: TestSigner::from_seed(1).signed_manifest(
                ManifestScope::Data,
                "main",
                10,
                &[(file, model.as_bytes())],
            ),
        },
    );
}

#[tokio::test]
async fn a_restart_with_verified_downloads_on_disk_reads_them_from_the_first_read() {
    let cve_embedded: &str = &CVE_DETECTION_PARAMS_DB;
    let visibility_embedded: &str = &AGENT_VISIBILITY_PARAMS_DB;
    // As shipped, every switch is off.
    assert!(!vuln_detector_params::transcript_write_trust_enabled());
    assert!(!vuln_detector_params::session_binding_tool_call_enabled());
    assert!(!vuln_detector_params::destination_history().established_enabled);
    // The models were read before the start (as anything in the process may
    // read them first): they take their copies when the start adopts them.
    let _ = CVE_PARAMS.provenance();
    let _ = AGENT_VISIBILITY_PARAMS.provenance();

    let dir = std::env::temp_dir().join(format!("foundation-kept-params-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = VerifiedCopyStore::new(&dir, "main");
    // The published params turned the switches on after this build.
    let cve = published(cve_embedded, |json| {
        json["transcript_write_trust_enabled"] = serde_json::Value::Bool(false);
        // Switched on by the platform lists alone, on every desktop platform:
        // the 2.3.3 booleans stay false, as they are published.
        json["transcript_write_trust_platforms"] = serde_json::json!(["macos", "linux", "windows"]);
        json["session_binding_tool_call_enabled"] = serde_json::Value::Bool(false);
        json["session_binding_tool_call_platforms"] =
            serde_json::json!(["macos", "linux", "windows"]);
        json["destination_history"]["established_enabled"] = serde_json::Value::Bool(true);
    });
    plant(&store, "cve-detection-params-db.json", cve_embedded, &cve);
    let visibility = published(visibility_embedded, |_| {});
    plant(
        &store,
        "agent-visibility-params-db.json",
        visibility_embedded,
        &visibility,
    );

    edamame_foundation::model_copies::start_with_for_tests(
        store,
        &TestSigner::from_seed(1).authenticator(0, 0),
        true,
    )
    .await;

    assert_eq!(CVE_PARAMS.provenance(), ModelProvenance::StoredVerified);
    assert_eq!(
        AGENT_VISIBILITY_PARAMS.provenance(),
        ModelProvenance::StoredVerified
    );
    // Both published values are known: nothing is held, and the first read
    // is the download's.
    assert!(!switch_hold::held());
    assert_eq!(HOLD.release(), Some(Release::Known));
    assert!(vuln_detector_params::transcript_write_trust_enabled());
    assert!(vuln_detector_params::session_binding_tool_call_enabled());
    assert!(vuln_detector_params::destination_history().established_enabled);
    let _ = std::fs::remove_dir_all(&dir);
}
