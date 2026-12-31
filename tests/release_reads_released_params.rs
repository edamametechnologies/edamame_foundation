//! What waits for the release of the params switches (`SwitchHold::wait_released`,
//! the deferred re-grade of the stored findings) reads the params as served
//! after the release, even when it is woken while the release runs (another
//! change of the store inputs, a params refresh's own wake-up) and the
//! releasing thread is held up before it serves the params (a test hook
//! stretches that moment, as a preemption would). The release serves the
//! released params before it says released, so `held()` is never false
//! while the held view is served.
//!
//! A test binary of its own: the hold is process-wide and armed once, and
//! the hook is set once.
#![cfg(feature = "monitoring")]
#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use edamame_foundation::switch_hold::{self, Known, SwitchModel, HOLD};
use edamame_foundation::vuln_detector_params;
use std::time::Duration;

fn the_releasing_thread_is_held_up() {
    std::thread::sleep(Duration::from_millis(400));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_for_the_release_reads_the_released_params() {
    assert!(switch_hold::set_release_hook_for_tests(
        the_releasing_thread_is_held_up
    ));
    let mut json: serde_json::Value =
        serde_json::from_str(&edamame_foundation::cve_detection_params_db::CVE_DETECTION_PARAMS_DB)
            .unwrap();
    json["destination_history"]["established_enabled"] = serde_json::Value::Bool(true);
    vuln_detector_params::install_params_snapshot_from_json(&json.to_string()).unwrap();
    assert!(vuln_detector_params::destination_history().established_enabled);

    assert!(HOLD.arm(Duration::from_secs(3600)));
    assert!(
        !vuln_detector_params::destination_history().established_enabled,
        "held: the relief reads off"
    );
    HOLD.note_known(SwitchModel::CveDetectionParams, Known::Refreshed);

    // The deferred re-grade's shape: wait for the release, then read.
    let waiter = tokio::spawn(async {
        HOLD.wait_released().await;
        (
            switch_hold::held(),
            vuln_detector_params::destination_history().established_enabled,
        )
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!waiter.is_finished(), "held: still waiting");

    // The release, on a thread of its own (the update task's last refresh),
    // held up before it serves the params.
    let releaser = std::thread::spawn(|| {
        HOLD.note_known(SwitchModel::AgentVisibilityParams, Known::Refreshed);
    });
    // Another change of the store inputs while the release runs.
    tokio::time::sleep(Duration::from_millis(100)).await;
    switch_hold::store_inputs_changed();
    // A reader deciding on the hold meanwhile: held, or released with the
    // released params, never released with the held view.
    if !switch_hold::held() {
        assert!(vuln_detector_params::destination_history().established_enabled);
    }

    let (held_then, relief) = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("the waiter ends")
        .unwrap();
    releaser.join().unwrap();
    assert!(!held_then);
    assert!(!switch_hold::held());
    assert!(
        vuln_detector_params::destination_history().established_enabled,
        "after the release the relief reads on"
    );
    assert!(
        relief,
        "what waited for the release read the params with the relief still held off"
    );
}
