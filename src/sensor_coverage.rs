//! B4 (the 2026-10-17 engines assessment, edamame_core/docs/ai-security/24-evolution.md): which kernel-side sensors run in this
//! process, as a snapshot the core turns into its coverage record.
//!
//! The sensors live where the capture runs: the helper on the app path, the
//! posture daemon standalone. The core reads this snapshot in process
//! (standalone) or through the `collect_sensor_coverage` helper order, and
//! judges it against what protection relies on. `None` means the sensor is
//! not measurable in this build ("unmeasured"), never "absent".
//!
//! It also carries the entries of the published params this process could
//! not read and skipped (`params_skipped_entries`): on the app path the
//! helper holds its own copy of the params (the content scan, the dev-tree
//! attestation, the file monitor and the capture read it), refreshed on its
//! own cycle, so its skips are its own to report.
use serde::{Deserialize, Serialize};
use threatmodels_rs::tolerant::ListSkipCount;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensorCoverageSnapshot {
    /// The kernel process-event sensor delivered events (exec, fork, or the
    /// start rundown) since it started.
    pub kernel_process_events_delivered: u64,
    /// Events the sensor's ring evicted before a tick read them.
    pub kernel_process_events_evicted: u64,
    /// The FIM writer-attribution sensor (Endpoint Security on macOS) has
    /// its sink installed. `None`: not measurable in this build.
    pub fim_attribution_active: Option<bool>,
    /// Kernel credential-open notifications recorded since start.
    pub credential_opens_recorded: u64,
    /// Credential opens dropped because the table was contended.
    pub credential_opens_dropped: u64,
    /// The entries of the published params in force in this process that
    /// it could not read and skipped, counted per model and list
    /// ([`crate::vuln_detector_params::published_params_skip_counts`]).
    /// `None` from a process older than the count
    /// (2.3.3 and earlier): unmeasured, never "nothing skipped". A missing
    /// `Option` field reads as `None` without a serde default.
    pub params_skipped_entries: Option<Vec<ListSkipCount>>,
}

/// Read the sensors of this process.
pub fn collect_sensor_coverage() -> SensorCoverageSnapshot {
    let process = flodbadd::process_events::counters();
    let (credential_recorded, credential_dropped) = flodbadd::credential_opens::counters();
    SensorCoverageSnapshot {
        kernel_process_events_delivered: process.exec + process.fork + process.running,
        kernel_process_events_evicted: process.evicted,
        fim_attribution_active: fim_attribution_active(),
        credential_opens_recorded: credential_recorded,
        credential_opens_dropped: credential_dropped,
        params_skipped_entries: Some(crate::vuln_detector_params::published_params_skip_counts()),
    }
}

#[cfg(all(target_os = "macos", feature = "fim"))]
fn fim_attribution_active() -> Option<bool> {
    Some(flodbadd::fim_es::is_active())
}

#[cfg(not(all(target_os = "macos", feature = "fim")))]
fn fim_attribution_active() -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_round_trips() {
        let snapshot = collect_sensor_coverage();
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: SensorCoverageSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snapshot);
    }

    /// The embedded params skip nothing; a helper older than the count sends
    /// no `params_skipped_entries`, which reads as unmeasured.
    #[test]
    fn the_params_skip_count_is_measured_and_absent_from_an_older_helper() {
        assert_eq!(
            collect_sensor_coverage().params_skipped_entries,
            Some(Vec::new())
        );
        let older = serde_json::json!({
            "kernel_process_events_delivered": 1,
            "kernel_process_events_evicted": 0,
            "fim_attribution_active": null,
            "credential_opens_recorded": 0,
            "credential_opens_dropped": 0,
        });
        let back: SensorCoverageSnapshot = serde_json::from_value(older).unwrap();
        assert_eq!(back.params_skipped_entries, None);
    }
}
