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
//!
//! And the log lines it lost (`lost_log_lines`): on the app path the helper
//! writes a log of its own.
//!
//! And, on macOS, the state of the Endpoint Security clients that feed the
//! three kernel rows (`endpoint_security`), so that a client the system
//! refused (no Full Disk Access) is named. On Windows, the state of the two
//! trace sessions (`windows_trace`), so that one that ended is told from a
//! quiet host. The Linux sensors (eBPF and fanotify) keep measures of their
//! own (the fanotify sensor whether it is active and its refused marks with
//! the last errno, `flodbadd::fim_fanotify::creation_mark_failures`).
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
    /// The macOS Endpoint Security clients of this process
    /// ([`flodbadd::l7_es::client_states`]): the process and file client
    /// feeds `kernel_process_events_delivered` and `fim_attribution_active`,
    /// the credential-open client `credential_opens_recorded`. `None` on
    /// another platform, in a build without Endpoint Security, before the
    /// clients were asked for, and from a process older than the field
    /// (2.3.5 and earlier): the counts are then read alone, as before. A
    /// missing `Option` field reads as `None` without a serde default.
    pub endpoint_security: Option<flodbadd::l7_es::EsClientStates>,
    /// Events of the Windows kernel session whose time read implausibly far
    /// from the present clock
    /// ([`flodbadd::l7_etw::clock_conversion_anomalies`]): the times of its
    /// events may not match the file monitor's. `None` on another platform,
    /// and from a process older than the count (2.4.2 and earlier). A
    /// missing `Option` field reads as `None` without a serde default.
    pub kernel_clock_anomalies: Option<u64>,
    /// The log lines this process lost since it started
    /// ([`crate::logger::lost_log_lines`]). `None` from a process older than
    /// the count (2.4.2 and earlier): unmeasured, never "none lost". A
    /// missing `Option` field reads as `None` without a serde default.
    pub lost_log_lines: Option<crate::logger::LostLogLines>,
    /// The Windows trace sessions of this process
    /// ([`flodbadd::l7_etw::session_states`]): the kernel session feeds
    /// `kernel_process_events_delivered` and the file monitor's writers, the
    /// audit session the opens of one process by another. The counts keep
    /// their last values when a session ends; this says that it did, and
    /// whether this process ended it. `None` on another platform, in a build
    /// without the sessions, before something asked for them, and from a
    /// process older than the field (2.4.2 and earlier): the counts are then
    /// read alone, as before. A missing `Option` field reads as `None`
    /// without a serde default.
    pub windows_trace: Option<flodbadd::l7_etw::EtwSessionStates>,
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
        endpoint_security: flodbadd::l7_es::client_states(),
        kernel_clock_anomalies: kernel_clock_anomalies(),
        lost_log_lines: Some(crate::logger::lost_log_lines()),
        windows_trace: flodbadd::l7_etw::session_states(),
    }
}

#[cfg(target_os = "windows")]
fn kernel_clock_anomalies() -> Option<u64> {
    Some(flodbadd::l7_etw::clock_conversion_anomalies())
}

#[cfg(not(target_os = "windows"))]
fn kernel_clock_anomalies() -> Option<u64> {
    None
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

    use flodbadd::l7_es::{EsClientState, EsClientStates, EsRefusal};

    #[test]
    fn a_snapshot_round_trips() {
        let snapshot = collect_sensor_coverage();
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: SensorCoverageSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snapshot);
        // With the Endpoint Security clients' states: every state reads back.
        for (process_file, credential_open) in [
            (
                EsClientState::Refused(EsRefusal::NotPermitted),
                EsClientState::Refused(EsRefusal::NotPermitted),
            ),
            (
                EsClientState::Running,
                EsClientState::Refused(EsRefusal::TooManyClients),
            ),
            (EsClientState::Pending, EsClientState::Pending),
            (EsClientState::Unsupported, EsClientState::Unsupported),
            (
                EsClientState::Refused(EsRefusal::Configuration),
                EsClientState::Unknown,
            ),
        ] {
            let snapshot = SensorCoverageSnapshot {
                endpoint_security: Some(EsClientStates {
                    process_file,
                    credential_open,
                }),
                ..collect_sensor_coverage()
            };
            let json = serde_json::to_string(&snapshot).unwrap();
            let back: SensorCoverageSnapshot = serde_json::from_str(&json).unwrap();
            assert_eq!(back, snapshot);
        }
    }

    /// Two refused clients, as the field puts them on the wire.
    #[test]
    fn a_refused_client_is_named_on_the_wire() {
        let snapshot = SensorCoverageSnapshot {
            endpoint_security: Some(EsClientStates {
                process_file: EsClientState::Refused(EsRefusal::NotPermitted),
                credential_open: EsClientState::Refused(EsRefusal::NotPermitted),
            }),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&snapshot).unwrap()["endpoint_security"],
            serde_json::json!({
                "process_file": "refused_not_permitted",
                "credential_open": "refused_not_permitted",
            })
        );
    }

    /// The snapshot carries the state the clients hold: the collection reads
    /// `flodbadd::l7_es::client_states`, here through its test hook, which
    /// answers on every platform.
    #[test]
    fn the_snapshot_carries_the_clients_state() {
        let states = EsClientStates {
            process_file: EsClientState::Refused(EsRefusal::NotPermitted),
            credential_open: EsClientState::Refused(EsRefusal::Configuration),
        };
        let guard = flodbadd::l7_es::client_states_for_tests(states);
        assert_eq!(collect_sensor_coverage().endpoint_security, Some(states));
        drop(guard);
        assert_ne!(collect_sensor_coverage().endpoint_security, Some(states));
    }

    /// The snapshot carries the state of the Windows trace sessions, every
    /// state by its name, through the sessions' test hook.
    #[test]
    fn the_snapshot_carries_the_windows_sessions_state() {
        use flodbadd::l7_etw::{EtwSessionState, EtwSessionStates};
        let states = EtwSessionStates {
            kernel: EtwSessionState::EndedElsewhere,
            process_opens: EtwSessionState::Running,
        };
        let guard = flodbadd::l7_etw::session_states_for_tests(states);
        let snapshot = collect_sensor_coverage();
        drop(guard);
        assert_eq!(snapshot.windows_trace, Some(states));
        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(
            json["windows_trace"],
            serde_json::json!({"kernel": "ended_elsewhere", "process_opens": "running"})
        );
        let back: SensorCoverageSnapshot = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, snapshot);

        // A helper older than the field sends none; a state a newer one sends
        // reads as unknown and fails nothing.
        let mut older = json.clone();
        older.as_object_mut().unwrap().remove("windows_trace");
        let back: SensorCoverageSnapshot = serde_json::from_value(older).unwrap();
        assert_eq!(back.windows_trace, None);
        assert_eq!(
            back.kernel_process_events_delivered,
            snapshot.kernel_process_events_delivered
        );
        let mut newer = json;
        newer["windows_trace"]["kernel"] = serde_json::json!("ended_for_a_later_reason");
        let back: SensorCoverageSnapshot = serde_json::from_value(newer).unwrap();
        assert_eq!(
            back.windows_trace,
            Some(EtwSessionStates {
                kernel: EtwSessionState::Unknown,
                process_opens: EtwSessionState::Running,
            })
        );
    }

    /// An older core reads a newer helper's snapshot: a field it does not
    /// know is passed over (no `deny_unknown_fields` on this type).
    #[test]
    fn a_field_this_build_does_not_know_fails_nothing() {
        let mut json = serde_json::to_value(SensorCoverageSnapshot::default()).unwrap();
        json["a_later_field"] = serde_json::json!({"state": "running"});
        let back: SensorCoverageSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(back, SensorCoverageSnapshot::default());
    }

    /// No Windows trace session exists off Windows.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn no_windows_trace_state_off_windows() {
        assert_eq!(collect_sensor_coverage().windows_trace, None);
    }

    /// No Endpoint Security client exists off macOS: the field is `None`
    /// there (on macOS it depends on whether the clients were started).
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn no_endpoint_security_state_off_macos() {
        assert_eq!(collect_sensor_coverage().endpoint_security, None);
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
        assert_eq!(back.endpoint_security, None);
        assert_eq!(back.lost_log_lines, None);
        assert!(collect_sensor_coverage().lost_log_lines.is_some());
    }

    /// A helper older than the Endpoint Security state (2.3.5) sends none,
    /// which reads as `None`; a state a newer helper sends reads as unknown
    /// and fails nothing.
    #[test]
    fn the_endpoint_security_state_is_absent_from_an_older_helper() {
        let older = serde_json::json!({
            "kernel_process_events_delivered": 0,
            "kernel_process_events_evicted": 0,
            "fim_attribution_active": false,
            "credential_opens_recorded": 0,
            "credential_opens_dropped": 0,
            "params_skipped_entries": [],
        });
        let back: SensorCoverageSnapshot = serde_json::from_value(older.clone()).unwrap();
        assert_eq!(back.endpoint_security, None);
        assert_eq!(back.params_skipped_entries, Some(Vec::new()));

        let mut newer = older;
        newer["endpoint_security"] = serde_json::json!({
            "process_file": "refused_for_a_later_reason",
            "credential_open": "running",
        });
        let back: SensorCoverageSnapshot = serde_json::from_value(newer).unwrap();
        assert_eq!(
            back.endpoint_security,
            Some(EsClientStates {
                process_file: EsClientState::Unknown,
                credential_open: EsClientState::Running,
            })
        );
    }
}
