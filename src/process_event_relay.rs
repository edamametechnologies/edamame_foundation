//! The kernel process-event stream for a consumer in another process.
//!
//! The sensors (Endpoint Security, ETW, eBPF) push into flodbadd's ring in
//! the process that runs the capture: the posture daemon standalone, the
//! helper on the app path. The standalone core drains the ring in process;
//! the app's core asks the helper for what it has not read yet through the
//! `process_events_since` order, and feeds the same lineage table.
//!
//! The helper keeps the live record of its stream
//! (`flodbadd::process_events::keep_live_processes`, asked for at its start
//! by [`keep_live_processes_for_the_relay`]): the app's core can restart
//! while the helper runs on, and its new table, asking from nothing, would
//! otherwise read only the ring's last minutes, without the creations of the
//! processes still running (the editor, its extension hosts, the harnesses).
use flodbadd::process_events::{self, LiveProcessEvents, ProcessEvent};
use serde::{Deserialize, Serialize};

/// Reply of [`process_events_since`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessEventBatch {
    /// Events at or after the asked timestamp, oldest first.
    pub events: Vec<ProcessEvent>,
    /// The ring lock was contended: nothing was read, ask again. Never an
    /// empty `events` standing for "no events".
    pub contended: bool,
    /// Timestamp of the oldest event the ring still holds. A consumer whose
    /// watermark is older lost the events the ring evicted in between.
    pub oldest_ms: Option<u64>,
    /// The sensor's counters, so the consumer reports the sensor that feeds
    /// it rather than its own, idle one.
    pub counters: process_events::ProcessEventCountersSnapshot,
    /// The processes holding the pids the consumer asked about
    /// ([`process_listing`]); `None` when it asked about none, and from a
    /// sender that predates the question.
    pub listing: Option<ProcessListing>,
    /// The events the consumer lacks because the ring evicted them, of the
    /// processes still running
    /// (`flodbadd::process_events::EventStream::live_since`): read before
    /// `events`, in the order they were pushed. Empty when the ring still
    /// holds what the consumer asked from; `None` from a sender that keeps
    /// no live record (one that predates it).
    pub live: Option<LiveProcessEvents>,
    /// This process's launch-read slot (`harness_launch::launch_read_counters`):
    /// on the app path the session binding's reads of the harnesses' launch
    /// run in the helper, so the core reports the helper's slot. `None` from
    /// a sender that predates it.
    pub launch_reads: Option<crate::harness_launch::LaunchReadCounters>,
    /// Whether a process sensor feeds the sender's stream
    /// (`flodbadd::process_events::sensor_active`): what the consumer's
    /// lineage table is fed by. `None` from a sender that predates it.
    pub sensor_active: Option<bool>,
    /// Up to when the sender's sensor has pushed every event
    /// (`flodbadd::process_events::delivered_through_ms`), read before the
    /// events: the consumer has every event up to it once it has drained
    /// this batch. `None` from a sender that predates it, without a sensor,
    /// and while a rundown is pending.
    pub delivered_through_ms: Option<u64>,
}

/// Keep the live record of this process's event stream, for the consumer in
/// another process the relay serves: the helper asks for it at its start,
/// before any order starts a sensor, so the rundown is kept. The posture
/// daemon does not (its core reads the ring in process, and restarts with
/// its sensors). Not on Linux ([`relay_keeps_the_live_record_on`]).
pub fn keep_live_processes_for_the_relay() {
    keep_live_processes_on(std::env::consts::OS);
}

/// Ask for the live record when the platform `os` names keeps it
/// ([`relay_keeps_the_live_record_on`]); whether it asked.
fn keep_live_processes_on(os: &str) -> bool {
    if relay_keeps_the_live_record_on(os) {
        process_events::keep_live_processes();
        true
    } else {
        false
    }
}

/// Whether the helper keeps the live record on the platform `os` names
/// (`std::env::consts::OS`): on macOS (the Endpoint Security sensor) and
/// Windows (ETW starts and the `Process/DCStart` rundown), not on Linux. The
/// eBPF fork tracepoint reports every thread a process creates, as a fork of
/// the thread's id, and a thread's exit pushes nothing (the exit program
/// reports thread-group leaders only): every thread created since the helper
/// started would stay in the record as a process that never exits, until
/// the record's bound refused every new process. Linux keeps the earlier
/// behaviour: a restarted core reads the ring alone. A later release filters
/// threads at the source, then turns it on there.
pub fn relay_keeps_the_live_record_on(os: &str) -> bool {
    os != "linux"
}

/// [`process_listing`] of any number of pids, listed in parts of
/// [`PROCESS_LISTING_MAX_PIDS`].
fn listing_of_all(pids: &[u32]) -> ProcessListing {
    let mut listing = ProcessListing::default();
    for part in pids.chunks(PROCESS_LISTING_MAX_PIDS) {
        let part = process_listing(part);
        listing.running.extend(part.running);
        listing.absent.extend(part.absent);
    }
    listing
}

/// The live read without the processes `listing` shows gone (no process
/// holds the pid) or replaced (the pid's process started at another time
/// than the record's: `flodbadd::process_events::starts_differ`): their
/// exit was not delivered, and a core reading them would hold a record of a
/// process that no longer runs. A pid the listing does not settle (running
/// with a start it could not read, not listed) is kept, as the ring itself
/// would have served it. Counted in `pruned_processes`.
pub fn without_gone_processes(
    live: LiveProcessEvents,
    listing: &ProcessListing,
) -> LiveProcessEvents {
    let gone = gone_processes(&live, listing);
    without(live, &gone)
}

/// The processes of a live read that `listing` shows gone or replaced
/// ([`without_gone_processes`]), each with the start its record carries.
fn gone_processes(live: &LiveProcessEvents, listing: &ProcessListing) -> Vec<(u32, Option<u64>)> {
    use std::collections::{HashMap, HashSet};
    let absent: HashSet<u32> = listing.absent.iter().copied().collect();
    let started: HashMap<u32, Option<u64>> = listing
        .running
        .iter()
        .map(|process| (process.pid, process.start_ms))
        .collect();
    let mut record_start: HashMap<u32, Option<u64>> = HashMap::new();
    for event in &live.events {
        let start = record_start.entry(event.pid).or_insert(None);
        if start.is_none() {
            *start = event.process_start_ms;
        }
    }
    let mut gone: Vec<(u32, Option<u64>)> = record_start
        .into_iter()
        .filter(|(pid, start)| {
            absent.contains(pid)
                || started
                    .get(pid)
                    .is_some_and(|listed| process_events::starts_differ(*start, *listed))
        })
        .collect();
    gone.sort_unstable();
    gone
}

/// `live` without the processes of `gone`.
fn without(mut live: LiveProcessEvents, gone: &[(u32, Option<u64>)]) -> LiveProcessEvents {
    use std::collections::HashSet;
    if gone.is_empty() {
        return live;
    }
    let gone: HashSet<u32> = gone.iter().map(|(pid, _)| *pid).collect();
    live.events.retain(|event| !gone.contains(&event.pid));
    live.pruned_processes = live
        .pruned_processes
        .saturating_add(u32::try_from(gone.len()).unwrap_or(u32::MAX));
    live
}

/// One running process of a [`ProcessListing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedProcess {
    pub pid: u32,
    /// The process's start as the kernel records it, in milliseconds since
    /// the Unix epoch, read as the sensors read it for their events
    /// (`flodbadd::process_events::process_start_ms`), so the consumer
    /// compares it with the start its records carry
    /// (`ProcessEvent::process_start_ms`); `None` when it could not be read.
    pub start_ms: Option<u64>,
}

/// Which of a set of pids hold a running process now. A pid in neither list
/// was not measured: it is never read as absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessListing {
    /// Pids that hold a running process.
    pub running: Vec<ListedProcess>,
    /// Pids that hold no process.
    pub absent: Vec<u32>,
}

/// The most pids one [`process_listing`] answers for.
pub const PROCESS_LISTING_MAX_PIDS: usize = 512;

/// Look up `pids` (at most [`PROCESS_LISTING_MAX_PIDS`]) among the running
/// processes: for each, whether a process holds it and when that process
/// started. Used by a consumer that keeps records of processes across the
/// life of the sensor, to tell a record whose process is gone from one that
/// is still running. Measures nothing on a platform without a process table
/// this process can read.
pub fn process_listing(pids: &[u32]) -> ProcessListing {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
        let pids: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|pid| *pid != 0)
            .take(PROCESS_LISTING_MAX_PIDS)
            .collect();
        let wanted: Vec<Pid> = pids.iter().map(|pid| Pid::from_u32(*pid)).collect();
        let system = System::new().ok().map(|mut system| {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&wanted),
                true,
                ProcessRefreshKind::nothing(),
            );
            system
        });
        let mut listing = ProcessListing::default();
        for pid in pids {
            match system
                .as_ref()
                .and_then(|system| system.process(Pid::from_u32(pid)))
            {
                Some(_) => listing.running.push(ListedProcess {
                    pid,
                    start_ms: process_events::process_start_ms(pid),
                }),
                // Not in the table this process could read: another user's
                // process is running all the same, so the pid is absent only
                // when the system says no process holds it.
                None if crate::process_control::process_is_alive(pid) => {
                    listing.running.push(ListedProcess {
                        pid,
                        start_ms: None,
                    })
                }
                None => listing.absent.push(pid),
            }
        }
        listing
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = pids;
        ProcessListing::default()
    }
}

/// What the ring holds at or after `since_ms` (the whole ring for 0), with
/// the live record's events the ring evicted since (a consumer that starts
/// after the ring turned over, or asks again after a long pause), and the
/// listing of `listed_pids` when the consumer asked about any.
pub fn process_events_since(since_ms: u64, listed_pids: &[u32]) -> ProcessEventBatch {
    // Before the events: every event up to the mark is in what is read.
    let delivered_through_ms = process_events::delivered_through_ms();
    let sensor_active = Some(process_events::sensor_active());
    let counters = process_events::counters();
    let launch_reads = Some(crate::harness_launch::launch_read_counters());
    let listing = (!listed_pids.is_empty()).then(|| process_listing(listed_pids));
    match process_events::since_with_live(
        since_ms,
        process_events::PROCESS_EVENT_RING_MAX,
        process_events::LIVE_EVENTS_READ_MAX,
    ) {
        Some((events, oldest_ms, live)) => ProcessEventBatch {
            events,
            contended: false,
            oldest_ms,
            counters,
            listing,
            // Read only at a restart of the consumer or after a gap: the
            // processes it holds are listed once, outside the stream's lock,
            // and those gone since are not served.
            live: live.map(|live| {
                if live.events.is_empty() {
                    return live;
                }
                let mut pids: Vec<u32> = live.events.iter().map(|event| event.pid).collect();
                pids.sort_unstable();
                pids.dedup();
                let listed = listing_of_all(&pids);
                let gone = gone_processes(&live, &listed);
                // The helper's own record drops them too: its exits were not
                // delivered, and kept they would stay until their pid's next
                // holder begins a record. A contended stream keeps them for
                // the next listing.
                process_events::forget_live_processes(&gone);
                without(live, &gone)
            }),
            launch_reads,
            sensor_active,
            delivered_through_ms,
        },
        None => ProcessEventBatch {
            events: Vec::new(),
            contended: true,
            oldest_ms: None,
            counters,
            listing,
            live: None,
            launch_reads,
            sensor_active,
            // Nothing was read: no mark is passed on.
            delivered_through_ms: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper asks for the live record where the platform keeps it, and
    /// not on Linux: the eBPF sensor's thread forks would fill it.
    #[test]
    fn the_live_record_is_not_asked_for_on_linux() {
        assert!(!keep_live_processes_on("linux"));
    }

    /// The gone processes of a live read carry the start their record
    /// carries: the helper's record drops a pid only while it still holds
    /// that process, never a later holder of the pid.
    #[test]
    fn the_gone_processes_carry_their_records_start() {
        let event = |pid: u32, start: Option<u64>| {
            let mut event: process_events::ProcessEvent =
                serde_json::from_value(serde_json::json!({
                    "timestamp_ms": 1, "kind": "Fork", "pid": pid, "ppid": 1,
                    "process_name": "p", "process_path": "/bin/p",
                    "platform_path_marked": false,
                }))
                .expect("an event");
            event.process_start_ms = start;
            event
        };
        let live = LiveProcessEvents {
            events: vec![event(10, Some(100)), event(11, Some(200)), event(12, None)],
            ..Default::default()
        };
        let listing = ProcessListing {
            running: vec![
                ListedProcess {
                    pid: 11,
                    start_ms: Some(9_000),
                },
                ListedProcess {
                    pid: 12,
                    start_ms: None,
                },
            ],
            absent: vec![10],
        };
        let gone = gone_processes(&live, &listing);
        // 10 absent, 11 replaced (another start); 12 running with no start
        // read is not settled, and kept.
        assert_eq!(gone, vec![(10, Some(100)), (11, Some(200))]);
        let served = without(live, &gone);
        assert_eq!(served.events.len(), 1);
        assert_eq!(served.events[0].pid, 12);
        assert_eq!(served.pruned_processes, 2);
    }

    #[test]
    #[serial_test::serial(process_event_ring)]
    fn a_batch_round_trips_on_the_wire() {
        let batch = process_events_since(0, &[std::process::id()]);
        let json = serde_json::to_string(&batch).unwrap();
        let back: ProcessEventBatch = serde_json::from_str(&json).unwrap();
        assert_eq!(back, batch);
        // A reply from a sender that predates the listing parses, and says
        // nothing about any pid.
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value.as_object_mut().unwrap().remove("listing");
        let old: ProcessEventBatch = serde_json::from_value(value).unwrap();
        assert_eq!(old.listing, None);
        assert_eq!(process_events_since(0, &[]).listing, None);
        // A sender that keeps no live record and reports no launch slot (one
        // that predates them): both read as absent.
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("live");
        object.remove("launch_reads");
        let old: ProcessEventBatch = serde_json::from_value(value).unwrap();
        assert_eq!((old.live, old.launch_reads), (None, None));
        assert!(batch.launch_reads.is_some());
    }

    /// Through the helper's order: a core that asks
    /// from nothing after the helper's ring turned over (the app restarted,
    /// the helper running on) reads the rundown row of a process still
    /// running from the live record, before the ring's events, and not the
    /// events of one that exited, nor those of one
    /// whose exit the stream did not deliver: the listing taken before the
    /// read is served shows its pid free. The ring is the process-wide one: a
    /// push that loses its try-lock is counted as dropped, and the test then
    /// asserts only the wiring. The live record is asked for directly (the
    /// helper's own call keeps none on Linux).
    #[test]
    #[serial_test::serial(process_event_ring)]
    fn a_core_starting_after_the_ring_turned_over_reads_the_running_processes() {
        use process_events::ProcessEventKind;
        process_events::keep_live_processes();
        process_events::clear_ring_for_tests();
        let event = |kind, ts: u64, pid: u32, start: Option<u64>| ProcessEvent {
            timestamp_ms: ts,
            kind,
            pid,
            ppid: Some(1),
            uid: Some(501),
            process_name: "editor".to_string(),
            process_path: "/Applications/Editor.app/Contents/MacOS/Editor".to_string(),
            parent_process_path: None,
            argv_sha256: None,
            argv_len: None,
            signing_id: None,
            team_id: None,
            is_platform_binary: None,
            platform_path_marked: false,
            target_pid: None,
            target_process_path: None,
            task_access_mode: None,
            task_access_mask: None,
            net_dst: None,
            process_start_ms: start,
            creator_verified: None,
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            image_verified: None,
        };
        // This test's own process runs, with the start the listing reads;
        // the other pids no process holds.
        let running = std::process::id();
        let running_start = process_events::process_start_ms(running);
        let (gone, stale) = (3_999_999_102, 3_999_999_104);
        let dropped_before = process_events::counters().dropped_locked;
        process_events::push(event(
            ProcessEventKind::Running,
            1_000,
            running,
            running_start,
        ));
        process_events::push(event(ProcessEventKind::Running, 1_000, gone, None));
        process_events::push(event(ProcessEventKind::Exit, 1_001, gone, None));
        // Its exit never delivered.
        process_events::push(event(ProcessEventKind::Running, 1_002, stale, None));
        for i in 0..process_events::PROCESS_EVENT_RING_MAX as u64 {
            process_events::push(event(
                ProcessEventKind::TaskAccess,
                2_000 + i,
                3_999_999_103,
                None,
            ));
        }
        let batch = process_events_since(0, &[]);
        let undisturbed = process_events::counters().dropped_locked == dropped_before;
        let live = batch.live.expect("the live record is kept");
        if undisturbed && !batch.contended {
            let pids: Vec<u32> = live.events.iter().map(|e| e.pid).collect();
            assert_eq!(pids, vec![running]);
            assert_eq!(live.pruned_processes, 1, "the stale record");
            assert!(batch
                .events
                .iter()
                .all(|e| e.pid != running && e.pid != gone));
            assert_eq!(batch.oldest_ms, Some(2_000));
        }
        // A core that read up to the ring's newest event lacks nothing.
        let caught_up = process_events_since(
            2_000 + process_events::PROCESS_EVENT_RING_MAX as u64 - 1,
            &[],
        );
        if !caught_up.contended {
            assert!(caught_up.live.expect("kept").events.is_empty());
        }
        process_events::clear_ring_for_tests();
    }

    /// The helper keeps the live record on macOS and
    /// Windows, not on Linux, where the fork tracepoint reports every thread
    /// and a thread's exit pushes nothing.
    #[test]
    fn the_live_record_is_kept_on_macos_and_windows_not_linux() {
        assert!(relay_keeps_the_live_record_on("macos"));
        assert!(relay_keeps_the_live_record_on("windows"));
        assert!(!relay_keeps_the_live_record_on("linux"));
    }

    /// A live read leaves out the processes a listing
    /// shows gone (no process holds the pid) or replaced (another start), and
    /// keeps those the listing does not settle: the same start, a start read
    /// on neither side, a pid not listed.
    #[test]
    fn a_live_read_leaves_out_the_processes_a_listing_shows_gone() {
        let event = |pid: u32, start: Option<u64>| ProcessEvent {
            timestamp_ms: 1_000,
            kind: process_events::ProcessEventKind::Running,
            pid,
            ppid: Some(1),
            uid: None,
            process_name: "p".to_string(),
            process_path: "/bin/p".to_string(),
            parent_process_path: None,
            argv_sha256: None,
            argv_len: None,
            signing_id: None,
            team_id: None,
            is_platform_binary: None,
            platform_path_marked: false,
            target_pid: None,
            target_process_path: None,
            task_access_mode: None,
            task_access_mask: None,
            net_dst: None,
            process_start_ms: start,
            creator_verified: None,
            creator_pid: None,
            creator_start_ms: None,
            runtime_switches: None,
            image_identity: None,
            image_verified: None,
        };
        let live = LiveProcessEvents {
            events: vec![
                event(10, Some(100)),
                event(11, Some(200)),
                event(12, Some(300)),
                event(13, None),
                event(14, Some(500)),
                event(15, Some(600)),
                event(10, Some(100)),
            ],
            tracked_processes: 6,
            ..LiveProcessEvents::default()
        };
        let listing = ProcessListing {
            running: vec![
                ListedProcess {
                    pid: 10,
                    start_ms: Some(100),
                },
                ListedProcess {
                    pid: 11,
                    start_ms: Some(50_000),
                },
                ListedProcess {
                    pid: 13,
                    start_ms: Some(9),
                },
                ListedProcess {
                    pid: 14,
                    start_ms: None,
                },
            ],
            absent: vec![12],
        };
        let kept = without_gone_processes(live, &listing);
        let pids: Vec<u32> = kept.events.iter().map(|e| e.pid).collect();
        assert_eq!(pids, vec![10, 13, 14, 15, 10]);
        assert_eq!(kept.pruned_processes, 2);
        assert_eq!(kept.tracked_processes, 6);
    }

    /// The listing tells a running process from a pid nothing holds, and
    /// never reports a pid it was not asked about.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn the_listing_tells_a_running_process_from_a_free_pid() {
        let own = std::process::id();
        // A pid above every platform's pid range names no process.
        let free = 4_000_000_000u32;
        let listing = process_listing(&[own, free, 0]);
        let me = listing
            .running
            .iter()
            .find(|process| process.pid == own)
            .expect("this process is running");
        let now = process_events::now_ms();
        let start = me.start_ms.expect("its own start is readable");
        // In milliseconds (on Linux the boot time it derives from is whole
        // seconds: a second of slack).
        assert!(
            start <= now + 1_000 && now - start.min(now) < 24 * 60 * 60 * 1_000,
            "{start} {now}"
        );
        // The start the sensors put on this process's events.
        assert_eq!(Some(start), process_events::process_start_ms(own));
        assert_eq!(listing.absent, vec![free]);
        assert_eq!(listing.running.len(), 1);
        // The same answer when asked again: a start time does not move.
        assert_eq!(process_listing(&[own]).running[0].start_ms, Some(start));
        assert_eq!(process_listing(&[]), ProcessListing::default());
    }
}
