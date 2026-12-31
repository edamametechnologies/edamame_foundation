//! The helper keeps no live record of the running processes on Linux
//! (`process_event_relay::relay_keeps_the_live_record_on`): the eBPF fork
//! tracepoint reports every thread a process creates, and a thread's exit
//! pushes nothing. `keep_live_processes_for_the_relay`, which the helper
//! calls at its start, passes this build's own OS to that rule; the unit
//! tests call the rule with a name, so a call site that passed another OS
//! would go unseen everywhere but here. After the call, and an event
//! pushed, neither the event stream nor the relay's reply carries a live
//! part.
//!
//! A test binary of its own, so a process of its own: the call changes the
//! process's event stream for good. It compiles and runs on Linux only.
#![cfg(feature = "monitoring")]
#![cfg(target_os = "linux")]

use edamame_foundation::process_event_relay::{
    keep_live_processes_for_the_relay, process_events_since,
};
use flodbadd::process_events;

#[test]
fn the_relay_keeps_no_live_record_on_linux() {
    keep_live_processes_for_the_relay();
    let event: process_events::ProcessEvent = serde_json::from_value(serde_json::json!({
        "timestamp_ms": 1_000, "kind": "Fork", "pid": 4_242, "ppid": 1,
        "process_name": "p", "process_path": "/usr/bin/p",
        "platform_path_marked": false,
    }))
    .expect("an event");
    process_events::push(event);

    let (events, _, live) = process_events::since_with_live(0, 16, 16)
        .expect("the ring is not contended in a process of its own");
    assert!(
        events.iter().any(|event| event.pid == 4_242),
        "the event was pushed"
    );
    assert!(live.is_none(), "the stream keeps a live record on Linux");

    let reply = process_events_since(0, &[]);
    assert!(!reply.contended);
    assert!(
        reply.live.is_none(),
        "the relay's reply carries a live part on Linux"
    );
}
