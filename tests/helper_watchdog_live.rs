//! The helper watchdog on a real clock, in a process of its own: it installs
//! a global tracing subscriber to read the lines, and the watchdog starts
//! once per process.
//!
//! About 40 s of real time, so it is ignored in the default run:
//! `cargo test --features packetcapture,fim --test helper_watchdog_live -- --ignored`.
//! The decision itself is tested on a fake clock in `helper_watchdog`; this
//! test is the one that sees the heartbeat task and the watchdog thread
//! together (a watchdog that reads the clock instead of the heartbeat, or a
//! heartbeat that stops beating, fails it).

#![cfg(feature = "monitoring")]

use edamame_foundation::helper_watchdog::{start, track_order};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

/// Every event's message, with when it was logged.
struct Capture(Sender<(Instant, String)>);

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        let _ = self.0.send((Instant::now(), message.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The watchdog thread reports a stall while every async worker of the
/// runtime is held, names the order in flight, says nothing while the
/// runtime is healthy, reports the recovery, and stops with its runtime.
#[test]
#[ignore = "about 40 s of real time; run on demand with --ignored"]
fn the_watchdog_reports_while_every_worker_is_held() {
    let (tx, rx): (Sender<(Instant, String)>, Receiver<(Instant, String)>) = channel();
    tracing::subscriber::set_global_default(Capture(tx)).expect("global subscriber");
    let t0 = Instant::now();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    assert!(start(rt.handle()), "the watchdog started");
    // 13 s of a healthy runtime first: no stall line may appear.
    std::thread::sleep(secs(13));
    let ticket = track_order("watchdog_probe_order", secs(1));
    let held_from = Instant::now();
    let release = held_from + secs(16);
    // More tasks than workers, each holding its worker until `release`.
    for _ in 0..4 {
        rt.spawn(async move {
            let now = Instant::now();
            if now < release {
                std::thread::sleep(release - now);
            }
        });
    }
    std::thread::sleep(secs(21));
    drop(ticket);
    rt.shutdown_timeout(secs(5));
    std::thread::sleep(secs(3));
    let lines: Vec<(Duration, String)> = rx
        .try_iter()
        .map(|(at, line)| (at.saturating_duration_since(t0), line))
        .collect();
    for (at, line) in &lines {
        println!("{:>6.1}s {}", at.as_secs_f64(), line);
    }
    let held_at = held_from.saturating_duration_since(t0);
    let stall: Vec<&(Duration, String)> = lines
        .iter()
        .filter(|(_, l)| l.starts_with("Helper async runtime unresponsive"))
        .collect();
    assert!(
        stall.iter().all(|(at, _)| *at >= held_at),
        "a stall line while the runtime was healthy: {:?}",
        stall
    );
    assert!(
        !stall.is_empty(),
        "no stall line while every worker was held"
    );
    assert!(
        stall[0].1.contains("watchdog_probe_order"),
        "{}",
        stall[0].1
    );
    assert!(stall.len() <= 2, "{} stall lines", stall.len());
    assert!(
        lines
            .iter()
            .any(|(_, l)| l.starts_with("Helper async runtime responsive again")),
        "no recovery line"
    );
    assert!(
        lines
            .iter()
            .any(|(_, l)| l.starts_with("Helper watchdog stopped")),
        "the watchdog did not stop with its runtime"
    );
}
