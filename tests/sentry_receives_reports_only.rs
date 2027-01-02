//! Error lines and sampled transactions are all that reaches Sentry, scrubbed,
//! and nothing does once error reports are off.
//!
//! The test runs the real logger against a local listener that records every
//! item it receives (its own binary: the logger and Sentry are process-wide).

#![cfg(feature = "crash-reports")]

mod sentry_listener;

use sentry::protocol::{Envelope, Log, LogLevel, Metric, MetricType};
use std::time::{Duration, SystemTime};

/// Spans of which none is sampled about once in 10^19 runs (one in five is).
const SPANS: usize = 200;

fn span() -> tracing::Span {
    tracing::info_span!("work", password = "hunter2", path = "/Users/alice/x")
}

/// What a crate of a build would send with the library's `logs` and `metrics`
/// features on.
fn a_log_and_a_metric() -> Envelope {
    let mut envelope = Envelope::new();
    envelope.add_item(vec![Log {
        level: LogLevel::Info,
        body: "a structured log".into(),
        trace_id: None,
        timestamp: SystemTime::now(),
        severity_number: None,
        attributes: Default::default(),
    }]);
    envelope.add_item(vec![Metric {
        r#type: MetricType::Counter,
        name: "a.metric".into(),
        value: 1.0,
        timestamp: SystemTime::now(),
        trace_id: Default::default(),
        span_id: None,
        unit: None,
        attributes: Default::default(),
    }]);
    envelope
}

#[test]
fn only_errors_and_transactions_leave_and_nothing_once_reports_are_off() {
    // A debug build in a CI job reports nothing: this test is one there.
    for name in ["CI", "GITHUB_ACTIONS"] {
        std::env::remove_var(name);
    }
    let (dsn, items) = sentry_listener::start();
    edamame_foundation::logger::set_error_reporting_enabled(true);
    edamame_foundation::logger::init_logger("cli", &dsn, "test", "", &[]);
    let client = sentry::Hub::current().client().expect("a Sentry client");
    let flush = || assert!(client.flush(Some(Duration::from_secs(10))));

    tracing::debug!("a debug line");
    tracing::info!("an information line");
    tracing::warn!("a warning line");
    client.send_envelope(a_log_and_a_metric());
    tracing::error!(api_key = "plain-secret", "an error line");
    // Within the dedup window: dropped, which the library counts and would
    // report with the next envelope.
    tracing::error!(api_key = "plain-secret", "an error line");
    flush();
    for _ in 0..SPANS {
        let _entered = span().entered();
    }
    flush();

    let received = sentry_listener::drain(&items);
    let text = format!("{received:?}");
    let of = |kind: &str| received.iter().filter(|item| item.kind == kind).count();
    assert_eq!(of("event"), 1, "the error line once: {text}");
    assert!(of("transaction") > 0, "no transaction: {text}");
    assert_eq!(
        of("event") + of("transaction"),
        received.len(),
        "another kind of item left: {text}"
    );
    let event = received.iter().find(|item| item.kind == "event").unwrap();
    assert_eq!(event.payload["message"], "an error line", "{text}");
    assert!(text.contains("/Users/<user>/x"), "{text}");
    for hidden in [
        "a debug line",
        "an information line",
        "a warning line",
        "a structured log",
        "a.metric",
        "plain-secret",
        "hunter2",
        "alice",
    ] {
        assert!(!text.contains(hidden), "{hidden:?} left: {text}");
    }

    // Transactions that started while reports were on, too.
    let started: Vec<_> = (0..SPANS).map(|_| span()).collect();
    edamame_foundation::logger::set_error_reporting_enabled(false);
    drop(started);
    tracing::error!("an error line with reports off");
    client.send_envelope(a_log_and_a_metric());
    flush();
    let received = sentry_listener::drain(&items);
    assert!(received.is_empty(), "left with reports off: {received:?}");
}
