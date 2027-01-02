//! A panic reaches Sentry as one event, and an error line as one event
//! without the loaded-image list.
//!
//! The logger's panic hook logs the panic at error level, and Sentry's panic
//! integration sends the panic itself; the Sentry layer ignores the hook's
//! line (`edamame_panic` target), or every panic would be two events. The
//! loaded-image list goes only with an event that carries a stack trace.
//! The test runs the real logger against a local listener that records what
//! Sentry receives (its own binary: the logger and Sentry are process-wide).

#![cfg(feature = "crash-reports")]

mod sentry_listener;

use std::time::Duration;

fn is_panic(event: &serde_json::Value) -> bool {
    event["exception"]["values"]
        .as_array()
        .is_some_and(|values| values.iter().any(|v| v["type"] == "panic"))
}

fn images(event: &serde_json::Value) -> usize {
    event["debug_meta"]["images"]
        .as_array()
        .map_or(0, |images| images.len())
}

fn message(event: &serde_json::Value) -> String {
    event["message"]
        .as_str()
        .or_else(|| event["logentry"]["message"].as_str())
        .unwrap_or_default()
        .to_string()
}

#[test]
fn a_panic_is_one_sentry_event_and_an_error_line_carries_no_image_list() {
    // A debug build in a CI job reports nothing: this test is one there.
    for name in ["CI", "GITHUB_ACTIONS"] {
        std::env::remove_var(name);
    }
    let (dsn, items) = sentry_listener::start();
    edamame_foundation::logger::set_error_reporting_enabled(true);
    edamame_foundation::logger::init_logger("cli", &dsn, "test", "", &[]);

    let _ = std::thread::spawn(|| panic!("one panic for the test")).join();
    tracing::error!("one error line for the test");
    tracing::error!(target: "undeadlock", "lock took too long to acquire");
    if let Some(client) = sentry::Hub::current().client() {
        client.flush(Some(Duration::from_secs(5)));
    }

    let received: Vec<serde_json::Value> = sentry_listener::drain(&items)
        .into_iter()
        .map(|item| {
            assert_eq!(item.kind, "event", "{item:?}");
            item.payload
        })
        .collect();
    let summary: Vec<String> = received
        .iter()
        .map(|e| {
            format!(
                "panic={} images={} message={:?}",
                is_panic(e),
                images(e),
                message(e)
            )
        })
        .collect();

    let panics: Vec<_> = received.iter().filter(|e| is_panic(e)).collect();
    assert_eq!(panics.len(), 1, "one event per panic: {summary:?}");
    let lines: Vec<_> = received
        .iter()
        .filter(|e| message(e).contains("one error line for the test"))
        .collect();
    assert_eq!(lines.len(), 1, "the error line once: {summary:?}");
    assert_eq!(received.len(), 2, "nothing else: {summary:?}");
    assert!(
        images(panics[0]) > 0,
        "the panic carries the image list: {summary:?}"
    );
    assert_eq!(images(lines[0]), 0, "the error line does not: {summary:?}");
    let environment = if cfg!(debug_assertions) {
        "development"
    } else {
        "production"
    };
    for event in &received {
        assert_eq!(event["environment"], environment);
        assert!(event["server_name"].is_null(), "no host name");
    }
}
