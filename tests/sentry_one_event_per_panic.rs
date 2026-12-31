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

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

/// A local HTTP listener that answers every request and forwards each event
/// item of each envelope; returns the DSN that points at it.
fn listener() -> (String, mpsc::Receiver<serde_json::Value>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; length];
            if reader.read_exact(&mut body).is_ok() {
                let text = String::from_utf8_lossy(&body);
                let mut lines = text.lines();
                let _envelope_header = lines.next();
                while let Some(item_header) = lines.next() {
                    let Some(payload) = lines.next() else { break };
                    let header: serde_json::Value =
                        serde_json::from_str(item_header).unwrap_or_default();
                    if header["type"] == "event" {
                        if let Ok(event) = serde_json::from_str(payload) {
                            let _ = tx.send(event);
                        }
                    }
                }
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
        }
    });
    (
        format!("http://0123456789abcdef0123456789abcdef@127.0.0.1:{port}/1"),
        rx,
    )
}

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
    let (dsn, events) = listener();
    edamame_foundation::logger::set_error_reporting_enabled(true);
    edamame_foundation::logger::init_logger("cli", &dsn, "test", "", &[]);

    let _ = std::thread::spawn(|| panic!("one panic for the test")).join();
    tracing::error!("one error line for the test");
    if let Some(client) = sentry::Hub::current().client() {
        client.flush(Some(Duration::from_secs(5)));
    }

    let mut received = Vec::new();
    while let Ok(event) = events.recv_timeout(Duration::from_secs(3)) {
        received.push(event);
    }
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
}
