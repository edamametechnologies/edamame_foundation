//! A local listener in place of Sentry: it records every item of every
//! envelope this process sends, whatever its kind.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

/// One item of an envelope as it was sent.
#[derive(Debug)]
pub struct Item {
    /// The kind its header names: `event`, `transaction`, `log`...
    pub kind: String,
    /// `Null` when it is not JSON.
    pub payload: serde_json::Value,
}

/// Starts the listener; returns the DSN that points at it, and the items in
/// the order they arrived.
pub fn start() -> (String, mpsc::Receiver<Item>) {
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
                    let _ = tx.send(Item {
                        kind: header["type"].as_str().unwrap_or("unknown").to_string(),
                        payload: serde_json::from_str(payload).unwrap_or_default(),
                    });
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

/// Every item that arrives until none has for three seconds.
pub fn drain(items: &mpsc::Receiver<Item>) -> Vec<Item> {
    let mut received = Vec::new();
    while let Ok(item) = items.recv_timeout(Duration::from_secs(3)) {
        received.push(item);
    }
    received
}
