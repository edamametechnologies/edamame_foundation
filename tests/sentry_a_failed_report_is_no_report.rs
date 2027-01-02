//! A report that cannot be sent is not reported.
//!
//! The TLS library logs a certificate that does not verify as an error line.
//! Reported, that line would go to the same server, fail the same way, and be
//! logged again.
//!
//! The test runs the real logger against a local server that presents such a
//! certificate (its own binary: the logger and Sentry are process-wide).

#![cfg(feature = "crash-reports")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

/// Self-signed, for 127.0.0.1; its key was not kept.
const CERTIFICATE: &str = "\
    3082017030820115a00302010202143f6f31728997259e518b87a9fe3343244e136098300a06082a8648ce3d\
    04030230143112301006035504030c096c6f63616c686f73743020170d3236313233313233313335385a180f\
    32313236313230373233313335385a30143112301006035504030c096c6f63616c686f73743059301306072a\
    8648ce3d020106082a8648ce3d030107034200040f75de69dda04bb54edf21a6e7468c425eead3bf67407d16\
    d1c690ce3bfb5933e0b932f7ec6f93f6b4b3f1c48c16280a90ef8f5e07a7c128df872c3fcb7b92bda3433041\
    301d0603551d0e04160414d5e745d3b8d9e262c9b98bb6dc15eb5f962dc463300f0603551d130101ff040530\
    030101ff300f0603551d110408300687047f000001300a06082a8648ce3d0403020349003046022100ea8875\
    f4d34fb0e11fe1195ecc4655016ac51681df2356a9d61ed7f33f4c2535022100f1379da77ab39941403ba5aa\
    69e1159576c88ccac58972e8bc9d127caca243a8\
";

fn certificate() -> Vec<u8> {
    let digits = CERTIFICATE.as_bytes().chunks(2);
    digits
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A length on three bytes, then the bytes.
fn sized(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[1..], bytes].concat()
}

/// One handshake message in its own TLS 1.2 record.
fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let message = [&[kind][..], &sized(body)].concat();
    let length = (message.len() as u16).to_be_bytes();
    [&[22, 3, 3][..], &length, &message].concat()
}

/// What a TLS 1.2 server says first. The client reads the certificate before
/// it looks at the signature, so no key is needed.
fn server_flight() -> Vec<u8> {
    let hello = [&[3, 3][..], &[7; 32], &[0, 0xc0, 0x2b, 0]].concat();
    let key_exchange = [&[3, 0, 0x1d, 32][..], &[9; 32], &[4, 3, 0, 8], &[1; 8]].concat();
    [
        handshake(2, &hello),
        handshake(11, &sized(&sized(&certificate()))),
        handshake(12, &key_exchange),
        handshake(14, &[]),
    ]
    .concat()
}

/// Starts the server; returns its port, and for each connection the alert the
/// client ended it with.
fn start() -> (u16, mpsc::Receiver<[u8; 7]>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut header = [0; 5];
            let mut alert = [0; 7];
            if stream.read_exact(&mut header).is_ok() {
                let length = u16::from_be_bytes([header[3], header[4]]);
                let _ = stream.read_exact(&mut vec![0; length.into()]);
                let _ = stream.write_all(&server_flight());
                let _ = stream.read_exact(&mut alert);
            }
            let _ = tx.send(alert);
        }
    });
    (port, rx)
}

#[test]
fn a_server_that_does_not_verify_is_tried_once_for_one_error() {
    // A debug build in a CI job reports nothing: this test is one there.
    for name in ["CI", "GITHUB_ACTIONS"] {
        std::env::remove_var(name);
    }
    let (port, connections) = start();
    let dsn = format!("https://0123456789abcdef0123456789abcdef@127.0.0.1:{port}/1");
    edamame_foundation::logger::set_error_reporting_enabled(true);
    edamame_foundation::logger::init_logger("cli", &dsn, "test", "", &[]);
    let client = sentry::Hub::current().client().expect("a Sentry client");

    tracing::error!("an error line");
    // The second waits for what the first attempt would have queued.
    for _ in 0..2 {
        assert!(client.flush(Some(Duration::from_secs(10))));
    }

    let alert = connections.recv_timeout(Duration::from_secs(10)).unwrap();
    let [kind, .., reason] = alert;
    assert_eq!(kind, 21, "no alert: {alert:?}");
    assert!(
        (42..=48).contains(&reason),
        "not about the certificate: {alert:?}"
    );
    let again = connections.recv_timeout(Duration::from_secs(3));
    assert!(again.is_err(), "the failure was reported: {again:?}");
}
