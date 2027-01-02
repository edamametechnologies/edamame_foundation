//! What leaves for Sentry, and how.
//!
//! The Sentry library hands everything it sends to a transport, and this is
//! the one [`crate::logger`] gives it. It lets two kinds of item through, the
//! error event and the sampled transaction, and only while error reports are
//! on. Everything else the library can make (log lines, metrics, sessions,
//! attachments, check-ins, its counts of dropped reports) stops here, even if
//! another crate of a build turns on the feature that makes it.
//!
//! The HTTP client is the one of every other request of the workspace
//! (`threatmodels_rs::tls`): one TLS stack, and the certificates the platform
//! trusts, a TLS-inspecting proxy's included.

use crate::logger::{error_reporting_enabled, scrub_sentry_transaction};
use sentry::protocol::EnvelopeItem;
use sentry::transports::{RateLimiter, RateLimitingCategory};
use sentry::{Envelope, Transport, TransportFactory, TransportOptions};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::time::Duration;
use tracing::subscriber::NoSubscriber;

/// Reports that wait for the network; one more is dropped.
const QUEUE: usize = 30;
/// For one report, from the connection to the end of the answer.
const TIMEOUT: Duration = Duration::from_secs(30);

enum Task {
    Send(Box<Envelope>),
    /// Answered once every task before it is done.
    Flush(SyncSender<()>),
}

/// Makes the [`ReportTransport`] of a Sentry client.
pub(crate) struct ReportTransportFactory;

impl TransportFactory for ReportTransportFactory {
    fn create_transport_with_options(&self, options: TransportOptions) -> Arc<dyn Transport> {
        let (queue, tasks) = sync_channel(QUEUE);
        // Without its thread the transport drops what it is given.
        let _ = std::thread::Builder::new()
            .name("sentry-transport".into())
            .spawn(move || send_all(options, tasks));
        Arc::new(ReportTransport { queue })
    }
}

struct ReportTransport {
    queue: SyncSender<Task>,
}

impl Transport for ReportTransport {
    fn send_envelope(&self, envelope: Envelope) {
        // Off is asked again here: `before_send` sees no transaction, and one
        // that started before the setting was turned off ends after it.
        if !error_reporting_enabled() {
            return;
        }
        if let Some(report) = report_in(envelope) {
            // Never waits: this runs on the thread that logged the error.
            let _ = self.queue.try_send(Task::Send(Box::new(report)));
        }
    }

    fn flush(&self, timeout: Duration) -> bool {
        let (done, flushed) = sync_channel(1);
        self.queue.send(Task::Flush(done)).is_ok() && flushed.recv_timeout(timeout).is_ok()
    }
}

/// The part of an envelope that may leave, `None` when there is none. An
/// event was scrubbed by `before_send`; the library has no such call for a
/// transaction, which is scrubbed here.
fn report_in(envelope: Envelope) -> Option<Envelope> {
    let mut report = Envelope::new().with_headers(envelope.headers().clone());
    for item in envelope.into_items() {
        match item {
            EnvelopeItem::Event(_) => report.add_item(item),
            EnvelopeItem::Transaction(mut transaction) => {
                scrub_sentry_transaction(&mut transaction);
                report.add_item(*transaction);
            }
            _ => {}
        }
    }
    report.items().next().is_some().then_some(report)
}

/// The transport's thread: one report after the other, within the limits
/// Sentry answers with.
fn send_all(options: TransportOptions, tasks: Receiver<Task>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let url = options.dsn.envelope_api_url().to_string();
    let auth = options.dsn.to_auth(Some(&options.user_agent)).to_string();
    let mut limits = RateLimiter::new();
    // Made for the first report: most processes never send one.
    let mut client = None;
    for task in tasks {
        let report = match task {
            Task::Send(report) => report,
            Task::Flush(done) => {
                let _ = done.send(());
                continue;
            }
        };
        let Some(report) = report.filter(|item: &EnvelopeItem| within_limits(item, &limits)) else {
            continue;
        };
        // What the libraries log about this request (a certificate that does
        // not verify is an error line) would be the next report, and that one
        // would fail the same way.
        let sent = tracing::subscriber::with_default(NoSubscriber::default(), || {
            if client.is_none() {
                client = Some(http_client(&options)?);
            }
            match &client {
                Some(client) => runtime.block_on(send(client, &url, &auth, &report, &mut limits)),
                None => Ok(()),
            }
        });
        if let Err(e) = sent {
            tracing::debug!("An error report was not sent: {}", e.without_url());
        }
    }
}

fn within_limits(item: &EnvelopeItem, limits: &RateLimiter) -> bool {
    limits.is_enabled(match item {
        EnvelopeItem::Event(_) => RateLimitingCategory::Error,
        EnvelopeItem::Transaction(_) => RateLimitingCategory::Transaction,
        _ => RateLimitingCategory::Any,
    })
}

/// The proxies are those the library read in the environment, before the ones
/// reqwest finds itself. Certificates are always verified.
fn http_client(options: &TransportOptions) -> reqwest::Result<reqwest::Client> {
    let mut builder = threatmodels_rs::tls::client_builder().timeout(TIMEOUT);
    if let Some(Ok(proxy)) = options.http_proxy.as_deref().map(reqwest::Proxy::http) {
        builder = builder.proxy(proxy);
    }
    if let Some(Ok(proxy)) = options.https_proxy.as_deref().map(reqwest::Proxy::https) {
        builder = builder.proxy(proxy);
    }
    builder.build()
}

async fn send(
    client: &reqwest::Client,
    url: &str,
    auth: &str,
    report: &Envelope,
    limits: &mut RateLimiter,
) -> reqwest::Result<()> {
    let mut body = Vec::new();
    if report.to_writer(&mut body).is_err() {
        return Ok(());
    }
    let request = client.post(url).header("X-Sentry-Auth", auth).body(body);
    let response = request.send().await?;
    let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok());
    if let Some(categories) = header("x-sentry-rate-limits") {
        limits.update_from_sentry_header(categories);
    } else if let Some(delay) = header("retry-after") {
        limits.update_from_retry_after(delay);
    } else if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        limits.update_from_429();
    }
    // Read to its end, so that the connection serves the next report.
    let _ = response.bytes().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry::protocol::{
        client_report, Attachment, Context, Event, Log, LogLevel, Metric, MetricType, Span,
        TraceContext, Transaction,
    };
    use std::time::SystemTime;

    fn kinds(envelope: &Envelope) -> Vec<&'static str> {
        envelope
            .items()
            .map(|item| match item {
                EnvelopeItem::Event(_) => "event",
                EnvelopeItem::Transaction(_) => "transaction",
                _ => "another",
            })
            .collect()
    }

    fn log() -> Vec<Log> {
        vec![Log {
            level: LogLevel::Error,
            body: "a log line".into(),
            trace_id: None,
            timestamp: SystemTime::now(),
            severity_number: None,
            attributes: Default::default(),
        }]
    }

    fn metric() -> Vec<Metric> {
        vec![Metric {
            r#type: MetricType::Counter,
            name: "a.metric".into(),
            value: 1.0,
            timestamp: SystemTime::now(),
            trace_id: Default::default(),
            span_id: None,
            unit: None,
            attributes: Default::default(),
        }]
    }

    fn client_report() -> client_report::Report {
        client_report::Report::new([client_report::Item::new(
            client_report::Category::Error,
            client_report::Reason::BeforeSend,
            3,
        )])
    }

    fn session() -> EnvelopeItem {
        let text = br#"{}
{"type":"session"}
{"sid":"da3c4e2e-1c1a-4a0e-8d3c-1c1a4a0e8d3c","started":"2026-01-01T00:00:00Z","attrs":{"release":"1"}}
"#;
        let session = Envelope::from_slice(text).unwrap().into_items().next();
        session.unwrap()
    }

    /// Alone, or beside a report: what the library can make besides events
    /// and transactions does not leave.
    #[test]
    fn a_log_line_a_metric_or_a_session_is_no_report() {
        let others: Vec<(&str, EnvelopeItem)> = vec![
            ("log", log().into()),
            ("metric", metric().into()),
            ("session", session()),
            ("count of dropped reports", client_report().into()),
            (
                "attachment",
                Attachment {
                    buffer: b"content".to_vec(),
                    filename: "file.txt".into(),
                    ..Default::default()
                }
                .into(),
            ),
        ];
        for (name, other) in others {
            let mut alone = Envelope::new();
            alone.add_item(other.clone());
            assert!(report_in(alone).is_none(), "{name} left alone");

            let mut beside = Envelope::from(Event::default());
            let id = beside.uuid().copied();
            beside.add_item(other);
            let report = report_in(beside).expect("the event leaves");
            assert_eq!(kinds(&report), ["event"], "{name} left beside an event");
            assert_eq!(report.uuid().copied(), id);
        }
        let raw = Envelope::from_bytes_raw(b"{}\n".to_vec()).unwrap();
        assert!(report_in(raw).is_none(), "an envelope nobody read");
    }

    #[test]
    fn a_transaction_is_scrubbed_as_an_event_is() {
        let secret = |name: &str| [(name.to_string(), serde_json::json!("hunter2"))].into();
        let text = "copy /Users/alice/x with token=ghp_0123456789abcdefghij0123";
        let transaction = Transaction {
            name: Some(text.into()),
            tags: [("note".to_string(), text.to_string())].into(),
            extra: secret("password"),
            contexts: [(
                "trace".to_string(),
                Context::from(TraceContext {
                    op: Some(text.into()),
                    description: Some(text.into()),
                    data: secret("api_key"),
                    ..Default::default()
                }),
            )]
            .into(),
            spans: vec![Span {
                op: Some(text.into()),
                description: Some(text.into()),
                tags: [("note".to_string(), text.to_string())].into(),
                data: secret("password"),
                ..Default::default()
            }],
            ..Default::default()
        };
        let report = report_in(transaction.into()).expect("a transaction leaves");
        assert_eq!(kinds(&report), ["transaction"]);
        let mut sent = Vec::new();
        report.to_writer(&mut sent).unwrap();
        let sent = String::from_utf8(sent).unwrap();
        for hidden in ["alice", "ghp_0123", "hunter2"] {
            assert!(!sent.contains(hidden), "{hidden} left: {sent}");
        }
        assert_eq!(sent.matches("/Users/<user>/x").count(), 7, "{sent}");
    }
}
