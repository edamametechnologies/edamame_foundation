use crate::helper_proto::*;
use crate::order_type::*;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose, Engine as _};
use edamame_proto::edamame_helper_client::EdamameHelperClient;
use edamame_proto::HelperRequest;
use std::str;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::timeout;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
use tracing::{debug, trace, warn};
use undeadlock::{CustomMutex, CustomMutexExt};

pub static HELPER_FATAL_ERROR: AtomicBool = AtomicBool::new(false);

pub const UTILITY_ORDER_NAMES: &[&str] = &[
    "arp_resolve",
    "attest_binaries",
    "attest_dev_trees",
    "augment_custom_whitelists",
    "broadcast_ping",
    "clear_capture_sessions",
    "clear_file_events",
    "collect_agent_transcripts",
    "collect_agent_visibility",
    "collect_sensor_coverage",
    "collect_workspace_inventory",
    "compare_custom_whitelists",
    "confirm_absent_instruction_paths",
    "create_custom_whitelists",
    "detect_agent_clis",
    "get_blacklists",
    "get_file_events",
    "get_file_monitor_status",
    "get_filter",
    "get_logs",
    "get_managed_secrets",
    "get_neighbors",
    "get_packet_stats",
    "get_peer_ids",
    "get_sessions",
    "get_whitelist_conformance",
    "get_whitelist_exceptions",
    "get_whitelist_name",
    "get_whitelists",
    "getappleid_email",
    "harness_print_mode",
    "helper_check",
    "helper_flags",
    "helper_instance",
    "is_capturing",
    "kill_process",
    "mdns_resolve",
    "merge_custom_whitelists",
    "model_authenticity",
    "process_credential_signals",
    "process_events_since",
    "process_open_files",
    "read_instruction_content",
    "record_own_check_processes",
    "resolve_rpc_peer",
    "restart_capture",
    "reveal_path_in_file_manager",
    "run_agent_cli_fix_interactive",
    "run_agent_cli_insight",
    "scan_secret_content",
    "set_custom_blacklists",
    "set_custom_whitelists",
    "set_error_reporting",
    "set_filter",
    "set_whitelist",
    "start_capture",
    "start_file_monitor",
    "stop_capture",
    "stop_file_monitor",
    "store_writers_since",
];

/// Utility orders whose response carries secrets: never logged, even at trace.
pub const SECRET_BEARING_UTILITY_ORDERS: &[&str] = &["get_managed_secrets"];

/// Utility orders whose response the client traces by its size only: it is
/// large, and what an extractor kept of transcript lines is not trace
/// material.
pub const SIZE_ONLY_TRACE_UTILITY_ORDERS: &[&str] = &["store_writers_since"];

/// `arg2` a caller sends with `scan_secret_content` or `attest_dev_trees` to
/// get the budgeted reply -- `SecretContentScan` / `DevTreeAttestationBatch`,
/// the results plus a `truncated` flag -- instead of the bare result array.
///
/// Compatible in both directions across a helper / app version skew: helpers
/// before 2.0.3 ignore `arg2` on these orders and answer with the bare array
/// (complete: they have no budget), and cores before 2.0.3 send an empty
/// `arg2` and get the bare array from a newer helper (stopped at the budget,
/// so in time for their 45 s bound). Neither side is sent a shape it does not
/// parse.
pub const BUDGETED_REPLY_ARG: &str = "budgeted";

// Version
pub static CARGO_PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Cached gRPC channel and its credential fingerprint.
/// The fingerprint (hash of ca_pem + client_pem + client_key) lets us
/// detect credential rotation and rebuild the channel. Held across the
/// connect (up to its 120 s timeout), so debug builds report a slow connect
/// as a long hold.
static CHANNEL_CACHE: once_cell::sync::Lazy<CustomMutex<Option<CachedChannel>>> =
    once_cell::sync::Lazy::new(|| CustomMutex::new(None));

struct CachedChannel {
    channel: Channel,
    cred_fingerprint: u64,
}

fn credential_fingerprint(ca_pem: &str, client_pem: &str, client_key: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    ca_pem.hash(&mut hasher);
    client_pem.hash(&mut hasher);
    client_key.hash(&mut hasher);
    hasher.finish()
}

fn decode_and_build_tls(
    ca_pem: &str,
    client_pem: &str,
    client_key: &str,
) -> Result<ClientTlsConfig> {
    let ca_decoded = general_purpose::STANDARD.decode(ca_pem)?;
    let ca_str = str::from_utf8(&ca_decoded)?;
    let ca_cert = Certificate::from_pem(ca_str);

    let cert_decoded = general_purpose::STANDARD.decode(client_pem)?;
    let cert_str = str::from_utf8(&cert_decoded)?;

    let key_decoded = general_purpose::STANDARD.decode(client_key)?;
    let key_str = str::from_utf8(&key_decoded)?;

    let identity = Identity::from_pem(cert_str, key_str);

    Ok(ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(ca_cert)
        .identity(identity))
}

async fn connect_channel(tls: ClientTlsConfig, target: &'static str) -> Result<Channel> {
    let endpoint = Channel::from_static(target)
        .tls_config(tls)?
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(120))
        .keep_alive_while_idle(true);

    let channel = timeout(Duration::from_secs(120), endpoint.connect()).await??;
    Ok(channel)
}

async fn get_or_create_channel(
    ca_pem: &str,
    client_pem: &str,
    client_key: &str,
    target: &'static str,
) -> Result<Channel> {
    let fp = credential_fingerprint(ca_pem, client_pem, client_key);
    let mut cache = CHANNEL_CACHE.lock().await;

    if let Some(cached) = cache.as_ref() {
        if cached.cred_fingerprint == fp {
            return Ok(cached.channel.clone());
        }
        debug!("Credential fingerprint changed, rebuilding gRPC channel");
    }

    let tls = decode_and_build_tls(ca_pem, client_pem, client_key)?;
    let channel = connect_channel(tls, target).await?;

    *cache = Some(CachedChannel {
        channel: channel.clone(),
        cred_fingerprint: fp,
    });

    Ok(channel)
}

/// Invalidate the cached channel so the next call creates a fresh connection.
/// Best effort, as before: a caller building a channel right now holds the
/// lock and replaces the entry anyway.
fn invalidate_channel_cache() {
    let _ = CHANNEL_CACHE.try_with(|cache| *cache = None);
}

pub async fn helper_run_utility(
    subordertype: &str,
    arg1: &str,
    arg2: &str,
    ca_pem: &str,
    client_pem: &str,
    client_key: &str,
    target: &'static str,
) -> Result<String> {
    // No signature for utility orders
    match helper_run(
        "utilityorder",
        subordertype,
        arg1,
        arg2,
        "",
        ca_pem,
        client_pem,
        client_key,
        target,
    )
    .await
    {
        Ok(result) => {
            trace!("Unsetting the HELPER_FATAL_ERROR flag");
            HELPER_FATAL_ERROR.store(false, Ordering::Relaxed);
            Ok(result)
        }
        Err(e) => {
            if e.to_string().contains("Fatal") {
                trace!("Setting the HELPER_FATAL_ERROR flag");
                HELPER_FATAL_ERROR.store(true, Ordering::Relaxed);
            }
            Err(e)
        }
    }
}

pub async fn helper_run_metric(
    subordertype: MetricOrderType,
    threat: &str,
    username: &str,
    signature: &str,
    ca_pem: &str,
    client_pem: &str,
    client_key: &str,
    target: &'static str,
) -> Result<String> {
    // Convert to string using the Display trait
    match helper_run(
        "metricorder",
        &subordertype.to_string(),
        threat,
        username,
        signature,
        ca_pem,
        client_pem,
        client_key,
        target,
    )
    .await
    {
        Ok(result) => {
            trace!("Unsetting the HELPER_FATAL_ERROR flag");
            HELPER_FATAL_ERROR.store(false, Ordering::Relaxed);
            Ok(result)
        }
        Err(e) => {
            if e.to_string().contains("Fatal") {
                trace!("Setting the HELPER_FATAL_ERROR flag");
                HELPER_FATAL_ERROR.store(true, Ordering::Relaxed);
            }
            Err(e)
        }
    }
}

async fn helper_run(
    ordertype: &str,
    subordertype: &str,
    arg1: &str,
    arg2: &str,
    signature: &str,
    ca_pem: &str,
    client_pem: &str,
    client_key: &str,
    target: &'static str,
) -> Result<String> {
    trace!("helper_run {} / {}", ordertype, subordertype);

    let result = helper_run_with_channel(
        ordertype,
        subordertype,
        arg1,
        arg2,
        signature,
        ca_pem,
        client_pem,
        client_key,
        target,
    )
    .await;

    match result {
        Ok(output) => Ok(output),
        Err(first_err) => {
            warn!(
                "gRPC call {} / {} failed on cached channel, retrying with fresh connection: {}",
                ordertype, subordertype, first_err
            );
            invalidate_channel_cache();
            helper_run_with_channel(
                ordertype,
                subordertype,
                arg1,
                arg2,
                signature,
                ca_pem,
                client_pem,
                client_key,
                target,
            )
            .await
        }
    }
}

/// The error for a request the helper failed: the message callers have always
/// logged and matched (`HELPER_FATAL_ERROR` looks for "Fatal" in it), with the
/// gRPC status kept as its source so [`helper_answered_with_error`] can read
/// the status code instead of parsing text.
fn helper_status_error(
    ordertype: &str,
    subordertype: &str,
    status: tonic::Status,
) -> anyhow::Error {
    let message = format!(
        "Error sending request {} / {} to helper: {:?}",
        ordertype, subordertype, status
    );
    anyhow::Error::new(status).context(message)
}

/// Whether a failed order reached the helper and the helper answered it with
/// an error. `helper_rx::rpc_run_safe` returns every order it ran and failed
/// as an `Internal` status built from the error text, with no source; asking
/// again gets the same answer (an order that helper does not implement, a
/// version it refuses during an upgrade). Anything else -- a refused or broken
/// connection, a timeout, a status tonic derived from an HTTP/2 error (it
/// keeps that error as the source) -- left the order unanswered, and asking
/// again can succeed once the helper is back.
pub fn helper_answered_with_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<tonic::Status>().is_some_and(|status| {
            status.code() == tonic::Code::Internal && std::error::Error::source(status).is_none()
        })
    })
}

async fn helper_run_with_channel(
    ordertype: &str,
    subordertype: &str,
    arg1: &str,
    arg2: &str,
    signature: &str,
    ca_pem: &str,
    client_pem: &str,
    client_key: &str,
    target: &'static str,
) -> Result<String> {
    let channel = get_or_create_channel(ca_pem, client_pem, client_key, target).await?;

    let mut client = EdamameHelperClient::new(channel)
        .max_decoding_message_size(1000 * 1024 * 1024)
        .max_encoding_message_size(1000 * 1024 * 1024);

    let request = tonic::Request::new(HelperRequest {
        ordertype: ordertype.to_owned(),
        subordertype: subordertype.to_owned(),
        arg1: arg1.to_owned(),
        arg2: arg2.to_owned(),
        signature: signature.to_owned(),
        version: CARGO_PKG_VERSION.to_string(),
    });

    let response = match timeout(Duration::from_secs(180), client.execute(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(status)) => return Err(helper_status_error(ordertype, subordertype, status)),
        Err(_) => {
            return Err(anyhow!(
                "Timeout sending request {} / {} to helper (180s exceeded)",
                ordertype,
                subordertype,
            ))
        }
    };
    let output = response.into_inner().output;
    if SECRET_BEARING_UTILITY_ORDERS.contains(&subordertype)
        || SIZE_ONLY_TRACE_UTILITY_ORDERS.contains(&subordertype)
    {
        trace!("Helper response: <{} bytes, redacted>", output.len());
    } else {
        trace!("Helper response: {:?}", output);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names of every utility order that `helper_rx.rs` knows how to dispatch.
    ///
    /// Two shapes are extracted:
    /// - `"order_name" => ...` arms inside the `"utilityorder" => match
    ///   subordertype { ... }` block of `handle_order` (the production
    ///   dispatcher);
    /// - `("utilityorder", "order_name") => ...` tuple arms anywhere in the
    ///   file (the in-file mock helper server used by the transport tests).
    ///
    /// Other `match` blocks in the file (metric orders, `"cli"` /
    /// `"internal"` implementation kinds, ...) are deliberately NOT
    /// scanned: the string-arm extraction is scoped to the utility-order
    /// dispatch block only.
    fn dispatched_utility_order_names() -> std::collections::BTreeSet<String> {
        const RX: &str = include_str!("helper_rx.rs");
        let mut names = std::collections::BTreeSet::new();

        let lines: Vec<&str> = RX.lines().collect();
        let start = lines
            .iter()
            .position(|l| l.trim() == r#""utilityorder" => match subordertype {"#)
            .expect("helper_rx.rs must contain the utility-order dispatch block");
        let block_indent = lines[start].len() - lines[start].trim_start().len();

        for line in &lines[start + 1..] {
            let indent = line.len() - line.trim_start().len();
            // The block closes at the first line back at the block's own
            // indentation (`},`).
            if !line.trim().is_empty() && indent <= block_indent {
                break;
            }
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix('"') {
                if let Some(end) = rest.find('"') {
                    let name = &rest[..end];
                    if rest[end + 1..].trim_start().starts_with("=>")
                        && name
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                    {
                        names.insert(name.to_string());
                    }
                }
            }
        }

        // Tuple-pattern arms: ("utilityorder", "name") =>
        for line in &lines {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix(r#"("utilityorder", ""#) {
                if let Some(end) = rest.find('"') {
                    if rest[end + 1..].trim_start().starts_with(") =>") {
                        names.insert(rest[..end].to_string());
                    }
                }
            }
        }

        names
    }

    /// `UTILITY_ORDER_NAMES` is the security boundary that core's
    /// `helper_utility_order` enforces before dispatch; `helper_rx.rs` is the
    /// set of orders the helper actually implements. The two MUST be the same
    /// set: an arm without an allowlist entry is dead code nobody can reach,
    /// and an allowlist entry without an arm is a runtime "unknown or
    /// unimplemented utilityorder" error that only shows up in the field.
    #[test]
    fn test_utility_order_allowlist_matches_dispatch() {
        let dispatched = dispatched_utility_order_names();
        let allowed: std::collections::BTreeSet<String> =
            UTILITY_ORDER_NAMES.iter().map(|s| s.to_string()).collect();

        assert!(
            !dispatched.is_empty(),
            "extraction found no dispatch arms -- the parser is broken"
        );

        let not_allowed: Vec<&String> = dispatched.difference(&allowed).collect();
        let not_dispatched: Vec<&String> = allowed.difference(&dispatched).collect();

        assert!(
            not_allowed.is_empty() && not_dispatched.is_empty(),
            "UTILITY_ORDER_NAMES (helper_tx.rs) and the utility-order dispatch (helper_rx.rs) disagree.\n\
             dispatched in helper_rx.rs but missing from UTILITY_ORDER_NAMES: {:?}\n\
             in UTILITY_ORDER_NAMES but no dispatch arm in helper_rx.rs: {:?}",
            not_allowed,
            not_dispatched
        );
    }

    #[test]
    fn test_utility_order_allowlist_sorted_and_unique() {
        let mut sorted = UTILITY_ORDER_NAMES.to_vec();
        sorted.sort_unstable();
        assert_eq!(
            UTILITY_ORDER_NAMES,
            sorted.as_slice(),
            "UTILITY_ORDER_NAMES must be kept sorted"
        );
        sorted.dedup();
        assert_eq!(
            UTILITY_ORDER_NAMES.len(),
            sorted.len(),
            "UTILITY_ORDER_NAMES contains duplicates"
        );
        for name in UTILITY_ORDER_NAMES {
            assert!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "order name {:?} is not snake_case",
                name
            );
        }
    }

    /// An order error the helper returned (`rpc_run_safe`: `Internal`, no
    /// source) is told apart from an order that went unanswered, and the
    /// message callers log and match keeps its old text.
    #[test]
    fn an_order_error_from_the_helper_is_told_apart_from_no_answer() {
        let order_error = || {
            tonic::Status::internal(
                "Order error : unknown or unimplemented utilityorder attest_dev_trees",
            )
        };
        let answered = helper_status_error("utilityorder", "attest_dev_trees", order_error());
        assert!(helper_answered_with_error(&answered));
        assert_eq!(
            answered.to_string(),
            format!(
                "Error sending request utilityorder / attest_dev_trees to helper: {:?}",
                order_error()
            )
        );
        let fatal = helper_status_error(
            "utilityorder",
            "helper_check",
            tonic::Status::internal("Fatal order error : invalid version format"),
        );
        assert!(fatal.to_string().contains("Fatal"), "{fatal}");

        let mut from_http2 = tonic::Status::internal("h2 protocol error");
        from_http2.set_source(std::sync::Arc::new(std::io::Error::other("stream reset")));
        for unanswered in [
            helper_status_error(
                "utilityorder",
                "scan_secret_content",
                tonic::Status::unavailable("tcp connect error"),
            ),
            helper_status_error(
                "utilityorder",
                "scan_secret_content",
                tonic::Status::cancelled("operation was canceled"),
            ),
            helper_status_error("utilityorder", "scan_secret_content", from_http2),
            anyhow!(
                "Timeout sending request utilityorder / scan_secret_content to helper (180s exceeded)"
            ),
            anyhow!("scan_secret_content helper utility timed out after 45s"),
        ] {
            assert!(!helper_answered_with_error(&unanswered), "{unanswered:#}");
        }
    }

    #[test]
    fn test_certificate_decoding_and_creation() {
        let ca_pem = std::env::var("EDAMAME_CA_PEM")
            .unwrap_or("".to_string())
            .trim_matches('"')
            .to_string();
        let client_pem = std::env::var("EDAMAME_CLIENT_PEM")
            .unwrap_or("".to_string())
            .trim_matches('"')
            .to_string();
        let client_key = std::env::var("EDAMAME_CLIENT_KEY")
            .unwrap_or("".to_string())
            .trim_matches('"')
            .to_string();

        // Decode the CA certificate
        let server_root_ca_cert_base64 = ca_pem;
        let server_root_ca_cert_decoded = general_purpose::STANDARD
            .decode(&server_root_ca_cert_base64)
            .expect("Failed to decode server root CA certificate");
        let server_root_ca_cert = str::from_utf8(&server_root_ca_cert_decoded)
            .expect("Failed to convert server root CA certificate to string");
        let server_root_ca_cert = Certificate::from_pem(server_root_ca_cert);

        // Decode the client certificate
        let client_cert_base64 = client_pem;
        let client_cert_decoded = general_purpose::STANDARD
            .decode(&client_cert_base64)
            .expect("Failed to decode client certificate");
        let client_cert = str::from_utf8(&client_cert_decoded)
            .expect("Failed to convert client certificate to string");

        // Decode the client key
        let client_key_base64 = client_key;
        let client_key_decoded = general_purpose::STANDARD
            .decode(&client_key_base64)
            .expect("Failed to decode client key");
        let client_key =
            str::from_utf8(&client_key_decoded).expect("Failed to convert client key to string");

        // Create client identity
        let client_identity = Identity::from_pem(client_cert, client_key);

        // Create TLS config
        let _ = ClientTlsConfig::new()
            .domain_name("localhost")
            .ca_certificate(server_root_ca_cert)
            .identity(client_identity);
    }
}
