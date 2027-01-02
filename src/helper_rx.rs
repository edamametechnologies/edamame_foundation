use crate::helper_proto::*;
use crate::helper_rx_utility::*;
use crate::rpc_peer::{failed_call_budget, failed_call_line, sanitized_label, LineBudget};
use crate::runner_cli::*;
use crate::threat_factory::*;
use crate::version::Version;
use anyhow::{anyhow, Error, Result};
use base64::engine::general_purpose;
use base64::Engine;
use edamame_proto::edamame_helper_server::{EdamameHelper, EdamameHelperServer};
use edamame_proto::{HelperRequest, HelperResponse};
use flodbadd::process_events::now_ms;
use lazy_static::lazy_static;
use std::net::SocketAddr;
use std::str;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, Notify};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Code, Request, Response, Status};
use tracing::{debug, error, info, trace, warn};
use undeadlock::{CustomDashMap, CustomMutex};

lazy_static! {
    pub static ref BRANCH: Arc<CustomMutex<String>> = Arc::new(CustomMutex::new("".to_string()));
    // Single-flight dedup table. Each in-flight order is keyed by its full incoming RPC
    // tuple (see `order_key`) and stores a `broadcast::Sender` that the executor uses to
    // hand the eventual result to any duplicate that arrived while it was running.
    //
    // Followers DO NOT re-execute the order and DO NOT receive an error like
    // `Code::AlreadyExists`. They wait for the in-flight executor and return the same
    // result the executor returned -- the first identical order is doing the real work,
    // so returning that result on the duplicates is correct (and avoids the foot-gun
    // where a caller treats the duplicate-rejection error as if the underlying operation
    // had failed, then aggressively rolls back state on its own behalf).
    //
    // A concurrent map, not a mutex: registration is one `entry` operation, and the
    // executor's `Drop` must clear its slot synchronously (it cannot `.await` a lock).
    // No poisoning to recover from.
    static ref PENDING_ORDERS: CustomDashMap<String, broadcast::Sender<Result<String, String>>> =
        CustomDashMap::new("helper_pending_orders");
    // The unknown orders this process has logged (`unknown_order_error`), by
    // the start of their text (`UNKNOWN_ORDER_TEXT_MAX_CHARS`): each is the
    // dispatcher's warning once, not a line per order.
    static ref UNKNOWN_ORDERS_LOGGED: CustomDashMap<String, ()> =
        CustomDashMap::new("helper_unknown_orders_logged");
    // The orders in service on each connection, by the peer's address
    // (`ConnectionOrder`): it tells when a connection reaches
    // `HELPER_ORDERS_PER_CONNECTION`, which the server's limiter does not say.
    static ref CONNECTION_ORDERS: CustomDashMap<Option<std::net::SocketAddr>, usize> =
        CustomDashMap::new("helper_connection_orders");
}

/// Whether this process has said that a connection reached its limit of
/// orders in service (once: the count of each later time is at debug).
static CONNECTION_LIMIT_LOGGED: AtomicBool = AtomicBool::new(false);

/// One order in service on a connection, counted while it lives. Followers
/// count as the server's limiter counts them: each is a request holding a
/// slot while it waits for its executor.
struct ConnectionOrder<'a> {
    orders: &'a CustomDashMap<Option<std::net::SocketAddr>, usize>,
    connection: Option<std::net::SocketAddr>,
}

impl<'a> ConnectionOrder<'a> {
    /// Count an order on `connection`; also says how many orders that
    /// connection now has in service.
    fn enter(
        orders: &'a CustomDashMap<Option<std::net::SocketAddr>, usize>,
        connection: Option<std::net::SocketAddr>,
    ) -> (Self, usize) {
        let in_service = {
            let mut count = orders.entry(connection).or_insert(0);
            *count += 1;
            *count
        };
        (Self { orders, connection }, in_service)
    }
}

impl Drop for ConnectionOrder<'_> {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut count) =
            self.orders.entry(self.connection)
        {
            *count.get_mut() = count.get().saturating_sub(1);
            if *count.get() == 0 {
                count.remove();
            }
        }
    }
}

/// The connection an order came on, as the orders in service are counted
/// (`ConnectionOrder`): the peer's address and port, which tonic records for
/// a TCP connection with or without TLS. The test server's helper reads it
/// through this same function.
fn connection_key<T>(request: &Request<T>) -> Option<SocketAddr> {
    request.remote_addr()
}

/// A connection has `in_service` orders in service: at the limit, the next
/// ones on it wait for a slot. Said once at `warn!` (constant text), and the
/// count at debug each time. True when this call was the warning.
fn note_connection_orders(in_service: usize, limit: usize, logged: &AtomicBool) -> bool {
    if in_service < limit {
        return false;
    }
    debug!(
        "Helper: a connection has {} orders in service (limit {})",
        in_service, limit
    );
    if logged.swap(true, Ordering::AcqRel) {
        return false;
    }
    warn!("Helper: a connection reached its limit of orders in service; its next orders wait for a slot");
    true
}

/// Distinct unknown orders remembered for the once-only warning: about 64.
/// The names come from the client: past the bound, an unknown order is
/// logged at debug level only, and the set stops growing. The size check and
/// the insert are not one step, so first orders that arrive together can each
/// pass it: the set can end a few entries over, at most one per order
/// running at once.
const UNKNOWN_ORDERS_LOGGED_MAX: usize = 64;

/// How much of an unknown order's text is remembered and logged, in
/// characters: the order's name is the client's, of any length.
const UNKNOWN_ORDER_TEXT_MAX_CHARS: usize = 160;

// Version
pub static CARGO_PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

// Default upper bound for `metricorder/cli` executions inside the helper. Without this
// guard, a hung child process would keep its stdout/stderr pipe FDs open forever, which
// is exactly how the helper's PIPE FD count crept up to ~228 in production. Combined
// with the kill-on-timeout logic in `runner_cli::run_cli`, this caps the pipe lifetime
// to at most this many seconds.
pub const DEFAULT_CLI_ORDER_TIMEOUT_SECS: u64 = 60;

#[derive(Default)]
pub struct Helper {}

#[tonic::async_trait]
impl EdamameHelper for Helper {
    async fn execute(
        &self,
        request: Request<HelperRequest>,
    ) -> Result<Response<HelperResponse>, Status> {
        let certs = request
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("Client did not send its certificates"))?;

        trace!("Got {} peer certs!", certs.len());

        let (_in_service, count) =
            ConnectionOrder::enter(&CONNECTION_ORDERS, connection_key(&request));
        note_connection_orders(
            count,
            crate::helper_tx::HELPER_ORDERS_PER_CONNECTION,
            &CONNECTION_LIMIT_LOGGED,
        );

        let req_order = request.into_inner();
        let ordertype = req_order.ordertype;
        let subordertype = req_order.subordertype;
        let arg1 = req_order.arg1;
        let arg2 = req_order.arg2;
        let signature = req_order.signature;
        let version = req_order.version;

        rpc_run_safe(
            &ordertype,
            &subordertype,
            &arg1,
            &arg2,
            &signature,
            &version,
        )
        .await
    }
}

/// The name an order goes by in the watchdog's table and lines: a utility
/// order's own name, else the order type and its subtype. Never an argument:
/// a metric order's `arg1` is the threat, a utility order's arguments carry
/// paths, pids and homes.
fn order_display_name(ordertype: &str, subordertype: &str) -> String {
    if ordertype == "utilityorder" {
        subordertype.to_string()
    } else {
        format!("{}/{}", ordertype, subordertype)
    }
}

/// Added to an order's own budget before it counts as slow: a budget is
/// checked between items, so an order that used all of it ends a little
/// after it.
const ORDER_BUDGET_HEADROOM: std::time::Duration = std::time::Duration::from_secs(5);

/// Past this an order is slow: its own budget plus
/// [`ORDER_BUDGET_HEADROOM`] where the code states one, else
/// [`crate::helper_watchdog::SLOW_UTILITY_ORDER`] (`get_sessions` included:
/// a slow session fetch is worth a line).
/// - a metric order runs a threat-model script bounded by
///   [`DEFAULT_CLI_ORDER_TIMEOUT_SECS`];
/// - `scan_secret_content` and `attest_dev_trees` stop at
///   [`crate::secret_content_scan::SECRET_CONTENT_SCAN_BUDGET`] and
///   [`crate::dev_tree_attestation::DEV_TREE_ATTESTATION_BUDGET`];
/// - `attest_binaries` and `process_open_files` stop at
///   [`crate::publisher_attestation::BINARY_ATTESTATION_BUDGET`] and
///   [`crate::process_open_files::MEASUREMENT_BUDGET`];
/// - `run_agent_cli_insight` waits for the CLI up to
///   [`crate::agent_cli_insight::INSIGHT_TIMEOUT_SECS`];
/// - `agent_stop` waits for the processes it asked to quit, at most
///   [`crate::process_control::agent_stop_call_budget`] of the longest grace
///   period;
/// - `agent_quarantine` answers within
///   [`crate::process_control::AGENT_QUARANTINE_CALL_BUDGET`], also when a
///   home does not.
fn order_slow_threshold(ordertype: &str, subordertype: &str) -> std::time::Duration {
    use std::time::Duration;
    let budget = match (ordertype, subordertype) {
        ("metricorder", _) => Duration::from_secs(DEFAULT_CLI_ORDER_TIMEOUT_SECS),
        ("utilityorder", "scan_secret_content") => {
            crate::secret_content_scan::SECRET_CONTENT_SCAN_BUDGET
        }
        ("utilityorder", "attest_dev_trees") => {
            crate::dev_tree_attestation::DEV_TREE_ATTESTATION_BUDGET
        }
        ("utilityorder", "attest_binaries") => {
            crate::publisher_attestation::BINARY_ATTESTATION_BUDGET
        }
        ("utilityorder", "process_open_files") => crate::process_open_files::MEASUREMENT_BUDGET,
        ("utilityorder", "run_agent_cli_insight") => {
            Duration::from_secs(crate::agent_cli_insight::INSIGHT_TIMEOUT_SECS)
        }
        ("utilityorder", crate::process_control::AGENT_STOP_ORDER) => {
            crate::process_control::agent_stop_call_budget(
                crate::process_control::AGENT_STOP_MAX_GRACE_MS,
            )
        }
        ("utilityorder", crate::process_control::AGENT_QUARANTINE_ORDER) => {
            crate::process_control::AGENT_QUARANTINE_CALL_BUDGET
        }
        _ => return crate::helper_watchdog::SLOW_UTILITY_ORDER,
    };
    budget + ORDER_BUDGET_HEADROOM
}

// Build the dedup key from the semantically-significant parts of an incoming order.
// `version` is intentionally excluded: it doesn't change what we are being asked to
// do, only which protocol we should validate against. So is the model signature of a
// utility order, which reads no model. An order that runs a check of the threat model
// carries the signature in its key: under another model the same name can be another
// check, and its caller must not get that one's result.
fn order_key(
    ordertype: &str,
    subordertype: &str,
    arg1: &str,
    arg2: &str,
    signature: &str,
) -> String {
    let signature = match ordertype {
        "utilityorder" => "",
        _ => signature,
    };
    format!("{ordertype}|{subordertype}|{arg1}|{arg2}|{signature}")
}

/// The order a key names, for a log line: `ordertype/subordertype`, never
/// its arguments (homes, path lists, up to the request bound).
fn order_name_of_key(key: &str) -> String {
    key.splitn(3, '|').take(2).collect::<Vec<_>>().join("/")
}

// Per-receiver buffer for the dedup broadcast channel. The executor only ever sends
// a single value (the order's result) per channel, so capacity 1 would technically
// be enough; a small headroom keeps things robust if the implementation ever grows
// a second send (for example, a partial-progress notification).
const PENDING_BROADCAST_CAPACITY: usize = 4;

// Role assigned to a single `register_order` caller.
enum DedupRole {
    // First arrival for this key: this caller will actually execute the order and is
    // responsible for broadcasting the result via its `ExecutorGuard`.
    Executor(broadcast::Sender<Result<String, String>>),
    // A matching order is already in flight: this caller waits for the executor's
    // broadcast and returns the same result instead of re-running the order.
    Follower(broadcast::Receiver<Result<String, String>>),
}

fn register_order(key: &str) -> DedupRole {
    // One entry operation: the lookup and the insert hold the key's shard
    // together, so two identical orders cannot both become the executor.
    match PENDING_ORDERS.entry(key.to_string()) {
        dashmap::mapref::entry::Entry::Occupied(entry) => {
            DedupRole::Follower(entry.get().subscribe())
        }
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            let (tx, _) = broadcast::channel(PENDING_BROADCAST_CAPACITY);
            entry.insert(tx.clone());
            DedupRole::Executor(tx)
        }
    }
}

// RAII helper held by the executor task. On normal completion `complete()` removes
// the dedup slot and broadcasts the real result to any followers; on panic / future
// cancellation `Drop` does the same cleanup and broadcasts a cancellation error so
// followers don't hang forever.
struct ExecutorGuard {
    key: String,
    tx: broadcast::Sender<Result<String, String>>,
    completed: AtomicBool,
}

impl ExecutorGuard {
    fn new(key: String, tx: broadcast::Sender<Result<String, String>>) -> Self {
        Self {
            key,
            tx,
            completed: AtomicBool::new(false),
        }
    }

    fn complete(&self, shared: Result<String, String>) {
        // Remove from the map FIRST so any duplicate that arrives after this point
        // starts a fresh execution rather than joining a channel that's about to
        // close. Leaving a stale entry would strand every future identical order
        // on a closed broadcast channel.
        PENDING_ORDERS.remove(&self.key);
        self.completed.store(true, Ordering::Release);
        // `send` returns Err if no followers ever subscribed; that's fine -- nobody
        // was waiting, so there is nothing to deliver.
        let _ = self.tx.send(shared);
    }
}

impl Drop for ExecutorGuard {
    fn drop(&mut self) {
        if self.completed.load(Ordering::Acquire) {
            return;
        }
        let order = order_name_of_key(&self.key);
        warn_failed_order_now(
            order.rsplit('/').next().unwrap_or_default(),
            &format!("ExecutorGuard dropped without completion (panic or cancellation): {order}"),
        );
        // The dedup slot is always cleared (see `complete`).
        PENDING_ORDERS.remove(&self.key);
        let _ = self
            .tx
            .send(Err("order canceled before completion".to_string()));
    }
}

pub async fn rpc_run_safe(
    ordertype: &str,
    subordertype: &str,
    arg1: &str,
    arg2: &str,
    signature: &str,
    version: &str,
) -> Result<Response<HelperResponse>, Status> {
    // Single-flight dedup: orders that are byte-for-byte identical to one already
    // being executed do NOT re-execute. The follower(s) wait for the in-flight
    // executor and return the SAME result -- the first identical order is doing the
    // real work, so returning success (or its actual error) is the right answer for
    // the duplicates.
    let key = order_key(ordertype, subordertype, arg1, arg2, signature);

    let executor_guard = match register_order(&key) {
        DedupRole::Executor(tx) => ExecutorGuard::new(key.clone(), tx),
        DedupRole::Follower(mut rx) => {
            trace!("Duplicate order joining in-flight execution: {}", key);
            return match rx.recv().await {
                Ok(Ok(output)) => Ok(Response::new(HelperResponse { output })),
                // The order's name only: the key carries its arguments
                // (homes, path lists), up to the request bound.
                Ok(Err(msg)) => {
                    warn_failed_order(
                        subordertype,
                        &format!(
                            "In-flight order returned error to follower ({}/{}): {}",
                            ordertype, subordertype, msg
                        ),
                    )
                    .await;
                    Err(Status::new(Code::Internal, msg))
                }
                Err(broadcast::error::RecvError::Closed) => {
                    warn_failed_order(
                        subordertype,
                        &format!(
                            "In-flight order channel closed before result ({}/{})",
                            ordertype, subordertype
                        ),
                    )
                    .await;
                    Err(Status::new(
                        Code::Internal,
                        "in-flight order canceled before completion",
                    ))
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn_failed_order(
                        subordertype,
                        &format!(
                            "In-flight order broadcast lagged by {} ({}/{})",
                            n, ordertype, subordertype
                        ),
                    )
                    .await;
                    Err(Status::new(
                        Code::Internal,
                        "in-flight order broadcast lagged",
                    ))
                }
            };
        }
    };

    // In the in-flight table while it runs, for the watchdog; a slow order
    // logs its name and duration when it ends (never its arguments).
    let mut in_flight = crate::helper_watchdog::track_order(
        &order_display_name(ordertype, subordertype),
        order_slow_threshold(ordertype, subordertype),
    );
    let result = rpc_run(ordertype, subordertype, arg1, arg2, signature, version).await;
    in_flight.mark_answered();

    // Hand the result (or its stringified error) off to any followers and clear the
    // dedup slot. The original `result` is then returned to the executor's own caller.
    let shared: Result<String, String> = match &result {
        Ok(s) => Ok(s.clone()),
        Err(e) => Err(e.to_string()),
    };
    executor_guard.complete(shared);

    match result {
        Ok(output) => Ok(Response::new(HelperResponse { output })),
        Err(e) => {
            // No error but a warning to prevent flooding Sentry in case we upgrade the helper
            warn_failed_order(subordertype, &format!("Error while executing order: {}", e)).await;
            Err(Status::new(Code::Internal, e.to_string()))
        }
    }
}

lazy_static! {
    /// The warnings about orders that failed, by order name.
    static ref FAILED_ORDERS: LineBudget = failed_call_budget();
    /// The error reports of [`order_error`], by the start of their text: a
    /// budget of their own, so that neither takes the other's lines.
    static ref ORDER_ERRORS: LineBudget = failed_call_budget();
}

/// Warn that an order failed, within the lines a minute has for `order` and
/// for all of them.
async fn warn_failed_order(order: &str, line: &str) {
    warn_failed_order_within(&FAILED_ORDERS, order, line).await
}

async fn warn_failed_order_within(budget: &LineBudget, order: &str, line: &str) {
    let taken = budget.take(&sanitized_label(order), now_ms()).await;
    if let Some(line) = failed_call_line(taken, budget, line) {
        warn!("{}", line);
    }
}

/// [`warn_failed_order`] where nothing can be awaited.
fn warn_failed_order_now(order: &str, line: &str) {
    let taken = FAILED_ORDERS.take_now(&sanitized_label(order), now_ms());
    if let Some(line) = failed_call_line(taken, &FAILED_ORDERS, line) {
        warn!("{}", line);
    }
}

/// Runs the helper's gRPC server until [`ServerControl::stop_server`].
///
/// Both calls take `&self` and the stop signal is a [`Notify`], so a caller
/// keeps no lock while the server runs. The helper used to keep the control
/// in a mutex whose guard `start_server` held for as long as it served, so
/// the Windows service's Stop control waited for that guard forever: the
/// service never reached STOPPED and every SCM stop (and installer upgrade)
/// timed out. `notify_one` keeps a permit when nothing waits yet, so a stop
/// sent before the server starts is not lost.
pub struct ServerControl {
    stop: Notify,
}

impl Default for ServerControl {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerControl {
    pub fn new() -> Self {
        ServerControl {
            stop: Notify::new(),
        }
    }

    pub async fn start_server(
        &self,
        server_pem: &str,
        server_key: &str,
        client_ca_cert: &str,
        server: &str,
        branch: &str,
    ) -> Result<()> {
        // The sensitive-path catalog the file monitor and the capture classify
        // under (the `is_sensitive` flag of every file event, the sessions'
        // sensitive open files), put in force before any order can start
        // either: the snapshots start as flodbadd's compile-time fallback, a
        // small subset of the catalog, until a process puts the catalog in
        // force.
        flodbadd::sensitive_paths::refresh_catalog_snapshots().await;
        // The params the sensors read (the runtime switch names, the start
        // tolerance, the ownership lock-file names), in force before any
        // order can start one: the process sensor starts with the capture,
        // with the file monitor, or at the first read of its records, and
        // its first reading of the running processes takes the names in
        // force then. The helper keeps them from its own params (the model
        // upkeep below hands them over again after each update), so a
        // restarted helper has them before the core's sync restarts its
        // services.
        crate::vuln_detector_params::sync_capture_params();

        // The kernel process events this helper's sensors push are read by
        // the app's core, which can restart while the helper runs on: the
        // stream keeps the live record of its processes from now, before any
        // order starts a sensor, so the rundown is in it.
        crate::process_event_relay::keep_live_processes_for_the_relay();

        // Store branch name
        {
            let mut branch_lock = BRANCH.lock().await;
            *branch_lock = branch.to_string();
        }

        let cert_base64 = server_pem.to_string();
        let key_base64 = server_key.to_string();

        let cert_decoded = general_purpose::STANDARD
            .decode(&cert_base64)
            .map_err(|e| anyhow::anyhow!("Failed to decode server certificate Base64: {}", e))?;
        let cert = str::from_utf8(&cert_decoded)
            .map_err(|e| anyhow::anyhow!("Server certificate is not valid UTF-8: {}", e))?;

        let key_decoded = general_purpose::STANDARD
            .decode(&key_base64)
            .map_err(|e| anyhow::anyhow!("Failed to decode server key Base64: {}", e))?;
        let key = str::from_utf8(&key_decoded)
            .map_err(|e| anyhow::anyhow!("Server key is not valid UTF-8: {}", e))?;

        let server_identity = Identity::from_pem(cert, key);

        let client_ca_cert_base64 = client_ca_cert.to_string();

        let client_ca_cert_decoded = general_purpose::STANDARD
            .decode(&client_ca_cert_base64)
            .map_err(|e| anyhow::anyhow!("Failed to decode client CA certificate Base64: {}", e))?;
        let client_ca_cert = str::from_utf8(&client_ca_cert_decoded)
            .map_err(|e| anyhow::anyhow!("Client CA certificate is not valid UTF-8: {}", e))?;
        let client_ca_cert = Certificate::from_pem(client_ca_cert);

        let edamame_server = Helper::default();

        let tls = helper_server_tls(server_identity, client_ca_cert);

        let addr: &str = server;
        let sock: SocketAddr = addr
            .parse()
            .map_err(|e| anyhow::anyhow!("Unable to parse socket address {:?}: {}", addr, e))?;

        info!(
            "EDAMAME Helper listening on {:?} - foundation version is {:?}",
            sock, CARGO_PKG_VERSION
        );
        crate::helper_peer_rule::log_rule_at_start();
        info!("helper_flags: {}", crate::helper_state::get_helper_flags());

        // Every connection is read and judged by the peer rule when it is
        // accepted, before the TLS handshake (`helper_peer_rule`).
        let listener = tokio::net::TcpListener::bind(sock)
            .await
            .map_err(|e| anyhow::anyhow!("Unable to listen on {:?}: {}", sock, e))?;
        let incoming = crate::helper_peer_rule::filtered_incoming(listener);

        // Check TLS configuration
        // Configure HTTP/2 keep-alive to prevent connection drops during long operations
        // like get_sessions which can take 100+ seconds with large session counts.
        // Without these settings, the default hyper keep-alive timeout (20s) can cause
        // "Missing response message" errors.
        let server_future = match Server::builder()
            .http2_keepalive_interval(Some(std::time::Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(std::time::Duration::from_secs(120)))
            // The requests in parallel on one connection, each up to
            // `HELPER_REQUEST_MAX_BYTES`.
            .concurrency_limit_per_connection(crate::helper_tx::HELPER_ORDERS_PER_CONNECTION)
            .max_concurrent_streams(crate::helper_tx::HELPER_STREAMS_PER_CONNECTION)
            .tls_config(tls)
        {
            Ok(mut builder) => builder
                .add_service(
                    EdamameHelperServer::new(edamame_server)
                        // Requests are bounded (`HELPER_REQUEST_MAX_BYTES`, the
                        // largest path list with a margin); replies carry the
                        // session list and stay large.
                        .max_decoding_message_size(crate::helper_tx::HELPER_REQUEST_MAX_BYTES)
                        .max_encoding_message_size(crate::helper_tx::HELPER_REPLY_MAX_BYTES),
                )
                .serve_with_incoming(incoming),
            Err(e) => {
                error!("TLS configuration error: {}", e);
                return Err(anyhow!(e));
            }
        };

        // The heartbeat task and the watchdog thread (once per process):
        // they report the orders that run long and a runtime that stops
        // running its tasks, which an order holding a worker cannot.
        crate::helper_watchdog::start(&tokio::runtime::Handle::current());

        // The helper's last verified downloads, kept in its own account's
        // directory (root's home, SYSTEM's profile): its models start from
        // them before the upkeep's first pass, and the params switches read
        // off until the published params are known (`switch_hold`). After
        // the server was built, so a start refused for its arguments keeps
        // nothing.
        start_from_kept_models(branch).await;

        // Kept current for as long as the server serves: ended with it.
        let _model_upkeep = spawn_model_upkeep(branch.to_string());
        // Locks whose owner is gone are released, for as long as the server
        // serves. After the kept models: the plans say where to look.
        let _quarantine_upkeep = spawn_quarantine_upkeep();
        // The application an update ended is opened again, for as long as
        // the server serves.
        #[cfg(target_os = "macos")]
        let _app_return = spawn_periodic(
            crate::app_return::LOOK_EVERY,
            crate::app_return::look_and_open,
        );
        serve_until_stopped(server_future, &self.stop).await
    }

    pub async fn stop_server(&self) -> Result<()> {
        self.stop.notify_one();
        Ok(())
    }
}

/// The helper's start with its kept verified downloads, the switches held
/// until its first refresh (`model_copies`, `switch_hold`).
async fn start_from_kept_models(branch: &str) {
    crate::model_copies::start(crate::model_copies::CopiesOwner::Helper, branch, true).await;
}

/// How often the helper updates the models of [`HELPER_UPKEEP_MODELS`], in
/// seconds: the core's model update period.
pub const HELPER_MODEL_UPDATE_SECS: u64 = 600;

/// A model the helper's process reads and nothing else in that process keeps
/// current, so the helper's upkeep updates it. The models the helper reads
/// that something else updates are left to it: the threat model (updated
/// when an order names another signature than the helper's copy) and the
/// white- and blacklists (the capture's own hourly update while it runs).
/// The lanscan models (device profiles, vendor vulnerabilities) are read in
/// the core's process only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperUpkeepModel {
    /// The sensitive-path catalog: the file monitor's `is_sensitive` flag
    /// and early drop, the capture's sensitive open files, the
    /// credential-open sensor.
    SensitivePaths,
    /// The detector params: the file monitor's hash size threshold, the
    /// capture's ownership lock-file names, the secret-content scan, the
    /// dev-tree attestation, the process credential signals, the
    /// transcript reader's launch facts.
    CveDetectionParams,
    /// The agent visibility params: the transcript reader, the visibility
    /// collection and the workspace inventory, the secret-content scan.
    AgentVisibilityParams,
    /// The port table: the service names the capture gives sessions.
    PortVulns,
}

/// What the helper's upkeep updates, in this order.
pub const HELPER_UPKEEP_MODELS: [HelperUpkeepModel; 4] = [
    HelperUpkeepModel::SensitivePaths,
    HelperUpkeepModel::CveDetectionParams,
    HelperUpkeepModel::AgentVisibilityParams,
    HelperUpkeepModel::PortVulns,
];

impl HelperUpkeepModel {
    /// The model's own update, the one the core runs: authenticated like
    /// every model download; a failed download leaves the model in force.
    async fn update(self, branch: &str) -> Result<threatmodels_rs::UpdateStatus> {
        match self {
            Self::SensitivePaths => flodbadd::sensitive_paths::update(branch, false).await,
            Self::CveDetectionParams => crate::vuln_detector_params::update(branch, false).await,
            Self::AgentVisibilityParams => {
                crate::agent_visibility_params::update(branch, false).await
            }
            Self::PortVulns => flodbadd::port_vulns::update(branch, false).await,
        }
    }
}

/// One pass of the upkeep: every model of [`HELPER_UPKEEP_MODELS`] updated
/// on `branch`, in order, each whatever the others' outcome.
async fn update_helper_models(
    branch: &str,
) -> Vec<(HelperUpkeepModel, Result<threatmodels_rs::UpdateStatus>)> {
    let mut outcomes = Vec::with_capacity(HELPER_UPKEEP_MODELS.len());
    for model in HELPER_UPKEEP_MODELS {
        outcomes.push((model, model.update(branch).await));
    }
    outcomes
}

/// A task aborted when this is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run `update` at once, then every `period` (a late run delays the next
/// rather than bunching them), until the returned guard is dropped.
fn spawn_periodic<F, Fut>(period: std::time::Duration, mut update: F) -> AbortOnDrop
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    AbortOnDrop(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            update().await;
        }
    }))
}

/// Keep the models of [`HELPER_UPKEEP_MODELS`] current in the helper's
/// process: the core's model updates run in the core's, so a model
/// published after the helper's build would otherwise never reach the
/// helper's readers. On the helper's branch, at once and every
/// [`HELPER_MODEL_UPDATE_SECS`]. A reader that takes its value when its
/// service starts (the file monitor's hash size threshold and watch roots)
/// sees an update at the service's next start; nothing is restarted here.
fn spawn_model_upkeep(branch: String) -> AbortOnDrop {
    spawn_periodic(
        std::time::Duration::from_secs(HELPER_MODEL_UPDATE_SECS),
        move || {
            let branch = branch.clone();
            async move {
                for (model, outcome) in update_helper_models(&branch).await {
                    match outcome {
                        Ok(status) => debug!("Helper model update {:?}: {:?}", model, status),
                        Err(e) => info!(
                            "Helper model update {:?} failed, the model in force stays: {}",
                            model, e
                        ),
                    }
                }
            }
        },
    )
}

/// Release the locks on agents' launch programs that nobody confirms any
/// more: at once, then every
/// [`crate::process_control::AGENT_QUARANTINE_UPKEEP`]. The core that asked
/// for a lock may be gone while this process runs on (on macOS the
/// application can be moved to the Trash without its helper), so a check at
/// the start alone would leave the agent locked until the next restart.
fn spawn_quarantine_upkeep() -> AbortOnDrop {
    spawn_periodic(
        crate::process_control::AGENT_QUARANTINE_UPKEEP,
        || async move {
            let released = tokio::task::spawn_blocking(
                crate::process_control::release_unconfirmed_agent_quarantines,
            )
            .await;
            match released {
                Ok(report) => log_quarantine_upkeep(&report),
                Err(e) => warn!("Agent quarantine upkeep did not finish: {}", e),
            }
        },
    )
}

/// Counts and states only: a path names a user's home.
fn log_quarantine_upkeep(report: &crate::process_control::AgentQuarantineReport) {
    use crate::process_control::{QUARANTINE_FAILED, QUARANTINE_OPEN};
    let released = report.count(QUARANTINE_OPEN);
    let failed = report.count(QUARANTINE_FAILED);
    if released > 0 {
        info!(
            "Agent quarantine: {} lock(s) nobody confirmed were removed",
            released
        );
    }
    if failed > 0 {
        warn!(
            "Agent quarantine: {} lock(s) nobody confirmed could not be removed, tried again in an hour",
            failed
        );
    }
    if !report.measured {
        debug!("Agent quarantine upkeep: {}", report.detail);
    }
}

/// Drive the server future until it ends or `stop` is notified.
async fn serve_until_stopped<F, E>(server_future: F, stop: &Notify) -> Result<()>
where
    F: std::future::Future<Output = std::result::Result<(), E>>,
    E: std::fmt::Display,
{
    tokio::select! {
        result = server_future => {
            match result {
                Ok(_) => {
                    info!("EDAMAME Helper stopped");
                    Ok(())
                }
                Err(e) => {
                    error!("EDAMAME Helper server error: {}", e);
                    Err(anyhow!("{}", e))
                }
            }
        }
        _ = stop.notified() => {
            info!("EDAMAME Helper gracefully shutting down");
            Ok(())
        }
    }
}

pub fn order_error(comment: &str, fatal: bool) -> Result<String> {
    let msg = if fatal {
        format!("Fatal order error : {}", comment)
    } else {
        format!("Order error : {}", comment)
    };
    let kind = sanitized_label(comment.split(':').next().unwrap_or_default());
    let taken = ORDER_ERRORS.take_now(&kind, now_ms());
    if let Some(line) = failed_call_line(taken, &ORDER_ERRORS, &msg) {
        error!("{}", line);
    }
    Err(Error::msg(msg))
}

/// The answer to an order that failed for a cause already logged where it
/// was found, so that a condition of the host logged there as a warning does
/// not become an error report here: `order_error`'s answer to a failure that
/// is not fatal, word for word. `rpc_run_safe` still writes its own warning
/// for every order that fails.
pub fn logged_order_error(comment: &str) -> Result<String> {
    Err(Error::msg(format!("Order error : {}", comment)))
}

/// An order this helper does not implement. The helper and the application
/// ship and update apart, so a newer application sends orders an older helper
/// does not know: a condition of the host, which the next helper update
/// ends, not a failure of either. The dispatcher logs it as a warning once
/// per order for the life of the process (an application that asks every
/// few seconds made an error report of each ask), then at debug level, with
/// the order's text cut at `UNKNOWN_ORDER_TEXT_MAX_CHARS`. `rpc_run_safe`
/// still writes its own warning for every order that fails, this one
/// included; neither line is an error report. The answer is `order_error`'s,
/// word for word and whole: the application recognises an order the helper
/// does not know by this text and stops asking that helper for it.
fn unknown_order_error(comment: &str) -> Result<String> {
    let shown = text_start(comment, UNKNOWN_ORDER_TEXT_MAX_CHARS);
    if first_unknown_order(&UNKNOWN_ORDERS_LOGGED, UNKNOWN_ORDERS_LOGGED_MAX, shown) {
        warn!("Order error : {}", shown);
    } else {
        debug!("Order error : {}", shown);
    }
    logged_order_error(comment)
}

/// The first `max_chars` characters of `text`, cut on a character boundary.
fn text_start(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

/// Whether `comment` is an unknown order `logged` has not seen yet, and
/// remember it while `logged` holds fewer than `max`.
fn first_unknown_order(logged: &CustomDashMap<String, ()>, max: usize, comment: &str) -> bool {
    if logged.contains_key(comment) || logged.len() >= max {
        return false;
    }
    match logged.entry(comment.to_string()) {
        dashmap::mapref::entry::Entry::Occupied(_) => false,
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(());
            true
        }
    }
}

// Receiving end of the order - the RPC server error handling requires Send + Sync...
pub async fn rpc_run(
    ordertype: &str,
    subordertype: &str,
    arg1: &str,
    arg2: &str,
    signature: &str,
    version: &str,
) -> Result<String> {
    // Force update if any of the key mandatory fields are empty - this would indicate a protocol error
    if version.is_empty() || ordertype.is_empty() {
        return order_error("order received with empty version of ordertype", true);
    }

    // Check the version (major.minor)
    let version_semver = match Version::parse(&version) {
        Ok(semver) => semver,
        Err(e) => {
            return order_error(&format!("invalid version format: {}", e), true);
        }
    };
    let cargo_semver = match Version::parse(&CARGO_PKG_VERSION) {
        Ok(semver) => semver,
        Err(e) => {
            return order_error(&format!("invalid version format: {}", e), true);
        }
    };
    // Don't account for patch versions (set them to 0)
    let version_semver = Version::new(version_semver.major, version_semver.minor, 0);
    let cargo_semver = Version::new(cargo_semver.major, cargo_semver.minor, 0);
    if version_semver > cargo_semver {
        let msg = format!(
            "Order received with foundation major/minor version mismatch - received {} > {} (expected during upgrades)",
            version, CARGO_PKG_VERSION
        );
        warn_failed_order("<version>", &msg).await;
        return Err(Error::msg(msg));
    }

    // Display the order and the arguments, ignore empty arguments.
    // Debug level: polling orders make this the highest-volume line in the log.
    if arg1.is_empty() && arg2.is_empty() {
        debug!("Executing order {} / {}", ordertype, subordertype);
    } else if arg2.is_empty() {
        debug!(
            "Executing order {} / {} with arg#1 {}",
            ordertype, subordertype, arg1
        );
    } else {
        debug!(
            "Executing order {} / {} with arg#1 {} and arg#2 {}",
            ordertype, subordertype, arg1, arg2
        );
    }

    match ordertype {
        "metricorder" => {
            let threat = arg1;
            let username = arg2;

            // Lock the threats object
            let metrics = &THREATS;
            // Get a copy of the current signature
            let current_signature = metrics.get_signature().await;
            // Force update if signature mismatch
            if signature != current_signature {
                info!(
                    "Signature mismatch current is: {}, received is: {}",
                    current_signature, signature
                );
                // Perform update
                let branch = BRANCH.lock().await.clone();
                match update(&branch, false, "").await {
                    Ok(threatmodels_rs::UpdateStatus::Updated) => {
                        info!(
                            "Updated model from backend successfully - new signature is: {}",
                            metrics.get_signature().await
                        );
                    }
                    Ok(status) => {
                        // Not updated (with model-signatures: the published
                        // model is not covered by its signed manifest): the
                        // order runs from this helper's own copy, the
                        // embedded model or its last verified download,
                        // whatever signature the app sent.
                        let refusal = metrics
                            .last_authenticity_error()
                            .await
                            .map(|e| format!(" (last download refused: {})", e))
                            .unwrap_or_default();
                        info!(
                            "Threat model not updated ({:?}), running {} from the helper's copy (signature {}){}",
                            status,
                            threat,
                            metrics.get_signature().await,
                            refusal
                        );
                    }
                    Err(e) => {
                        // Only warn this can happen if the device is offline
                        warn!("Failed to update threat model from backend: {}", e);
                        return order_error(&format!("metricorder received with signature mismatch but failed to update model from backend: {}", e), true);
                    }
                }
            }

            let mut implementation = None;
            // Extract back the threat by name
            let metrics = get_threat_metrics().await;
            for m in metrics.metrics {
                if m.metric.name == threat {
                    match subordertype {
                        "capture" => implementation = Some(m.metric.implementation.clone()),
                        "remediate" => implementation = Some(m.metric.remediation.clone()),
                        "rollback" => implementation = Some(m.metric.rollback.clone()),
                        _ => {
                            return order_error(
                                &format!(
                                    "unknown subordertype {} for metricorder {}",
                                    subordertype, threat
                                ),
                                false,
                            );
                        }
                    }
                    break;
                }
            }

            return if implementation.is_some() {
                let implementation_clone = implementation.unwrap();
                trace!("Found implementation for threat: {}", threat);
                if !implementation_clone.target.is_empty() && !implementation_clone.class.is_empty()
                {
                    let class = implementation_clone.class.as_str();
                    let target = implementation_clone.target.as_str();
                    // The personate parameter forces the execution into the context of username
                    // We could use an empty username to indicate there is no need to personate, but we keep it as is for now in case we find other use cases for the username
                    // Only apply to admin elevation
                    let personate = &implementation_clone.elevation == "admin";
                    trace!("Running target {} and class {}", target, class);
                    if !class.is_empty() {
                        return if personate && username.is_empty() {
                            order_error(&format!("personate required but no username provided for metricorder {}", threat), false)
                        } else {
                            match class {
                                "cli" => {
                                    run_cli(
                                        target,
                                        username,
                                        personate,
                                        Some(DEFAULT_CLI_ORDER_TIMEOUT_SECS),
                                    )
                                    .await
                                }
                                "internal" => {
                                    // We don't have any internal implementation within the helper for now
                                    order_error(&format!("internal implementation type not implemented for metricorder {}", threat), false)
                                }
                                _ => order_error(
                                    &format!(
                                        "unknown or unimplemented implementation type {} for {}",
                                        class, threat
                                    ),
                                    false,
                                ),
                            }
                        };
                    } else {
                        order_error(
                            &format!("no implementation type found for metricorder {}", threat),
                            false,
                        )
                    }
                } else {
                    order_error(
                        &format!(
                            "missing target or class in implementation or metricorder {}",
                            threat
                        ),
                        false,
                    )
                }
            } else {
                order_error(
                    &format!("no implementation found for metricorder {}", threat),
                    false,
                )
            };
        }
        "utilityorder" => match subordertype {
            "getappleid_email" => utility_getappleid_email(arg1).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_peer_ids" => utility_get_peer_ids(arg1).await,
            "mdns_resolve" => utility_mdns_resolve(arg1).await,
            "arp_resolve" => utility_arp_resolve(arg1).await,
            "broadcast_ping" => utility_broadcast_ping(arg1).await,
            "get_neighbors" => utility_get_neighbors(arg1).await,
            "helper_check" => utility_helper_check().await,
            "helper_flags" => utility_helper_flags().await,
            "helper_instance" => utility_helper_instance().await,
            "model_authenticity" => utility_model_authenticity().await,
            "get_logs" => utility_get_logs().await,
            "get_managed_secrets" => utility_get_managed_secrets().await,
            "set_error_reporting" => utility_set_error_reporting(arg1).await,
            #[cfg(target_os = "macos")]
            "note_user_quit" => utility_note_user_quit(arg1).await,

            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "start_capture" => utility_start_capture().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "stop_capture" => utility_stop_capture().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "restart_capture" => utility_restart_capture().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "clear_capture_sessions" => utility_clear_capture_sessions().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "is_capturing" => utility_is_capturing().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_capture_run" => utility_get_capture_run().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "set_whitelist" => utility_set_whitelist(arg1).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "create_custom_whitelists" => utility_create_custom_whitelists().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "set_custom_whitelists" => utility_set_custom_whitelists(arg1).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "augment_custom_whitelists" => {
                // Convert tuple (String, f64) -> JSON string for transport
                match utility_augment_custom_whitelists().await {
                    Ok(result) => match serde_json::to_string(&result) {
                        Ok(json) => Ok(json),
                        Err(e) => order_error(
                            &format!("failed to serialize augment result: {}", e),
                            false,
                        ),
                    },
                    Err(e) => {
                        order_error(&format!("error augmenting custom whitelists: {}", e), false)
                    }
                }
            }
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "merge_custom_whitelists" => utility_merge_custom_whitelists(arg1, arg2).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "compare_custom_whitelists" => {
                match utility_compare_custom_whitelists(arg1, arg2).await {
                    Ok(diff_percentage) => Ok(diff_percentage.to_string()),
                    Err(e) => {
                        order_error(&format!("error comparing custom whitelists: {}", e), false)
                    }
                }
            }
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "set_custom_blacklists" => utility_set_custom_blacklists(arg1).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "set_filter" => utility_set_filter(arg1).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_filter" => utility_get_filter().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "set_name_lookup" => utility_set_name_lookup(arg1).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_name_lookup" => utility_get_name_lookup().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_sessions" => {
                let incremental: bool = serde_json::from_str(arg1).unwrap_or(false);
                utility_get_sessions(incremental, arg2).await
            }
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_packet_stats" => utility_get_packet_stats().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_whitelist_conformance" => utility_get_whitelist_conformance().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_whitelist_exceptions" => {
                let incremental: bool = serde_json::from_str(arg1).unwrap_or(false);
                utility_get_whitelist_exceptions(incremental, arg2).await
            }
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_whitelists" => utility_get_whitelists().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_blacklists" => utility_get_blacklists().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "packetcapture"
            ))]
            "get_whitelist_name" => utility_get_whitelist_name().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "fim"
            ))]
            "start_file_monitor" => utility_start_file_monitor(arg1, arg2).await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "fim"
            ))]
            "stop_file_monitor" => utility_stop_file_monitor().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "fim"
            ))]
            "get_file_events" => {
                let incremental: bool = serde_json::from_str(arg1).unwrap_or(false);
                utility_get_file_events(incremental).await
            }
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "fim"
            ))]
            "get_file_monitor_status" => utility_get_file_monitor_status().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "fim"
            ))]
            "clear_file_events" => utility_clear_file_events().await,
            #[cfg(all(
                any(target_os = "macos", target_os = "linux", target_os = "windows"),
                feature = "fim"
            ))]
            "record_own_check_processes" => utility_record_own_check_processes(arg1).await,
            "scan_secret_content" => utility_scan_secret_content(arg1, arg2).await,
            "attest_dev_trees" => utility_attest_dev_trees(arg1, arg2).await,
            "process_credential_signals" => utility_process_credential_signals(arg1).await,
            "harness_print_mode" => utility_harness_print_mode(arg1).await,
            "process_open_files" => utility_process_open_files(arg1, arg2).await,
            "collect_agent_folders" => utility_collect_agent_folders(arg1, arg2).await,
            "collect_agent_transcripts" => utility_collect_agent_transcripts(arg1, arg2).await,
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            "detect_agent_clis" => utility_detect_agent_clis(arg1, arg2).await,
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            "run_agent_cli_insight" => utility_run_agent_cli_insight(arg1, arg2).await,
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            "run_agent_cli_fix_interactive" => {
                utility_run_agent_cli_fix_interactive(arg1, arg2).await
            }
            "collect_agent_visibility" => utility_collect_agent_visibility(arg1, arg2).await,
            "collect_sensor_coverage" => utility_collect_sensor_coverage(arg1, arg2).await,
            "process_events_since" => utility_process_events_since(arg1, arg2).await,
            "resolve_rpc_peer" => utility_resolve_rpc_peer(arg1).await,
            "store_writers_since" => utility_store_writers_since(arg1).await,
            "attest_binaries" => utility_attest_binaries(arg1).await,
            "project_instruction_hosts" => utility_project_instruction_hosts(arg1).await,
            "read_instruction_content" => utility_read_instruction_content(arg1, arg2).await,
            "reveal_path_in_file_manager" => utility_reveal_path_in_file_manager(arg1, arg2).await,
            "kill_process" => utility_kill_process(arg1).await,
            "agent_quarantine" => utility_agent_quarantine(arg1).await,
            "agent_stop" => utility_agent_stop(arg1).await,
            "collect_workspace_inventory" => utility_collect_workspace_inventory(arg1, arg2).await,
            "confirm_absent_instruction_paths" => {
                utility_confirm_absent_instruction_paths(arg1, arg2).await
            }
            _ => unknown_order_error(&format!(
                "unknown or unimplemented utilityorder {}",
                subordertype
            )),
        },
        _ => unknown_order_error(&format!("unknown or unimplemented order {}", ordertype)),
    }
}

/// The helper server's TLS: mutual TLS against the client CA, and a
/// deadline on the handshake. A connection that does not complete its
/// handshake in time is closed; the connections held before it are capped
/// (`helper_peer_rule::filtered_incoming`, [`crate::pre_handshake`]).
/// The tests serve through the same configuration.
fn helper_server_tls(identity: Identity, client_ca: Certificate) -> ServerTlsConfig {
    ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(client_ca)
        .timeout(crate::pre_handshake::TLS_HANDSHAKE_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use edamame_proto::edamame_helper_client::EdamameHelperClient;
    use edamame_proto::edamame_helper_server::{EdamameHelper, EdamameHelperServer};
    use std::str;
    use tokio::sync::oneshot;
    use tokio::time::{sleep, timeout, Duration};
    use tonic::transport::Channel;
    use tonic::transport::{Certificate, ClientTlsConfig, Identity};

    /// The models the upkeep keeps current: every model the helper's
    /// process reads that nothing else in that process updates (chapter 25
    /// of the AI security reference has the table). Taking one off fails
    /// here.
    #[test]
    fn the_upkeep_updates_every_model_nothing_else_in_the_helper_keeps_current() {
        assert_eq!(
            HELPER_UPKEEP_MODELS.to_vec(),
            vec![
                HelperUpkeepModel::SensitivePaths,
                HelperUpkeepModel::CveDetectionParams,
                HelperUpkeepModel::AgentVisibilityParams,
                HelperUpkeepModel::PortVulns,
            ]
        );
    }

    /// Mark the model custom (its update then returns at once, from the
    /// model itself, without a download), or back to its embedded data.
    async fn set_upkeep_model_custom(model: HelperUpkeepModel, custom: bool) {
        macro_rules! set {
            ($cloud_model:expr) => {
                if custom {
                    let data = $cloud_model.data.read().await.clone();
                    $cloud_model.overwrite_with_test_data(data).await;
                } else {
                    $cloud_model.reset_to_default().await;
                }
            };
        }
        match model {
            HelperUpkeepModel::SensitivePaths => set!(flodbadd::sensitive_paths::SENSITIVE_PATHS),
            HelperUpkeepModel::CveDetectionParams => {
                set!(crate::vuln_detector_params::CVE_PARAMS)
            }
            HelperUpkeepModel::AgentVisibilityParams => {
                set!(crate::agent_visibility_params::AGENT_VISIBILITY_PARAMS)
            }
            HelperUpkeepModel::PortVulns => set!(flodbadd::port_vulns::VULNS),
        }
    }

    /// One pass of the upkeep runs each model's own update, in order, and
    /// goes on past a model that did not update. Every model is marked
    /// custom, so each update returns `SkippedCustom` from the model itself
    /// and nothing is downloaded.
    #[tokio::test]
    #[serial_test::serial]
    async fn one_upkeep_pass_runs_the_update_of_every_model() {
        for model in HELPER_UPKEEP_MODELS {
            set_upkeep_model_custom(model, true).await;
        }
        let outcomes = update_helper_models("main").await;
        for model in HELPER_UPKEEP_MODELS {
            set_upkeep_model_custom(model, false).await;
        }
        let asked: Vec<HelperUpkeepModel> = outcomes.iter().map(|(model, _)| *model).collect();
        assert_eq!(asked, HELPER_UPKEEP_MODELS.to_vec());
        for (model, outcome) in &outcomes {
            assert!(
                matches!(outcome, Ok(threatmodels_rs::UpdateStatus::SkippedCustom)),
                "{model:?}: {outcome:?}"
            );
        }
    }

    /// The upkeep's schedule: a run at once, then one a period, and none
    /// once its guard is dropped (the server stopped).
    #[tokio::test]
    async fn the_model_upkeep_runs_at_once_then_every_period_until_dropped() {
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = runs.clone();
        let upkeep = spawn_periodic(Duration::from_secs(2), move || {
            let counted = counted.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        // At once: well before the first period ends, on a busy machine too.
        let first = timeout(Duration::from_millis(1_500), async {
            while runs.load(Ordering::SeqCst) < 1 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(first.is_ok(), "the first run is at once");
        let waited = timeout(Duration::from_secs(20), async {
            while runs.load(Ordering::SeqCst) < 3 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(waited.is_ok(), "{} runs", runs.load(Ordering::SeqCst));
        drop(upkeep);
        let stopped_at = runs.load(Ordering::SeqCst);
        sleep(Duration::from_millis(3_000)).await;
        assert_eq!(
            runs.load(Ordering::SeqCst),
            stopped_at,
            "no run after the drop"
        );
    }

    /// The helper's start puts the catalog and the sensors' params in force
    /// before anything can serve an order, and keeps the model upkeep for as
    /// long as it serves (a guard bound to `_` would be dropped, and the task
    /// aborted, at once). Read from `start_server` in this file's source;
    /// what the first call does is `tests/helper_catalog_at_start.rs`, and
    /// what the params' hand-over does is
    /// `fim_support::tests::a_file_monitor_start_hands_the_process_sensor_its_params`.
    #[test]
    fn the_server_puts_the_catalog_in_force_then_keeps_its_models_current() {
        let source = include_str!("helper_rx.rs");
        let start = source
            .find("pub async fn start_server(")
            .expect("ServerControl::start_server");
        let end = start
            + source[start..]
                .find("pub async fn stop_server(")
                .expect("ServerControl::stop_server");
        let body = &source[start..end];
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("`{needle}` not found in start_server"))
        };
        let seed = at("flodbadd::sensitive_paths::refresh_catalog_snapshots().await;");
        let sensor_params = at("crate::vuln_detector_params::sync_capture_params();");
        let copies = at("start_from_kept_models(branch).await;");
        let upkeep = at("let _model_upkeep = spawn_model_upkeep(branch.to_string());");
        let quarantine = at("let _quarantine_upkeep = spawn_quarantine_upkeep();");
        let app_return = at("let _app_return = spawn_periodic(");
        let serve = at("serve_until_stopped(server_future, &self.stop).await");
        assert!(
            seed < at("Server::builder()"),
            "the seed comes before the server"
        );
        // The sensors' params too: an order that starts the file monitor
        // alone starts the process sensor, which reads them at once.
        assert!(
            sensor_params < at("Server::builder()"),
            "the sensors' params are handed over after the server is built"
        );
        assert!(
            at("Server::builder()") < copies,
            "a start refused for its arguments keeps nothing"
        );
        assert!(
            copies < upkeep,
            "the kept copies and the held switches come before the first refresh"
        );
        assert!(upkeep < serve, "the upkeep starts before the server serves");
        assert!(
            copies < quarantine && quarantine < serve,
            "locks nobody confirms are looked for with the kept plans, while the server serves"
        );
        assert!(
            app_return < serve,
            "an application that an update ended is looked for while the server serves"
        );
    }

    // The Windows service's Stop control must reach a server that is serving:
    // the serving call keeps `&self`, the stop takes no lock.
    #[tokio::test]
    async fn a_stop_reaches_a_running_server() {
        let stop = Arc::new(Notify::new());
        let serving = stop.clone();
        let server = tokio::spawn(async move {
            serve_until_stopped(
                std::future::pending::<std::result::Result<(), String>>(),
                &serving,
            )
            .await
        });
        sleep(Duration::from_millis(50)).await;
        stop.notify_one();
        let result = timeout(Duration::from_secs(5), server).await;
        assert!(matches!(result, Ok(Ok(Ok(())))), "{result:?}");
    }

    #[tokio::test]
    async fn a_stop_sent_before_the_server_runs_is_not_lost() {
        let stop = Notify::new();
        stop.notify_one();
        let result = timeout(
            Duration::from_secs(5),
            serve_until_stopped(
                std::future::pending::<std::result::Result<(), String>>(),
                &stop,
            ),
        )
        .await;
        assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    }

    #[tokio::test]
    async fn the_server_ending_on_its_own_reports_its_error() {
        let stop = Notify::new();
        let result = serve_until_stopped(async { Err::<(), _>("bind failed") }, &stop).await;
        assert_eq!(result.unwrap_err().to_string(), "bind failed");
    }

    #[test]
    fn test_certificate_decoding_and_creation() {
        let server_pem = std::env::var("EDAMAME_SERVER_PEM")
            .unwrap_or("".to_string())
            .trim_matches('"')
            .to_string();
        let server_key = std::env::var("EDAMAME_SERVER_KEY")
            .unwrap_or("".to_string())
            .trim_matches('"')
            .to_string();
        let client_ca_cert = std::env::var("EDAMAME_CLIENT_CA_PEM")
            .unwrap_or("".to_string())
            .trim_matches('"')
            .to_string();

        // Decode the server certificate
        let cert_base64 = server_pem.to_string();
        let cert_decoded = general_purpose::STANDARD
            .decode(&cert_base64)
            .expect("Failed to decode server certificate");
        let cert =
            str::from_utf8(&cert_decoded).expect("Failed to convert server certificate to string");

        // Decode the server key
        let key_base64 = server_key.to_string();
        let key_decoded = general_purpose::STANDARD
            .decode(&key_base64)
            .expect("Failed to decode server key");
        let key = str::from_utf8(&key_decoded).expect("Failed to convert server key to string");

        // Decode the client CA certificate
        let ca_cert_base64 = client_ca_cert.to_string();
        let ca_cert_decoded = general_purpose::STANDARD
            .decode(&ca_cert_base64)
            .expect("Failed to decode client CA certificate");
        let ca_cert = str::from_utf8(&ca_cert_decoded)
            .expect("Failed to convert client CA certificate to string");
        let ca_certificate = Certificate::from_pem(ca_cert);

        // Create client identity
        let client_identity = Identity::from_pem(cert, key);

        // Create TLS config
        let _ = ClientTlsConfig::new()
            .domain_name("localhost")
            .ca_certificate(ca_certificate)
            .identity(client_identity);
    }

    /// An order this helper does not implement answers with the text it
    /// always had, every time: the application recognises an unknown order
    /// by it (`order_unknown_to_helper` in edamame_core) and stops asking
    /// that helper. Only the log line changed (a warning, once per order).
    #[tokio::test]
    async fn an_unknown_order_answers_with_the_text_the_application_reads() {
        let version = env!("CARGO_PKG_VERSION");
        for _ in 0..2 {
            let error = rpc_run(
                "utilityorder",
                "no_such_utility_order_in_this_test",
                "",
                "",
                "",
                version,
            )
            .await
            .expect_err("not implemented");
            assert_eq!(
                error.to_string(),
                "Order error : unknown or unimplemented utilityorder \
                 no_such_utility_order_in_this_test"
            );
            let error = rpc_run("no_such_order_in_this_test", "", "", "", "", version)
                .await
                .expect_err("not implemented");
            assert_eq!(
                error.to_string(),
                "Order error : unknown or unimplemented order no_such_order_in_this_test"
            );
        }
        assert!(UNKNOWN_ORDERS_LOGGED.contains_key(
            "unknown or unimplemented utilityorder no_such_utility_order_in_this_test"
        ));
        // Any other order error keeps its text.
        assert_eq!(
            order_error("no implementation found for metricorder x", false)
                .expect_err("an error")
                .to_string(),
            "Order error : no implementation found for metricorder x"
        );
    }

    /// An unknown order's name is the client's, of any length: the text
    /// remembered for the once-only warning (and logged) is its first
    /// `UNKNOWN_ORDER_TEXT_MAX_CHARS` characters, cut on a character
    /// boundary, while the answer keeps the whole text the application
    /// reads.
    #[tokio::test]
    async fn an_unknown_order_is_remembered_by_the_start_of_its_text() {
        assert_eq!(text_start("short", 160), "short");
        assert_eq!(text_start("abc", 3), "abc");
        assert_eq!(text_start("abcd", 3), "abc");
        assert_eq!(text_start("", 3), "");
        let wide = format!("a{}", "\u{20ac}".repeat(300));
        let cut = text_start(&wide, 160);
        assert_eq!(cut.chars().count(), 160);
        assert!(wide.starts_with(cut));
        assert_eq!(cut.len(), 1 + 159 * 3, "cut between characters");

        let name = format!("no_such_order_of_this_test_{}", "\u{e9}".repeat(300));
        let error = rpc_run("utilityorder", &name, "", "", "", env!("CARGO_PKG_VERSION"))
            .await
            .expect_err("not implemented");
        let comment = format!("unknown or unimplemented utilityorder {}", name);
        assert_eq!(error.to_string(), format!("Order error : {}", comment));
        let key = text_start(&comment, UNKNOWN_ORDER_TEXT_MAX_CHARS);
        assert_eq!(key.chars().count(), UNKNOWN_ORDER_TEXT_MAX_CHARS);
        assert!(UNKNOWN_ORDERS_LOGGED.contains_key(key));
        assert!(!UNKNOWN_ORDERS_LOGGED.contains_key(comment.as_str()));
    }

    /// The warnings and error reports of this module, counted on the thread
    /// that writes them.
    struct CountedLines(Arc<std::sync::atomic::AtomicU64>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountedLines {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() <= tracing::Level::WARN
                && event.metadata().target() == module_path!().trim_end_matches("::tests")
            {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// However many orders fail, and under however many names, a minute has a
    /// bounded number of lines about them, and never none.
    #[tokio::test]
    async fn orders_that_fail_write_a_bounded_number_of_lines() {
        use crate::rpc_peer::{
            FAILED_CALL_LINES_PER_KIND_PER_MINUTE, FAILED_CALL_LINES_PER_MINUTE,
            FAILED_CALL_LINE_MAX_CHARS,
        };
        use tracing_subscriber::prelude::*;
        let lines = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // A second one alive: tracing then asks each subscriber about a line
        // that another thread reaches first, not that thread alone.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let _counting = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(CountedLines(lines.clone())),
        );
        let per_kind = u64::from(FAILED_CALL_LINES_PER_KIND_PER_MINUTE);
        let of_all = u64::from(FAILED_CALL_LINES_PER_MINUTE);

        // A budget of its own: the lines of one order, twice when a minute
        // turned.
        let budget = failed_call_budget();
        for _ in 0..500 {
            warn_failed_order_within(&budget, "an_order", "it failed").await;
        }
        let written = lines.swap(0, Ordering::Relaxed);
        assert!((per_kind..=2 * per_kind).contains(&written), "{written}");
        let taken = budget.take("another_order", now_ms()).await;
        let long = "\u{e9}".repeat(FAILED_CALL_LINE_MAX_CHARS + 1);
        let line = failed_call_line(taken, &budget, &long).expect("another order's line");
        assert!(line.len() < long.len() + 200, "{}", line.len());
        assert!(line.contains(&format!("({} bytes)", long.len())));

        // Through the receiver, with the budgets every test of this process
        // shares: orders of many names, and a version nobody can read.
        for order in 0..500 {
            for (name, version) in [
                (format!("no_such_order_{order}"), env!("CARGO_PKG_VERSION")),
                ("get_branch".to_string(), "x"),
            ] {
                assert!(rpc_run_safe("utilityorder", &name, "", "", "", version)
                    .await
                    .is_err());
            }
        }
        let written = lines.load(Ordering::Relaxed);
        // The warnings, the error reports, and the first of each unknown
        // order.
        let most = 2 * 2 * of_all + UNKNOWN_ORDERS_LOGGED_MAX as u64;
        assert!(written <= most, "{written}");
    }

    /// An order whose failure is logged where it was found answers what
    /// `order_error` answers: the application reads the same text.
    #[test]
    fn a_logged_failure_answers_as_an_order_error_does() {
        let comment = "capture start failed: Capture task(s) failed to start after 53ms (tasks=0).";
        let logged = logged_order_error(comment).expect_err("an error");
        let reported = order_error(comment, false).expect_err("an error");
        assert_eq!(logged.to_string(), reported.to_string());
        assert_eq!(logged.to_string(), format!("Order error : {}", comment));
    }

    /// The warning is written once per unknown order, and the set of the
    /// orders logged stops growing at its bound (the names come from the
    /// client).
    #[test]
    fn an_unknown_order_is_logged_once_and_the_set_is_bounded() {
        let logged = CustomDashMap::new("test_unknown_orders_logged");
        assert!(first_unknown_order(
            &logged,
            2,
            "unknown or unimplemented utilityorder a"
        ));
        assert!(!first_unknown_order(
            &logged,
            2,
            "unknown or unimplemented utilityorder a"
        ));
        assert!(first_unknown_order(
            &logged,
            2,
            "unknown or unimplemented order a"
        ));
        assert!(!first_unknown_order(
            &logged,
            2,
            "unknown or unimplemented utilityorder b"
        ));
        assert!(!first_unknown_order(
            &logged,
            2,
            "unknown or unimplemented utilityorder b"
        ));
        assert_eq!(logged.len(), 2);
    }

    /// The managed-secrets order goes through the real dispatcher to the
    /// shared reader and answers a `ManagedSecretsRead` document. No dev or CI
    /// host has the root-only file, so it is absent (or unsupported on Linux).
    #[tokio::test]
    async fn test_get_managed_secrets_order_dispatches_to_shared_reader() -> Result<()> {
        let output = rpc_run(
            "utilityorder",
            "get_managed_secrets",
            "",
            "",
            "",
            env!("CARGO_PKG_VERSION"),
        )
        .await?;
        let read: crate::managed_config::ManagedSecretsRead = serde_json::from_str(&output)?;
        assert_eq!(read, crate::managed_config::read_managed_secrets());
        if cfg!(target_os = "linux") {
            assert_eq!(
                read.status,
                crate::managed_config::ManagedSecretsStatus::Unsupported
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_grpc_mtls_authentication() -> Result<()> {
        use crate::admin::get_admin_status;

        // Skip test if running as admin
        if get_admin_status() {
            println!("Skipping test_grpc_mtls_authentication test because running as admin");
            return Ok(());
        }

        #[derive(Debug, Default)]
        pub struct MockHelper {}

        #[tonic::async_trait]
        impl EdamameHelper for MockHelper {
            async fn execute(
                &self,
                request: Request<HelperRequest>,
            ) -> std::result::Result<Response<HelperResponse>, Status> {
                let req = request.into_inner();
                if req.ordertype == "utilityorder" && req.subordertype == "helper_check" {
                    Ok(Response::new(HelperResponse {
                        output: env!("CARGO_PKG_VERSION").to_string(),
                    }))
                } else {
                    Err(Status::unimplemented("Not implemented"))
                }
            }
        }

        // Get certificates and keys from environment variables
        let server_pem = std::env::var("EDAMAME_SERVER_PEM")
            .expect("EDAMAME_SERVER_PEM not set")
            .trim_matches('"')
            .to_string();
        let server_key = std::env::var("EDAMAME_SERVER_KEY")
            .expect("EDAMAME_SERVER_KEY not set")
            .trim_matches('"')
            .to_string();
        let client_ca_cert = std::env::var("EDAMAME_CLIENT_CA_PEM")
            .expect("EDAMAME_CLIENT_CA_PEM not set")
            .trim_matches('"')
            .to_string();
        let ca_pem = std::env::var("EDAMAME_CA_PEM")
            .expect("EDAMAME_CA_PEM not set")
            .trim_matches('"')
            .to_string();
        let client_pem = std::env::var("EDAMAME_CLIENT_PEM")
            .expect("EDAMAME_CLIENT_PEM not set")
            .trim_matches('"')
            .to_string();
        let client_key = std::env::var("EDAMAME_CLIENT_KEY")
            .expect("EDAMAME_CLIENT_KEY not set")
            .trim_matches('"')
            .to_string();

        // Decode Base64 to PEM
        let server_cert = general_purpose::STANDARD.decode(server_pem)?;
        let server_key = general_purpose::STANDARD.decode(server_key)?;
        let client_ca_cert = general_purpose::STANDARD.decode(client_ca_cert)?;
        let ca_cert = general_purpose::STANDARD.decode(ca_pem)?;
        let client_cert = general_purpose::STANDARD.decode(client_pem)?;
        let client_key = general_purpose::STANDARD.decode(client_key)?;

        // Convert to strings
        let server_cert = String::from_utf8(server_cert)?;
        let server_key = String::from_utf8(server_key)?;
        let client_ca_cert = String::from_utf8(client_ca_cert)?;
        let ca_cert = String::from_utf8(ca_cert)?;
        let client_cert = String::from_utf8(client_cert)?;
        let client_key = String::from_utf8(client_key)?;

        // Set up server
        let server_identity = Identity::from_pem(&server_cert, &server_key);
        let server_tls_config = ServerTlsConfig::new()
            .identity(server_identity)
            .client_ca_root(Certificate::from_pem(client_ca_cert));

        let addr = "[::1]:50051".parse::<SocketAddr>()?;
        let (tx, rx) = oneshot::channel();

        let server_future = Server::builder()
            .tls_config(server_tls_config)?
            .add_service(EdamameHelperServer::new(MockHelper::default()))
            .serve_with_shutdown(addr, async {
                rx.await.ok();
            });

        // Start server in a separate task
        tokio::spawn(async move {
            info!("Starting server on {:?}", addr);
            if let Err(e) = server_future.await {
                error!("Server error: {:?}", e);
            }
        });

        // Give the server a moment to start
        sleep(Duration::from_secs(1)).await;

        // Set up client
        let client_identity = Identity::from_pem(&client_cert, &client_key);
        let client_tls_config = ClientTlsConfig::new()
            .domain_name("localhost")
            .ca_certificate(Certificate::from_pem(ca_cert))
            .identity(client_identity);

        info!("Attempting to connect to server");
        let channel = match timeout(
            Duration::from_secs(5),
            Channel::from_static("https://[::1]:50051")
                .tls_config(client_tls_config)?
                .connect(),
        )
        .await
        {
            Ok(Ok(channel)) => channel,
            Ok(Err(e)) => return Err(anyhow!("Failed to connect to server: {:?}", e)),
            Err(_) => return Err(anyhow!("Timeout while connecting to server")),
        };

        let mut client = EdamameHelperClient::new(channel);

        // Make a request
        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "helper_check".to_string(),
            arg1: "".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        // Send the request and get the response
        info!("Sending request to server");
        let response = match timeout(Duration::from_secs(5), client.execute(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(e)) => return Err(anyhow!("Error executing request: {:?}", e)),
            Err(_) => return Err(anyhow!("Timeout while executing request")),
        };

        // Check the response
        let helper_version = response.into_inner().output;
        assert_eq!(helper_version, env!("CARGO_PKG_VERSION"));

        // Shutdown the server
        info!("Shutting down server");
        tx.send(()).unwrap();

        Ok(())
    }

    #[cfg(feature = "packetcapture")]
    use flodbadd::sessions::{
        DomainResolutionType, Protocol, Session, SessionInfo, SessionL7, SessionProcessDiskUsage,
        SessionStats, SessionStatus, WhitelistState,
    };

    /// Helper function to create a mock SessionInfo (using actual flodbadd types)
    #[cfg(feature = "packetcapture")]
    fn create_mock_session_info(id: usize) -> SessionInfo {
        use chrono::Utc;
        use std::net::{IpAddr, Ipv4Addr};

        let now = Utc::now();
        let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, (id % 256) as u8));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, (id % 256) as u8));

        SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip,
                src_port: (1024 + (id % 64000)) as u16,
                dst_ip,
                dst_port: 443,
            },
            status: SessionStatus {
                active: id % 2 == 0,
                added: true,
                activated: true,
                deactivated: id % 3 == 0,
            },
            stats: SessionStats {
                start_time: now,
                end_time: if id % 2 == 0 { None } else { Some(now) },
                last_activity: now,
                inbound_bytes: (id * 1000) as u64,
                outbound_bytes: (id * 500) as u64,
                orig_pkts: (id % 1000) as u64,
                resp_pkts: (id % 500) as u64,
                orig_ip_bytes: (id * 1200) as u64,
                resp_ip_bytes: (id * 600) as u64,
                history: "ShADadFf".to_string(),
                conn_state: Some("SF".to_string()),
                missed_bytes: 0,
                average_packet_size: 1400.0,
                inbound_outbound_ratio: 2.0,
                segment_count: (id % 10) as u32,
                current_segment_start: now,
                last_segment_end: None,
                segment_interarrival: 0.5,
                total_segment_interarrival: 5.0,
                in_segment: false,
                segment_timeout: 5.0,
            },
            is_local_src: true,
            is_local_dst: false,
            is_self_src: id % 10 == 0,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some(format!("example{}.com", id % 1000)),
            src_domain_type: DomainResolutionType::None,
            dst_domain_type: DomainResolutionType::Forward,
            dst_name_confirmation: Default::default(),
            dst_service: Some("https".to_string()),
            l7: Some(SessionL7 {
                pid: (1000 + id) as u32,
                process_name: format!("mock_process_{}", id % 100),
                process_path: format!("/usr/bin/mock_process_{}", id % 100),
                username: "testuser".to_string(),
                cmd: vec![format!("mock_process_{}", id % 100), "--arg".to_string()],
                cwd: Some("/home/testuser".to_string()),
                memory: 1024 * 1024 * (id % 100 + 1) as u64,
                start_time: now.timestamp() as u64,
                run_time: (id % 3600) as u64,
                cpu_usage: (id % 100) as u32,
                accumulated_cpu_time: (id * 1000) as u64,
                disk_usage: SessionProcessDiskUsage {
                    total_written_bytes: (id * 10000) as u64,
                    written_bytes: (id * 1000) as u64,
                    total_read_bytes: (id * 20000) as u64,
                    read_bytes: (id * 2000) as u64,
                },
                open_files: vec![format!("/tmp/test_file_{}.dat", id)],
                parent_pid: Some(1),
                parent_process_name: "init".to_string(),
                parent_process_path: "/sbin/init".to_string(),
                parent_cmd: vec!["init".to_string()],
                parent_script_path: None,
                grandparent_pid: None,
                grandparent_process_name: String::new(),
                grandparent_process_path: String::new(),
                grandparent_cmd: vec![],
                grandparent_script_path: None,
                spawned_from_tmp: false,
            }),
            src_asn: None,
            dst_asn: None,
            is_whitelisted: if id % 5 == 0 {
                WhitelistState::Conforming
            } else {
                WhitelistState::Unknown
            },
            criticality: "low".to_string(),
            dismissed: false,
            whitelist_reason: if id % 5 == 0 {
                Some("Auto-whitelisted".to_string())
            } else {
                None
            },
            uid: format!("session-{}-{}", id, now.timestamp()),
            last_modified: now,
        }
    }

    /// Generate a large mock session payload using bincode + base64 (matching real format)
    #[cfg(feature = "packetcapture")]
    fn generate_bincode_session_payload(session_count: usize) -> String {
        let sessions: Vec<SessionInfo> = (0..session_count)
            .map(|i| create_mock_session_info(i))
            .collect();

        // Serialize with bincode (matching utility_get_sessions)
        let bincode_sessions =
            bincode::serde::encode_to_vec(&sessions, bincode::config::standard())
                .expect("Failed to encode sessions to bincode");

        // Base64 encode for transport
        general_purpose::STANDARD.encode(&bincode_sessions)
    }

    /// Fallback for non-packetcapture builds: generate fake base64 data
    #[cfg(not(feature = "packetcapture"))]
    fn generate_bincode_session_payload(session_count: usize) -> String {
        // Generate fake binary data that's approximately the right size
        // Real sessions are ~200-300 bytes each in bincode format
        let fake_data = vec![0u8; session_count * 250];
        general_purpose::STANDARD.encode(&fake_data)
    }

    /// Mock helper that handles various order types including large payload responses
    #[derive(Debug)]
    pub struct ComprehensiveMockHelper {
        /// Number of sessions to return for get_sessions
        session_count: usize,
        /// Simulate processing delay in milliseconds
        processing_delay_ms: u64,
        /// Whether to return errors for specific order types
        fail_orders: std::collections::HashSet<String>,
        /// The orders served, by the connection the server's helper counts
        /// them on (`connection_key`).
        connections: Arc<CustomDashMap<Option<SocketAddr>, usize>>,
    }

    impl Default for ComprehensiveMockHelper {
        fn default() -> Self {
            Self {
                session_count: 100,
                processing_delay_ms: 0,
                fail_orders: std::collections::HashSet::new(),
                connections: Arc::new(CustomDashMap::new("test_mock_connections")),
            }
        }
    }

    impl ComprehensiveMockHelper {
        fn with_session_count(mut self, count: usize) -> Self {
            self.session_count = count;
            self
        }

        fn with_processing_delay(mut self, delay_ms: u64) -> Self {
            self.processing_delay_ms = delay_ms;
            self
        }

        fn with_failing_order(mut self, order: &str) -> Self {
            self.fail_orders.insert(order.to_string());
            self
        }
    }

    #[tonic::async_trait]
    impl EdamameHelper for ComprehensiveMockHelper {
        async fn execute(
            &self,
            request: Request<HelperRequest>,
        ) -> std::result::Result<Response<HelperResponse>, Status> {
            *self
                .connections
                .entry(connection_key(&request))
                .or_insert(0) += 1;
            let req = request.into_inner();

            // Simulate processing delay if configured
            if self.processing_delay_ms > 0 {
                sleep(Duration::from_millis(self.processing_delay_ms)).await;
            }

            // Check if this order should fail
            let order_key = format!("{}:{}", req.ordertype, req.subordertype);
            if self.fail_orders.contains(&order_key) {
                return Err(Status::internal(format!(
                    "Simulated failure for {}",
                    order_key
                )));
            }

            match (req.ordertype.as_str(), req.subordertype.as_str()) {
                // Utility orders
                ("utilityorder", "helper_check") => Ok(Response::new(HelperResponse {
                    output: env!("CARGO_PKG_VERSION").to_string(),
                })),
                ("utilityorder", "get_sessions") => {
                    // Use bincode + base64 encoding (matching real implementation)
                    let payload = generate_bincode_session_payload(self.session_count);
                    Ok(Response::new(HelperResponse { output: payload }))
                }
                ("utilityorder", "get_whitelist_exceptions") => {
                    // Generate whitelist exceptions (similar structure to sessions)
                    let payload = generate_bincode_session_payload(self.session_count / 5);
                    Ok(Response::new(HelperResponse { output: payload }))
                }
                ("utilityorder", "get_packet_stats") => Ok(Response::new(HelperResponse {
                    output: r#"{"packets_captured":1000000,"packets_dropped":100,"bytes_captured":500000000}"#.to_string(),
                })),
                ("utilityorder", "get_whitelist_conformance") => Ok(Response::new(HelperResponse {
                    output: r#"{"conformant":95.5,"non_conformant":4.5}"#.to_string(),
                })),
                ("utilityorder", "get_filter") => Ok(Response::new(HelperResponse {
                    output: r#"{"active":true,"rules":["allow tcp any any"]}"#.to_string(),
                })),
                // Metric orders
                ("metricorder", "capture") => Ok(Response::new(HelperResponse {
                    output: "capture completed".to_string(),
                })),
                ("metricorder", "remediate") => Ok(Response::new(HelperResponse {
                    output: "remediation completed".to_string(),
                })),
                ("metricorder", "rollback") => Ok(Response::new(HelperResponse {
                    output: "rollback completed".to_string(),
                })),
                _ => Err(Status::unimplemented(format!(
                    "Not implemented: {} / {}",
                    req.ordertype, req.subordertype
                ))),
            }
        }
    }

    /// Helper to set up test server and return client configuration
    async fn setup_test_server(
        port: u16,
        mock_helper: ComprehensiveMockHelper,
    ) -> Result<(
        oneshot::Sender<()>,
        String,
        String,
        String,
        String,
        String,
        String,
    )> {
        setup_test_server_accepting(port, mock_helper, None).await
    }

    /// [`setup_test_server`], accepting its connections through the
    /// helper's own accept path when `production_accept` gives its
    /// pre-handshake places: a listener handed to
    /// `helper_peer_rule::filtered_incoming_counting`, as
    /// `ServerControl::start_server` serves, instead
    /// of tonic's own listener.
    async fn setup_test_server_accepting(
        port: u16,
        mock_helper: ComprehensiveMockHelper,
        production_accept: Option<crate::pre_handshake::PreHandshakeCount>,
    ) -> Result<(
        oneshot::Sender<()>,
        String,
        String,
        String,
        String,
        String,
        String,
    )> {
        // Get certificates from environment
        let server_pem = std::env::var("EDAMAME_SERVER_PEM")
            .expect("EDAMAME_SERVER_PEM not set")
            .trim_matches('"')
            .to_string();
        let server_key = std::env::var("EDAMAME_SERVER_KEY")
            .expect("EDAMAME_SERVER_KEY not set")
            .trim_matches('"')
            .to_string();
        let client_ca_cert = std::env::var("EDAMAME_CLIENT_CA_PEM")
            .expect("EDAMAME_CLIENT_CA_PEM not set")
            .trim_matches('"')
            .to_string();
        let ca_pem = std::env::var("EDAMAME_CA_PEM")
            .expect("EDAMAME_CA_PEM not set")
            .trim_matches('"')
            .to_string();
        let client_pem = std::env::var("EDAMAME_CLIENT_PEM")
            .expect("EDAMAME_CLIENT_PEM not set")
            .trim_matches('"')
            .to_string();
        let client_key_env = std::env::var("EDAMAME_CLIENT_KEY")
            .expect("EDAMAME_CLIENT_KEY not set")
            .trim_matches('"')
            .to_string();

        // Decode certificates
        let server_cert = general_purpose::STANDARD.decode(&server_pem)?;
        let server_key_decoded = general_purpose::STANDARD.decode(&server_key)?;
        let client_ca_cert_decoded = general_purpose::STANDARD.decode(&client_ca_cert)?;

        let server_cert_str = String::from_utf8(server_cert)?;
        let server_key_str = String::from_utf8(server_key_decoded)?;
        let client_ca_cert_str = String::from_utf8(client_ca_cert_decoded)?;

        // Set up server TLS
        let server_identity = Identity::from_pem(&server_cert_str, &server_key_str);
        let server_tls_config =
            helper_server_tls(server_identity, Certificate::from_pem(&client_ca_cert_str));

        let addr = format!("[::1]:{}", port).parse::<SocketAddr>()?;
        let (tx, rx) = oneshot::channel();

        let router = Server::builder()
            .http2_keepalive_interval(Some(std::time::Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(std::time::Duration::from_secs(120)))
            .concurrency_limit_per_connection(crate::helper_tx::HELPER_ORDERS_PER_CONNECTION)
            .max_concurrent_streams(crate::helper_tx::HELPER_STREAMS_PER_CONNECTION)
            .tls_config(server_tls_config)?
            .add_service(
                EdamameHelperServer::new(mock_helper)
                    .max_decoding_message_size(crate::helper_tx::HELPER_REQUEST_MAX_BYTES)
                    .max_encoding_message_size(crate::helper_tx::HELPER_REPLY_MAX_BYTES),
            );

        if let Some(places) = production_accept {
            let listener = tokio::net::TcpListener::bind(addr).await?;
            let incoming = crate::helper_peer_rule::filtered_incoming_counting(listener, places);
            tokio::spawn(async move {
                info!(
                    "Starting test server on {:?} (the helper's accept path)",
                    addr
                );
                let shutdown = async {
                    rx.await.ok();
                };
                if let Err(e) = router
                    .serve_with_incoming_shutdown(incoming, shutdown)
                    .await
                {
                    error!("Test server error: {:?}", e);
                }
            });
        } else {
            tokio::spawn(async move {
                info!("Starting test server on {:?}", addr);
                let shutdown = async {
                    rx.await.ok();
                };
                if let Err(e) = router.serve_with_shutdown(addr, shutdown).await {
                    error!("Test server error: {:?}", e);
                }
            });
        }

        // Give the server time to start (1s on CI where runners may be loaded)
        sleep(Duration::from_millis(1000)).await;

        Ok((
            tx,
            ca_pem,
            client_pem,
            client_key_env,
            server_pem,
            server_key,
            client_ca_cert,
        ))
    }

    /// Helper to create a configured client
    async fn create_test_client(
        port: u16,
        ca_pem: &str,
        client_pem: &str,
        client_key: &str,
    ) -> Result<EdamameHelperClient<Channel>> {
        let ca_cert = general_purpose::STANDARD.decode(ca_pem)?;
        let client_cert = general_purpose::STANDARD.decode(client_pem)?;
        let client_key_decoded = general_purpose::STANDARD.decode(client_key)?;

        let ca_cert_str = String::from_utf8(ca_cert)?;
        let client_cert_str = String::from_utf8(client_cert)?;
        let client_key_str = String::from_utf8(client_key_decoded)?;

        let client_identity = Identity::from_pem(&client_cert_str, &client_key_str);
        let client_tls_config = ClientTlsConfig::new()
            .domain_name("localhost")
            .ca_certificate(Certificate::from_pem(&ca_cert_str))
            .identity(client_identity);

        let endpoint = format!("https://[::1]:{}", port);
        let channel = Channel::from_shared(endpoint)?
            .tls_config(client_tls_config)?
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(120))
            .keep_alive_while_idle(true)
            .connect()
            .await?;

        // The client sends whatever the test asks: the server's bound is
        // what the tests measure.
        Ok(EdamameHelperClient::new(channel)
            .max_decoding_message_size(crate::helper_tx::HELPER_REPLY_MAX_BYTES)
            .max_encoding_message_size(2 * crate::helper_tx::HELPER_REQUEST_MAX_BYTES))
    }

    /// A request above `HELPER_REQUEST_MAX_BYTES` is refused before the
    /// helper reads it; a large path list well above 4 MiB is not, and a
    /// reply keeps the large bound.
    #[tokio::test]
    async fn requests_are_bounded_and_replies_are_not() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const TEST_PORT: u16 = 50060;
        let mock_helper = ComprehensiveMockHelper::default().with_session_count(10_000);
        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;
        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;
        let request = |subordertype: &str, arg1: String| {
            tonic::Request::new(HelperRequest {
                ordertype: "utilityorder".to_string(),
                subordertype: subordertype.to_string(),
                arg1,
                arg2: crate::helper_tx::BUDGETED_REPLY_ARG.to_string(),
                signature: "".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            })
        };

        // 60,000 paths of 200 bytes (12 MB): decoded, and answered by the
        // mock (which does not implement the order).
        let path = format!("/Users/someone/{}", "p".repeat(184));
        let paths = serde_json::to_string(&vec![path; 60_000])?;
        assert!(paths.len() > 4 * 1024 * 1024);
        let status = timeout(
            Duration::from_secs(60),
            client.execute(request("scan_secret_content", paths)),
        )
        .await?
        .expect_err("the mock does not implement the order");
        assert_eq!(status.code(), tonic::Code::Unimplemented, "{status}");

        // One byte over the bound: refused for its size.
        let over = "x".repeat(crate::helper_tx::HELPER_REQUEST_MAX_BYTES + 1);
        let status = timeout(
            Duration::from_secs(60),
            client.execute(request("scan_secret_content", over)),
        )
        .await?
        .expect_err("a request over the bound");
        assert!(
            matches!(
                status.code(),
                tonic::Code::OutOfRange | tonic::Code::ResourceExhausted
            ),
            "{status}"
        );
        assert!(status.message().contains("too large"), "{status}");

        // The 10,000-session reply is still sent.
        let response = timeout(
            Duration::from_secs(60),
            client.execute(request("get_sessions", "false".to_string())),
        )
        .await??;
        assert!(response.into_inner().output.len() > 10_000 * 200);

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_large_session_payload_10k_sessions() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const SESSION_COUNT: usize = 10_000;
        const TEST_PORT: u16 = 50052;

        let mock_helper = ComprehensiveMockHelper::default().with_session_count(SESSION_COUNT);

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        // Request get_sessions
        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "get_sessions".to_string(),
            arg1: "false".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        info!(
            "Sending get_sessions request for {} sessions",
            SESSION_COUNT
        );
        let start = std::time::Instant::now();
        let response = timeout(Duration::from_secs(60), client.execute(request)).await??;
        let elapsed = start.elapsed();

        let output = response.into_inner().output;
        let payload_size = output.len();

        info!(
            "Received {} base64 bytes in {:?} ({:.2} MB)",
            payload_size,
            elapsed,
            payload_size as f64 / 1_000_000.0
        );

        // Verify we got valid base64 (bincode sessions are base64 encoded)
        let decoded = general_purpose::STANDARD
            .decode(&output)
            .expect("Response should be valid base64");
        info!(
            "Decoded to {} bincode bytes ({:.2} MB)",
            decoded.len(),
            decoded.len() as f64 / 1_000_000.0
        );

        // Verify we can decode the bincode payload back to sessions
        #[cfg(feature = "packetcapture")]
        {
            let sessions: Vec<SessionInfo> =
                bincode::serde::decode_from_slice(&decoded, bincode::config::standard())
                    .expect("Should decode bincode sessions")
                    .0;
            assert_eq!(
                sessions.len(),
                SESSION_COUNT,
                "Should have {} sessions",
                SESSION_COUNT
            );
            info!("Successfully decoded {} sessions", sessions.len());
        }

        // Verify approximate payload size (bincode is ~200-350 bytes per session, then base64 adds ~33%)
        // So base64 size should be roughly session_count * 300 * 1.33 = session_count * 400
        assert!(
            payload_size > SESSION_COUNT * 200,
            "Payload too small: {} bytes for {} sessions",
            payload_size,
            SESSION_COUNT
        );

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_large_session_payload_50k_sessions() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const SESSION_COUNT: usize = 50_000;
        const TEST_PORT: u16 = 50053;

        let mock_helper = ComprehensiveMockHelper::default().with_session_count(SESSION_COUNT);

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "get_sessions".to_string(),
            arg1: "false".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        info!(
            "Sending get_sessions request for {} sessions",
            SESSION_COUNT
        );
        let start = std::time::Instant::now();
        let response = timeout(Duration::from_secs(120), client.execute(request)).await??;
        let elapsed = start.elapsed();

        let output = response.into_inner().output;
        let payload_size = output.len();

        info!(
            "Received {} base64 bytes in {:?} ({:.2} MB)",
            payload_size,
            elapsed,
            payload_size as f64 / 1_000_000.0
        );

        // Decode base64 to verify it's valid
        #[allow(unused_variables)]
        let decoded = general_purpose::STANDARD
            .decode(&output)
            .expect("Response should be valid base64");

        // Verify we can decode the bincode payload back to sessions
        #[cfg(feature = "packetcapture")]
        {
            let sessions: Vec<SessionInfo> =
                bincode::serde::decode_from_slice(&decoded, bincode::config::standard())
                    .expect("Should decode bincode sessions")
                    .0;
            assert_eq!(
                sessions.len(),
                SESSION_COUNT,
                "Should have {} sessions",
                SESSION_COUNT
            );
        }

        // Verify payload size (50k sessions * ~300 bytes bincode * 1.33 base64 overhead = ~20MB)
        assert!(
            payload_size > 10_000_000,
            "Payload too small for 50k sessions: {} bytes",
            payload_size
        );

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_large_session_payload_1m_sessions() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const SESSION_COUNT: usize = 1_000_000;
        const TEST_PORT: u16 = 50059;

        println!("Starting 1M session test - this will generate ~300-400MB payload");

        let mock_helper = ComprehensiveMockHelper::default().with_session_count(SESSION_COUNT);

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "get_sessions".to_string(),
            arg1: "false".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        println!(
            "Sending get_sessions request for {} sessions",
            SESSION_COUNT
        );
        let start = std::time::Instant::now();
        // Allow up to 5 minutes for 1M sessions
        let response = timeout(Duration::from_secs(300), client.execute(request)).await??;
        let elapsed = start.elapsed();

        let output = response.into_inner().output;
        let payload_size = output.len();

        println!(
            "Received {} base64 bytes in {:?} ({:.2} MB, {:.2} MB/s)",
            payload_size,
            elapsed,
            payload_size as f64 / 1_000_000.0,
            payload_size as f64 / 1_000_000.0 / elapsed.as_secs_f64()
        );

        // Decode base64 to verify it's valid
        let decode_start = std::time::Instant::now();
        let decoded = general_purpose::STANDARD
            .decode(&output)
            .expect("Response should be valid base64");
        let decode_elapsed = decode_start.elapsed();

        println!(
            "Decoded to {} bincode bytes ({:.2} MB) in {:?}",
            decoded.len(),
            decoded.len() as f64 / 1_000_000.0,
            decode_elapsed
        );

        // Verify we can decode the bincode payload back to sessions
        #[cfg(feature = "packetcapture")]
        {
            let bincode_start = std::time::Instant::now();
            let sessions: Vec<SessionInfo> =
                bincode::serde::decode_from_slice(&decoded, bincode::config::standard())
                    .expect("Should decode bincode sessions")
                    .0;
            let bincode_elapsed = bincode_start.elapsed();

            println!(
                "Decoded {} sessions from bincode in {:?}",
                sessions.len(),
                bincode_elapsed
            );

            assert_eq!(
                sessions.len(),
                SESSION_COUNT,
                "Should have {} sessions",
                SESSION_COUNT
            );
        }

        // Verify payload size (1M sessions * ~300 bytes bincode * 1.33 base64 overhead = ~400MB)
        assert!(
            payload_size > 200_000_000,
            "Payload too small for 1M sessions: {} bytes ({:.2} MB)",
            payload_size,
            payload_size as f64 / 1_000_000.0
        );

        println!(
            "1M session test completed successfully: {:.2} MB transferred in {:?}",
            payload_size as f64 / 1_000_000.0,
            elapsed
        );

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_multiple_order_types() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const TEST_PORT: u16 = 50054;

        let mock_helper = ComprehensiveMockHelper::default().with_session_count(100);

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        // Test utility orders
        let utility_orders = vec![
            ("helper_check", env!("CARGO_PKG_VERSION")),
            ("get_packet_stats", "packets_captured"),
            ("get_whitelist_conformance", "conformant"),
            ("get_filter", "active"),
        ];

        for (suborder, expected_content) in utility_orders {
            let request = tonic::Request::new(HelperRequest {
                ordertype: "utilityorder".to_string(),
                subordertype: suborder.to_string(),
                arg1: "".to_string(),
                arg2: "".to_string(),
                signature: "".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            });

            let response = client.execute(request).await?;
            let output = response.into_inner().output;
            assert!(
                output.contains(expected_content),
                "Order {} should contain '{}', got: {}",
                suborder,
                expected_content,
                output
            );
            info!("Order {} passed", suborder);
        }

        // Test metric orders
        let metric_orders = vec![
            ("capture", "capture completed"),
            ("remediate", "remediation completed"),
            ("rollback", "rollback completed"),
        ];

        for (suborder, expected_content) in metric_orders {
            let request = tonic::Request::new(HelperRequest {
                ordertype: "metricorder".to_string(),
                subordertype: suborder.to_string(),
                arg1: "test_threat".to_string(),
                arg2: "test_user".to_string(),
                signature: "test_sig".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            });

            let response = client.execute(request).await?;
            let output = response.into_inner().output;
            assert!(
                output.contains(expected_content),
                "Order {} should contain '{}', got: {}",
                suborder,
                expected_content,
                output
            );
            info!("Metric order {} passed", suborder);
        }

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_concurrent_large_requests() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const SESSION_COUNT: usize = 5_000;
        const TEST_PORT: u16 = 50055;
        const CONCURRENT_REQUESTS: usize = 5;

        let mock_helper = ComprehensiveMockHelper::default().with_session_count(SESSION_COUNT);

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        // Create multiple clients for concurrent requests
        let mut handles = Vec::new();

        for i in 0..CONCURRENT_REQUESTS {
            let ca = ca_pem.clone();
            let client = client_pem.clone();
            let key = client_key.clone();

            let handle = tokio::spawn(async move {
                let mut grpc_client = create_test_client(TEST_PORT, &ca, &client, &key).await?;

                let request = tonic::Request::new(HelperRequest {
                    ordertype: "utilityorder".to_string(),
                    subordertype: "get_sessions".to_string(),
                    arg1: "false".to_string(),
                    arg2: "".to_string(),
                    signature: "".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                });

                let start = std::time::Instant::now();
                let response = grpc_client.execute(request).await?;
                let elapsed = start.elapsed();

                let output = response.into_inner().output;
                info!(
                    "Concurrent request {} completed: {} bytes in {:?}",
                    i,
                    output.len(),
                    elapsed
                );

                Ok::<_, anyhow::Error>(output.len())
            });

            handles.push(handle);
        }

        // Wait for all requests to complete
        let results: Vec<_> = futures::future::join_all(handles).await;

        for (i, result) in results.iter().enumerate() {
            match result {
                Ok(Ok(size)) => {
                    // Bincode + base64 is more compact: ~200-350 bytes per session in bincode,
                    // then ~33% overhead for base64, so roughly 300-450 bytes per session in base64
                    assert!(
                        *size > SESSION_COUNT * 200,
                        "Request {} returned insufficient data: {} bytes for {} sessions",
                        i,
                        size,
                        SESSION_COUNT
                    );
                }
                Ok(Err(e)) => panic!("Request {} failed: {:?}", i, e),
                Err(e) => panic!("Request {} task failed: {:?}", i, e),
            }
        }

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_order_error_handling() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const TEST_PORT: u16 = 50056;

        let mock_helper = ComprehensiveMockHelper::default()
            .with_session_count(100)
            .with_failing_order("utilityorder:get_sessions");

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        // Test that get_sessions fails as configured
        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "get_sessions".to_string(),
            arg1: "false".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        let result = client.execute(request).await;
        assert!(result.is_err(), "Expected get_sessions to fail");
        let err = result.unwrap_err();
        assert!(
            err.message().contains("Simulated failure"),
            "Expected simulated failure message, got: {}",
            err.message()
        );

        // Test that other orders still work
        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "helper_check".to_string(),
            arg1: "".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        let response = client.execute(request).await?;
        assert_eq!(
            response.into_inner().output,
            env!("CARGO_PKG_VERSION").to_string()
        );

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_unimplemented_order() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const TEST_PORT: u16 = 50057;

        let mock_helper = ComprehensiveMockHelper::default();

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        // Test unimplemented order
        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "nonexistent_order".to_string(),
            arg1: "".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        let result = client.execute(request).await;
        assert!(result.is_err(), "Expected unimplemented order to fail");
        let err = result.unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::Unimplemented,
            "Expected Unimplemented status"
        );

        shutdown_tx.send(()).ok();
        Ok(())
    }

    #[tokio::test]
    async fn test_processing_delay_with_large_payload() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const SESSION_COUNT: usize = 1_000;
        const TEST_PORT: u16 = 50058;
        const DELAY_MS: u64 = 2000; // 2 second delay

        let mock_helper = ComprehensiveMockHelper::default()
            .with_session_count(SESSION_COUNT)
            .with_processing_delay(DELAY_MS);

        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) =
            setup_test_server(TEST_PORT, mock_helper).await?;

        let mut client = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;

        let request = tonic::Request::new(HelperRequest {
            ordertype: "utilityorder".to_string(),
            subordertype: "get_sessions".to_string(),
            arg1: "false".to_string(),
            arg2: "".to_string(),
            signature: "".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        });

        let start = std::time::Instant::now();
        let response = timeout(Duration::from_secs(60), client.execute(request)).await??;
        let elapsed = start.elapsed();

        // Verify the delay was applied
        assert!(
            elapsed.as_millis() >= DELAY_MS as u128,
            "Expected at least {}ms delay, got {:?}",
            DELAY_MS,
            elapsed
        );

        let output = response.into_inner().output;
        // Verify it's valid base64
        let decoded = general_purpose::STANDARD
            .decode(&output)
            .expect("Response should be valid base64");

        info!(
            "Request with {}ms delay completed in {:?}, base64: {} bytes, bincode: {} bytes",
            DELAY_MS,
            elapsed,
            output.len(),
            decoded.len()
        );

        shutdown_tx.send(()).ok();
        Ok(())
    }

    // ---- Single-flight dedup tests ----

    #[test]
    fn test_order_key_format() {
        assert_eq!(
            order_key("metricorder", "capture", "threat-1", "user1", "sig"),
            "metricorder|capture|threat-1|user1|sig"
        );
        // Empty arg fields are still part of the key (so an empty arg2 is distinct from
        // a non-empty one).
        assert_eq!(
            order_key("utilityorder", "helper_check", "", "", ""),
            "utilityorder|helper_check|||"
        );
    }

    /// Two callers that hold two threat models do not share a check's
    /// result; a utility order, which reads no model, is shared all the same.
    #[test]
    fn a_check_is_shared_only_under_the_same_model() {
        let check = |signature| order_key("metricorder", "capture", "threat-1", "u", signature);
        assert_eq!(check("one"), check("one"));
        assert_ne!(check("one"), check("other"));
        let utility = |signature| order_key("utilityorder", "get_sessions", "", "", signature);
        assert_eq!(utility("one"), utility("other"));
    }

    fn pending_orders_contains(key: &str) -> bool {
        PENDING_ORDERS.contains_key(key)
    }

    #[tokio::test]
    async fn test_register_order_first_is_executor_subsequent_are_followers() {
        // Use a unique key per test to avoid colliding with other tests that may run
        // concurrently and share the static PENDING_ORDERS map.
        let key = format!("test_register_order|sub|{}|", uuid::Uuid::new_v4());

        let executor_tx = match register_order(&key) {
            DedupRole::Executor(tx) => tx,
            DedupRole::Follower(_) => panic!("first registration should be executor"),
        };

        // Second registration of the same key is a follower.
        match register_order(&key) {
            DedupRole::Follower(_) => {}
            DedupRole::Executor(_) => {
                panic!("duplicate registration should be a follower, not a new executor")
            }
        }

        // A different key gets its own executor slot even while the first is held.
        let other = format!("test_register_order|sub|{}|", uuid::Uuid::new_v4());
        match register_order(&other) {
            DedupRole::Executor(_) => {}
            DedupRole::Follower(_) => panic!("distinct key should be its own executor"),
        }

        // Completing the original executor clears the slot, so the same key registers
        // as a fresh executor afterwards.
        let guard = ExecutorGuard::new(key.clone(), executor_tx);
        guard.complete(Ok("done".to_string()));
        match register_order(&key) {
            DedupRole::Executor(_) => {}
            DedupRole::Follower(_) => {
                panic!("key should register as a new executor after completion")
            }
        }
    }

    #[tokio::test]
    async fn test_follower_receives_same_result_as_executor() {
        let key = format!("dedup_follower_ok|{}|", uuid::Uuid::new_v4());

        let executor_tx = match register_order(&key) {
            DedupRole::Executor(tx) => tx,
            DedupRole::Follower(_) => panic!("first should be executor"),
        };
        let mut follower_rx = match register_order(&key) {
            DedupRole::Follower(rx) => rx,
            DedupRole::Executor(_) => panic!("second should be follower"),
        };

        let guard = ExecutorGuard::new(key.clone(), executor_tx);
        guard.complete(Ok("hello-follower".to_string()));

        let received = follower_rx
            .recv()
            .await
            .expect("follower should receive executor's result");
        assert_eq!(received, Ok("hello-follower".to_string()));

        assert!(
            !pending_orders_contains(&key),
            "PENDING_ORDERS slot must be released after the executor completes"
        );
    }

    #[tokio::test]
    async fn test_follower_receives_executor_error_string() {
        // If the executor returns an Err, the follower must see the same stringified
        // error (not a separate "duplicate" error) so it does not mistakenly retry
        // or roll state back independently.
        let key = format!("dedup_follower_err|{}|", uuid::Uuid::new_v4());

        let executor_tx = match register_order(&key) {
            DedupRole::Executor(tx) => tx,
            DedupRole::Follower(_) => panic!("first should be executor"),
        };
        let mut follower_rx = match register_order(&key) {
            DedupRole::Follower(rx) => rx,
            DedupRole::Executor(_) => panic!("second should be follower"),
        };

        let guard = ExecutorGuard::new(key.clone(), executor_tx);
        guard.complete(Err("boom".to_string()));

        let received = follower_rx
            .recv()
            .await
            .expect("follower should receive executor's error");
        assert_eq!(received, Err("boom".to_string()));
    }

    #[tokio::test]
    async fn test_executor_drop_without_complete_notifies_followers() {
        // If the executor is dropped before completing (panic or future cancellation),
        // followers must not hang -- the guard's Drop broadcasts a cancellation error
        // and releases the slot so the next attempt becomes a new executor.
        let key = format!("dedup_executor_panic|{}|", uuid::Uuid::new_v4());

        let executor_tx = match register_order(&key) {
            DedupRole::Executor(tx) => tx,
            DedupRole::Follower(_) => panic!("first should be executor"),
        };
        let mut follower_rx = match register_order(&key) {
            DedupRole::Follower(rx) => rx,
            DedupRole::Executor(_) => panic!("second should be follower"),
        };

        // Build the guard and drop it without calling complete().
        drop(ExecutorGuard::new(key.clone(), executor_tx));

        let received = follower_rx
            .recv()
            .await
            .expect("follower should receive cancellation message");
        assert!(received.is_err(), "expected Err, got {:?}", received);

        assert!(
            !pending_orders_contains(&key),
            "PENDING_ORDERS slot must be released after the executor guard drops"
        );
    }

    #[tokio::test]
    async fn test_rpc_run_safe_releases_slot_on_completion() {
        // After rpc_run_safe finishes (whether ok or err), the slot must be free so a
        // fresh request with the same key can run again. We use an unimplemented
        // utilityorder so rpc_run returns an error quickly without external side effects.
        let arg1 = format!("dedup_release_{}", uuid::Uuid::new_v4());

        let _ = rpc_run_safe(
            "utilityorder",
            "this_subordertype_does_not_exist",
            &arg1,
            "",
            "",
            env!("CARGO_PKG_VERSION"),
        )
        .await;

        let key = order_key(
            "utilityorder",
            "this_subordertype_does_not_exist",
            &arg1,
            "",
            "",
        );
        assert!(
            !pending_orders_contains(&key),
            "PENDING_ORDERS slot should be released after rpc_run_safe returns"
        );
    }

    /// The watchdog's name for an order is never one of its arguments.
    #[test]
    fn the_watchdog_names_an_order_by_its_type() {
        assert_eq!(
            order_display_name("utilityorder", "get_file_events"),
            "get_file_events"
        );
        assert_eq!(
            order_display_name("metricorder", "capture"),
            "metricorder/capture"
        );
    }

    /// An order with a budget of its own is slow only past that budget plus
    /// the headroom; every other order, `get_sessions` included, past the
    /// default.
    #[test]
    fn an_order_is_slow_past_its_own_budget() {
        let headroom = ORDER_BUDGET_HEADROOM;
        assert_eq!(
            order_slow_threshold("metricorder", "capture"),
            Duration::from_secs(DEFAULT_CLI_ORDER_TIMEOUT_SECS) + headroom
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "scan_secret_content"),
            crate::secret_content_scan::SECRET_CONTENT_SCAN_BUDGET + headroom
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "attest_dev_trees"),
            crate::dev_tree_attestation::DEV_TREE_ATTESTATION_BUDGET + headroom
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "attest_binaries"),
            crate::publisher_attestation::BINARY_ATTESTATION_BUDGET + headroom
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "process_open_files"),
            crate::process_open_files::MEASUREMENT_BUDGET + headroom
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "attest_binaries"),
            Duration::from_secs(25)
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "run_agent_cli_insight"),
            Duration::from_secs(crate::agent_cli_insight::INSIGHT_TIMEOUT_SECS) + headroom
        );
        // A stop that waits its whole grace period is not a slow order.
        assert_eq!(
            order_slow_threshold("utilityorder", "agent_stop"),
            Duration::from_secs(30 + 2 + 5) + headroom
        );
        assert_eq!(
            order_slow_threshold("utilityorder", "agent_quarantine"),
            crate::process_control::AGENT_QUARANTINE_CALL_BUDGET + headroom
        );
        for order in ["get_sessions", "get_file_events", "process_events_since"] {
            assert_eq!(
                order_slow_threshold("utilityorder", order),
                crate::helper_watchdog::SLOW_UTILITY_ORDER,
                "{}",
                order
            );
        }
    }

    /// An order is in the watchdog's in-flight table, by its name only, for
    /// as long as it runs, and leaves it when it ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_order_is_in_flight_while_it_runs() {
        use crate::helper_rx_utility::blocking_probe;
        let in_flight = |name: &str| {
            crate::helper_watchdog::in_flight()
                .snapshot()
                .iter()
                .any(|(_, order)| order.name == name)
        };
        blocking_probe::arm("get_logs", Duration::from_millis(500));
        let order = tokio::spawn(async {
            rpc_run_safe(
                "utilityorder",
                "get_logs",
                "",
                "",
                "",
                env!("CARGO_PKG_VERSION"),
            )
            .await
        });
        let mut seen = false;
        for _ in 0..80 {
            if in_flight("get_logs") {
                seen = true;
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        let answered = order.await.expect("order task");
        blocking_probe::disarm("get_logs");
        assert!(answered.is_ok(), "{:?}", answered.err());
        assert!(seen, "get_logs was never in the in-flight table");
        assert!(!in_flight("get_logs"), "get_logs stayed in the table");
    }

    /// An order whose caller goes away while it runs (its future dropped)
    /// leaves the in-flight table at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_order_leaves_the_in_flight_table() {
        use crate::helper_rx_utility::blocking_probe;
        const ORDER: &str = "collect_workspace_inventory";
        let count = || {
            crate::helper_watchdog::in_flight()
                .snapshot()
                .iter()
                .filter(|(_, o)| o.name == ORDER)
                .count()
        };
        blocking_probe::arm(ORDER, Duration::from_millis(800));
        let task = tokio::spawn(async {
            rpc_run_safe(
                "utilityorder",
                ORDER,
                "",
                r#"{"source_paths":[]}"#,
                "",
                env!("CARGO_PKG_VERSION"),
            )
            .await
        });
        let mut entered = false;
        for _ in 0..100 {
            if blocking_probe::entered(ORDER) == 1 {
                entered = true;
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert!(entered, "the order never reached its blocking work");
        assert_eq!(count(), 1);
        task.abort();
        let _ = task.await;
        sleep(Duration::from_millis(50)).await;
        let left = count();
        // The blocking work runs to its end before the probe is disarmed.
        sleep(Duration::from_millis(900)).await;
        blocking_probe::disarm(ORDER);
        assert_eq!(left, 0, "a cancelled order stayed in the in-flight table");
    }

    /// An order that only waits for an identical one in flight is not in
    /// the in-flight table: the table holds the work, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_follower_is_not_in_the_in_flight_table() {
        use crate::helper_rx_utility::blocking_probe;
        const ORDER: &str = "detect_agent_clis";
        let count = || {
            crate::helper_watchdog::in_flight()
                .snapshot()
                .iter()
                .filter(|(_, o)| o.name == ORDER)
                .count()
        };
        let run = || {
            tokio::spawn(async {
                rpc_run_safe(
                    "utilityorder",
                    ORDER,
                    "[]",
                    r#"{"home":"/nonexistent-helper-test-home"}"#,
                    "",
                    env!("CARGO_PKG_VERSION"),
                )
                .await
            })
        };
        blocking_probe::arm(ORDER, Duration::from_millis(800));
        let executor = run();
        for _ in 0..100 {
            if blocking_probe::entered(ORDER) == 1 {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        let follower = run();
        sleep(Duration::from_millis(100)).await;
        let in_table = count();
        let a = executor.await.expect("executor");
        let b = follower.await.expect("follower");
        let executed = blocking_probe::entered(ORDER);
        blocking_probe::disarm(ORDER);
        // What the order answers is not this test's subject (this home is no
        // account's, so it is a refusal): the follower gets the executor's
        // answer, whatever it is, without running the order.
        let answer = |result: Result<Response<HelperResponse>, Status>| {
            result
                .map(|response| response.into_inner().output)
                .map_err(|status| (status.code(), status.message().to_owned()))
        };
        assert_eq!(answer(a), answer(b));
        assert_eq!(executed, 1, "the follower executed the order");
        assert_eq!(in_table, 1, "a follower was entered in the in-flight table");
    }

    /// The orders in service are counted per connection, followers
    /// included, and reaching the limit is said once.
    #[test]
    fn the_orders_in_service_are_counted_per_connection() {
        let orders = CustomDashMap::new("test_connection_orders");
        let (a, b): (Option<std::net::SocketAddr>, Option<std::net::SocketAddr>) = (
            Some("127.0.0.1:50001".parse().unwrap()),
            Some("127.0.0.1:50002".parse().unwrap()),
        );
        let (first, one) = ConnectionOrder::enter(&orders, a);
        let (second, two) = ConnectionOrder::enter(&orders, a);
        let (other, other_count) = ConnectionOrder::enter(&orders, b);
        assert_eq!((one, two, other_count), (1, 2, 1));
        drop(first);
        let (third, again) = ConnectionOrder::enter(&orders, a);
        assert_eq!(again, 2);
        drop((second, third, other));
        assert!(
            orders.is_empty(),
            "a connection without orders is forgotten"
        );

        let logged = AtomicBool::new(false);
        assert!(!note_connection_orders(31, 32, &logged));
        assert!(
            note_connection_orders(32, 32, &logged),
            "the first time is the warning"
        );
        assert!(!note_connection_orders(32, 32, &logged), "once");
    }

    /// The orders in service are counted by the connection
    /// they came on. Over the test server's mTLS transport (the helper's
    /// limits, TLS over TCP), accepted through the helper's own accept path
    /// (`helper_peer_rule::filtered_incoming`: a wrapper there
    /// that hid the peer's address would fail this), two clients' orders
    /// carry two distinct peer addresses, each order of a client the same
    /// one.
    #[tokio::test]
    async fn orders_are_counted_by_the_connection_they_came_on() -> Result<()> {
        use crate::admin::get_admin_status;

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const TEST_PORT: u16 = 50061;
        let mock_helper = ComprehensiveMockHelper::default();
        let connections = mock_helper.connections.clone();
        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) = setup_test_server_accepting(
            TEST_PORT,
            mock_helper,
            Some(crate::pre_handshake::PreHandshakeCount::new(
                "test helper",
                crate::pre_handshake::PRE_HANDSHAKE_MAX,
            )),
        )
        .await?;
        for _ in 0..2 {
            let mut client =
                create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;
            for _ in 0..3 {
                client
                    .execute(tonic::Request::new(HelperRequest {
                        ordertype: "utilityorder".to_string(),
                        subordertype: "helper_check".to_string(),
                        arg1: "".to_string(),
                        arg2: "".to_string(),
                        signature: "".to_string(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                    }))
                    .await?;
            }
        }
        let _ = shutdown_tx.send(());
        let counted: Vec<(Option<SocketAddr>, usize)> = connections
            .iter()
            .map(|entry| (*entry.key(), *entry.value()))
            .collect();
        assert_eq!(counted.len(), 2, "{counted:?}");
        assert!(
            counted
                .iter()
                .all(|(connection, orders)| connection.is_some() && *orders == 3),
            "{counted:?}"
        );
        Ok(())
    }

    /// A local account that opens more connections than the
    /// cap and never sends a ClientHello holds at most the cap of the
    /// helper's descriptors. The core's channel keeps working meanwhile, a
    /// scan still opens its files, and once the handshake deadline passed
    /// every place is free again and a new channel connects.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connections_that_never_finish_their_handshake_hold_at_most_the_cap() -> Result<()> {
        use crate::admin::get_admin_status;
        use crate::pre_handshake::{PreHandshakeCount, PRE_HANDSHAKE_MAX, TLS_HANDSHAKE_TIMEOUT};

        if get_admin_status() {
            println!("Skipping test because running as admin");
            return Ok(());
        }

        const TEST_PORT: u16 = 50062;
        const BEYOND: usize = 36;
        let places = PreHandshakeCount::new("test helper", PRE_HANDSHAKE_MAX);
        let (shutdown_tx, ca_pem, client_pem, client_key, _, _, _) = setup_test_server_accepting(
            TEST_PORT,
            ComprehensiveMockHelper::default(),
            Some(places.clone()),
        )
        .await?;
        let order = || {
            tonic::Request::new(HelperRequest {
                ordertype: "utilityorder".to_string(),
                subordertype: "helper_check".to_string(),
                arg1: "".to_string(),
                arg2: "".to_string(),
                signature: "".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            })
        };
        let mut core = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;
        core.execute(order()).await?;
        assert_eq!(
            places.held(),
            0,
            "the core's channel completed its handshake"
        );

        // On a loaded machine the first silent connections reach the handshake
        // deadline before the last ones are open, so their places are filled
        // again until every place is taken and the surplus was turned away.
        let addr = format!("[::1]:{}", TEST_PORT);
        let mut silent = Vec::new();
        for _ in 0..PRE_HANDSHAKE_MAX + BEYOND {
            silent.push(tokio::net::TcpStream::connect(&addr).await?);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            let held = places.held();
            assert!(held <= PRE_HANDSHAKE_MAX, "held {held}");
            if held == PRE_HANDSHAKE_MAX && places.closed_at_accept() >= BEYOND as u64 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "closed {} held {held}",
                places.closed_at_accept()
            );
            sleep(Duration::from_millis(20)).await;
            silent.push(tokio::net::TcpStream::connect(&addr).await?);
        }

        // The core's channel, already through its handshake, still works,
        // and a scan still opens its files.
        core.execute(order()).await?;
        let dir = tempfile::tempdir()?;
        let secret = dir.path().join("credentials");
        std::fs::write(
            &secret,
            "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n\
             aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        )?;
        let path = secret.to_string_lossy().to_string();
        let scan = crate::secret_content_scan::scan_secret_like_files(std::slice::from_ref(&path));
        assert!(!scan.truncated, "{scan:?}");
        assert_eq!(scan.matches.len(), 1, "{scan:?}");

        // Past the handshake deadline the silent connections are closed and
        // every place is free: a new channel connects.
        let deadline = std::time::Instant::now() + TLS_HANDSHAKE_TIMEOUT + Duration::from_secs(5);
        while places.held() > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "still held {}",
                places.held()
            );
            sleep(Duration::from_millis(100)).await;
        }
        drop(silent);
        let mut again = create_test_client(TEST_PORT, &ca_pem, &client_pem, &client_key).await?;
        again.execute(order()).await?;
        let _ = shutdown_tx.send(());
        Ok(())
    }

    /// A log line names the order, never its arguments.
    #[test]
    fn an_order_key_is_logged_by_its_name_only() {
        let key = order_key(
            "utilityorder",
            "read_instruction_content",
            r#"{"home":"/Users/someone","path":"/Users/someone/.ssh/id_rsa"}"#,
            "x|y",
            "",
        );
        assert_eq!(
            order_name_of_key(&key),
            "utilityorder/read_instruction_content"
        );
    }

    #[tokio::test]
    async fn test_rpc_run_safe_distinct_orders_run_concurrently() {
        // Two different keys should both get their own executor slot simultaneously.
        let key_a = order_key(
            "utilityorder",
            "helper_check",
            &format!("a_{}", uuid::Uuid::new_v4()),
            "",
            "",
        );
        let key_b = order_key(
            "utilityorder",
            "helper_check",
            &format!("b_{}", uuid::Uuid::new_v4()),
            "",
            "",
        );

        let role_a = register_order(&key_a);
        let role_b = register_order(&key_b);
        assert!(matches!(role_a, DedupRole::Executor(_)));
        assert!(matches!(role_b, DedupRole::Executor(_)));

        // Manually drain the slots so we don't leak entries for other tests.
        if let DedupRole::Executor(tx) = role_a {
            ExecutorGuard::new(key_a, tx).complete(Ok(String::new()));
        }
        if let DedupRole::Executor(tx) = role_b {
            ExecutorGuard::new(key_b, tx).complete(Ok(String::new()));
        }
    }
}
