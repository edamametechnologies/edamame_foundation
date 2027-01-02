//! Who is on the other end of a local RPC connection: the order the core
//! sends the helper on the application path (`resolve_rpc_peer`), and the
//! function both paths share.
//!
//! The core's RPC server answers local processes. To read who calls it, it
//! needs the kernel's record of the client end of the connection, the
//! processes holding that end (`flodbadd::local_peer`), and each one's live
//! parent chain. The posture daemon reads them in process; the application
//! cannot (its sandbox does not let it list other processes' sockets or walk
//! their parents), so the helper reads them for it, with the same function.
//! A request may ask for the kernel's record alone: the holders are the
//! costly read, and a connection's holders read a moment ago need not be
//! read again at each call. The answer also carries the process sensor's
//! delivery mark and whether a sensor runs where it is read, so the core
//! can wait for its lineage table to hold the caller.
//!
//! The helper keeps its own log of the resolutions it answers
//! ([`log_resolution`]), in a directory only the privileged account reads:
//! the reads made for a call, and the reads made at accept that could not
//! settle the caller, each in a file and a budget of its own, and at most
//! [`LOG_LINES_PER_IMAGE_PER_MINUTE`] lines per peer image and minute in
//! each (the lines past it counted). Nothing reads it back.

use flodbadd::local_peer::{self, KernelRecord, LiveChain, PeerLookup};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// What the core asks of one connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcPeerRequest {
    /// The accepted socket's local address.
    pub server_local: SocketAddr,
    /// The accepted socket's remote address (the client end).
    pub peer: SocketAddr,
    /// When the core accepted the connection (Unix milliseconds).
    pub accept_ms: u64,
    /// The method of the call this read is for; `None` for the read at
    /// accept. Logged only after [`sanitized_label`].
    pub method: Option<String>,
    /// The method's class, as the core classes it; `None` at accept.
    pub class: Option<String>,
    /// Read the holders as well as the kernel's record.
    pub read_holders: bool,
}

/// One process the read named, with its live parent chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedChain {
    pub pid: u32,
    pub start_ms: Option<u64>,
    pub chain: LiveChain,
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcPeerResolution {
    /// The kernel's record of the client end.
    pub kernel: KernelRecord,
    /// The holders of the client end; `None` when not asked for.
    pub holders: Option<PeerLookup>,
    /// The live chain of every process the read named (the kernel's first,
    /// then the holders), each (pid, start) once.
    pub chains: Vec<NamedChain>,
    /// Up to when the process sensor of the process that answered has
    /// pushed every event (`flodbadd::process_events::delivered_through_ms`).
    pub delivered_through_ms: Option<u64>,
    /// Whether a process sensor runs where this was read
    /// (`flodbadd::process_events::sensor_active`).
    pub sensor_active: bool,
    /// The account behind the client end. `None` when it could not be read,
    /// and from a helper older than 2.4.3, which does not say.
    pub account: Option<crate::caller_account::ClientAccount>,
}

/// The processes a read names, the kernel's first, then the holders, each
/// (pid, start) once.
pub fn named_processes(
    kernel: &KernelRecord,
    holders: Option<&PeerLookup>,
) -> Vec<(u32, Option<u64>)> {
    let mut named: Vec<(u32, Option<u64>)> = Vec::new();
    let mut push = |pid: u32, start_ms: Option<u64>| {
        if !named.contains(&(pid, start_ms)) {
            named.push((pid, start_ms));
        }
    };
    if let KernelRecord::Named { processes } = kernel {
        for process in processes {
            push(process.pid, process.start_ms);
        }
    }
    if let Some(PeerLookup::Found { holders }) = holders {
        for holder in holders {
            push(holder.pid, holder.start_ms);
        }
    }
    named
}

/// Read the connection `request` names: the kernel's record of its client
/// end (and its holders when asked), the chain of every process named, the
/// sensor's mark. The shared function of both paths.
pub fn resolve_rpc_peer(request: &RpcPeerRequest) -> RpcPeerResolution {
    let kernel = local_peer::kernel_client_record(request.server_local, request.peer);
    let holders = request
        .read_holders
        .then(|| local_peer::resolve_loopback_peer(request.server_local, request.peer));
    let chains = named_processes(&kernel, holders.as_ref())
        .into_iter()
        .map(|(pid, start_ms)| NamedChain {
            pid,
            start_ms,
            chain: local_peer::walk_live_chain(pid, start_ms),
        })
        .collect();
    RpcPeerResolution {
        kernel,
        holders,
        chains,
        delivered_through_ms: flodbadd::process_events::delivered_through_ms(),
        sensor_active: flodbadd::process_events::sensor_active(),
        account: crate::caller_account::client_account(
            request.server_local,
            request.peer,
            request.accept_ms,
        )
        .ok(),
    }
}

/// The longest method or class name a log line carries as sent.
pub const LABEL_MAX_CHARS: usize = 96;

/// `text` as a log line may carry it: as sent when it is at most
/// [`LABEL_MAX_CHARS`] of letters, digits, `_`, `-`, `.`, `=`, `<`, `>` and
/// spaces; otherwise `<invalid len=N>`. The helper cannot trust its peer's
/// fields.
pub fn sanitized_label(text: &str) -> String {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "_-.=<> ".contains(c);
    if text.chars().count() <= LABEL_MAX_CHARS && text.chars().all(allowed) {
        text.to_string()
    } else {
        format!("<invalid len={}>", text.len())
    }
}

/// The lines of one key per minute, the lines past it counted. Keys past
/// `max_keys` in a minute share one key, and a cap over all keys
/// ([`LineBudget::with_cap`]) bounds the lines of a minute whatever the
/// number of keys.
pub struct LineBudget {
    per_minute: u32,
    max_keys: usize,
    all_per_minute: u32,
    state: undeadlock::CustomMutex<BudgetState>,
    dropped_total: AtomicU64,
}

#[derive(Default)]
struct BudgetState {
    minute: u64,
    lines: HashMap<String, u32>,
    dropped: HashMap<String, u64>,
    /// The lines of every key written this minute.
    all_lines: u32,
    /// The lines the cap over all keys dropped since the last line written.
    capped: u64,
}

/// A line a [`LineBudget`] lets through, and what was dropped before it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Taken {
    /// The lines of this line's key dropped since that key's last line.
    pub dropped: u64,
    /// The lines of every key the cap over all keys dropped since the last
    /// line written.
    pub capped: u64,
    /// This line is the last the cap over all keys lets through this
    /// minute.
    pub cap_reached: bool,
}

impl Taken {
    /// What a log line says of the lines dropped around it (empty when
    /// nothing was): `key_lines` names the lines of its key ("lines of this
    /// image"), `cap` is the budget's cap over all keys.
    pub fn note(&self, key_lines: &str, cap: u32) -> String {
        let mut said = Vec::new();
        if self.dropped > 0 {
            said.push(format!("{} {} dropped before", self.dropped, key_lines));
        }
        if self.capped > 0 {
            said.push(format!(
                "{} lines dropped before at the cap of {} a minute",
                self.capped, cap
            ));
        }
        if self.cap_reached {
            said.push(format!(
                "the cap of {} lines a minute is reached: the next ones this minute are counted",
                cap
            ));
        }
        if said.is_empty() {
            String::new()
        } else {
            format!(" ({})", said.join("; "))
        }
    }
}

/// The key the keys past a budget's bound share.
pub const OTHER_KEYS: &str = "<other images>";

impl LineBudget {
    /// `per_minute` lines of each key, no cap over all keys but the bound
    /// of keys.
    pub fn new(per_minute: u32, max_keys: usize) -> Self {
        Self::with_cap(per_minute, max_keys, u32::MAX)
    }

    /// `per_minute` lines of each key, and at most `all_per_minute` lines
    /// of every key together in a minute.
    pub fn with_cap(per_minute: u32, max_keys: usize, all_per_minute: u32) -> Self {
        Self {
            per_minute,
            max_keys: max_keys.max(1),
            all_per_minute: all_per_minute.max(1),
            state: undeadlock::CustomMutex::new(BudgetState::default()),
            dropped_total: AtomicU64::new(0),
        }
    }

    /// The cap over all keys per minute.
    pub fn cap(&self) -> u32 {
        self.all_per_minute
    }

    /// Whether a line of `key` may be written at `now_ms`: `Some`, with
    /// what was dropped before it ([`Taken`]); `None` when the line is
    /// dropped and counted: under its key past the key's lines, as capped
    /// past the cap over all keys.
    pub async fn take(&self, key: &str, now_ms: u64) -> Option<Taken> {
        let mut guard = self.state.lock().await;
        self.take_from(&mut guard, key, now_ms)
    }

    /// [`Self::take`] where nothing can be awaited. A line that arrives while
    /// another one is being counted is dropped.
    pub fn take_now(&self, key: &str, now_ms: u64) -> Option<Taken> {
        use undeadlock::CustomMutexExt;
        let taken = self
            .state
            .try_with(|state| self.take_from(state, key, now_ms));
        if taken.is_none() {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
        taken.flatten()
    }

    fn take_from(&self, state: &mut BudgetState, key: &str, now_ms: u64) -> Option<Taken> {
        let minute = now_ms / 60_000;
        if state.minute != minute {
            state.minute = minute;
            state.lines.clear();
            state.all_lines = 0;
        }
        let key = if state.lines.contains_key(key) || state.lines.len() < self.max_keys {
            key
        } else {
            OTHER_KEYS
        };
        let count = state.lines.entry(key.to_string()).or_insert(0);
        if *count >= self.per_minute {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            let kept_key = if state.dropped.contains_key(key) || state.dropped.len() < self.max_keys
            {
                key
            } else {
                OTHER_KEYS
            };
            *state.dropped.entry(kept_key.to_string()).or_insert(0) += 1;
            None
        } else if state.all_lines >= self.all_per_minute {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            state.capped += 1;
            None
        } else {
            *count += 1;
            state.all_lines += 1;
            Some(Taken {
                dropped: state.dropped.remove(key).unwrap_or(0),
                capped: std::mem::take(&mut state.capped),
                cap_reached: state.all_lines == self.all_per_minute,
            })
        }
    }

    /// Every line dropped since the budget began.
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }
}

/// The log lines of failed calls of one kind per minute, and of every kind
/// together, however often a caller repeats a call that fails.
pub const FAILED_CALL_LINES_PER_KIND_PER_MINUTE: u32 = 20;
pub const FAILED_CALL_LINES_PER_MINUTE: u32 = 120;
/// The most characters of one such line: it can quote what the caller sent.
pub const FAILED_CALL_LINE_MAX_CHARS: usize = 4096;

/// The budget of a server's lines about the calls that fail.
pub fn failed_call_budget() -> LineBudget {
    LineBudget::with_cap(
        FAILED_CALL_LINES_PER_KIND_PER_MINUTE,
        256,
        FAILED_CALL_LINES_PER_MINUTE,
    )
}

/// `line` as it is logged, cut at [`FAILED_CALL_LINE_MAX_CHARS`] and with
/// what was dropped before it; `None` when `taken` says it is not.
pub fn failed_call_line(taken: Option<Taken>, budget: &LineBudget, line: &str) -> Option<String> {
    let note = taken?.note("lines of this kind", budget.cap());
    Some(match line.char_indices().nth(FAILED_CALL_LINE_MAX_CHARS) {
        Some((end, _)) => format!("{}... ({} bytes){}", &line[..end], line.len(), note),
        None => format!("{line}{note}"),
    })
}

/// The bound of each resolution log: past it the log is moved to `.1` (the
/// previous `.1` dropped) and a new one begun.
pub const RESOLUTION_LOG_MAX_BYTES: u64 = 1024 * 1024;

/// The lines of one peer image per minute, in each log.
pub const LOG_LINES_PER_IMAGE_PER_MINUTE: u32 = 60;

/// The directory of the resolution logs: the helper's own, made private to
/// its account (`model_copies::prepared_private_dir`).
const RESOLUTION_LOG_DIR: &str = "rpc-peer-resolutions";
/// The reads made for a call.
const CALLS_LOG_FILE: &str = "calls.jsonl";
/// The reads made at accept that could not settle the caller.
const ACCEPTS_LOG_FILE: &str = "unresolved-accepts.jsonl";

/// One line of a resolution log. No argument of the call: arguments can
/// carry secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolutionLogEntry {
    pub at_ms: u64,
    pub accept_ms: u64,
    /// As [`sanitized_label`] keeps it.
    pub method: Option<String>,
    pub class: Option<String>,
    /// Whether the holders were read (or the kernel's record alone).
    pub holders_read: bool,
    /// Every process named: (pid, start, image).
    pub processes: Vec<(u32, Option<u64>, Option<String>)>,
    /// Whether the read could not settle the caller, and why.
    pub unresolved: Option<String>,
    /// The images of every chain, each once, in order.
    pub chain_images: Vec<String>,
    /// The lines of this entry's image dropped from this log since its
    /// last line here.
    pub dropped_before: u64,
}

/// The log entry of one resolution.
pub fn resolution_log_entry(
    request: &RpcPeerRequest,
    resolution: &RpcPeerResolution,
) -> ResolutionLogEntry {
    let mut accepted = local_peer::AcceptedPeer {
        server_local: request.server_local,
        peer: request.peer,
        accepted_at_ms: request.accept_ms,
        at_accept: resolution
            .holders
            .clone()
            .unwrap_or(PeerLookup::Unmeasured {
                reason: "not read".to_string(),
            }),
        kernel_at_accept: resolution.kernel.clone(),
        holders: Vec::new(),
        kernel_named: Vec::new(),
        unmeasured_reads: 0,
        holderless_reads: 0,
        kernel_record_missing_reads: 0,
    };
    accepted.note_kernel(&resolution.kernel);
    if let Some(holders) = &resolution.holders {
        accepted.note_holders(holders);
    }
    let mut chain_images: Vec<String> = Vec::new();
    for named in &resolution.chains {
        for link in &named.chain.links {
            if let Some(image) = &link.image {
                if !chain_images.contains(image) {
                    chain_images.push(image.clone());
                }
            }
        }
    }
    ResolutionLogEntry {
        at_ms: flodbadd::process_events::now_ms(),
        accept_ms: request.accept_ms,
        method: request.method.as_deref().map(sanitized_label),
        class: request.class.as_deref().map(sanitized_label),
        holders_read: resolution.holders.is_some(),
        processes: accepted.processes(),
        unresolved: accepted
            .unresolved()
            .map(|reason| reason.as_str().to_string()),
        chain_images,
        dropped_before: 0,
    }
}

/// Which log a resolution goes to: a call's read to the calls' log; a read
/// at accept only when it could not settle the caller.
pub fn log_file_for(entry: &ResolutionLogEntry) -> Option<&'static str> {
    match (&entry.method, &entry.unresolved) {
        (Some(_), _) => Some(CALLS_LOG_FILE),
        (None, Some(_)) => Some(ACCEPTS_LOG_FILE),
        (None, None) => None,
    }
}

static CALLS_BUDGET: once_cell::sync::Lazy<LineBudget> =
    once_cell::sync::Lazy::new(|| LineBudget::new(LOG_LINES_PER_IMAGE_PER_MINUTE, 256));
static ACCEPTS_BUDGET: once_cell::sync::Lazy<LineBudget> =
    once_cell::sync::Lazy::new(|| LineBudget::new(LOG_LINES_PER_IMAGE_PER_MINUTE, 256));

/// Append the resolution to the helper's log it belongs in (if any), within
/// that log's budget, one writer at a time. Best effort: a log that cannot
/// be written is said once at warn per process, and the answer is sent
/// either way.
pub async fn log_resolution(request: &RpcPeerRequest, resolution: &RpcPeerResolution) {
    static LOG_LOCK: once_cell::sync::Lazy<undeadlock::CustomMutex<()>> =
        once_cell::sync::Lazy::new(|| undeadlock::CustomMutex::new(()));
    let mut entry = resolution_log_entry(request, resolution);
    let Some(file) = log_file_for(&entry) else {
        return;
    };
    let budget = if file == CALLS_LOG_FILE {
        &*CALLS_BUDGET
    } else {
        &*ACCEPTS_BUDGET
    };
    let image = entry
        .processes
        .first()
        .and_then(|(_, _, image)| image.clone())
        .unwrap_or_else(|| "<none>".to_string());
    let Some(taken) = budget.take(&image, entry.at_ms).await else {
        return;
    };
    entry.dropped_before = taken.dropped;
    let _guard = LOG_LOCK.lock().await;
    let written = tokio::task::spawn_blocking(move || append_to_log(file, &entry))
        .await
        .map_err(std::io::Error::other)
        .and_then(|written| written);
    if let Err(e) = written {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, std::sync::atomic::Ordering::AcqRel) {
            tracing::warn!("The RPC peer resolution log is not written: {}", e);
        }
    }
}

/// The lines each log dropped since the helper started: (calls, accepts).
pub fn resolution_log_dropped() -> (u64, u64) {
    (CALLS_BUDGET.dropped_total(), ACCEPTS_BUDGET.dropped_total())
}

fn append_to_log(file: &str, entry: &ResolutionLogEntry) -> std::io::Result<()> {
    let dir = crate::model_copies::prepared_private_dir(
        crate::model_copies::CopiesOwner::Helper,
        RESOLUTION_LOG_DIR,
    )?;
    append_bounded(&dir.join(file), entry, RESOLUTION_LOG_MAX_BYTES)
}

/// Append `entry` as a line to `path`, moving the file to `.1` first when
/// it reached `max_bytes`. The caller writes one entry at a time.
pub fn append_bounded(
    path: &std::path::Path,
    entry: &ResolutionLogEntry,
    max_bytes: u64,
) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    if std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) >= max_bytes {
        let mut rotated = path.as_os_str().to_owned();
        rotated.push(".1");
        std::fs::rename(path, std::path::PathBuf::from(rotated))?;
    }
    let mut line = serde_json::to_string(entry).map_err(std::io::Error::other)?;
    line.push('\n');
    let mut file = crate::owner_only_fs::open_private_file(path, false)?;
    file.seek(std::io::SeekFrom::End(0))?;
    file.write_all(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flodbadd::local_peer::{KernelNamed, KernelRole, PeerHolder};

    fn request() -> RpcPeerRequest {
        RpcPeerRequest {
            server_local: "127.0.0.1:5050".parse().unwrap(),
            peer: "127.0.0.1:40000".parse().unwrap(),
            accept_ms: 10_000,
            method: Some("agentic_set_protection".to_string()),
            class: Some("degrading".to_string()),
            read_holders: true,
        }
    }

    fn holders() -> PeerLookup {
        PeerLookup::Found {
            holders: vec![
                PeerHolder {
                    pid: 20,
                    start_ms: Some(9_000),
                    image: Some("/bin/park".to_string()),
                },
                PeerHolder {
                    pid: 10,
                    start_ms: Some(8_000),
                    image: Some("/bin/writer".to_string()),
                },
            ],
        }
    }

    fn kernel() -> KernelRecord {
        KernelRecord::Named {
            processes: vec![KernelNamed {
                pid: 10,
                role: KernelRole::LastIo,
                start_ms: Some(8_000),
                image: Some("/bin/writer".to_string()),
            }],
        }
    }

    fn resolution(holders_read: bool) -> RpcPeerResolution {
        RpcPeerResolution {
            kernel: kernel(),
            holders: holders_read.then(holders),
            chains: Vec::new(),
            delivered_through_ms: Some(9_500),
            sensor_active: true,
            account: None,
        }
    }

    /// The processes a read names: the kernel's first, then the holders,
    /// each once; the kernel's alone when the holders were not read.
    #[test]
    fn the_kernel_named_process_comes_first_and_once() {
        assert_eq!(
            named_processes(&kernel(), Some(&holders())),
            vec![(10, Some(8_000)), (20, Some(9_000))]
        );
        assert_eq!(named_processes(&kernel(), None), vec![(10, Some(8_000))]);
    }

    /// The read names the process behind a real connection, this one: with
    /// `caller-lookup` alone, no packet capture.
    #[cfg(all(
        feature = "caller-lookup",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    #[test]
    fn a_real_caller_is_named() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let resolution = resolve_rpc_peer(&RpcPeerRequest {
            server_local: accepted.local_addr().unwrap(),
            peer: client.local_addr().unwrap(),
            ..request()
        });
        let me = std::process::id();
        let Some(PeerLookup::Found { holders }) = &resolution.holders else {
            panic!("{resolution:?}");
        };
        assert!(holders.iter().any(|holder| holder.pid == me), "{holders:?}");
        // Linux: the kernel's record needs the eBPF program loaded.
        if cfg!(not(target_os = "linux")) {
            let KernelRecord::Named { processes } = &resolution.kernel else {
                panic!("{resolution:?}");
            };
            assert_eq!(processes[0].pid, me);
        }
        let mine = resolution.chains.iter().find(|named| named.pid == me);
        let links = &mine.expect("the caller's chain").chain.links;
        assert!(links.len() > 1, "{links:?}");
    }

    /// The order's request and answer travel as JSON both ways.
    #[test]
    fn the_order_round_trips() {
        let request = request();
        let text = serde_json::to_string(&request).unwrap();
        assert_eq!(
            serde_json::from_str::<RpcPeerRequest>(&text).unwrap(),
            request
        );
        for holders_read in [true, false] {
            let resolution = resolution(holders_read);
            let text = serde_json::to_string(&resolution).unwrap();
            assert_eq!(
                serde_json::from_str::<RpcPeerResolution>(&text).unwrap(),
                resolution
            );
        }
        // A helper older than 2.4.3 does not name the account.
        let mut older = serde_json::to_value(resolution(true)).unwrap();
        assert!(older.as_object_mut().unwrap().remove("account").is_some());
        let read: RpcPeerResolution = serde_json::from_value(older).unwrap();
        assert_eq!(read.account, None);
    }

    /// A method or class that is not a short plain name is logged as its
    /// length alone.
    #[test]
    fn the_logged_labels_are_bounded() {
        assert_eq!(
            sanitized_label("agentic_set_protection"),
            "agentic_set_protection"
        );
        assert_eq!(
            sanitized_label("<unclassified len=12 sha256=0011aabb>"),
            "<unclassified len=12 sha256=0011aabb>"
        );
        let long = "a".repeat(4 * 1024 * 1024);
        assert_eq!(
            sanitized_label(&long),
            format!("<invalid len={}>", long.len())
        );
        assert_eq!(sanitized_label("set\nprotection"), "<invalid len=14>");
        assert_eq!(sanitized_label("x\"}"), "<invalid len=3>");
        let mut request = request();
        request.method = Some(long);
        let entry = resolution_log_entry(&request, &resolution(true));
        assert!(entry.method.unwrap().starts_with("<invalid len="));
    }

    /// A call's read goes to the calls' log; a read at accept only when it
    /// could not settle the caller, to a log of its own.
    #[test]
    fn an_accept_is_logged_only_when_unresolved() {
        let call = resolution_log_entry(&request(), &resolution(true));
        assert_eq!(log_file_for(&call), Some(CALLS_LOG_FILE));
        let mut accept = request();
        accept.method = None;
        accept.class = None;
        let settled = resolution_log_entry(&accept, &resolution(true));
        assert_eq!(settled.unresolved, None);
        assert_eq!(log_file_for(&settled), None);
        let mut unsettled = resolution(true);
        unsettled.holders = Some(PeerLookup::NotFound);
        let unsettled = resolution_log_entry(&accept, &unsettled);
        assert_eq!(unsettled.unresolved.as_deref(), Some("holderless"));
        assert_eq!(log_file_for(&unsettled), Some(ACCEPTS_LOG_FILE));
        // The kernel's record alone names what it names.
        let kernel_only = resolution_log_entry(&request(), &resolution(false));
        assert!(!kernel_only.holders_read);
        assert_eq!(kernel_only.processes.len(), 1);
    }

    /// The budget: a key's lines per minute, the next ones dropped and
    /// counted, the count handed to the next line written; a new minute
    /// begins anew; keys past the bound share one budget.
    #[tokio::test]
    async fn the_line_budget_caps_each_key_per_minute() {
        let budget = LineBudget::new(2, 2);
        let t = 60_000 * 1_000;
        let dropped = |taken: Option<Taken>| taken.map(|taken| taken.dropped);
        assert_eq!(dropped(budget.take("/bin/a", t).await), Some(0));
        assert_eq!(dropped(budget.take("/bin/a", t + 1).await), Some(0));
        assert_eq!(dropped(budget.take("/bin/a", t + 2).await), None);
        assert_eq!(dropped(budget.take("/bin/a", t + 3).await), None);
        assert_eq!(dropped(budget.take("/bin/b", t + 4).await), Some(0));
        // Past the bound, every new key shares one budget.
        assert_eq!(dropped(budget.take("/bin/c", t + 5).await), Some(0));
        assert_eq!(dropped(budget.take("/bin/d", t + 6).await), Some(0));
        assert_eq!(dropped(budget.take("/bin/e", t + 7).await), None);
        assert_eq!(budget.dropped_total(), 3);
        // The next minute: the dropped count comes with the next line.
        assert_eq!(dropped(budget.take("/bin/a", t + 60_000).await), Some(2));
        assert_eq!(dropped(budget.take("/bin/a", t + 60_001).await), Some(0));
    }

    /// The cap over all keys: however many keys a writer makes (one binary
    /// under many paths), a minute writes at most the cap; the line that
    /// reaches it says so, and the next line written says how many the cap
    /// dropped.
    #[tokio::test]
    async fn the_cap_over_all_keys_bounds_a_minute_of_many_keys() {
        let budget = LineBudget::with_cap(20, 256, 60);
        let t = 60_000 * 2_000;
        let mut written = Vec::new();
        for line in 0..5u64 {
            for key in 0..1_000u64 {
                if let Some(taken) = budget.take(&format!("/tmp/link-{key}"), t + line).await {
                    written.push(taken);
                }
            }
        }
        assert_eq!(written.len(), 60, "the cap of the minute");
        assert_eq!(written.iter().filter(|taken| taken.cap_reached).count(), 1);
        assert!(written.last().unwrap().cap_reached);
        assert!(written.iter().all(|taken| taken.capped == 0));
        assert_eq!(budget.dropped_total(), 5_000 - 60);
        // The next minute: the first line written carries the count.
        let next = budget.take("/tmp/link-0", t + 60_000).await.unwrap();
        assert_eq!(next.capped, 5_000 - 60);
        assert_eq!(next.dropped, 0, "the key's own budget dropped none");
        assert!(next
            .note("lines of this image", budget.cap())
            .contains("4940 lines dropped before at the cap of 60 a minute"));
        let after = budget.take("/tmp/link-0", t + 60_001).await.unwrap();
        assert_eq!(after, Taken::default());
        assert_eq!(after.note("lines of this image", budget.cap()), "");
    }

    /// The log is bounded (moved to `.1` once it reached its bound).
    #[test]
    fn the_resolution_log_is_bounded() {
        let entry = resolution_log_entry(&request(), &resolution(true));
        assert_eq!(entry.processes.len(), 2);
        assert_eq!(entry.unresolved, None);
        assert_eq!(entry.method.as_deref(), Some("agentic_set_protection"));
        let dir = std::env::temp_dir().join(format!("rpc-peer-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("calls.jsonl");
        let line = serde_json::to_string(&entry).unwrap().len() as u64 + 1;
        for _ in 0..3 {
            append_bounded(&path, &entry, line * 2).unwrap();
        }
        let current = std::fs::read_to_string(&path).unwrap();
        let rotated = std::fs::read_to_string(dir.join("calls.jsonl.1")).unwrap();
        assert_eq!(current.lines().count(), 1);
        assert_eq!(rotated.lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
