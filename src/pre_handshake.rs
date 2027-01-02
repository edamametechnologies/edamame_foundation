//! The connections a local server holds: bounded in number for their whole
//! life, bounded in time and in number before the end of their handshake,
//! with places kept for a peer the server can name at the accept.
//!
//! A connection holds a descriptor in the server's process for as long as
//! it is open, and the process's other work opens files under the same
//! limit (`open_files_limit`): each server holds a bounded share of it.
//!
//! - **Every connection takes a place at its accept** and keeps it until it
//!   closes: at most [`ConnectionLimits::open`] per server. Of those, at
//!   most [`ConnectionLimits::pre_handshake`] have not completed their
//!   handshake: TLS, whose end the server marks when it reads the
//!   connection's connect info (tonic does once the handshake completed,
//!   `MakeSvc::call`); for the MCP server's plain HTTP, its first request
//!   that passed the bearer check. A deadline closes a silent one
//!   ([`TLS_HANDSHAKE_TIMEOUT`] for the helper; the core's RPC server and
//!   the MCP server keep their own).
//! - **Places kept for a known peer.** [`ConnectionLimits::reserved`] of
//!   each bound are kept for a peer the server can name at the accept, so
//!   that an account that opens a new connection as soon as one of its own
//!   closes cannot keep every other one out. The helper's is the installed
//!   application (`helper_peer_rule::known_application_peers`); the core
//!   RPC server's a process of root (SYSTEM) or of the core's own account
//!   (`core_caller_check_guard`). Once the other places are full, a new
//!   connection waits for a check of the waiting ones ([`Admission`]): a
//!   check reads a batch on the blocking pool (one socket table read for
//!   the batch) and names each known connection as soon as it knows it, a
//!   verdict it kept from an earlier check first, so a known peer is
//!   admitted before the batch's slower measures end. At most
//!   [`KNOWN_PEER_CHECKS_MAX`] checks run at once, each of at most
//!   [`KNOWN_PEER_WAITING_MAX`] connections, and as many again wait; past
//!   that a uniform sample of the arrivals since the last check started is
//!   kept. A connection a check has not named when it ends, or at its
//!   deadline, is closed. The checks are short: the socket table is read
//!   once per batch and a verdict kept from an earlier check costs no
//!   measure.
//! - **A client tries again** a connection the server closed before its
//!   handshake ([`connect_retrying`]: the helper's client, the core's RPC
//!   client), a moment apart and a bounded number of times: each try is
//!   another draw of the sample.
//! - Beyond the places a connection is closed at its accept and counted. A
//!   period of closing is logged when it starts, once a minute while it
//!   lasts (with the count), and when it ends: at the first place taken
//!   after [`CLOSING_QUIET`] without a close, or at the next close after
//!   such a gap when no place was taken ([`ClosingLog`]).
//!
//! The servers: the helper (`helper_peer_rule::filtered_incoming`), the
//! core's RPC server (`core_caller_check_guard::guarded_incoming`) and the
//! core's MCP server (`mcp::listener`; no reserved places: an MCP client
//! cannot be told from another process of its account at the accept). What
//! a server's connections hold is its places and its waiting connections.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tracing::warn;

/// The most connections held between their accept and the end of their
/// handshake, per server. A local client completes its handshake within
/// milliseconds; the application's core keeps one channel, and two users'
/// applications two.
pub const PRE_HANDSHAKE_MAX: usize = 64;

/// The most connections a server holds open at once, the pre-handshake ones
/// included. The servers' clients are few (the application's core, the
/// operator's command line, the paired agents). With the soft open-files
/// limit of 1024 (`open_files_limit`), the posture daemon's two servers
/// hold at most 352 of it: the MCP server's 128, the RPC server's 128 and
/// the 96 connections it may hold for its checks
/// ([`KNOWN_PEER_CONNECTIONS_MAX`]).
pub const OPEN_CONNECTIONS_MAX: usize = 128;

/// Of [`PRE_HANDSHAKE_MAX`] and of [`OPEN_CONNECTIONS_MAX`], the places
/// only a known peer may take.
pub const RESERVED_PLACES: usize = 8;

/// At most this many connections wait for a known-peer check, per server
/// (each holds its descriptor while it waits), and at most this many are
/// read by each running check.
pub const KNOWN_PEER_WAITING_MAX: usize = 32;

/// At most this many known-peer checks run at once, per server, those past
/// their deadline included: a check that hangs keeps the reservation
/// working on the others until it returns, and the blocking threads a
/// server's checks hold stay bounded.
pub const KNOWN_PEER_CHECKS_MAX: usize = 2;

/// The most connections a server holds for its known-peer checks: those
/// waiting and those the running checks read (a check past its deadline
/// holds none).
pub const KNOWN_PEER_CONNECTIONS_MAX: usize = KNOWN_PEER_WAITING_MAX * (1 + KNOWN_PEER_CHECKS_MAX);

/// A known-peer check that has not ended this long after it started names
/// no one more: the connections it has not named are closed, and its job
/// holds its place among [`KNOWN_PEER_CHECKS_MAX`] until it returns.
pub const KNOWN_PEER_CHECK_DEADLINE: Duration = Duration::from_secs(2);

/// A period of closing at accept ends at the first place taken this long
/// after the last connection closed.
pub const CLOSING_QUIET: Duration = Duration::from_secs(10);

/// While a period of closing lasts, its count is logged at most this often.
pub const CLOSING_SUMMARY_EVERY: Duration = Duration::from_secs(60);

/// How long the helper lets an accepted connection take to complete its TLS
/// handshake (`ServerTlsConfig::timeout`; none by default in tonic 0.14).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The bounds of one server's places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Connections open at once.
    pub open: usize,
    /// Of those, connections that have not completed their handshake.
    pub pre_handshake: usize,
    /// Of each, the places kept for a known peer.
    pub reserved: usize,
}

impl ConnectionLimits {
    /// The bounds of a local server.
    pub const LOCAL_SERVER: Self = Self {
        open: OPEN_CONNECTIONS_MAX,
        pre_handshake: PRE_HANDSHAKE_MAX,
        reserved: RESERVED_PLACES,
    };
}

/// Which of the connections accepted on (`server_local`, `peer`) come from
/// a peer the server keeps places for: the check calls `named` with the
/// index of each one as soon as it knows it (a kept verdict before a
/// measure), and names no other. Blocking (it may read socket tables and
/// processes): run on the blocking pool, once per batch.
pub type KnownPeers = Arc<dyn Fn(&[(SocketAddr, SocketAddr)], &dyn Fn(usize)) + Send + Sync>;

/// The places of one server (cheap to clone: one count).
#[derive(Clone)]
pub struct PreHandshakeCount {
    counts: Arc<Counts>,
}

/// One more open connection, and one more before its handshake, in
/// [`Counts::held`].
const OPEN_ONE: u64 = 1 << 32;
const PRE_ONE: u64 = 1;
const PRE_MASK: u64 = 0xffff_ffff;

struct Counts {
    /// The server's name in the log lines.
    server: &'static str,
    limits: ConnectionLimits,
    /// The peers the reserved places are kept for; `None`: none is kept.
    known: Option<KnownPeers>,
    /// The open connections (high 32 bits) and, of those, the ones before
    /// their handshake (low 32 bits): one word, so that a place is taken
    /// against both bounds in one step.
    held: AtomicU64,
    /// Connections closed at accept for want of a place, since the start.
    closed: AtomicU64,
    /// The periods of closing at accept, as they are logged.
    closing: ClosingLog,
    /// Connections given a reserved place, since the start.
    admitted_known: AtomicU64,
}

impl PreHandshakeCount {
    /// The places of the server named `server`: at most `max` before their
    /// handshake, at most [`OPEN_CONNECTIONS_MAX`] (or `max`, if larger)
    /// open, none kept for a known peer.
    pub fn new(server: &'static str, max: usize) -> Self {
        Self::with_limits(
            server,
            ConnectionLimits {
                open: OPEN_CONNECTIONS_MAX,
                pre_handshake: max,
                reserved: 0,
            },
            None,
        )
    }

    /// The places of the server named `server`, within `limits`, the
    /// reserved ones kept for the peers `known` names (none without it).
    pub fn with_limits(
        server: &'static str,
        limits: ConnectionLimits,
        known: Option<KnownPeers>,
    ) -> Self {
        let reserved = if known.is_some() {
            limits.reserved.min(limits.pre_handshake)
        } else {
            0
        };
        Self {
            counts: Arc::new(Counts {
                server,
                limits: ConnectionLimits {
                    open: limits.open.max(limits.pre_handshake),
                    pre_handshake: limits.pre_handshake,
                    reserved,
                },
                known,
                held: AtomicU64::new(0),
                closed: AtomicU64::new(0),
                closing: ClosingLog::default(),
                admitted_known: AtomicU64::new(0),
            }),
        }
    }

    /// A place below both bounds less `kept`, in one step.
    fn try_take(&self, kept: usize) -> Option<PreHandshakePlace> {
        let counts = &self.counts;
        let pre_limit = counts.limits.pre_handshake.saturating_sub(kept) as u64;
        let open_limit = counts.limits.open.saturating_sub(kept) as u64;
        let mut held = counts.held.load(Ordering::Acquire);
        loop {
            if (held & PRE_MASK) >= pre_limit || (held >> 32) >= open_limit {
                return None;
            }
            match counts.held.compare_exchange_weak(
                held,
                held + OPEN_ONE + PRE_ONE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => held = actual,
            }
        }
        if let Some(line) = counts.closing.taken(clock_ms()) {
            self.log_closing(line);
        }
        Some(PreHandshakePlace {
            counts: self.counts.clone(),
            handshake_done: AtomicBool::new(false),
        })
    }

    /// Count a connection closed at accept, and log the period of closing
    /// when it is news ([`ClosingLog`]).
    fn note_closed(&self) {
        let counts = &self.counts;
        counts.closed.fetch_add(1, Ordering::Relaxed);
        if let Some(line) = counts.closing.closed(clock_ms()) {
            self.log_closing(line);
        }
    }

    fn log_closing(&self, line: ClosingLine) {
        let counts = &self.counts;
        match line {
            ClosingLine::Started { previous } => warn!(
                "{}: {} connections open, {} of them before their handshake \
                 (at most {} and {}); new connections are closed at accept \
                 until one ends{}{}",
                counts.server,
                self.open(),
                self.held(),
                counts.limits.open,
                counts.limits.pre_handshake,
                if counts.limits.reserved > 0 {
                    ", but for a known peer"
                } else {
                    ""
                },
                match previous {
                    Some(closed) => format!(
                        " (the previous period, {closed} closed at accept, \
                         ended without a line of its own)"
                    ),
                    None => String::new(),
                }
            ),
            ClosingLine::Continuing { closed } => warn!(
                "{}: still closing new connections at accept: {} more closed, \
                 {} open, {} of them before their handshake",
                counts.server,
                closed,
                self.open(),
                self.held()
            ),
            ClosingLine::Ended { closed } => warn!(
                "{}: connections accepted again ({} closed at accept in the period)",
                counts.server, closed
            ),
        }
    }

    /// Whether a reserved place is free now.
    fn reserved_room(&self) -> bool {
        let limits = &self.counts.limits;
        let held = self.counts.held.load(Ordering::Acquire);
        limits.reserved > 0
            && ((held & PRE_MASK) as usize) < limits.pre_handshake
            && ((held >> 32) as usize) < limits.open
    }

    /// A place for a connection just accepted, from the places every peer
    /// may take; `None` when they are full: the caller closes the
    /// connection (dropping it), and it is counted. The reserved places are
    /// given only through an [`Admission`].
    pub fn take_place(&self) -> Option<PreHandshakePlace> {
        let place = self.try_take(self.counts.limits.reserved);
        if place.is_none() {
            self.note_closed();
        }
        place
    }

    /// The admission of the connections one accept loop takes: places for
    /// all, and the checks for the reserved ones.
    pub fn admission<T: Send + 'static>(&self) -> Admission<T> {
        Admission {
            count: self.clone(),
            waiting: Vec::new(),
            arrivals: 0,
            checks: Vec::new(),
            stale: Vec::new(),
        }
    }

    /// The connections held now before the end of their handshake.
    pub fn held(&self) -> usize {
        (self.counts.held.load(Ordering::Acquire) & PRE_MASK) as usize
    }

    /// The connections held open now.
    pub fn open(&self) -> usize {
        (self.counts.held.load(Ordering::Acquire) >> 32) as usize
    }

    /// The connections closed at accept for want of a place, since the
    /// server started.
    pub fn closed_at_accept(&self) -> u64 {
        self.counts.closed.load(Ordering::Relaxed)
    }

    /// The connections given a reserved place, since the server started.
    pub fn admitted_as_known(&self) -> u64 {
        self.counts.admitted_known.load(Ordering::Relaxed)
    }
}

/// A connection waiting for a known-peer check.
struct Waiting<T> {
    connection: T,
    pair: (SocketAddr, SocketAddr),
}

/// A running check of one batch: its job on the blocking pool, the indices
/// it named, the connections it has not named yet, and its deadline.
struct Check<T> {
    job: tokio::task::JoinHandle<()>,
    named: tokio::sync::mpsc::UnboundedReceiver<usize>,
    connections: Vec<Option<T>>,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

/// The admission of one accept loop's connections: [`offer`](Self::offer)
/// each accepted connection, and await [`checked`](Self::checked) beside the
/// accept for the connections the checks admitted. At most
/// [`KNOWN_PEER_CHECKS_MAX`] check jobs run at once, those past their
/// deadline included.
pub struct Admission<T> {
    count: PreHandshakeCount,
    /// The connections waiting for the next check.
    waiting: Vec<Waiting<T>>,
    /// The connections offered for the next check since the last one
    /// started, kept or not (the sample's denominator).
    arrivals: u64,
    /// The checks before their deadline.
    checks: Vec<Check<T>>,
    /// The jobs of checks past their deadline, still running.
    stale: Vec<tokio::task::JoinHandle<()>>,
}

impl<T: Send + 'static> Admission<T> {
    /// Admit a connection just accepted on `server_local` (`None`: its
    /// address could not be read) from `peer`: its place now when one of
    /// the general places is free; otherwise, when a reserved place is free
    /// and the server names known peers, it waits for a check (its place
    /// comes from [`checked`](Self::checked)); otherwise it is closed
    /// (dropped) and counted.
    pub fn offer(
        &mut self,
        connection: T,
        server_local: Option<SocketAddr>,
        peer: SocketAddr,
    ) -> Option<(T, PreHandshakePlace)> {
        let count = self.count.clone();
        if let Some(place) = count.try_take(count.counts.limits.reserved) {
            return Some((connection, place));
        }
        let server_local = match server_local {
            Some(server_local) if count.counts.known.is_some() && count.reserved_room() => {
                server_local
            }
            _ => {
                count.note_closed();
                return None;
            }
        };
        let waiting = Waiting {
            connection,
            pair: (server_local, peer),
        };
        self.arrivals += 1;
        if self.waiting.len() < KNOWN_PEER_WAITING_MAX {
            self.waiting.push(waiting);
        } else {
            // A uniform sample of the arrivals since the last check
            // started: the new one takes a random member's place with the
            // chance of KNOWN_PEER_WAITING_MAX in the arrivals.
            let pick = rand::random_range(0..self.arrivals) as usize;
            if pick < KNOWN_PEER_WAITING_MAX {
                drop(std::mem::replace(&mut self.waiting[pick], waiting));
            } else {
                drop(waiting);
            }
            count.note_closed();
        }
        self.start_checks();
        None
    }

    /// Start checks of the waiting connections while fewer than
    /// [`KNOWN_PEER_CHECKS_MAX`] jobs run.
    fn start_checks(&mut self) {
        let Some(known) = self.count.counts.known.clone() else {
            return;
        };
        while !self.waiting.is_empty()
            && self.checks.len() + self.stale.len() < KNOWN_PEER_CHECKS_MAX
        {
            let batch = std::mem::take(&mut self.waiting);
            self.arrivals = 0;
            let pairs: Vec<(SocketAddr, SocketAddr)> =
                batch.iter().map(|waiting| waiting.pair).collect();
            let (sender, named) = tokio::sync::mpsc::unbounded_channel();
            let known = known.clone();
            self.checks.push(Check {
                job: tokio::task::spawn_blocking(move || {
                    known(&pairs, &|index: usize| {
                        let _ = sender.send(index);
                    })
                }),
                named,
                connections: batch
                    .into_iter()
                    .map(|waiting| Some(waiting.connection))
                    .collect(),
                deadline: Box::pin(tokio::time::sleep(KNOWN_PEER_CHECK_DEADLINE)),
            });
        }
    }

    /// The connections the checks admitted, with their reserved places:
    /// those a check named since the last call, as soon as it named them,
    /// and an empty batch when a check ended (the connections it had not
    /// named are closed and counted). Pending while nothing changed;
    /// cancel-safe (the checks stay with the admission).
    pub async fn checked(&mut self) -> Vec<(T, PreHandshakePlace)> {
        std::future::poll_fn(|cx| self.poll_checked(cx)).await
    }

    fn poll_checked(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Vec<(T, PreHandshakePlace)>> {
        let count = self.count.clone();
        let mut admitted = Vec::new();
        let mut ended = false;
        loop {
            // A stale job that returned frees its place among the checks
            // (an empty batch tells the caller).
            let stale = self.stale.len();
            self.stale
                .retain_mut(|job| Pin::new(job).poll(cx).is_pending());
            ended |= self.stale.len() < stale;
            self.start_checks();
            let mut removed = false;
            let mut index = 0;
            while index < self.checks.len() {
                let check = &mut self.checks[index];
                // The job first: once it returned, every index it named is
                // in the channel.
                let returned = Pin::new(&mut check.job).poll(cx).is_ready();
                while let Poll::Ready(Some(named)) = check.named.poll_recv(cx) {
                    let Some(connection) = check.connections.get_mut(named).and_then(Option::take)
                    else {
                        continue;
                    };
                    match count.try_take(0) {
                        Some(place) => {
                            count.counts.admitted_known.fetch_add(1, Ordering::Relaxed);
                            admitted.push((connection, place));
                        }
                        None => {
                            drop(connection);
                            count.note_closed();
                        }
                    }
                }
                let expired = !returned && check.deadline.as_mut().poll(cx).is_ready();
                if !returned && !expired {
                    index += 1;
                    continue;
                }
                let check = self.checks.swap_remove(index);
                for connection in check.connections.into_iter().flatten() {
                    drop(connection);
                    count.note_closed();
                }
                if expired {
                    self.stale.push(check.job);
                }
                removed = true;
                ended = true;
            }
            // Every job, channel and deadline is polled once no check ended
            // in this pass (a check started after one ended is polled in
            // the next).
            if !removed {
                break;
            }
        }
        if ended || !admitted.is_empty() {
            Poll::Ready(admitted)
        } else {
            Poll::Pending
        }
    }

    /// The connections waiting for a check, and those the running checks
    /// read and have not named.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
            + self
                .checks
                .iter()
                .map(|check| check.connections.iter().flatten().count())
                .sum::<usize>()
    }

    /// The check jobs running, those past their deadline included.
    pub fn checks_running(&self) -> usize {
        self.checks.len() + self.stale.len()
    }
}

/// One connection's place: its handshake part given back once
/// ([`release`](Self::release)), the whole when it is dropped (the
/// connection closed).
pub struct PreHandshakePlace {
    counts: Arc<Counts>,
    handshake_done: AtomicBool,
}

impl PreHandshakePlace {
    /// The connection completed its handshake: its pre-handshake place is
    /// given back, its open place kept until it closes. Later calls do
    /// nothing.
    pub fn release(&self) {
        if !self.handshake_done.swap(true, Ordering::AcqRel) {
            self.counts.held.fetch_sub(PRE_ONE, Ordering::AcqRel);
        }
    }
}

impl Drop for PreHandshakePlace {
    fn drop(&mut self) {
        self.release();
        self.counts.held.fetch_sub(OPEN_ONE, Ordering::AcqRel);
    }
}

/// Milliseconds on a monotonic clock, for [`ClosingLog`].
fn clock_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// A line of a server's [`ClosingLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosingLine {
    /// A period of closing at accept started. `previous`: the connections
    /// closed in the period before it, when that one's end was not logged.
    Started { previous: Option<u64> },
    /// It lasts: `closed` more connections were closed since the last line.
    Continuing { closed: u64 },
    /// It ended: `closed` connections were closed in it.
    Ended { closed: u64 },
}

/// When a server's periods of closing at accept are logged: when one
/// starts, at most once a [`CLOSING_SUMMARY_EVERY`] while it lasts, and at
/// its end: the first place taken [`CLOSING_QUIET`] after its last close,
/// or, on a server where no place was taken meanwhile, the next close
/// after such a gap, which starts the next period. An account that refills
/// the places closes a connection and takes a place many times a second; a
/// line at each change logged as often.
#[derive(Debug, Default)]
pub struct ClosingLog {
    closing: AtomicBool,
    last_close_ms: AtomicU64,
    last_line_ms: AtomicU64,
    in_period: AtomicU64,
    since_line: AtomicU64,
}

impl ClosingLog {
    /// A connection was closed at accept at `now_ms`: the line to log, if
    /// any.
    pub fn closed(&self, now_ms: u64) -> Option<ClosingLine> {
        let previous_close = self.last_close_ms.swap(now_ms, Ordering::AcqRel);
        let was_closing = self.closing.swap(true, Ordering::AcqRel);
        let quiet_before =
            now_ms.saturating_sub(previous_close) >= CLOSING_QUIET.as_millis() as u64;
        if !was_closing || quiet_before {
            // A new period: the first close, or the first after a quiet gap
            // in which no place was taken (the last period ended unlogged).
            let previous = self.in_period.swap(1, Ordering::AcqRel);
            self.last_line_ms.store(now_ms, Ordering::Release);
            self.since_line.store(0, Ordering::Relaxed);
            return Some(ClosingLine::Started {
                previous: was_closing.then_some(previous),
            });
        }
        self.in_period.fetch_add(1, Ordering::Relaxed);
        self.since_line.fetch_add(1, Ordering::Relaxed);
        let last = self.last_line_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(last) >= CLOSING_SUMMARY_EVERY.as_millis() as u64
            && self
                .last_line_ms
                .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(ClosingLine::Continuing {
                closed: self.since_line.swap(0, Ordering::Relaxed),
            });
        }
        None
    }

    /// A place was taken at `now_ms`: the line to log, if any.
    pub fn taken(&self, now_ms: u64) -> Option<ClosingLine> {
        if !self.closing.load(Ordering::Acquire)
            || now_ms.saturating_sub(self.last_close_ms.load(Ordering::Acquire))
                < CLOSING_QUIET.as_millis() as u64
        {
            return None;
        }
        if !self.closing.swap(false, Ordering::AcqRel) {
            return None;
        }
        Some(ClosingLine::Ended {
            closed: self.in_period.swap(0, Ordering::Relaxed),
        })
    }
}

/// When a listener's failed accepts are logged: a failure whose kind
/// differs from the last one's, then at most once a
/// [`CLOSING_SUMMARY_EVERY`] with the count while they repeat, and the
/// first accept that succeeds after them. A listener out of descriptors
/// fails at every try (the helper retries every 100 ms, the MCP server
/// every second).
#[derive(Debug, Default)]
pub struct AcceptErrorLog {
    /// The kind of the last failure and when it was last logged.
    failing: Option<(std::io::ErrorKind, std::time::Instant)>,
    /// Failures since the last line.
    since_line: u64,
    /// Failures since the last accept that succeeded.
    in_run: u64,
}

impl AcceptErrorLog {
    /// An accept failed with `error` at `now`: the line to log, if any.
    pub fn failed(&mut self, error: &std::io::Error, now: std::time::Instant) -> Option<String> {
        self.in_run += 1;
        self.since_line += 1;
        let line = match self.failing {
            Some((kind, last)) if kind == error.kind() => {
                if now.saturating_duration_since(last) < CLOSING_SUMMARY_EVERY {
                    return None;
                }
                format!(
                    "accepting a connection failed: {} ({} times since the last line)",
                    error, self.since_line
                )
            }
            _ => format!("accepting a connection failed: {}", error),
        };
        self.failing = Some((error.kind(), now));
        self.since_line = 0;
        Some(line)
    }

    /// An accept succeeded: the line to log after failures, if any.
    pub fn accepted(&mut self) -> Option<String> {
        self.failing.take()?;
        self.since_line = 0;
        let failures = std::mem::take(&mut self.in_run);
        Some(format!(
            "accepting connections again after {} failed accepts",
            failures
        ))
    }
}

/// A client's connection that the server closed before its TLS handshake
/// ended is tried again this many times at most.
pub const CLOSED_BEFORE_HANDSHAKE_RETRIES: u32 = 20;

/// The time between two such tries.
pub const CLOSED_BEFORE_HANDSHAKE_RETRY_GAP: Duration = Duration::from_millis(150);

/// No try starts later than this after the first one: a connection held
/// for a check until its deadline costs seconds a try, and a caller waiting
/// for the connection (the helper's availability check) must not wait much
/// longer than it did.
pub const CLOSED_BEFORE_HANDSHAKE_RETRY_WINDOW: Duration = Duration::from_secs(5);

/// Whether a connection failed because the server closed it before its
/// handshake ended: a reset, an abort or an end of stream at any depth of
/// the error's sources (tonic keeps the TLS connector's `io::Error`). A
/// refused connection (no server) is not.
pub fn closed_before_handshake(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
        }
        cause = error.source();
    }
    false
}

/// Run `connect` until it succeeds, fails otherwise than
/// [`closed_before_handshake`], or [`CLOSED_BEFORE_HANDSHAKE_RETRIES`] tries
/// [`CLOSED_BEFORE_HANDSHAKE_RETRY_GAP`] apart within
/// [`CLOSED_BEFORE_HANDSHAKE_RETRY_WINDOW`] were made. A server whose
/// places are full closes a connection it has no place for, and admits a
/// known peer's with a chance per try (the module doc): a few more tries a
/// moment apart shorten that peer's wait from its caller's next attempt to
/// fractions of a second. Each try is one more accept, bounded.
pub async fn connect_retrying<T, E, F, Fut>(mut connect: F) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    E: std::error::Error + 'static,
{
    let started = tokio::time::Instant::now();
    let mut retries = 0;
    loop {
        match connect().await {
            Err(error)
                if retries < CLOSED_BEFORE_HANDSHAKE_RETRIES
                    && started.elapsed() + CLOSED_BEFORE_HANDSHAKE_RETRY_GAP
                        < CLOSED_BEFORE_HANDSHAKE_RETRY_WINDOW
                    && closed_before_handshake(&error) =>
            {
                retries += 1;
                tracing::debug!(
                    "the server closed the connection before its handshake ({}); try {} of {}",
                    error,
                    retries + 1,
                    CLOSED_BEFORE_HANDSHAKE_RETRIES + 1
                );
                tokio::time::sleep(CLOSED_BEFORE_HANDSHAKE_RETRY_GAP).await;
            }
            outcome => return outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// At most `max` places are held before the handshake; a connection
    /// beyond them gets none and is counted; a place's handshake part comes
    /// back once, when released or dropped, its open part when dropped.
    #[test]
    fn places_beyond_the_cap_are_refused_and_counted() {
        let count = PreHandshakeCount::new("test server", 3);
        let places: Vec<PreHandshakePlace> = (0..3).map(|_| count.take_place().unwrap()).collect();
        assert_eq!(count.held(), 3);
        assert!(count.take_place().is_none());
        assert!(count.take_place().is_none());
        assert_eq!(count.closed_at_accept(), 2);
        assert_eq!(count.held(), 3);
        places[0].release();
        places[0].release();
        assert_eq!((count.held(), count.open()), (2, 3));
        let again = count.take_place().unwrap();
        assert_eq!(count.held(), 3);
        drop(places);
        assert_eq!((count.held(), count.open()), (1, 1));
        drop(again);
        assert_eq!((count.held(), count.open()), (0, 0));
        assert_eq!(count.closed_at_accept(), 2);
    }

    /// A connection keeps its open place after its handshake: past the open
    /// bound a new one is closed, whatever the handshakes.
    #[test]
    fn a_connection_holds_its_open_place_until_it_closes() {
        let count = PreHandshakeCount::with_limits(
            "test server",
            ConnectionLimits {
                open: 3,
                pre_handshake: 2,
                reserved: 0,
            },
            None,
        );
        let first = count.take_place().unwrap();
        let second = count.take_place().unwrap();
        assert!(count.take_place().is_none(), "two before their handshake");
        first.release();
        second.release();
        let third = count.take_place().unwrap();
        third.release();
        assert_eq!((count.open(), count.held()), (3, 0));
        assert!(count.take_place().is_none(), "three open");
        drop(first);
        assert!(count.take_place().is_some());
        assert_eq!(count.closed_at_accept(), 2);
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// Peers on port 1 are known; the check counts its calls.
    fn known_on_port_one(calls: Arc<AtomicU64>) -> KnownPeers {
        Arc::new(
            move |pairs: &[(SocketAddr, SocketAddr)], named: &dyn Fn(usize)| {
                calls.fetch_add(1, Ordering::Relaxed);
                for (index, (_, peer)) in pairs.iter().enumerate() {
                    if peer.port() == 1 {
                        named(index);
                    }
                }
            },
        )
    }

    /// Await [`Admission::checked`] until it admits a connection, within
    /// `within`.
    async fn admitted_within<T: Send + 'static>(
        admission: &mut Admission<T>,
        within: Duration,
    ) -> Vec<(T, PreHandshakePlace)> {
        tokio::time::timeout(within, async {
            loop {
                let admitted = admission.checked().await;
                if !admitted.is_empty() {
                    return admitted;
                }
            }
        })
        .await
        .expect("a connection admitted in time")
    }

    /// Await [`Admission::checked`] until no check job runs, gathering what
    /// the checks admitted.
    async fn settled<T: Send + 'static>(
        admission: &mut Admission<T>,
    ) -> Vec<(T, PreHandshakePlace)> {
        let mut admitted = Vec::new();
        while admission.checks_running() > 0 {
            admitted.extend(
                tokio::time::timeout(Duration::from_secs(10), admission.checked())
                    .await
                    .expect("a check ended"),
            );
        }
        admitted
    }

    /// Once the general places are full, a known peer gets a reserved place
    /// after a check and an unknown one is closed; at most
    /// [`KNOWN_PEER_CHECKS_MAX`] checks run, and the next one reads every
    /// connection waiting; without a known peer nothing is kept.
    #[tokio::test]
    async fn the_reserved_places_go_to_a_known_peer() {
        let calls = Arc::new(AtomicU64::new(0));
        let count = PreHandshakeCount::with_limits(
            "test server",
            ConnectionLimits {
                open: 5,
                pre_handshake: 4,
                reserved: 2,
            },
            Some(known_on_port_one(calls.clone())),
        );
        let mut admission = count.admission::<u16>();
        let general: Vec<_> = (0..2)
            .map(|port| admission.offer(port, Some(addr(9)), addr(100 + port)))
            .collect();
        assert!(general.iter().all(Option::is_some));
        for port in [2, 1, 3, 1] {
            assert!(admission.offer(port, Some(addr(9)), addr(port)).is_none());
        }
        // The first two offers started a check each; the next two wait.
        assert_eq!(admission.checks_running(), KNOWN_PEER_CHECKS_MAX);
        assert_eq!(admission.waiting(), 4);
        let admitted = settled(&mut admission).await;
        let ports: Vec<u16> = admitted.iter().map(|(port, _)| *port).collect();
        assert_eq!(ports, vec![1, 1]);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            3,
            "two checks of one, one of two"
        );
        assert_eq!(count.admitted_as_known(), 2);
        assert_eq!(count.closed_at_accept(), 2);
        assert_eq!(count.held(), 4);
        // Every place before the handshake is taken: closed, unchecked.
        assert!(admission.offer(1, Some(addr(9)), addr(1)).is_none());
        assert_eq!(admission.waiting(), 0);
        assert_eq!(count.closed_at_accept(), 3);
        // No address: closed, unchecked.
        drop(admitted);
        assert!(admission.offer(1, None, addr(1)).is_none());
        assert_eq!(count.closed_at_accept(), 4);
        drop(general);
        // No known peer: the bounds are the whole, nothing waits.
        let plain =
            PreHandshakeCount::with_limits("test server", ConnectionLimits::LOCAL_SERVER, None);
        let mut plain_admission = plain.admission::<u16>();
        let all: Vec<_> = (0..PRE_HANDSHAKE_MAX)
            .map(|_| plain_admission.offer(1, Some(addr(9)), addr(1)).unwrap())
            .collect();
        assert!(plain_admission.offer(1, Some(addr(9)), addr(1)).is_none());
        assert_eq!(plain_admission.waiting(), 0);
        drop(all);
    }

    /// Past [`KNOWN_PEER_WAITING_MAX`] the waiting connections are a sample
    /// of the arrivals: a known peer among many unknown ones gets in about
    /// as often as the sample's share, and the connections held for the
    /// checks stay bounded.
    #[tokio::test]
    async fn a_known_peer_keeps_its_share_of_a_flood() {
        let count = PreHandshakeCount::with_limits(
            "test server",
            ConnectionLimits {
                open: 4,
                pre_handshake: 2,
                reserved: 1,
            },
            Some(known_on_port_one(Arc::new(AtomicU64::new(0)))),
        );
        let mut admission = count.admission::<u16>();
        let _general = admission.offer(0, Some(addr(9)), addr(100)).unwrap();
        let mut admitted = 0;
        let arrivals = 4 * KNOWN_PEER_WAITING_MAX;
        for _round in 0..200 {
            // The first two offers start a check each; the rest fill the
            // next batch: four times the waiting bound, one known peer
            // among them.
            let known_at = rand::random_range(0..arrivals);
            for index in 0..arrivals {
                let port = if index == known_at { 1 } else { 2 };
                assert!(admission.offer(port, Some(addr(9)), addr(port)).is_none());
                assert!(admission.waiting() <= KNOWN_PEER_CONNECTIONS_MAX);
            }
            admitted += settled(&mut admission).await.len();
        }
        // About a quarter of the rounds keep the known peer (34 in 128).
        assert!((20..=90).contains(&admitted), "{admitted}");
        assert_eq!(count.held(), 1);
    }

    /// A check admits each connection as soon as it names it; at its
    /// deadline the connections it has not named are closed and its job
    /// keeps its place among the checks until it returns, so one hung check
    /// leaves the reservation to the next.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_admits_what_it_named_and_a_hung_one_runs_beside_the_next() {
        // Port 1 is known at once; a batch with port 5 then hangs past the
        // deadline (a measure that does not return).
        let hang = KNOWN_PEER_CHECK_DEADLINE + Duration::from_millis(800);
        let known: KnownPeers = Arc::new(
            move |pairs: &[(SocketAddr, SocketAddr)], named: &dyn Fn(usize)| {
                for (index, (_, peer)) in pairs.iter().enumerate() {
                    if peer.port() == 1 {
                        named(index);
                    }
                }
                if pairs.iter().any(|(_, peer)| peer.port() == 5) {
                    std::thread::sleep(hang);
                }
            },
        );
        let count = PreHandshakeCount::with_limits(
            "test server",
            ConnectionLimits {
                open: 8,
                pre_handshake: 6,
                reserved: 4,
            },
            Some(known),
        );
        let mut admission = count.admission::<u16>();
        let _general: Vec<_> = (0..2)
            .map(|port| {
                admission
                    .offer(port, Some(addr(9)), addr(100 + port))
                    .unwrap()
            })
            .collect();
        let started = std::time::Instant::now();
        // A hangs; B ends at once; 1 and 5 wait for the next check, C.
        for port in [5, 9, 1, 5] {
            assert!(admission.offer(port, Some(addr(9)), addr(port)).is_none());
        }
        assert_eq!(admission.checks_running(), 2);
        let first = admitted_within(&mut admission, Duration::from_secs(1)).await;
        assert_eq!(
            first.iter().map(|(port, _)| *port).collect::<Vec<_>>(),
            vec![1]
        );
        assert!(
            started.elapsed() < KNOWN_PEER_CHECK_DEADLINE,
            "named before C ended"
        );
        // A and C reach their deadline: their 5s are closed, both jobs run
        // on, and the next connection waits for one of them to return.
        while count.closed_at_accept() < 3 {
            tokio::time::timeout(Duration::from_secs(5), admission.checked())
                .await
                .expect("a check past its deadline");
        }
        assert!(started.elapsed() >= KNOWN_PEER_CHECK_DEADLINE);
        assert_eq!(admission.checks_running(), 2);
        assert!(admission.offer(1, Some(addr(9)), addr(1)).is_none());
        assert_eq!((admission.waiting(), admission.checks_running()), (1, 2));
        let second = admitted_within(&mut admission, Duration::from_secs(5)).await;
        assert_eq!(second.len(), 1);
        assert!(started.elapsed() >= hang, "after A returned");
        assert_eq!(count.closed_at_accept(), 3, "9 and both 5s");
        assert_eq!(count.admitted_as_known(), 2);
    }

    /// A sustained refill (a close and a take, many times a second) logs the
    /// start of its period, then a line a minute; the end is logged at the
    /// first take after the quiet time, and a new period starts again.
    #[test]
    fn a_period_of_closing_is_logged_when_it_is_news() {
        let log = ClosingLog::default();
        let mut lines = Vec::new();
        let ten_minutes = 600_000;
        for now in (0..ten_minutes).step_by(50) {
            lines.extend(log.closed(now));
            lines.extend(log.taken(now + 25));
        }
        assert_eq!(lines[0], ClosingLine::Started { previous: None });
        assert_eq!(lines.len(), 10, "{lines:?}");
        let summed: u64 = lines
            .iter()
            .map(|line| match line {
                ClosingLine::Continuing { closed } => *closed,
                _ => 0,
            })
            .sum();
        // Nine minutes of 1,200 closes each; the last minute's are told at
        // the end.
        assert_eq!(summed, 9 * 1_200);
        let quiet = CLOSING_QUIET.as_millis() as u64;
        let last = ten_minutes - 50;
        assert_eq!(log.taken(last + quiet - 1), None);
        assert_eq!(
            log.taken(last + quiet),
            Some(ClosingLine::Ended { closed: 12_000 })
        );
        assert_eq!(log.taken(last + quiet + 1), None);
        assert_eq!(
            log.closed(last + 2 * quiet),
            Some(ClosingLine::Started { previous: None })
        );
    }

    /// On a server where no place is taken, a close after a quiet gap
    /// starts a new period (with the count of the one that ended unlogged),
    /// not "still closing" of a period that ended long ago; closes within
    /// the gap stay in their period.
    #[test]
    fn a_close_after_a_quiet_gap_starts_a_new_period() {
        let log = ClosingLog::default();
        let quiet = CLOSING_QUIET.as_millis() as u64;
        let summary = CLOSING_SUMMARY_EVERY.as_millis() as u64;
        assert_eq!(log.closed(0), Some(ClosingLine::Started { previous: None }));
        for now in 1..=99 {
            assert_eq!(log.closed(now), None);
        }
        // Hours later, no place taken meanwhile.
        let later = 3 * 3_600_000;
        assert_eq!(
            log.closed(later),
            Some(ClosingLine::Started {
                previous: Some(100)
            })
        );
        // Within the quiet time of each other, closes are one period, told
        // once a minute.
        let mut lines = Vec::new();
        let mut now = later;
        while now < later + summary {
            now += quiet - 1;
            lines.extend(log.closed(now));
        }
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(matches!(lines[0], ClosingLine::Continuing { .. }));
        assert_eq!(
            log.taken(now + quiet),
            Some(ClosingLine::Ended {
                closed: 1 + (summary / (quiet - 1) + 1)
            })
        );
    }

    /// The same, through a server's places and the log itself: thousands of
    /// refills in a second log one line.
    #[test]
    fn a_sustained_refill_logs_a_bounded_number_of_lines() {
        use tracing_subscriber::prelude::*;
        struct CountWarnings(Arc<AtomicU64>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountWarnings {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _context: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() == tracing::Level::WARN
                    && event.metadata().target() == module_path!().trim_end_matches("::tests")
                {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let warnings = Arc::new(AtomicU64::new(0));
        let subscriber = tracing_subscriber::registry().with(CountWarnings(warnings.clone()));
        // A second one alive: tracing then asks each subscriber about a line
        // that another thread reaches first, not that thread alone.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let refills = tracing::subscriber::with_default(subscriber, || {
            let count = PreHandshakeCount::new("test server", 2);
            let mut held: Vec<PreHandshakePlace> =
                (0..2).map(|_| count.take_place().unwrap()).collect();
            let started = std::time::Instant::now();
            let mut refills = 0u64;
            while started.elapsed() < Duration::from_millis(1500) {
                assert!(count.take_place().is_none());
                held.pop();
                held.push(count.take_place().unwrap());
                refills += 1;
            }
            refills
        });
        assert!(refills > 1000, "{refills}");
        assert_eq!(
            warnings.load(Ordering::Relaxed),
            1,
            "the start, nothing more"
        );
    }

    /// A listener that fails at every accept logs the failure, then a line a
    /// minute, and the first accept that succeeds after them.
    #[test]
    fn failed_accepts_are_logged_when_they_are_news() {
        let mut log = AcceptErrorLog::default();
        let start = std::time::Instant::now();
        let exhausted = std::io::Error::from_raw_os_error(libc_emfile());
        let mut lines = Vec::new();
        for tick in 0..6_000u64 {
            lines.extend(log.failed(&exhausted, start + Duration::from_millis(100 * tick)));
        }
        assert_eq!(lines.len(), 10, "{lines:?}");
        assert!(lines[1].contains("600 times"), "{}", lines[1]);
        let other = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "refused");
        let at = start + Duration::from_secs(600);
        assert!(log.failed(&other, at).is_some(), "another kind");
        assert!(log.failed(&other, at).is_none());
        let again = log.accepted().unwrap();
        assert!(again.contains("6002 failed accepts"), "{again}");
        assert_eq!(log.accepted(), None);
    }

    /// `EMFILE`, the error of a process out of descriptors.
    fn libc_emfile() -> i32 {
        if cfg!(windows) {
            // WSAEMFILE
            10024
        } else {
            24
        }
    }

    /// A server that closes connections at their accept: the first
    /// `closing` ones, then it keeps the next and writes to it.
    async fn closing_server(closing: usize) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let mut accepted = 0;
            let mut kept = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted += 1;
                if accepted > closing {
                    use tokio::io::AsyncWriteExt;
                    let _ = stream.write_all(b"ok").await;
                    kept.push(stream);
                }
            }
        });
        addr
    }

    /// A client's try: connect, send a first message (a ClientHello), read
    /// the answer; the server's close reads as an end of stream or a reset.
    async fn try_connect(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        let _ = stream.write_all(b"hello").await;
        let mut answer = [0u8; 2];
        match stream.read(&mut answer).await? {
            0 => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "closed before the handshake",
            )),
            _ => Ok(stream),
        }
    }

    /// A connection the server closed before its handshake is tried again,
    /// a moment apart, until the server keeps one.
    #[tokio::test]
    async fn a_connection_closed_before_its_handshake_is_tried_again() {
        let addr = closing_server(3).await;
        let mut tries = 0;
        let connected = connect_retrying(|| {
            tries += 1;
            try_connect(addr)
        })
        .await;
        assert!(connected.is_ok(), "{connected:?}");
        assert_eq!(tries, 4);
    }

    /// A server that closes every connection is tried a bounded number of
    /// times, within the window.
    #[tokio::test]
    async fn a_server_that_closes_every_connection_is_tried_a_bounded_number_of_times() {
        let addr = closing_server(usize::MAX).await;
        let started = std::time::Instant::now();
        let mut tries = 0;
        let connected = connect_retrying(|| {
            tries += 1;
            try_connect(addr)
        })
        .await;
        let error = connected.expect_err("every connection closed");
        assert!(closed_before_handshake(&error), "{error}");
        assert_eq!(tries, CLOSED_BEFORE_HANDSHAKE_RETRIES + 1);
        assert!(started.elapsed() < CLOSED_BEFORE_HANDSHAKE_RETRY_WINDOW + Duration::from_secs(1));
    }

    /// A refused connection (no server) is not tried again.
    #[tokio::test]
    async fn a_refused_connection_is_not_tried_again() {
        let addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("address")
        };
        let mut tries = 0;
        let connected = connect_retrying(|| {
            tries += 1;
            try_connect(addr)
        })
        .await;
        let error = connected.expect_err("nothing listens");
        assert!(!closed_before_handshake(&error), "{error}");
        assert_eq!(tries, 1);
    }

    /// tonic keeps the TLS connector's error as a source: a TLS connect to
    /// a server that closes at the accept reads as closed before the
    /// handshake (the clients call `connect_retrying` on it).
    #[tokio::test]
    async fn a_tls_connect_closed_at_the_accept_reads_as_closed_before_the_handshake() {
        let addr = closing_server(usize::MAX).await;
        let endpoint = tonic::transport::Endpoint::from_shared(format!("https://{addr}"))
            .expect("endpoint")
            .tls_config(tonic::transport::ClientTlsConfig::new().domain_name("localhost"))
            .expect("TLS configuration");
        let error = endpoint.connect().await.expect_err("closed at the accept");
        assert!(closed_before_handshake(&error), "{error:?}");
    }
}
