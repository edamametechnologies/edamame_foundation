//! What the helper's orders and its async runtime are doing when the helper
//! stops answering.
//!
//! Every order the helper receives runs as a task on its async runtime
//! (`crate::runtime`). An order that does blocking work on an async worker
//! holds that worker for as long as the work takes; when every worker is
//! held the helper answers nothing, while its plain OS threads (packet
//! capture, the sensors) keep running and logging. An order that holds a
//! worker logs nothing until it ends, so two diagnostics cover it:
//!
//! - every order is entered in an in-flight table for as long as it runs
//!   ([`track_order`]); one that ran past its threshold logs one line with
//!   its name and duration when it ends;
//! - a watchdog on its own OS thread, which keeps running while every async
//!   worker is held, reads that table and a heartbeat a tokio task updates
//!   every second, and logs the orders running past their threshold (one
//!   line naming all of them) and a runtime whose heartbeat went stale, each
//!   at most once per report period ([`start`]). A check after a pause of
//!   the watchdog itself (system sleep, a debugger stop) reports nothing.
//!
//! Neither ever logs an order's arguments: they carry paths, pids and the
//! callers' homes. The decision is [`WatchdogMonitor::check`], a function of
//! the time it is given, so it is tested on a fake clock.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use undeadlock::CustomDashMap;

/// A utility order running longer than this is logged: once when it ends,
/// and by the watchdog while it runs. An operational log threshold, not a
/// detection value: the orders the app polls answer in one to two seconds,
/// and the app gives up on its bounded orders after 30 s (scans) and 45 s
/// (agent surface), so a slow order is logged before its caller gives up.
pub const SLOW_UTILITY_ORDER: Duration = Duration::from_secs(10);

/// The heartbeat is stale, and the runtime reported unresponsive, past this:
/// ten missed beats, the same scale as [`SLOW_UTILITY_ORDER`].
pub const RUNTIME_STALL_THRESHOLD: Duration = Duration::from_secs(10);

/// How often the heartbeat task beats.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

/// How often the watchdog thread looks.
pub const WATCHDOG_CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// The slow-orders line, and the stall line, are written at most once per
/// this period: a stall of two minutes writes four or five lines, sixteen
/// minutes of slow orders about thirty.
pub const WATCHDOG_REPORT_PERIOD: Duration = Duration::from_secs(30);

/// The most orders one line names; the others are counted.
const MAX_ORDERS_PER_LINE: usize = 12;

/// An order name is cut to this many characters in the table and the lines.
const MAX_ORDER_NAME_CHARS: usize = 64;

/// An order the table holds while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightOrder {
    /// The order's name ([`sanitize_order_name`]), never its arguments.
    pub name: String,
    pub started: Instant,
    /// Past this the order is slow.
    pub threshold: Duration,
}

/// The orders running now, by an id of their own.
pub struct InFlightOrders {
    orders: CustomDashMap<u64, InFlightOrder>,
    next_id: AtomicU64,
}

impl InFlightOrders {
    pub fn new(name: &str) -> Self {
        Self {
            orders: CustomDashMap::new(name),
            next_id: AtomicU64::new(1),
        }
    }

    /// Enter an order; returns its id.
    pub fn begin(&self, order: InFlightOrder) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.orders.insert(id, order);
        id
    }

    /// Take an order out; returns it when it was in.
    pub fn end(&self, id: u64) -> Option<InFlightOrder> {
        self.orders.remove(&id).map(|(_, order)| order)
    }

    /// A copy of the orders in flight, by id.
    pub fn snapshot(&self) -> Vec<(u64, InFlightOrder)> {
        self.orders
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.orders.len()
    }

    pub fn is_empty(&self) -> bool {
        self.orders.is_empty()
    }
}

static IN_FLIGHT: LazyLock<InFlightOrders> =
    LazyLock::new(|| InFlightOrders::new("helper_in_flight_orders"));

/// The process's in-flight table: the one [`track_order`] fills and the
/// watchdog reads.
pub fn in_flight() -> &'static InFlightOrders {
    &IN_FLIGHT
}

/// An order's name as the table and the lines carry it: at most
/// [`MAX_ORDER_NAME_CHARS`] characters, anything but ASCII letters, digits
/// and `_-/.` replaced with `?`. The name comes from the caller; this keeps
/// a line one line.
pub fn sanitize_order_name(name: &str) -> String {
    name.chars()
        .take(MAX_ORDER_NAME_CHARS)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Enter an order in the process's in-flight table for as long as the
/// returned ticket lives.
pub fn track_order(name: &str, threshold: Duration) -> OrderTicket<'static> {
    OrderTicket::begin(in_flight(), name, threshold, Instant::now())
}

/// An order's place in an in-flight table. Dropping it takes the order out
/// (the order ended, or its future was dropped because its caller went away
/// or it panicked) and logs one line when the order ran past its threshold.
pub struct OrderTicket<'a> {
    table: &'a InFlightOrders,
    id: u64,
    name: String,
    started: Instant,
    threshold: Duration,
    answered: bool,
}

impl<'a> OrderTicket<'a> {
    pub fn begin(
        table: &'a InFlightOrders,
        name: &str,
        threshold: Duration,
        started: Instant,
    ) -> Self {
        let name = sanitize_order_name(name);
        let id = table.begin(InFlightOrder {
            name: name.clone(),
            started,
            threshold,
        });
        Self {
            table,
            id,
            name,
            started,
            threshold,
            answered: false,
        }
    }

    /// The order produced its result (an answer or an error), as opposed to
    /// being dropped before it could.
    pub fn mark_answered(&mut self) {
        self.answered = true;
    }

    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for OrderTicket<'_> {
    fn drop(&mut self) {
        self.table.end(self.id);
        if let Some(line) = slow_order_line(
            &self.name,
            self.started.elapsed(),
            self.threshold,
            self.answered,
        ) {
            warn!("{}", line);
        }
    }
}

/// The line an order that ended after `elapsed` logs, when that is past its
/// `threshold`.
pub fn slow_order_line(
    name: &str,
    elapsed: Duration,
    threshold: Duration,
    answered: bool,
) -> Option<String> {
    if elapsed <= threshold {
        return None;
    }
    Some(if answered {
        format!(
            "Helper order {} took {:.1} s (slow past {} s)",
            name,
            elapsed.as_secs_f64(),
            threshold.as_secs()
        )
    } else {
        format!(
            "Helper order {} ended after {:.1} s without producing a result (its caller went away or it panicked)",
            name,
            elapsed.as_secs_f64()
        )
    })
}

/// What the watchdog logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogReport {
    /// Orders running past their threshold while the runtime answers, with
    /// how long each has run, longest first.
    SlowOrders { orders: Vec<(String, Duration)> },
    /// No async worker ran the heartbeat task for `stale_for`; every order
    /// in flight, longest first.
    RuntimeUnresponsive {
        stale_for: Duration,
        orders: Vec<(String, Duration)>,
    },
    /// The heartbeat beats again after a reported stall; the longest stale
    /// heartbeat the watchdog saw during it.
    RuntimeResponsive { stalled_for: Duration },
}

impl WatchdogReport {
    pub fn line(&self) -> String {
        match self {
            WatchdogReport::SlowOrders { orders } => format!(
                "Helper orders running past their threshold: {}",
                describe_orders(orders)
            ),
            WatchdogReport::RuntimeUnresponsive { stale_for, orders } => format!(
                "Helper async runtime unresponsive for {} s; orders in flight: {}",
                stale_for.as_secs(),
                describe_orders(orders)
            ),
            WatchdogReport::RuntimeResponsive { stalled_for } => format!(
                "Helper async runtime responsive again; its heartbeat was stale for up to {} s",
                stalled_for.as_secs()
            ),
        }
    }
}

fn describe_orders(orders: &[(String, Duration)]) -> String {
    if orders.is_empty() {
        return "none".to_string();
    }
    let mut text = orders
        .iter()
        .take(MAX_ORDERS_PER_LINE)
        .map(|(name, age)| format!("{} {} s", name, age.as_secs()))
        .collect::<Vec<_>>()
        .join(", ");
    if orders.len() > MAX_ORDERS_PER_LINE {
        text.push_str(&format!(" (+{} more)", orders.len() - MAX_ORDERS_PER_LINE));
    }
    text
}

/// The watchdog's thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogConfig {
    pub stall_threshold: Duration,
    pub report_period: Duration,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            stall_threshold: RUNTIME_STALL_THRESHOLD,
            report_period: WATCHDOG_REPORT_PERIOD,
        }
    }
}

/// A stall the watchdog reported and has not seen end.
#[derive(Debug, Clone, Copy)]
struct Stall {
    last_report: Instant,
    longest_stale: Duration,
}

/// The watchdog's decision, from the time it is given: which lines a check
/// writes, with the rate limit.
pub struct WatchdogMonitor {
    config: WatchdogConfig,
    /// When the last line naming slow orders was written (a stall line
    /// names the orders in flight, so it counts).
    last_slow_report: Option<Instant>,
    stall: Option<Stall>,
    /// When the previous check ran.
    previous_check: Option<Instant>,
    /// When the watchdog last resumed after not running: the heartbeat is
    /// judged from there, not from before the pause.
    resumed_at: Option<Instant>,
}

impl WatchdogMonitor {
    pub fn new(config: WatchdogConfig) -> Self {
        Self {
            config,
            last_slow_report: None,
            stall: None,
            previous_check: None,
            resumed_at: None,
        }
    }

    /// One look at `now`, with the heartbeat's last beat and the orders in
    /// flight.
    ///
    /// - A check that comes more than the stall threshold after the previous
    ///   one says nothing: the watchdog itself was not running (system
    ///   sleep, a debugger stop, a paused VM), so neither was the heartbeat
    ///   task, and the runtime gets the threshold from now to beat again.
    /// - A stale heartbeat writes one `RuntimeUnresponsive` naming every
    ///   order in flight, then nothing for a report period; meanwhile no
    ///   `SlowOrders` line (the stall line names the orders).
    /// - The first fresh heartbeat after a reported stall writes one
    ///   `RuntimeResponsive`.
    /// - Otherwise, at most once per report period, one `SlowOrders` line
    ///   names every order past its threshold.
    pub fn check(
        &mut self,
        now: Instant,
        last_beat: Instant,
        in_flight: &[(u64, InFlightOrder)],
    ) -> Vec<WatchdogReport> {
        let period = self.config.report_period;
        if let Some(previous) = self.previous_check.replace(now) {
            if now.saturating_duration_since(previous) > self.config.stall_threshold {
                self.resumed_at = Some(now);
                return Vec::new();
            }
        }
        let last_beat = self
            .resumed_at
            .map_or(last_beat, |resumed| last_beat.max(resumed));
        let age = |order: &InFlightOrder| now.saturating_duration_since(order.started);
        let period_over =
            |at: Option<Instant>| at.is_none_or(|at| now.saturating_duration_since(at) >= period);

        let mut reports = Vec::new();
        let stale_for = now.saturating_duration_since(last_beat);
        if stale_for >= self.config.stall_threshold {
            let report_now = period_over(self.stall.map(|stall| stall.last_report));
            let longest_stale = self
                .stall
                .map_or(stale_for, |stall| stall.longest_stale.max(stale_for));
            if report_now {
                let mut orders: Vec<(String, Duration)> = in_flight
                    .iter()
                    .map(|(_, order)| (order.name.clone(), age(order)))
                    .collect();
                orders.sort_by(|a, b| b.1.cmp(&a.1));
                reports.push(WatchdogReport::RuntimeUnresponsive { stale_for, orders });
                self.last_slow_report = Some(now);
            }
            self.stall = Some(Stall {
                last_report: match (report_now, self.stall) {
                    (false, Some(stall)) => stall.last_report,
                    _ => now,
                },
                longest_stale,
            });
            return reports;
        }

        if let Some(stall) = self.stall.take() {
            reports.push(WatchdogReport::RuntimeResponsive {
                stalled_for: stall.longest_stale,
            });
        }

        if period_over(self.last_slow_report) {
            let mut slow: Vec<(String, Duration)> = in_flight
                .iter()
                .filter(|(_, order)| age(order) > order.threshold)
                .map(|(_, order)| (order.name.clone(), age(order)))
                .collect();
            if !slow.is_empty() {
                slow.sort_by(|a, b| b.1.cmp(&a.1));
                self.last_slow_report = Some(now);
                reports.push(WatchdogReport::SlowOrders { orders: slow });
            }
        }
        reports
    }
}

/// The heartbeat a tokio task updates and the watchdog thread reads: the
/// milliseconds since `base` of the last beat.
struct Heartbeat {
    base: Instant,
    beat_ms: AtomicU64,
    /// The heartbeat task is gone (its runtime shut down): the watchdog
    /// stops instead of reporting a stall forever.
    stopped: AtomicBool,
}

impl Heartbeat {
    fn beat(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.base).as_millis();
        self.beat_ms
            .store(u64::try_from(ms).unwrap_or(u64::MAX), Ordering::Release);
    }

    fn last(&self) -> Instant {
        self.base + Duration::from_millis(self.beat_ms.load(Ordering::Acquire))
    }
}

static HEARTBEAT: LazyLock<Heartbeat> = LazyLock::new(|| Heartbeat {
    base: Instant::now(),
    beat_ms: AtomicU64::new(0),
    stopped: AtomicBool::new(false),
});

static STARTED: AtomicBool = AtomicBool::new(false);

/// Marks the heartbeat stopped when the heartbeat task is dropped.
struct StopOnDrop;

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        HEARTBEAT.stopped.store(true, Ordering::Release);
    }
}

/// Start the heartbeat task on `runtime` and the watchdog thread, once per
/// process; later calls do nothing. Returns whether this call started them.
pub fn start(runtime: &tokio::runtime::Handle) -> bool {
    if STARTED.swap(true, Ordering::AcqRel) {
        return false;
    }
    HEARTBEAT.beat(Instant::now());
    runtime.spawn(async {
        let _stop = StopOnDrop;
        let mut ticker = tokio::time::interval(HEARTBEAT_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            HEARTBEAT.beat(Instant::now());
        }
    });
    match std::thread::Builder::new()
        .name("edamame-helper-watchdog".to_string())
        .spawn(run_watchdog)
    {
        Ok(_) => {
            info!(
                "Helper watchdog started (slow order past {} s, stall past {} s)",
                SLOW_UTILITY_ORDER.as_secs(),
                RUNTIME_STALL_THRESHOLD.as_secs()
            );
            true
        }
        Err(e) => {
            warn!("Helper watchdog thread not started: {}", e);
            false
        }
    }
}

fn run_watchdog() {
    let mut monitor = WatchdogMonitor::new(WatchdogConfig::default());
    loop {
        std::thread::sleep(WATCHDOG_CHECK_INTERVAL);
        if HEARTBEAT.stopped.load(Ordering::Acquire) {
            info!("Helper watchdog stopped: the heartbeat task ended with its runtime");
            return;
        }
        let reports = monitor.check(Instant::now(), HEARTBEAT.last(), &in_flight().snapshot());
        for report in reports {
            match report {
                WatchdogReport::RuntimeResponsive { .. } => info!("{}", report.line()),
                _ => warn!("{}", report.line()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn order(name: &str, started: Instant) -> InFlightOrder {
        InFlightOrder {
            name: name.to_string(),
            started,
            threshold: SLOW_UTILITY_ORDER,
        }
    }

    fn monitor() -> WatchdogMonitor {
        WatchdogMonitor::new(WatchdogConfig::default())
    }

    /// A fresh heartbeat and no slow order: nothing to say, however many
    /// orders run.
    #[test]
    fn a_fresh_heartbeat_with_quick_orders_reports_nothing() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders = vec![
            (1, order("get_file_events", t0 + secs(5))),
            (2, order("get_sessions", t0 + secs(8))),
        ];
        for step in 0..30 {
            let now = t0 + secs(10) + Duration::from_millis(step * 100);
            assert!(monitor.check(now, now - secs(1), &orders).is_empty());
        }
        assert!(monitor.check(t0, t0, &[]).is_empty());
    }

    /// An order past its threshold is reported once per report period, not
    /// at every check.
    #[test]
    fn a_slow_order_is_reported_once_per_period() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders = vec![(7, order("process_events_since", t0))];
        let mut reported_at = Vec::new();
        // A check every 2 s for 100 s, the heartbeat fresh throughout.
        for step in 0..=50u64 {
            let now = t0 + secs(step * 2);
            for report in monitor.check(now, now, &orders) {
                match report {
                    WatchdogReport::SlowOrders { orders } => {
                        assert_eq!(orders.len(), 1);
                        assert_eq!(orders[0].0, "process_events_since");
                        reported_at.push(step * 2);
                    }
                    other => panic!("unexpected {:?}", other),
                }
            }
        }
        // First past 10 s at 12 s, then every 30 s.
        assert_eq!(reported_at, vec![12, 42, 72]);
    }

    /// Orders that cross their threshold at the same check share one line,
    /// longest first; an order under its threshold is not in it.
    #[test]
    fn slow_orders_of_one_check_share_a_line() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders = vec![
            (1, order("get_file_events", t0 + secs(3))),
            (2, order("get_sessions", t0)),
            (3, order("is_capturing", t0 + secs(14))),
        ];
        let now = t0 + secs(15);
        let reports = monitor.check(now, now, &orders);
        assert_eq!(
            reports,
            vec![WatchdogReport::SlowOrders {
                orders: vec![
                    ("get_sessions".to_string(), secs(15)),
                    ("get_file_events".to_string(), secs(12)),
                ],
            }]
        );
        assert_eq!(
            reports[0].line(),
            "Helper orders running past their threshold: get_sessions 15 s, get_file_events 12 s"
        );
    }

    /// An order's own threshold decides: a metric order with a longer one is
    /// not slow at the utility threshold.
    #[test]
    fn each_order_is_judged_by_its_own_threshold() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let mut metric = order("metricorder/capture", t0);
        metric.threshold = secs(60);
        let orders = vec![(1, metric)];
        let mut reported_at = Vec::new();
        for step in 1..=31u64 {
            let now = t0 + secs(step * 2);
            if !monitor.check(now, now, &orders).is_empty() {
                reported_at.push(step * 2);
            }
        }
        assert_eq!(reported_at, vec![62]);
    }

    /// A stale heartbeat: one stall line naming every order in flight, then
    /// none for a period, no separate slow-order line meanwhile, and one
    /// line when the heartbeat beats again. A two-minute stall with twenty
    /// orders in flight writes a handful of lines.
    #[test]
    fn a_long_stall_writes_a_handful_of_lines() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders: Vec<(u64, InFlightOrder)> = (0..20)
            .map(|i| (i, order(&format!("order_{}", i), t0 + secs(i))))
            .collect();
        let last_beat = t0 + secs(1);
        let mut lines = Vec::new();
        // Checks every 2 s; the heartbeat stops at 1 s and beats again at 121 s.
        for step in 1..=70u64 {
            let now = t0 + secs(step * 2);
            let beat = if now >= t0 + secs(121) {
                now
            } else {
                last_beat
            };
            for report in monitor.check(now, beat, &orders) {
                lines.push((step * 2, report));
            }
        }
        let stall_lines: Vec<u64> = lines
            .iter()
            .filter(|(_, r)| matches!(r, WatchdogReport::RuntimeUnresponsive { .. }))
            .map(|(at, _)| *at)
            .collect();
        // Stale from 11 s: lines at 12, 42, 72 and 102 s.
        assert_eq!(stall_lines, vec![12, 42, 72, 102]);
        let recovered: Vec<&WatchdogReport> = lines
            .iter()
            .filter(|(_, r)| matches!(r, WatchdogReport::RuntimeResponsive { .. }))
            .map(|(_, r)| r)
            .collect();
        assert_eq!(
            recovered,
            vec![&WatchdogReport::RuntimeResponsive {
                stalled_for: secs(119)
            }]
        );
        // No slow-order line during the stall.
        assert!(lines
            .iter()
            .filter(|(at, _)| *at < 122)
            .all(|(_, r)| !matches!(r, WatchdogReport::SlowOrders { .. })));
        assert!(lines.len() <= 8, "{} lines: {:?}", lines.len(), lines);

        let first = &lines[0].1;
        let WatchdogReport::RuntimeUnresponsive { stale_for, orders } = first else {
            panic!("{:?}", first)
        };
        assert_eq!(*stale_for, secs(11));
        assert_eq!(orders.len(), 20);
        assert_eq!(orders[0], ("order_0".to_string(), secs(12)));
        let line = first.line();
        assert!(
            line.starts_with("Helper async runtime unresponsive for 11 s; orders in flight: order_0 12 s, order_1 11 s"),
            "{}",
            line
        );
        assert!(line.ends_with("(+8 more)"), "{}", line);
    }

    /// The orders the stall line named are not named again as soon as the
    /// runtime answers: their next line waits for the period.
    #[test]
    fn orders_named_by_the_stall_line_wait_for_the_period() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders = vec![(1, order("get_file_events", t0))];
        let beat = t0;
        let reports = monitor.check(t0 + secs(12), beat, &orders);
        assert!(matches!(
            reports[..],
            [WatchdogReport::RuntimeUnresponsive { .. }]
        ));
        // Fresh again at 14 s: the recovery line only.
        let now = t0 + secs(14);
        assert_eq!(
            monitor.check(now, now, &orders),
            vec![WatchdogReport::RuntimeResponsive {
                stalled_for: secs(12)
            }]
        );
        let now = t0 + secs(40);
        assert!(monitor.check(now, now, &orders).is_empty());
        let now = t0 + secs(42);
        assert!(matches!(
            monitor.check(now, now, &orders)[..],
            [WatchdogReport::SlowOrders { .. }]
        ));
    }

    /// A stall with nothing in flight says so.
    #[test]
    fn a_stall_without_orders_names_none() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let reports = monitor.check(t0 + secs(20), t0, &[]);
        assert_eq!(
            reports[0].line(),
            "Helper async runtime unresponsive for 20 s; orders in flight: none"
        );
    }

    /// One slow-orders line per report period, naming every order past its
    /// threshold then: an order that becomes slow after a line waits for the
    /// next one, and an order that ended is no longer named.
    #[test]
    fn one_slow_line_per_period_names_every_slow_order() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let both = vec![
            (1, order("get_sessions", t0)),
            (2, order("get_file_events", t0 + secs(4))),
        ];
        let mut lines = Vec::new();
        for step in 1..=50u64 {
            let now = t0 + secs(step * 2);
            // The second order ends at 60 s.
            let live: Vec<(u64, InFlightOrder)> = both
                .iter()
                .filter(|(id, _)| *id == 1 || now < t0 + secs(60))
                .cloned()
                .collect();
            for report in monitor.check(now, now, &live) {
                lines.push((step * 2, report.line()));
            }
        }
        assert_eq!(
            lines,
            vec![
                (
                    12,
                    "Helper orders running past their threshold: get_sessions 12 s".to_string()
                ),
                (
                    42,
                    "Helper orders running past their threshold: get_sessions 42 s, get_file_events 38 s"
                        .to_string()
                ),
                (
                    72,
                    "Helper orders running past their threshold: get_sessions 72 s".to_string()
                ),
            ]
        );
    }

    /// Twelve orders crossing their threshold at different checks while the
    /// runtime answers (orders queued behind one that holds a lock): one line
    /// per report period, not one per order.
    #[test]
    fn staggered_slow_orders_write_one_line_per_period() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders: Vec<(u64, InFlightOrder)> = (0..12u64)
            .map(|i| {
                (
                    i,
                    order(
                        &format!("order_{}", i),
                        t0 + Duration::from_millis(2_500 * i),
                    ),
                )
            })
            .collect();
        let mut lines = 0;
        for step in 0..=150u64 {
            let now = t0 + secs(step * 2);
            let live: Vec<(u64, InFlightOrder)> = orders
                .iter()
                .filter(|(_, o)| o.started <= now)
                .cloned()
                .collect();
            lines += monitor.check(now, now, &live).len();
        }
        assert!(lines <= 11, "{} slow-order lines in 300 s", lines);
    }

    /// A check long after the previous one means the watchdog itself did not
    /// run (system sleep, a debugger stop): no stall is reported for the
    /// pause, and the runtime gets the stall threshold from the resume to
    /// beat again.
    #[test]
    fn a_watchdog_that_did_not_run_does_not_report_a_stall() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        assert!(monitor.check(t0 + secs(2), t0 + secs(2), &[]).is_empty());
        // The host slept 8 h; the watchdog wakes before the heartbeat beats.
        let resumed = t0 + secs(8 * 3600);
        assert!(monitor.check(resumed, t0 + secs(2), &[]).is_empty());
        assert!(monitor
            .check(resumed + secs(2), t0 + secs(2), &[])
            .is_empty());
        // A heartbeat that still does not beat after the resume is a stall,
        // measured from the resume.
        let mut stall = Vec::new();
        for step in 2..=6u64 {
            stall.extend(monitor.check(resumed + secs(step * 2), t0 + secs(2), &[]));
        }
        assert_eq!(
            stall,
            vec![WatchdogReport::RuntimeUnresponsive {
                stale_for: secs(10),
                orders: vec![],
            }]
        );
    }

    #[test]
    fn a_ticket_enters_and_leaves_the_table() {
        let table = InFlightOrders::new("test_in_flight_orders");
        {
            let mut ticket = OrderTicket::begin(
                &table,
                "get_file_events",
                SLOW_UTILITY_ORDER,
                Instant::now(),
            );
            let snapshot = table.snapshot();
            assert_eq!(snapshot.len(), 1);
            assert_eq!(snapshot[0].0, ticket.id());
            assert_eq!(snapshot[0].1.name, "get_file_events");
            ticket.mark_answered();
        }
        assert!(table.is_empty());
        // A ticket dropped without an answer leaves the table too.
        drop(OrderTicket::begin(
            &table,
            "process_events_since",
            SLOW_UTILITY_ORDER,
            Instant::now(),
        ));
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn the_slow_line_names_the_order_and_its_duration_only() {
        assert_eq!(
            slow_order_line("get_file_events", secs(9), SLOW_UTILITY_ORDER, true),
            None
        );
        assert_eq!(
            slow_order_line(
                "get_file_events",
                Duration::from_millis(12_340),
                SLOW_UTILITY_ORDER,
                true
            )
            .as_deref(),
            Some("Helper order get_file_events took 12.3 s (slow past 10 s)")
        );
        assert_eq!(
            slow_order_line("process_events_since", secs(46), SLOW_UTILITY_ORDER, false).as_deref(),
            Some(
                "Helper order process_events_since ended after 46.0 s without producing a result (its caller went away or it panicked)"
            )
        );
    }

    #[test]
    fn an_order_name_stays_one_short_line() {
        assert_eq!(sanitize_order_name("get_file_events"), "get_file_events");
        assert_eq!(
            sanitize_order_name("metricorder/capture"),
            "metricorder/capture"
        );
        assert_eq!(sanitize_order_name("a b\nc\"d"), "a?b?c?d");
        assert_eq!(sanitize_order_name(&"x".repeat(200)).len(), 64);
    }

    #[test]
    fn the_heartbeat_reads_back_its_last_beat() {
        let heartbeat = Heartbeat {
            base: Instant::now(),
            beat_ms: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
        };
        assert_eq!(heartbeat.last(), heartbeat.base);
        let later = heartbeat.base + Duration::from_millis(2_500);
        heartbeat.beat(later);
        assert_eq!(heartbeat.last(), later);
    }
}
