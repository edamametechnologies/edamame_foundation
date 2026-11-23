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
//!   at most once per report period ([`start`]). The first check after a
//!   pause of the watchdog itself (system sleep, a debugger stop) reports
//!   nothing, a pause never ends a reported stall, and an age or stale time
//!   that includes a pause says so.
//!
//! Neither ever logs an order's arguments: they carry paths, pids and the
//! callers' homes. The decision is [`WatchdogMonitor::check`], a function of
//! the time it is given, so it is tested on a fake clock.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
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
/// [`MAX_ORDER_NAME_CHARS`] characters, anything but ASCII letters, digits,
/// spaces and `_-/.()` replaced with `?`. The name comes from the caller;
/// this keeps a line one line.
pub fn sanitize_order_name(name: &str) -> String {
    name.chars()
        .take(MAX_ORDER_NAME_CHARS)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.' | ' ' | '(' | ')') {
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
            published_pause_since(self.started),
        ) {
            warn!("{}", line);
        }
    }
}

/// The line an order that ended after `elapsed` logs, when that is past its
/// `threshold`. `pause`: the watchdog saw a pause of this length while the
/// order ran (its elapsed time includes it; see [`Pause`]).
pub fn slow_order_line(
    name: &str,
    elapsed: Duration,
    threshold: Duration,
    answered: bool,
    pause: Option<Duration>,
) -> Option<String> {
    if elapsed <= threshold {
        return None;
    }
    let pause = pause
        .map(|pause| format!("; including a {} s pause of the watchdog", pause.as_secs()))
        .unwrap_or_default();
    Some(if answered {
        format!(
            "Helper order {} took {:.1} s (slow past {} s{})",
            name,
            elapsed.as_secs_f64(),
            threshold.as_secs(),
            pause
        )
    } else {
        format!(
            "Helper order {} ended after {:.1} s without producing a result (its caller went away or it panicked{})",
            name,
            elapsed.as_secs_f64(),
            pause
        )
    })
}

/// An order a watchdog line names: its name, how long it has run, and the
/// pause of the watchdog its age includes, if any (see [`Pause`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedOrder {
    pub name: String,
    pub age: Duration,
    pub across_pause: Option<Duration>,
}

/// What the watchdog logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogReport {
    /// Orders running past their threshold while the runtime answers,
    /// longest first.
    SlowOrders { orders: Vec<ReportedOrder> },
    /// No async worker ran the heartbeat task for `stale_for` (by the clock,
    /// so including `across_pause`, a pause of the watchdog in that time);
    /// every order in flight, longest first.
    RuntimeUnresponsive {
        stale_for: Duration,
        across_pause: Option<Duration>,
        orders: Vec<ReportedOrder>,
    },
    /// The heartbeat beat again after a reported stall; the longest stale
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
            WatchdogReport::RuntimeUnresponsive {
                stale_for,
                across_pause,
                orders,
            } => format!(
                "Helper async runtime unresponsive for {} s{}; orders in flight: {}",
                stale_for.as_secs(),
                describe_pause(*across_pause),
                describe_orders(orders)
            ),
            WatchdogReport::RuntimeResponsive { stalled_for } => format!(
                "Helper async runtime responsive again; its heartbeat was stale for up to {} s",
                stalled_for.as_secs()
            ),
        }
    }
}

fn describe_pause(pause: Option<Duration>) -> String {
    pause
        .map(|pause| format!(" (including a {} s pause of the watchdog)", pause.as_secs()))
        .unwrap_or_default()
}

fn describe_orders(orders: &[ReportedOrder]) -> String {
    if orders.is_empty() {
        return "none".to_string();
    }
    let mut text = orders
        .iter()
        .take(MAX_ORDERS_PER_LINE)
        .map(|order| {
            format!(
                "{} {} s{}",
                order.name,
                order.age.as_secs(),
                describe_pause(order.across_pause)
            )
        })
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

/// A time the watchdog itself did not run: a check that came more than the
/// stall threshold after the previous one (system sleep, a debugger stop, a
/// paused VM, a starved thread). `length` is the gap between the two checks
/// on the monotonic clock; a clock that does not count a system sleep shows
/// none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pause {
    pub resumed_at: Instant,
    pub length: Duration,
}

/// A stall the watchdog reported and has not seen end.
#[derive(Debug, Clone, Copy)]
struct Stall {
    last_report: Instant,
    longest_stale: Duration,
    /// The heartbeat's last beat when the stall was reported: the stall ends
    /// only when the heartbeat beats after it.
    beat_at_report: Instant,
}

/// The watchdog's decision, from the time it is given: which lines a check
/// writes, with the rate limit.
pub struct WatchdogMonitor {
    config: WatchdogConfig,
    /// When the last line naming slow orders was written (a stall line
    /// names the orders in flight, so it counts).
    last_slow_report: Option<Instant>,
    stall: Option<Stall>,
    /// When the previous check ran, and whether it came late.
    previous_check: Option<Instant>,
    previous_was_late: bool,
    /// The last pause of the watchdog: the heartbeat is judged from its end,
    /// and the ages and stale times that include it say so.
    last_pause: Option<Pause>,
}

impl WatchdogMonitor {
    pub fn new(config: WatchdogConfig) -> Self {
        Self {
            config,
            last_slow_report: None,
            stall: None,
            previous_check: None,
            previous_was_late: false,
            last_pause: None,
        }
    }

    /// The last pause of the watchdog this monitor saw.
    pub fn last_pause(&self) -> Option<Pause> {
        self.last_pause
    }

    /// One look at `now`, with the heartbeat's last beat and the orders in
    /// flight.
    ///
    /// - The first check of a run of late ones (more than the stall
    ///   threshold after the previous check) says nothing: the watchdog
    ///   itself did not run, so neither did the heartbeat task, and the
    ///   runtime gets the threshold from now to beat again. A late check
    ///   after that one judges normally, from that resume: a thread late at
    ///   every check still reports a stall.
    /// - A heartbeat stale for the threshold (judged from the last resume at
    ///   the earliest) writes one `RuntimeUnresponsive` naming every order in
    ///   flight, then nothing for a report period; meanwhile no `SlowOrders`
    ///   line (the stall line names the orders).
    /// - A reported stall ends only when the heartbeat beats after it: a
    ///   pause does not end it. Its end writes one `RuntimeResponsive`.
    /// - Otherwise, at most once per report period, one `SlowOrders` line
    ///   names every order past its threshold.
    ///
    /// Stale times and ages are by the clock; one that includes the last
    /// pause says how long that pause was.
    pub fn check(
        &mut self,
        now: Instant,
        last_beat: Instant,
        in_flight: &[(u64, InFlightOrder)],
    ) -> Vec<WatchdogReport> {
        let period = self.config.report_period;
        let gap = self
            .previous_check
            .map(|previous| now.saturating_duration_since(previous));
        let late = gap.is_some_and(|gap| gap > self.config.stall_threshold);
        let resume = late && !self.previous_was_late;
        self.previous_check = Some(now);
        self.previous_was_late = late;
        if resume {
            self.last_pause = Some(Pause {
                resumed_at: now,
                length: gap.unwrap_or_default(),
            });
            return Vec::new();
        }

        let pause = self.last_pause;
        let pause_since = |since: Instant| {
            pause
                .filter(|pause| since < pause.resumed_at)
                .map(|pause| pause.length)
        };
        let judged_beat = pause.map_or(last_beat, |pause| last_beat.max(pause.resumed_at));
        let age = |order: &InFlightOrder| now.saturating_duration_since(order.started);
        let reported = |order: &InFlightOrder| ReportedOrder {
            name: order.name.clone(),
            age: age(order),
            across_pause: pause_since(order.started),
        };
        let period_over =
            |at: Option<Instant>| at.is_none_or(|at| now.saturating_duration_since(at) >= period);

        let mut reports = Vec::new();
        let stale_for = now.saturating_duration_since(last_beat);
        let stalled = now.saturating_duration_since(judged_beat) >= self.config.stall_threshold;
        let stall_goes_on = self
            .stall
            .is_some_and(|stall| last_beat <= stall.beat_at_report);
        if stalled || stall_goes_on {
            let report_now = period_over(self.stall.map(|stall| stall.last_report));
            let longest_stale = self
                .stall
                .map_or(stale_for, |stall| stall.longest_stale.max(stale_for));
            if report_now {
                let mut orders: Vec<ReportedOrder> =
                    in_flight.iter().map(|(_, order)| reported(order)).collect();
                orders.sort_by(|a, b| b.age.cmp(&a.age));
                reports.push(WatchdogReport::RuntimeUnresponsive {
                    stale_for,
                    across_pause: pause_since(last_beat),
                    orders,
                });
                self.last_slow_report = Some(now);
            }
            self.stall = Some(Stall {
                last_report: match (report_now, self.stall) {
                    (false, Some(stall)) => stall.last_report,
                    _ => now,
                },
                longest_stale,
                beat_at_report: self.stall.map_or(last_beat, |stall| stall.beat_at_report),
            });
            return reports;
        }

        if let Some(stall) = self.stall.take() {
            reports.push(WatchdogReport::RuntimeResponsive {
                stalled_for: stall.longest_stale,
            });
        }

        if period_over(self.last_slow_report) {
            let mut slow: Vec<ReportedOrder> = in_flight
                .iter()
                .filter(|(_, order)| age(order) > order.threshold)
                .map(|(_, order)| reported(order))
                .collect();
            if !slow.is_empty() {
                slow.sort_by(|a, b| b.age.cmp(&a.age));
                self.last_slow_report = Some(now);
                reports.push(WatchdogReport::SlowOrders { orders: slow });
            }
        }
        reports
    }
}

/// The last pause the process's watchdog saw, for the tickets' own lines:
/// milliseconds since `base` of its end (0 for none) and its length.
struct PublishedPause {
    base: Instant,
    resumed_ms: AtomicU64,
    length_ms: AtomicU64,
}

static PUBLISHED_PAUSE: LazyLock<PublishedPause> = LazyLock::new(|| PublishedPause {
    base: Instant::now(),
    resumed_ms: AtomicU64::new(0),
    length_ms: AtomicU64::new(0),
});

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn publish_pause(pause: Pause) {
    let published = &*PUBLISHED_PAUSE;
    let resumed = millis(pause.resumed_at.saturating_duration_since(published.base));
    published
        .length_ms
        .store(millis(pause.length), Ordering::Release);
    published
        .resumed_ms
        .store(resumed.saturating_add(1), Ordering::Release);
}

/// The length of the last published pause when it ended after `since`.
fn published_pause_since(since: Instant) -> Option<Duration> {
    let published = &*PUBLISHED_PAUSE;
    let resumed = published.resumed_ms.load(Ordering::Acquire);
    if resumed == 0 {
        return None;
    }
    let resumed_at = published.base + Duration::from_millis(resumed - 1);
    (since < resumed_at).then(|| Duration::from_millis(published.length_ms.load(Ordering::Acquire)))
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
    fn new() -> Self {
        Self {
            base: Instant::now(),
            beat_ms: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
        }
    }

    fn beat(&self, now: Instant) {
        self.beat_ms.store(
            millis(now.saturating_duration_since(self.base)),
            Ordering::Release,
        );
    }

    fn last(&self) -> Instant {
        self.base + Duration::from_millis(self.beat_ms.load(Ordering::Acquire))
    }
}

/// Marks its heartbeat stopped when the heartbeat task is dropped.
struct StopOnDrop(Arc<Heartbeat>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stopped.store(true, Ordering::Release);
    }
}

/// The intervals of a watchdog; the shipped ones are the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WatchdogTiming {
    pub(crate) heartbeat_interval: Duration,
    pub(crate) check_interval: Duration,
    pub(crate) config: WatchdogConfig,
}

impl Default for WatchdogTiming {
    fn default() -> Self {
        Self {
            heartbeat_interval: HEARTBEAT_INTERVAL,
            check_interval: WATCHDOG_CHECK_INTERVAL,
            config: WatchdogConfig::default(),
        }
    }
}

/// Where a watchdog writes its lines: the level and the line.
pub(crate) type WatchdogSink = Box<dyn Fn(tracing::Level, &str) + Send + 'static>;

fn log_line(level: tracing::Level, line: &str) {
    if level == tracing::Level::WARN {
        warn!("{}", line);
    } else {
        info!("{}", line);
    }
}

static STARTED: AtomicBool = AtomicBool::new(false);

/// Start the heartbeat task on `runtime` and the watchdog thread, once per
/// process; later calls do nothing. Returns whether this call started them.
/// The watchdog reads the process's in-flight table and writes through
/// `tracing`, with the shipped intervals.
pub fn start(runtime: &tokio::runtime::Handle) -> bool {
    if STARTED.swap(true, Ordering::AcqRel) {
        return false;
    }
    start_with(
        runtime,
        WatchdogTiming::default(),
        in_flight(),
        Box::new(log_line),
    )
}

/// A watchdog with the given intervals, reading `table` and writing to
/// `sink`: [`start`] with what a test chooses. Returns whether the thread
/// started.
pub(crate) fn start_with(
    runtime: &tokio::runtime::Handle,
    timing: WatchdogTiming,
    table: &'static InFlightOrders,
    sink: WatchdogSink,
) -> bool {
    let heartbeat = Arc::new(Heartbeat::new());
    heartbeat.beat(Instant::now());
    {
        let heartbeat = heartbeat.clone();
        runtime.spawn(async move {
            let _stop = StopOnDrop(heartbeat.clone());
            let mut ticker = tokio::time::interval(timing.heartbeat_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                heartbeat.beat(Instant::now());
            }
        });
    }
    sink(
        tracing::Level::INFO,
        &format!(
            "Helper watchdog started (slow order past {} s, stall past {} s)",
            SLOW_UTILITY_ORDER.as_secs(),
            timing.config.stall_threshold.as_secs()
        ),
    );
    let spawned = std::thread::Builder::new()
        .name("edamame-helper-watchdog".to_string())
        .spawn(move || run_watchdog(timing, heartbeat, table, sink));
    match spawned {
        Ok(_) => true,
        Err(e) => {
            warn!("Helper watchdog thread not started: {}", e);
            false
        }
    }
}

fn run_watchdog(
    timing: WatchdogTiming,
    heartbeat: Arc<Heartbeat>,
    table: &'static InFlightOrders,
    sink: WatchdogSink,
) {
    let mut monitor = WatchdogMonitor::new(timing.config);
    loop {
        std::thread::sleep(timing.check_interval);
        if heartbeat.stopped.load(Ordering::Acquire) {
            sink(
                tracing::Level::INFO,
                "Helper watchdog stopped: the heartbeat task ended with its runtime",
            );
            return;
        }
        let reports = monitor.check(Instant::now(), heartbeat.last(), &table.snapshot());
        if let Some(pause) = monitor.last_pause() {
            publish_pause(pause);
        }
        for report in reports {
            let level = match report {
                WatchdogReport::RuntimeResponsive { .. } => tracing::Level::INFO,
                _ => tracing::Level::WARN,
            };
            sink(level, &report.line());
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

    fn named(name: &str, age: Duration) -> ReportedOrder {
        ReportedOrder {
            name: name.to_string(),
            age,
            across_pause: None,
        }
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
                        assert_eq!(orders[0].name, "process_events_since");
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
                    named("get_sessions", secs(15)),
                    named("get_file_events", secs(12)),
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
        let WatchdogReport::RuntimeUnresponsive {
            stale_for, orders, ..
        } = first
        else {
            panic!("{:?}", first)
        };
        assert_eq!(*stale_for, secs(11));
        assert_eq!(orders.len(), 20);
        assert_eq!(orders[0], named("order_0", secs(12)));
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
        // found 10 s after the resume; its stale time is the clock's and says
        // it includes the pause.
        let mut stall = Vec::new();
        for step in 2..=6u64 {
            stall.extend(monitor.check(resumed + secs(step * 2), t0 + secs(2), &[]));
        }
        assert_eq!(
            stall,
            vec![WatchdogReport::RuntimeUnresponsive {
                stale_for: secs(8 * 3600 + 8),
                across_pause: Some(secs(8 * 3600 - 2)),
                orders: vec![],
            }]
        );
        assert_eq!(
            stall[0].line(),
            "Helper async runtime unresponsive for 28808 s (including a 28798 s pause of the watchdog); orders in flight: none"
        );
    }

    /// A stall reported before a pause of the watchdog (sleep, debugger) is
    /// still going on while the heartbeat has not beaten since: the resume
    /// does not report the runtime responsive again.
    #[test]
    fn a_stall_in_progress_does_not_end_with_a_pause() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let mut before = Vec::new();
        for step in 1..=6u64 {
            before.extend(monitor.check(t0 + secs(step * 2), t0, &[]));
        }
        assert!(
            matches!(before[..], [WatchdogReport::RuntimeUnresponsive { .. }]),
            "{:?}",
            before
        );
        let resumed = t0 + secs(3600);
        let mut after = Vec::new();
        for step in 0..=8u64 {
            after.extend(monitor.check(resumed + secs(step * 2), t0, &[]));
        }
        assert!(
            !after
                .iter()
                .any(|r| matches!(r, WatchdogReport::RuntimeResponsive { .. })),
            "a stall still in progress was reported over by the pause: {:?}",
            after
        );
        // It ends when the heartbeat beats.
        let beat = resumed + secs(18);
        assert_eq!(
            monitor.check(beat, beat, &[]),
            vec![WatchdogReport::RuntimeResponsive {
                stalled_for: secs(3600 + 16)
            }]
        );
    }

    /// A watchdog that was on time while the heartbeat beat, then late at
    /// every check once the heartbeat stopped, still reports the stall: only
    /// the first late check of a run is taken for a pause.
    #[test]
    fn a_stall_with_late_checks_is_still_reported() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        for step in 1..=10u64 {
            let now = t0 + secs(step * 2);
            assert!(monitor.check(now, now, &[]).is_empty());
        }
        let beat = t0 + secs(20);
        let mut lines = Vec::new();
        for step in 1..=27u64 {
            lines.extend(monitor.check(beat + secs(step * 11), beat, &[]));
        }
        assert!(
            lines
                .iter()
                .any(|r| matches!(r, WatchdogReport::RuntimeUnresponsive { .. })),
            "no stall line in 297 s of a dead heartbeat: {:?}",
            lines
        );
    }

    /// One late check at the start of a stall, then on-time checks: the
    /// stall is reported within one stall threshold of that check.
    #[test]
    fn one_late_check_at_the_start_of_a_stall_delays_it_one_threshold_at_most() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        for step in 1..=10u64 {
            let now = t0 + secs(step * 2);
            assert!(monitor.check(now, now, &[]).is_empty());
        }
        let beat = t0 + secs(20);
        let resumed = beat + secs(12);
        assert!(monitor.check(resumed, beat, &[]).is_empty());
        let mut first_stall = None;
        let mut now = resumed;
        for _ in 0..10 {
            now += secs(2);
            if monitor
                .check(now, beat, &[])
                .iter()
                .any(|r| matches!(r, WatchdogReport::RuntimeUnresponsive { .. }))
            {
                first_stall = Some(now);
                break;
            }
        }
        let first_stall = first_stall.expect("the stall is reported");
        assert!(
            first_stall <= resumed + RUNTIME_STALL_THRESHOLD,
            "reported {:?} after the late check",
            first_stall - resumed
        );
    }

    /// An order in flight across a pause is named with its age by the clock
    /// and the pause that age includes, so a sleep does not read as a slow
    /// order and a debugger stop's real duration is kept.
    #[test]
    fn an_order_in_flight_across_a_pause_says_so() {
        let t0 = Instant::now();
        let mut monitor = monitor();
        let orders = vec![
            (1, order("get_file_events", t0 + secs(1))),
            (2, order("get_sessions", t0 + secs(8 * 3600 + 1))),
        ];
        assert!(monitor
            .check(t0 + secs(2), t0 + secs(2), &orders[..1])
            .is_empty());
        let resumed = t0 + secs(8 * 3600);
        assert!(monitor.check(resumed, resumed, &orders[..1]).is_empty());
        let mut lines = Vec::new();
        for step in 1..=16u64 {
            let now = resumed + secs(step * 2);
            lines.extend(
                monitor
                    .check(now, now, &orders)
                    .into_iter()
                    .map(|r| r.line()),
            );
        }
        // The order started after the pause carries no mark.
        assert_eq!(
            lines,
            vec![
                "Helper orders running past their threshold: get_file_events 28801 s (including a 28798 s pause of the watchdog)"
                    .to_string(),
                "Helper orders running past their threshold: get_file_events 28831 s (including a 28798 s pause of the watchdog), get_sessions 31 s"
                    .to_string(),
            ]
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
            slow_order_line("get_file_events", secs(9), SLOW_UTILITY_ORDER, true, None),
            None
        );
        assert_eq!(
            slow_order_line(
                "get_file_events",
                Duration::from_millis(12_340),
                SLOW_UTILITY_ORDER,
                true,
                None
            )
            .as_deref(),
            Some("Helper order get_file_events took 12.3 s (slow past 10 s)")
        );
        assert_eq!(
            slow_order_line("process_events_since", secs(46), SLOW_UTILITY_ORDER, false, None)
                .as_deref(),
            Some(
                "Helper order process_events_since ended after 46.0 s without producing a result (its caller went away or it panicked)"
            )
        );
        assert_eq!(
            slow_order_line(
                "get_file_events",
                secs(28_801),
                SLOW_UTILITY_ORDER,
                true,
                Some(secs(28_798))
            )
            .as_deref(),
            Some(
                "Helper order get_file_events took 28801.0 s (slow past 10 s; including a 28798 s pause of the watchdog)"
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
        assert_eq!(sanitize_order_name("a b\nc\"d"), "a b?c?d");
        assert_eq!(
            sanitize_order_name("start_file_monitor (detached)"),
            "start_file_monitor (detached)"
        );
        assert_eq!(sanitize_order_name(&"x".repeat(200)).len(), 64);
    }

    /// The watchdog thread and the heartbeat task together, on a real clock
    /// with short intervals: nothing while the runtime is healthy, a stall
    /// line naming the order in flight while every async worker is held,
    /// the recovery, and the thread's stop with its runtime. (The shipped
    /// intervals: `tests/helper_watchdog_live.rs`, on demand.)
    #[test]
    fn the_watchdog_thread_reports_a_held_runtime_and_stops_with_it() {
        use std::sync::mpsc::channel;
        let ms = Duration::from_millis;
        let timing = WatchdogTiming {
            heartbeat_interval: ms(50),
            check_interval: ms(100),
            config: WatchdogConfig {
                stall_threshold: ms(1_000),
                report_period: ms(2_000),
            },
        };
        let table: &'static InFlightOrders =
            Box::leak(Box::new(InFlightOrders::new("test_live_watchdog_orders")));
        let (tx, rx) = channel::<(Instant, String)>();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let t0 = Instant::now();
        let sink: WatchdogSink = Box::new(move |_, line: &str| {
            let _ = tx.send((Instant::now(), line.to_string()));
        });
        assert!(start_with(rt.handle(), timing, table, sink));
        // 1.5 s of a healthy runtime first.
        std::thread::sleep(ms(1_500));
        let ticket = OrderTicket::begin(table, "watchdog_probe_order", ms(200), Instant::now());
        let held_from = Instant::now();
        let release = held_from + ms(2_500);
        // More tasks than workers, each holding its worker until `release`.
        for _ in 0..4 {
            rt.spawn(async move {
                let now = Instant::now();
                if now < release {
                    std::thread::sleep(release - now);
                }
            });
        }
        std::thread::sleep(ms(3_500));
        drop(ticket);
        rt.shutdown_timeout(ms(1_000));
        std::thread::sleep(ms(500));
        let lines: Vec<(Duration, String)> = rx
            .try_iter()
            .map(|(at, line)| (at.saturating_duration_since(t0), line))
            .collect();
        let held_at = held_from.saturating_duration_since(t0);
        let stall: Vec<&(Duration, String)> = lines
            .iter()
            .filter(|(_, l)| l.starts_with("Helper async runtime unresponsive"))
            .collect();
        assert!(
            stall.iter().all(|(at, _)| *at >= held_at),
            "a stall line while the runtime was healthy: {:?}",
            lines
        );
        assert!(
            !stall.is_empty(),
            "no stall line while every worker was held: {:?}",
            lines
        );
        assert!(
            stall[0].1.contains("watchdog_probe_order"),
            "{}",
            stall[0].1
        );
        assert!(stall.len() <= 2, "{} stall lines: {:?}", stall.len(), lines);
        assert!(
            lines
                .iter()
                .any(|(_, l)| l.starts_with("Helper async runtime responsive again")),
            "no recovery line: {:?}",
            lines
        );
        assert!(
            lines
                .iter()
                .any(|(_, l)| l.starts_with("Helper watchdog stopped")),
            "the watchdog did not stop with its runtime: {:?}",
            lines
        );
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
