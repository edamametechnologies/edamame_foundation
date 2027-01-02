use crate::log_retention;
use arc_swap::ArcSwapOption;
use chrono::{DateTime, Utc};
use fmt::MakeWriter;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use std::{
    env::{current_exe, var},
    fs::{create_dir_all, File},
    io::{self, Write},
    mem::forget,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Once, OnceLock,
    },
    time::SystemTime,
};
#[cfg(target_os = "android")]
use tracing_android;
use tracing_appender::non_blocking::{ErrorCounter, NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;
// What only the Sentry half uses.
#[cfg(feature = "crash-reports")]
use {
    arc_swap::ArcSwap, lazy_static::lazy_static, regex::Regex, std::collections::HashMap,
    tracing::Level,
};

const MAX_LOG_LINES: usize = 20000;

/// The rolling file appender with the retention pass of
/// [`crate::log_retention`] run at every hour this process logs in (the daily
/// roll included). It runs on the non-blocking writer's own thread, after the
/// line is written, so the appender has rolled to the day's file first.
struct RetainingAppender {
    inner: RollingFileAppender,
    dir: PathBuf,
    stem: &'static str,
    pid: u32,
    hour: u64,
}

/// Hours since the epoch, the pass's clock.
fn current_hour() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() / 3600)
        .unwrap_or(0)
}

impl Write for RetainingAppender {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf);
        let hour = current_hour();
        if hour != self.hour {
            self.hour = hour;
            let report = retention_pass(&self.dir, self.stem, self.pid);
            report_retention(&report);
        }
        written
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// One retention pass over this logger's files, now.
fn retention_pass(dir: &Path, stem: &str, pid: u32) -> log_retention::PruneReport {
    let today = Utc::now().format("%Y-%m-%d").to_string();
    log_retention::prune_logs(
        dir,
        stem,
        pid,
        &today,
        SystemTime::now(),
        &log_retention::Retention::DEFAULT,
    )
}

/// Whether this run already said that a log file could not be removed.
static RETENTION_FAILURE_WARNED: AtomicBool = AtomicBool::new(false);

/// Log what a retention pass did: what it removed, and once per run what it
/// could not remove (no path: a log directory is under the user's home).
fn report_retention(report: &log_retention::PruneReport) {
    if report.removed > 0 {
        tracing::info!(
            "Log retention: removed {} old log file(s), {} MB; {} MB of older logs kept",
            report.removed,
            report.removed_bytes / (1024 * 1024),
            report.kept_bytes / (1024 * 1024)
        );
    }
    if report.failed > 0 && !RETENTION_FAILURE_WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "Log retention: {} old log file(s) could not be removed ({:?}); kept",
            report.failed,
            report.first_failure
        );
    }
}

// No lock in the logging path. Every log line of every thread goes through
// `MemoryWriter`, and the Sentry `before_send` runs on the thread that logged
// an error: a lock there serializes all logging, and an instrumented
// (undeadlock) lock cannot be used at all, because its diagnostics are emitted
// through tracing, i.e. back into this logger. Write-once values are
// `OnceLock`s, the ring is lock-free (`MemoryWriterData`), and the Sentry dedup
// table is a snapshot replaced whole (`SENTRY_DEDUP`).
static LOGGER: OnceLock<Arc<Logger>> = OnceLock::new();
static PANIC_HOOK_INIT: Once = Once::new();
/// Target of the panic hook's log line. Sentry's panic integration reports
/// the panic itself, with its stack trace and loaded images; the Sentry layer
/// ignores this target so a panic is one event, not two.
const PANIC_LOG_TARGET: &str = "edamame_panic";

/// The tracing target of undeadlock's lines: how long a lock is waited for
/// and held, measured in debug builds (and its `diagnostics` feature) only.
/// They stay in the log: a developer's machine sent thousands a week, which
/// buried the reports of the released builds.
#[cfg(feature = "crash-reports")]
const LOCK_DIAGNOSTICS_TARGET: &str = "undeadlock";
static EXECUTABLE_TYPE: OnceLock<String> = OnceLock::new();

/// One line of the in-memory log ring: one tracing event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    /// When it was logged: RFC 3339, UTC, microseconds
    /// (`2026-11-12T10:00:00.123456Z`).
    pub ts: String,
    /// `ERROR`, `WARN`, `INFO`, `DEBUG` or `TRACE`.
    pub level: String,
    /// The tracing target (`edamame_core::core_manager`; for a `log` crate
    /// record, the record's own target).
    pub target: String,
    /// The message and the event's other fields (`message key=value`), after
    /// the span context when there is one (`span{field=1}: message`).
    /// Redacted. May hold newlines: one event is one entry.
    pub message: String,
}

impl LogEntry {
    /// The line as the tracing formatter writes it without colours
    /// (`<ts> <LEVEL> <target>: <message>`, the level right-aligned on five
    /// characters): the text form of `get_all_logs` and `get_new_logs`.
    pub fn to_line(&self) -> String {
        format!(
            "{} {:>5} {}: {}",
            self.ts, self.level, self.target, self.message
        )
    }
}

/// What `get_logs_since` returns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LogBatch {
    /// The cursor to pass on the next call: the index after the last entry
    /// returned or counted in `dropped` (the cursor passed in when nothing
    /// was logged since; the end of the ring for a cursor from a previous
    /// process).
    pub cursor: u64,
    /// The entries at or after the cursor passed in, oldest first.
    pub entries: Vec<LogEntry>,
    /// Entries at or after the cursor passed in that the ring no longer
    /// holds: overwritten (more than `MAX_LOG_LINES` were logged since that
    /// cursor), flushed by a second `init_logger`, or given up on (a writer
    /// that claimed its index and had not stored it [`STALL_MARGIN`] entries
    /// later).
    pub dropped: u64,
    /// The ring this answer comes from: a random id drawn when the process's
    /// logger starts (nothing about the host or the user). A caller that sees
    /// it change is talking to another process (the daemon restarted): its
    /// cursor means nothing there, and it reads again from 0.
    pub instance: String,
}

/// How far behind the end of the ring a claimed slot may stay unstored
/// before a cursor read gives up on it (counts it in `dropped`) and goes on.
///
/// A writer stores its entry right after claiming the index (no allocation
/// in between), so a slot stays unstored only while its thread is
/// preempted, typically a scheduler slice: at the logging rates seen
/// (INFO: tens of lines a second; `EDAMAME_LOG_LEVEL=debug`: thousands),
/// far fewer than 1,024 later entries are written meanwhile, and a line
/// still in flight is not given up on. A writer stalled longer (a debugger,
/// a suspended thread) stops every reader at its index only until 1,024
/// more entries arrive, a twentieth of the ring, instead of forever.
pub const STALL_MARGIN: usize = 1024;

/// A ring slot: the entry and the index it was logged at.
struct RingSlot {
    index: usize,
    entry: LogEntry,
}

/// The in-memory log ring: the last `MAX_LOG_LINES` entries of this process.
///
/// An entry claims the next index with one `fetch_add` and publishes itself
/// in its slot with one `ArcSwap` store, the slot carrying the index. A
/// reader that races a writer can find, for an index, a slot not stored yet
/// (empty, or the line one lap older) or already overwritten (one lap
/// newer), never a torn entry; the index tells which. Cursor reads stop at
/// the first slot not stored yet, so a line being written is served by the
/// next read instead of being skipped.
pub struct MemoryWriterData {
    slots: Box<[ArcSwapOption<RingSlot>]>,
    /// See [`LogBatch::instance`].
    instance: String,
    /// Entries ever logged: the index the next entry takes.
    next: AtomicUsize,
    /// Entries below this index were flushed.
    floor: AtomicUsize,
    /// Entries below this index were returned by `get_new_logs` (the one
    /// process-wide cursor of the legacy call).
    taken: AtomicUsize,
}

impl MemoryWriterData {
    pub fn new() -> Self {
        Self {
            slots: (0..MAX_LOG_LINES).map(|_| ArcSwapOption::empty()).collect(),
            instance: uuid::Uuid::new_v4().simple().to_string(),
            next: AtomicUsize::new(0),
            floor: AtomicUsize::new(0),
            taken: AtomicUsize::new(0),
        }
    }

    fn push(&self, entry: LogEntry) {
        // Allocate before claiming the index: the window in which the claimed
        // slot is not stored yet is the store alone.
        let mut slot = Arc::new(RingSlot { index: 0, entry });
        let index = self.next.fetch_add(1, Ordering::AcqRel);
        if let Some(slot) = Arc::get_mut(&mut slot) {
            slot.index = index;
        }
        self.store(slot);
    }

    /// Publishes a claimed entry in its slot, unless the ring lapped while
    /// its writer was preempted and the slot already holds a newer entry: a
    /// late store would put an older line where readers expect the newer one.
    fn store(&self, slot: Arc<RingSlot>) {
        let index = slot.index;
        self.slots[index % MAX_LOG_LINES].rcu(|current| match current {
            Some(held) if held.index > index => Some(Arc::clone(held)),
            _ => Some(Arc::clone(&slot)),
        });
    }

    /// The oldest index the ring may still hold when `end` entries were
    /// logged.
    fn oldest(&self, end: usize) -> usize {
        self.floor
            .load(Ordering::Acquire)
            .max(end.saturating_sub(MAX_LOG_LINES))
    }

    /// The entries from `cursor` on, oldest first: see [`LogBatch`]. A cursor
    /// past the end comes from another process (the daemon restarted under
    /// a client that kept its cursor): it reads from the oldest entry.
    fn since(&self, cursor: usize) -> (usize, Vec<LogEntry>, usize) {
        let end = self.next.load(Ordering::Acquire);
        let from = if cursor > end { 0 } else { cursor };
        // A flush racing this read can put the floor past `end`.
        let start = from.max(self.oldest(end)).min(end);
        let mut dropped = start - from;
        let mut next_cursor = start;
        let mut entries = Vec::with_capacity(end - start);
        for index in start..end {
            match self.slots[index % MAX_LOG_LINES].load_full() {
                Some(slot) if slot.index == index => entries.push(slot.entry.clone()),
                // Overwritten since `end` was read: lost to this reader.
                Some(slot) if slot.index > index => dropped += 1,
                // Claimed and not stored yet, far behind the end: its writer
                // is stalled, not in flight. Given up on.
                _ if end - index > STALL_MARGIN => dropped += 1,
                // Claimed and not stored yet: the next read serves it.
                _ => break,
            }
            next_cursor = index + 1;
        }
        (next_cursor, entries, dropped)
    }

    /// Every entry the ring holds, newest first (an entry not stored yet is
    /// left out).
    fn all(&self) -> Vec<LogEntry> {
        let end = self.next.load(Ordering::Acquire);
        (self.oldest(end)..end)
            .rev()
            .filter_map(|index| {
                self.slots[index % MAX_LOG_LINES]
                    .load_full()
                    .filter(|slot| slot.index == index)
                    .map(|slot| slot.entry.clone())
            })
            .collect()
    }

    /// The entries logged since the previous call by any caller, newest
    /// first (at most the ring's size). Two concurrent callers get disjoint
    /// batches.
    fn take_new(&self) -> Vec<LogEntry> {
        let mut from = self.taken.load(Ordering::Acquire);
        loop {
            let (next_cursor, mut entries, _) = self.since(from);
            match self.taken.compare_exchange(
                from,
                next_cursor,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    entries.reverse();
                    return entries;
                }
                Err(current) => from = current,
            }
        }
    }

    /// Forget every entry logged so far and free them.
    fn flush(&self) {
        let end = self.next.load(Ordering::Acquire);
        self.floor.fetch_max(end, Ordering::AcqRel);
        self.taken.fetch_max(end, Ordering::AcqRel);
        for slot in self.slots.iter() {
            // An entry logged meanwhile stays.
            slot.rcu(|current| match current {
                Some(held) if held.index >= end => Some(Arc::clone(held)),
                _ => None,
            });
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.all().is_empty()
    }
}

/// The tracing layer that feeds the in-memory ring. Each event becomes one
/// [`LogEntry`], built from the event itself (never painted with ANSI codes)
/// and redacted in every build, debug included: the ring is what the in-app
/// viewer shows, what its Copy copies and what feedback reports attach.
#[derive(Clone)]
pub struct MemoryLayer {
    data: Arc<MemoryWriterData>,
}

/// A span's fields as the ring shows them, kept in the span's extensions.
struct MemorySpanFields(String);

/// The `log.target` of a `log` crate record bridged into tracing (its
/// metadata names the bridge, `log`, as the target).
struct LogTargetVisitor(Option<String>);

impl tracing::field::Visit for LogTargetVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "log.target" {
            self.0 = Some(value.to_string());
        }
    }

    fn record_debug(&mut self, _field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {}
}

fn format_fields_plain<R: tracing_subscriber::field::RecordFields>(fields: R) -> String {
    use tracing_subscriber::fmt::{format::Writer, FormatFields};
    let mut out = String::new();
    // `Writer::new`: no ANSI painting, control characters in a message
    // escaped.
    let _ = fmt::format::DefaultFields::new().format_fields(Writer::new(&mut out), fields);
    out
}

impl MemoryLayer {
    fn entry_for(event: &tracing::Event<'_>, span_context: String, ts: DateTime<Utc>) -> LogEntry {
        let meta = event.metadata();
        let target = if meta.target() == "log" {
            let mut visitor = LogTargetVisitor(None);
            event.record(&mut visitor);
            visitor.0.unwrap_or_else(|| meta.target().to_string())
        } else {
            meta.target().to_string()
        };
        // The span context is redacted where the spans recorded it; the
        // event's fields here, once for every layer ([`redact_fields_once`]).
        let mut message = span_context;
        message.push_str(&redact_fields_once(format_fields_plain(event)));
        LogEntry {
            ts: ts.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
            level: meta.level().as_str().to_string(),
            target,
            message: message.trim_end().to_string(),
        }
    }
}

impl<S> tracing_subscriber::Layer<S> for MemoryLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Some(span) = ctx.span(id) {
            span.extensions_mut()
                .insert(MemorySpanFields(redact_fields_once(format_fields_plain(
                    attrs,
                ))));
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Some(span) = ctx.span(id) {
            let recorded = redact_fields_once(format_fields_plain(values));
            if recorded.is_empty() {
                return;
            }
            let mut extensions = span.extensions_mut();
            match extensions.get_mut::<MemorySpanFields>() {
                Some(fields) if !fields.0.is_empty() => {
                    fields.0.push(' ');
                    fields.0.push_str(&recorded);
                }
                Some(fields) => fields.0 = recorded,
                None => extensions.insert(MemorySpanFields(recorded)),
            }
        }
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        let mut span_context = String::new();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                span_context.push_str(span.name());
                if let Some(fields) = span.extensions().get::<MemorySpanFields>() {
                    if !fields.0.is_empty() {
                        span_context.push('{');
                        span_context.push_str(&fields.0);
                        span_context.push('}');
                    }
                }
                span_context.push_str(": ");
            }
        }
        self.data
            .push(Self::entry_for(event, span_context, Utc::now()));
    }
}

thread_local! {
    /// The last fields text the log layers redacted on this thread, and its
    /// redaction. The layers that write one event (the ring, the file, the
    /// console) format its fields the same way, one after the other on the
    /// thread that emitted it: the first one redacts, the others reuse it.
    /// Emptied after each event by [`RedactionCacheReset`], so a long line
    /// is not kept.
    static LAST_FIELD_REDACTION: std::cell::RefCell<(String, String)> =
        const { std::cell::RefCell::new((String::new(), String::new())) };
}

#[cfg(test)]
thread_local! {
    /// How many times [`redact_fields_once`] ran the redaction on this thread.
    static FIELD_REDACTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `plain` (fields formatted without colours) through
/// [`crate::redaction::redact_log_line`], once per event whichever layers
/// write it (a ring, a file and a console).
fn redact_fields_once(plain: String) -> String {
    if plain.is_empty() {
        return plain;
    }
    LAST_FIELD_REDACTION.with(|cache| {
        if let Ok(cache) = cache.try_borrow() {
            if cache.0 == plain {
                return cache.1.clone();
            }
        }
        #[cfg(test)]
        FIELD_REDACTIONS.with(|count| count.set(count.get() + 1));
        let redacted = crate::redaction::redact_log_line(&plain);
        if let Ok(mut cache) = cache.try_borrow_mut() {
            *cache = (plain, redacted.clone());
        }
        redacted
    })
}

/// The last layer of every log chain: empties the redaction kept for the
/// layers of one event once they all ran.
struct RedactionCacheReset;

impl RedactionCacheReset {
    fn reset() {
        LAST_FIELD_REDACTION.with(|cache| {
            if let Ok(mut cache) = cache.try_borrow_mut() {
                *cache = (String::new(), String::new());
            }
        });
    }
}

impl<S> tracing_subscriber::Layer<S> for RedactionCacheReset
where
    S: tracing::Subscriber,
{
    fn on_new_span(
        &self,
        _attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        Self::reset();
    }

    fn on_record(
        &self,
        _id: &tracing::span::Id,
        _values: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        Self::reset();
    }

    fn on_event(
        &self,
        _event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        Self::reset();
    }
}

/// The field formatter of the file and console layers: an event's or a
/// span's fields formatted plain, so no colour code splits a field's name
/// from its value (a painted `pin=` is not a field the redaction can see),
/// then redacted ([`redact_fields_once`]). The rest of a line (time, level,
/// target, span names) is the program's own text.
#[derive(Clone, Copy, Default)]
struct RedactingFields;

impl<'writer> fmt::FormatFields<'writer> for RedactingFields {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        mut writer: fmt::format::Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        std::fmt::Write::write_str(
            &mut writer,
            &redact_fields_once(format_fields_plain(fields)),
        )
    }
}

/// Lines a log writer holds for its thread.
///
/// A writer (the file, stdout) takes a line formatted on the thread that
/// logs and hands it to a thread of its own, which writes it: logging never
/// waits for a disk or for whoever reads stdout. The queue between the two
/// is allocated whole when the logger starts, 32 bytes a line, and kept for
/// the process's life: tracing-appender's default of 128,000 lines is 4 MB
/// a writer. The writing thread empties it as fast as it writes, so it fills
/// only while the writing stalls (a disk that does not answer, a stopped
/// reader of stdout) or while lines are logged faster than they are written.
/// The busiest second of an application's log at the default level holds
/// about 150 lines: 16,384 lines (512 KiB) take in more than a minute and a
/// half of that with the writing stopped.
const LOG_WRITER_QUEUE_LINES: usize = 16_384;

/// The lines a file or console writer lost since the process started.
struct WriterLosses {
    /// The writer's own count of the lines logged while its queue was full;
    /// set once the writer exists.
    queue: OnceLock<ErrorCounter>,
    /// The lines the file or the console refused (a full disk).
    refused: AtomicU64,
}

static FILE_LOG_LOSSES: WriterLosses = WriterLosses::new();
static CONSOLE_LOG_LOSSES: WriterLosses = WriterLosses::new();

impl WriterLosses {
    const fn new() -> Self {
        Self {
            queue: OnceLock::new(),
            refused: AtomicU64::new(0),
        }
    }

    fn lines(&self) -> u64 {
        let queue = self.queue.get().map_or(0, |count| count.dropped_lines());
        queue as u64 + self.refused.load(Ordering::Relaxed)
    }
}

/// The log lines this process lost since it started, per writer. The
/// in-memory log and the error reports do not go through these writers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostLogLines {
    pub file: u64,
    pub console: u64,
}

/// What the log writers of this process lost so far.
pub fn lost_log_lines() -> LostLogLines {
    LostLogLines {
        file: FILE_LOG_LOSSES.lines(),
        console: CONSOLE_LOG_LOSSES.lines(),
    }
}

/// How often at most a log says that it lost lines.
const LOST_LINES_NOTE_EVERY: Duration = Duration::from_secs(10);

/// A log's output, which says in the log itself how many lines it lost: a
/// hole in a log otherwise reads as "nothing happened". It runs on the
/// writer's own thread and writes the note itself: through `tracing` it
/// would join the queue that is losing lines.
struct NotingLosses<T: Write> {
    inner: T,
    losses: &'static WriterLosses,
    /// The count the log gave last.
    noted: u64,
    /// When the last note was tried.
    tried: Option<Instant>,
}

impl<T: Write> NotingLosses<T> {
    fn note_losses(&mut self) {
        let lost = self.losses.lines();
        if lost == self.noted
            || self
                .tried
                .is_some_and(|tried| tried.elapsed() < LOST_LINES_NOTE_EVERY)
        {
            return;
        }
        self.tried = Some(Instant::now());
        let note = LogEntry {
            ts: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            level: "WARN".to_string(),
            target: module_path!().to_string(),
            message: format!(
                "{} log line(s) were lost before this one was written, {} since the start: \
                 they came faster than this log is written, or could not be written",
                lost - self.noted,
                lost
            ),
        };
        if self
            .inner
            .write_all(format!("{}\n", note.to_line()).as_bytes())
            .is_ok()
        {
            self.noted = lost;
        }
    }
}

impl<T: Write> Write for NotingLosses<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    /// One log line: the writer's thread hands each over whole.
    fn write_all(&mut self, line: &[u8]) -> io::Result<()> {
        self.note_losses();
        let written = self.inner.write_all(line);
        if written.is_err() {
            self.losses.refused.fetch_add(1, Ordering::Relaxed);
        }
        written
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The non-blocking writer of a file or console layer, and the guard of its
/// thread. A line logged while the queue is full is dropped from this writer
/// and counted by it (`lossy`, tracing-appender's default, stated here so
/// that a change of it is a decision): the thread that logs is never made to
/// wait. `losses` keeps the count, and the log says it ([`NotingLosses`]).
/// The in-memory ring and the error reports do not go through the queue.
fn log_writer<T: Write + Send + 'static>(
    writer: T,
    losses: &'static WriterLosses,
) -> (NonBlocking, WorkerGuard) {
    let (writer, guard) = NonBlockingBuilder::default()
        .buffered_lines_limit(LOG_WRITER_QUEUE_LINES)
        .lossy(true)
        .finish(NotingLosses {
            inner: writer,
            losses,
            noted: 0,
            tried: None,
        });
    let _ = losses.queue.set(writer.error_counter());
    (writer, guard)
}

/// A file or console layer: no colours, every field redacted
/// ([`RedactingFields`]), the same in a debug and in a release build.
fn log_layer<S, W>(writer: W) -> fmt::Layer<S, RedactingFields, fmt::format::Format, W>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'writer> MakeWriter<'writer> + 'static,
{
    fmt::layer()
        .with_ansi(false)
        .fmt_fields(RedactingFields)
        .with_writer(writer)
}

/// Log-line scrubbing: secret shapes, secret-named fields and the privacy
/// keys, all owned by the shared `redaction` module.
#[cfg(test)]
fn sanitize_keywords(input: &str, _keywords: &[&str]) -> String {
    crate::redaction::redact_log_line(input)
}

/// The text form of the legacy calls: each entry's line, newest first, each
/// prefixed by a newline (callers have always received that shape).
fn build_log_output(entries: &[LogEntry]) -> String {
    let mut output = String::new();
    for entry in entries {
        output.push('\n');
        output.push_str(&entry.to_line());
    }
    output
}

pub struct Logger {
    data: Arc<MemoryWriterData>,
}

impl Logger {
    pub fn new() -> Self {
        Self {
            data: Arc::new(MemoryWriterData::new()),
        }
    }

    /// The layer that feeds this logger's ring.
    pub fn memory_layer(&self) -> MemoryLayer {
        MemoryLayer {
            data: Arc::clone(&self.data),
        }
    }

    pub fn get_new_logs(&self) -> String {
        build_log_output(&self.data.take_new())
    }

    pub fn get_all_logs(&self) -> String {
        build_log_output(&self.data.all())
    }

    pub fn get_logs_since(&self, cursor: u64) -> LogBatch {
        let cursor = usize::try_from(cursor).unwrap_or(usize::MAX);
        let (next_cursor, entries, dropped) = self.data.since(cursor);
        LogBatch {
            cursor: next_cursor as u64,
            entries,
            dropped: dropped as u64,
            instance: self.data.instance.clone(),
        }
    }

    pub fn flush_logs(&self) {
        self.data.flush();
    }
}

fn create_panic_artifact(
    executable_type: &str,
    msg: &str,
    location: &str,
    backtrace: &std::backtrace::Backtrace,
) {
    let _ = std::panic::catch_unwind(|| {
        // Get current executable path and directory
        let exe_path = current_exe().unwrap_or_else(|_| PathBuf::from(""));
        let exe_dir = exe_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));

        // Daemon types write panic artifacts to /var/log/edamame/ on Unix
        // (matches rolling log location) instead of beside the executable.
        // Falls back to beside the executable if the directory can't be created.
        let artifact_dir = if cfg!(unix) && matches!(executable_type, "helper" | "posture") {
            let dir = PathBuf::from("/var/log/edamame");
            if create_dir_all(&dir).is_ok() {
                dir
            } else {
                exe_dir.to_path_buf()
            }
        } else {
            exe_dir.to_path_buf()
        };

        // Create timestamp for filename
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|_| std::time::Duration::from_secs(0))
            .as_secs();

        // Format: {executable_type}_panic_{timestamp}
        let panic_filename = format!("{}_panic_{}.txt", executable_type, now);
        let panic_file_path = artifact_dir.join(panic_filename);

        // Create panic content
        let panic_content = format!(
            "PANIC REPORT\n\
            =============\n\
            Timestamp: {}\n\
            Executable: {:?}\n\
            Type: {}\n\
            PID: {}\n\
            \n\
            PANIC DETAILS\n\
            =============\n\
            Message: {}\n\
            Location: {}\n\
            \n\
            BACKTRACE\n\
            =========\n\
            {}\n\
            \n\
            ENVIRONMENT\n\
            ===========\n\
            RUST_BACKTRACE: {}\n\
            OS: {}\n\
            ARCH: {}\n",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            exe_path,
            executable_type,
            std::process::id(),
            msg,
            location,
            backtrace,
            std::env::var("RUST_BACKTRACE").unwrap_or_else(|_| "unset".to_string()),
            std::env::consts::OS,
            std::env::consts::ARCH
        );

        // Write to file
        match File::create(&panic_file_path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(panic_content.as_bytes()) {
                    eprintln!("Failed to write panic artifact: {}", e);
                } else {
                    eprintln!("Panic artifact written to: {:?}", panic_file_path);
                }
            }
            Err(e) => {
                eprintln!(
                    "Failed to create panic artifact file {:?}: {}",
                    panic_file_path, e
                );
            }
        }
    });
}

#[cfg(feature = "crash-reports")]
const SENTRY_DEDUP_WINDOW_SECS: u64 = 60;
#[cfg(feature = "crash-reports")]
const SENTRY_DEDUP_MAX_ENTRIES: usize = 500;
/// Share of transactions sampled while error reporting is on.
#[cfg(feature = "crash-reports")]
const SENTRY_TRACES_SAMPLE_RATE: f32 = 0.2;

/// Whether this process may send anything to Sentry: the user's crash-report
/// setting ("Crash reports" on the app's Privacy page). Off until the process
/// is told otherwise. The core sets it from the saved setting when it starts
/// and again when the user changes it; the Helper, a separate root / SYSTEM
/// process that cannot read the user's settings, learns it from the app's
/// core over the helper channel (the `set_error_reporting` utility order) and
/// reports nothing before that. While off, error events are dropped in
/// `before_send` and no transaction is sampled, whatever logged them (Flutter
/// logs forwarded to the core included).
#[cfg(feature = "crash-reports")]
static ERROR_REPORTING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Turn this process's Sentry reports on or off (see
/// [`ERROR_REPORTING_ENABLED`]). Takes effect for the next event.
#[cfg(feature = "crash-reports")]
pub fn set_error_reporting_enabled(enabled: bool) {
    let previous = ERROR_REPORTING_ENABLED.swap(enabled, Ordering::Relaxed);
    if previous != enabled {
        tracing::info!(
            "Error reports to Sentry {}",
            if enabled { "enabled" } else { "disabled" }
        );
    }
    // Off is said again at every start that finds reports off: no run stays
    // noted then.
    #[cfg(all(feature = "monitoring", target_os = "windows"))]
    if previous != enabled || !enabled {
        crate::native_crash::reports_turned(enabled);
    }
}

/// Whether this process sends its error reports to Sentry now.
#[cfg(feature = "crash-reports")]
pub fn error_reporting_enabled() -> bool {
    ERROR_REPORTING_ENABLED.load(Ordering::Relaxed)
}

/// The transaction sample rate the error-reporting setting allows.
#[cfg(feature = "crash-reports")]
fn sentry_traces_sample_rate() -> f32 {
    if error_reporting_enabled() {
        SENTRY_TRACES_SAMPLE_RATE
    } else {
        0.0
    }
}

/// What `before_send` does with an error event: nothing leaves while error
/// reporting is off; otherwise the event is scrubbed, then dropped when it
/// repeats one sent inside the dedup window.
#[cfg(feature = "crash-reports")]
fn sentry_event_to_send(
    event: sentry::protocol::Event<'static>,
) -> Option<sentry::protocol::Event<'static>> {
    if !error_reporting_enabled() {
        return None;
    }
    // Scrub before anything else: an ERROR log can carry an LLM provider's
    // error body or a credential-bearing argument, and the sentry_tracing
    // layer sees the raw event, not the sanitized writer output. Always on,
    // debug builds included.
    let mut event = scrub_sentry_event(event);
    let fp = sentry_event_fingerprint(&event);
    if sentry_event_is_repeat(fp, Instant::now()) {
        return None;
    }
    // Which build sent it (2.3.3): the sentry crate is built without its
    // `contexts` feature, so core and helper events carried no OS, and a
    // production stall could not be told apart between the macOS app, the
    // Windows app and posture on a runner. Three build facts, no host name,
    // no user; after the dedup, so the fingerprint is unchanged.
    event
        .tags
        .entry("os".into())
        .or_insert_with(|| std::env::consts::OS.into());
    event
        .tags
        .entry("arch".into())
        .or_insert_with(|| std::env::consts::ARCH.into());
    if let Some(exe) = EXECUTABLE_TYPE.get() {
        event
            .tags
            .entry("exe".into())
            .or_insert_with(|| exe.clone());
    }
    Some(event)
}

#[cfg(feature = "crash-reports")]
lazy_static! {
    /// Fingerprint -> last time an event with it was sent. Replaced whole on
    /// each error event (`rcu`): error events are rare, and this runs inside
    /// Sentry's `before_send`, on the thread that logged the error, where no
    /// lock may be taken (see `LOGGER`).
    static ref SENTRY_DEDUP: ArcSwap<HashMap<u64, Instant>> = ArcSwap::from_pointee(HashMap::new());
}

/// Whether an event with `fingerprint` seen at `now` is a repeat inside the
/// dedup window; records it otherwise (and prunes the table past its size).
#[cfg(feature = "crash-reports")]
fn sentry_event_is_repeat(fingerprint: u64, now: Instant) -> bool {
    let mut repeat = false;
    SENTRY_DEDUP.rcu(|seen| {
        repeat = seen
            .get(&fingerprint)
            .is_some_and(|last| now.duration_since(*last).as_secs() < SENTRY_DEDUP_WINDOW_SECS);
        let mut next = HashMap::clone(seen);
        if !repeat {
            next.insert(fingerprint, now);
            if next.len() > SENTRY_DEDUP_MAX_ENTRIES {
                let cutoff = now - Duration::from_secs(SENTRY_DEDUP_WINDOW_SECS);
                next.retain(|_, ts| *ts > cutoff);
            }
        }
        next
    });
    repeat
}

#[cfg(feature = "crash-reports")]
fn sentry_event_fingerprint(event: &sentry::protocol::Event) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for exc in &event.exception.values {
        exc.ty.hash(&mut hasher);
        if let Some(ref v) = exc.value {
            v.hash(&mut hasher);
        }
    }
    if let Some(ref msg) = event.message {
        msg.hash(&mut hasher);
    }
    if let Some(ref logentry) = event.logentry {
        logentry.message.hash(&mut hasher);
    }
    event.level.hash(&mut hasher);
    hasher.finish()
}

#[cfg(feature = "crash-reports")]
fn scrub_sentry_value(value: &mut serde_json::Value) {
    use crate::redaction::{is_secret_field_name, REDACTED};
    match value {
        // Tracing fields (an error's cause), the tracing location (the
        // source path of a crate built from a checkout under a home), extra
        // and parameters.
        serde_json::Value::String(text) => *text = redact_report_text(text),
        serde_json::Value::Object(map) => {
            for (name, field) in map.iter_mut() {
                if is_secret_field_name(name) && !field.is_null() {
                    *field = serde_json::Value::String(REDACTED.to_string());
                } else {
                    scrub_sentry_value(field);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(scrub_sentry_value),
        _ => {}
    }
}

#[cfg(feature = "crash-reports")]
fn scrub_sentry_map(map: &mut sentry::protocol::Map<String, serde_json::Value>) {
    use crate::redaction::{is_secret_field_name, REDACTED};
    for (name, field) in map.iter_mut() {
        if is_secret_field_name(name) && !field.is_null() {
            *field = serde_json::Value::String(REDACTED.to_string());
        } else {
            scrub_sentry_value(field);
        }
    }
}

/// The contexts this crate's reports carry: the fields of a log line, and
/// where in a trace it was logged (a span's name and fields).
#[cfg(feature = "crash-reports")]
fn scrub_sentry_contexts(contexts: &mut sentry::protocol::Map<String, sentry::protocol::Context>) {
    use sentry::protocol::Context;
    for context in contexts.values_mut() {
        match context {
            Context::Other(map) => scrub_sentry_map(map),
            Context::Trace(trace) => {
                scrub_sentry_text(&mut trace.op);
                scrub_sentry_text(&mut trace.description);
                scrub_sentry_map(&mut trace.data);
            }
            _ => {}
        }
    }
}

#[cfg(feature = "crash-reports")]
fn scrub_sentry_text(text: &mut Option<String>) {
    if let Some(text) = text {
        *text = redact_report_text(text);
    }
}

/// [`scrub_sentry_event`] for a sampled transaction: its name, and the names
/// and fields of the spans in it.
#[cfg(feature = "crash-reports")]
pub(crate) fn scrub_sentry_transaction(transaction: &mut sentry::protocol::Transaction<'static>) {
    let scrub = |text: &mut String| *text = redact_report_text(text);
    scrub_sentry_text(&mut transaction.name);
    transaction.tags.values_mut().for_each(scrub);
    scrub_sentry_map(&mut transaction.extra);
    scrub_sentry_contexts(&mut transaction.contexts);
    for span in &mut transaction.spans {
        scrub_sentry_text(&mut span.op);
        scrub_sentry_text(&mut span.description);
        span.tags.values_mut().for_each(scrub);
        scrub_sentry_map(&mut span.data);
    }
}

/// A text as an error report may carry it: [`crate::redaction::redact_log_line`],
/// then `<user>` in place of the account name of every home directory quoted
/// in it. The one masking of a report's texts: [`scrub_sentry_event`] uses it
/// for what this process reports, and an interface that sends reports of its
/// own asks for it instead of keeping a copy of the rules.
#[cfg(feature = "crash-reports")]
pub fn redact_report_text(text: &str) -> String {
    let mut masked = crate::redaction::redact_log_line(text);
    scrub_home_account_in_text(&mut masked);
    masked
}

/// Defence in depth for the Sentry path: every free-text and structured field
/// of an event goes through the shared redaction module before it leaves the
/// process. The log writers already scrub what they write, but the
/// sentry_tracing layer builds its event from the raw tracing record.
#[cfg(feature = "crash-reports")]
pub(crate) fn scrub_sentry_event(
    mut event: sentry::protocol::Event<'static>,
) -> sentry::protocol::Event<'static> {
    let scrub = |text: &mut String| *text = redact_report_text(text);
    // The message, the culprit and the exception values can quote a path
    // (a check command's error, a build machine's source path): the account
    // name of a home directory in them becomes <user> too.
    if let Some(message) = event.message.as_mut() {
        scrub(message);
    }
    if let Some(logentry) = event.logentry.as_mut() {
        scrub(&mut logentry.message);
        logentry.params.iter_mut().for_each(scrub_sentry_value);
    }
    if let Some(culprit) = event.culprit.as_mut() {
        scrub(culprit);
    }
    if let Some(transaction) = event.transaction.as_mut() {
        scrub(transaction);
    }
    for exception in event.exception.values.iter_mut() {
        if let Some(value) = exception.value.as_mut() {
            scrub(value);
        }
    }
    for breadcrumb in event.breadcrumbs.values.iter_mut() {
        if let Some(message) = breadcrumb.message.as_mut() {
            scrub(message);
        }
        scrub_sentry_map(&mut breadcrumb.data);
    }
    scrub_sentry_map(&mut event.extra);
    for value in event.tags.values_mut() {
        scrub(value);
    }
    scrub_sentry_contexts(&mut event.contexts);
    // Native stack frames (a panic's, `backtrace` feature) and the loaded
    // images (`debug-images`) carry file paths; one under an account's home
    // names the account. Symbolication matches images by debug id, not path.
    let stacktraces = event
        .exception
        .values
        .iter_mut()
        .flat_map(|e| {
            e.stacktrace
                .as_mut()
                .into_iter()
                .chain(e.raw_stacktrace.as_mut())
        })
        .chain(event.threads.values.iter_mut().flat_map(|t| {
            t.stacktrace
                .as_mut()
                .into_iter()
                .chain(t.raw_stacktrace.as_mut())
        }))
        .chain(event.stacktrace.as_mut());
    for stacktrace in stacktraces {
        for frame in stacktrace.frames.iter_mut() {
            frame.filename.iter_mut().for_each(scrub_home_account);
            frame.abs_path.iter_mut().for_each(scrub_home_account);
        }
    }
    if !event.debug_meta.images.is_empty() {
        use sentry::protocol::DebugImage;
        for image in event.debug_meta.to_mut().images.iter_mut() {
            match image {
                DebugImage::Apple(image) => scrub_home_account(&mut image.name),
                DebugImage::Symbolic(image) => {
                    scrub_home_account(&mut image.name);
                    image.debug_file.iter_mut().for_each(scrub_home_account);
                }
                DebugImage::Wasm(image) => {
                    scrub_home_account(&mut image.name);
                    scrub_home_account(&mut image.code_file);
                    image.debug_file.iter_mut().for_each(scrub_home_account);
                }
                _ => {}
            }
        }
    }
    event
}

#[cfg(feature = "crash-reports")]
lazy_static! {
    /// The account segment of a home directory: `/Users/<name>/`,
    /// `/home/<name>/`, `<drive>:\Users\<name>\` (either slash).
    static ref HOME_ACCOUNT: Regex =
        Regex::new(r"(?i)((?:^|[\\/])(?:Users|home)[\\/])([^\\/]+)([\\/]|$)").unwrap();
}

#[cfg(feature = "crash-reports")]
lazy_static! {
    /// Where a home directory starts in free text: `/Users/`, `/home/`, or
    /// `\Users\` (either slash, doubled as in escaped JSON too), at the start
    /// or after a separator.
    static ref HOME_IN_TEXT: Regex =
        Regex::new(r"(?i)(?:^|[\\/])(?:Users|home)[\\/]+").unwrap();
}

/// Profile folders that name no account.
#[cfg(feature = "crash-reports")]
fn is_shared_profile(name: &str) -> bool {
    ["Shared", "Public", "Default", "All Users"]
        .iter()
        .any(|shared| name.eq_ignore_ascii_case(shared))
}

/// Where the account name that starts at `from` ends in free text.
///
/// After a drive letter (`C:\Users\`) the name of a Windows profile may hold
/// spaces and apostrophes: it runs to the next path separator when one
/// follows with no character a file name cannot hold in between. Otherwise
/// (macOS and Linux names hold neither, or no separator follows) it ends at
/// whitespace, a quote, a bracket or punctuation, so the words after it stay.
#[cfg(feature = "crash-reports")]
fn account_name_end(text: &str, from: usize, after_drive: bool) -> usize {
    let rest = &text[from..];
    if after_drive {
        for (i, c) in rest.char_indices() {
            match c {
                '\\' | '/' => return from + i,
                '"' | '`' | '<' | '>' | '|' | '*' | '?' | ':' | '\r' | '\n' => break,
                _ => {}
            }
        }
    }
    rest.char_indices()
        .find(|&(_, c)| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\\' | '/'
                        | '"'
                        | '\''
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | ';'
                        | ':'
                )
        })
        .map_or(text.len(), |(i, _)| from + i)
}

/// Replaces the account name of a home directory quoted in a message with
/// `<user>`. `/Users/Shared` (and Windows' shared profiles) and an already
/// scrubbed `<user>` stay.
#[cfg(feature = "crash-reports")]
fn scrub_home_account_in_text(text: &mut String) {
    if !HOME_IN_TEXT.is_match(text) {
        return;
    }
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for prefix in HOME_IN_TEXT.find_iter(text) {
        if prefix.start() < copied {
            continue;
        }
        // A drive letter before the prefix, over any further separators.
        let after_drive = text[..prefix.start()]
            .trim_end_matches(['\\', '/'])
            .strip_suffix(':')
            .is_some_and(|drive| drive.ends_with(|c: char| c.is_ascii_alphabetic()));
        let name_end = account_name_end(text, prefix.end(), after_drive);
        let name = &text[prefix.end()..name_end];
        out.push_str(&text[copied..prefix.end()]);
        if name.is_empty() || name.starts_with('<') || is_shared_profile(name) {
            out.push_str(name);
        } else {
            out.push_str("<user>");
        }
        copied = name_end;
    }
    out.push_str(&text[copied..]);
    *text = out;
}

/// Replaces the account name of a home directory in a path with `<user>`.
#[cfg(feature = "crash-reports")]
fn scrub_home_account(path: &mut String) {
    if HOME_ACCOUNT.is_match(path) {
        *path = HOME_ACCOUNT
            .replace_all(path, |caps: &regex::Captures| {
                if &caps[2] == "<user>" || is_shared_profile(&caps[2]) {
                    caps[0].to_string()
                } else {
                    format!("{}<user>{}", &caps[1], &caps[3])
                }
            })
            .into_owned();
    }
}

/// Whether the event carries a stack trace anywhere: the only events the
/// loaded-image list helps symbolicate.
#[cfg(feature = "crash-reports")]
fn sentry_event_has_stacktrace(event: &sentry::protocol::Event<'_>) -> bool {
    event.stacktrace.is_some()
        || event
            .exception
            .values
            .iter()
            .any(|e| e.stacktrace.is_some() || e.raw_stacktrace.is_some())
        || event
            .threads
            .values
            .iter()
            .any(|t| t.stacktrace.is_some() || t.raw_stacktrace.is_some())
}

/// The environment every event names, so that the released builds' reports
/// are read apart: `development` for a debug build, `ci` for a released
/// build in a CI job, `production` for the others. No host name: it names a
/// person's machine; the `exe`, `os` and `arch` tags tell the builds apart.
#[cfg(feature = "crash-reports")]
fn sentry_environment(debug_build: bool, ci_job: bool) -> &'static str {
    match (debug_build, ci_job) {
        (true, _) => "development",
        (false, true) => "ci",
        (false, false) => "production",
    }
}

/// Whether a build reports at all: a debug build in a CI job does not. Its
/// job shows the error, and nobody but the job's author can act on it.
#[cfg(feature = "crash-reports")]
fn sentry_reports_from(debug_build: bool, ci_job: bool) -> bool {
    !(debug_build && ci_job)
}

#[cfg(feature = "crash-reports")]
fn init_sentry(url: &str, release: &str) {
    let debug_build = cfg!(debug_assertions);
    let ci_job = crate::ci_environment::is_ci_environment();
    if !sentry_reports_from(debug_build, ci_job) {
        return;
    }
    let options = sentry::ClientOptions::new()
        .maybe_release(if release.is_empty() {
            sentry::release_name!()
        } else {
            Some(release.to_string().into())
        })
        .environment(sentry_environment(debug_build, ci_job))
        // Asked for each transaction: none while error reporting is off.
        .traces_sampler(|_| sentry_traces_sample_rate())
        .before_send(sentry_event_to_send)
        // What may leave at all, and over which TLS stack.
        .transport(crate::report_transport::ReportTransportFactory)
        // The default integrations of the enabled features, but the list
        // of loaded images only on an event that carries a stack trace
        // (a panic): an error! event has none, the list is most of its
        // size, and it names every module of the process (on mobile, the
        // installation's container path).
        .default_integrations(false)
        .add_integration(sentry::integrations::backtrace::AttachStacktraceIntegration)
        .add_integration(
            sentry::integrations::debug_images::DebugImagesIntegration::new()
                .filter(sentry_event_has_stacktrace),
        )
        .add_integration(sentry::integrations::panic::PanicIntegration::new())
        .add_integration(sentry::integrations::backtrace::ProcessStacktraceIntegration);
    let sentry_guard = sentry::init((url, options));

    if !sentry_guard.is_enabled() {
        eprintln!("Sentry initialization failed");
    }

    forget(sentry_guard);
}

/// Without `crash-reports` nothing can be sent: an address given to such a
/// build is said, not dropped in silence.
#[cfg(not(feature = "crash-reports"))]
fn init_sentry(_url: &str, _release: &str) {
    eprintln!("This build has no crash reports: the Sentry address is ignored");
}

/// Serializes `init_logger`: the first call sets everything up while any
/// concurrent call waits, and every later call only flushes the ring.
static LOGGER_INIT: Once = Once::new();

pub fn init_logger(
    executable_type: &str,
    url: &str,
    release: &str,
    provided_env_log_spec: &str,
    sentry_error_filter: &[&str],
) {
    let mut initialized_now = false;
    // `call_once_force`: an initialization that panicked is run again by
    // the next call instead of poisoning every later one.
    LOGGER_INIT.call_once_force(|_| {
        initialized_now = true;
        init_logger_once(
            executable_type,
            url,
            release,
            provided_env_log_spec,
            sentry_error_filter,
        );
    });
    if !initialized_now {
        eprintln!("Logger already initialized, flushing logs");
        if let Some(logger) = LOGGER.get() {
            logger.flush_logs();
        }
    }
}

/// Backtraces for panics, not for errors. `RUST_BACKTRACE=1` alone also
/// turns on `Backtrace::capture`, which every `anyhow::Error` calls: each
/// error walked the stack and each `{:?}` of one printed an unsymbolized
/// trace into the logs. With `RUST_LIB_BACKTRACE=0` (std's documented split)
/// only panics keep theirs; a user's own `RUST_LIB_BACKTRACE` wins. The panic
/// hook captures with `Backtrace::force_capture` anyway, so the panic
/// artifact, stderr and the Sentry event keep their backtraces.
fn configure_backtraces() {
    std::env::set_var("RUST_BACKTRACE", "1");
    if std::env::var_os("RUST_LIB_BACKTRACE").is_none() {
        std::env::set_var("RUST_LIB_BACKTRACE", "0");
    }
}

/// The platform the log target is chosen for (the Linux app logs to the
/// journal through stdout; the macOS app has no journal to speak of).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogPlatform {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl LogPlatform {
    fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::Other
        }
    }
}

/// What the file log's location is chosen from: the executable's directory,
/// the user's home (`$HOME`: the container on a sandboxed macOS app),
/// Windows' `%APPDATA%`, and `/var/log/edamame` when a daemon could create
/// it (`None` otherwise, and on Windows).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LogPaths {
    pub exe_dir: PathBuf,
    pub home: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub system_log_dir: Option<PathBuf>,
}

/// Where `executable_type` writes its file log and the file stem, or `None`
/// for an executable that logs to stdout only. Pure: every environment
/// fact comes in through `paths`.
///
/// - the daemons (`helper`, `posture`): `/var/log/edamame` when it could be
///   created, else beside the executable; always beside it on Windows;
/// - `cli`: beside the executable, unless installed under `/usr` or `/opt`
///   (always on Windows);
/// - on Windows every other executable (the app, the verbose daemons): the
///   app's `%APPDATA%` directory;
/// - the macOS `app`: `~/Library/Logs/EDAMAME Security` (inside the
///   container on the sandboxed build). The app has no journal: until
///   2.3.2 its log went to stdout alone, which nothing keeps for a GUI
///   application;
/// - everything else: stdout only.
pub(crate) fn file_log_target(
    executable_type: &str,
    is_installed: bool,
    platform: LogPlatform,
    paths: &LogPaths,
) -> Option<(PathBuf, &'static str)> {
    let windows = platform == LogPlatform::Windows;
    match executable_type {
        "helper" | "posture" => {
            let dir = if windows {
                paths.exe_dir.clone()
            } else {
                paths
                    .system_log_dir
                    .clone()
                    .unwrap_or_else(|| paths.exe_dir.clone())
            };
            let stem = if executable_type == "helper" {
                "edamame_helper"
            } else {
                "edamame_posture"
            };
            Some((dir, stem))
        }
        "cli" if windows || !is_installed => Some((paths.exe_dir.clone(), "edamame_cli")),
        "cli" => None,
        _ if windows => paths
            .appdata
            .as_ref()
            .map(|appdata| (appdata.join("com.edamametech/EDAMAME Security"), "edamame")),
        "app" if platform == LogPlatform::MacOs => paths
            .home
            .as_ref()
            .map(|home| (home.join("Library/Logs/EDAMAME Security"), "edamame")),
        _ => None,
    }
}

fn init_logger_once(
    executable_type: &str,
    url: &str,
    release: &str,
    provided_env_log_spec: &str,
    sentry_error_filter: &[&str],
) {
    let logger = LOGGER.get_or_init(|| Arc::new(Logger::new()));

    // Store executable type for panic handler
    let _ = EXECUTABLE_TYPE.set(executable_type.to_string());

    configure_backtraces();

    // Set a panic hook that logs to tracing and stderr (only once to avoid replacement)
    PANIC_HOOK_INIT.call_once(|| {
        std::panic::set_hook(Box::new(|panic_info| {
            let payload = panic_info.payload();
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                *s
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.as_str()
            } else {
                "Box<Any>"
            };
            let location = panic_info
                .location()
                .map(|l| l.to_string())
                .unwrap_or_else(|| "unknown location".to_string());
            let backtrace = std::backtrace::Backtrace::force_capture();

            // Create panic artifact file
            let executable_type = EXECUTABLE_TYPE
                .get()
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            create_panic_artifact(&executable_type, msg, &location, &backtrace);

            // Log to stderr first (safer, less likely to panic)
            eprintln!("PANIC: {} at {}\nBacktrace:\n{}", msg, location, backtrace);

            // Then try to log through tracing (could potentially panic)
            use tracing::error;
            let _ = std::panic::catch_unwind(|| {
                error!(
                    target: PANIC_LOG_TARGET,
                    "panic occurred: {} at {}\nBacktrace:\n{}",
                    msg, location, backtrace
                );
            });
        }));
    });

    if !url.is_empty() {
        init_sentry(url, release);
    }

    let default_log_spec = "info";
    // Set the default log level from the environment variable if provided
    let mut env_log_spec = var("EDAMAME_LOG_LEVEL").unwrap_or(default_log_spec.to_string());
    // Add the provided log level to the env variable log level
    env_log_spec.push_str(format!(",{}", provided_env_log_spec).as_str());

    // Set filter. A malformed `EDAMAME_LOG_LEVEL` (operator-supplied) must NOT
    // abort daemon startup, so fall back to the always-valid default directive
    // on a parse error instead of unwrapping.
    let filter_layer = EnvFilter::try_new(&env_log_spec).unwrap_or_else(|e| {
        eprintln!(
            "EDAMAME_LOG_LEVEL filter '{}' is invalid ({}); falling back to '{}'",
            env_log_spec, e, default_log_spec
        );
        EnvFilter::new(default_log_spec)
    });

    // Check if we are installed in /usr or /opt
    let exe_path = current_exe().unwrap_or_else(|_| PathBuf::from(""));
    let exe_path_str = exe_path.to_str().unwrap_or("");
    let is_installed = exe_path_str.starts_with("/usr") || exe_path_str.starts_with("/opt/");

    // Optional file writer (`file_log_target` says which executables get one
    // and where).
    let log_paths = LogPaths {
        exe_dir: exe_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")),
        home: var("HOME")
            .ok()
            .filter(|h| !h.is_empty())
            .map(PathBuf::from),
        appdata: var("APPDATA")
            .ok()
            .filter(|a| !a.is_empty())
            .map(PathBuf::from),
        system_log_dir: if cfg!(unix) && matches!(executable_type, "helper" | "posture") {
            let preferred = PathBuf::from("/var/log/edamame");
            create_dir_all(&preferred).is_ok().then_some(preferred)
        } else {
            None
        },
    };
    // The retention pass at start, reported once the subscriber is up.
    let mut retention_report = None;
    // A writer exists only where its lines go somewhere: an executable
    // without a file log, or with stdout suppressed, has no layer, no queue
    // and no thread for it (each used to format every line for a sink).
    let file_writer = if let Some((log_dir, basename)) = file_log_target(
        executable_type,
        is_installed,
        LogPlatform::current(),
        &log_paths,
    ) {
        if let Err(e) = create_dir_all(&log_dir) {
            eprintln!(
                "Warning: could not create the log directory {}: {}",
                log_dir.display(),
                e
            );
        }
        // Every run writes files of its own (`{stem}_{pid}.{YYYY-MM-DD}`):
        // the retention pass removes the old ones of every run, now and at
        // every hour (`RetainingAppender`). No `max_log_files`: the
        // appender's pruning matches the prefix, which for pid 4007 takes in
        // pid 40074's files, and it bounds the count, not the size.
        // Only a process that can write the directory prunes it: a posture
        // one-shot run by a user finds root's `/var/log/edamame` but cannot
        // write (or remove) there.
        let pid = std::process::id();
        match RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(format!("{}_{}", basename, pid))
            .build(log_dir.clone())
        {
            Ok(file_appender) => {
                retention_report = Some(retention_pass(&log_dir, basename, pid));
                Some(log_writer(
                    RetainingAppender {
                        inner: file_appender,
                        dir: log_dir.clone(),
                        stem: basename,
                        pid,
                        hour: current_hour(),
                    },
                    &FILE_LOG_LOSSES,
                ))
            }
            Err(e) => {
                eprintln!(
                    "Warning: Failed to initialize rolling file appender in {}: {}. File logging disabled.",
                    log_dir.display(),
                    e
                );
                None
            }
        }
    } else {
        None
    };

    // Suppress stdout for non-verbose daemons and CLI (they use rolling files or are silent).
    // Verbose types (posture_verbose, cli_verbose, app) emit to stdout for
    // service managers (systemd/OpenRC journal) or interactive use.
    let stdout_writer = if matches!(executable_type, "cli" | "helper" | "posture") {
        None
    } else {
        Some(log_writer(io::stdout(), &CONSOLE_LOG_LOSSES))
    };

    let (file_make_writer, file_guard) = file_writer.unzip();
    let (stdout_make_writer, stdout_guard) = stdout_writer.unzip();

    // Register the proper layers based on sentry availability and platform
    if !url.is_empty() {
        #[cfg(feature = "crash-reports")]
        let filter_strings: Vec<String> =
            sentry_error_filter.iter().map(|&s| s.to_string()).collect();
        // The combined layer, not the library's newer one per kind of item: it
        // needs no per-layer filter in the registries below.
        #[cfg(feature = "crash-reports")]
        #[expect(deprecated)]
        let sentry_layer = sentry_tracing::layer().event_filter(move |md| {
            use sentry_tracing::EventFilter;
            if md.target() == PANIC_LOG_TARGET || md.target() == LOCK_DIAGNOSTICS_TARGET {
                // The first is reported by Sentry's panic integration
                // (init_sentry).
                EventFilter::Ignore
            } else if let &Level::ERROR = md.level() {
                if filter_strings
                    .iter()
                    .any(|s| md.target().contains(s) || md.name().contains(s))
                {
                    EventFilter::Ignore
                } else {
                    EventFilter::Event
                }
            } else {
                EventFilter::Ignore
            }
        });
        // `sentry_error_filter` has nothing to filter then.
        #[cfg(not(feature = "crash-reports"))]
        let sentry_layer = {
            let _ = sentry_error_filter;
            tracing_subscriber::layer::Identity::new()
        };
        if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                if !matches!(executable_type, "helper") && !matches!(executable_type, "cli") {
                    #[cfg(feature = "tokio-console")]
                    match tracing_subscriber::registry()
                        .with(filter_layer)
                        .with(file_make_writer.clone().map(log_layer))
                        .with(logger.memory_layer())
                        .with(sentry_layer)
                        // Must be here when using sentry
                        .with(stdout_make_writer.clone().map(log_layer))
                        .with(console_subscriber::spawn())
                        .with(RedactionCacheReset)
                        .try_init()
                    {
                        Ok(_) => {}
                        Err(e) => eprintln!("Logger initialization failed: {}", e),
                    }
                    #[cfg(not(feature = "tokio-console"))]
                    match tracing_subscriber::registry()
                        .with(filter_layer)
                        .with(file_make_writer.clone().map(log_layer))
                        .with(logger.memory_layer())
                        .with(sentry_layer)
                        // Must be here when using sentry
                        .with(stdout_make_writer.clone().map(log_layer))
                        .with(RedactionCacheReset)
                        .try_init()
                    {
                        Ok(_) => {}
                        Err(e) => eprintln!("Logger initialization failed: {}", e),
                    }
                } else {
                    // Tokio Console
                    #[cfg(feature = "tokio-console")]
                    match tracing_subscriber::registry()
                        .with(filter_layer)
                        .with(file_make_writer.clone().map(log_layer))
                        .with(logger.memory_layer())
                        .with(sentry_layer)
                        // Must be here when using sentry
                        .with(stdout_make_writer.clone().map(log_layer))
                        // Use console layer for edamame_helper
                        .with(console_subscriber::spawn())
                        .with(RedactionCacheReset)
                        .try_init()
                    {
                        Ok(_) => {}
                        Err(e) => {
                            eprintln!("Logger initialization with tokio console failed: {}", e)
                        }
                    }
                    #[cfg(not(feature = "tokio-console"))]
                    match tracing_subscriber::registry()
                        .with(filter_layer)
                        .with(file_make_writer.clone().map(log_layer))
                        .with(logger.memory_layer())
                        .with(sentry_layer)
                        // Must be here when using sentry
                        .with(stdout_make_writer.clone().map(log_layer))
                        .with(RedactionCacheReset)
                        .try_init()
                    {
                        Ok(_) => {}
                        Err(e) => eprintln!("Logger initialization failed: {}", e),
                    }
                }
            }
        } else if cfg!(target_os = "android") {
            #[cfg(target_os = "android")]
            {
                let android_layer = tracing_android::layer("edamametech.edamame").unwrap();

                match tracing_subscriber::registry()
                    .with(filter_layer)
                    .with(stdout_make_writer.clone().map(log_layer))
                    .with(logger.memory_layer())
                    .with(sentry_layer)
                    .with(android_layer)
                    .with(RedactionCacheReset)
                    .try_init()
                {
                    Ok(_) => {}
                    Err(e) => eprintln!("Logger initialization failed: {}", e),
                }
            }
        } else if cfg!(target_os = "windows") {
            // Windows
            match tracing_subscriber::registry()
                .with(filter_layer)
                .with(file_make_writer.clone().map(log_layer))
                .with(logger.memory_layer())
                .with(sentry_layer)
                // Must be here when using sentry
                .with(stdout_make_writer.clone().map(log_layer))
                .with(RedactionCacheReset)
                .try_init()
            {
                Ok(_) => {}
                Err(e) => eprintln!("Logger initialization failed: {}", e),
            }
        } else {
            // Linux
            match tracing_subscriber::registry()
                .with(filter_layer)
                .with(file_make_writer.clone().map(log_layer))
                .with(logger.memory_layer())
                .with(sentry_layer)
                // Must be here when using sentry
                .with(stdout_make_writer.clone().map(log_layer))
                .with(RedactionCacheReset)
                .try_init()
            {
                Ok(_) => {}
                Err(e) => eprintln!("Logger initialization failed: {}", e),
            }
        }
    } else {
        // Without sentry
        if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                if !matches!(executable_type, "helper") && !matches!(executable_type, "cli") {
                    match tracing_subscriber::registry()
                        .with(filter_layer)
                        .with(stdout_make_writer.clone().map(log_layer))
                        .with(file_make_writer.clone().map(log_layer))
                        .with(logger.memory_layer())
                        .with(RedactionCacheReset)
                        .try_init()
                    {
                        Ok(_) => {}
                        Err(e) => eprintln!("Logger initialization failed: {}", e),
                    }
                } else {
                    match tracing_subscriber::registry()
                        .with(filter_layer)
                        .with(stdout_make_writer.clone().map(log_layer))
                        .with(file_make_writer.clone().map(log_layer))
                        .with(logger.memory_layer())
                        .with(RedactionCacheReset)
                        .try_init()
                    {
                        Ok(_) => {}
                        Err(e) => eprintln!("Logger initialization failed: {}", e),
                    }
                }
            }
        } else if cfg!(target_os = "android") {
            #[cfg(target_os = "android")]
            {
                let android_layer = tracing_android::layer("edamametech.edamame").unwrap();

                match tracing_subscriber::registry()
                    .with(filter_layer)
                    .with(stdout_make_writer.clone().map(log_layer))
                    .with(logger.memory_layer())
                    .with(android_layer)
                    .with(RedactionCacheReset)
                    .try_init()
                {
                    Ok(_) => {}
                    Err(e) => eprintln!("Logger initialization failed: {}", e),
                }
            }
        } else if cfg!(target_os = "windows") {
            // Windows
            match tracing_subscriber::registry()
                .with(filter_layer)
                .with(stdout_make_writer.clone().map(log_layer))
                .with(file_make_writer.clone().map(log_layer))
                .with(logger.memory_layer())
                .with(RedactionCacheReset)
                .try_init()
            {
                Ok(_) => {}
                Err(e) => eprintln!("Logger initialization failed: {}", e),
            }
        } else {
            // Linux
            match tracing_subscriber::registry()
                .with(filter_layer)
                .with(stdout_make_writer.clone().map(log_layer))
                .with(file_make_writer.clone().map(log_layer))
                .with(logger.memory_layer())
                .with(RedactionCacheReset)
                .try_init()
            {
                Ok(_) => {}
                Err(e) => eprintln!("Logger initialization failed: {}", e),
            }
        }
    }

    forget(stdout_guard);
    forget(file_guard);

    if let Some(report) = retention_report {
        report_retention(&report);
    }
}

/// The entries logged since the previous call by any caller, as text,
/// newest first. Deprecated: the cursor is one for the whole process, so two
/// readers take lines from each other. Use [`get_logs_since`]. Kept through
/// 2.x, removed in the next major.
pub fn get_new_logs() -> String {
    LOGGER
        .get()
        .map(|logger| logger.get_new_logs())
        .unwrap_or_default()
}

/// Every entry the ring holds, as text, newest first, each line after a
/// newline. Moves no cursor (posture's `background-logs`, feedback reports).
pub fn get_all_logs() -> String {
    LOGGER
        .get()
        .map(|logger| logger.get_all_logs())
        .unwrap_or_default()
}

/// The ring's entries from `cursor` on, oldest first, and the cursor to pass
/// next time (see [`LogBatch`]). The cursor is the caller's: two callers
/// never take lines from each other, and asking again with the same cursor
/// returns the same lines (plus any logged since). Pass 0 for everything the
/// ring holds; read from 0 again when `instance` changes. Without a logger:
/// nothing, the cursor unchanged, an empty instance.
pub fn get_logs_since(cursor: u64) -> LogBatch {
    LOGGER
        .get()
        .map(|logger| logger.get_logs_since(cursor))
        .unwrap_or(LogBatch {
            cursor,
            entries: Vec::new(),
            dropped: 0,
            instance: String::new(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::{debug, error, info, trace, warn};

    fn paths() -> LogPaths {
        LogPaths {
            exe_dir: PathBuf::from("/opt/edamame/bin"),
            home: Some(PathBuf::from("/Users/u")),
            appdata: Some(PathBuf::from(r"C:\Users\u\AppData\Roaming")),
            system_log_dir: Some(PathBuf::from("/var/log/edamame")),
        }
    }

    #[test]
    fn daemons_log_to_the_system_directory_or_beside_the_executable() {
        let p = paths();
        for platform in [LogPlatform::MacOs, LogPlatform::Linux] {
            assert_eq!(
                file_log_target("helper", true, platform, &p),
                Some((PathBuf::from("/var/log/edamame"), "edamame_helper"))
            );
            assert_eq!(
                file_log_target("posture", false, platform, &p),
                Some((PathBuf::from("/var/log/edamame"), "edamame_posture"))
            );
        }
        let no_system = LogPaths {
            system_log_dir: None,
            ..paths()
        };
        assert_eq!(
            file_log_target("posture", true, LogPlatform::Linux, &no_system),
            Some((PathBuf::from("/opt/edamame/bin"), "edamame_posture"))
        );
        assert_eq!(
            file_log_target("helper", true, LogPlatform::Windows, &p),
            Some((PathBuf::from("/opt/edamame/bin"), "edamame_helper"))
        );
    }

    #[test]
    fn the_cli_logs_beside_itself_unless_installed() {
        let p = paths();
        assert_eq!(
            file_log_target("cli", false, LogPlatform::MacOs, &p),
            Some((PathBuf::from("/opt/edamame/bin"), "edamame_cli"))
        );
        assert_eq!(file_log_target("cli", true, LogPlatform::Linux, &p), None);
        assert_eq!(
            file_log_target("cli", true, LogPlatform::Windows, &p),
            Some((PathBuf::from("/opt/edamame/bin"), "edamame_cli"))
        );
        // The verbose CLI logs to stdout (a file on Windows, as every
        // executable there).
        assert_eq!(
            file_log_target("cli_verbose", false, LogPlatform::Linux, &p),
            None
        );
    }

    #[test]
    fn the_app_logs_to_its_container_on_macos_and_appdata_on_windows() {
        let p = paths();
        assert_eq!(
            file_log_target("app", false, LogPlatform::MacOs, &p),
            Some((
                PathBuf::from("/Users/u/Library/Logs/EDAMAME Security"),
                "edamame"
            ))
        );
        assert_eq!(
            file_log_target("app", false, LogPlatform::Windows, &p),
            Some((
                PathBuf::from(r"C:\Users\u\AppData\Roaming")
                    .join("com.edamametech/EDAMAME Security"),
                "edamame"
            ))
        );
        assert_eq!(
            file_log_target("posture_verbose", false, LogPlatform::Windows, &p),
            Some((
                PathBuf::from(r"C:\Users\u\AppData\Roaming")
                    .join("com.edamametech/EDAMAME Security"),
                "edamame"
            ))
        );
        // The Linux app logs to the journal through stdout.
        assert_eq!(file_log_target("app", false, LogPlatform::Linux, &p), None);
        assert_eq!(
            file_log_target("posture_verbose", false, LogPlatform::MacOs, &p),
            None
        );
        // Without a home or an APPDATA there is nowhere to write: stdout only.
        let bare = LogPaths {
            home: None,
            appdata: None,
            ..paths()
        };
        assert_eq!(
            file_log_target("app", false, LogPlatform::MacOs, &bare),
            None
        );
        assert_eq!(
            file_log_target("app", false, LogPlatform::Windows, &bare),
            None
        );
    }

    /// The appender runs a retention pass when the hour changes (the daily
    /// roll is one), not on every line, and its own file of the day stays.
    #[test]
    fn the_file_log_prunes_old_runs_when_the_hour_changes() {
        use std::fs::{self, FileTimes};

        let dir = std::env::temp_dir().join(format!("edamame_retaining_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("edamame_test_1.2026-01-01");
        File::create(&stale)
            .unwrap()
            .set_times(
                FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(30 * 86_400)),
            )
            .unwrap();
        let pid = std::process::id();
        let inner = RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(format!("edamame_test_{}", pid))
            .build(&dir)
            .unwrap();
        let mut appender = RetainingAppender {
            inner,
            dir: dir.clone(),
            stem: "edamame_test",
            pid,
            hour: current_hour(),
        };

        appender.write_all(b"within the hour\n").unwrap();
        assert!(stale.exists(), "no pass within the hour");

        appender.hour -= 1;
        appender.write_all(b"the next hour\n").unwrap();
        assert!(!stale.exists(), "the pass at the hour change");
        assert_eq!(appender.hour, current_hour());
        let own = dir.join(format!(
            "edamame_test_{}.{}",
            pid,
            Utc::now().format("%Y-%m-%d")
        ));
        assert!(own.exists(), "the own file of the day stays");

        let _ = fs::remove_dir_all(&dir);
    }

    fn entry(message: &str) -> LogEntry {
        LogEntry {
            ts: "2026-11-12T10:00:00.000001Z".to_string(),
            level: "INFO".to_string(),
            target: "edamame_test".to_string(),
            message: message.to_string(),
        }
    }

    fn messages(entries: &[LogEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.message.as_str()).collect()
    }

    #[test]
    fn test_logger_functionality() {
        init_logger("cli", "", "", "", &[]);

        let start = get_logs_since(u64::MAX).cursor;
        info!("New log entry");
        let new_logs = get_new_logs();
        assert!(new_logs.contains("New log entry"));

        info!("First log entry");
        info!("Second log entry");
        let all = get_all_logs();
        assert!(all.starts_with('\n'));
        let first = all.find("First log entry").unwrap();
        let second = all.find("Second log entry").unwrap();
        assert!(second < first, "the text form is newest first");
        assert!(all.contains(" INFO edamame_foundation::logger::tests: Second log entry"));

        info!("This is an info log");
        error!("This is an error log");
        warn!("This is a warn log");
        debug!("This is a debug log");
        trace!("This is a trace log");
        let batch = get_logs_since(0);
        let since_start: Vec<_> = batch
            .entries
            .iter()
            .filter(|e| e.target == "edamame_foundation::logger::tests")
            .map(|e| (e.level.as_str(), e.message.as_str()))
            .collect();
        for expected in [
            ("INFO", "This is an info log"),
            ("ERROR", "This is an error log"),
            ("WARN", "This is a warn log"),
        ] {
            assert!(since_start.contains(&expected), "{since_start:?}");
        }
        assert!(batch.cursor > start);
        // The legacy cursor does not move the caller's.
        let again = get_logs_since(start);
        assert!(again.entries.iter().any(|e| e.message == "First log entry"));
    }

    #[test]
    fn a_cursor_is_the_callers_own() {
        let ring = MemoryWriterData::new();
        ring.push(entry("one"));
        ring.push(entry("two"));
        let (cursor, entries, dropped) = ring.since(0);
        assert_eq!(
            (cursor, messages(&entries), dropped),
            (2, vec!["one", "two"], 0)
        );
        // Asking again is harmless: same lines, then only the new ones.
        assert_eq!(messages(&ring.since(0).1), vec!["one", "two"]);
        ring.push(entry("three"));
        let (cursor, entries, _) = ring.since(cursor);
        assert_eq!((cursor, messages(&entries)), (3, vec!["three"]));
        assert!(ring.since(cursor).1.is_empty());
        // The legacy call takes from its own cursor and leaves this one be.
        assert_eq!(messages(&ring.take_new()), vec!["three", "two", "one"]);
        assert!(ring.take_new().is_empty());
        assert_eq!(messages(&ring.since(1).1), vec!["two", "three"]);
    }

    #[test]
    fn an_overflow_is_counted_not_silent() {
        let ring = MemoryWriterData::new();
        for i in 0..MAX_LOG_LINES + 5 {
            ring.push(entry(&i.to_string()));
        }
        let (cursor, entries, dropped) = ring.since(0);
        assert_eq!(cursor, MAX_LOG_LINES + 5);
        assert_eq!(entries.len(), MAX_LOG_LINES);
        assert_eq!(entries[0].message, "5");
        assert_eq!(dropped, 5);
        let (_, entries, dropped) = ring.since(3);
        assert_eq!((entries.len(), dropped), (MAX_LOG_LINES, 2));
        assert_eq!(ring.all().len(), MAX_LOG_LINES);
    }

    #[test]
    fn a_line_being_written_is_served_by_the_next_read_not_skipped() {
        let ring = MemoryWriterData::new();
        ring.push(entry("before"));
        // A writer claimed index 1 and has not stored it yet.
        let claimed = ring.next.fetch_add(1, Ordering::AcqRel);
        ring.push(entry("after"));
        let (cursor, entries, dropped) = ring.since(0);
        assert_eq!(
            (cursor, messages(&entries), dropped),
            (1, vec!["before"], 0)
        );
        // The legacy cursor stops there too.
        assert_eq!(messages(&ring.take_new()), vec!["before"]);
        ring.slots[claimed % MAX_LOG_LINES].store(Some(Arc::new(RingSlot {
            index: claimed,
            entry: entry("late"),
        })));
        let (cursor, entries, _) = ring.since(cursor);
        assert_eq!((cursor, messages(&entries)), (3, vec!["late", "after"]));
        assert_eq!(messages(&ring.take_new()), vec!["after", "late"]);
    }

    #[test]
    fn a_slot_still_holding_the_previous_lap_is_not_served_as_the_new_line() {
        let ring = MemoryWriterData::new();
        for i in 0..MAX_LOG_LINES {
            ring.push(entry(&i.to_string()));
        }
        // Index MAX_LOG_LINES is claimed; its slot still holds index 0.
        ring.next.fetch_add(1, Ordering::AcqRel);
        let (cursor, entries, _) = ring.since(MAX_LOG_LINES - 1);
        assert_eq!((cursor, messages(&entries)), (MAX_LOG_LINES, vec!["19999"]));
        assert!(!ring.all().iter().any(|e| e.message == "0"));
    }

    #[test]
    fn a_stalled_writer_stops_readers_only_up_to_the_margin() {
        let ring = MemoryWriterData::new();
        ring.push(entry("before"));
        // A writer claimed index 1 and never stores it.
        ring.next.fetch_add(1, Ordering::AcqRel);
        for i in 0..STALL_MARGIN - 1 {
            ring.push(entry(&format!("after {i}")));
        }
        // Exactly the margin behind the end: still waited for.
        let (cursor, entries, dropped) = ring.since(0);
        assert_eq!((cursor, entries.len(), dropped), (1, 1, 0));
        // One more entry and it is given up on: counted, and the read goes on.
        ring.push(entry("last"));
        let (cursor, entries, dropped) = ring.since(0);
        assert_eq!(cursor, STALL_MARGIN + 2);
        assert_eq!(dropped, 1);
        assert_eq!(entries.len(), STALL_MARGIN + 1);
        assert_eq!(entries.last().unwrap().message, "last");
        // The legacy cursor goes on too.
        assert_eq!(ring.take_new().len(), STALL_MARGIN + 1);
    }

    #[test]
    fn a_late_store_never_replaces_a_newer_lap() {
        let ring = MemoryWriterData::new();
        // A writer claims index 0 and is preempted for a whole lap.
        let claimed = ring.next.fetch_add(1, Ordering::AcqRel);
        for i in 1..=MAX_LOG_LINES {
            ring.push(entry(&i.to_string()));
        }
        // Its store lands at last, on the slot that now holds the next lap.
        ring.store(Arc::new(RingSlot {
            index: claimed,
            entry: entry("late"),
        }));
        let newest = MAX_LOG_LINES;
        let (cursor, entries, _) = ring.since(newest);
        assert_eq!(cursor, newest + 1);
        assert_eq!(messages(&entries), vec![newest.to_string().as_str()]);
        assert!(!ring.all().iter().any(|e| e.message == "late"));
    }

    #[test]
    fn every_answer_names_the_ring_it_comes_from() {
        let first = Logger::new();
        let second = Logger::new();
        let a = first.get_logs_since(0).instance;
        assert_eq!(a.len(), 32, "{a}");
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()), "{a}");
        assert_eq!(first.get_logs_since(5).instance, a);
        // Another process (another logger): another instance.
        assert_ne!(second.get_logs_since(0).instance, a);
    }

    #[test]
    fn a_cursor_from_a_previous_process_reads_from_the_oldest_line() {
        let ring = MemoryWriterData::new();
        ring.push(entry("fresh"));
        let (cursor, entries, dropped) = ring.since(5_000);
        assert_eq!((cursor, messages(&entries), dropped), (1, vec!["fresh"], 0));
    }

    #[test]
    fn a_flush_forgets_the_lines_before_it() {
        let ring = MemoryWriterData::new();
        ring.push(entry("old"));
        ring.flush();
        assert!(ring.is_empty());
        ring.push(entry("new"));
        let (cursor, entries, dropped) = ring.since(0);
        assert_eq!((cursor, messages(&entries), dropped), (2, vec!["new"], 1));
        assert!(messages(&ring.take_new()) == vec!["new"]);
    }

    /// Emits through a subscriber whose only layer is a ring's.
    fn logged(emit: impl FnOnce()) -> Vec<LogEntry> {
        let logger = Logger::new();
        let subscriber = tracing_subscriber::registry().with(logger.memory_layer());
        tracing::subscriber::with_default(subscriber, emit);
        logger.get_logs_since(0).entries
    }

    #[test]
    fn the_ring_keeps_level_target_and_the_whole_message() {
        let entries = logged(|| {
            warn!(target: "edamame_core::x", "first line\nsecond line");
            info!(count = 3, "with a field");
        });
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].level, "WARN");
        assert_eq!(entries[0].target, "edamame_core::x");
        assert_eq!(entries[0].message, "first line\nsecond line");
        assert_eq!(entries[1].message, "with a field count=3");
        assert!(entries[1].ts.ends_with('Z') && entries[1].ts.len() == 27);
        assert_eq!(
            entries[0].to_line(),
            format!(
                "{}  WARN edamame_core::x: first line\nsecond line",
                entries[0].ts
            )
        );
    }

    #[test]
    fn the_ring_shows_the_span_context() {
        let entries = logged(|| {
            let span = tracing::info_span!("probe", host = "h1");
            let _guard = span.enter();
            info!("inside");
        });
        assert_eq!(entries[0].message, "probe{host=\"h1\"}: inside");
    }

    #[test]
    fn the_ring_is_redacted_in_every_build_and_never_painted() {
        // Tests are a debug build: until 2.3.3 the ring kept raw lines there.
        let token = format!("{}:AA{}", "4".repeat(9), "q".repeat(16) + &"Z".repeat(17));
        let entries = logged(|| {
            warn!(
                "Telegram polling failed: error sending request for url (https://api.telegram.org/bot{token}/getUpdates)"
            );
            info!(pin = "482913", "connected");
            info!("escape \x1b[31m in a message");
        });
        let text: Vec<String> = entries.iter().map(LogEntry::to_line).collect();
        let joined = text.join("\n");
        assert!(!joined.contains(&token), "{joined}");
        assert!(joined.contains("/bot[REDACTED]/getUpdates"), "{joined}");
        // A structured field is redacted: no colour code splits its name
        // from its value.
        assert!(!joined.contains("482913"), "{joined}");
        assert!(!joined.contains('\x1b'), "{joined}");
    }

    /// A sink for a log layer: its bytes over a channel, no lock to hold.
    #[derive(Clone)]
    struct Sink(std::sync::mpsc::Sender<Vec<u8>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .send(buf.to_vec())
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn sink() -> (
        impl for<'w> MakeWriter<'w> + 'static,
        std::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        let (sender, received) = std::sync::mpsc::channel::<Vec<u8>>();
        let sink = Sink(sender);
        (move || sink.clone(), received)
    }

    fn written(received: &std::sync::mpsc::Receiver<Vec<u8>>) -> String {
        String::from_utf8(received.try_iter().flatten().collect()).unwrap()
    }

    /// The file and console layers redact in every build, this test's debug
    /// build included: a URL's password, a GitHub token and a client's
    /// password never reach the file as written; a structured field is
    /// redacted, and no colour code is written.
    #[test]
    fn the_file_writer_redacts_in_every_build() {
        let token = format!("ghp_{}", "FAKE".repeat(9));
        let (make, received) = sink();
        let subscriber = tracing_subscriber::registry()
            .with(log_layer(make))
            .with(RedactionCacheReset);
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("fetch", url = "https://dev:S3CRET-FAKE-0123456789@h/x");
            let _guard = span.enter();
            tracing::debug!(
                "cached l7 for https://dev:S3CRET-FAKE-0123456789@github.com/acme/app {} \
                 then mysql -uroot -pS3CRET-FAKE prod",
                token
            );
            tracing::info!(pin = "482913", "connected");
        });
        let written = written(&received);
        assert!(written.contains("cached l7 for https://dev:"), "{written}");
        assert!(written.contains("@github.com/acme/app"), "{written}");
        assert!(written.contains("mysql -uroot -p"), "{written}");
        assert!(written.contains("fetch{url="), "{written}");
        assert!(!written.contains("S3CRET-FAKE"), "{written}");
        assert!(!written.contains(&token), "{written}");
        assert!(!written.contains("482913"), "{written}");
        assert!(!written.contains('\x1b'), "{written}");
        assert!(written.ends_with('\n'), "{written}");
    }

    /// One event written by the ring, the file and the console layers is
    /// redacted once, and each of the three carries the redaction.
    #[test]
    fn an_event_is_redacted_once_for_every_layer() {
        let logger = Logger::new();
        let (file, file_received) = sink();
        let (console, console_received) = sink();
        let subscriber = tracing_subscriber::registry()
            .with(log_layer(file))
            .with(logger.memory_layer())
            .with(log_layer(console))
            .with(RedactionCacheReset);
        let before = FIELD_REDACTIONS.with(std::cell::Cell::get);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("then mysql -uroot -pS3CRET-FAKE prod via https://u:S3CRET-FAKE@h/x");
        });
        assert_eq!(FIELD_REDACTIONS.with(std::cell::Cell::get) - before, 1);
        let ring = logger.get_all_logs();
        for (label, text) in [
            ("file", written(&file_received)),
            ("console", written(&console_received)),
            ("ring", ring),
        ] {
            assert!(text.contains("mysql -uroot -p"), "{label}: {text}");
            assert!(!text.contains("S3CRET-FAKE"), "{label}: {text}");
        }
        // Emptied after the event: a long line is not kept.
        LAST_FIELD_REDACTION.with(|cache| assert!(cache.borrow().0.is_empty()));
    }

    /// Every file and console layer the logger builds goes through
    /// [`log_layer`]: a `fmt::layer()` built anywhere else would write its
    /// fields raw.
    #[test]
    fn every_log_layer_is_built_by_log_layer() {
        // Git may check the file out with Windows line endings.
        let source = include_str!("logger.rs").replace("\r\n", "\n");
        let production = source.split("#[cfg(test)]\nmod tests").next().unwrap();
        let built = production.matches(&format!("{}::layer()", "fmt")).count();
        assert_eq!(built, 1, "fmt::layer() outside log_layer");
        let chains = production.matches(".try_init()").count();
        let reset = production.matches(".with(RedactionCacheReset)").count();
        assert!(chains > 0);
        assert_eq!(chains, reset, "a log chain without RedactionCacheReset");
    }

    /// Every file and console writer the logger starts goes through
    /// [`log_writer`], which bounds its queue, and none is started for a
    /// sink: a writer built anywhere else would hold tracing-appender's
    /// default queue (4 MB) for the process's life.
    #[test]
    fn every_log_writer_is_bounded_and_none_writes_to_a_sink() {
        // Git may check the file out with Windows line endings.
        let source = include_str!("logger.rs").replace("\r\n", "\n");
        let production = source.split("#[cfg(test)]\nmod tests").next().unwrap();
        let builders = production
            .matches(&format!("{}::default()", "NonBlockingBuilder"))
            .count();
        assert_eq!(builders, 1, "a writer built outside log_writer");
        for unbounded in [
            format!("{}::new(", "NonBlocking"),
            format!("{}(", "non_blocking"),
            format!("io::{}()", "sink"),
        ] {
            assert!(
                !production.contains(&unbounded),
                "{unbounded} in the logger"
            );
        }
    }

    /// A writer that takes its lines only once it is let through, and says
    /// when it holds the first.
    struct Gated {
        reached: std::sync::mpsc::Sender<()>,
        let_through: std::sync::mpsc::Receiver<()>,
        written: Arc<AtomicUsize>,
        open: bool,
    }

    impl Write for Gated {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.open {
                let _ = self.reached.send(());
                let _ = self.let_through.recv();
                self.open = true;
            }
            self.written.fetch_add(1, Ordering::Relaxed);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What a writer loses while its queue is full: the lines logged then,
    /// and it counts them. The thread that logs does not wait for the
    /// writing, and every line taken before is written once the writing
    /// resumes.
    #[test]
    fn a_full_writer_queue_drops_the_new_lines_and_never_holds_the_logging_thread() {
        let (reached, at_the_writer) = std::sync::mpsc::channel();
        let (let_through, gate) = std::sync::mpsc::channel();
        let written = Arc::new(AtomicUsize::new(0));
        let losses: &'static WriterLosses = Box::leak(Box::new(WriterLosses::new()));
        let (writer, guard) = log_writer(
            Gated {
                reached,
                let_through: gate,
                written: written.clone(),
                open: false,
            },
            losses,
        );

        // The writing thread holds the first line and does not return.
        writer.make_writer().write_all(b"first\n").unwrap();
        at_the_writer
            .recv_timeout(Duration::from_secs(10))
            .expect("the writing thread took the first line");

        // The queue takes what it was sized for, and no more.
        let beyond = 1_000;
        let started = Instant::now();
        for _ in 0..LOG_WRITER_QUEUE_LINES + beyond {
            writer.make_writer().write_all(b"line\n").unwrap();
        }
        let logged_in = started.elapsed();
        assert_eq!(losses.lines(), beyond as u64);
        assert!(
            logged_in < Duration::from_secs(5),
            "logging waited for the writer: {logged_in:?}"
        );

        // Writing resumes: everything the queue took is written, and one
        // note of what it lost.
        let_through.send(()).unwrap();
        let taken = 1 + LOG_WRITER_QUEUE_LINES + 1;
        let deadline = Instant::now() + Duration::from_secs(20);
        while written.load(Ordering::Relaxed) < taken && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(written.load(Ordering::Relaxed), taken);
        drop(guard);
    }

    /// An output that keeps what it is given and refuses it while told to.
    struct Kept {
        text: Vec<u8>,
        full: bool,
    }

    impl Write for Kept {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.full {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            self.text.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A log that lost lines says so where they are missing, with their
    /// count, and once: a full disk is told when the log can be written
    /// again.
    #[test]
    fn a_log_says_how_many_lines_it_lost() {
        let losses: &'static WriterLosses = Box::leak(Box::new(WriterLosses::new()));
        let mut log = NotingLosses {
            inner: Kept {
                text: Vec::new(),
                full: false,
            },
            losses,
            noted: 0,
            tried: None,
        };
        log.write_all(b"one\n").unwrap();
        log.inner.full = true;
        assert!(log.write_all(b"two\n").is_err());
        assert!(log.write_all(b"three\n").is_err());
        assert_eq!(losses.lines(), 2);

        log.inner.full = false;
        // The note was tried while the disk was full: it is due again later.
        log.tried = None;
        log.write_all(b"four\n").unwrap();
        log.write_all(b"five\n").unwrap();
        let text = String::from_utf8(log.inner.text.clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!((lines[0], lines[2], lines[3]), ("one", "four", "five"));
        assert!(
            lines[1].contains(" WARN ") && lines[1].contains(": 2 log line(s) were lost"),
            "{text}"
        );

        // More are lost within the interval: told after it, with the total.
        losses.refused.fetch_add(3, Ordering::Relaxed);
        log.write_all(b"six\n").unwrap();
        log.tried = None;
        log.write_all(b"seven\n").unwrap();
        let text = String::from_utf8(log.inner.text.clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 7, "{text}");
        assert!(
            lines[5].contains(": 3 log line(s) were lost")
                && lines[5].contains("5 since the start"),
            "{text}"
        );
    }

    /// The layer of a writer the executable does not have.
    fn absent<S>() -> Option<fmt::Layer<S, RedactingFields, fmt::format::Format, NonBlocking>>
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        None::<NonBlocking>.map(log_layer)
    }

    /// One line at info and one at debug through `subscriber`.
    fn log_at_info_and_debug(subscriber: impl tracing::Subscriber + Send + Sync + 'static) {
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("one line at info");
            tracing::debug!("one line at debug");
        });
    }

    /// `text` holds the info line, and the debug line when `level` lets it
    /// through.
    fn assert_lines_of(level: &str, label: &str, text: &str) {
        assert!(text.contains("one line at info"), "{level} {label}: {text}");
        assert_eq!(
            text.contains("one line at debug"),
            level == "debug",
            "{level} {label}: {text}"
        );
    }

    /// An executable that has no file log, or logs nothing to stdout, has no
    /// layer for it. An absent layer changes nothing for the others: they
    /// get the lines of the levels the filter lets through, in each order
    /// the logger chains them.
    #[test]
    fn an_absent_writer_leaves_the_other_layers_their_lines() {
        for level in ["info", "debug"] {
            // No file, the console after the ring (the verbose daemons).
            let logger = Logger::new();
            let (console, console_received) = sink();
            log_at_info_and_debug(
                tracing_subscriber::registry()
                    .with(EnvFilter::new(level))
                    .with(absent())
                    .with(logger.memory_layer())
                    .with(Some(log_layer(console)))
                    .with(RedactionCacheReset),
            );
            assert_lines_of(level, "console", &written(&console_received));
            assert_lines_of(level, "ring", &logger.get_all_logs());

            // No console, the file before the ring (a daemon, with reports).
            let logger = Logger::new();
            let (file, file_received) = sink();
            log_at_info_and_debug(
                tracing_subscriber::registry()
                    .with(EnvFilter::new(level))
                    .with(Some(log_layer(file)))
                    .with(logger.memory_layer())
                    .with(absent())
                    .with(RedactionCacheReset),
            );
            assert_lines_of(level, "file", &written(&file_received));
            assert_lines_of(level, "ring", &logger.get_all_logs());

            // No console, then the file (a daemon, without reports).
            let logger = Logger::new();
            let (file, file_received) = sink();
            log_at_info_and_debug(
                tracing_subscriber::registry()
                    .with(EnvFilter::new(level))
                    .with(absent())
                    .with(Some(log_layer(file)))
                    .with(logger.memory_layer())
                    .with(RedactionCacheReset),
            );
            assert_lines_of(level, "file", &written(&file_received));
            assert_lines_of(level, "ring", &logger.get_all_logs());

            // Neither: the ring alone.
            let logger = Logger::new();
            log_at_info_and_debug(
                tracing_subscriber::registry()
                    .with(EnvFilter::new(level))
                    .with(absent())
                    .with(logger.memory_layer())
                    .with(absent())
                    .with(RedactionCacheReset),
            );
            assert_lines_of(level, "ring", &logger.get_all_logs());
        }
    }

    #[test]
    fn test_sanitize_keywords() {
        let test_log = r#"{"id": "12345", "password": "secret"}"#;
        let sanitized_log = sanitize_keywords(test_log, &["id", "password"]);
        assert_eq!(sanitized_log, r#"{"id": "*****", "password": "******"}"#);
    }

    #[test]
    fn test_sanitize_keywords_masks_compound_secret_names() {
        let log = r#"{"edamame_api_key": "edm_abc123", "mcp_psk": "0123456789abcdef", "oauth_refresh_token": "rt-xyz", "client_secret": "s3"}"#;
        let sanitized = sanitize_keywords(log, &[]);
        for secret in ["edm_abc123", "0123456789abcdef", "rt-xyz", "\"s3\""] {
            assert!(!sanitized.contains(secret), "{secret} leaked: {sanitized}");
        }
        assert!(
            sanitized.contains(r#""edamame_api_key": "**********""#),
            "{sanitized}"
        );
    }

    #[test]
    fn test_sanitize_keywords_masks_json_escaped_values() {
        let log = r#"args: ["{\"pin\":\"123456\",\"api_key\":\"edm_secret\"}"]"#;
        let sanitized = sanitize_keywords(log, &[]);
        assert!(!sanitized.contains("123456"), "{sanitized}");
        assert!(!sanitized.contains("edm_secret"), "{sanitized}");
        assert!(sanitized.contains(r#"\"pin\":\"******\""#), "{sanitized}");
    }

    #[test]
    fn test_sanitize_keywords_masks_plain_values() {
        let log = r#"{"password": "hunter2", "client_secret": "p\"w", "user": "bob"}"#;
        assert_eq!(
            sanitize_keywords(log, &[]),
            r#"{"password": "*******", "client_secret": "****", "user": "bob"}"#
        );
    }

    #[test]
    fn test_sanitize_keywords_masks_values_holding_a_backslash() {
        // A JSON-escaped backslash, then a lone one.
        let log = r#"{"password": "a\\b", "user": "bob"} password: "c\d""#;
        assert_eq!(
            sanitize_keywords(log, &[]),
            r#"{"password": "****", "user": "bob"} password: "***""#
        );
        // A bare value keeps everything after its backslash masked too.
        assert_eq!(
            sanitize_keywords(r#"login password=abc\def user=bob"#, &[]),
            r#"login password=******* user=bob"#
        );
    }

    #[test]
    fn test_sanitize_keywords_masks_a_pem_value_whole() {
        let pem =
            r#"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----\n"#;
        let log = format!(r#"{{"private_key": "{pem}", "kid": "k1"}}"#);
        let sanitized = sanitize_keywords(&log, &[]);
        // The PEM shape goes first, then the named field masks what is left
        // of the value: nothing of the key survives, the neighbour does.
        assert!(!sanitized.contains("MIIE"), "{sanitized}");
        assert!(!sanitized.contains("BEGIN"), "{sanitized}");
        assert!(sanitized.ends_with(r#"", "kid": "k1"}"#), "{sanitized}");
        let value = sanitized
            .strip_prefix(r#"{"private_key": ""#)
            .and_then(|rest| rest.split('"').next())
            .unwrap();
        assert!(
            !value.is_empty() && value.chars().all(|c| c == '*'),
            "{sanitized}"
        );
    }

    #[test]
    fn test_sanitize_keywords_masks_json_escaped_values_holding_escapes() {
        // `{"pin":..,"private_key":"<PEM>","password":"a\\b\"c"}` logged
        // through Debug: every escape inside a value arrives doubled.
        let pem = r#"-----BEGIN KEY-----\\nMIIEsecret\\n-----END KEY-----\\n"#;
        let password = r#"a\\\\b\\\"c"#;
        let log = format!(
            r#"args: ["{{\"pin\":\"123456\",\"private_key\":\"{pem}\",\"password\":\"{password}\"}}"]"#
        );
        assert_eq!(
            sanitize_keywords(&log, &[]),
            format!(
                r#"args: ["{{\"pin\":\"******\",\"private_key\":\"{}\",\"password\":\"{}\"}}"]"#,
                "*".repeat(pem.len()),
                "*".repeat(password.len())
            )
        );
    }

    #[test]
    fn test_sanitize_keywords_keeps_debugging_keys_and_counts() {
        let log = r#"{"finding_key": "vuln:abc", "session_id": "s-1", "input_tokens": 1200} LLM decision: allow (tokens: 1200/80)"#;
        assert_eq!(sanitize_keywords(log, &[]), log);
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_events_are_scrubbed_before_they_leave() {
        use sentry::protocol::{Breadcrumb, Context, Event, Exception, LogEntry, Map};
        let mut event = Event::default();
        event.message = Some(
            "LLM error: 401 {\"error\":\"invalid x-api-key sk-ant-api03-AAAAAAAAAAAAAAAAAAAA\"}"
                .into(),
        );
        event.logentry = Some(LogEntry {
            message: "Connected with pin: 123456".into(),
            params: vec![serde_json::json!("Bearer abcdefghijklmnop")],
        });
        event.exception.values.push(Exception {
            ty: "Error".into(),
            value: Some("edamame_api_key=edm_live_0123456789abcdef".into()),
            ..Default::default()
        });
        let mut data = Map::new();
        data.insert("api_key".to_string(), serde_json::json!("plain-secret"));
        event.breadcrumbs.values.push(Breadcrumb {
            message: Some("token=ghp_0123456789abcdefghij0123".into()),
            data,
            ..Default::default()
        });
        event
            .extra
            .insert("oauth_refresh_token".into(), serde_json::json!("rt-secret"));
        event.extra.insert(
            "note".into(),
            serde_json::json!("key xoxb-1234567890-abcdefghij"),
        );
        let mut other = Map::new();
        other.insert("password".to_string(), serde_json::json!("hunter2"));
        event
            .contexts
            .insert("fields".into(), Context::Other(other));

        let scrubbed = scrub_sentry_event(event);
        // The scrubbed surfaces only: event_id / timestamp are random digits.
        let serialized = serde_json::to_string(&(
            &scrubbed.message,
            &scrubbed.logentry,
            &scrubbed.exception,
            &scrubbed.breadcrumbs,
            &scrubbed.extra,
            &scrubbed.contexts,
        ))
        .unwrap();
        for secret in [
            "sk-ant-api03",
            "123456",
            "abcdefghijklmnop",
            "edm_live_0123",
            "plain-secret",
            "ghp_0123",
            "rt-secret",
            "xoxb-",
            "hunter2",
        ] {
            assert!(
                !serialized.contains(secret),
                "{secret} leaked: {serialized}"
            );
        }
        assert!(serialized.contains("LLM error: 401"), "{serialized}");
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_frames_and_images_keep_no_account_name() {
        use sentry::protocol::{
            DebugImage, Event, Exception, Frame, Stacktrace, SymbolicDebugImage,
        };
        let frame = |path: &str| Frame {
            function: Some("edamame_core::f".into()),
            filename: Some(path.into()),
            abs_path: Some(path.into()),
            ..Default::default()
        };
        let mut event = Event::default();
        event.exception.values.push(Exception {
            ty: "panic".into(),
            value: Some("boom".into()),
            stacktrace: Some(Stacktrace {
                frames: vec![
                    frame("/Users/alice/Programming/edamame_core/src/lib.rs"),
                    frame("/home/bob/.cargo/registry/src/x.rs"),
                    frame("C:\\Users\\Carol\\work\\src\\main.rs"),
                    frame("/opt/homebrew/lib/libz.dylib"),
                ],
                ..Default::default()
            }),
            ..Default::default()
        });
        let image = |name: &str| {
            DebugImage::Symbolic(SymbolicDebugImage {
                name: name.into(),
                arch: None,
                image_addr: 0.into(),
                image_size: 0,
                image_vmaddr: 0.into(),
                id: Default::default(),
                code_id: None,
                debug_file: Some(name.into()),
            })
        };
        event.debug_meta.to_mut().images = vec![
            image("C:\\Users\\dave\\Downloads\\edamame_posture.exe"),
            image("/Users/Shared/EDAMAME/lib.dylib"),
            image("/usr/lib/libc.so.6"),
        ];

        let scrubbed = scrub_sentry_event(event);
        let serialized =
            serde_json::to_string(&(&scrubbed.exception, &scrubbed.debug_meta)).unwrap();
        for name in ["alice", "bob", "Carol", "dave"] {
            assert!(!serialized.contains(name), "{name} leaked: {serialized}");
        }
        for kept in [
            "/Users/<user>/Programming/edamame_core/src/lib.rs",
            "/home/<user>/.cargo",
            "Users\\\\<user>\\\\work",
            "/opt/homebrew/lib/libz.dylib",
            "/Users/Shared/EDAMAME",
            "/usr/lib/libc.so.6",
            "edamame_core::f",
        ] {
            assert!(serialized.contains(kept), "{kept} missing: {serialized}");
        }
    }

    /// The text fields that quote a path: each keeps the path and loses the
    /// account name of a home directory.
    #[cfg(feature = "crash-reports")]
    fn scrubbed_text(field: &str, text: &str) -> String {
        use sentry::protocol::{Event, Exception, LogEntry};
        let mut event = Event::default();
        match field {
            "message" => event.message = Some(text.into()),
            "logentry" => {
                event.logentry = Some(LogEntry {
                    message: text.into(),
                    params: vec![],
                })
            }
            "culprit" => event.culprit = Some(text.into()),
            "exception" => event.exception.values.push(Exception {
                ty: "Error".into(),
                value: Some(text.into()),
                ..Default::default()
            }),
            _ => unreachable!(),
        }
        let event = scrub_sentry_event(event);
        match field {
            "message" => event.message.unwrap(),
            "logentry" => event.logentry.unwrap().message,
            "culprit" => event.culprit.unwrap(),
            _ => event.exception.values[0].value.clone().unwrap(),
        }
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_message_keeps_no_account_name() {
        assert_eq!(
            scrubbed_text(
                "message",
                "Error in capture command result for screen lock: sh: /Users/alice/bin/check: not found"
            ),
            "Error in capture command result for screen lock: sh: /Users/<user>/bin/check: not found"
        );
        assert_eq!(
            scrubbed_text("logentry", "copy to /home/bob failed"),
            "copy to /home/<user> failed"
        );
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_culprit_keeps_no_account_name() {
        assert_eq!(
            scrubbed_text(
                "culprit",
                "/Users/carol/.cargo/git/checkouts/edamame_foundation-3/src/helper_rx.rs"
            ),
            "/Users/<user>/.cargo/git/checkouts/edamame_foundation-3/src/helper_rx.rs"
        );
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_exception_value_keeps_no_account_name() {
        assert_eq!(
            scrubbed_text(
                "exception",
                "Failed to write C:\\Users\\Dave\\AppData\\Roaming\\x.json: denied"
            ),
            "Failed to write C:\\Users\\<user>\\AppData\\Roaming\\x.json: denied"
        );
        // Shared and already scrubbed homes, and paths outside a home, stay.
        assert_eq!(
            scrubbed_text(
                "exception",
                "'/Users/Shared/x' and /Users/<user>/y, /opt/homebrew/bin"
            ),
            "'/Users/Shared/x' and /Users/<user>/y, /opt/homebrew/bin"
        );
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_contexts_tags_extra_breadcrumbs_params_keep_no_account_name() {
        use sentry::protocol::{Breadcrumb, Context, Event, LogEntry, Map};
        let mut event = Event::default();
        let mut location = Map::new();
        location.insert(
            "file".to_string(),
            serde_json::json!("/Users/runner/.cargo/git/checkouts/flodbadd-1/src/arp.rs"),
        );
        event
            .contexts
            .insert("Rust Tracing Location".into(), Context::Other(location));
        let mut fields = Map::new();
        fields.insert(
            "cause".to_string(),
            serde_json::json!("No such file: /home/erin/.config/x.json"),
        );
        event
            .contexts
            .insert("Rust Tracing Fields".into(), Context::Other(fields));
        event
            .tags
            .insert("path".into(), "/Users/frank/Library/x".into());
        event
            .extra
            .insert("dir".into(), serde_json::json!(["C:\\Users\\gina\\x"]));
        event.breadcrumbs.values.push(Breadcrumb {
            message: Some("opened /Users/hank/y".into()),
            ..Default::default()
        });
        event.logentry = Some(LogEntry {
            message: "read {}".into(),
            params: vec![serde_json::json!("/home/ivan/z")],
        });

        let scrubbed = scrub_sentry_event(event);
        let serialized = serde_json::to_string(&(
            &scrubbed.contexts,
            &scrubbed.tags,
            &scrubbed.extra,
            &scrubbed.breadcrumbs,
            &scrubbed.logentry,
        ))
        .unwrap();
        for name in ["runner", "erin", "frank", "gina", "hank", "ivan"] {
            assert!(!serialized.contains(name), "{name} leaked: {serialized}");
        }
        for kept in [
            "/Users/<user>/.cargo/git/checkouts/flodbadd-1/src/arp.rs",
            "/home/<user>/.config/x.json",
            "/Users/<user>/Library/x",
            "/Users/<user>/y",
            "/home/<user>/z",
        ] {
            assert!(serialized.contains(kept), "{kept} missing: {serialized}");
        }
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn a_windows_profile_name_with_spaces_goes_whole() {
        assert_eq!(
            scrubbed_text(
                "message",
                "Failed to write C:\\Users\\John Smith\\AppData\\Roaming\\x.json: denied"
            ),
            "Failed to write C:\\Users\\<user>\\AppData\\Roaming\\x.json: denied"
        );
        assert_eq!(
            scrubbed_text("exception", "read d:/users/Ann Lee O'Neil/x"),
            "read d:/users/<user>/x"
        );
        // Without a separator after the name, it ends at whitespace.
        assert_eq!(
            scrubbed_text("message", "copy to C:\\Users\\john failed"),
            "copy to C:\\Users\\<user> failed"
        );
        // Windows' shared profiles name no one.
        assert_eq!(
            scrubbed_text(
                "message",
                "C:\\Users\\Public\\Desktop and C:\\Users\\All Users\\x"
            ),
            "C:\\Users\\Public\\Desktop and C:\\Users\\All Users\\x"
        );
    }

    /// A path inside a JSON text writes each backslash twice.
    #[cfg(feature = "crash-reports")]
    #[test]
    fn a_home_directory_with_doubled_separators_is_read() {
        assert_eq!(
            redact_report_text(r#"{"path":"C:\\Users\\John Smith\\x.json"}"#),
            r#"{"path":"C:\\Users\\<user>\\x.json"}"#
        );
        assert_eq!(
            redact_report_text("open //home//alice//x"),
            "open //home//<user>//x"
        );
    }

    /// Every text of an event is masked by the function an interface asks for.
    #[cfg(feature = "crash-reports")]
    #[test]
    fn an_event_and_a_report_text_are_masked_alike() {
        for text in [
            "account alice@example.com for /Users/alice/x",
            "ran `mysql -phunter2 shop` as /home/bob/app",
            "accountUuid: 0b6f2f6e-0f0e-4c57-9a0f-5f5ec0a1b2c3",
            "PGPASSWORD=hunter2 psql",
        ] {
            let expected = redact_report_text(text);
            assert_ne!(expected, text);
            for field in ["message", "exception"] {
                assert_eq!(scrubbed_text(field, text), expected, "{field}");
            }
        }
    }

    #[cfg(feature = "crash-reports")]
    #[test]
    fn loaded_images_only_for_events_with_a_stack_trace() {
        use sentry::protocol::{Event, Exception, Stacktrace};
        let plain = Event::default();
        assert!(!sentry_event_has_stacktrace(&plain));
        let mut no_frames = Event::default();
        no_frames.exception.values.push(Exception {
            ty: "Error".into(),
            ..Default::default()
        });
        assert!(!sentry_event_has_stacktrace(&no_frames));
        let mut panic = Event::default();
        panic.exception.values.push(Exception {
            ty: "panic".into(),
            stacktrace: Some(Stacktrace::default()),
            ..Default::default()
        });
        assert!(sentry_event_has_stacktrace(&panic));
    }

    /// E-mail addresses keep the redaction they had (redact_log_line); the
    /// home-path pass does not change it.
    #[cfg(feature = "crash-reports")]
    #[test]
    fn sentry_text_email_redaction_is_unchanged() {
        let text = "account alice@example.com for /Users/alice/x";
        let expected =
            crate::redaction::redact_log_line("account alice@example.com for ") + "/Users/<user>/x";
        assert_eq!(scrubbed_text("message", text), expected);
    }

    /// The released builds' reports are told from the others, and a debug
    /// build in a CI job sends none.
    #[cfg(feature = "crash-reports")]
    #[test]
    fn a_report_names_the_kind_of_build_that_sent_it() {
        for (debug_build, ci_job, environment, reports) in [
            (false, false, "production", true),
            (false, true, "ci", true),
            (true, false, "development", true),
            (true, true, "development", false),
        ] {
            assert_eq!(sentry_environment(debug_build, ci_job), environment);
            assert_eq!(sentry_reports_from(debug_build, ci_job), reports);
        }
    }

    /// The panic hook logs under its own target, which the Sentry layer
    /// ignores: the panic integration sends the panic, once.
    #[test]
    fn panic_log_line_has_its_own_target() {
        assert_eq!(PANIC_LOG_TARGET, "edamame_panic");
        assert!(!PANIC_LOG_TARGET.contains("::"));
    }

    /// Nothing reaches Sentry until the process is told the user allows it
    /// (the Helper's case until the app's core tells it, through the
    /// `set_error_reporting` utility order), and nothing once the user turns
    /// reports off: no error event, no transaction. The only test that
    /// touches the process-wide switch. The order is the helper's.
    #[cfg(feature = "crash-reports")]
    #[cfg(feature = "monitoring")]
    #[tokio::test]
    async fn test_error_reports_follow_the_crash_report_setting() {
        use crate::helper_rx_utility::utility_set_error_reporting;

        let event = |message: &str| sentry::protocol::Event {
            message: Some(message.to_string()),
            level: sentry::Level::Error,
            ..Default::default()
        };

        assert!(
            !error_reporting_enabled(),
            "a process reports nothing before it is told the setting"
        );
        assert!(sentry_event_to_send(event("gate: before the setting")).is_none());
        assert_eq!(sentry_traces_sample_rate(), 0.0);

        assert_eq!(utility_set_error_reporting("true").await.unwrap(), "true");
        assert!(error_reporting_enabled());
        assert!(sentry_event_to_send(event("gate: reports on")).is_some());
        assert_eq!(sentry_traces_sample_rate(), SENTRY_TRACES_SAMPLE_RATE);

        // Anything but true / false is refused and changes nothing.
        assert!(utility_set_error_reporting("yes").await.is_err());
        assert!(utility_set_error_reporting("").await.is_err());
        assert!(error_reporting_enabled());

        assert_eq!(utility_set_error_reporting("false").await.unwrap(), "false");
        assert!(sentry_event_to_send(event("gate: reports off")).is_none());
        assert_eq!(sentry_traces_sample_rate(), 0.0);

        set_error_reporting_enabled(true);
        assert!(sentry_event_to_send(event("gate: set directly")).is_some());
        set_error_reporting_enabled(false);
        assert!(!error_reporting_enabled());
    }

    /// Errors carry no backtrace (an `anyhow::Error` captures one when
    /// `Backtrace::capture` is on), panics keep theirs (the hook uses
    /// `Backtrace::force_capture`), and a user's own `RUST_LIB_BACKTRACE`
    /// wins. Checked in a child process: std reads the variables once, at the
    /// first capture of the process.
    #[test]
    fn error_backtraces_are_off_and_panic_backtraces_stay_on() {
        use std::backtrace::{Backtrace, BacktraceStatus};
        const CHILD: &str = "EDAMAME_BACKTRACE_CHILD";
        const NAME: &str = "logger::tests::error_backtraces_are_off_and_panic_backtraces_stay_on";
        if let Some(expect) = std::env::var_os(CHILD) {
            configure_backtraces();
            let error_backtrace = anyhow::anyhow!("an error").backtrace().status();
            if expect == "errors_off" {
                assert_eq!(error_backtrace, BacktraceStatus::Disabled);
                assert_eq!(Backtrace::capture().status(), BacktraceStatus::Disabled);
            } else {
                assert_eq!(error_backtrace, BacktraceStatus::Captured);
            }
            assert_eq!(
                Backtrace::force_capture().status(),
                BacktraceStatus::Captured
            );
            assert_eq!(std::env::var("RUST_BACKTRACE").as_deref(), Ok("1"));
            println!("{CHILD} ok");
            return;
        }
        for (user_setting, expect) in [(None, "errors_off"), (Some("1"), "errors_on")] {
            let mut child = std::process::Command::new(current_exe().unwrap());
            child
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, expect)
                .env_remove("RUST_BACKTRACE")
                .env_remove("RUST_LIB_BACKTRACE");
            if let Some(value) = user_setting {
                child.env("RUST_LIB_BACKTRACE", value);
            }
            let output = child.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains(&format!("{CHILD} ok")),
                "{expect}: {stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn test_panic_artifact_creation() {
        use std::fs;

        let test_msg = "Test panic message";
        let test_location = "test_file.rs:123:45";
        let test_backtrace = std::backtrace::Backtrace::force_capture();

        // Test the panic artifact creation function directly
        create_panic_artifact("test", test_msg, test_location, &test_backtrace);

        // The panic artifact will be created in the test executable's directory
        let exe_path = current_exe().unwrap();
        let exe_dir = exe_path.parent().unwrap();
        let entries = fs::read_dir(exe_dir).unwrap();

        let mut found_panic_file = false;
        for entry in entries {
            if let Ok(entry) = entry {
                let filename = entry.file_name();
                let filename_str = filename.to_string_lossy();
                if filename_str.starts_with("test_panic_") && filename_str.ends_with(".txt") {
                    found_panic_file = true;

                    // Verify file contents
                    let content = fs::read_to_string(entry.path()).unwrap();
                    assert!(content.contains("PANIC REPORT"));
                    assert!(content.contains("Test panic message"));
                    assert!(content.contains("test_file.rs:123:45"));
                    assert!(content.contains("BACKTRACE"));
                    assert!(content.contains("Type: test"));

                    // Clean up the test file
                    let _ = fs::remove_file(entry.path());
                    break;
                }
            }
        }

        assert!(
            found_panic_file,
            "Panic artifact file was not created in {:?}",
            exe_dir
        );
    }
}
