//! Carries out an order in a limited time. A program can be on a file system
//! that does not answer, and a thread that asks it anything waits with it: the
//! parts of an order run on threads of their own, and the caller waits for
//! them up to a limit.
//!
//! A thread that is left behind keeps its home to itself: an order for that
//! home is answered at once until it is back, so no more than one of each
//! kind ever waits there. The other homes go on.

use super::engine::{Context, Kind, Order, Rows};
use super::AgentQuarantineReport;
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, LazyLock};
use std::time::{Duration, Instant};
use undeadlock::CustomDashMap;

pub(super) const NOT_IN_TIME: &str = "the order did not finish in time";
pub(super) const EARLIER_ORDER: &str = "an earlier order has not finished";
const ENDED_EARLY: &str = "the order ended before it was done";

/// How many parts run at once. One that is slow no longer counts: homes that
/// do not answer keep none of the others waiting.
pub(super) const AT_ONCE: usize = 8;
const SLOW: Duration = Duration::from_secs(1);
/// How often a part looks whether an earlier order for its home is done.
const STEP: Duration = Duration::from_millis(20);

/// What a part has to itself while it runs.
pub(super) type Key = (Kind, String);

struct Held {
    /// The order that runs.
    by: u64,
    /// Nobody waits for it any more.
    is_left: bool,
}

static HELD: LazyLock<CustomDashMap<Key, Held>> =
    LazyLock::new(|| CustomDashMap::new("agent_quarantine_orders"));

/// What became of a try to have a key.
enum Try {
    Got(Hold),
    Wait,
    IsLeft,
}

/// A key that is held, until this is dropped.
struct Hold {
    key: Key,
    by: u64,
}

impl Hold {
    fn of(key: &Key, by: u64) -> Try {
        use dashmap::mapref::entry::Entry;
        match HELD.entry(key.clone()) {
            Entry::Vacant(free) => {
                free.insert(Held { by, is_left: false });
                Try::Got(Hold {
                    key: key.clone(),
                    by,
                })
            }
            Entry::Occupied(held) if held.get().is_left => Try::IsLeft,
            Entry::Occupied(_) => Try::Wait,
        }
    }

    /// Says that nobody waits for what `by` still holds.
    fn leave(key: &Key, by: u64) {
        if let Some(mut held) = HELD.get_mut(key) {
            if held.by == by {
                held.is_left = true;
            }
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        debug_assert!(HELD.get(&self.key).is_some_and(|held| held.by == self.by));
        HELD.remove(&self.key);
    }
}

/// Calls `work` with the place of each key, on a thread for each, and gives
/// what it answered. An error says why there is no answer: after `limit` that
/// is [`NOT_IN_TIME`], and the flag given to `work` is set.
pub(super) fn in_time<T, W>(keys: &[Key], limit: Duration, work: W) -> Vec<Result<T, String>>
where
    T: Send + 'static,
    W: Fn(usize, &AtomicBool) -> T + Send + Sync + 'static,
{
    static ORDERS: AtomicU64 = AtomicU64::new(0);
    let by = ORDERS.fetch_add(1, Ordering::Relaxed);
    let until = Instant::now() + limit;
    let work = Arc::new(work);
    let given_up = Arc::new(AtomicBool::new(false));
    let (tell, told) = mpsc::channel();
    let mut answers: Vec<Option<Result<T, String>>> = keys.iter().map(|_| None).collect();
    let mut started: Vec<Option<Instant>> = vec![None; keys.len()];
    let mut waiting: VecDeque<usize> = (0..keys.len()).collect();
    while answers.iter().any(Option::is_none) && Instant::now() < until {
        for _ in 0..waiting.len() {
            let is_running = |(at, started): (usize, &Option<Instant>)| {
                answers[at].is_none() && started.is_some_and(|started| started.elapsed() < SLOW)
            };
            let running = started.iter().enumerate().filter(|part| is_running(*part));
            if running.count() >= AT_ONCE {
                break;
            }
            let Some(at) = waiting.pop_front() else { break };
            let hold = match Hold::of(&keys[at], by) {
                Try::Got(hold) => hold,
                Try::Wait => {
                    waiting.push_back(at);
                    continue;
                }
                Try::IsLeft => {
                    answers[at] = Some(Err(EARLIER_ORDER.to_string()));
                    continue;
                }
            };
            let (work, given_up, tell) = (work.clone(), given_up.clone(), tell.clone());
            let run = move || {
                let answer = catch_unwind(AssertUnwindSafe(|| work(at, &given_up)))
                    .map_err(|_| ENDED_EARLY.to_string());
                // Before the answer: whoever gets it may ask again at once.
                drop(hold);
                let _ = tell.send((at, answer));
            };
            started[at] = Some(Instant::now());
            let thread = std::thread::Builder::new().name("agent-quarantine".to_string());
            if let Err(error) = thread.spawn(run) {
                answers[at] = Some(Err(format!("no thread could be started: {error}")));
            }
        }
        if !answers.iter().any(Option::is_none) {
            break;
        }
        let left = until.saturating_duration_since(Instant::now());
        let wait = if waiting.is_empty() {
            left
        } else {
            left.min(STEP)
        };
        if let Ok((at, answer)) = told.recv_timeout(wait) {
            answers[at] = Some(answer);
        }
    }
    if answers.iter().any(Option::is_none) {
        given_up.store(true, Ordering::SeqCst);
        for key in keys {
            Hold::leave(key, by);
        }
    }
    answers
        .into_iter()
        .map(|answer| answer.unwrap_or_else(|| Err(NOT_IN_TIME.to_string())))
        .collect()
}

/// Carries out the parts of `order`, each by `part` on a thread of its own,
/// and reports what they gave until `limit`.
pub(super) fn carry_out(
    order: Order,
    limit: Duration,
    context: &Context,
    part: impl Fn(&Order, usize, &AtomicBool) -> Result<Rows, String> + Send + Sync + 'static,
) -> AgentQuarantineReport {
    let order = Arc::new(order);
    let shared = order.clone();
    let answers = in_time(&order.keys(), limit, move |at, given_up| {
        part(&shared, at, given_up)
    });
    let answers = answers
        .into_iter()
        .map(|answer| answer.and_then(|rows| rows));
    order.finish(answers.collect(), context)
}
