//! The params switches held at a start until the published params are known.
//!
//! A process starts from the params embedded in its build, or from the last
//! verified download it kept (`model_copies`). Without a kept copy, the
//! embedded values are not the published ones when the publisher changed
//! them after the build: a switch published on, or published off again (the
//! way back from a switch-on), would take effect at the first refresh only,
//! after the first ticks had acted on the embedded value. So, in the process
//! that keeps its models current, the switches whose consumers act on what
//! they read (the session binding by tool-call time, the transcript write
//! provenance and the stores the file monitor attaches for it, the
//! established-destination relief) read off until each of the two params
//! models they come from has a known published value:
//!
//! - its kept copy was taken at the start, or
//! - its first refresh attempt ended, downloaded, current or failed: a
//!   failed refresh releases them onto the data in force (the embedded one),
//! - or [`HOLD_BOUND`] passed since the hold was armed.
//!
//! Then they read the value in force. Read off is 2.1.0's behaviour for all
//! of them (the pid-file binding, no store record, no relief), so a held
//! switch never acts on a value the publisher may have withdrawn. Nothing
//! else waits: every other params value starts as before.
//!
//! The hold is applied below every reader: while it holds, the detector
//! params snapshot every accessor and `vuln_detector_params::params()` serve
//! presents the three switches off (`vuln_detector_params::serve_params_snapshot`),
//! so no reader, an accessor or a method of the raw params struct, can read
//! around it. A re-grade of the stored findings at a start never runs before
//! the release (`edamame_core`'s load), and waits for the first refresh
//! attempt of the models it grades with, within a bound.
//!
//! The hold is armed only by the runtime owner that refreshes its models
//! (the app's or the posture daemon's core, the helper). A process that
//! does not arm it (a CLI one-shot, a test, a replay) reads the switches as
//! they are.
//!
//! This module also numbers the changes of what the file monitor's
//! transcript stores depend on (the switches, the published stores and
//! their roots, the hold), so a running monitor attaches or detaches them
//! (`fim_support::follow_stores`).

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::time::Duration;
use tracing::info;

/// How long the switches wait for the first refresh attempt of their params
/// at most: the timeout of one model download request
/// (`threatmodels_rs`'s client, 120 s). The two params models refresh first
/// at a start, within a second or two on a network that answers and a few
/// seconds on one that refuses at once; an attempt still running past one
/// request's timeout is waiting on a network that does not answer, and its
/// retries take minutes. The switch-gated consumers then go on with the data
/// in force rather than stay held for the whole refresh.
pub const HOLD_BOUND: Duration = Duration::from_secs(120);

/// The params models the switches come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchModel {
    /// `cve-detection-params-db.json`: the switches themselves.
    CveDetectionParams,
    /// `agent-visibility-params-db.json`: the transcript stores and their
    /// roots per platform.
    AgentVisibilityParams,
}

/// How a model's published value became known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    /// Its kept copy was taken at the start.
    KeptCopy,
    /// Its first refresh attempt ended (whatever its outcome).
    Refreshed,
}

/// Why the hold was released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// Both models' published values are known.
    Known,
    /// [`HOLD_BOUND`] passed first.
    Bound,
}

impl Release {
    pub fn as_str(self) -> &'static str {
        match self {
            Release::Known => "known",
            Release::Bound => "bound",
        }
    }
}

/// What a status reports of a hold: whether it holds, since when, when and
/// by what it was released. Unset (blank, `since` null) in a process that
/// never armed it; the engines' statuses write it either way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchHoldStatus {
    /// The switches read off now.
    pub held: bool,
    /// When the hold was armed (the start); `None` when it never was.
    pub since: Option<DateTime<Utc>>,
    /// When it was released, if it was.
    pub released_at: Option<DateTime<Utc>>,
    /// What released it: `known` (both params models' published values),
    /// `bound` (the bound passed first).
    pub released_by: Option<String>,
    /// The bound it was armed with, in seconds.
    pub bound_secs: u64,
}

impl SwitchHoldStatus {
    /// Never armed: nothing to report.
    pub fn is_unset(&self) -> bool {
        self.since.is_none()
    }
}

/// One hold. The process's is [`HOLD`]; tests build their own. Only the
/// process's changes what the detector params serve.
#[derive(Debug, Default)]
pub struct SwitchHold {
    armed: AtomicBool,
    /// The release began: the params are served released from now on
    /// ([`SwitchHold::serves_held`]).
    releasing: AtomicBool,
    /// The release ended: [`SwitchHold::held`] is false from now on. Set
    /// only once the params were served released, so whoever sees the hold
    /// released reads the released params.
    released: AtomicBool,
    cve_known: AtomicBool,
    visibility_known: AtomicBool,
    /// 0: not released; 1: [`Release::Known`]; 2: [`Release::Bound`].
    release: AtomicU8,
    /// Unix milliseconds; 0 while unset.
    armed_at_ms: AtomicI64,
    released_at_ms: AtomicI64,
    bound_secs: AtomicU64,
}

/// The process's hold.
pub static HOLD: SwitchHold = SwitchHold::new();

impl SwitchHold {
    pub const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            releasing: AtomicBool::new(false),
            released: AtomicBool::new(false),
            cve_known: AtomicBool::new(false),
            visibility_known: AtomicBool::new(false),
            release: AtomicU8::new(0),
            armed_at_ms: AtomicI64::new(0),
            released_at_ms: AtomicI64::new(0),
            bound_secs: AtomicU64::new(0),
        }
    }

    /// Whether the switches read off now: armed and not released. When it
    /// answers false, the params are already served released (the release
    /// serves them before it says so), so a reader that decides on it and
    /// then reads the params never reads the held view.
    pub fn held(&self) -> bool {
        self.armed.load(Ordering::Acquire) && !self.released.load(Ordering::Acquire)
    }

    /// Whether the params are to be served held: armed and the release not
    /// begun. It turns false before [`SwitchHold::held`] does (the release
    /// serves the params in between), so the served params are never held
    /// while `held()` says released; the other way round (held, params
    /// already served released, during a release) is the safe one.
    pub fn serves_held(&self) -> bool {
        self.armed.load(Ordering::Acquire) && !self.releasing.load(Ordering::Acquire)
    }

    /// Why the hold was released, once it was.
    pub fn release(&self) -> Option<Release> {
        match self.release.load(Ordering::Acquire) {
            1 => Some(Release::Known),
            2 => Some(Release::Bound),
            _ => None,
        }
    }

    pub fn armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    /// What a status reports of this hold.
    pub fn status(&self) -> SwitchHoldStatus {
        let at = |ms: i64| {
            (ms > 0)
                .then(|| Utc.timestamp_millis_opt(ms).single())
                .flatten()
        };
        SwitchHoldStatus {
            held: self.held(),
            since: at(self.armed_at_ms.load(Ordering::Acquire)),
            released_at: at(self.released_at_ms.load(Ordering::Acquire)),
            released_by: self.release().map(|release| release.as_str().to_string()),
            bound_secs: self.bound_secs.load(Ordering::Acquire),
        }
    }

    /// Wait until this hold is released (at once when it holds nothing):
    /// what waits for the published params (the re-grade of the stored
    /// findings) waits here.
    pub async fn wait_released(&self) {
        // Subscribed before the check: a release between the two still
        // wakes the receiver.
        let mut changes = subscribe_store_inputs();
        while self.held() {
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    /// The process's hold changed: what the detector params serve follows.
    fn served_params_follow(&self) {
        if std::ptr::eq(self, &HOLD) {
            crate::vuln_detector_params::serve_params_snapshot();
        }
    }

    /// Hold the switches until both models are known, released after
    /// `bound` whatever happens (a task on the current runtime). Once per
    /// hold; a model already known counts. Returns whether this call armed
    /// it.
    pub fn arm(&'static self, bound: Duration) -> bool {
        if self.armed.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.bound_secs.store(bound.as_secs(), Ordering::Release);
        self.armed_at_ms
            .store(Utc::now().timestamp_millis(), Ordering::Release);
        if self.both_known() {
            self.release_with(Release::Known);
            return true;
        }
        self.served_params_follow();
        info!(
            "Params switches held until the published params are known (at most {}s)",
            bound.as_secs()
        );
        tokio::spawn(async move {
            tokio::time::sleep(bound).await;
            self.release_with(Release::Bound);
        });
        true
    }

    /// `model`'s published value is known, `how`. Releases the hold once
    /// both are.
    pub fn note_known(&self, model: SwitchModel, how: Known) {
        let flag = match model {
            SwitchModel::CveDetectionParams => &self.cve_known,
            SwitchModel::AgentVisibilityParams => &self.visibility_known,
        };
        if !flag.swap(true, Ordering::AcqRel) {
            tracing::debug!("Params switches: {:?} known ({:?})", model, how);
        }
        if self.armed.load(Ordering::Acquire) && self.both_known() {
            self.release_with(Release::Known);
        }
    }

    fn both_known(&self) -> bool {
        self.cve_known.load(Ordering::Acquire) && self.visibility_known.load(Ordering::Acquire)
    }

    /// The release: served released first, then said released, then the
    /// followers woken. Whoever decides on [`SwitchHold::held`] (what waits
    /// for the release, the load of the stored findings, a tick's input
    /// hash) and then reads the params reads them released.
    fn release_with(&self, why: Release) {
        if self.releasing.swap(true, Ordering::AcqRel) {
            return;
        }
        self.released_at_ms
            .store(Utc::now().timestamp_millis(), Ordering::Release);
        self.release.store(
            match why {
                Release::Known => 1,
                Release::Bound => 2,
            },
            Ordering::Release,
        );
        #[cfg(any(test, feature = "testing"))]
        release_hook();
        self.served_params_follow();
        self.released.store(true, Ordering::Release);
        match why {
            Release::Known => info!("Params switches released: the published params are known"),
            Release::Bound => info!(
                "Params switches released after {}s without a first refresh: the params in force apply",
                self.bound_secs.load(Ordering::Acquire)
            ),
        }
        store_inputs_changed();
    }
}

/// Whether the process's switches read off now.
pub fn held() -> bool {
    HOLD.held()
}

/// Whether the process's params are served held ([`SwitchHold::serves_held`]).
pub fn serves_held() -> bool {
    HOLD.serves_held()
}

#[cfg(any(test, feature = "testing"))]
static RELEASE_HOOK: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Run `hook` inside every release, after it began and before it serves
/// the params: a test's way to stretch that moment (a releasing thread
/// preempted there), to show that nothing reads the hold released before the
/// params are. Once per process. Only in test builds (this crate's tests, or
/// the non-default `testing` feature its integration tests turn on).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn set_release_hook_for_tests(hook: fn()) -> bool {
    RELEASE_HOOK.set(hook).is_ok()
}

#[cfg(any(test, feature = "testing"))]
fn release_hook() {
    if let Some(hook) = RELEASE_HOOK.get() {
        hook();
    }
}

static STORE_INPUTS: once_cell::sync::Lazy<tokio::sync::watch::Sender<u64>> =
    once_cell::sync::Lazy::new(|| tokio::sync::watch::channel(0u64).0);

/// What the transcript stores of a file monitor depend on may have changed:
/// a params snapshot was replaced, or the hold released. Wakes every
/// follower (`fim_support::follow_stores`).
pub fn store_inputs_changed() {
    STORE_INPUTS.send_modify(|generation| *generation = generation.wrapping_add(1));
}

/// A receiver woken at each [`store_inputs_changed`].
pub fn subscribe_store_inputs() -> tokio::sync::watch::Receiver<u64> {
    STORE_INPUTS.subscribe()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaked() -> &'static SwitchHold {
        Box::leak(Box::new(SwitchHold::new()))
    }

    /// Not armed (a one-shot, a test, a replay): the switches read as they
    /// are.
    #[test]
    fn an_unarmed_hold_holds_nothing() {
        let hold = SwitchHold::new();
        assert!(!hold.held());
        assert!(hold.status().is_unset());
    }

    /// With no kept copy, the switches read off until the first refresh
    /// attempt of both models ended, and a failed attempt releases them as
    /// a downloaded one does.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn without_a_kept_copy_the_switches_hold_until_the_first_refresh_attempt_of_both() {
        let hold = leaked();
        assert!(hold.arm(Duration::from_secs(3600)));
        assert!(hold.held());
        let status = hold.status();
        assert!(status.held && status.since.is_some() && status.released_at.is_none());
        assert_eq!(status.bound_secs, 3600);
        hold.note_known(SwitchModel::CveDetectionParams, Known::Refreshed);
        assert!(hold.held(), "one model is not enough");
        hold.note_known(SwitchModel::AgentVisibilityParams, Known::Refreshed);
        assert!(!hold.held());
        assert_eq!(hold.release(), Some(Release::Known));
        let status = hold.status();
        assert!(!status.held && status.released_at.is_some());
        assert_eq!(status.released_by.as_deref(), Some("known"));
        assert!(!hold.arm(Duration::from_secs(3600)), "armed once");
    }

    /// The mixed case: one model known (its kept copy, or its refresh), the
    /// other not. The switches come from the detector params and their
    /// platform scope from the stores the agent visibility params root per
    /// platform, so one known model alone could run a switch where its
    /// scope says it must not: held until both are known.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn one_model_known_holds_the_switches_until_the_other_is_known() {
        for (first, second) in [
            (
                SwitchModel::CveDetectionParams,
                SwitchModel::AgentVisibilityParams,
            ),
            (
                SwitchModel::AgentVisibilityParams,
                SwitchModel::CveDetectionParams,
            ),
        ] {
            for (how_first, how_second) in [
                (Known::KeptCopy, Known::Refreshed),
                (Known::Refreshed, Known::KeptCopy),
            ] {
                let hold = leaked();
                hold.note_known(first, how_first);
                assert!(hold.arm(Duration::from_secs(3600)));
                assert!(hold.held(), "{first:?} known by {how_first:?} alone");
                hold.note_known(second, how_second);
                assert!(!hold.held());
            }
        }
    }

    /// Kept copies of both models taken at the start: nothing is held.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn with_both_kept_copies_nothing_is_held() {
        let hold = leaked();
        hold.note_known(SwitchModel::CveDetectionParams, Known::KeptCopy);
        hold.note_known(SwitchModel::AgentVisibilityParams, Known::KeptCopy);
        assert!(!hold.held());
        assert!(hold.arm(Duration::from_secs(3600)));
        assert!(!hold.held());
        assert_eq!(hold.release(), Some(Release::Known));
    }

    /// A refresh that never ends: released after the bound.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn a_refresh_that_never_ends_releases_the_switches_after_the_bound() {
        let hold = leaked();
        let mut inputs = subscribe_store_inputs();
        assert!(hold.arm(Duration::from_millis(50)));
        hold.note_known(SwitchModel::CveDetectionParams, Known::Refreshed);
        assert!(hold.held());
        tokio::time::timeout(Duration::from_secs(5), async {
            while hold.held() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("released after the bound");
        assert_eq!(hold.release(), Some(Release::Bound));
        assert_eq!(hold.status().released_by.as_deref(), Some("bound"));
        // The release wakes the stores' followers.
        tokio::time::timeout(Duration::from_secs(5), inputs.changed())
            .await
            .expect("a change of the store inputs")
            .expect("the sender lives");
    }

    /// What waits for the release is woken by it, and does not wait on a
    /// hold that holds nothing.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn what_waits_for_the_release_is_woken_by_it() {
        let unarmed = leaked();
        tokio::time::timeout(Duration::from_secs(1), unarmed.wait_released())
            .await
            .expect("an unarmed hold holds nothing");
        let hold = leaked();
        assert!(hold.arm(Duration::from_secs(3600)));
        let waiter = tokio::spawn(hold.wait_released());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "held: still waiting");
        hold.note_known(SwitchModel::CveDetectionParams, Known::Refreshed);
        hold.note_known(SwitchModel::AgentVisibilityParams, Known::Refreshed);
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("woken by the release")
            .unwrap();
    }
}
