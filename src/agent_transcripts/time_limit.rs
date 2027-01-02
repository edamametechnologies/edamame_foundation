//! A read of the user's files whose caller waits for a limited time: the
//! transcripts of an agent, or another collection under their home.
//!
//! It reads many files, any of which may be on a disk that does not answer.
//! The caller of one past its limit gets an error, for that agent alone. The
//! thread that reads is not stopped: until it ends, no other collection of the
//! same agent starts.

use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use undeadlock::CustomDashMap;

/// How long the helper gives one collection: the order that asks for it is
/// answered, with an error, before its caller stops waiting.
pub const HELPER_COLLECTION_LIMIT: Duration = Duration::from_secs(35);

/// A collection that was started, and whether its thread still runs.
struct Run {
    since: Instant,
    running: Weak<()>,
}

/// The collections started and not seen ended, by agent (or the order they
/// answer) and home (or the place they read). Entered when they start: a
/// caller may leave before the limit, its thread stays.
type Runs = CustomDashMap<(String, String), Vec<Run>>;

static RUNS: once_cell::sync::Lazy<Runs> =
    once_cell::sync::Lazy::new(|| CustomDashMap::new("transcript_collections"));

/// What was ever collected through [`within`].
#[cfg(test)]
pub(crate) static LIMITED: once_cell::sync::Lazy<CustomDashMap<String, ()>> =
    once_cell::sync::Lazy::new(|| CustomDashMap::new("limited_collections"));

/// Runs `work`, a collection of `what` (an agent, or the name of an order)
/// under `home`, on the blocking pool, and waits `limit` for it.
pub async fn within<T: Send + 'static>(
    what: &str,
    home: &str,
    limit: Duration,
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    #[cfg(test)]
    LIMITED.insert(what.to_string(), ());
    let running = Arc::new(());
    // An order names a place of its own each time: what ended keeps none.
    RUNS.retain(|_, runs| runs.iter().any(|run| run.running.strong_count() > 0));
    {
        let key = (what.to_string(), home.to_string());
        let mut runs = RUNS.entry(key).or_default();
        runs.retain(|run| run.running.strong_count() > 0);
        if runs.iter().any(|run| run.since.elapsed() >= limit) {
            anyhow::bail!("{what}: an earlier collection has not ended");
        }
        runs.push(Run {
            since: Instant::now(),
            running: Arc::downgrade(&running),
        });
    }
    let task = tokio::task::spawn_blocking(move || {
        let _running = running;
        work()
    });
    match tokio::time::timeout(limit, task).await {
        Ok(Ok(collected)) => collected,
        // Not the panic's message, which may name a path.
        Ok(Err(_)) => anyhow::bail!("{what}: the collection failed"),
        Err(_) => anyhow::bail!("{what}: the collection did not end within {limit:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver, Sender};

    const LIMIT: Duration = Duration::from_millis(200);

    /// A collection that ends when told to.
    fn held() -> (Sender<()>, impl FnOnce() -> anyhow::Result<u32> + Send) {
        let (end, ended): (Sender<()>, Receiver<()>) = channel();
        (end, move || {
            let _ = ended.recv();
            Ok(1)
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_collection_is_given_up_and_not_started_twice() {
        let (end, work) = held();
        let late = within("cline", "/late", LIMIT, work).await.unwrap_err();
        assert!(late.to_string().contains("did not end"), "{late}");

        let (started, was_started) = channel();
        let again = within("cline", "/late", LIMIT, move || {
            started.send(()).unwrap();
            Ok(2)
        });
        let refused = again.await.unwrap_err();
        assert!(refused.to_string().contains("has not ended"), "{refused}");
        assert!(was_started.try_recv().is_err());

        // Another agent, and the same one in another home, are read.
        let now = |agent, home| within(agent, home, Duration::from_secs(20), || Ok(3));
        assert_eq!(now("pi", "/late").await.unwrap(), 3);
        assert_eq!(now("cline", "/other").await.unwrap(), 3);

        // And the agent itself once the late collection ended.
        end.send(()).unwrap();
        let waited = std::time::Instant::now();
        while within("cline", "/late", LIMIT, || Ok(3)).await.is_err() {
            assert!(waited.elapsed() < Duration::from_secs(20));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A caller that leaves takes its wait with it, not the thread.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_collection_whose_caller_left_is_not_started_twice_past_its_limit() {
        let (end, work) = held();
        let left = tokio::time::timeout(LIMIT / 10, within("cline", "/left", LIMIT, work));
        assert!(left.await.is_err());
        tokio::time::sleep(LIMIT).await;
        let again = within("cline", "/left", LIMIT, || Ok(2)).await;
        let refused = again.unwrap_err();
        assert!(refused.to_string().contains("has not ended"), "{refused}");
        end.send(()).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_collection_beside_one_in_time_is_read() {
        let long = Duration::from_secs(20);
        let (end, work) = held();
        let (started, was_started) = channel();
        let first = tokio::spawn(within("cline", "/beside", long, move || {
            started.send(()).unwrap();
            work()
        }));
        was_started.recv().unwrap();
        let second = within("cline", "/beside", long, || Ok(2)).await;
        end.send(()).unwrap();
        assert_eq!(second.unwrap(), 2);
        assert_eq!(first.await.unwrap().unwrap(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_place_whose_collection_ended_is_not_kept() {
        for place in ["/ended/one", "/ended/two"] {
            within("order", place, Duration::from_secs(20), || Ok(()))
                .await
                .unwrap();
        }
        let kept = |place: &str| RUNS.contains_key(&("order".to_string(), place.to_string()));
        assert!(!kept("/ended/one"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_collection_in_time_leaves_the_next_free() {
        for _ in 0..2 {
            let read = within("cline", "/in_time", Duration::from_secs(20), || Ok(1));
            assert_eq!(read.await.unwrap(), 1);
        }
        let failed = within::<u32>("cline", "/in_time", Duration::from_secs(20), || {
            panic!("/home/me/secret")
        });
        let failed = failed.await.unwrap_err().to_string();
        assert!(!failed.contains("secret"), "{failed}");
        let read = within("cline", "/in_time", Duration::from_secs(20), || Ok(1));
        assert_eq!(read.await.unwrap(), 1);
    }
}
