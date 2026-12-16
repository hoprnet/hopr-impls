//! Detects a chain head that stopped advancing.
//!
//! Blokli pushes only the events that matter to the node, so a silent subscription says nothing about
//! the chain. The connector therefore asks for the indexed head on a timer and remembers when it last
//! moved. A head that has not moved for the configured time means the chain, or the indexer that
//! follows it, has stalled, whatever the subscriptions report.

use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// When the connector reports the chain head as stalled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, smart_default::SmartDefault)]
pub struct HeadStallConfig {
    /// How often the indexed head is read from Blokli.
    ///
    /// Default is 10 seconds, minimum is 100 milliseconds. It is capped at half of `stall_after`
    /// (when set), so that a head which advances is never reported as stalled between two reads.
    #[default(Duration::from_secs(10))]
    pub poll_interval: Duration,
    /// How long the head may stay at the same block before the chain is reported as degraded.
    ///
    /// Default is 5 minutes, matching Blokli's own indexer-stall alert, so this connector does not
    /// report a chain degraded before Blokli's own monitoring would. Minimum is 1 second: a shorter
    /// value, zero included, is raised to it, so an enabled report cannot be switched off by accident.
    /// Failed reads count as no progress, and the clock starts when the connector connects, so a head
    /// that can never be read stalls too.
    ///
    /// `None` disables the check: the connector never reports a head stall. Use this for a test
    /// fixture whose simulated chain head does not advance on its own.
    #[default(Some(Duration::from_mins(5)))]
    pub stall_after: Option<Duration>,
}

/// The shortest poll interval; see [`HeadStallConfig::poll_interval`].
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// The shortest stall time; see [`HeadStallConfig::stall_after`].
const MIN_STALL_AFTER: Duration = Duration::from_secs(1);

/// Why the chain head counts as stalled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadStall {
    /// The head stays at this block.
    Stuck(u64),
    /// No head was read since the connector connected.
    Unreadable,
}

#[derive(Debug, Clone, Copy)]
struct Head {
    /// `None` until a head was read.
    block: Option<u64>,
    /// When the head last moved to `block`, or when monitoring started while it was unknown.
    since: Instant,
    /// Whether the stall starting at `since` was already logged.
    warned: bool,
}

/// Tracks whether the indexed chain head keeps advancing.
#[derive(Debug)]
pub(crate) struct HeadHealth {
    cfg: HeadStallConfig,
    head: Mutex<Option<Head>>,
}

impl HeadHealth {
    pub(crate) fn new(cfg: HeadStallConfig) -> Self {
        Self {
            cfg,
            head: Mutex::default(),
        }
    }

    pub(crate) fn poll_interval(&self) -> Duration {
        let capped = match self.stall_after() {
            Some(stall_after) => self.cfg.poll_interval.min(stall_after / 2),
            None => self.cfg.poll_interval,
        };
        capped.max(MIN_POLL_INTERVAL)
    }

    /// Whether the stall check is enabled at all. When it is not, no head read is worth issuing.
    pub(crate) fn is_enabled(&self) -> bool {
        self.cfg.stall_after.is_some()
    }

    /// Starts the stall clock for a head that has not been read yet. A known head keeps its block and
    /// gets a new clock, so a reconnection does not report a stall that ended with the old connection.
    pub(crate) fn start(&self) {
        self.start_at(Instant::now());
    }

    fn start_at(&self, now: Instant) {
        let mut head = self.head.lock();
        *head = Some(Head {
            block: head.and_then(|known| known.block),
            since: now,
            warned: false,
        });
    }

    /// Records the head read from Blokli. Only a new highest block restarts the clock.
    pub(crate) fn record_head(&self, block: u64) {
        self.record_head_at(block, Instant::now());
    }

    fn record_head_at(&self, block: u64, now: Instant) {
        let mut head = self.head.lock();
        let is_progress = !matches!(*head, Some(Head { block: Some(known), .. }) if block <= known);
        if is_progress {
            if head.is_some_and(|known| self.is_stalled_at(known, now)) {
                tracing::info!(block, "chain head is advancing again");
            }
            *head = Some(Head {
                block: Some(block),
                since: now,
                warned: false,
            });
            return;
        }
        if let Some(current) = head.as_mut()
            && !current.warned
            && self.is_stalled_at(*current, now)
        {
            tracing::warn!(block, since = ?current.since, "chain head is not advancing");
            current.warned = true;
        }
    }

    /// Re-evaluates the stall transition without a new head to report: a failed read, a timed out
    /// one, one that reported a value this connector cannot use (such as a negative block number),
    /// or simply a tick while the one in-flight read has not concluded either way.
    ///
    /// Does not touch the known block or restart the clock: no new head is no progress, the same as
    /// a repeated block, so it participates in the same stall check and warn-once logic. Calling
    /// this on every poll tick, not only when a read attempt concludes, matters because a single
    /// slow read can itself run longer than the stall threshold: nothing else would notice that
    /// until it finally resolves, successfully or not.
    pub(crate) fn record_unreadable(&self) {
        self.record_unreadable_at(Instant::now());
    }

    fn record_unreadable_at(&self, now: Instant) {
        let mut head = self.head.lock();
        let Some(current) = head.as_mut() else {
            return;
        };
        if !current.warned && self.is_stalled_at(*current, now) {
            tracing::warn!(since = ?current.since, "chain head could not be read");
            current.warned = true;
        }
    }

    /// Why the head is stalled, if it is.
    pub(crate) fn stall(&self) -> Option<HeadStall> {
        self.stall_at(Instant::now())
    }

    fn stall_at(&self, now: Instant) -> Option<HeadStall> {
        self.head
            .lock()
            .filter(|known| self.is_stalled_at(*known, now))
            .map(|known| known.block.map_or(HeadStall::Unreadable, HeadStall::Stuck))
    }

    fn is_stalled_at(&self, known: Head, now: Instant) -> bool {
        self.stall_after()
            .is_some_and(|stall_after| now.saturating_duration_since(known.since) >= stall_after)
    }

    fn stall_after(&self) -> Option<Duration> {
        self.cfg.stall_after.map(|stall_after| stall_after.max(MIN_STALL_AFTER))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STALL: Duration = Duration::from_secs(60);

    fn health() -> HeadHealth {
        HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_secs(10),
            stall_after: Some(STALL),
        })
    }

    #[test]
    fn head_health_should_not_stall_before_monitoring_starts() {
        assert_eq!(health().stall_at(Instant::now() + STALL * 10), None);
    }

    #[test]
    fn head_health_should_stall_when_no_head_can_be_read_after_monitoring_started() {
        let health = health();
        health.start();

        assert_eq!(health.stall_at(Instant::now()), None);
        assert_eq!(
            health.stall_at(Instant::now() + STALL),
            Some(HeadStall::Unreadable),
            "reads that never succeed are no progress"
        );
    }

    #[test]
    fn head_health_should_keep_the_known_block_but_restart_the_clock_on_start() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);

        // An explicit, later instant: both boundary assertions below derive from this same value,
        // so the restarted clock's own boundary can never coincide with, or be reached before,
        // either query, whatever the scheduler does between the two calls.
        let restarted = start + Duration::from_secs(1);
        health.start_at(restarted);

        assert_eq!(
            health.stall_at(restarted + STALL - Duration::from_millis(1)),
            None,
            "the new connection gets a fresh clock"
        );
        assert_eq!(health.stall_at(restarted + STALL), Some(HeadStall::Stuck(100)));
    }

    #[test]
    fn head_health_should_poll_at_least_twice_per_stall_time() {
        let health = HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_secs(120),
            stall_after: Some(STALL),
        });

        assert_eq!(health.poll_interval(), STALL / 2);
        assert_eq!(
            super::HeadHealth::new(HeadStallConfig::default()).poll_interval(),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn head_health_should_stall_when_the_head_stays_at_one_block() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);
        health.record_head_at(100, start + STALL - Duration::from_secs(1));

        assert_eq!(health.stall_at(start + STALL - Duration::from_secs(1)), None);
        assert_eq!(
            health.stall_at(start + STALL),
            Some(HeadStall::Stuck(100)),
            "a repeated block must not restart the clock"
        );
    }

    #[test]
    fn head_health_should_recover_when_the_head_advances() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);
        assert_eq!(health.stall_at(start + STALL), Some(HeadStall::Stuck(100)));

        health.record_head_at(101, start + STALL);

        assert_eq!(health.stall_at(start + STALL), None);
    }

    #[derive(Clone, Default)]
    struct Logs(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);
    impl tracing::Subscriber for Logs {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(String);
            impl tracing::field::Visit for Fields {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    use std::fmt::Write;
                    write!(&mut self.0, "{}={value:?} ", field.name()).unwrap();
                }
            }
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0.lock().unwrap().push((*event.metadata().level(), fields.0));
        }
    }

    #[test]
    fn head_health_should_warn_once_when_the_head_stalls_and_again_on_a_fresh_stall() {
        use tracing::Level;

        let logs = Logs::default();
        let health = health();
        let start = Instant::now();
        tracing::subscriber::with_default(logs.clone(), || {
            health.record_head_at(100, start);
            health.record_head_at(100, start + STALL);
            health.record_head_at(100, start + STALL + Duration::from_secs(1));
            health.record_head_at(101, start + STALL * 2);
            health.record_head_at(101, start + STALL * 3);
        });

        let entries = logs.0.lock().unwrap();
        assert_eq!(
            entries.len(),
            3,
            "a repeated poll of the same stall must not warn again: {entries:?}"
        );
        assert_eq!(entries[0].0, Level::WARN, "the first stall");
        assert!(entries[0].1.contains("block=100"));
        assert_eq!(entries[1].0, Level::INFO, "the recovery");
        assert!(entries[1].1.contains("block=101"));
        assert_eq!(entries[2].0, Level::WARN, "a fresh stall after the recovery");
        assert!(entries[2].1.contains("block=101"));
    }

    #[test]
    fn head_health_should_warn_once_when_the_head_cannot_be_read_at_all() {
        use tracing::Level;

        let logs = Logs::default();
        let health = health();
        health.start();
        let start = Instant::now();
        tracing::subscriber::with_default(logs.clone(), || {
            health.record_unreadable_at(start);
            health.record_unreadable_at(start + STALL - Duration::from_secs(1));
            health.record_unreadable_at(start + STALL);
            health.record_unreadable_at(start + STALL + Duration::from_secs(1));
        });

        let entries = logs.0.lock().unwrap();
        assert_eq!(
            entries.len(),
            1,
            "a stall that never produces a single successful read must still warn, exactly once: {entries:?}"
        );
        assert_eq!(entries[0].0, Level::WARN);
    }

    #[test]
    fn head_health_should_warn_for_a_single_read_that_outlives_the_stall_threshold() {
        use tracing::Level;

        let logs = Logs::default();
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);

        tracing::subscriber::with_default(logs.clone(), || {
            // A tick fires while a single read is still pending: nothing failed, nothing succeeded
            // yet, but the deadline has already been crossed since the last known progress.
            health.record_unreadable_at(start + STALL);
            // That same pending read concludes afterward, with real progress.
            health.record_head_at(101, start + STALL + Duration::from_secs(1));
        });

        let entries = logs.0.lock().unwrap();
        assert_eq!(
            entries.len(),
            2,
            "the stall noticed while the read was still pending must be warned about, not only the eventual recovery: \
             {entries:?}"
        );
        assert_eq!(
            entries[0].0,
            Level::WARN,
            "the stall, caught while the read was still in flight"
        );
        assert_eq!(
            entries[1].0,
            Level::INFO,
            "the recovery once that pending read finally concludes"
        );
    }

    #[test]
    fn head_health_is_enabled_reflects_whether_stall_after_is_set() {
        let disabled = HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_secs(10),
            stall_after: None,
        });
        assert!(!disabled.is_enabled());
        assert!(health().is_enabled());
    }

    #[test]
    fn head_health_should_ignore_a_head_that_goes_backwards() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);
        health.record_head_at(90, start + STALL - Duration::from_secs(1));

        assert_eq!(health.stall_at(start + STALL), Some(HeadStall::Stuck(100)));
    }

    #[test]
    fn head_health_should_raise_a_zero_stall_time_to_the_minimum() {
        let health = HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::ZERO,
            stall_after: Some(Duration::ZERO),
        });
        let start = Instant::now();
        health.record_head_at(1, start);

        assert_eq!(health.stall_at(start), None, "zero must not report a stall at once");
        assert_eq!(health.stall_at(start + MIN_STALL_AFTER), Some(HeadStall::Stuck(1)));
        assert_eq!(health.poll_interval(), MIN_POLL_INTERVAL);
    }

    #[test]
    fn head_health_should_never_stall_when_disabled() {
        let health = HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_secs(10),
            stall_after: None,
        });
        let start = Instant::now();
        health.start();

        assert_eq!(
            health.stall_at(start + STALL * 100),
            None,
            "a fixture whose simulated head never advances must not be reported degraded"
        );
        assert_eq!(
            health.poll_interval(),
            Duration::from_secs(10),
            "with no stall time to cap it against, the configured interval is used as is"
        );
    }

    #[test]
    fn default_stall_after_matches_blokli_own_indexer_stall_alert() {
        assert_eq!(Some(Duration::from_mins(5)), HeadStallConfig::default().stall_after);
    }
}
