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
    /// Default is 10 seconds, minimum is 100 milliseconds.
    #[default(Duration::from_secs(10))]
    pub poll_interval: Duration,
    /// How long the head may stay at the same block before the chain is reported as degraded.
    ///
    /// Default is 1 minute, minimum is 1 second: a shorter value, zero included, is raised to it, so
    /// the report cannot be switched off by accident. Failed reads count as no progress.
    #[default(Duration::from_mins(1))]
    pub stall_after: Duration,
}

/// The shortest poll interval; see [`HeadStallConfig::poll_interval`].
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// The shortest stall time; see [`HeadStallConfig::stall_after`].
const MIN_STALL_AFTER: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
struct Head {
    block: u64,
    /// When the head last moved to `block`.
    since: Instant,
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
        self.cfg.poll_interval.max(MIN_POLL_INTERVAL)
    }

    /// Records the head read from Blokli. Only a new highest block restarts the clock.
    pub(crate) fn record_head(&self, block: u64) {
        self.record_head_at(block, Instant::now());
    }

    fn record_head_at(&self, block: u64, now: Instant) {
        let mut head = self.head.lock();
        match *head {
            Some(known) if block <= known.block => {}
            previous => {
                if previous.is_some_and(|known| self.is_stalled_at(known, now)) {
                    tracing::info!(block, "chain head is advancing again");
                }
                *head = Some(Head { block, since: now });
            }
        }
    }

    /// The block the stalled head sits at, if it is stalled.
    pub(crate) fn stalled_at(&self) -> Option<u64> {
        self.stalled_at_time(Instant::now())
    }

    fn stalled_at_time(&self, now: Instant) -> Option<u64> {
        self.head
            .lock()
            .filter(|known| self.is_stalled_at(*known, now))
            .map(|known| known.block)
    }

    fn is_stalled_at(&self, known: Head, now: Instant) -> bool {
        now.saturating_duration_since(known.since) >= self.cfg.stall_after.max(MIN_STALL_AFTER)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STALL: Duration = Duration::from_secs(60);

    fn health() -> HeadHealth {
        HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_secs(10),
            stall_after: STALL,
        })
    }

    #[test]
    fn head_health_should_not_stall_before_the_first_head_is_read() {
        assert_eq!(health().stalled_at_time(Instant::now() + STALL * 10), None);
    }

    #[test]
    fn head_health_should_stall_when_the_head_stays_at_one_block() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);
        health.record_head_at(100, start + STALL - Duration::from_secs(1));

        assert_eq!(health.stalled_at_time(start + STALL - Duration::from_secs(1)), None);
        assert_eq!(
            health.stalled_at_time(start + STALL),
            Some(100),
            "a repeated block must not restart the clock"
        );
    }

    #[test]
    fn head_health_should_recover_when_the_head_advances() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);
        assert_eq!(health.stalled_at_time(start + STALL), Some(100));

        health.record_head_at(101, start + STALL);

        assert_eq!(health.stalled_at_time(start + STALL), None);
    }

    #[test]
    fn head_health_should_ignore_a_head_that_goes_backwards() {
        let health = health();
        let start = Instant::now();
        health.record_head_at(100, start);
        health.record_head_at(90, start + STALL - Duration::from_secs(1));

        assert_eq!(health.stalled_at_time(start + STALL), Some(100));
    }

    #[test]
    fn head_health_should_raise_a_zero_stall_time_to_the_minimum() {
        let health = HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::ZERO,
            stall_after: Duration::ZERO,
        });
        let start = Instant::now();
        health.record_head_at(1, start);

        assert_eq!(
            health.stalled_at_time(start),
            None,
            "zero must not report a stall at once"
        );
        assert_eq!(health.stalled_at_time(start + MIN_STALL_AFTER), Some(1));
        assert_eq!(health.poll_interval(), MIN_POLL_INTERVAL);
    }
}
