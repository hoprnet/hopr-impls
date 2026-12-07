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
    /// Default is 10 seconds, minimum is 100 milliseconds. It is capped at half of `stall_after`, so
    /// that a head which advances is never reported as stalled between two reads.
    #[default(Duration::from_secs(10))]
    pub poll_interval: Duration,
    /// How long the head may stay at the same block before the chain is reported as degraded.
    ///
    /// Default is 1 minute, minimum is 1 second: a shorter value, zero included, is raised to it, so
    /// the report cannot be switched off by accident. Failed reads count as no progress, and the
    /// clock starts when the connector connects, so a head that can never be read stalls too.
    #[default(Duration::from_mins(1))]
    pub stall_after: Duration,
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
        self.cfg
            .poll_interval
            .min(self.stall_after() / 2)
            .max(MIN_POLL_INTERVAL)
    }

    /// Starts the stall clock for a head that has not been read yet. A known head keeps its block and
    /// gets a new clock, so a reconnection does not report a stall that ended with the old connection.
    pub(crate) fn start(&self) {
        let now = Instant::now();
        let mut head = self.head.lock();
        *head = Some(Head {
            block: head.and_then(|known| known.block),
            since: now,
        });
    }

    /// Records the head read from Blokli. Only a new highest block restarts the clock.
    pub(crate) fn record_head(&self, block: u64) {
        self.record_head_at(block, Instant::now());
    }

    fn record_head_at(&self, block: u64, now: Instant) {
        let mut head = self.head.lock();
        match *head {
            Some(Head { block: Some(known), .. }) if block <= known => {}
            previous => {
                if previous.is_some_and(|known| self.is_stalled_at(known, now)) {
                    tracing::info!(block, "chain head is advancing again");
                }
                *head = Some(Head {
                    block: Some(block),
                    since: now,
                });
            }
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
        now.saturating_duration_since(known.since) >= self.stall_after()
    }

    fn stall_after(&self) -> Duration {
        self.cfg.stall_after.max(MIN_STALL_AFTER)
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

        health.start();

        assert_eq!(
            health.stall_at(start + STALL),
            None,
            "the new connection gets a fresh clock"
        );
        assert_eq!(health.stall_at(Instant::now() + STALL), Some(HeadStall::Stuck(100)));
    }

    #[test]
    fn head_health_should_poll_at_least_twice_per_stall_time() {
        let health = HeadHealth::new(HeadStallConfig {
            poll_interval: Duration::from_secs(120),
            stall_after: STALL,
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
            stall_after: Duration::ZERO,
        });
        let start = Instant::now();
        health.record_head_at(1, start);

        assert_eq!(health.stall_at(start), None, "zero must not report a stall at once");
        assert_eq!(health.stall_at(start + MIN_STALL_AFTER), Some(HeadStall::Stuck(1)));
        assert_eq!(health.poll_interval(), MIN_POLL_INTERVAL);
    }
}
