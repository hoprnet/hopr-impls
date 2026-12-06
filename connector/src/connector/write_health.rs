//! Detects a write path that stopped confirming.
//!
//! Blokli can keep serving reads and subscriptions while the transactions it accepted are no longer
//! tracked to a result, so every write times out. The subscription health cannot show that. This
//! tracker counts the writes whose tracking ended without a result, and the connector reports itself
//! degraded while that count is at the configured threshold.
//!
//! A tracking timeout does not mean the write failed: it may still land. The tracker therefore
//! judges the write path, never a single write, and it does not cancel anything.

use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// When the connector reports its write path as stalled, and for how long.
///
/// A stalled write path makes callers stop writing, and a caller that stops writing cannot see the
/// path recover. So the report ends on its own after a hold: the next write is then the probe. It
/// reports a stall again right away if that write times out as well, and each further timeout
/// doubles the hold, up to `max_hold`. Any write that gets an answer ends the stall.
#[derive(Clone, Copy, Debug, PartialEq, Eq, smart_default::SmartDefault)]
pub struct WriteStallConfig {
    /// Writes in a row whose tracking timed out, or failed on the transport, before the write path
    /// counts as stalled.
    ///
    /// Default is 3, minimum is 1.
    #[default(3)]
    pub threshold: u32,
    /// How long the write path is reported as stalled after the threshold is reached.
    ///
    /// Default is 5 minutes, minimum is 1 second: a shorter value, zero included, is raised to it, so
    /// the report cannot be switched off by accident.
    #[default(Duration::from_mins(5))]
    pub hold: Duration,
    /// Longest hold, once further writes have timed out.
    ///
    /// Default is 30 minutes.
    #[default(Duration::from_mins(30))]
    pub max_hold: Duration,
}

/// The shortest hold; see [`WriteStallConfig::hold`].
const MIN_HOLD: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Streak {
    /// Writes in a row that got no answer.
    unanswered: u32,
    /// When the last of them ended.
    last: Option<Instant>,
}

/// Tracks whether the writes of the connector still get an answer.
#[derive(Debug)]
pub(crate) struct WriteHealth {
    cfg: WriteStallConfig,
    streak: Mutex<Streak>,
}

impl WriteHealth {
    pub(crate) fn new(cfg: WriteStallConfig) -> Self {
        Self {
            cfg,
            streak: Mutex::default(),
        }
    }

    /// A write was confirmed, reverted or refused by Blokli: the chain answered, so the path works.
    pub(crate) fn record_answered(&self) {
        let before = std::mem::take(&mut *self.streak.lock()).unanswered;
        if before >= self.threshold() {
            tracing::info!("chain writes are getting an answer again");
        }
    }

    /// A write's tracking ended without a result.
    pub(crate) fn record_unanswered(&self) {
        let mut streak = self.streak.lock();
        streak.unanswered = streak.unanswered.saturating_add(1);
        streak.last = Some(Instant::now());
        if streak.unanswered >= self.threshold() {
            tracing::warn!(
                unanswered = streak.unanswered,
                hold = ?self.hold_for(streak.unanswered),
                "chain writes are not being confirmed; reporting the chain as degraded"
            );
        }
    }

    /// Whether the write path is currently reported as stalled.
    pub(crate) fn is_stalled(&self) -> bool {
        self.is_stalled_at(Instant::now())
    }

    fn is_stalled_at(&self, now: Instant) -> bool {
        let streak = self.streak.lock();
        match streak.last {
            Some(last) if streak.unanswered >= self.threshold() => {
                now.saturating_duration_since(last) < self.hold_for(streak.unanswered)
            }
            _ => false,
        }
    }

    fn threshold(&self) -> u32 {
        self.cfg.threshold.max(1)
    }

    fn hold_for(&self, unanswered: u32) -> Duration {
        let doublings = unanswered.saturating_sub(self.threshold()).min(16);
        let hold = self.cfg.hold.max(MIN_HOLD);
        hold.saturating_mul(1 << doublings).min(self.cfg.max_hold.max(hold))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLD: Duration = Duration::from_secs(60);

    fn health(threshold: u32) -> WriteHealth {
        WriteHealth::new(WriteStallConfig {
            threshold,
            hold: HOLD,
            max_hold: HOLD * 4,
        })
    }

    #[test]
    fn write_health_should_stall_once_the_threshold_of_unanswered_writes_is_reached() {
        let health = health(3);

        health.record_unanswered();
        health.record_unanswered();
        assert!(!health.is_stalled(), "two writes are below the threshold");

        health.record_unanswered();
        assert!(health.is_stalled(), "the third unanswered write reaches it");
    }

    #[test]
    fn write_health_should_recover_when_a_write_gets_an_answer() {
        let health = health(2);
        health.record_unanswered();
        health.record_unanswered();
        assert!(health.is_stalled());

        health.record_answered();

        assert!(!health.is_stalled());
        health.record_unanswered();
        assert!(!health.is_stalled(), "the count starts again after an answer");
    }

    #[test]
    fn write_health_should_stop_reporting_a_stall_after_the_hold() {
        let health = health(1);
        health.record_unanswered();
        let last = health.streak.lock().last.expect("recorded");

        assert!(health.is_stalled_at(last + HOLD - Duration::from_secs(1)));
        assert!(
            !health.is_stalled_at(last + HOLD),
            "callers must be able to send the write that probes the path"
        );
    }

    #[test]
    fn write_health_should_double_the_hold_with_every_further_timeout_up_to_the_maximum() {
        let health = health(1);
        let holds: Vec<Duration> = (1..=5).map(|unanswered| health.hold_for(unanswered)).collect();

        assert_eq!(holds, [HOLD, HOLD * 2, HOLD * 4, HOLD * 4, HOLD * 4]);
    }

    #[test]
    fn write_health_should_treat_a_zero_threshold_as_one() {
        let health = health(0);
        health.record_unanswered();

        assert!(health.is_stalled());
    }

    #[test]
    fn write_health_should_raise_a_zero_hold_to_the_minimum_instead_of_never_reporting() {
        let health = WriteHealth::new(WriteStallConfig {
            threshold: 1,
            hold: Duration::ZERO,
            max_hold: Duration::ZERO,
        });
        health.record_unanswered();

        assert!(health.is_stalled(), "a zero hold must not switch the report off");
        assert_eq!(health.hold_for(1), MIN_HOLD);
    }

    #[test]
    fn write_health_should_not_stall_a_node_that_never_wrote() {
        assert!(!health(1).is_stalled());
    }
}
