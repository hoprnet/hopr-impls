//! Detects a write path that stopped confirming.
//!
//! Blokli can keep serving reads and subscriptions while the transactions it accepted are no longer
//! tracked to a result, so every write times out. The subscription health cannot show that. This
//! tracker counts the writes whose tracking ended without a result, and the connector reports itself
//! degraded while that count is at the configured threshold.
//!
//! A tracking timeout does not mean the write failed: it may still land. The tracker therefore
//! judges the write path, never a single write, and it does not cancel anything.
//!
//! `ComponentStatus` has no way to report "probing", so once the hold ends, [`WriteHealth::try_admit`]
//! itself admits only one write at a time until that probe resolves, instead of handing every caller
//! their full write budget back at once.

use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// When the connector reports its write path as stalled, and for how long.
///
/// A stalled write path makes callers stop writing, and a caller that stops writing cannot see the
/// path recover. So the report ends on its own after the hold, counted from the last unanswered
/// write: the next write is then the probe. It reports a stall again right away if that write times
/// out as well. Any write that gets an answer ends the stall at once.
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
}

/// The shortest hold; see [`WriteStallConfig::hold`].
const MIN_HOLD: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Streak {
    /// Writes in a row that got no answer.
    unanswered: u32,
    /// When the last of them ended.
    last: Option<Instant>,
    /// Whether the one write admitted after the hold is still waiting for an answer.
    probing: bool,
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

    /// A write was confirmed, reverted, failed validation, or its broadcast rejected by Blokli's RPC:
    /// the chain answered, so the path works.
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
        streak.probing = false;
        if streak.unanswered >= self.threshold() {
            tracing::warn!(
                unanswered = streak.unanswered,
                hold = ?self.hold(),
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
            Some(last) if streak.unanswered >= self.threshold() => now.saturating_duration_since(last) < self.hold(),
            _ => false,
        }
    }

    /// Releases the one write admitted by [`try_admit`](Self::try_admit) without recording an answer
    /// either way.
    ///
    /// Call this once it is known the write will never reach a tracked result: it never became a
    /// tracked transaction, or the caller stopped waiting on it. Otherwise the probe slot would stay
    /// held forever and lock out every later write.
    pub(crate) fn release_probe(&self) {
        self.streak.lock().probing = false;
    }

    /// Whether a write may go out now.
    ///
    /// Below the threshold every write goes. While the path is reported stalled, every write is held
    /// back. Once the hold ends, this admits exactly one write as the probe: a caller's full write
    /// budget does not return until that probe resolves, one way or another, through
    /// [`record_answered`](Self::record_answered), [`record_unanswered`](Self::record_unanswered), or
    /// [`release_probe`](Self::release_probe).
    pub(crate) fn try_admit(&self) -> bool {
        self.try_admit_at(Instant::now())
    }

    fn try_admit_at(&self, now: Instant) -> bool {
        let mut streak = self.streak.lock();
        if streak.unanswered < self.threshold() {
            return true;
        }
        let Some(last) = streak.last else { return true };
        if now.saturating_duration_since(last) < self.hold() {
            return false;
        }
        if streak.probing {
            return false;
        }
        streak.probing = true;
        true
    }

    fn threshold(&self) -> u32 {
        self.cfg.threshold.max(1)
    }

    fn hold(&self) -> Duration {
        self.cfg.hold.max(MIN_HOLD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLD: Duration = Duration::from_secs(60);

    fn health(threshold: u32) -> WriteHealth {
        WriteHealth::new(WriteStallConfig { threshold, hold: HOLD })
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
    fn write_health_should_keep_the_hold_flat_however_many_writes_time_out() {
        let health = health(1);
        for _ in 0..10 {
            health.record_unanswered();
        }
        let last = health.streak.lock().last.expect("recorded");

        assert!(health.is_stalled_at(last + HOLD - Duration::from_secs(1)));
        assert!(
            !health.is_stalled_at(last + HOLD),
            "further timeouts must not lengthen the hold"
        );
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
        });
        health.record_unanswered();

        assert!(health.is_stalled(), "a zero hold must not switch the report off");
        assert_eq!(health.hold(), MIN_HOLD);
    }

    #[test]
    fn write_health_should_not_stall_a_node_that_never_wrote() {
        assert!(!health(1).is_stalled());
    }

    #[test]
    fn write_health_should_gate_concurrent_writes_to_one_probe_after_the_hold() {
        let health = health(1);
        health.record_unanswered();
        let last = health.streak.lock().last.expect("recorded");

        assert!(
            !health.try_admit_at(last + HOLD - Duration::from_secs(1)),
            "still held back during the hold"
        );
        assert!(
            health.try_admit_at(last + HOLD),
            "the first write past the hold is the probe"
        );
        assert!(
            !health.try_admit_at(last + HOLD),
            "a second write must wait for the probe to resolve"
        );
    }

    #[test]
    fn write_health_should_readmit_once_a_released_probe_was_never_resolved() {
        let health = health(1);
        health.record_unanswered();
        let last = health.streak.lock().last.expect("recorded");
        assert!(health.try_admit_at(last + HOLD));
        assert!(
            !health.try_admit_at(last + HOLD),
            "a second write must wait while the probe is outstanding"
        );

        health.release_probe();

        assert!(
            health.try_admit_at(last + HOLD),
            "a write that never reached a tracked result must not lock the gate shut forever"
        );
        assert_eq!(
            1,
            health.streak.lock().unanswered,
            "the streak itself is untouched by a release"
        );
    }

    #[test]
    fn write_health_should_reopen_fully_once_the_probe_is_answered() {
        let health = health(1);
        health.record_unanswered();
        let last = health.streak.lock().last.expect("recorded");
        assert!(health.try_admit_at(last + HOLD));

        health.record_answered();

        assert!(health.try_admit_at(last + HOLD), "recovered: no restriction left");
        assert!(
            health.try_admit_at(last + HOLD),
            "still no restriction for a second write"
        );
    }

    #[test]
    fn write_health_should_restall_and_regate_when_the_probe_times_out() {
        let health = health(1);
        health.record_unanswered();
        let last = health.streak.lock().last.expect("recorded");
        assert!(health.try_admit_at(last + HOLD));

        health.record_unanswered();

        assert!(health.is_stalled(), "the probe's own timeout restarts the hold");
        let new_last = health.streak.lock().last.expect("recorded");
        assert!(!health.try_admit_at(new_last + HOLD - Duration::from_secs(1)));
        assert!(
            health.try_admit_at(new_last + HOLD),
            "a fresh probe is admitted after the new hold"
        );
    }

    #[test]
    fn write_health_should_never_gate_a_healthy_path() {
        let health = health(3);
        assert!(health.try_admit());
        health.record_unanswered();
        assert!(health.try_admit(), "below threshold, no restriction yet");
    }
}
