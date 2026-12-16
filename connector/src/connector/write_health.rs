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
//! their full write budget back at once. The admitted write gets an [`Admission`] back, carrying a
//! [`ProbeToken`] when it is the probe: only that write's own resolution can release or clear its
//! reservation, so an unrelated write finishing late cannot free a slot it never held.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use parking_lot::Mutex;

/// When the connector reports its write path as stalled, and for how long.
///
/// A stalled write path makes callers stop writing, and a caller that stops writing cannot see the
/// path recover. So the report ends on its own after the hold, counted from the last unanswered
/// write: the next write is then the probe. It reports a stall again right away if that write times
/// out as well. Any write that gets an answer ends the stall at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, smart_default::SmartDefault)]
pub struct WriteStallConfig {
    /// Writes in a row with no conclusive answer, whether their tracking timed out, failed on the
    /// transport, or their submit-phase outcome was neither an accept nor a recognized refusal,
    /// before the write path counts as stalled.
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

/// Identifies the single write admitted as the recovery probe, so it is the only one that can release
/// or clear its own reservation.
///
/// A write that releases or resolves late, after its own reservation has already been cleared or
/// handed to a later write, must not be able to touch that later one: every check against the current
/// reservation goes through an exact match on this token, not just "is something outstanding".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbeToken(u64);

/// What [`WriteHealth::try_admit`] granted a write that was allowed to go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Below the gate: this write holds no reservation, and resolving it has no effect on the gate.
    Clear,
    /// Admitted as the one outstanding probe. The holder must eventually resolve it, through
    /// [`WriteHealth::record_answered`], [`WriteHealth::record_unanswered`], or
    /// [`WriteHealth::release_probe`].
    Probing(ProbeToken),
}

#[derive(Debug, Default)]
struct Streak {
    /// Writes in a row that got no answer.
    unanswered: u32,
    /// When the last of them ended.
    last: Option<Instant>,
    /// The reservation currently outstanding, if any.
    probe: Option<ProbeToken>,
}

/// Tracks whether the writes of the connector still get an answer.
#[derive(Debug)]
pub(crate) struct WriteHealth {
    cfg: WriteStallConfig,
    streak: Mutex<Streak>,
    /// Bumped on every reservation granted. Kept outside `streak` so a [`record_answered`](Self::record_answered)
    /// reset cannot make a later reservation reuse a token a stale, long-delayed release might still carry.
    next_probe: AtomicU64,
}

impl WriteHealth {
    pub(crate) fn new(cfg: WriteStallConfig) -> Self {
        Self {
            cfg,
            streak: Mutex::default(),
            next_probe: AtomicU64::new(0),
        }
    }

    /// A write was confirmed, reverted, or failed validation: a tracked, conclusive outcome, so the
    /// chain answered and the path works, whichever write holds the current reservation if any. Not
    /// a submit-phase RPC rejection: that is a recognized refusal from the broadcast pipeline, not
    /// proof the write path as a whole is healthy, so it does not clear the streak (see
    /// [`record_unanswered`](Self::record_unanswered)).
    pub(crate) fn record_answered(&self) {
        let before = std::mem::take(&mut *self.streak.lock()).unanswered;
        if before >= self.threshold() {
            tracing::info!("chain writes are getting an answer again");
        }
    }

    /// A write's tracking ended without a result.
    ///
    /// `admission` is this write's own [`Admission`] from [`try_admit`](Self::try_admit): if it is
    /// still the current reservation, releases it so a fresh probe is granted after a new hold;
    /// otherwise this write never held the gate, so only the counter is affected.
    pub(crate) fn record_unanswered(&self, admission: Admission) {
        let mut streak = self.streak.lock();
        streak.unanswered = streak.unanswered.saturating_add(1);
        streak.last = Some(Instant::now());
        if let Admission::Probing(token) = admission
            && streak.probe == Some(token)
        {
            streak.probe = None;
        }
        if streak.unanswered >= self.threshold() {
            tracing::warn!(
                unanswered = streak.unanswered,
                hold = ?self.hold(),
                "chain writes are not being confirmed; reporting the chain as degraded"
            );
        }
    }

    /// Whether the write path is currently reported as stalled.
    ///
    /// `false` as soon as the hold ends, whether or not the probe it admits has resolved yet: see
    /// [`has_outstanding_probe`](Self::has_outstanding_probe) for that.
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

    /// Whether a write is currently admitted as the probe and has not yet resolved.
    ///
    /// The hold ending admits exactly one write and clears [`is_stalled`](Self::is_stalled) at
    /// once, before that write's own outcome is known. A caller gating on admission to decide
    /// whether a write may go out needs both checks: this one covers the gap `is_stalled` cannot,
    /// between the hold ending and the probe resolving.
    pub(crate) fn has_outstanding_probe(&self) -> bool {
        self.streak.lock().probe.is_some()
    }

    /// Releases `admission`'s reservation, if it still holds one and it is still the current one,
    /// without recording an answer either way.
    ///
    /// Call this once it is known the write will never reach a tracked result: it never became a
    /// tracked transaction, or the caller stopped waiting on it. Otherwise the probe slot would stay
    /// held forever and lock out every later write. A no-op for [`Admission::Clear`], and for a
    /// [`Admission::Probing`] token that is no longer the current reservation.
    pub(crate) fn release_probe(&self, admission: Admission) {
        if let Admission::Probing(token) = admission {
            let mut streak = self.streak.lock();
            if streak.probe == Some(token) {
                streak.probe = None;
            }
        }
    }

    /// Whether a write may go out now, and the reservation it was granted if admission required one.
    ///
    /// Below the threshold every write goes, holding no reservation ([`Admission::Clear`]). While the
    /// path is reported stalled, every write is held back (`None`). Once the hold ends, this admits
    /// exactly one write as the probe: a caller's full write budget does not return until that probe
    /// resolves, one way or another, through [`record_answered`](Self::record_answered),
    /// [`record_unanswered`](Self::record_unanswered), or [`release_probe`](Self::release_probe).
    pub(crate) fn try_admit(&self) -> Option<Admission> {
        self.try_admit_at(Instant::now())
    }

    fn try_admit_at(&self, now: Instant) -> Option<Admission> {
        let mut streak = self.streak.lock();
        if streak.unanswered < self.threshold() {
            return Some(Admission::Clear);
        }
        let Some(last) = streak.last else {
            return Some(Admission::Clear);
        };
        if now.saturating_duration_since(last) < self.hold() {
            return None;
        }
        if streak.probe.is_some() {
            return None;
        }
        let token = ProbeToken(self.next_probe.fetch_add(1, Ordering::Relaxed));
        streak.probe = Some(token);
        Some(Admission::Probing(token))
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

        health.record_unanswered(Admission::Clear);
        health.record_unanswered(Admission::Clear);
        assert!(!health.is_stalled(), "two writes are below the threshold");

        health.record_unanswered(Admission::Clear);
        assert!(health.is_stalled(), "the third unanswered write reaches it");
    }

    #[test]
    fn write_health_should_recover_when_a_write_gets_an_answer() {
        let health = health(2);
        health.record_unanswered(Admission::Clear);
        health.record_unanswered(Admission::Clear);
        assert!(health.is_stalled());

        health.record_answered();

        assert!(!health.is_stalled());
        health.record_unanswered(Admission::Clear);
        assert!(!health.is_stalled(), "the count starts again after an answer");
    }

    #[test]
    fn write_health_should_stop_reporting_a_stall_after_the_hold() {
        let health = health(1);
        health.record_unanswered(Admission::Clear);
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
            health.record_unanswered(Admission::Clear);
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
        health.record_unanswered(Admission::Clear);

        assert!(health.is_stalled());
    }

    #[test]
    fn write_health_should_raise_a_zero_hold_to_the_minimum_instead_of_never_reporting() {
        let health = WriteHealth::new(WriteStallConfig {
            threshold: 1,
            hold: Duration::ZERO,
        });
        health.record_unanswered(Admission::Clear);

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
        health.record_unanswered(Admission::Clear);
        let last = health.streak.lock().last.expect("recorded");

        assert_eq!(
            None,
            health.try_admit_at(last + HOLD - Duration::from_secs(1)),
            "still held back during the hold"
        );
        assert!(
            matches!(health.try_admit_at(last + HOLD), Some(Admission::Probing(_))),
            "the first write past the hold is the probe"
        );
        assert_eq!(
            None,
            health.try_admit_at(last + HOLD),
            "a second write must wait for the probe to resolve"
        );
    }

    #[test]
    fn write_health_should_readmit_once_a_released_probe_was_never_resolved() {
        let health = health(1);
        health.record_unanswered(Admission::Clear);
        let last = health.streak.lock().last.expect("recorded");
        let probe = health.try_admit_at(last + HOLD).expect("admitted as the probe");
        assert_eq!(
            None,
            health.try_admit_at(last + HOLD),
            "a second write must wait while the probe is outstanding"
        );

        health.release_probe(probe);

        assert!(
            health.try_admit_at(last + HOLD).is_some(),
            "a write that never reached a tracked result must not lock the gate shut forever"
        );
        assert_eq!(
            1,
            health.streak.lock().unanswered,
            "the streak itself is untouched by a release"
        );
    }

    #[test]
    fn write_health_should_not_let_an_unrelated_write_release_someone_elses_probe() {
        let health = health(1);
        health.record_unanswered(Admission::Clear);
        let last = health.streak.lock().last.expect("recorded");
        let stale_probe = health.try_admit_at(last + HOLD).expect("admitted as the probe");

        // The stale probe resolves, which would normally free the slot for a fresh one.
        health.record_unanswered(stale_probe);
        let fresh_probe = health
            .try_admit_at(last + HOLD + HOLD)
            .expect("a fresh probe granted after the stale one resolved");

        // A late release carrying the stale token must not touch the fresh reservation.
        health.release_probe(stale_probe);

        assert_eq!(
            None,
            health.try_admit_at(last + HOLD + HOLD),
            "the fresh probe is still outstanding; the stale token cannot release it"
        );
        health.release_probe(fresh_probe);
        assert!(health.try_admit_at(last + HOLD + HOLD).is_some());
    }

    #[test]
    fn write_health_has_outstanding_probe_covers_the_gap_is_stalled_cannot() {
        let health = health(1);
        health.record_unanswered(Admission::Clear);
        let last = health.streak.lock().last.expect("recorded");

        assert!(!health.has_outstanding_probe(), "nothing granted yet");

        let probe = health.try_admit_at(last + HOLD).expect("admitted as the probe");
        assert!(
            !health.is_stalled_at(last + HOLD),
            "is_stalled clears the instant the hold ends"
        );
        assert!(
            health.has_outstanding_probe(),
            "but the probe granted at that exact moment has not resolved yet"
        );

        health.release_probe(probe);
        assert!(!health.has_outstanding_probe(), "resolved: no longer outstanding");
    }

    #[test]
    fn write_health_should_reopen_fully_once_the_probe_is_answered() {
        let health = health(1);
        health.record_unanswered(Admission::Clear);
        let last = health.streak.lock().last.expect("recorded");
        assert!(health.try_admit_at(last + HOLD).is_some());

        health.record_answered();

        assert!(
            health.try_admit_at(last + HOLD).is_some(),
            "recovered: no restriction left"
        );
        assert!(
            health.try_admit_at(last + HOLD).is_some(),
            "still no restriction for a second write"
        );
    }

    #[test]
    fn write_health_should_restall_and_regate_when_the_probe_times_out() {
        let health = health(1);
        health.record_unanswered(Admission::Clear);
        let last = health.streak.lock().last.expect("recorded");
        let probe = health.try_admit_at(last + HOLD).expect("admitted as the probe");

        health.record_unanswered(probe);

        assert!(health.is_stalled(), "the probe's own timeout restarts the hold");
        let new_last = health.streak.lock().last.expect("recorded");
        assert_eq!(None, health.try_admit_at(new_last + HOLD - Duration::from_secs(1)));
        assert!(
            health.try_admit_at(new_last + HOLD).is_some(),
            "a fresh probe is admitted after the new hold"
        );
    }

    #[test]
    fn write_health_should_never_gate_a_healthy_path() {
        let health = health(3);
        assert_eq!(Some(Admission::Clear), health.try_admit());
        health.record_unanswered(Admission::Clear);
        assert_eq!(
            Some(Admission::Clear),
            health.try_admit(),
            "below threshold, no restriction yet"
        );
    }
}
