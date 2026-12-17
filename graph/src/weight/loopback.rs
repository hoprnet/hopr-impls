/// Width of one loopback bucket.
pub(super) const LOOPBACK_BUCKET_WIDTH: std::time::Duration = std::time::Duration::from_secs(5);
/// Buckets in the loopback window: 60 s of evidence by default.
///
/// Loops are sent once per probing round, 30 s by default, and a lost one is recorded after the 3 s
/// probe timeout. The window has to span more than one round, or the evidence is gone for most of
/// the time between rounds. Two rounds is the shortest span that bridges the gap with room for a
/// late round; a longer one only delays noticing that a relay stopped returning, because the last
/// good loop stays counted until it expires.
pub(super) const LOOPBACK_BUCKETS: usize = 12;

/// How far back loopback outcomes over an edge are still counted, unless the graph is built with another
/// [`ChannelGraphConfig::loopback_window`](crate::ChannelGraphConfig::loopback_window).
///
/// The probing interval must stay well inside it: a loop is sent once per round, so with a longer
/// interval the evidence expires between rounds and a failing relay reads as unprobed instead of
/// dead. The loopback generator's own configuration is checked against it.
pub const LOOPBACK_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(LOOPBACK_BUCKET_WIDTH.as_secs() * LOOPBACK_BUCKETS as u64);

/// Shortest configurable loopback window: twelve buckets of one second.
pub const MIN_LOOPBACK_WINDOW: std::time::Duration = std::time::Duration::from_secs(LOOPBACK_BUCKETS as u64);

/// Longest configurable loopback window. A longer one only delays noticing a dead relay by that much.
pub const MAX_LOOPBACK_WINDOW: std::time::Duration = std::time::Duration::from_hours(1);

/// Rejects a loopback window outside [`MIN_LOOPBACK_WINDOW`]..=[`MAX_LOOPBACK_WINDOW`].
pub fn validate_loopback_window(window: std::time::Duration) -> Result<(), String> {
    if (MIN_LOOPBACK_WINDOW..=MAX_LOOPBACK_WINDOW).contains(&window) {
        Ok(())
    } else {
        Err(format!(
            "loopback window must be between {MIN_LOOPBACK_WINDOW:?} and {MAX_LOOPBACK_WINDOW:?}, got {window:?}"
        ))
    }
}

/// Loops over an edge from which the return rate, not a single returned loop, judges its relay. Three, not
/// more: a sparse network sees few loops per edge, and a dropping relay should not stay usable for want of
/// a sample.
pub const DEFAULT_MIN_LOOPBACKS_FOR_RATE: u32 = 3;

/// Return rate below which a relay with enough loops is starved. Never zero: a dropping relay still returns
/// the odd loop (on piz-palu-prod they peaked at 0.09, working first hops stayed above 0.25).
pub const DEFAULT_MIN_LOOPBACK_RETURN_RATE: f64 = 0.1;

/// How unlikely the loops lost in a row over an edge must be, at the edge's own return rate, before they end
/// the in-flight floor of [`TransportIntermediates::average_probe_rate_at`].
///
/// A relay that has just died keeps the loops it returned in the window for up to [`LOOPBACK_WINDOW`], and
/// while they read as delivering the floor keeps the edge routable. Loops lost in a row end the floor sooner,
/// but only once the edge's own loss no longer explains them: on a lossless edge with ten or more returned
/// loops in the window the first lost loop does, while an edge that returns a quarter of its loops (the working
/// first hops above) needs about ten in a row. By construction a run that long comes by chance on fewer than one
/// loop in twenty.
const LOST_RUN_SIGNIFICANCE: f64 = 0.05;

/// How the loops over an edge judge its relay. Built from the path planner's configuration by whoever
/// constructs the graph, see [`ChannelGraph::with_starvation`](crate::ChannelGraph::with_starvation).
#[derive(Debug, Copy, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct StarvationParams {
    /// Loops in the window from which the return rate judges the relay. Below it, a single returned loop
    /// keeps the relay and none starves it.
    pub min_loopbacks_for_rate: u32,
    /// Return rate below which a relay with at least `min_loopbacks_for_rate` loops is starved. In `(0, 1]`.
    pub min_return_rate: f64,
}

impl Default for StarvationParams {
    fn default() -> Self {
        Self {
            min_loopbacks_for_rate: DEFAULT_MIN_LOOPBACKS_FOR_RATE,
            min_return_rate: DEFAULT_MIN_LOOPBACK_RETURN_RATE,
        }
    }
}

impl StarvationParams {
    /// Rejects values that would silently disable or invert the verdict.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_loopbacks_for_rate == 0 {
            return Err("min_loopbacks_for_rate must be at least 1".into());
        }
        if !(self.min_return_rate > 0.0 && self.min_return_rate <= 1.0) {
            return Err(format!(
                "min_return_rate must be in (0, 1], got {}: zero never starves a relay that returns the odd loop",
                self.min_return_rate
            ));
        }
        Ok(())
    }
}

/// One bucket of loopback outcomes over an edge, tagged with which bucket of time it is.
///
/// `slot` fits in `u32` (136+ years at the 1 s minimum bucket width). Counts are `u32`: a `u16` bucket
/// saturates within one 5 minute bucket at about 220 loops per second, and neither halving nor dropping
/// outcomes at saturation keeps the rate exact for every order of returns and timeouts.
#[derive(Debug, Copy, Clone, Default, PartialEq)]
struct LoopbackBucket {
    slot: u32,
    sent: u32,
    returned: u32,
}

/// Loopbacks over an edge that returned, against all of them, over the last window (60 s by default).
///
/// Every loop that crosses the edge counts once, returned or failed, so the rate is returned over returned
/// plus failed. A window rather than a moving average: a relay none of whose loops returned reads exactly
/// zero. Below [`StarvationParams::min_loopbacks_for_rate`] loops one returned loop is evidence enough, since
/// an edge may see only one per probing round; from there on the rate has to reach
/// [`StarvationParams::min_return_rate`], because a dropping relay still returns the odd loop.
#[derive(Debug, Copy, Clone, PartialEq)]
pub(super) struct LoopbackWindow {
    epoch: std::time::Instant,
    /// Span of one bucket in nanoseconds: the window over [`LOOPBACK_BUCKETS`].
    bucket_width_ns: u64,
    buckets: [LoopbackBucket; LOOPBACK_BUCKETS],
    /// Loops lost in a row since the latest one that came back.
    pub(super) lost_run: u32,
    /// `false` until at least one loopback has been recorded; lets `counts_at` short-circuit in O(1).
    has_records: bool,
}

impl LoopbackWindow {
    pub(super) fn new(epoch: std::time::Instant) -> Self {
        Self::with_window(epoch, LOOPBACK_WINDOW)
    }

    /// A window that counts outcomes for `window` instead of [`LOOPBACK_WINDOW`].
    ///
    /// `window` must pass [`validate_loopback_window`], or the bucket width is clamped to 1 ns.
    pub(super) fn with_window(epoch: std::time::Instant, window: std::time::Duration) -> Self {
        let width = window / LOOPBACK_BUCKETS as u32;
        Self {
            epoch,
            bucket_width_ns: u64::try_from(width.as_nanos()).unwrap_or(u64::MAX).max(1),
            buckets: [LoopbackBucket::default(); LOOPBACK_BUCKETS],
            lost_run: 0,
            has_records: false,
        }
    }

    #[cfg(test)]
    pub(super) fn bucket_width(&self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.bucket_width_ns)
    }

    /// Whether the loops lost in a row since the latest one that came back are more than the edge's return
    /// rate explains, at [`LOST_RUN_SIGNIFICANCE`].
    ///
    /// The rate is that of the window's loops before the run, smoothed as `(returned + 0.5) / (before + 1)` so
    /// that a few returned loops do not read as a perfect link: after five, one lost loop is still plausible
    /// and it takes a second.
    pub(super) fn lost_run_implausible_at(&self, now: std::time::Instant) -> bool {
        if self.lost_run == 0 {
            return false;
        }
        let (sent, returned) = self.counts_at(now);
        let before = sent.saturating_sub(self.lost_run);
        let rate = ((f64::from(returned) + 0.5) / (f64::from(before) + 1.0)).min(1.0);
        let run = i32::try_from(self.lost_run).unwrap_or(i32::MAX);
        (1.0 - rate).powi(run) < LOST_RUN_SIGNIFICANCE
    }

    fn slot_of(&self, now: std::time::Instant) -> u32 {
        let elapsed_ns = now.saturating_duration_since(self.epoch).as_nanos();
        let slot = if elapsed_ns <= u64::MAX as u128 {
            (elapsed_ns as u64) / self.bucket_width_ns
        } else {
            u64::try_from(elapsed_ns / u128::from(self.bucket_width_ns)).unwrap_or(u64::MAX)
        };
        u32::try_from(slot).unwrap_or(u32::MAX)
    }

    pub(super) fn record_at(&mut self, returned: bool, now: std::time::Instant) {
        self.has_records = true;
        let slot = self.slot_of(now);
        let bucket = &mut self.buckets[(slot as usize) % LOOPBACK_BUCKETS];
        // The bucket belongs to an earlier lap of the ring: its outcomes are out of the window.
        if bucket.slot != slot {
            *bucket = LoopbackBucket {
                slot,
                ..LoopbackBucket::default()
            };
        }
        // u32 holds over 4 billion loops per bucket, beyond what a loop generator can send in one.
        bucket.sent = bucket.sent.saturating_add(1);
        if returned {
            bucket.returned = bucket.returned.saturating_add(1);
        }
        self.lost_run = if returned { 0 } else { self.lost_run.saturating_add(1) };
    }

    /// Loops that crossed the edge in the window, and how many of them returned.
    fn counts_at(&self, now: std::time::Instant) -> (u32, u32) {
        if !self.has_records {
            return (0, 0);
        }
        let current = u64::from(self.slot_of(now));
        self.buckets
            .iter()
            .filter(|bucket| {
                let slot = u64::from(bucket.slot);
                bucket.sent > 0 && slot <= current && slot + LOOPBACK_BUCKETS as u64 > current
            })
            .fold((0u32, 0u32), |(sent, returned), bucket| {
                (
                    sent.saturating_add(bucket.sent),
                    returned.saturating_add(bucket.returned),
                )
            })
    }

    /// `None` when no loopback crossed the edge in the window.
    pub(super) fn rate_at(&self, now: std::time::Instant) -> Option<f64> {
        let (sent, returned) = self.counts_at(now);
        (sent > 0).then(|| f64::from(returned) / f64::from(sent))
    }

    /// Whether the loops over the edge say its relay delivers, or `None` without any.
    pub(super) fn delivers_at(&self, now: std::time::Instant, params: StarvationParams) -> Option<bool> {
        let (sent, returned) = self.counts_at(now);
        if sent == 0 {
            return None;
        }
        // A dropping relay still returns the odd loop. Once the window holds enough loops the return rate
        // judges the relay; below that, one returned loop is all that can be asked.
        if sent >= params.min_loopbacks_for_rate {
            return Some(f64::from(returned) / f64::from(sent) >= params.min_return_rate);
        }
        Some(returned > 0)
    }

    /// Start of the bucket `ahead` buckets after the one holding `now`: the instants at which the
    /// oldest bucket in the window expires.
    pub(super) fn slot_start_at(&self, now: std::time::Instant, ahead: u64) -> Option<std::time::Instant> {
        let slot = u64::from(self.slot_of(now)).saturating_add(ahead);
        let nanos = u128::from(slot).saturating_mul(u128::from(self.bucket_width_ns));
        let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
        self.epoch
            .checked_add(std::time::Duration::new(secs, (nanos % 1_000_000_000) as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_bucket_should_keep_its_return_rate() {
        let now = std::time::Instant::now();
        let mut window = LoopbackWindow::new(now);
        let params = StarvationParams::default();

        // 6,800 returns in 70,000 outcomes is 9.71%, below the 10% threshold, all within one bucket.
        let (total, returns) = (70_000u32, 6_800u32);
        for i in 0..total {
            window.record_at((i + 1) * returns / total > i * returns / total, now);
        }

        let rate = window.rate_at(now).expect("loops were recorded");
        assert!((rate - 0.0971).abs() < 0.005, "rate drifted to {rate}");
        assert_eq!(window.delivers_at(now, params), Some(false));
    }

    /// Records `timeouts` lost loops and `returns` returned ones in one bucket, in the given order.
    fn record_ordered(
        window: &mut LoopbackWindow,
        now: std::time::Instant,
        timeouts: u32,
        returns: u32,
        returns_first: bool,
    ) {
        let (first, second) = if returns_first { (true, false) } else { (false, true) };
        let (n_first, n_second) = if returns_first {
            (returns, timeouts)
        } else {
            (timeouts, returns)
        };
        (0..n_first).for_each(|_| window.record_at(first, now));
        (0..n_second).for_each(|_| window.record_at(second, now));
    }

    #[test]
    fn saturated_bucket_should_weigh_later_outcomes_like_earlier_ones() {
        let params = StarvationParams::default();
        for (returns_first, name) in [(false, "timeouts then returns"), (true, "returns then timeouts")] {
            let now = std::time::Instant::now();
            let mut window = LoopbackWindow::with_window(now, MAX_LOOPBACK_WINDOW);
            // 5,000 returns in 70,535 outcomes is 7.09%, below the 10% threshold.
            record_ordered(&mut window, now, 65_535, 5_000, returns_first);
            let rate = window.rate_at(now).expect("loops were recorded");
            assert!(
                (rate - 5_000.0 / 70_535.0).abs() < 0.001,
                "{name}: rate drifted to {rate}"
            );
            assert_eq!(window.delivers_at(now, params), Some(false), "{name}");
        }
    }
}
