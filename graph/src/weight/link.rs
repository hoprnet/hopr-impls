use hopr_api::graph::{EdgeLinkObservable, traits::EdgeTransportMeasurement};
use hopr_utils::statistics::ExponentialMovingAverage;

/// Probes an edge needs before its success rate is more than its most recent outcome.
///
/// This is the averaging window of `TransportLinkMeasurement`'s probe success rate, the longest
/// average an edge keeps. Probing that stops re-probing a connected neighbour before this many
/// samples would stop on noise rather than on a measurement, so a caller that decides how many
/// stable samples it waits for must not go below this value.
pub const PROBE_SUCCESS_AVERAGING_WINDOW: usize = 5;

/// A representation of a individual neighbor link measurement
#[derive(Debug, Copy, Clone, Default, PartialEq)]
pub struct TransportLinkMeasurement {
    /// `None` until a probe has succeeded. The average cannot express "no samples yet" on its own —
    /// an untouched EMA reads `0.0`, which is also a legitimate measured latency — so absence is
    /// carried by the `Option` rather than by a parallel counter that could disagree with it.
    latency_average: Option<ExponentialMovingAverage<3>>,
    probe_success_rate: ExponentialMovingAverage<{ PROBE_SUCCESS_AVERAGING_WINDOW }>,
    /// Recorded probe outcomes, successful or not. The EMA cannot express "no samples yet":
    /// an all-failed stream holds exactly `0.0`, the same as its initial value.
    samples: u64,
}

impl TransportLinkMeasurement {
    /// A success that carries no timing: counts toward the rate and leaves the latency average alone.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(super) fn credit(&mut self) {
        self.samples = self.samples.saturating_add(1);
        self.probe_success_rate.update(1.0);
    }
}

impl TransportLinkMeasurement {
    /// Probe outcomes recorded for this link, successful or not.
    ///
    /// Unlike [`EdgeLinkObservable::average_probe_rate`] this tells "measured and failing" from
    /// "never measured", which is what a caller needs to decide whether a peer has been sampled
    /// enough to be left alone. It is a lifetime total: a caller that needs a count since some
    /// earlier point must take the difference.
    ///
    /// Interim: the count belongs in the interface rather than here, see hopr-api#178, and this
    /// accessor goes when it lands (hopr-impls#120).
    pub fn probe_samples(&self) -> u64 {
        self.samples
    }
}

impl EdgeLinkObservable for TransportLinkMeasurement {
    fn record(&mut self, measurement: EdgeTransportMeasurement) {
        self.samples = self.samples.saturating_add(1);
        if let Ok(latency) = measurement {
            // Sub-millisecond resolution: the intermediate latency is a `saturating_sub` residual
            // that legitimately lands at or near zero, and truncating it to whole milliseconds
            // would store `0` — read back as "never measured" and scored as such.
            self.latency_average
                .get_or_insert_default()
                .update(latency.as_secs_f64() * 1000.0);
            self.probe_success_rate.update(1.0);
        } else {
            self.probe_success_rate.update(0.0);
        }
    }

    /// `None` until a probe has succeeded. Presence, not magnitude: a measured zero is a real
    /// latency and must not read as an absent one.
    fn average_latency(&self) -> Option<std::time::Duration> {
        self.latency_average
            .map(|avg| std::time::Duration::from_secs_f64(avg.get().max(0.0) / 1000.0))
    }

    fn average_probe_rate(&self) -> Option<f64> {
        (self.samples > 0).then(|| self.probe_success_rate.get())
    }

    /// `None` until a probe has been recorded; `Some(0.0)` once measured and found unusable.
    fn score(&self) -> Option<f64> {
        self.average_probe_rate()
            .map(|rate| rate * self.average_latency().map_or(NO_LATENCY_DATA_FLOOR, latency_score))
    }
}

/// Half-score latency for the smooth continuous latency curve (`1.0 / (1.0 + ms / 100.0)`).
///
/// At 0 ms the multiplier is 1.0; at 100 ms it equals `DEFAULT_EDGE_PENALTY` (0.5); strictly
/// decreasing across the entire domain with no step-band cliffs or blind spots.
const LATENCY_HALF_SCORE_MS: f64 = 100.0;

/// Latency multiplier for an intermediate edge that carries delivery evidence (SURBs or un-timed
/// loopback credits) without any latency measurement on either stream. Matches 100 ms (`0.5`), so
/// at equal delivery rate any measured link faster than 100 ms outranks an unmeasured-latency
/// SURB-only link (the composed score remains `rate * latency_factor`).
pub(super) const UNMEASURED_LATENCY_SCORE: f64 = 0.5;

/// What a *measured* latency is worth. The lower the latency, the more useful the link.
///
/// Takes a `Duration` rather than an `Option` deliberately. What the absence of a latency costs is
/// the caller's decision, not this function's: a link that was probed and never answered has earned
/// [`NO_LATENCY_DATA_FLOOR`], while an intermediate edge known only from SURB round-trips has no
/// latency to report *by construction* and falls back to the immediate latency or
/// [`UNMEASURED_LATENCY_SCORE`].
pub(super) fn latency_score(latency: std::time::Duration) -> f64 {
    let ms = latency.as_secs_f64() * 1000.0;
    1.0 / (1.0 + ms.max(0.0) / LATENCY_HALF_SCORE_MS)
}

/// Latency factor for a link whose probes produced no timing at all.
const NO_LATENCY_DATA_FLOOR: f64 = 0.05;

/// Window size for the intermediate latency minimum estimator.
///
/// HOPR relays inject strictly positive random exponential mixing delays (RFC-0006 §4). Taking
/// the minimum of the last `INTERMEDIATE_LATENCY_WINDOW` residual samples strips random mixing
/// spikes while converging to true congestion within five samples.
const INTERMEDIATE_LATENCY_WINDOW: usize = 5;

/// Fixed-size sliding window keeping the minimum residual latency of the last few loopback probes.
#[derive(Debug, Copy, Clone, Default, PartialEq)]
pub(super) struct MinLatencyWindow {
    samples_ms: [f64; INTERMEDIATE_LATENCY_WINDOW],
    count: u8,
    next: u8,
}

impl MinLatencyWindow {
    pub(super) fn record(&mut self, latency: std::time::Duration) {
        self.samples_ms[usize::from(self.next)] = latency.as_secs_f64() * 1000.0;
        self.next = (self.next + 1) % INTERMEDIATE_LATENCY_WINDOW as u8;
        self.count = self.count.saturating_add(1).min(INTERMEDIATE_LATENCY_WINDOW as u8);
    }

    pub(super) fn min(&self) -> Option<std::time::Duration> {
        if self.count == 0 {
            return None;
        }
        let min_ms = self.samples_ms[..usize::from(self.count)]
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min);
        min_ms
            .is_finite()
            .then(|| std::time::Duration::from_secs_f64(min_ms.max(0.0) / 1000.0))
    }
}
