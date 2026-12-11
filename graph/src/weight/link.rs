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
#[derive(Debug, Copy, Clone, PartialEq)]
pub struct TransportLinkMeasurement {
    /// `None` until a probe has succeeded. The average cannot express "no samples yet" on its own —
    /// an untouched EMA reads `0.0`, which is also a legitimate measured latency — so absence is
    /// carried by the `Option` rather than by a parallel counter that could disagree with it.
    latency_average: Option<ExponentialMovingAverage<3>>,
    probe_success_rate: ExponentialMovingAverage<{ PROBE_SUCCESS_AVERAGING_WINDOW }>,
    /// Recorded probe outcomes, successful or not. The EMA cannot express "no samples yet":
    /// an all-failed stream holds exactly `0.0`, the same as its initial value.
    samples: u64,
    /// Latency curve half-score (ms) inherited from [`ChannelGraphConfig`].
    half_score_ms: f64,
    /// No-timing latency floor inherited from [`ChannelGraphConfig`].
    no_latency_data_floor: f64,
}

impl Default for TransportLinkMeasurement {
    fn default() -> Self {
        Self::with_latency(LatencyScoringParams::default())
    }
}

impl TransportLinkMeasurement {
    /// Creates an empty measurement stream using custom latency scoring parameters.
    pub(super) fn with_latency(latency: LatencyScoringParams) -> Self {
        Self {
            latency_average: None,
            probe_success_rate: ExponentialMovingAverage::default(),
            samples: 0,
            half_score_ms: latency.half_score_ms,
            no_latency_data_floor: latency.no_latency_data_floor,
        }
    }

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
        self.average_probe_rate().map(|rate| {
            rate * self.average_latency().map_or(self.no_latency_data_floor, |d| {
                latency_score_with_half(d, self.half_score_ms)
            })
        })
    }
}

#[inline]
pub(super) fn latency_score_with_half(latency: std::time::Duration, half_score_ms: f64) -> f64 {
    let ms = latency.as_secs_f64() * 1000.0;
    1.0 / (1.0 + ms.max(0.0) / half_score_ms)
}

/// Default half-score latency in milliseconds for the smooth continuous latency curve
/// (`1.0 / (1.0 + ms / half_score_ms)`).
///
/// At 0 ms the multiplier is 1.0; at 100 ms it equals `DEFAULT_EDGE_PENALTY` (0.5); strictly
/// decreasing across the entire domain with no step-band cliffs or blind spots.
pub const DEFAULT_LATENCY_HALF_SCORE_MS: f64 = 100.0;

/// Default latency multiplier for an intermediate edge that carries delivery evidence (SURBs or
/// un-timed loopback credits) without any latency measurement on either stream. Matches 100 ms
/// (`0.5`), so at equal delivery rate any measured link faster than 100 ms outranks an
/// unmeasured-latency SURB-only link (the composed score remains `rate * latency_factor`).
pub const DEFAULT_UNMEASURED_LATENCY_SCORE: f64 = 0.5;

/// Default latency factor for a link whose probes produced no timing at all.
pub const DEFAULT_NO_LATENCY_DATA_FLOOR: f64 = 0.05;

/// Default window size for the intermediate latency minimum estimator.
///
/// HOPR relays inject strictly positive random exponential mixing delays (RFC-0006 §4). Taking
/// the minimum of the last `DEFAULT_INTERMEDIATE_LATENCY_WINDOW` residual samples strips random
/// mixing spikes while converging to true congestion within five samples.
pub const DEFAULT_INTERMEDIATE_LATENCY_WINDOW: usize = 5;

/// Upper bound on [`LatencyScoringParams::intermediate_latency_window`], keeping `Observations`
/// fixed-size and `Copy`.
pub const MAX_INTERMEDIATE_LATENCY_WINDOW: usize = 32;

/// Parameters controlling how edge latencies are smoothed and mapped to score multipliers.
///
/// Built from [`ChannelGraphConfig::latency`](crate::ChannelGraphConfig::latency) and handed to
/// every edge the graph creates.
#[derive(Debug, Copy, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct LatencyScoringParams {
    /// Half-score latency in milliseconds for `1.0 / (1.0 + ms / half_score_ms)`. Must be finite
    /// and strictly positive.
    pub half_score_ms: f64,
    /// Latency multiplier for an intermediate edge with delivery evidence (SURBs or un-timed
    /// loopback credits) and no latency measurement on either stream. In `[0, 1]`.
    pub unmeasured_latency_score: f64,
    /// Latency factor for a link whose probes produced no timing at all. In `[0, 1]`.
    pub no_latency_data_floor: f64,
    /// Number of recent loopback residual samples kept by the intermediate latency sliding-minimum
    /// estimator. In `1..=MAX_INTERMEDIATE_LATENCY_WINDOW`.
    pub intermediate_latency_window: usize,
}

impl Default for LatencyScoringParams {
    fn default() -> Self {
        Self {
            half_score_ms: DEFAULT_LATENCY_HALF_SCORE_MS,
            unmeasured_latency_score: DEFAULT_UNMEASURED_LATENCY_SCORE,
            no_latency_data_floor: DEFAULT_NO_LATENCY_DATA_FLOOR,
            intermediate_latency_window: DEFAULT_INTERMEDIATE_LATENCY_WINDOW,
        }
    }
}

impl LatencyScoringParams {
    /// Rejects parameters that would produce NaN/infinite scores or an invalid sliding window.
    pub fn validate(&self) -> Result<(), String> {
        if !(self.half_score_ms.is_finite() && self.half_score_ms > 0.0) {
            return Err(format!(
                "half_score_ms must be finite and > 0, got {}",
                self.half_score_ms
            ));
        }
        if !(0.0..=1.0).contains(&self.unmeasured_latency_score) {
            return Err(format!(
                "unmeasured_latency_score must be in [0, 1], got {}",
                self.unmeasured_latency_score
            ));
        }
        if !(0.0..=1.0).contains(&self.no_latency_data_floor) {
            return Err(format!(
                "no_latency_data_floor must be in [0, 1], got {}",
                self.no_latency_data_floor
            ));
        }
        if !(1..=MAX_INTERMEDIATE_LATENCY_WINDOW).contains(&self.intermediate_latency_window) {
            return Err(format!(
                "intermediate_latency_window must be in 1..={MAX_INTERMEDIATE_LATENCY_WINDOW}, got {}",
                self.intermediate_latency_window
            ));
        }
        Ok(())
    }
}

/// Compact per-edge copy of [`LatencyScoringParams`] keeping exact `f64` scalars with a `u8` window.
#[derive(Debug, Copy, Clone, PartialEq)]
pub(super) struct CompactLatencyParams {
    pub(super) half_score_ms: f64,
    pub(super) unmeasured_latency_score: f64,
    pub(super) no_latency_data_floor: f64,
    pub(super) intermediate_latency_window: u8,
}

impl From<LatencyScoringParams> for CompactLatencyParams {
    fn from(p: LatencyScoringParams) -> Self {
        Self {
            half_score_ms: p.half_score_ms,
            unmeasured_latency_score: p.unmeasured_latency_score,
            no_latency_data_floor: p.no_latency_data_floor,
            intermediate_latency_window: p.intermediate_latency_window.clamp(1, MAX_INTERMEDIATE_LATENCY_WINDOW) as u8,
        }
    }
}

impl Default for CompactLatencyParams {
    fn default() -> Self {
        Self::from(LatencyScoringParams::default())
    }
}

impl CompactLatencyParams {
    pub(super) fn expand(self) -> LatencyScoringParams {
        LatencyScoringParams {
            half_score_ms: self.half_score_ms,
            unmeasured_latency_score: self.unmeasured_latency_score,
            no_latency_data_floor: self.no_latency_data_floor,
            intermediate_latency_window: usize::from(self.intermediate_latency_window),
        }
    }
}

/// Fixed-capacity sliding window keeping the minimum residual latency of the last few loopback probes.
///
/// Stores milliseconds as `f32` (24-bit mantissa: sub-microsecond resolution up to 16 s, 0.001 ms
/// up to 16,000 s) to halve the per-edge memory footprint while remaining fixed-size and `Copy`.
#[derive(Debug, Copy, Clone, PartialEq)]
pub(super) struct MinLatencyWindow {
    samples_ms: [f32; MAX_INTERMEDIATE_LATENCY_WINDOW],
    window_len: u8,
    count: u8,
    next: u8,
}

impl Default for MinLatencyWindow {
    fn default() -> Self {
        Self::with_window(DEFAULT_INTERMEDIATE_LATENCY_WINDOW)
    }
}

impl MinLatencyWindow {
    pub(super) fn with_window(window_len: usize) -> Self {
        Self {
            samples_ms: [0.0; MAX_INTERMEDIATE_LATENCY_WINDOW],
            window_len: window_len.clamp(1, MAX_INTERMEDIATE_LATENCY_WINDOW) as u8,
            count: 0,
            next: 0,
        }
    }

    pub(super) fn window_len(&self) -> usize {
        usize::from(self.window_len.max(1))
    }

    pub(super) fn record(&mut self, latency: std::time::Duration) {
        let cap = self.window_len.max(1);
        self.samples_ms[usize::from(self.next)] = (latency.as_secs_f64() * 1000.0) as f32;
        self.next = (self.next + 1) % cap;
        self.count = self.count.saturating_add(1).min(cap);
    }

    pub(super) fn min(&self) -> Option<std::time::Duration> {
        if self.count == 0 {
            return None;
        }
        let min_ms = self.samples_ms[..usize::from(self.count)]
            .iter()
            .copied()
            .fold(f32::INFINITY, f32::min);
        min_ms
            .is_finite()
            .then(|| std::time::Duration::from_secs_f64(f64::from(min_ms.max(0.0)) / 1000.0))
    }
}
