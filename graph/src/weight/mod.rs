mod link;
mod loopback;

use hopr_api::graph::{
    EdgeImmediateProtocolObservable, EdgeLinkObservable,
    traits::{
        EdgeNetworkObservableRead, EdgeObservableRead, EdgeObservableWrite, EdgeProtocolObservable,
        EdgeTransportMeasurement, EdgeWeightType,
    },
};
use hopr_utils::statistics::WindowedRatio;
use link::{CompactLatencyParams, MinLatencyWindow, latency_score_with_half};
pub use link::{
    DEFAULT_INTERMEDIATE_LATENCY_WINDOW, DEFAULT_LATENCY_HALF_SCORE_MS, DEFAULT_UNMEASURED_LATENCY_SCORE,
    LatencyScoringParams, MAX_INTERMEDIATE_LATENCY_WINDOW, PROBE_SUCCESS_AVERAGING_WINDOW, TransportLinkMeasurement,
};
#[cfg(test)]
use loopback::LOOPBACK_BUCKET_WIDTH;
pub use loopback::{
    DEFAULT_MIN_LOOPBACK_RETURN_RATE, DEFAULT_MIN_LOOPBACKS_FOR_RATE, LOOPBACK_WINDOW, MAX_LOOPBACK_WINDOW,
    MIN_LOOPBACK_WINDOW, StarvationParams, validate_loopback_window,
};
use loopback::{LOOPBACK_BUCKETS, LoopbackWindow};

/// Observations related to a specific peer in the network.
#[derive(Debug, Copy, Clone, Default, PartialEq)]
pub struct Observations {
    last_update: std::time::Duration,
    immediate_probe: Option<TransportImmediates>,
    intermediate_probe: Option<TransportIntermediates>,
    /// Health of the edge's destination as a relayer; `None` is not judged.
    health: Option<f64>,
    /// How the loops over this edge judge its relay, handed to its intermediate stream.
    starvation: StarvationParams,
    /// Loopback window duration in milliseconds; `0` means [`LOOPBACK_WINDOW`].
    loopback_window_ms: u32,
    /// Compact latency curve, no-timing floors, and sliding-minimum window size handed to probe streams.
    latency: CompactLatencyParams,
}

impl Observations {
    /// An edge whose loops are judged by `starvation`, counted for `window`, and scored with `latency`.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn with_params(
        starvation: StarvationParams,
        window: std::time::Duration,
        latency: LatencyScoringParams,
    ) -> Self {
        Self {
            starvation,
            loopback_window_ms: u32::try_from(window.as_millis()).unwrap_or(u32::MAX),
            latency: CompactLatencyParams::from(latency),
            ..Self::default()
        }
    }

    /// An edge whose loops are judged by `starvation` and counted for `window`, using default
    /// [`LatencyScoringParams`].
    #[cfg(test)]
    pub(crate) fn with_loopback_params(starvation: StarvationParams, window: std::time::Duration) -> Self {
        Self::with_params(starvation, window, LatencyScoringParams::default())
    }

    pub(crate) fn loopback_window(&self) -> std::time::Duration {
        if self.loopback_window_ms == 0 {
            LOOPBACK_WINDOW
        } else {
            std::time::Duration::from_millis(u64::from(self.loopback_window_ms))
        }
    }

    /// The immediate stream, created on first use with this edge's latency parameters.
    fn immediate_mut(&mut self) -> &mut TransportImmediates {
        let latency = self.latency.expand();
        self.immediate_probe
            .get_or_insert_with(|| TransportImmediates::with_latency(latency))
    }

    /// The intermediate stream, created on first use with this edge's starvation and latency parameters.
    fn intermediate_mut(&mut self) -> &mut TransportIntermediates {
        let (starvation, window, latency) = (self.starvation, self.loopback_window(), self.latency.expand());
        self.intermediate_probe
            .get_or_insert_with(|| TransportIntermediates::with_params(starvation, window, latency))
    }

    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn set_health(&mut self, health: Option<f64>) {
        self.health = health;
    }

    /// Records a SURB round-trip report using caller-captured timestamps, avoiding repeated
    /// `SystemTime::now()` / `Instant::now()` syscalls across edges of the same loop.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn record_surb_at(
        &mut self,
        expected: u64,
        observed: u64,
        now_unix: std::time::Duration,
        now_instant: std::time::Instant,
    ) {
        self.last_update = now_unix;
        self.intermediate_mut()
            .record_surb_round_trips_at(expected, observed, now_instant);
        self.restamp_starved_at(now_instant);
    }

    /// Credits a returned loopback using caller-captured timestamps.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn credit_loopback_at(&mut self, now_unix: std::time::Duration, now_instant: std::time::Instant) {
        self.last_update = now_unix;
        self.intermediate_mut().credit_loopback_at(now_instant);
        self.restamp_starved_at(now_instant);
    }

    /// Credits a returned loopback to this edge without a latency; see [`TransportIntermediates::credit_loopback`].
    #[cfg(test)]
    pub(crate) fn credit_loopback(&mut self) {
        self.credit_loopback_at(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
            std::time::Instant::now(),
        );
    }

    /// Records a residual latency split jointly across multiple unmeasured interior edges of a
    /// multi-hop loopback, keeping the edge eligible for joint remeasurement until an independent
    /// measurement isolates it.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn record_joint_intermediate_latency(&mut self, latency: std::time::Duration) {
        self.last_update = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.intermediate_mut().record_joint_latency(latency);
        self.restamp_starved();
    }

    /// Whether the graph has judged this edge dead at `now`: nothing has come back over it, by
    /// traffic or by loopback. Production routing leaves such an edge out; probing still walks it,
    /// because a returning loop is the only way it can be seen to recover.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn is_starved_at(&self, now: std::time::Instant) -> bool {
        self.intermediate_probe.is_some_and(|i| i.relay_starved_at(now))
    }

    #[cfg(test)]
    pub(crate) fn is_starved(&self) -> bool {
        self.is_starved_at(std::time::Instant::now())
    }

    /// The neighbour ping reads the verdict of the edge's loopback stream; see `relay_starved_at`.
    fn restamp_starved(&mut self) {
        if self.immediate_probe.is_none() {
            return;
        }
        self.restamp_starved_at(std::time::Instant::now());
    }

    fn restamp_starved_at(&mut self, now: std::time::Instant) {
        if let Some(immediate) = self.immediate_probe.as_mut() {
            immediate.relay_starved = self
                .intermediate_probe
                .map(|i| i.starved_spans_at(now))
                .unwrap_or_default();
        }
    }

    /// Aggregate edge score evaluated against a caller-supplied clock (avoids repeated `Instant::now()`
    /// calls during path search).
    pub(crate) fn score_at(&self, now: std::time::Instant) -> Option<f64> {
        let fallback_latency = self.immediate_probe.and_then(|m| m.average_latency_at(now));
        let intermediate = match self.intermediate_probe.map(|m| m.evaluate_at(now, fallback_latency)) {
            Some(IntermediateEval::Starved) => return Some(0.0),
            Some(IntermediateEval::Live(score)) => score,
            None => None,
        };
        let immediate = self.immediate_probe.and_then(|m| m.score_at(now));

        match (immediate, intermediate) {
            (Some(immediate), Some(intermediate)) => Some((immediate + intermediate) / 2.0),
            (Some(only), None) | (None, Some(only)) => Some(only),
            (None, None) => None,
        }
    }
}

#[cfg(all(feature = "serde", feature = "petgraph"))]
impl Observations {
    /// The diagnostic components of this edge that the sampled row leaves out.
    ///
    /// Every field of the observation types is named here and none is elided, so adding one fails the
    /// build until the archive decides whether to carry it.
    pub(crate) fn archive_extras(&self) -> crate::archive::ArchiveExtras {
        let now = std::time::Instant::now();
        let Self {
            last_update: _,
            immediate_probe,
            intermediate_probe,
            health: _,
            starvation: _,
            loopback_window_ms: _,
            latency: _,
        } = self;
        let immediate = immediate_probe.as_ref().map(|stream| {
            let TransportImmediates {
                link: _,
                is_connected: _,
                messages_sent: _,
                acks_received: _,
                disconnects,
                relay_starved: _,
                last_probe: _,
                sent_uncapped: _,
                ack_pending: _,
                ack_credit: _,
            } = stream;
            (stream.probe_samples(), *disconnects)
        });
        let intermediate = intermediate_probe.as_ref().map(|stream| {
            let TransportIntermediates {
                link,
                balance: _,
                surb: _,
                surb_peak: _,
                loopback: _,
                starvation: _,
                latency_window: _,
                latency_jointly_inferred: _,
                surb_epoch: _,
                surb_collapse: _,
                half_score_ms: _,
                unmeasured_latency_score: _,
            } = stream;
            (link.probe_samples(), stream)
        });

        crate::archive::ArchiveExtras {
            immediate_probe_samples: immediate.map(|(samples, _)| samples),
            intermediate_probe_samples: intermediate.map(|(samples, _)| samples),
            disconnects: immediate.map(|(_, disconnects)| disconnects),
            is_starved: intermediate.map(|_| self.is_starved_at(now)),
            loopback_rate: intermediate.and_then(|(_, stream)| stream.loopback_rate()),
            traffic_rate: intermediate.and_then(|(_, stream)| stream.traffic_rate()),
            surb_delivery_rate: intermediate.and_then(|(_, stream)| stream.surb_delivery_rate()),
            surb_trend: intermediate.and_then(|(_, stream)| stream.surb_trend()),
        }
    }
}

impl EdgeObservableWrite for Observations {
    #[tracing::instrument(level = "trace", skip(self), name = "record_observation")]
    fn record(&mut self, measurement: EdgeWeightType) {
        self.last_update = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();

        // The spans come from the intermediate stream's evidence alone: only a write to it, or an immediate
        // stream that has no stamp yet, can change what is stamped.
        let restamp = self.immediate_probe.is_none()
            || matches!(
                measurement,
                EdgeWeightType::Intermediate(_) | EdgeWeightType::SurbRoundTrips { .. }
            );

        match measurement {
            EdgeWeightType::Immediate(result) => self.immediate_mut().record(result),
            EdgeWeightType::Intermediate(result) => self.intermediate_mut().record(result),
            EdgeWeightType::Balance(balance) => self.intermediate_mut().balance = balance,
            EdgeWeightType::Connected(is_connected) => {
                let immediate = self.immediate_mut();
                immediate.is_connected = Some(is_connected);
                if !is_connected {
                    immediate.disconnects = immediate.disconnects.saturating_add(1);
                }
            }
            EdgeWeightType::SurbRoundTrips { expected, observed } => {
                self.intermediate_mut().record_surb_round_trips(expected, observed);
            }
            EdgeWeightType::ImmediateProtocolConformance { num_packets, num_acks } => {
                if num_packets == 0 && num_acks == 0 {
                    // An empty flush carries no conformance evidence; decaying on it would erode a
                    // failing ack rate back to unobserved.
                    if restamp {
                        self.restamp_starved();
                    }
                    return;
                }
                let imm = self.immediate_mut();
                let packets = num_packets as f64;
                // The transport flushes sent packets and received ACKs independently, so a report may
                // carry ACKs for packets counted in another one; `ack_rate` clamps the ratio.
                let acks = num_acks as f64;
                let mut carried_sent = imm.messages_sent * ACK_DECAY;
                let mut history_cap_scale = 1.0;
                let mut carried_acks = imm.acks_received * ACK_DECAY;
                let carried_uncapped = imm.sent_uncapped * ACK_DECAY;
                // Cap historical inertia to the geometric steady-state multiple of the current
                // report so a high-volume burst cannot mask sustained low-volume silence.
                let max_carried = packets * (ACK_DECAY / (1.0 - ACK_DECAY));
                if packets > 0.0 && carried_sent > max_carried && carried_sent > 0.0 {
                    let scale = max_carried / carried_sent;
                    history_cap_scale = scale;
                    carried_sent = max_carried;
                    carried_acks *= scale;
                }
                // ACKs beyond this report's own packets are delayed ones, for sends the cap has already
                // scaled down: they count at the share of the history that survived it, or a few late
                // ACKs for a large burst would read as full acknowledgment of the capped remainder.
                let retained = if carried_uncapped > 0.0 {
                    (carried_sent / carried_uncapped).min(1.0)
                } else {
                    1.0
                };
                let own_acks = acks.min(packets);
                let surplus = acks - own_acks;
                // The previous report's unacknowledged sends are the likeliest targets of a surplus ACK
                // (the transport flushes ACKs in a report of their own), so they absorb it at full weight,
                // scaled down together with the history if the cap just cut it.
                let pending_carried = imm.ack_pending * ACK_DECAY * history_cap_scale;
                let fill = surplus.min(pending_carried);
                let rest = surplus - fill;
                // ACKs that arrived before any send was counted wait as credit for the sends that follow
                // (consumed first, undecayed), so the order of the two flushes does not matter.
                let credit_used = imm.ack_credit.min(packets - own_acks);
                imm.messages_sent = carried_sent + packets;
                imm.ack_credit = (imm.ack_credit - credit_used) * ACK_DECAY;
                if imm.messages_sent == 0.0 {
                    imm.ack_credit += surplus;
                }
                imm.ack_pending = if packets > 0.0 {
                    packets - own_acks - credit_used
                } else {
                    pending_carried - fill
                };
                // Never more acknowledgements than sends still outstanding: a surplus would stay on the books
                // and absorb the losses of a later batch.
                imm.acks_received =
                    (carried_acks + own_acks + credit_used + fill + rest * retained).min(imm.messages_sent);
                imm.sent_uncapped = carried_uncapped + packets;
            }
        }

        if restamp {
            self.restamp_starved();
        }
    }
}

/// Fraction of the accumulated acknowledgement counts retained per conformance report.
///
/// The producer reports increments, so accumulating verbatim gives a *lifetime* ratio: a peer that
/// behaved for a month then went dark stays admissible for as long again. Decaying bounds that
/// memory. Decaying the two totals — rather than averaging per-report ratios — keeps the estimate
/// weighted by traffic volume.
const ACK_DECAY: f64 = 0.9;

/// Minimum decayed packet volume before an acknowledgement rate is reported.
///
/// Below this the ratio is just the remnant of a handful of packets. Reporting `None` lets the
/// value function apply its unobserved-edge penalty instead of acting on noise.
const MIN_ACK_SAMPLE_VOLUME: f64 = 1.0;

/// The stretches of time over which an edge's relay is starved, as known when the verdict was last read.
///
/// The verdict changes with no write whenever a bucket of its windows ages out, in either direction:
/// a relay recovers when its old failures roll out and is starved again when its last return does. Only
/// those boundaries can flip it, and the two windows have `SURB_BUCKETS + LOOPBACK_BUCKETS` of them, so
/// at most `MAX_STARVED_SPANS` starved spans fit between a read and the last boundary. Each is kept as
/// millisecond offsets from the read time to keep the edge small; a recovery gap is never merged away.
#[derive(Debug, Copy, Clone, Default, PartialEq)]
struct StarvedSpans {
    /// The instant of the read, which the offsets count from.
    base: Option<std::time::Instant>,
    spans: [(u32, u32); MAX_STARVED_SPANS],
    len: u8,
}

const MAX_STARVED_SPANS: usize = (SURB_BUCKETS + LOOPBACK_BUCKETS).div_ceil(2);

fn offset_ms(from: std::time::Instant, to: std::time::Instant) -> u32 {
    u32::try_from(to.saturating_duration_since(from).as_millis()).unwrap_or(u32::MAX)
}

impl StarvedSpans {
    fn contains(&self, now: std::time::Instant) -> bool {
        let Some(base) = self.base.filter(|base| *base <= now) else {
            return false;
        };
        let at = offset_ms(base, now);
        self.spans[..usize::from(self.len)]
            .iter()
            .any(|&(from, until)| from <= at && at < until)
    }

    /// Adds the span `[from, until)`, read at `base`. Spans arrive in time order.
    fn push(&mut self, base: std::time::Instant, from: std::time::Instant, until: std::time::Instant) {
        self.base.get_or_insert(base);
        let span = (offset_ms(base, from), offset_ms(base, until));
        match self.spans.get_mut(usize::from(self.len)) {
            Some(slot) => {
                *slot = span;
                self.len += 1;
            }
            // Unreachable by the bound above; folding into the last span errs toward starved.
            None => self.spans[MAX_STARVED_SPANS - 1].1 = span.1,
        }
    }

    /// The `index`th span as instants.
    #[cfg(test)]
    fn span(&self, index: usize) -> Option<(std::time::Instant, std::time::Instant)> {
        let base = self.base?;
        let (from, until) = *self.spans[..usize::from(self.len)].get(index)?;
        let at = |ms| base + std::time::Duration::from_millis(u64::from(ms));
        Some((at(from), at(until)))
    }
}

#[derive(Debug, Copy, Clone, Default, PartialEq)]
pub struct TransportImmediates {
    link: TransportLinkMeasurement,
    /// `None` until connectivity is actually observed: an ack-conformance report creates this
    /// stream without saying anything about reachability.
    is_connected: Option<bool>,
    /// Exponentially decayed count of packets sent to this peer.
    messages_sent: f64,
    /// Exponentially decayed count of acknowledgements received from this peer.
    acks_received: f64,
    /// `messages_sent` as it would stand without the history cap, which says how much of the sends a
    /// late acknowledgement refers to the cap has discounted.
    sent_uncapped: f64,
    /// Decayed count of sends from the latest report that no ACK has covered yet; a surplus ACK in a
    /// later report is credited against these at full weight.
    ack_pending: f64,
    /// Decayed count of ACKs that arrived while no send was counted, waiting for the sends that follow.
    ack_credit: f64,
    /// How often this edge was recorded as disconnected.
    ///
    /// The state alone cannot say this: a link that dropped and came back before anyone read it looks
    /// connected both before and after, so a caller that has to reset a measurement on a reconnect
    /// counts these instead. Interim, like `probe_samples`: hopr-impls#120 removes it once the
    /// interface carries the count.
    disconnects: u64,
    /// When the edge's intermediate stream shows that the relay at its end delivers nothing.
    ///
    /// The neighbour answers pings whatever it does with relayed packets, so this stream's latency says
    /// nothing about a relay that is starved. The stream cannot see the other one, so the edge stamps
    /// the verdict here on every record, as the spans it holds while the windows it was read from age out.
    relay_starved: StarvedSpans,
    /// Unix timestamp of the latest direct neighbor probe recorded on this immediate stream
    /// (`Duration::ZERO` until an immediate probe has been recorded). Tracked independently of
    /// `Observations::last_update` so loopback credits on `me -> peer` do not mask stale ping latencies.
    last_probe: std::time::Duration,
}

impl TransportImmediates {
    fn with_latency(latency: LatencyScoringParams) -> Self {
        Self {
            link: TransportLinkMeasurement::with_latency(latency),
            ..Self::default()
        }
    }

    fn relay_starved_at(&self, now: std::time::Instant) -> bool {
        self.relay_starved.contains(now)
    }

    fn relay_starved(&self) -> bool {
        self.relay_starved_at(std::time::Instant::now())
    }

    fn average_latency_at(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        if self.relay_starved_at(now) {
            return None;
        }
        self.link.average_latency()
    }

    fn score_at(&self, now: std::time::Instant) -> Option<f64> {
        if self.relay_starved_at(now) {
            return Some(0.0);
        }
        self.link.score()
    }
}

impl EdgeNetworkObservableRead for TransportImmediates {
    fn is_connected(&self) -> Option<bool> {
        self.is_connected
    }
}

impl TransportImmediates {
    /// Probe outcomes recorded for this link, successful or not; see
    /// [`TransportLinkMeasurement::probe_samples`].
    pub fn probe_samples(&self) -> u64 {
        self.link.probe_samples()
    }

    /// How often this edge was recorded as disconnected; see [`Self::disconnects`].
    pub fn disconnects(&self) -> u64 {
        self.disconnects
    }

    /// Unix timestamp of the latest direct neighbor probe recorded on this stream (`Duration::ZERO`
    /// if no immediate probe has been recorded yet).
    pub fn last_probe(&self) -> std::time::Duration {
        self.last_probe
    }
}

impl EdgeImmediateProtocolObservable for TransportImmediates {
    fn ack_rate(&self) -> Option<f64> {
        (self.messages_sent >= MIN_ACK_SAMPLE_VOLUME).then(|| (self.acks_received / self.messages_sent).clamp(0.0, 1.0))
    }
}

impl EdgeLinkObservable for TransportImmediates {
    fn record(&mut self, measurement: EdgeTransportMeasurement) {
        self.last_probe = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.link.record(measurement)
    }

    /// Withheld while the relay at the end of the edge is starved: a ping answered by a relay that drops
    /// everything it should forward is not its latency.
    fn average_latency(&self) -> Option<std::time::Duration> {
        if self.relay_starved() {
            return None;
        }
        self.link.average_latency()
    }

    fn average_probe_rate(&self) -> Option<f64> {
        self.link.average_probe_rate()
    }

    fn score(&self) -> Option<f64> {
        if self.relay_starved() {
            return Some(0.0);
        }
        self.link.score()
    }
}

/// Slice width and count for the SURB round-trip window.
///
/// 24 s of history in two-second slices. Still far above any plausible round-trip, so a reply is
/// nearly always counted in a slice that is still inside the window.
///
/// Narrowed from five-second slices rather than widened to more of them: the recent window has to
/// register a collapse inside the recovery budget, and adding slices grows a `Copy` type that is
/// read per edge during path search (30 slices measured 752 B against 320). Narrowing keeps the
/// footprint identical and preserves the contrast ratio exactly -- the recent window was 1/6 of
/// the baseline at 10 s of 60 s, and is 1/6 of it at 4 s of 24 s -- while reacting 2.5x sooner.
const SURB_BUCKET_WIDTH: std::time::Duration = std::time::Duration::from_secs(2);
const SURB_BUCKETS: usize = 12;

/// Span the SURB window covers, i.e. how far back delivery evidence is still counted.
#[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
pub(crate) const fn surb_window() -> std::time::Duration {
    std::time::Duration::from_secs(SURB_BUCKET_WIDTH.as_secs() * SURB_BUCKETS as u64)
}

/// Slices read as "lately" when looking for a sudden change: 4 s against the 24 s window.
///
/// Two rather than one so a single slice that happens to straddle a lull cannot, on its own, brand
/// a working relay as gone.
const SURB_RECENT_SLICES: usize = 2;

/// How far the recent slices must fall below the full window before it counts as a collapse.
///
/// A ratio, not an absolute level, so it is unaffected by the balancer surplus that makes the
/// absolute figure meaningless. At 0.5 the last 4 s must be delivering at less than half the rate
/// the whole window did before anything is inferred -- ordinary variance stays well inside that.
const SURB_TREND_FLOOR: f64 = 0.5;

/// Minimum effective baseline for relative SURB delivery scoring.
///
/// Prevents a severely lossy relay (e.g. 99% packet loss, absolute ratio 0.01) from
/// self-normalizing back to 1.0 as `surb_peak` decays. Healthy balancer surplus stays well
/// above this floor (measured ~0.30-0.36 on clusters).
const MIN_SURB_PEAK_FLOOR: f64 = 0.10;

/// Minimum relative SURB delivery rate considered healthy traffic evidence.
///
/// Below this floor, probing must not treat the edge as covered by healthy SURBs and instead
/// prioritizes loopback verification to isolate the failing relay.
const SURB_HEALTHY_FLOOR: f64 = 0.5;

/// Tracks whether an active SURB collapse has been verified by a subsequent loopback return.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
enum SurbCollapseState {
    /// Not in a collapse episode (steady SURB delivery or no positive SURB history yet).
    #[default]
    Clear,
    /// Active SURB delivery fell below [`SURB_TREND_FLOOR`] and no loopback has returned since.
    Unconfirmed,
    /// A loopback returned after the collapse began, proving this relay still forwards.
    ConfirmedByLoopback,
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct TransportIntermediates {
    link: TransportLinkMeasurement,
    /// Sliding minimum window for mixer-delay-resistant intermediate latency estimates.
    latency_window: MinLatencyWindow,
    /// `true` while `latency_window` holds only residuals split jointly across multiple interior
    /// edges of a 3-hop loopback, so subsequent clean loops can still remeasure and lower it.
    latency_jointly_inferred: bool,
    /// Remaining channel balance in base currency units, as reported by the chain indexer.
    balance: Option<hopr_api::graph::traits::Balance>,
    /// Delivery observed from real SURB traffic rather than from probes.
    surb: WindowedRatio<SURB_BUCKETS>,
    /// The instant `surb`'s buckets are counted from, which the window does not expose.
    surb_epoch: std::time::Instant,
    /// Highest delivery ratio this edge has reached, and when it was last raised.
    ///
    /// The absolute ratio is not a delivery rate: `expected` counts SURBs *minted*, and the
    /// balancer mints far more than the counterparty spends, so a path carrying every reply
    /// intact still measures well below 1. Measured on a cluster, a fully healthy path reads 0.36.
    /// The surplus is a property of the balancer, not of the path, so it applies alike to every
    /// candidate and cancels the moment the ratio is read against a baseline instead of an
    /// absolute scale.
    ///
    /// One `Option` rather than a value plus a timestamp, because the timestamp means nothing
    /// without a peak to date it. Decays rather than latching: see [`Self::peak_at`].
    surb_peak: Option<SurbPeak>,
    /// Whether an active SURB collapse is awaiting a post-collapse loopback confirmation.
    surb_collapse: SurbCollapseState,
    /// Loopbacks over this edge that returned, against all of them, over the last 60 s.
    loopback: LoopbackWindow,
    /// How the loops over this edge judge its relay.
    starvation: StarvationParams,
    /// Latency half-score (ms) inherited from the owning graph.
    half_score_ms: f64,
    /// Unmeasured-latency score multiplier inherited from the owning graph.
    unmeasured_latency_score: f64,
}

/// A delivery-ratio peak and the instant it was set, which the decay is measured from.
#[derive(Debug, Copy, Clone, PartialEq)]
struct SurbPeak {
    value: f64,
    at: std::time::Instant,
}

impl Default for TransportIntermediates {
    fn default() -> Self {
        let now = std::time::Instant::now();

        Self {
            link: TransportLinkMeasurement::default(),
            latency_window: MinLatencyWindow::default(),
            latency_jointly_inferred: false,
            balance: None,
            surb: WindowedRatio::new(SURB_BUCKET_WIDTH, now),
            surb_epoch: now,
            surb_peak: None,
            surb_collapse: SurbCollapseState::Clear,
            loopback: LoopbackWindow::new(now),
            starvation: StarvationParams::default(),
            half_score_ms: DEFAULT_LATENCY_HALF_SCORE_MS,
            unmeasured_latency_score: DEFAULT_UNMEASURED_LATENCY_SCORE,
        }
    }
}

impl TransportIntermediates {
    /// An edge stream that judges its relay by `starvation`, from loops counted for `window`, and
    /// scores latencies with `latency`.
    pub(crate) fn with_params(
        starvation: StarvationParams,
        window: std::time::Duration,
        latency: LatencyScoringParams,
    ) -> Self {
        Self {
            link: TransportLinkMeasurement::with_latency(latency),
            latency_window: MinLatencyWindow::with_window(latency.intermediate_latency_window),
            starvation,
            loopback: LoopbackWindow::with_window(std::time::Instant::now(), window),
            half_score_ms: latency.half_score_ms,
            unmeasured_latency_score: latency.unmeasured_latency_score,
            ..Self::default()
        }
    }

    /// Whether the relay at the end of this edge delivers, or `None` without evidence.
    ///
    /// A returned packet or loop is unambiguous: it crossed every edge it is credited to. A failure
    /// is not: a SURB round trip or a loop that did not come back blames every edge on it, the
    /// healthy ones included (a dead forward relay fails every round trip whichever relay the reply
    /// takes home). So any positive witness keeps the edge, and only evidence that reads exactly
    /// zero everywhere starves it. Once the window holds [`StarvationParams::min_loopbacks_for_rate`] loops, the odd
    /// returned loop no longer counts as a positive witness: the return rate has to reach
    /// [`StarvationParams::min_return_rate`].
    pub(crate) fn delivers_at(&self, now: std::time::Instant) -> Option<bool> {
        [
            self.surb_delivery_rate_at(now).map(|rate| rate > 0.0),
            self.loopback.delivers_at(now, self.starvation),
        ]
        .into_iter()
        .flatten()
        .reduce(|any, positive| any || positive)
    }

    /// Whether the evidence says that the relay at the end of this edge delivers nothing.
    pub(crate) fn relay_starved_at(&self, now: std::time::Instant) -> bool {
        self.delivers_at(now) == Some(false)
    }

    /// The stretches from `now` on over which the relay reads starved, without any further update.
    ///
    /// The verdict only changes when a bucket of either window ages out, so it is read at each of those
    /// instants: the first at which a starved edge clears is its deadline, without extending the window
    /// on unrelated edge updates, and a later one at which a recovered edge is starved again opens the
    /// next span.
    fn starved_spans_at(&self, now: std::time::Instant) -> StarvedSpans {
        let surb_width = self.surb.window() / SURB_BUCKETS as u32;
        let mut boundaries: Vec<_> = (1..=SURB_BUCKETS as u64)
            .filter_map(|k| {
                let slot = u64::try_from(
                    now.saturating_duration_since(self.surb_epoch).as_nanos() / surb_width.as_nanos().max(1),
                )
                .ok()?
                .saturating_add(k);
                self.surb_epoch
                    .checked_add(surb_width.checked_mul(u32::try_from(slot).ok()?)?)
            })
            .chain((1..=LOOPBACK_BUCKETS as u64).filter_map(|k| self.loopback.slot_start_at(now, k)))
            .collect();
        boundaries.sort_unstable();

        let mut spans = StarvedSpans::default();
        let mut open = self.relay_starved_at(now).then_some(now);
        for &at in &boundaries {
            match (open, self.relay_starved_at(at)) {
                (Some(from), false) => {
                    spans.push(now, from, at);
                    open = None;
                }
                (None, true) => open = Some(at),
                _ => {}
            }
        }
        if let Some(from) = open {
            spans.push(now, from, boundaries.last().copied().unwrap_or(now));
        }
        spans
    }

    /// [`EdgeLinkObservable::average_probe_rate`] against a caller-supplied clock.
    pub(crate) fn average_probe_rate_at(&self, now: std::time::Instant) -> Option<f64> {
        let traffic = self.surb_delivery_rate_at(now);
        let probe = self.link.average_probe_rate();
        // An edge whose own loops come back is forwarding: SURBs minted over it that are not home yet may be
        // waiting in the replier's stock, and must not pull it below what its loops measure. Two events end
        // this floor before the loopback window expires:
        // 1. A run of lost loops that the edge's own return rate does not explain.
        // 2. An active SURB stream collapsing (`Unconfirmed`) with no loopback returning after the collapse.
        if self.loopback.delivers_at(now, self.starvation) == Some(true)
            && !self.loopback.lost_run_implausible_at(now)
            && self.surb_collapse != SurbCollapseState::Unconfirmed
        {
            return match (traffic, probe) {
                (Some(traffic), Some(probe)) => Some(traffic.max(probe)),
                (traffic, probe) => traffic.or(probe),
            };
        }
        traffic.or(probe)
    }

    /// The score of an edge whose relay is not starved, against a caller-supplied clock.
    ///
    /// Split from [`EdgeLinkObservable::score`] so a caller that has just read the verdict does not
    /// read it again for every metric: it is the costliest part of a score, and scores are read per
    /// edge during path search.
    pub(crate) fn live_score_at(&self, now: std::time::Instant) -> Option<f64> {
        self.live_score_with_fallback_at(now, None)
    }
}

/// Single-pass evaluation of [`TransportIntermediates`] at a fixed clock instant, avoiding
/// duplicate SURB and loopback window scans between starvation checks and scoring.
enum IntermediateEval {
    Starved,
    Live(Option<f64>),
}

impl TransportIntermediates {
    /// Evaluates starvation and live score in one pass over the SURB and loopback windows.
    fn evaluate_at(&self, now: std::time::Instant, fallback_latency: Option<std::time::Duration>) -> IntermediateEval {
        let traffic = self.surb_delivery_rate_at(now);
        let loopback_delivers = self.loopback.delivers_at(now, self.starvation);

        let delivers = match (traffic.map(|rate| rate > 0.0), loopback_delivers) {
            (Some(a), Some(b)) => Some(a || b),
            (a, b) => a.or(b),
        };
        if delivers == Some(false) {
            return IntermediateEval::Starved;
        }

        let probe = self.link.average_probe_rate();
        let rate = if loopback_delivers == Some(true)
            && !self.loopback.lost_run_implausible_at(now)
            && self.surb_collapse != SurbCollapseState::Unconfirmed
        {
            match (traffic, probe) {
                (Some(traffic), Some(probe)) => Some(traffic.max(probe)),
                (traffic, probe) => traffic.or(probe),
            }
        } else {
            traffic.or(probe)
        };

        let Some(rate) = rate else {
            return IntermediateEval::Live(None);
        };
        let latency_factor = self
            .latency_window
            .min()
            .or(fallback_latency)
            .map_or(self.unmeasured_latency_score, |d| {
                latency_score_with_half(d, self.half_score_ms)
            });
        IntermediateEval::Live(Some(rate * latency_factor))
    }

    /// Like [`Self::live_score_at`], using `fallback_latency` (from an edge's immediate probe
    /// stream) when the intermediate stream has no measured latency of its own.
    pub(crate) fn live_score_with_fallback_at(
        &self,
        now: std::time::Instant,
        fallback_latency: Option<std::time::Duration>,
    ) -> Option<f64> {
        let rate = self.average_probe_rate_at(now)?;
        let latency_factor = self
            .latency_window
            .min()
            .or(fallback_latency)
            .map_or(self.unmeasured_latency_score, |d| {
                latency_score_with_half(d, self.half_score_ms)
            });
        Some(rate * latency_factor)
    }
}

impl TransportIntermediates {
    /// Whether real SURB traffic currently provides healthy delivery evidence for this edge.
    ///
    /// Probing skips a loop only when every edge on it carries healthy SURB evidence. Dead or
    /// collapsing SURB streams return `false` so probing immediately investigates instead of
    /// assuming traffic covers the edge.
    pub fn has_healthy_surb_evidence(&self) -> bool {
        self.has_healthy_surb_evidence_at(std::time::Instant::now())
    }

    pub(crate) fn has_healthy_surb_evidence_at(&self, now: std::time::Instant) -> bool {
        self.surb_collapse != SurbCollapseState::Unconfirmed
            && self
                .surb_delivery_rate_at(now)
                .is_some_and(|rate| rate >= SURB_HEALTHY_FLOOR)
    }

    /// Whether SURB telemetry shows a live collapse or severely degraded delivery on this edge,
    /// signalling that loopback probing should prioritize verifying it.
    pub fn has_surb_anomaly(&self) -> bool {
        self.has_surb_anomaly_at(std::time::Instant::now())
    }

    pub(crate) fn has_surb_anomaly_at(&self, now: std::time::Instant) -> bool {
        // The latch only counts while SURB evidence is live: once it ages out, nothing says the edge is failing.
        self.surb_delivery_rate_at(now)
            .is_some_and(|rate| self.surb_collapse == SurbCollapseState::Unconfirmed || rate < SURB_HEALTHY_FLOOR)
    }

    /// The share of loopbacks over this edge that returned in the last [`LOOPBACK_WINDOW`], or `None`
    /// without any. `Some(0.0)` means loops crossed it and none returned.
    pub fn loopback_rate(&self) -> Option<f64> {
        self.loopback_rate_at(std::time::Instant::now())
    }

    /// [`Self::loopback_rate`] against a caller-supplied clock.
    pub(crate) fn loopback_rate_at(&self, now: std::time::Instant) -> Option<f64> {
        self.loopback.rate_at(now)
    }

    /// How real traffic over this edge is coming back, relative to its own best, or `None` without
    /// traffic. Alias for [`Self::surb_delivery_rate`].
    pub fn traffic_rate(&self) -> Option<f64> {
        self.surb_delivery_rate()
    }

    /// Folds one reporting interval of SURB round-trips into the window.
    pub(crate) fn record_surb_round_trips(&mut self, expected: u64, observed: u64) {
        self.record_surb_round_trips_at(expected, observed, std::time::Instant::now())
    }

    /// [`Self::record_surb_round_trips`] against a caller-supplied clock.
    pub(crate) fn record_surb_round_trips_at(&mut self, expected: u64, observed: u64, now: std::time::Instant) {
        // An empty report carries no round trips, so it is neither a recovery nor a continuation.
        if expected == 0 && observed == 0 {
            return;
        }
        // A collapse whose evidence all expired is over; only zero-delivery reports that kept the window
        // populated continue it.
        if self.surb.value(now).is_none() {
            self.surb_collapse = SurbCollapseState::Clear;
        }
        self.surb.record_expected(expected, now);
        self.surb.record_observed(observed, now);

        // Compute `full` and `recent` once per report instead of rescanning the window for peak,
        // trend, delivery-rate recovery, and zero-delivery checks separately.
        let full = self.surb.value(now);
        let peak = if let Some(v) = full {
            let next_peak = self.peak_at(now).unwrap_or(0.0).max(v);
            self.surb_peak = Some(SurbPeak {
                value: next_peak,
                at: now,
            });
            Some(next_peak)
        } else {
            self.peak_at(now)
        };

        let trend = match full {
            Some(v) if v > 0.0 => self
                .surb
                .recent_value(SURB_RECENT_SLICES, now)
                .map(|recent| (recent / v).clamp(0.0, 1.0)),
            _ => None,
        };

        match trend {
            Some(t) if t < SURB_TREND_FLOOR => {
                if self.surb_collapse == SurbCollapseState::Clear {
                    self.surb_collapse = SurbCollapseState::Unconfirmed;
                }
            }
            Some(t) => {
                // Once in `Unconfirmed`, a tiny trickle after prolonged zero delivery can make
                // `recent / full` clamp to 1.0 even while actual delivery remains far below
                // `SURB_HEALTHY_FLOOR`. Require real delivery recovery before clearing `Unconfirmed`.
                let recovered = self.surb_collapse != SurbCollapseState::Unconfirmed
                    || match (full, peak) {
                        (Some(v), Some(p)) if p > 0.0 => {
                            let against_peak = (v / p.max(MIN_SURB_PEAK_FLOOR)).clamp(0.0, 1.0);
                            let rate = if t < SURB_TREND_FLOOR {
                                against_peak * t
                            } else {
                                against_peak
                            };
                            rate >= SURB_HEALTHY_FLOOR
                        }
                        _ => false,
                    };
                if recovered {
                    self.surb_collapse = SurbCollapseState::Clear;
                }
            }
            None => {
                // Once all healthy slices age out of the full window while zero-return reports keep
                // arriving, `full` reaches 0.0 and `surb_trend_at` returns `None`. Keep an active
                // collapse latched so stale pre-collapse loopbacks cannot restore the score without
                // a fresh return; clear only once SURB zero-delivery evidence is gone.
                let still_zero_delivery = full.is_some_and(|v| v <= 0.0);
                if !still_zero_delivery {
                    self.surb_collapse = SurbCollapseState::Clear;
                }
            }
        }
    }

    /// The baseline as it stands at `now`, having decayed since it was last raised.
    ///
    /// The peak has to forget. `expected` counts SURBs *minted*, and the balancer's surplus over
    /// what the counterparty spends is not constant; when it is briefly small the absolute ratio
    /// spikes. A peak that only ever rose would latch onto that spike, and from then on every
    /// ordinary interval would be divided by a level the edge cannot reach again -- an edge
    /// delivering every reply would read well below 1 forever, and would lose to edges whose peak
    /// happened to be set under worse minting conditions. That is a comparison between each path
    /// and its luckiest interval rather than between paths.
    ///
    /// The half-life is the window itself, so the baseline forgets a lucky interval at the same
    /// rate the window forgets the traffic that produced it. A steadily delivering edge re-raises
    /// the peak to its own value on every report, so decay costs it nothing.
    fn peak_at(&self, now: std::time::Instant) -> Option<f64> {
        let peak = self.surb_peak?;
        let half_lives = now.saturating_duration_since(peak.at).as_secs_f64() / self.surb.window().as_secs_f64();

        Some(peak.value * 0.5f64.powf(half_lives))
    }

    /// How the most recent slices compare with the full window, or `None` without evidence in both.
    ///
    /// Below 1 means delivery has fallen off lately. The comparison is what makes this usable: the
    /// full window alone dilutes a fresh collapse across the whole window of healthy history, and
    /// the recent slices alone rest on too little evidence to accuse a relay by themselves.
    pub fn surb_trend(&self) -> Option<f64> {
        self.surb_trend_at(std::time::Instant::now())
    }

    /// [`Self::surb_trend`] against a caller-supplied clock.
    pub(crate) fn surb_trend_at(&self, now: std::time::Instant) -> Option<f64> {
        let full = self.surb.value(now)?;
        let recent = self.surb.recent_value(SURB_RECENT_SLICES, now)?;

        (full > 0.0).then(|| (recent / full).clamp(0.0, 1.0))
    }

    /// How this edge is delivering relative to its own best, or `None` without traffic.
    ///
    /// Relative, because the absolute ratio measures the balancer's surplus as much as the path
    /// (see the peak this is read against). Against its own peak a healthy edge reads ~1 whatever the
    /// surplus, and one that stops delivering falls toward 0 -- which is the only thing this
    /// signal is asked to say.
    pub fn surb_delivery_rate(&self) -> Option<f64> {
        self.surb_delivery_rate_at(std::time::Instant::now())
    }

    /// [`Self::surb_delivery_rate`] against a caller-supplied clock.
    pub(crate) fn surb_delivery_rate_at(&self, now: std::time::Instant) -> Option<f64> {
        // Short-circuit before touching `WindowedRatio` on edges that have never carried SURBs.
        let peak = self.peak_at(now)?;
        let value = self.surb.value(now)?;
        // SURBs minted over the edge and none ever returned: there is no baseline to compare with,
        // and that absence is the evidence. Reading it as "no evidence" let a relay that drops
        // everything keep a full score (hopr-impls#81). The first returned SURB lifts the peak.
        if peak <= 0.0 {
            return (value <= 0.0).then_some(0.0);
        }
        let against_peak = (value / peak.max(MIN_SURB_PEAK_FLOOR)).clamp(0.0, 1.0);

        // A relay that has just stopped delivering still reads well against its peak for most of
        // the window, because eleven healthy slices outvote the one bad one. Folding the trend in
        // makes that visible within a slice or two -- deliberately as a soft discount rather than a
        // gate, so a relay is displaced by better-scoring peers rather than excluded outright.
        let trend = (value > 0.0)
            .then(|| self.surb.recent_value(SURB_RECENT_SLICES, now))
            .flatten()
            .map(|recent| (recent / value).clamp(0.0, 1.0));
        Some(match trend {
            Some(t) if t < SURB_TREND_FLOOR => against_peak * t,
            // The recent slices went quiet after a collapse nothing has confirmed: the full window still
            // holds the healthy history from before it, which must not lift the edge back to full score.
            None if self.surb_collapse == SurbCollapseState::Unconfirmed => 0.0,
            _ => against_peak,
        })
    }
}

impl EdgeProtocolObservable for TransportIntermediates {
    fn balance(&self) -> Option<hopr_api::graph::traits::Balance> {
        self.balance
    }
}

impl TransportIntermediates {
    /// A loop that returned over this edge. The edge was not timed on its own, so only the rates move:
    /// writing the latency it already carries back would pin a stale value, and a loop's round trip
    /// cannot be split between its edges.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    fn credit_loopback_at(&mut self, now: std::time::Instant) {
        self.loopback.record_at(true, now);
        self.link.credit();
        if self.surb_collapse == SurbCollapseState::Unconfirmed {
            self.surb_collapse = SurbCollapseState::ConfirmedByLoopback;
        }
    }

    /// The latency this edge holds, whether or not its relay is starved.
    ///
    /// [`EdgeLinkObservable::average_latency`] withholds it while starved so routing does not read a
    /// starved relay's ping as its latency; attribution must still see that a measurement exists and
    /// whether it was isolated, or a starved edge is relabelled and overwritten as if unmeasured.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn stored_latency(&self) -> Option<std::time::Duration> {
        self.latency_window.min()
    }

    /// Whether the current intermediate latency came solely from splitting a multi-hop loopback
    /// residual across multiple unmeasured interior edges.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    pub(crate) fn is_latency_jointly_inferred(&self) -> bool {
        self.latency_jointly_inferred
    }

    /// Records a latency sample split jointly across multiple interior edges, keeping
    /// `latency_jointly_inferred` set so subsequent clean loops can still remeasure it.
    #[cfg_attr(not(feature = "petgraph"), allow(dead_code))]
    fn record_joint_latency(&mut self, latency: std::time::Duration) {
        self.loopback.record_at(true, std::time::Instant::now());
        self.latency_window.record(latency);
        self.latency_jointly_inferred = true;
        if self.surb_collapse == SurbCollapseState::Unconfirmed {
            self.surb_collapse = SurbCollapseState::ConfirmedByLoopback;
        }
        self.link.record(Ok(latency));
    }
}

impl EdgeLinkObservable for TransportIntermediates {
    fn record(&mut self, measurement: EdgeTransportMeasurement) {
        self.loopback.record_at(measurement.is_ok(), std::time::Instant::now());
        if let Ok(latency) = measurement {
            if self.latency_jointly_inferred {
                // Replace jointly inferred guesses on the first isolated measurement so an
                // under-estimated split cannot pin the sliding minimum below the true link latency.
                self.latency_window = MinLatencyWindow::with_window(self.latency_window.window_len());
                self.latency_jointly_inferred = false;
            }
            self.latency_window.record(latency);
            if self.surb_collapse == SurbCollapseState::Unconfirmed {
                self.surb_collapse = SurbCollapseState::ConfirmedByLoopback;
            }
        }
        self.link.record(measurement);
    }

    fn average_latency(&self) -> Option<std::time::Duration> {
        if self.relay_starved_at(std::time::Instant::now()) {
            return None;
        }
        self.latency_window.min()
    }

    /// The SURB delivery rate where traffic crossed the edge, else the probe rate.
    ///
    /// Traffic comes first: it reacts at data rates where probing runs on an interval, and it says more
    /// about the loop than a probe does, so probing is only needed where no traffic went through. Once
    /// the traffic stops, its window empties and the probes speak again.
    ///
    /// Except while the loops over the edge come back: then traffic cannot pull the edge below their
    /// rate. A SURB is judged within the SURB window, seconds, but waits in the replier's stock until the
    /// stock turns over, minutes at a deployed size, so SURBs minted over an edge and not spent yet read
    /// exactly like SURBs lost on it. Read as dead, every edge a session starts to use after its first
    /// seconds drops out of routing until its SURBs come home, and the session's stock ends up behind the
    /// few relays its first replies came through (hoprnet/hoprnet#8650). A relay cannot tell a loop from a reply,
    /// so loops that come back show the edge forwards. An edge no loop crosses, such as the one into the
    /// destination, keeps its traffic as the only witness (#81).
    ///
    /// Evidence, not merely a number: an unprobed edge's probe rate reads `None`, not `0.0`, so a
    /// SURB-only edge is not scored as dead.
    fn average_probe_rate(&self) -> Option<f64> {
        self.average_probe_rate_at(std::time::Instant::now())
    }

    fn score(&self) -> Option<f64> {
        let now = std::time::Instant::now();
        if self.relay_starved_at(now) {
            return Some(0.0);
        }
        self.live_score_at(now)
    }
}

impl EdgeObservableRead for Observations {
    type ImmediateMeasurement = TransportImmediates;
    type IntermediateMeasurement = TransportIntermediates;

    #[inline]
    fn last_update(&self) -> std::time::Duration {
        self.last_update
    }

    fn immediate_qos(&self) -> Option<&Self::ImmediateMeasurement> {
        self.immediate_probe.as_ref()
    }

    fn intermediate_qos(&self) -> Option<&Self::IntermediateMeasurement> {
        self.intermediate_probe.as_ref()
    }

    fn health(&self) -> Option<f64> {
        self.health
    }

    /// Combines the two streams per RFC-0014 §4.2: average when both are present, else the single
    /// present one, else `0.0`.
    ///
    /// "Present" means *has observations*, not *allocated* — a `Balance` update creates the
    /// intermediate stream and `Connected` the immediate one without recording a probe. Treating
    /// allocation as presence averaged against a phantom zero, halving every edge only one stream
    /// can observe: every edge incident to `me`, since immediate probes touch only those and
    /// loopback attribution targets `edges[len - 2]`.
    ///
    /// An edge whose relay is starved scores `0.0` outright: the neighbour's healthy ping must not
    /// average it up to half.
    fn score(&self) -> Option<f64> {
        self.score_at(std::time::Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use assertables::{assert_gt, assert_in_delta, assert_lt};

    use super::*;

    #[test]
    fn observations_should_update_the_timestamp_on_latency_update() {
        let mut observation = Observations::default();

        assert_eq!(observation.last_update, std::time::Duration::default());

        observation.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));

        std::thread::sleep(std::time::Duration::from_millis(10));

        let after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();

        assert_gt!(observation.last_update, std::time::Duration::default());
        assert_lt!(observation.last_update, after);
    }

    #[test]
    fn observations_should_store_an_average_latency_value_after_multiple_updates() -> anyhow::Result<()> {
        let big_latency = std::time::Duration::from_millis(300);
        let small_latency = std::time::Duration::from_millis(10);

        let mut observation = Observations::default();

        for _ in 0..10 {
            observation.record(EdgeWeightType::Immediate(Ok(small_latency)));
        }

        assert_eq!(
            observation
                .immediate_qos()
                .ok_or_else(|| anyhow::anyhow!("should contain a value"))?
                .average_latency()
                .context("should contain a value")?,
            small_latency
        );

        observation.record(EdgeWeightType::Immediate(Ok(big_latency)));

        assert_gt!(
            observation
                .immediate_qos()
                .ok_or_else(|| anyhow::anyhow!("should contain a value"))?
                .average_latency()
                .context("should contain a value")?,
            small_latency
        );
        assert_lt!(
            observation
                .immediate_qos()
                .ok_or_else(|| anyhow::anyhow!("should contain a value"))?
                .average_latency()
                .context("should contain a value")?,
            big_latency
        );

        Ok(())
    }

    #[test]
    fn ack_rate_should_be_none_when_no_messages_sent() -> anyhow::Result<()> {
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::Connected(true));

        let imm = observation.immediate_qos().context("should have immediate QoS")?;
        assert_eq!(imm.ack_rate(), None);
        Ok(())
    }

    #[test]
    fn ack_rate_should_be_one_when_all_messages_acked() -> anyhow::Result<()> {
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 10,
            num_acks: 10,
        });

        let imm = observation.immediate_qos().context("should have immediate QoS")?;
        assert_eq!(imm.ack_rate(), Some(1.0));
        Ok(())
    }

    #[test]
    fn ack_rate_should_reflect_partial_acknowledgment() -> anyhow::Result<()> {
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 10,
            num_acks: 7,
        });

        let imm = observation.immediate_qos().context("should have immediate QoS")?;
        let rate = imm.ack_rate().context("should have ack rate")?;
        assert_in_delta!(rate, 0.7, 0.001);
        Ok(())
    }

    #[test]
    fn ack_rate_should_weight_recent_reports_above_older_ones() -> anyhow::Result<()> {
        // The producer reports increments per flush, so verbatim accumulation would give a
        // lifetime ratio. Decaying first means an equal-sized bad window pulls the rate below the
        // arithmetic mean of the two windows.
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 5,
            num_acks: 5,
        });
        observation.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 5,
            num_acks: 0,
        });

        let imm = observation.immediate_qos().context("should have immediate QoS")?;
        let rate = imm.ack_rate().context("should have ack rate")?;
        assert_lt!(
            rate,
            0.5,
            "the more recent all-failed window must outweigh the older all-acked one"
        );
        assert_gt!(rate, 0.4, "one bad window must not erase the history entirely");
        Ok(())
    }

    #[test]
    fn ack_rate_demotion_should_not_depend_on_how_long_the_peer_behaved() -> anyhow::Result<()> {
        // Regression guard for the lifetime-ratio bug. Accumulating the producer's per-flush
        // increments verbatim makes demotion proportional to history: a peer that acknowledged
        // reliably for twice as long stays above the admission threshold for twice as long.
        // Decaying first bounds it — the rate saturates, so the number of silent windows needed is
        // the same no matter how much good history preceded them.
        const DEFAULT_MIN_ACK_RATE: f64 = 0.1;

        /// Reports `good_windows` fully-acked flushes, then counts how many silent flushes are
        /// needed before the rate drops below the admission threshold.
        fn windows_to_demote(good_windows: usize) -> anyhow::Result<usize> {
            let mut observation = Observations::default();
            for _ in 0..good_windows {
                observation.record(EdgeWeightType::ImmediateProtocolConformance {
                    num_packets: 50,
                    num_acks: 50,
                });
            }

            let rate = |obs: &Observations| -> anyhow::Result<f64> {
                obs.immediate_qos()
                    .context("should have immediate QoS")?
                    .ack_rate()
                    .context("should have ack rate")
            };
            assert_in_delta!(rate(&observation)?, 1.0, 0.001);

            for silent in 1..500 {
                observation.record(EdgeWeightType::ImmediateProtocolConformance {
                    num_packets: 50,
                    num_acks: 0,
                });
                if rate(&observation)? < DEFAULT_MIN_ACK_RATE {
                    return Ok(silent);
                }
            }
            anyhow::bail!("a silent peer never fell below the admission threshold")
        }

        let short_history = windows_to_demote(100)?;
        let long_history = windows_to_demote(1_000)?;

        assert_eq!(
            short_history, long_history,
            "demotion must be bounded by the decay, not by how long the peer behaved well"
        );
        assert_lt!(
            short_history,
            30,
            "a silent peer must be demoted within a small number of reports, took {short_history}"
        );
        Ok(())
    }

    #[test]
    fn observations_should_store_the_averaged_success_rate_of_the_probes() {
        let small_latency = std::time::Duration::from_millis(10);

        let mut observation = Observations::default();

        for i in 0..10 {
            if i % 2 == 0 {
                observation.record(EdgeWeightType::Immediate(Err(())));
            } else {
                observation.record(EdgeWeightType::Immediate(Ok(small_latency)));
            }
        }

        assert_in_delta!(observation.score().expect("probes were recorded"), 0.5, 0.05);
    }

    #[test]
    fn score_should_ignore_a_stream_allocated_without_observations() {
        let mut observation = Observations::default();

        // Record a successful immediate probe (simulates neighbor probe success)
        observation.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));

        // Record on-chain capacity only. This allocates the intermediate stream without
        // recording any loopback probe outcome, which is the permanent state of every edge
        // incident to this node.
        observation.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
            100u64,
        ))));

        let imm = observation.immediate_qos().expect("immediate stream should exist");
        let inter = observation
            .intermediate_qos()
            .expect("intermediate stream should exist");

        assert!(imm.has_observations(), "the immediate probe was recorded");
        assert!(
            !inter.has_observations(),
            "capacity alone must not count as a probe observation"
        );

        // Only the immediate stream is *present* in the RFC-0014 §4.2 sense, so the edge score
        // is that stream's score — not half of it.
        assert_eq!(observation.score(), imm.score());
    }

    #[test]
    fn score_should_average_only_when_both_streams_have_observations() {
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        observation.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(150))));

        let imm = observation.immediate_qos().expect("immediate stream should exist");
        let inter = observation
            .intermediate_qos()
            .expect("intermediate stream should exist");
        assert!(imm.has_observations() && inter.has_observations());

        let expected = (imm.score().expect("observed") + inter.score().expect("observed")) / 2.0;
        assert_in_delta!(observation.score().expect("both streams observed"), expected, 0.001);
    }

    #[test]
    fn measured_dead_stream_should_report_a_zero_score_not_an_absent_one() {
        // Never succeeded: every probe failed from the first one.
        let mut dead = Observations::default();
        for _ in 0..10 {
            dead.record(EdgeWeightType::Intermediate(Err(())));
        }

        // Worst possible partial success: one success in the EMA window, slowest latency bucket.
        let mut flaky = Observations::default();
        for _ in 0..4 {
            flaky.record(EdgeWeightType::Intermediate(Err(())));
        }
        flaky.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(500))));

        let dead_score = dead.intermediate_qos().expect("stream exists").score();
        let flaky_score = flaky.intermediate_qos().expect("stream exists").score();

        assert_eq!(
            dead_score,
            Some(0.0),
            "a measured-dead stream reports zero, distinct from the `None` of an unobserved one; the value function \
             is what starves rather than prunes it"
        );
        assert_gt!(
            flaky_score.expect("observed"),
            0.0,
            "a stream that sometimes relays must outrank one that never has"
        );
    }

    #[test]
    fn unobserved_stream_should_report_no_score_at_all() {
        // A balance update alone: the stream exists but was never probed.
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
            100u64,
        ))));

        let inter = observation.intermediate_qos().expect("stream exists");
        assert!(!inter.has_observations());
        assert_eq!(
            inter.score(),
            None,
            "an unprobed stream reports no score, which the value function answers with the unprobed-edge penalty \
             rather than starvation"
        );
        assert_eq!(observation.score(), None, "an edge with no observations has no score");
    }

    #[test]
    fn score_should_use_intermediate_only_when_no_immediate() {
        let mut observation = Observations::default();
        // Record a successful intermediate probe (no immediate probe recorded)
        observation.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(80))));
        observation.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
            500u64,
        ))));

        assert!(observation.immediate_qos().is_none());
        let inter_score = observation.intermediate_qos().unwrap().score();
        assert_gt!(
            inter_score.expect("observed"),
            0.0,
            "intermediate score should be positive"
        );
        assert_eq!(observation.score(), inter_score);
    }

    /// The window has to react inside the recovery budget, and still have a baseline to react
    /// *against*.
    ///
    /// Both halves matter. Too wide a recent window and a dead relay is not discounted until the
    /// budget is spent; too short a full window and there is nothing to compare it with, since the
    /// signal is comparative -- the absolute SURB ratio measures the balancer surplus as much as
    /// the path, and a fully healthy path reads 0.36.
    #[test]
    fn the_surb_window_geometry_should_react_inside_the_recovery_budget() {
        let recent = SURB_BUCKET_WIDTH * SURB_RECENT_SLICES as u32;
        let full = SURB_BUCKET_WIDTH * SURB_BUCKETS as u32;

        // Detection costs ~5s on its own, against a 20s test boundary. A recent window longer than
        // this leaves no budget to refill in once the discount finally lands.
        assert!(
            recent <= std::time::Duration::from_secs(5),
            "the recent window ({recent:?}) must register a collapse inside the recovery budget"
        );
        assert!(
            full >= recent * 4,
            "the baseline ({full:?}) must be materially longer than the recent window ({recent:?}), otherwise the \
             comparison has nothing to say"
        );
    }

    /// The ring is `Copy` inside a `Copy` observation, read per edge during path search.
    #[test]
    fn the_surb_window_should_stay_cheap_to_copy() {
        let size = std::mem::size_of::<WindowedRatio<SURB_BUCKETS>>();
        assert!(
            size <= 512,
            "WindowedRatio<{SURB_BUCKETS}> is {size} B; widening the ring rather than narrowing the slice makes every \
             edge read more expensive (30 buckets measured 752 B against 320)"
        );
    }

    /// A window whose slice boundaries the test crosses by moving the clock, not by sleeping.
    ///
    /// The *shape* under test is "recent slices against the whole window", which is independent of
    /// the wall-clock scale. Sleeping would bind these assertions to the scheduler instead: an
    /// overrun on a loaded runner puts a record in the wrong slice and changes the trend, so the
    /// tests would be measuring the machine rather than the window.
    fn fast_slices(epoch: std::time::Instant) -> TransportIntermediates {
        TransportIntermediates {
            link: TransportLinkMeasurement::default(),
            latency_window: MinLatencyWindow::default(),
            latency_jointly_inferred: false,
            balance: None,
            surb: WindowedRatio::new(TEST_SLICE, epoch),
            surb_epoch: epoch,
            surb_peak: None,
            surb_collapse: SurbCollapseState::Clear,
            loopback: LoopbackWindow::new(epoch),
            starvation: StarvationParams::default(),
            half_score_ms: DEFAULT_LATENCY_HALF_SCORE_MS,
            unmeasured_latency_score: DEFAULT_UNMEASURED_LATENCY_SCORE,
        }
    }

    /// One slice of the test window; only its ratio to the ring matters, never its real duration.
    const TEST_SLICE: std::time::Duration = std::time::Duration::from_millis(20);

    /// Records `rounds` intervals, one per slice from `from`, and returns the last one's instant.
    ///
    /// Ends *on* a record: the readers take the same instant, so stopping a slice later would leave
    /// "now" in an empty slice and read `None` instead of the value just recorded.
    fn record_slices(
        m: &mut TransportIntermediates,
        from: std::time::Instant,
        rounds: usize,
        expected: u64,
        observed: u64,
    ) -> std::time::Instant {
        let mut at = from;
        for i in 0..rounds {
            if i > 0 {
                at += TEST_SLICE;
            }
            m.record_surb_round_trips_at(expected, observed, at);
        }
        at
    }

    /// Fills the window with healthy round-trips spread across several slices.
    fn deliver_healthily(m: &mut TransportIntermediates, from: std::time::Instant) -> std::time::Instant {
        record_slices(m, from, 8, 100, 100)
    }

    /// A relay that stops delivering must be discounted long before the full window notices.
    #[test]
    fn an_edge_whose_delivery_just_collapsed_should_be_discounted_against_a_steady_one() {
        let epoch = std::time::Instant::now();
        let mut collapsed = fast_slices(epoch);
        let mut steady = fast_slices(epoch);
        deliver_healthily(&mut collapsed, epoch);
        let mut now = deliver_healthily(&mut steady, epoch) + TEST_SLICE;

        // The recent slices diverge: one keeps answering, the other stops dead.
        for i in 0..2 {
            if i > 0 {
                now += TEST_SLICE;
            }
            collapsed.record_surb_round_trips_at(100, 0, now);
            steady.record_surb_round_trips_at(100, 100, now);
        }

        // Vacuity guards: the discount can only be attributed to the trend if the trend actually
        // crossed the floor for one edge and not the other.
        let collapsed_trend = collapsed.surb_trend_at(now).expect("both windows hold evidence");
        let steady_trend = steady.surb_trend_at(now).expect("both windows hold evidence");
        assert!(
            collapsed_trend < SURB_TREND_FLOOR,
            "the collapsed edge must trip the floor, trend={collapsed_trend}"
        );
        assert!(
            steady_trend >= SURB_TREND_FLOOR,
            "the steady edge must not trip the floor, trend={steady_trend}"
        );

        let collapsed_rate = collapsed.surb_delivery_rate_at(now).expect("has traffic");
        let steady_rate = steady.surb_delivery_rate_at(now).expect("has traffic");
        assert!(
            collapsed_rate < steady_rate,
            "a relay that just stopped delivering must be discounted below one that has not: \
             collapsed={collapsed_rate} steady={steady_rate}"
        );

        // The comparison above is not enough on its own: the full-window value already differs
        // between the two, so it passes with the trend removed entirely. What must be shown is that
        // the *discount* moved the number -- i.e. the rate sits below the plain peak-relative value.
        let undiscounted = (collapsed.surb.value(now).expect("has traffic")
            / collapsed.peak_at(now).expect("has a peak"))
        .clamp(0.0, 1.0);
        assert!(
            collapsed_rate < undiscounted,
            "the trend must discount below the peak-relative value, otherwise it is inert: rate={collapsed_rate} \
             undiscounted={undiscounted}"
        );
    }

    // ── Traffic as a second witness ─────────────────────────────────────

    // Probes are sparse and fail on any hop of their loop; SURBs come back at data rate and a
    // collapse shows within seconds. They are two witnesses that the edge works, kept apart so the
    // value function can let either one keep a relay (hopr-api `EdgeValueFn`).

    #[test]
    fn traffic_that_stopped_returning_should_read_zero_within_the_trend_window() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);
        let now = record_slices(&mut m, now + TEST_SLICE, 2, 100, 0);

        assert_eq!(
            m.surb_delivery_rate_at(now),
            Some(0.0),
            "SURBs minted and none returned: traffic is dead long before the next loopback round"
        );
        assert_eq!(m.loopback_rate_at(now), None, "and no loopback was involved");
    }

    #[test]
    fn traffic_that_keeps_returning_should_read_above_zero() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);

        assert!(m.surb_delivery_rate_at(now).is_some_and(|rate| rate > 0.0));
    }

    #[test]
    fn the_loopback_rate_should_not_include_traffic() {
        // Kept apart: a healthy SURB window says nothing about loops, and the other way round.
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);
        assert_eq!(m.loopback_rate_at(now), None);

        for _ in 0..3 {
            m.loopback.record_at(false, now);
        }
        assert_eq!(m.loopback_rate_at(now), Some(0.0));
        assert!(
            m.surb_delivery_rate_at(now).is_some_and(|rate| rate > 0.0),
            "failed probes must not change what traffic says"
        );
    }

    #[test]
    fn a_credited_loopback_should_not_write_a_latency_into_the_edge() {
        // The edge is known by its neighbour ping only. A loop that returns over it says nothing about
        // its own latency, so crediting must not copy the ping's value into the loop stream, where it
        // would be read back and written again on every loop.
        let mut observations = Observations::default();
        observations.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(20))));
        for _ in 0..5 {
            observations.credit_loopback();
        }

        let intermediate = observations.intermediate_qos().expect("credited");
        assert_eq!(intermediate.average_latency(), None, "a credit carries no timing");
        assert_eq!(intermediate.loopback_rate(), Some(1.0), "but it is a success");
        assert_eq!(intermediate.average_probe_rate(), Some(1.0));
    }

    #[test]
    fn traffic_that_never_returned_should_read_dead() {
        // SURBs were minted over the edge and none came back: with no peak to have collapsed from,
        // the absence is the evidence (hopr-impls#81).
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = record_slices(&mut m, epoch, 4, 100, 0);

        assert_eq!(m.surb_delivery_rate_at(now), Some(0.0));
    }

    #[test]
    fn the_first_returned_surb_should_lift_an_edge_that_read_dead() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = record_slices(&mut m, epoch, 4, 100, 0);
        assert_eq!(m.surb_delivery_rate_at(now), Some(0.0));

        let later = record_slices(&mut m, now, 1, 100, 50);
        assert!(
            m.surb_delivery_rate_at(later).is_some_and(|rate| rate > 0.0),
            "a returning edge must recover"
        );
    }

    #[test]
    fn an_idle_edge_should_not_read_zero_traffic() {
        // No SURBs minted lately is not SURBs that failed to return.
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);

        let idle = now + TEST_SLICE * 4;
        assert!(
            m.surb_delivery_rate_at(idle).is_none_or(|rate| rate > 0.0),
            "an idle edge must not be starved"
        );
    }

    #[test]
    fn the_trait_should_expose_both_witnesses_of_an_intermediate_stream() {
        use hopr_api::graph::traits::{EdgeObservableRead, EdgeObservableWrite, EdgeWeightType};

        let mut observations = Observations::default();
        observations.record(EdgeWeightType::SurbRoundTrips {
            expected: 100,
            observed: 100,
        });
        for _ in 0..2 {
            observations.record(EdgeWeightType::Intermediate(Err(())));
        }

        let intermediate = observations.intermediate_qos().expect("recorded");
        assert_eq!(intermediate.loopback_rate(), Some(0.0), "the probes failed");
        assert!(
            intermediate.traffic_rate().is_some_and(|rate| rate > 0.0),
            "while the traffic came back"
        );
    }

    // ── Later hops ──────────────────────────────────────────────────────

    /// A relay in the middle of a path that was good and whose loops have all failed since.
    ///
    /// Its moving average is still positive, so its score alone would only fall gradually, while the
    /// loopback window already reads zero. The edge has to read dead on that, for every reader.
    fn a_middle_relay_that_stopped_returning_loops() -> Observations {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        m.balance = Some(hopr_api::graph::traits::Balance::from(1_000u64));
        for _ in 0..5 {
            m.link.record(Ok(std::time::Duration::from_millis(30)));
        }
        for _ in 0..2 {
            m.link.record(Err(()));
            m.loopback.record_at(false, epoch);
        }

        Observations {
            intermediate_probe: Some(m),
            ..Observations::default()
        }
    }

    #[test]
    fn a_later_relay_whose_loopbacks_never_returned_should_read_dead_though_its_average_is_still_positive() {
        let observed = a_middle_relay_that_stopped_returning_loops();
        let intermediate = observed.intermediate_qos().expect("recorded");

        // Vacuity guards: the case only means something while the average and the window disagree.
        assert!(
            intermediate.link.score().is_some_and(|score| score > 0.1),
            "the moving average must still be positive"
        );
        assert_eq!(intermediate.loopback_rate(), Some(0.0), "while the window reads zero");

        assert_eq!(intermediate.score(), Some(0.0));
        assert_eq!(observed.score(), Some(0.0));
        assert_eq!(intermediate.average_latency(), None);
    }

    /// The discount must be soft and self-clearing, not a latch.
    #[test]
    fn an_edge_should_recover_its_rate_once_the_recent_slices_climb_back() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);

        let now = record_slices(&mut m, now + TEST_SLICE, 2, 100, 0);
        let during = m.surb_delivery_rate_at(now).expect("has traffic");

        // Deliveries resume; the recent slices are what move first.
        let now = record_slices(&mut m, now + TEST_SLICE, 3, 100, 100);
        let after = m.surb_delivery_rate_at(now).expect("has traffic");

        assert!(
            after > during,
            "the discount must clear on its own once deliveries resume: during={during} after={after}"
        );
    }

    /// A steady edge must be untouched: the trend is a discount for change, not a standing tax.
    #[test]
    fn a_steadily_delivering_edge_should_not_be_discounted_at_all() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);

        let trend = m.surb_trend_at(now).expect("window holds evidence");
        assert!(
            trend >= SURB_TREND_FLOOR,
            "steady delivery must not read as a downward trend, got {trend}"
        );
        assert_in_delta!(m.surb_delivery_rate_at(now).expect("has traffic"), 1.0, 0.001);
    }

    /// A lucky interval must not tax the edge forever, which is what a peak that only rose did.
    #[test]
    fn a_peak_set_by_one_favourable_interval_should_decay_back_to_steady_behaviour() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);

        // One interval where the balancer happens to mint barely more than is spent: the absolute
        // ratio spikes, and with it the peak. Nothing about the path changed.
        let now = record_slices(&mut m, epoch, 1, 10, 10);
        // Then a long stretch of ordinary, perfectly healthy delivery at the usual surplus.
        let now = record_slices(&mut m, now + TEST_SLICE, 8, 100, 30);

        let penalised = m.surb_delivery_rate_at(now).expect("has traffic");
        assert!(
            penalised < 0.9,
            "the spike must still be the baseline while it is fresh, got {penalised}"
        );

        // Kept delivering at exactly the same rate, a window later. The spike has aged out of the
        // ring, and the baseline must have followed it rather than latching.
        let now = record_slices(&mut m, now + TEST_SLICE, 12, 100, 30);
        let recovered = m.surb_delivery_rate_at(now).expect("has traffic");

        assert!(
            recovered > 0.95,
            "an edge delivering steadily must not be discounted against its luckiest interval forever: was \
             {penalised}, still {recovered} a full window later"
        );
    }

    /// An unprobed edge must not be read as a dead one, and probes are not read against traffic.
    #[test]
    fn a_failing_probe_should_not_lower_the_rate_of_an_edge_with_healthy_surb_traffic() {
        let epoch = std::time::Instant::now();

        let mut surbs_only = fast_slices(epoch);
        deliver_healthily(&mut surbs_only, epoch);
        let surbs_only_rate = surbs_only
            .average_probe_rate()
            .expect("SURB traffic alone is evidence, so the rate must be present");
        assert_in_delta!(surbs_only_rate, 1.0, 0.001);

        let mut probes_failing = fast_slices(epoch);
        deliver_healthily(&mut probes_failing, epoch);
        for _ in 0..5 {
            probes_failing.record(Err(()));
        }

        assert_eq!(
            probes_failing.average_probe_rate(),
            Some(surbs_only_rate),
            "traffic that crossed the edge says more than the probes that failed"
        );
    }

    // ── Two witnesses in the score ──────────────────────────────────────

    // Traffic comes first and probing fills in where none crossed the edge, so failed probes cannot zero
    // an edge whose traffic came back. Returned probes cannot save an edge whose traffic stopped either,
    // unless they are loops over the edge itself: those keep it at their rate, since its SURBs may still
    // be waiting in the replier's stock.

    /// An edge with healthy SURBs, and the clock at the last of them.
    fn with_healthy_surbs(epoch: std::time::Instant) -> (TransportIntermediates, std::time::Instant) {
        let mut m = fast_slices(epoch);
        let now = deliver_healthily(&mut m, epoch);
        (m, now)
    }

    #[test]
    fn failed_probes_should_not_zero_the_rate_of_an_edge_whose_surbs_came_back() {
        let (mut m, now) = with_healthy_surbs(std::time::Instant::now());
        for _ in 0..5 {
            m.record(Err(()));
        }

        assert_eq!(m.link.average_probe_rate(), Some(0.0), "every probe failed");
        assert!(
            m.surb_delivery_rate_at(now).is_some_and(|rate| rate > 0.9),
            "while SURBs came back"
        );
        let combined = m.average_probe_rate_at(now).expect("both witnesses have evidence");
        assert!(
            combined > 0.0,
            "traffic that came back keeps the edge above zero, got {combined}"
        );
    }

    #[test]
    fn collapsed_surbs_should_not_zero_an_edge_whose_loops_still_return() {
        let (mut m, now) = with_healthy_surbs(std::time::Instant::now());
        let now = record_slices(&mut m, now + TEST_SLICE, 2, 100, 0);
        for _ in 0..5 {
            m.record(Ok(std::time::Duration::from_millis(30)));
        }

        assert_eq!(
            m.surb_delivery_rate_at(now),
            Some(0.0),
            "no SURB minted lately came back"
        );
        let probe = m.link.average_probe_rate().expect("the loops were timed");
        assert!(probe > 0.9, "while the loops over the edge come back");
        assert_eq!(
            m.average_probe_rate_at(now),
            Some(probe),
            "loops that come back keep the edge at their rate: its SURBs may still be in the replier's stock"
        );
    }

    /// The SURBs of an edge a session has just started to use wait in the replier's stock until it turns
    /// over, minutes at a deployed size, so "minted, none home yet" must not zero an edge whose loops come
    /// back (hoprnet/hoprnet#8650).
    #[test]
    fn surbs_still_in_flight_should_not_zero_an_edge_whose_loops_return() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        for _ in 0..3 {
            m.record(Ok(std::time::Duration::from_millis(30)));
        }
        let now = record_slices(&mut m, epoch, 3, 200, 0);

        assert_eq!(m.surb_delivery_rate_at(now), Some(0.0), "none of its SURBs is home yet");
        assert!(!m.relay_starved_at(now), "its loops return");
        let rate = m.average_probe_rate_at(now).expect("the edge is measured");
        assert!(rate > 0.9, "the loops decide while its SURBs are in flight, got {rate}");
        assert!(
            m.live_score_at(now).is_some_and(|score| score > 0.0),
            "the edge stays routable"
        );
    }

    /// With no loop across it, an edge's traffic is its only witness, and SURBs that never return still
    /// read it dead (#81).
    #[test]
    fn surbs_that_never_return_should_still_zero_an_edge_no_loop_crosses() {
        let epoch = std::time::Instant::now();
        let mut m = fast_slices(epoch);
        let now = record_slices(&mut m, epoch, 3, 200, 0);

        assert_eq!(m.average_probe_rate_at(now), Some(0.0));
        assert!(m.relay_starved_at(now), "nothing came back over it");
    }

    #[test]
    fn an_edge_should_read_zero_only_when_both_witnesses_read_zero() {
        let (mut m, now) = with_healthy_surbs(std::time::Instant::now());
        let now = record_slices(&mut m, now + TEST_SLICE, 2, 100, 0);
        for _ in 0..5 {
            m.record(Err(()));
        }

        assert_eq!(m.surb_delivery_rate_at(now), Some(0.0), "traffic dead");
        assert_eq!(m.link.average_probe_rate(), Some(0.0), "probes dead");
        assert_eq!(m.average_probe_rate_at(now), Some(0.0), "both dead");
    }

    #[test]
    fn probes_should_not_rank_edges_that_carry_traffic() {
        let (mut both, now) = with_healthy_surbs(std::time::Instant::now());
        let (mut one, _) = with_healthy_surbs(std::time::Instant::now());
        for _ in 0..5 {
            both.record(Ok(std::time::Duration::from_millis(30)));
            one.record(Err(()));
        }

        assert_eq!(
            both.average_probe_rate_at(now),
            one.average_probe_rate_at(now),
            "the traffic rates both carry decide, whatever the probes said"
        );
    }

    /// A relay that returns fewer SURBs must score below one that keeps delivering.
    ///
    /// Regression: `TransportIntermediates::average_probe_rate` correctly prefers the SURB window,
    /// but `score()` delegated to `link.score()`, which recomputes from the raw probe EMA -- so the
    /// SURB evidence reached a diagnostic accessor and nothing else. Path selection weights come
    /// from `score()`, which meant real return-path traffic could never influence a route.
    #[test]
    fn a_relay_returning_fewer_surbs_should_score_below_one_that_keeps_delivering() {
        // Identical neighbour probe history: same latency, same pings answered. No loop crosses either
        // edge, so the SURB round-trips are the only evidence on the edge itself, and any score
        // difference is attributable to them alone. Neither edge reads dead, so the starvation verdict
        // does not decide it either: only `score()` reading the SURB window can.
        let probe_history = |o: &mut Observations| {
            for _ in 0..10 {
                o.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
            }
        };

        let mut delivering = Observations::default();
        probe_history(&mut delivering);
        let mut silent = Observations::default();
        probe_history(&mut silent);

        // Both establish the same healthy peak, so the relative ratio starts equal.
        delivering.record(EdgeWeightType::SurbRoundTrips {
            expected: 1_000,
            observed: 900,
        });
        silent.record(EdgeWeightType::SurbRoundTrips {
            expected: 1_000,
            observed: 900,
        });

        // Then one keeps delivering and the other goes silent.
        delivering.record(EdgeWeightType::SurbRoundTrips {
            expected: 1_000,
            observed: 900,
        });
        silent.record(EdgeWeightType::SurbRoundTrips {
            expected: 1_000,
            observed: 0,
        });

        // Guard against a vacuous comparison: the accessor must actually separate them, otherwise
        // the score assertion below proves nothing about `score()`.
        let d_rate = delivering
            .intermediate_qos()
            .and_then(|m| m.surb_delivery_rate())
            .expect("delivering edge has SURB history");
        let s_rate = silent
            .intermediate_qos()
            .and_then(|m| m.surb_delivery_rate())
            .expect("silent edge has SURB history");
        assert_lt!(s_rate, d_rate, "the SURB window itself must separate the two edges");

        // Both edges carry SURB evidence, so both must be scored rather than reported unobserved —
        // asserting that first keeps a `None`-vs-`None` comparison from passing this vacuously.
        let (silent_score, delivering_score) = (
            silent.score().expect("a silent edge is measured, not unobserved"),
            delivering.score().expect("a delivering edge is measured"),
        );
        assert_lt!(
            silent_score,
            delivering_score,
            "a relay that stopped returning SURBs must score below one still delivering: silent={silent_score} \
             delivering={delivering_score} (surb rates {s_rate} vs {d_rate})"
        );
    }

    #[test]
    fn a_sub_millisecond_latency_must_not_read_as_unmeasured() {
        // The intermediate latency is a `saturating_sub` residual, so a value at or below a
        // millisecond is ordinary rather than exotic. Truncating it to `0` used to make
        // `average_latency` report `None`, which `latency_score` treats as the *worst* case (0.05)
        // — so the fastest edges scored twenty times below the slowest measured ones.
        let mut fast = TransportLinkMeasurement::default();
        fast.record(Ok(std::time::Duration::from_micros(400)));

        assert!(
            fast.average_latency().is_some(),
            "a measured sub-millisecond latency is a measurement, not an absence"
        );
        assert!(
            fast.score().is_some_and(|s| s > 0.99),
            "a sub-millisecond edge must earn near-top score, not the unmeasured penalty: {:?}",
            fast.score()
        );

        // And a genuinely unmeasured link still reports absence.
        let mut failed = TransportLinkMeasurement::default();
        failed.record(Err(()));
        assert!(
            failed.average_latency().is_none(),
            "a failed probe records no latency, so there is none to report"
        );
    }

    #[test]
    fn score_should_use_immediate_only_when_no_intermediate() {
        let mut observation = Observations::default();
        observation.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));

        let imm_score = observation.immediate_qos().unwrap().score();
        assert!(observation.intermediate_qos().is_none());
        assert_eq!(observation.score(), imm_score);
    }
}

#[cfg(test)]
mod loopback_window_tests {
    use std::time::{Duration, Instant};

    use hopr_api::graph::traits::{EdgeObservableRead, EdgeObservableWrite, EdgeWeightType};

    use super::*;

    fn record(window: &mut LoopbackWindow, at: Instant, returned: usize, failed: usize) {
        for _ in 0..returned {
            window.record_at(true, at);
        }
        for _ in 0..failed {
            window.record_at(false, at);
        }
    }

    #[test]
    fn a_window_without_loopbacks_should_say_nothing() {
        let epoch = Instant::now();
        assert_eq!(LoopbackWindow::new(epoch).rate_at(epoch), None);
    }

    #[test]
    fn one_failed_loopback_should_read_as_zero() {
        // Loops are sent once per probing round, so an edge may see one a round. Waiting for more
        // would mean never judging it.
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 0, 1);
        assert_eq!(window.rate_at(epoch), Some(0.0));
    }

    #[test]
    fn a_relay_none_of_whose_loopbacks_returned_should_read_as_exactly_zero() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 0, 3);
        assert_eq!(window.rate_at(epoch), Some(0.0));
    }

    #[test]
    fn returned_and_failed_loopbacks_should_be_summed_into_the_ratio() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 5, 5);
        assert_eq!(window.rate_at(epoch), Some(0.5));
    }

    #[test]
    fn one_returning_loop_among_many_failures_should_read_above_zero() {
        // Anything above zero is a relay that carries traffic.
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 1, 9);
        assert_eq!(window.rate_at(epoch), Some(0.1));
    }

    #[test]
    fn outcomes_older_than_the_window_should_be_forgotten() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 0, 5);

        let later = epoch + LOOPBACK_BUCKET_WIDTH * LOOPBACK_BUCKETS as u32;
        assert_eq!(
            window.rate_at(later),
            None,
            "a full window on, the failures are out of it"
        );
    }

    #[test]
    fn a_longer_window_should_keep_outcomes_until_it_has_elapsed() {
        let epoch = Instant::now();
        let window_len = Duration::from_secs(120);
        let mut window = LoopbackWindow::with_window(epoch, window_len);
        record(&mut window, epoch, 0, 5);

        assert_eq!(
            window.rate_at(epoch + Duration::from_secs(90)),
            Some(0.0),
            "90 s in, the failures are inside a 120 s window"
        );
        assert_eq!(
            window.rate_at(epoch + window_len),
            None,
            "a full window on, the failures are out of it"
        );
    }

    #[test]
    fn a_window_outside_the_bounds_should_be_rejected() {
        for window in [
            Duration::ZERO,
            MIN_LOOPBACK_WINDOW - Duration::from_millis(1),
            MAX_LOOPBACK_WINDOW + Duration::from_millis(1),
        ] {
            assert!(validate_loopback_window(window).is_err(), "{window:?} must be rejected");
        }
        for window in [MIN_LOOPBACK_WINDOW, LOOPBACK_WINDOW, MAX_LOOPBACK_WINDOW] {
            assert!(validate_loopback_window(window).is_ok(), "{window:?} must be accepted");
        }
    }

    #[test]
    fn an_edge_should_count_loops_for_the_window_it_was_built_with() {
        let window = Duration::from_secs(120);
        let mut observations = Observations::with_loopback_params(StarvationParams::default(), window);
        observations.record(EdgeWeightType::Intermediate(Err(())));

        let intermediate = observations.intermediate_mut();
        assert_eq!(intermediate.loopback.bucket_width(), window / LOOPBACK_BUCKETS as u32);
        assert_eq!(observations.loopback_window(), window);
        assert_eq!(Observations::default().loopback_window(), LOOPBACK_WINDOW);
    }

    #[test]
    fn a_shorter_window_should_forget_outcomes_sooner() {
        let epoch = Instant::now();
        let window_len = Duration::from_secs(24);
        let mut window = LoopbackWindow::with_window(epoch, window_len);
        record(&mut window, epoch, 0, 5);

        assert_eq!(window.rate_at(epoch + Duration::from_secs(20)), Some(0.0));
        assert_eq!(window.rate_at(epoch + window_len), None);
    }

    #[test]
    fn a_relay_should_recover_once_its_loopbacks_return() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 0, 3);
        assert_eq!(window.rate_at(epoch), Some(0.0));

        let later = epoch + Duration::from_secs(5);
        record(&mut window, later, 3, 0);
        assert_eq!(window.rate_at(later), Some(0.5), "both are still inside the window");
    }

    #[test]
    fn a_reused_bucket_should_not_carry_the_outcomes_of_an_earlier_lap() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record(&mut window, epoch, 0, 4);

        // Same bucket slot one full lap later: the old second must have been cleared.
        let lap = epoch + LOOPBACK_BUCKET_WIDTH * LOOPBACK_BUCKETS as u32;
        record(&mut window, lap, 3, 0);
        assert_eq!(window.rate_at(lap), Some(1.0));
    }

    /// Records `outcomes` in order, `true` for a loop that came back.
    fn record_in_order(window: &mut LoopbackWindow, at: Instant, outcomes: impl IntoIterator<Item = bool>) {
        for returned in outcomes {
            window.record_at(returned, at);
        }
    }

    #[test]
    fn the_first_lost_loop_of_a_lossless_edge_should_be_implausible_from_ten_returned_loops() {
        let epoch = Instant::now();
        // One lost loop after `returned` that came back: 1 - rate is 0.5 / (returned + 1), which is 0.05 after
        // nine returned loops (not below it) and below it from ten on.
        for returned in 1..=20 {
            let mut window = LoopbackWindow::new(epoch);
            record_in_order(&mut window, epoch, std::iter::repeat_n(true, returned).chain([false]));
            assert_eq!(window.lost_run, 1);
            assert_eq!(
                window.lost_run_implausible_at(epoch),
                returned >= 10,
                "one lost loop after {returned} returned"
            );
        }
    }

    #[test]
    fn after_a_few_returned_loops_a_second_lost_loop_should_be_needed() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record_in_order(&mut window, epoch, std::iter::repeat_n(true, 5).chain([false]));
        assert!(
            !window.lost_run_implausible_at(epoch),
            "five returned loops do not make one lost loop implausible"
        );
        window.record_at(false, epoch);
        assert!(window.lost_run_implausible_at(epoch));
    }

    #[test]
    fn a_lossy_edge_should_need_a_run_its_return_rate_does_not_explain() {
        let epoch = Instant::now();
        // 6 of 21 loops came back, the latest of them last: a smoothed rate of 6.5 / 22, so 1 - rate ≈ 0.705, and
        // 0.705^8 ≈ 0.061 is still above 0.05 while 0.705^9 ≈ 0.043 is below it.
        let history: Vec<bool> = (0..20).map(|i| i % 4 == 0).chain([true]).collect();
        for run in 1..=12 {
            let mut window = LoopbackWindow::new(epoch);
            record_in_order(
                &mut window,
                epoch,
                history.iter().copied().chain(std::iter::repeat_n(false, run)),
            );
            assert_eq!(
                window.lost_run_implausible_at(epoch),
                run >= 9,
                "{run} lost in a row at a return rate of about a quarter"
            );
        }
    }

    #[test]
    fn a_returned_loop_should_end_the_run() {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        record_in_order(
            &mut window,
            epoch,
            std::iter::repeat_n(true, 20).chain([false, false, true]),
        );
        assert_eq!(window.lost_run, 0);
        assert!(!window.lost_run_implausible_at(epoch));
    }

    // ── Cadence ─────────────────────────────────────────────────────────

    // Loops are sent once per probing round (30 s by default) and a lost one is recorded after the
    // 3 s probe timeout. The window has to bridge the gap between rounds, or the evidence is gone
    // for most of the time.

    const ROUND: Duration = Duration::from_secs(30);
    const TIMEOUT: Duration = Duration::from_secs(3);

    /// Plays a timeline second by second: the round-`n` loop over the edge has its outcome known
    /// `TIMEOUT` after the round starts, and `rate` is read after every second.
    ///
    /// Time has to move forward: a ring window is only meaningful for a clock that does.
    fn play(outcomes: &[bool], until: Duration) -> Vec<(u64, Option<f64>)> {
        let epoch = Instant::now();
        let mut window = LoopbackWindow::new(epoch);
        (0..=until.as_secs())
            .map(|second| {
                let now = epoch + Duration::from_secs(second);
                if let Some(since) = second.checked_sub(TIMEOUT.as_secs())
                    && since % ROUND.as_secs() == 0
                    && let Some(returned) = outcomes.get((since / ROUND.as_secs()) as usize)
                {
                    window.record_at(*returned, now);
                }
                (second, window.rate_at(now))
            })
            .collect()
    }

    #[test]
    fn a_dead_relay_should_stay_starved_between_probing_rounds() {
        let timeline = play(&[false; 6], ROUND * 5 + TIMEOUT);

        // From the first outcome on, every second must read zero, not only the seconds just after a round.
        for (second, rate) in timeline.into_iter().filter(|(second, _)| *second >= TIMEOUT.as_secs()) {
            assert_eq!(rate, Some(0.0), "t = {second} s: evidence gone between rounds");
        }
    }

    #[test]
    fn a_relay_that_dies_should_be_starved_within_two_rounds() {
        let timeline = play(&[true, false, false, false], ROUND * 3 + TIMEOUT);
        let at = |second: u64| timeline[second as usize].1;

        // The last good loop is still in the window one round later.
        assert!(at(ROUND.as_secs() + TIMEOUT.as_secs()).is_some_and(|rate| rate > 0.0));
        // Two rounds later it has expired, and only failures are left.
        assert_eq!(
            at((ROUND * 2).as_secs() + TIMEOUT.as_secs()),
            Some(0.0),
            "a relay that stopped returning must read zero within two rounds"
        );
    }

    #[test]
    fn a_relay_returning_the_odd_loop_of_many_should_be_starved() {
        let mut observations = Observations::default();
        observations.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(40))));
        for _ in 0..50 {
            observations.record(EdgeWeightType::Intermediate(Err(())));
        }

        assert!(observations.is_starved(), "one loop in 51 returned");
        assert_eq!(observations.score(), Some(0.0));
    }

    #[test]
    fn a_relay_returning_a_fair_share_of_many_loops_should_be_kept() {
        let mut observations = Observations::default();
        for i in 0..20 {
            observations.record(EdgeWeightType::Intermediate(if i % 4 == 0 {
                Ok(Duration::from_millis(40))
            } else {
                Err(())
            }));
        }

        assert!(
            !observations.is_starved(),
            "one loop in four returned, as a working first hop does"
        );
    }

    #[test]
    fn a_relay_should_be_usable_as_soon_as_a_loop_returns() {
        let timeline = play(&[false, false, false, true], ROUND * 3 + TIMEOUT);
        let recovered = timeline[(ROUND * 3 + TIMEOUT).as_secs() as usize].1;
        assert!(
            recovered.is_some_and(|rate| rate > 0.0),
            "one returning loop is enough, however many failures are still in the window"
        );
    }

    #[test]
    fn one_lost_loop_should_starve_a_single_loop_edge_for_at_most_one_round() {
        let timeline = play(&[false, true], ROUND + TIMEOUT);
        let at = |second: u64| timeline[second as usize].1;

        assert_eq!(at(TIMEOUT.as_secs() + 20), Some(0.0), "starved until the next round");
        assert!(
            at(ROUND.as_secs() + TIMEOUT.as_secs()).is_some_and(|rate| rate > 0.0),
            "the next round's loop clears it"
        );
    }

    #[test]
    fn only_intermediate_outcomes_should_feed_the_loopback_rate() {
        let mut observations = Observations::default();
        for _ in 0..5 {
            observations.record(EdgeWeightType::Immediate(Err(())));
        }
        assert!(
            observations.intermediate_qos().is_none(),
            "neighbour pings are not loopbacks"
        );

        observations.record(EdgeWeightType::Intermediate(Err(())));
        assert_eq!(
            observations.intermediate_qos().and_then(|q| q.loopback_rate()),
            Some(0.0)
        );
    }

    fn neighbour(ping_ms: u64) -> Observations {
        let mut observations = Observations::default();
        observations.record(EdgeWeightType::Connected(true));
        for _ in 0..3 {
            observations.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(ping_ms))));
        }
        observations
    }

    fn latency_of(observations: &Observations) -> Option<std::time::Duration> {
        observations.immediate_qos().and_then(|q| q.average_latency())
    }

    /// A relay that rejects our packets still answers pings fast. The verdict lives in the edge itself, so every
    /// reader of the graph sees a dead relay, whichever value function it applies.
    #[test]
    fn a_neighbour_whose_loopbacks_never_return_should_read_dead_in_every_metric() {
        let mut observations = neighbour(5);
        for _ in 0..5 {
            observations.record(EdgeWeightType::Intermediate(Err(())));
        }

        assert_eq!(observations.score(), Some(0.0), "not half of a healthy ping");
        assert_eq!(
            latency_of(&observations),
            None,
            "its fast ping is not a property of a working relay"
        );
        assert_eq!(observations.intermediate_qos().and_then(|q| q.score()), Some(0.0));
        assert_eq!(observations.intermediate_qos().and_then(|q| q.average_latency()), None);
    }

    #[test]
    fn a_neighbour_with_returning_loopbacks_should_keep_its_score_and_latency() {
        let mut observations = neighbour(5);
        observations.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(40))));
        for _ in 0..4 {
            observations.record(EdgeWeightType::Intermediate(Err(())));
        }

        assert!(
            observations.score().is_some_and(|score| score > 0.0),
            "one loop in five returned"
        );
        assert!(latency_of(&observations).is_some());
    }

    #[test]
    fn a_neighbour_without_loopback_evidence_should_be_left_as_it_was() {
        let observations = neighbour(5);

        assert_eq!(
            observations.score(),
            observations.immediate_qos().and_then(|q| q.score())
        );
        assert!(latency_of(&observations).is_some());
    }

    #[test]
    fn a_neighbour_should_recover_once_a_loopback_returns() {
        let mut observations = neighbour(5);
        for _ in 0..5 {
            observations.record(EdgeWeightType::Intermediate(Err(())));
        }
        assert_eq!(observations.score(), Some(0.0));

        observations.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(40))));
        assert!(observations.score().is_some_and(|score| score > 0.0));
        assert!(latency_of(&observations).is_some(), "its latency comes back with it");
    }

    /// Where traffic crosses the edge it says more than probing does, so failed probes are not read against it.
    #[test]
    fn traffic_should_take_precedence_over_failed_probes() {
        let mut with_failed_probes = neighbour(5);
        with_failed_probes.record(EdgeWeightType::SurbRoundTrips {
            expected: 10,
            observed: 10,
        });
        let mut without = with_failed_probes;
        for _ in 0..5 {
            with_failed_probes.record(EdgeWeightType::Intermediate(Err(())));
        }

        assert_eq!(
            with_failed_probes.score(),
            without.score(),
            "probes are read only without traffic"
        );
        assert!(with_failed_probes.score().is_some_and(|score| score > 0.0));
        assert!(latency_of(&with_failed_probes).is_some());
        // Keep the comparison honest: the unchanged copy really carries traffic and no probe.
        without.record(EdgeWeightType::Balance(None));
    }

    /// Traffic that stopped does not outweigh loops that still return: the SURBs may be waiting in the
    /// replier's stock rather than lost.
    #[test]
    fn traffic_that_stopped_should_not_outweigh_loops_that_still_return() {
        let t0 = std::time::Instant::now();
        let mut intermediates = TransportIntermediates::default();
        intermediates.record_surb_round_trips_at(10, 10, t0);
        for _ in 0..5 {
            intermediates.record(Ok(std::time::Duration::from_millis(40)));
        }
        // The healthy history has aged out of the SURB window, and the latest interval returned nothing.
        let later = t0 + std::time::Duration::from_secs(30);
        intermediates.record_surb_round_trips_at(10, 0, later);

        assert_eq!(intermediates.surb_delivery_rate_at(later), Some(0.0));
        assert!(
            intermediates.loopback_rate_at(later).is_some_and(|rate| rate > 0.0),
            "the loops are still in their window"
        );
        assert_eq!(
            intermediates.average_probe_rate_at(later),
            intermediates.link.average_probe_rate(),
            "the loops that return speak for the edge"
        );
    }

    /// Once the loops have left their window, traffic that stopped is the verdict again.
    #[test]
    fn traffic_that_stopped_should_decide_once_the_loops_have_left_their_window() {
        let t0 = std::time::Instant::now();
        let mut intermediates = TransportIntermediates::default();
        intermediates.record_surb_round_trips_at(10, 10, t0);
        for _ in 0..5 {
            intermediates.record(Ok(std::time::Duration::from_millis(40)));
        }
        let later = t0 + LOOPBACK_WINDOW + std::time::Duration::from_secs(5);
        intermediates.record_surb_round_trips_at(10, 0, later);

        assert_eq!(intermediates.surb_delivery_rate_at(later), Some(0.0));
        assert_eq!(
            intermediates.loopback_rate_at(later),
            None,
            "no loop left in the window"
        );
        assert_eq!(
            intermediates.average_probe_rate_at(later),
            Some(0.0),
            "with no loop to speak for it, traffic that stopped decides"
        );
    }

    /// A relay that has just died keeps the loops it returned in the window for up to a minute. A lost loop
    /// that the edge's own rate cannot explain ends the floor before they expire.
    #[test]
    fn a_lost_loop_a_lossless_edge_cannot_explain_should_end_the_floor() {
        let t0 = std::time::Instant::now();
        let mut intermediates = TransportIntermediates::default();
        intermediates.record_surb_round_trips_at(10, 10, t0);
        for _ in 0..20 {
            intermediates.record(Ok(std::time::Duration::from_millis(40)));
        }
        let later = t0 + std::time::Duration::from_secs(30);
        intermediates.record_surb_round_trips_at(10, 0, later);
        assert_eq!(
            intermediates.average_probe_rate_at(later),
            intermediates.link.average_probe_rate(),
            "the loops that return speak for the edge"
        );

        intermediates.record(Err(()));

        assert_eq!(
            intermediates.loopback.delivers_at(later, intermediates.starvation),
            Some(true),
            "the window still reads as delivering"
        );
        assert_eq!(
            intermediates.average_probe_rate_at(later),
            Some(0.0),
            "but its latest loop was lost, which a lossless edge does not explain: traffic that stopped decides"
        );
    }

    /// An edge that returned 6 of its first 21 loops, the latest of them last, whose traffic stopped coming back,
    /// and then `lost` loops lost in a row. Its smoothed rate is 6.5 / 22, so 1 - rate ≈ 0.705: 0.705^8 ≈ 0.061 is
    /// still above 0.05 and 0.705^9 ≈ 0.043 is below it. Returns the edge and the instant to read it at.
    fn lossy_edge_after_lost_run(lost: usize) -> (TransportIntermediates, std::time::Instant) {
        let t0 = std::time::Instant::now();
        let mut intermediates = TransportIntermediates::default();
        intermediates.record_surb_round_trips_at(10, 10, t0);
        for i in 0..20 {
            if i % 4 == 0 {
                intermediates.record(Ok(std::time::Duration::from_millis(40)));
            } else {
                intermediates.record(Err(()));
            }
        }
        intermediates.record(Ok(std::time::Duration::from_millis(40)));
        let later = t0 + std::time::Duration::from_secs(30);
        intermediates.record_surb_round_trips_at(10, 0, later);
        for _ in 0..lost {
            intermediates.record(Err(()));
        }
        assert_eq!(
            intermediates.loopback.delivers_at(later, intermediates.starvation),
            Some(true),
            "a return rate of about a fifth still reads as delivering, so only the run can end the floor"
        );
        assert!(
            intermediates.link.average_probe_rate().is_some_and(|rate| rate > 0.0),
            "the loops' rate is above the stopped traffic's zero, so the floor shows"
        );
        (intermediates, later)
    }

    /// An edge that loses most of its loops keeps the floor through a run of losses its rate explains.
    #[test]
    fn eight_lost_loops_a_lossy_edge_explains_should_keep_the_floor() {
        let (intermediates, later) = lossy_edge_after_lost_run(8);
        assert_eq!(
            intermediates.average_probe_rate_at(later),
            intermediates.link.average_probe_rate(),
            "eight lost in a row are what a quarter return rate explains: the loops still speak for the edge"
        );
    }

    /// One loop more than the edge's rate explains ends the floor, while the window still reads as delivering.
    #[test]
    fn a_ninth_lost_loop_a_lossy_edge_cannot_explain_should_end_the_floor() {
        let (intermediates, later) = lossy_edge_after_lost_run(9);
        assert_eq!(
            intermediates.average_probe_rate_at(later),
            Some(0.0),
            "nine lost in a row are not: traffic that stopped decides"
        );
    }

    #[test]
    fn starvation_expiry_should_not_extend_on_unrelated_updates() {
        let epoch = Instant::now();
        let mut intermediates = TransportIntermediates {
            loopback: LoopbackWindow::new(epoch),
            ..TransportIntermediates::default()
        };
        intermediates.loopback.record_at(false, epoch);

        let expiry_at = |now| intermediates.starved_spans_at(now).span(0).map(|(_, until)| until);
        let initial_expiry = expiry_at(epoch).expect("failed loopback starves the relay");
        let later_expiry = expiry_at(epoch + Duration::from_secs(45)).expect("still inside the 60s loopback window");

        assert_eq!(
            initial_expiry, later_expiry,
            "re-evaluating starvation later must keep the bucket expiry instead of extending another full window"
        );
        assert_eq!(
            expiry_at(epoch + LOOPBACK_WINDOW),
            None,
            "starvation must lapse once the failing bucket ages out"
        );
    }

    #[test]
    fn boiling_frog_gradual_surb_degradation_must_not_self_normalize() {
        let epoch = Instant::now();
        let mut m = TransportIntermediates {
            surb: WindowedRatio::new(Duration::from_millis(20), epoch),
            surb_epoch: epoch,
            loopback: LoopbackWindow::new(epoch),
            ..TransportIntermediates::default()
        };
        let slice = Duration::from_millis(20);
        let mut now = epoch;

        // Start healthy (100/100), then ramp down to 1/100 and stay at 1/100 across 4 full windows.
        for _ in 0..6 {
            m.record_surb_round_trips_at(100, 100, now);
            now += slice;
        }
        for step in [50, 20, 10, 5, 2, 1] {
            for _ in 0..4 {
                m.record_surb_round_trips_at(100, step, now);
                now += slice;
            }
        }
        for _ in 0..48 {
            m.record_surb_round_trips_at(100, 1, now);
            now += slice;
        }

        let rate = m.surb_delivery_rate_at(now - slice).expect("SURB evidence is present");
        assert!(
            rate <= 0.15,
            "a relay that slowly degrades to 1% delivery must stay heavily penalized, got {rate}"
        );
        assert!(!m.has_healthy_surb_evidence_at(now - slice));
        assert!(m.has_surb_anomaly_at(now - slice));
    }
}

#[cfg(test)]
mod starvation_params_tests {
    use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};

    use super::*;

    /// An edge that saw `returned` loops come back and `lost` time out.
    fn edge_with(params: StarvationParams, returned: u32, lost: u32) -> Observations {
        let mut observations = Observations::with_loopback_params(params, LOOPBACK_WINDOW);
        for _ in 0..returned {
            observations.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(40))));
        }
        for _ in 0..lost {
            observations.record(EdgeWeightType::Intermediate(Err(())));
        }
        observations
    }

    fn params(min_loopbacks_for_rate: u32, min_return_rate: f64) -> StarvationParams {
        StarvationParams {
            min_loopbacks_for_rate,
            min_return_rate,
        }
    }

    #[test]
    fn the_defaults_should_be_three_loops_and_a_tenth() {
        let defaults = StarvationParams::default();
        assert_eq!(defaults.min_loopbacks_for_rate, 3);
        assert_eq!(defaults.min_return_rate, 0.1);
        assert!(defaults.validate().is_ok());
    }

    #[test]
    fn the_minimum_loop_count_should_come_from_the_params() {
        // One loop in four returned: a quarter, under the half this relay has to return.
        let judged_from_three = edge_with(params(3, 0.5), 1, 3);
        let judged_from_ten = edge_with(params(10, 0.5), 1, 3);

        assert!(
            judged_from_three.is_starved(),
            "four loops are enough to judge by the rate when the minimum is three"
        );
        assert!(
            !judged_from_ten.is_starved(),
            "below a minimum of ten, one returned loop is all that can be asked"
        );
    }

    #[test]
    fn the_return_rate_should_come_from_the_params() {
        let loose = edge_with(params(3, 0.2), 1, 3);
        let strict = edge_with(params(3, 0.3), 1, 3);

        assert!(!loose.is_starved(), "a quarter of the loops returned clears a fifth");
        assert!(
            strict.is_starved(),
            "a quarter of the loops returned misses three tenths"
        );
    }

    #[test]
    fn a_relay_that_returned_nothing_should_be_starved_whatever_the_params() {
        for p in [params(1, 0.01), params(3, 0.1), params(50, 1.0)] {
            assert!(edge_with(p, 0, 2).is_starved(), "{p:?}");
        }
    }

    #[test]
    fn invalid_params_should_be_rejected() {
        assert!(
            params(0, 0.1).validate().is_err(),
            "no loops would judge by the rate on nothing"
        );
        assert!(
            params(3, 0.0).validate().is_err(),
            "a rate of zero never starves a relay returning the odd loop"
        );
        assert!(params(3, -0.1).validate().is_err());
        assert!(params(3, 1.5).validate().is_err());
        assert!(params(3, f64::NAN).validate().is_err());
        assert!(params(3, 1.0).validate().is_ok());
    }

    #[test]
    fn active_surb_collapse_should_stay_latched_when_full_window_reaches_zero() {
        let base = std::time::Instant::now();
        let mut inter = TransportIntermediates {
            loopback: LoopbackWindow::new(base),
            surb: WindowedRatio::new(SURB_BUCKET_WIDTH, base),
            surb_epoch: base,
            ..TransportIntermediates::default()
        };

        // Pre-collapse green loopback at t=0 (remains in 60s window through t=59).
        inter.loopback.record_at(true, base);
        inter.link.record(Ok(std::time::Duration::from_millis(20)));

        // Healthy SURB delivery through t=14.
        for sec in (0..=14).step_by(2) {
            inter.record_surb_round_trips_at(20, 20, base + std::time::Duration::from_secs(sec));
        }
        assert_eq!(inter.surb_collapse, SurbCollapseState::Clear);

        // Zero-return reports every 2s through t=40 (at t=38 all healthy slices age out and full == 0.0).
        for sec in (16..=40).step_by(2) {
            let now = base + std::time::Duration::from_secs(sec);
            inter.record_surb_round_trips_at(20, 0, now);
            if sec >= 18 {
                assert_eq!(
                    inter.surb_collapse,
                    SurbCollapseState::Unconfirmed,
                    "collapse must stay latched at t={sec}s even after full SURB ratio hits 0.0"
                );
                let rate = inter.average_probe_rate_at(now).expect("rate present");
                assert!(
                    rate < 0.25,
                    "stale t=0 loopback must not restore rate to 1.0 at t={sec}s, got {rate}"
                );
            }
        }

        // A tiny trickle (1/20) at t=42 makes `recent / full` clamp to 1.0, yet actual delivery
        // stays far below `SURB_HEALTHY_FLOOR`: must NOT clear `Unconfirmed` or restore the t=0 loop.
        let t42 = base + std::time::Duration::from_secs(42);
        inter.record_surb_round_trips_at(20, 1, t42);
        assert_eq!(
            inter.surb_collapse,
            SurbCollapseState::Unconfirmed,
            "a 1/20 trickle after full collapse must not clear Unconfirmed"
        );
        let rate_t42 = inter.average_probe_rate_at(t42).expect("rate present");
        assert!(
            rate_t42 < 0.25,
            "a 1/20 trickle must not restore stale pre-collapse loopback floor, got {rate_t42}"
        );
    }

    #[test]
    fn first_isolated_latency_measurement_should_discard_prior_jointly_inferred_samples() {
        let mut obs = Observations::default();
        obs.record_joint_intermediate_latency(std::time::Duration::from_millis(100));
        assert_eq!(
            obs.intermediate_qos().and_then(|q| q.average_latency()),
            Some(std::time::Duration::from_millis(100))
        );
        assert!(obs.intermediate_qos().is_some_and(|q| q.is_latency_jointly_inferred()));

        // First isolated measurement (150ms) must replace the 100ms joint guess rather than keeping
        // 100ms pinned as the sliding minimum.
        obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(150))));
        assert_eq!(
            obs.intermediate_qos().and_then(|q| q.average_latency()),
            Some(std::time::Duration::from_millis(150))
        );
        assert!(!obs.intermediate_qos().is_some_and(|q| q.is_latency_jointly_inferred()));
    }

    #[test]
    fn starvation_expiry_should_clear_when_older_failures_roll_out_not_on_newest_return() {
        let base = std::time::Instant::now();
        let mut obs = Observations::with_loopback_params(StarvationParams::default(), LOOPBACK_WINDOW);
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(20))));
        let inter = obs.intermediate_mut();
        inter.loopback = LoopbackWindow::new(base);

        // 10 failures in slot 0 (t=0), then 1 return in slot 11 (t=55).
        // Combined rate at t=55 is 1/11 < 0.1 -> starved.
        for _ in 0..10 {
            inter.loopback.record_at(false, base);
        }
        let t55 = base + std::time::Duration::from_secs(55);
        inter.loopback.record_at(true, t55);
        assert!(inter.relay_starved_at(t55));

        let expiry = inter.starved_spans_at(t55).span(0).expect("starved at t=55").1;
        let t60 = base + std::time::Duration::from_secs(60);
        assert_eq!(
            expiry, t60,
            "starvation must expire at t=60 when slot-0 failures roll out, not t=115"
        );

        // Stamp immediate stream with the computed expiry and verify score recovers at t=60.
        if let Some(imm) = obs.immediate_probe.as_mut() {
            let mut spans = StarvedSpans::default();
            spans.push(base, base, expiry);
            imm.relay_starved = spans;
        }
        assert_eq!(obs.score_at(t55), Some(0.0));
        let score_t60 = obs.score_at(t60).expect("healthy score after failures expire");
        assert!(
            score_t60 > 0.5,
            "immediate link score must not be held at 0.0 past t=60, got {score_t60}"
        );
    }

    /// An intermediate stream whose loopback and SURB windows are counted from `base`.
    fn aligned_at(base: std::time::Instant) -> TransportIntermediates {
        TransportIntermediates {
            loopback: LoopbackWindow::new(base),
            surb: WindowedRatio::new(SURB_BUCKET_WIDTH, base),
            surb_epoch: base,
            ..TransportIntermediates::default()
        }
    }

    #[test]
    fn writes_that_cannot_change_the_starvation_spans_should_not_recompute_them() {
        let mut obs = Observations::default();
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(20))));
        obs.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
            1u64,
        ))));
        let marker = std::time::Instant::now();
        let mut stamped = StarvedSpans::default();
        stamped.push(marker, marker, marker + std::time::Duration::from_secs(1));
        obs.immediate_probe.as_mut().expect("immediate stream").relay_starved = stamped;

        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 10,
            num_acks: 10,
        });
        obs.record(EdgeWeightType::Balance(None));
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(30))));
        obs.record(EdgeWeightType::Connected(true));

        assert_eq!(
            obs.immediate_probe.expect("immediate stream").relay_starved,
            stamped,
            "an ACK, balance or ping write has no bearing on the spans and must not recompute them"
        );
    }

    #[test]
    fn delayed_acks_beyond_the_outstanding_sends_should_not_mask_the_next_batch() {
        let mut obs = Observations::default();
        for (num_packets, num_acks) in [(100, 0), (0, 50), (0, 50), (10, 0)] {
            obs.record(EdgeWeightType::ImmediateProtocolConformance { num_packets, num_acks });
        }
        let rate = obs
            .immediate_qos()
            .and_then(|imm| imm.ack_rate())
            .expect("enough volume for a rate");
        assert!(rate < 0.95, "the unacknowledged batch must lower the rate, got {rate}");
    }

    #[test]
    fn acks_reported_in_a_later_flush_than_their_packets_should_be_credited() {
        let ack_rate = |obs: &Observations| obs.immediate_qos().and_then(|i| i.ack_rate());
        let mut obs = Observations::default();

        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 10,
            num_acks: 0,
        });
        assert_eq!(ack_rate(&obs), Some(0.0));

        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 0,
            num_acks: 10,
        });
        assert_eq!(
            ack_rate(&obs),
            Some(1.0),
            "ten ACKs for ten packets must count although they arrived in another flush"
        );

        let before = obs;
        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 0,
            num_acks: 0,
        });
        assert_eq!(ack_rate(&obs), ack_rate(&before), "an empty report is no evidence");
    }

    #[test]
    fn acks_reported_before_their_packets_should_be_credited() {
        let mut obs = Observations::default();
        for (num_packets, num_acks) in [(0, 10), (10, 0)] {
            obs.record(EdgeWeightType::ImmediateProtocolConformance { num_packets, num_acks });
        }
        assert_eq!(
            obs.immediate_qos().and_then(|i| i.ack_rate()),
            Some(1.0),
            "ten ACKs that arrived first must cover the ten packets that follow"
        );
    }

    #[test]
    fn late_acks_for_recent_packets_should_not_be_discounted_by_older_history() {
        let mut obs = Observations::default();
        for (num_packets, num_acks) in [(1000, 1000), (10, 0), (0, 10)] {
            obs.record(EdgeWeightType::ImmediateProtocolConformance { num_packets, num_acks });
        }
        let rate = obs.immediate_qos().and_then(|i| i.ack_rate()).expect("sampled");
        assert!(
            rate > 0.99,
            "ACKs flushed apart from their packets must read as acknowledged, got {rate}"
        );
    }

    #[test]
    fn acks_exceeding_the_packets_of_their_flush_should_still_be_credited() {
        let mut obs = Observations::default();
        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 10,
            num_acks: 0,
        });
        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 2,
            num_acks: 10,
        });
        let rate = obs.immediate_qos().and_then(|i| i.ack_rate()).expect("sampled");
        assert!(rate > 0.5, "the late ACKs must lift the rate, got {rate}");
    }

    #[test]
    fn late_acks_should_be_weighted_like_the_history_cap_weighted_their_packets() {
        let ack_rate = |obs: &Observations| obs.immediate_qos().and_then(|i| i.ack_rate());
        let mut obs = Observations::default();

        // A thousand packets, none acknowledged yet.
        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 1000,
            num_acks: 0,
        });
        // A quiet flush caps that history to a few packets' worth.
        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 1,
            num_acks: 0,
        });
        // Fifty of the thousand come back later, in a flush of their own.
        obs.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 0,
            num_acks: 50,
        });

        let rate = ack_rate(&obs).expect("sampled");
        assert!(
            rate < 0.2,
            "fifty ACKs for a thousand packets must not read as full acknowledgment, got {rate}"
        );
    }

    #[test]
    fn a_relay_should_read_starved_again_when_its_last_return_ages_out_without_a_write() {
        let base = std::time::Instant::now();
        let at = |secs| base + std::time::Duration::from_secs(secs);
        let mut obs = Observations::with_loopback_params(StarvationParams::default(), LOOPBACK_WINDOW);
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(20))));
        let inter = obs.intermediate_mut();
        inter.loopback = LoopbackWindow::new(base);
        // Ten failures, one return, then one more failure: starved on rate at t=30; once the ten
        // failures roll out the lone return is a positive witness; once it rolls out, only a failure is left.
        for _ in 0..10 {
            inter.loopback.record_at(false, at(0));
        }
        inter.loopback.record_at(true, at(10));
        inter.loopback.record_at(false, at(30));
        obs.restamp_starved_at(at(30));

        let imm = obs.immediate_qos().expect("immediate stream");
        assert!(imm.relay_starved_at(at(30)), "starved on the return rate");
        assert!(
            !imm.relay_starved_at(at(60)),
            "the failures rolled out, the return remains"
        );
        assert!(
            imm.relay_starved_at(at(70)),
            "the return rolled out and only a failure is left: starved again, with no write in between"
        );
        assert_eq!(imm.score_at(at(70)), Some(0.0));
        assert!(!imm.relay_starved_at(at(90)), "the last failure rolled out");
    }

    #[test]
    fn an_expired_surb_collapse_should_not_be_revived_by_a_zero_report_after_an_idle_period() {
        let base = std::time::Instant::now();
        let mut inter = aligned_at(base);
        for sec in (0..=14).step_by(2) {
            inter.record_surb_round_trips_at(20, 20, base + std::time::Duration::from_secs(sec));
        }
        for sec in [16, 18] {
            inter.record_surb_round_trips_at(20, 0, base + std::time::Duration::from_secs(sec));
        }
        assert_eq!(inter.surb_collapse, SurbCollapseState::Unconfirmed);

        // Idle until all of it aged out, then a first report that returned nothing.
        let t60 = base + std::time::Duration::from_secs(60);
        assert_eq!(inter.surb_delivery_rate_at(t60), None);
        inter.record_surb_round_trips_at(20, 0, t60);
        assert_eq!(
            inter.surb_collapse,
            SurbCollapseState::Clear,
            "a collapse whose evidence expired is not an episode this report continues"
        );
    }

    fn collapsed_at_t18(base: std::time::Instant) -> TransportIntermediates {
        let mut inter = aligned_at(base);
        for sec in (0..=14).step_by(2) {
            inter.record_surb_round_trips_at(20, 20, base + std::time::Duration::from_secs(sec));
        }
        for sec in [16, 18] {
            inter.record_surb_round_trips_at(20, 0, base + std::time::Duration::from_secs(sec));
        }
        assert_eq!(inter.surb_collapse, SurbCollapseState::Unconfirmed);
        inter
    }

    #[test]
    fn an_unconfirmed_collapse_should_keep_discounting_delivery_while_no_new_report_arrives() {
        let base = std::time::Instant::now();
        let inter = collapsed_at_t18(base);

        let t22 = base + std::time::Duration::from_secs(22);
        assert_eq!(inter.surb_trend_at(t22), None, "the recent slices are empty by now");
        let rate = inter
            .surb_delivery_rate_at(t22)
            .expect("full-window evidence is still live");
        assert!(
            rate < SURB_HEALTHY_FLOOR,
            "silence must not lift the pre-collapse history back to full score, got {rate}"
        );
        assert!(!inter.has_healthy_surb_evidence_at(t22));
    }

    #[test]
    fn an_empty_surb_report_should_not_clear_an_unconfirmed_collapse() {
        let base = std::time::Instant::now();
        let mut inter = collapsed_at_t18(base);

        inter.record_surb_round_trips_at(0, 0, base + std::time::Duration::from_secs(22));
        assert_eq!(
            inter.surb_collapse,
            SurbCollapseState::Unconfirmed,
            "a report that carries no round trips is no evidence of recovery"
        );
    }

    /// Writes the idle-then-flood prelude shared by the two tests below, with the intermediate
    /// stream's SURB and loopback epochs force-aligned to `base` (the same workaround
    /// `the_recovery_gap_between_three_starved_spans_should_expose_the_immediate_latency` uses for
    /// its own `loopback` field below) so bucket boundaries land on the exact seconds the
    /// assertions read, rather than drifting by whatever real time elapsed between `base` and the
    /// stream's lazy creation.
    ///
    /// Idle baseline long enough to fill the window with healthy history and raise the peak to
    /// ~1.0; then a flood lasting exactly `SURB_RECENT_SLICES` buckets of zero delivery against a
    /// large backlog (`expected` far above the idle rate, `observed = 0`) -- long enough on its own
    /// to empty the recent-slice window and latch `surb_collapse` into `Unconfirmed`
    /// (`SURB_TREND_FLOOR`, `mod.rs` around `record_surb_round_trips_at`). No further writes happen
    /// after the flood's own tail tick, matching the real test's SURB-producing session having been
    /// evicted.
    fn issue_173_idle_then_flood(base: std::time::Instant) -> (Observations, u64, u64) {
        let at = |secs: u64| base + std::time::Duration::from_secs(secs);
        let now_unix = |secs: u64| std::time::Duration::from_secs(secs);

        let mut obs = Observations::default();
        obs.record(EdgeWeightType::Connected(true));
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(20))));
        let inter = obs.intermediate_mut();
        inter.surb = WindowedRatio::new(SURB_BUCKET_WIDTH, base);
        inter.surb_epoch = base;
        inter.loopback = LoopbackWindow::new(base);

        let idle_secs = surb_window().as_secs();
        for sec in 0..idle_secs {
            obs.record_surb_at(2, 2, now_unix(sec), at(sec));
        }
        let flood_secs = (SURB_BUCKET_WIDTH * SURB_RECENT_SLICES as u32).as_secs();
        let flood_end = idle_secs + flood_secs;
        for sec in idle_secs..flood_end {
            obs.record_surb_at(450, 0, now_unix(sec), at(sec));
        }
        (obs, idle_secs, flood_end)
    }

    /// hopr-impls#173 (`probe_delay_should_be_measured_when_egress_is_saturated`): a node's own
    /// egress saturation can collapse a healthy relay's SURB delivery to zero for long enough to
    /// latch `surb_collapse` into `Unconfirmed`. With no loopback returning afterward -- the
    /// SURB-producing session is gone, matching the real test's "session closed ...
    /// reason=Eviction" -- `surb_delivery_rate_at`'s `None if Unconfirmed => 0.0` arm pins the rate
    /// at exactly zero for as long as *any* evidence (the pre-flood healthy history included)
    /// remains inside the SURB window. Nothing is outweighing anything: recovery only happens once
    /// every bucket, good and bad alike, has aged out of the window and `surb.value()` itself
    /// returns `None` -- read as never-measured rather than recovered-healthy. Pins both that the
    /// edge does NOT recover early and that the recovery instant tracks the window's own length
    /// (found by scanning, not hand-derived bucket arithmetic), so a future change to the window's
    /// shape can't silently move this without the test noticing.
    #[test]
    fn surb_only_recovery_without_any_loopback_waits_for_all_surb_evidence_to_age_out() {
        let base = std::time::Instant::now();
        let at = |secs: u64| base + std::time::Duration::from_secs(secs);
        let (obs, _idle_secs, flood_end) = issue_173_idle_then_flood(base);
        let window_secs = surb_window().as_secs();
        let bucket_secs = SURB_BUCKET_WIDTH.as_secs();

        let shortly_after = at(flood_end + 5);
        assert_eq!(
            obs.immediate_qos().and_then(|q| q.average_latency_at(shortly_after)),
            None,
            "5s after the flood ends -- the real test's own read point -- the ping's latency is still withheld, with \
             zero loopback activity anywhere in this scenario"
        );

        // Scan forward in bucket-width steps to find the exact instant recovery happens, rather
        // than hand-deriving the bucket arithmetic (which buckets the flood overwrote, how much of
        // the idle history was still live) and risking an off-by-one against the real ring.
        let recovers_at = (0..)
            .map(|steps| flood_end + steps * bucket_secs)
            .find(|&secs| {
                obs.immediate_qos()
                    .and_then(|q| q.average_latency_at(at(secs)))
                    .is_some()
            })
            .expect("recovers eventually");
        assert!(
            recovers_at >= flood_end + window_secs - 2 * bucket_secs,
            "recovery must not happen meaningfully before the window has had a chance to turn over; it did at +{}s",
            recovers_at - flood_end
        );

        let after_the_full_window = at(flood_end + window_secs + bucket_secs);
        assert!(
            obs.immediate_qos()
                .and_then(|q| q.average_latency_at(after_the_full_window))
                .is_some(),
            "once every bucket has aged out of the window, the edge reads as never-measured again and recovers on its \
             own -- no loopback is actually required, only time"
        );
    }

    /// hopr-impls#173: same prelude as the previous test, but with one loopback credited right
    /// after the flood. `credit_loopback_at` flips `surb_collapse` from `Unconfirmed` to
    /// `ConfirmedByLoopback` (mod.rs:1069-1071), which lifts the `None if Unconfirmed => 0.0` latch
    /// the previous test is pinned on -- the bookkeeping on `surb_collapse` *is* the recovery
    /// mechanism here, not a shortcut around it. This is the fast recovery path CT's Tier-1 urgent
    /// reprobing is meant to exercise; the previous test is what happens when no loop route is
    /// available to use it.
    #[test]
    fn one_loopback_return_recovers_immediately_via_the_surb_collapse_state_flip() {
        let base = std::time::Instant::now();
        let at = |secs: u64| base + std::time::Duration::from_secs(secs);
        let now_unix = |secs: u64| std::time::Duration::from_secs(secs);
        let (mut obs, idle_secs, flood_end) = issue_173_idle_then_flood(base);

        let pre_flood_score = obs.score_at(at(idle_secs - 1));

        let credit_at = flood_end + 1;
        obs.credit_loopback_at(now_unix(credit_at), at(credit_at));

        let shortly_after = at(credit_at + 2);
        assert_eq!(
            obs.immediate_qos().and_then(|q| q.average_latency_at(shortly_after)),
            Some(std::time::Duration::from_millis(20)),
            "a loopback returning right after the collapse recovers the ping's latency immediately, bypassing the \
             zero-delivery SURB read entirely"
        );
        assert_eq!(
            obs.score_at(shortly_after),
            pre_flood_score,
            "the edge score recovers to exactly its pre-flood level too"
        );
    }

    #[test]
    fn the_recovery_gap_between_three_starved_spans_should_expose_the_immediate_latency() {
        let base = std::time::Instant::now();
        let at = |secs| base + std::time::Duration::from_secs(secs);
        let mut obs = Observations::with_loopback_params(StarvationParams::default(), LOOPBACK_WINDOW);
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(20))));
        let inter = obs.intermediate_mut();
        inter.loopback = LoopbackWindow::new(base);
        // One return, ten failures, one return, ten failures, one return and two failures, one bucket each.
        for (slot, returned, count) in [
            (0, true, 1),
            (1, false, 10),
            (2, true, 1),
            (3, false, 10),
            (4, true, 1),
            (5, false, 2),
        ] {
            for _ in 0..count {
                inter.loopback.record_at(returned, at(slot * 5));
            }
        }
        assert!(!inter.relay_starved_at(at(25)), "3 of 25 loops returned");
        // Starved over [60,65), [70,75) and [80,85); healthy between them.
        for (secs, starved) in [
            (62, true),
            (67, false),
            (72, true),
            (77, false),
            (82, true),
            (87, false),
        ] {
            assert_eq!(inter.relay_starved_at(at(secs)), starved, "live verdict at t={secs}");
        }

        obs.restamp_starved_at(at(25));
        let imm = obs.immediate_probe.expect("immediate stream");
        for (secs, starved) in [
            (62, true),
            (67, false),
            (72, true),
            (77, false),
            (82, true),
            (87, false),
        ] {
            assert_eq!(
                imm.relay_starved_at(at(secs)),
                starved,
                "the cached verdict must follow the live one at t={secs}"
            );
        }
        assert!(
            obs.score_at(at(77)).is_some_and(|score| score > 0.5),
            "the 20 ms ping must score during the recovery gap"
        );
    }

    #[test]
    fn starvation_deadline_should_follow_the_surb_window_not_unrelated_updates() {
        let base = std::time::Instant::now();
        let mut inter = aligned_at(base);
        inter.record_surb_round_trips_at(10, 0, base);

        let t24 = base + std::time::Duration::from_secs(24);
        let expiry_at = |now| inter.starved_spans_at(now).span(0).map(|(_, until)| until);
        assert_eq!(expiry_at(base), Some(t24));
        assert_eq!(
            expiry_at(base + std::time::Duration::from_secs(20)),
            Some(t24),
            "re-reading later must not push the deadline past the SURB evidence"
        );
        assert!(!inter.relay_starved_at(t24));
    }

    #[test]
    fn starvation_deadline_should_wait_for_the_surb_evidence_when_the_loop_ages_out_first() {
        let base = std::time::Instant::now();
        let mut inter = aligned_at(base);
        inter.loopback.record_at(false, base);
        let t54 = base + std::time::Duration::from_secs(54);
        inter.record_surb_round_trips_at(10, 0, t54);
        assert!(inter.relay_starved_at(t54));

        let expiry = inter.starved_spans_at(t54).span(0).expect("starved").1;
        assert!(
            inter.relay_starved_at(base + std::time::Duration::from_secs(65)),
            "the failed SURBs still starve the edge after the loop aged out"
        );
        assert_eq!(expiry, base + std::time::Duration::from_secs(78));
        assert!(!inter.relay_starved_at(expiry));
    }

    #[test]
    fn unconfirmed_anomaly_should_expire_with_its_surb_evidence() {
        let base = std::time::Instant::now();
        let mut inter = aligned_at(base);
        for sec in (0..=14).step_by(2) {
            inter.record_surb_round_trips_at(20, 20, base + std::time::Duration::from_secs(sec));
        }
        for sec in [16, 18] {
            inter.record_surb_round_trips_at(20, 0, base + std::time::Duration::from_secs(sec));
        }
        assert_eq!(inter.surb_collapse, SurbCollapseState::Unconfirmed);
        assert!(inter.has_surb_anomaly_at(base + std::time::Duration::from_secs(18)));

        let t60 = base + std::time::Duration::from_secs(60);
        assert_eq!(inter.surb_delivery_rate_at(t60), None);
        assert!(
            !inter.has_surb_anomaly_at(t60),
            "without live SURB evidence the latched collapse must not drive probe priority"
        );
    }
}

#[cfg(all(test, feature = "serde", feature = "petgraph"))]
mod archive_extras_tests {
    use super::*;
    use crate::archive::ArchiveExtras;

    #[test]
    fn archive_extras_should_be_empty_when_nothing_was_observed() {
        let extras = Observations::default().archive_extras();

        assert_eq!(extras, ArchiveExtras::default());
        assert_eq!(
            extras.is_starved, None,
            "no intermediate stream is not a verdict of any kind"
        );
    }

    #[test]
    fn archive_extras_should_report_the_stream_getters_when_both_streams_exist() {
        let mut obs = Observations::default();
        obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(10))));
        obs.record(EdgeWeightType::Immediate(Err(())));
        obs.record(EdgeWeightType::Connected(true));
        obs.record(EdgeWeightType::Connected(false));
        obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(20))));
        obs.record(EdgeWeightType::Intermediate(Err(())));
        obs.record(EdgeWeightType::Intermediate(Err(())));
        obs.record(EdgeWeightType::SurbRoundTrips {
            expected: 4,
            observed: 3,
        });

        let extras = obs.archive_extras();

        let immediate = obs.immediate_qos().expect("an immediate stream was recorded");
        let intermediate = obs.intermediate_qos().expect("an intermediate stream was recorded");
        assert_eq!(extras.immediate_probe_samples, Some(2));
        assert_eq!(extras.immediate_probe_samples, Some(immediate.probe_samples()));
        assert_eq!(extras.intermediate_probe_samples, Some(3));
        assert_eq!(extras.disconnects, Some(immediate.disconnects()));
        assert!(extras.disconnects.is_some_and(|count| count >= 1));
        assert_eq!(extras.loopback_rate, intermediate.loopback_rate());
        assert_eq!(extras.traffic_rate, intermediate.traffic_rate());
        assert_eq!(extras.surb_delivery_rate, intermediate.surb_delivery_rate());
        assert_eq!(extras.surb_trend, intermediate.surb_trend());
        assert_eq!(extras.is_starved, Some(obs.is_starved()));
    }

    #[test]
    fn archive_extras_should_report_the_loopback_and_traffic_rates_when_they_were_recorded() {
        let mut obs = Observations::default();
        for _ in 0..40 {
            obs.credit_loopback();
        }
        obs.record(EdgeWeightType::SurbRoundTrips {
            expected: 8,
            observed: 8,
        });

        let extras = obs.archive_extras();

        let intermediate = obs
            .intermediate_qos()
            .expect("loopbacks create the intermediate stream");
        assert!(
            extras.loopback_rate.is_some(),
            "forty returned loopbacks must give a loopback rate"
        );
        assert_eq!(extras.loopback_rate, intermediate.loopback_rate());
        assert_eq!(extras.traffic_rate, intermediate.traffic_rate());
        assert_eq!(extras.is_starved, Some(false));
    }

    #[test]
    fn archive_extras_should_leave_the_intermediate_fields_empty_when_only_the_immediate_stream_exists() {
        let mut obs = Observations::default();
        obs.record(EdgeWeightType::Connected(true));

        let extras = obs.archive_extras();

        assert_eq!(extras.immediate_probe_samples, Some(0));
        assert_eq!(extras.intermediate_probe_samples, None);
        assert_eq!(extras.surb_delivery_rate, None);
        assert_eq!(extras.loopback_rate, None);
    }
}
