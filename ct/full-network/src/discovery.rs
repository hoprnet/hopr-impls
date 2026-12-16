use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use futures::{
    StreamExt,
    future::Either,
    stream::{BoxStream, PollNext},
};
use hopr_api::{
    ct::{CoverTrafficGeneration, ProbeRouting, ProbingTrafficGeneration},
    graph::{
        NetworkGraphTraverse, NetworkGraphView,
        function::EdgeValueFn,
        traits::{
            EdgeImmediateProtocolObservable, EdgeLinkObservable, EdgeNetworkObservableRead, EdgeObservableRead, ValueFn,
        },
    },
    types::{
        crypto::types::OffchainPublicKey,
        crypto_random::{Randomizable, random_float, random_integer},
        internal::{
            NodeId,
            protocol::HoprPseudonym,
            routing::{DestinationRouting, PathId, RoutingOptions},
        },
    },
};
use hopr_network_graph::{FocusRelevance, FocusedLoopback, MAX_LOOPBACK_HOPS, MIN_LOOPBACK_HOPS, Observations};
use hopr_utils::statistics::WeightedCollection;
use tokio::sync::{Notify, watch};

use crate::{
    EgressConfig,
    control::{ControlState, CoverageCounters, EgressControl, PathWeights},
};

pub struct FullNetworkDiscovery<U> {
    me: OffchainPublicKey,
    cfg: EgressConfig,
    graph: U,
    control: EgressControl,
}

impl<U> FullNetworkDiscovery<U> {
    pub fn new(me: OffchainPublicKey, cfg: EgressConfig, graph: U) -> Self {
        Self {
            me,
            cfg,
            graph,
            control: EgressControl::default(),
        }
    }

    /// Returns a handle that steers the streams built from this prober, including ones already built.
    ///
    /// Defaults: full-pace probing, no focus, cover traffic off.
    pub fn control(&self) -> EgressControl {
        self.control.clone()
    }
}

/// Ticks every `period(state)`, and never while it is `None`.
///
/// Cover traffic only, so it is built only with the `noise` feature. A change of the period restarts the wait, so a new
/// period takes effect at once, including waking a stream that was paused. Changes that leave the period alone do not
/// disturb the running wait.
#[cfg(feature = "noise")]
fn paced_ticks(
    rx: watch::Receiver<ControlState>,
    period: impl Fn(&ControlState) -> Option<std::time::Duration> + Copy + Send + 'static,
) -> impl futures::Stream<Item = ()> {
    futures::stream::unfold(rx, move |mut rx| async move {
        loop {
            let current = period(&rx.borrow_and_update());

            let Some(wait) = current else {
                period_changed(&mut rx, period, current).await;
                continue;
            };

            let elapsed = {
                let sleep = std::pin::pin!(futures_time::task::sleep(wait.into()));
                let changed = std::pin::pin!(period_changed(&mut rx, period, current));
                matches!(futures::future::select(sleep, changed).await, Either::Left(_))
            };

            if elapsed {
                return Some(((), rx));
            }
        }
    })
}

/// Resolves once `period` differs from `current`. Pends forever once the control handle is gone.
#[cfg(feature = "noise")]
async fn period_changed(
    rx: &mut watch::Receiver<ControlState>,
    period: impl Fn(&ControlState) -> Option<std::time::Duration>,
    current: Option<std::time::Duration>,
) {
    loop {
        if rx.changed().await.is_err() {
            return futures::future::pending().await;
        }
        if period(&rx.borrow_and_update()) != current {
            return;
        }
    }
}

/// Strip leading and/or trailing `me` markers from a loopback path.
///
/// `simple_loopback_to_self` returns `[intermediates..., me]` — the leading source
/// is already excluded by the graph crate. This helper also strips a leading `me`
/// defensively in case the graph-crate contract changes, so the result is always
/// a plain intermediate list suitable for `IntermediatePath`.
fn strip_loopback_endpoints(mut path: Vec<OffchainPublicKey>, me: &OffchainPublicKey) -> Vec<OffchainPublicKey> {
    if path.last() == Some(me) {
        path.pop();
    }
    if path.first() == Some(me) {
        path.remove(0);
    }
    path
}

/// Build a `DestinationRouting::Forward` with a random pseudonym and an explicit intermediate path.
fn loopback_routing(me: NodeId, path: Vec<OffchainPublicKey>) -> Option<DestinationRouting> {
    let path: Vec<NodeId> = path.into_iter().map(NodeId::from).collect();
    hopr_api::network::BoundedVec::try_from(path)
        .ok()
        .map(|path| DestinationRouting::Forward {
            destination: Box::new(me),
            pseudonym: Some(HoprPseudonym::random()),
            forward_options: RoutingOptions::IntermediatePath(path),
            return_options: None,
        })
}

/// Build a zero-hop probe of a direct neighbor.
fn neighbor_routing(peer: OffchainPublicKey) -> ProbeRouting {
    let zero_hop = RoutingOptions::Hops(0.try_into().expect("0 is a valid u8"));
    ProbeRouting::Neighbor(DestinationRouting::Forward {
        destination: Box::new(peer.into()),
        pseudonym: Some(HoprPseudonym::random()),
        forward_options: zero_hop.clone(),
        return_options: Some(zero_hop),
    })
}

/// Every directed edge of the loop `me → path → me`, the closing edge included.
fn loopback_edge_pairs(
    me: OffchainPublicKey,
    path: &[OffchainPublicKey],
) -> impl Iterator<Item = (OffchainPublicKey, OffchainPublicKey)> {
    let mut nodes = Vec::with_capacity(path.len() + 2);
    nodes.push(me);
    nodes.extend_from_slice(path);
    nodes.push(me);
    // The loop always holds at least `me → x → me`, so there is always one pair to walk.
    let pairs: Vec<_> = nodes.windows(2).map(|edge| (edge[0], edge[1])).collect();

    pairs.into_iter()
}

/// Hop counts cycled through by loopback probing, in **intermediate relay hops** — not edges.
///
/// A loopback of `h` hops traverses `h + 1` edges. Every entry must lie within
/// `MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS`; outside it, candidates are built and then silently
/// discarded when the routing options are constructed.
const LOOPBACK_HOP_COUNTS: [usize; 2] = [MIN_LOOPBACK_HOPS, MAX_LOOPBACK_HOPS];

/// Candidates one hop count enumeration returns, in no particular order.
const LOOPBACK_SAMPLE: usize = 100;

/// Stream that cycles through 2- and 3-hop loopback paths with weighted shuffle.
///
/// Cover traffic only: it ticks on the configured interval and yields every hop count's candidates
/// once per tick. Probing is pull driven and does not use it.
#[cfg(feature = "noise")]
fn loopback_path_stream(
    ticks: impl futures::Stream<Item = ()>,
    candidates: impl Fn(usize) -> Vec<((Vec<OffchainPublicKey>, PathId), f64)>,
) -> impl futures::Stream<Item = (Vec<OffchainPublicKey>, PathId)> {
    ticks
        .flat_map(|_| futures::stream::iter(LOOPBACK_HOP_COUNTS))
        .filter_map(move |hops| futures::future::ready(std::num::NonZeroUsize::new(hops)))
        .flat_map(move |hops| {
            let weighted = candidates(hops.get());

            tracing::debug!(hops = hops.get(), count = weighted.len(), "loopback path candidates");

            let wc = WeightedCollection::new(weighted);
            futures::stream::iter(wc.into_shuffled())
        })
}

/// The unfocused loopback sample, every path at the same weight.
#[cfg(feature = "noise")]
fn default_candidates<U>(graph: &U, hops: usize, base: f64) -> Vec<((Vec<OffchainPublicKey>, PathId), f64)>
where
    U: NetworkGraphTraverse<NodeId = OffchainPublicKey>,
{
    graph
        .simple_loopback_to_self(hops, Some(LOOPBACK_SAMPLE))
        .into_iter()
        .map(|path| (path, base))
        .collect()
}

impl<U> CoverTrafficGeneration for FullNetworkDiscovery<U>
where
    U: NetworkGraphTraverse<NodeId = OffchainPublicKey> + Clone + Send + Sync + 'static,
{
    fn build(&self) -> BoxStream<'static, DestinationRouting> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "noise")] {
                let me = self.me;
                let me_node: NodeId = me.into();
                let interval = self.cfg.interval;
                let graph = self.graph.clone();

                // Cover traffic follows the noise switch only.
                let ticks = paced_ticks(self.control.subscribe(), move |s| s.noise.then_some(interval));
                let candidates = move |hops| default_candidates(&graph, hops, 1.0);

                loopback_path_stream(ticks, candidates)
                    .filter_map(move |(path, _)| {
                        let intermediates = strip_loopback_endpoints(path, &me);
                        futures::future::ready(loopback_routing(me_node, intermediates))
                    })
                    .boxed()
            } else {
                Box::pin(futures::stream::empty())
            }
        }
    }
}

/// A loopback route, and the weight the path owner gives it.
///
/// The route is the interface's own [`ProbeRouting`], built as soon as the path is weighed, so the
/// pass holds exactly the objects the stream hands out. The weight rides alongside because
/// [`ProbeRouting`] carries no valuation and the pass is ordered by it.
type WeightedRoute = (ProbeRouting, f64);

/// What was last seen of a neighbor, and how many outcomes it has recorded since its last
/// disconnect.
///
/// Outcomes, not offers: a probe the consumer dropped, or one that never came back, says nothing
/// about the link, and counting it would retire a peer nobody has measured. The graph's counter is
/// a lifetime total that never resets, so the count here is kept as the difference since the last
/// disconnect.
#[derive(Debug, Clone, Copy, Default)]
struct NeighborProbeState {
    outcomes: u32,
    /// The graph's lifetime probe counter when `outcomes` was last brought up to date.
    observed: u64,
    /// The graph's disconnect count when `outcomes` was last reset to zero.
    disconnects: u64,
}

/// Per-peer state, and the order in which the peers are offered.
///
/// Peers that still need sampling are recorded as they are measured, so a count that has reached
/// [`EgressConfig::stable_samples`] is what takes a peer out of the sample, and the sample
/// deliberately does not outlive the pass through the graph that built it.
#[derive(Debug, Default)]
struct NeighborSamples {
    states: HashMap<OffchainPublicKey, NeighborProbeState>,
    /// Peers still to offer, fresh ones first and then the degraded ones, deepest deficit first.
    sample: VecDeque<OffchainPublicKey>,
    /// Measured peers, from which the random re-add draws.
    measured: Vec<OffchainPublicKey>,
    /// Peers in `sample` that are there only because their last probe is old, so the age is checked
    /// again when their turn comes.
    age_only: HashSet<OffchainPublicKey>,
}

impl NeighborSamples {
    /// Mutable access to a peer's record.
    fn entry(&mut self, peer: OffchainPublicKey) -> &mut NeighborProbeState {
        self.states.entry(peer).or_default()
    }

    /// Takes the next peer of the current sample that still needs a probe.
    fn take_next(&mut self, needs_probe: impl Fn(&OffchainPublicKey, bool) -> bool) -> Option<OffchainPublicKey> {
        while let Some(peer) = self.sample.pop_front() {
            // A peer may have been measured out, probed or disconnected since the sample was built.
            let age_only = self.age_only.remove(&peer);
            if needs_probe(&peer, age_only) {
                return Some(peer);
            }
        }
        None
    }

    /// Draws a measured peer at random, with probability `probability`.
    fn readd(&mut self, probability: f64) -> Option<OffchainPublicKey> {
        if probability <= 0.0 || self.measured.is_empty() || random_float() >= probability {
            return None;
        }

        Some(self.measured[random_integer(0, Some(self.measured.len() as u64)) as usize])
    }

    /// Replaces the sample for the next pass through the graph.
    fn install(
        &mut self,
        sample: VecDeque<OffchainPublicKey>,
        measured: Vec<OffchainPublicKey>,
        age_only: HashSet<OffchainPublicKey>,
    ) {
        self.sample = sample;
        self.measured = measured;
        self.age_only = age_only;
    }

    /// Drops state for peers that are no longer present in the graph.
    fn retain_peers(&mut self, live: &HashSet<OffchainPublicKey>) {
        self.states.retain(|peer, _| live.contains(peer));
    }
}

/// One full pass over the loopback candidates, with the cursor that carries it across pulls.
///
/// The cursor is what makes a consumer that takes fewer probes per window than there are candidates
/// continue where it stopped, instead of starting the set over each window.
#[derive(Debug, Default)]
struct LoopbackPass {
    /// The candidates in the order they will be offered, already interleaved by the exploration share.
    paths: Vec<WeightedRoute>,
    /// How much of `paths` has been offered.
    cursor: usize,
    /// Edges with fresh SURB evidence seen while `paths` was built.
    evidence: HashSet<(OffchainPublicKey, OffchainPublicKey)>,
    /// Focus `paths` was built for, so a focus change rebuilds it.
    focus: Option<HashSet<OffchainPublicKey>>,
    /// [`EgressControl::wake_probing`] generation observed when `paths` was built.
    wake_generation: u64,
    /// Every edge the routes of `paths` cross, and whether it showed a SURB anomaly when last looked at.
    /// An edge that turns anomalous is the only reason to validate the routes behind the cursor.
    edge_anomalies: HashMap<(OffchainPublicKey, OffchainPublicKey), bool>,
    /// An edge turned anomalous but no queued route was promoted for it (its loop was left out of the pass).
    /// Stays set until the pass is rebuilt, so a later wake still rebuilds even though the edge has already
    /// been seen as turned.
    unpromoted_anomaly: bool,
}

impl LoopbackPass {
    /// The next candidate, advancing the cursor.
    fn next(&mut self) -> Option<ProbeRouting> {
        let (route, _) = self.paths.get(self.cursor)?.clone();
        self.cursor += 1;
        Some(route)
    }

    /// Whether the pass must be rebuilt before the next candidate is offered.
    fn is_spent(&self, focus: Option<&HashSet<OffchainPublicKey>>, wake_generation: u64) -> bool {
        self.paths.is_empty()
            || self.cursor >= self.paths.len()
            || self.focus.as_ref() != focus
            || self.wake_generation != wake_generation
    }

    /// Whether a pass ran to its end, i.e. covered its whole candidate set.
    fn is_complete(&self) -> bool {
        !self.paths.is_empty() && self.cursor >= self.paths.len()
    }

    /// Installs a pass built for `focus` at `wake_generation`, with the cursor back at its start.
    fn install(
        &mut self,
        paths: Vec<WeightedRoute>,
        evidence: HashSet<(OffchainPublicKey, OffchainPublicKey)>,
        focus: Option<HashSet<OffchainPublicKey>>,
        wake_generation: u64,
    ) {
        self.paths = paths;
        self.cursor = 0;
        self.evidence = evidence;
        self.focus = focus;
        self.wake_generation = wake_generation;
        self.unpromoted_anomaly = false;
    }
}

/// Neighbor probing on its own: which direct peer needs a ping next.
///
/// Knows nothing about loopbacks, and shares no state with them. It owns its sample count, because
/// the graph's `samples` counter is a lifetime total that never resets.
struct NeighborProber<U> {
    me: OffchainPublicKey,
    cfg: EgressConfig,
    graph: U,
    samples: NeighborSamples,
}

impl<U> NeighborProber<U>
where
    U: NetworkGraphView<NodeId = OffchainPublicKey, Observed = Observations> + Send + Sync + 'static,
{
    /// The next peer to ping, `None` when every known peer is measured and the re-add did not fire.
    ///
    /// Re-examines the graph at most once per call, so a graph with nothing left to probe cannot
    /// make the search spin.
    async fn next(&mut self) -> Option<OffchainPublicKey> {
        let mut rebuilt = false;

        loop {
            // Scoped so the shared borrow of the graph ends before the rebuild below needs `&mut self`.
            let taken = {
                let (graph, me, connected_only) = (&self.graph, self.me, self.cfg.probe_connected_only);
                let (recheck_age, now_unix) = (
                    self.cfg.neighbor_recheck_age,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default(),
                );
                self.samples.take_next(|peer, age_only| {
                    neighbor_needs_probe(graph, me, connected_only, peer)
                        && (!age_only
                            || recheck_age.is_none_or(|max_age| {
                                graph
                                    .edge(&me, peer)
                                    .as_ref()
                                    .and_then(|obs| obs.immediate_qos())
                                    .map(|imm| imm.last_probe())
                                    .is_none_or(|last| last.is_zero() || now_unix.saturating_sub(last) >= max_age)
                            }))
                })
            };
            if let Some(peer) = taken {
                return Some(peer);
            }

            // The sample ran out: refresh it first, so a cached measured list cannot hide peers that
            // went stale or degraded since it was built.
            if !rebuilt {
                self.rebuild_sample().await;
                rebuilt = true;
                continue;
            }

            // Every measured peer is left alone while it stays connected. Re-add one at random, so a
            // stale assumption about a static link cannot hold forever.
            return self.samples.readd(self.cfg.readd_probability);
        }
    }

    /// Rebuilds the sample from the graph, recording what it says about connectivity.
    async fn rebuild_sample(&mut self) {
        let mut fresh = Vec::new();
        let mut degraded = Vec::new();
        let mut stale = Vec::new();
        let mut measured = Vec::new();
        let mut seen = HashSet::new();
        let mut nodes = self.graph.nodes();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();

        while let Some(peer) = nodes.next().await {
            if peer == self.me {
                continue;
            }
            seen.insert(peer);

            let obs = self.graph.edge(&self.me, &peer);
            let immediate = obs.as_ref().and_then(|obs| obs.immediate_qos());
            let connected = immediate.and_then(|imm| imm.is_connected());

            let observed = immediate.map_or(0, |imm| imm.probe_samples());
            let disconnects = immediate.map_or(0, |imm| imm.disconnects());

            let state = self.samples.entry(peer);
            // The link that was measured is gone, so the count that described it is too. A disconnect
            // and reconnect that both happened between two rebuilds leaves the state reading
            // connected, so the count of disconnects is what carries it. The graph's lifetime probe
            // counter keeps running, so it becomes the new baseline instead of zero.
            if disconnects > state.disconnects {
                (state.outcomes, state.observed, state.disconnects) = (0, observed, disconnects);
            }
            if observed > state.observed {
                state.outcomes = state
                    .outcomes
                    .saturating_add(u32::try_from(observed - state.observed).unwrap_or(u32::MAX));
                state.observed = observed;
            }
            let outcomes = state.outcomes;

            if self.cfg.probe_connected_only && connected == Some(false) {
                continue;
            }

            if outcomes < self.cfg.stable_samples {
                fresh.push(peer);
                continue;
            }

            let deficit = immediate.map_or(0.0, |imm| {
                let success = imm
                    .average_probe_rate()
                    .map_or(0.0, |rate| (self.cfg.min_success_rate - rate).max(0.0));
                let ack = imm
                    .ack_rate()
                    .map_or(0.0, |rate| (self.cfg.min_ack_rate - rate).max(0.0));
                success + ack
            });

            if deficit > 0.0 {
                degraded.push((peer, deficit));
            } else if let Some(max_age) = self.cfg.neighbor_recheck_age
                && let Some(last_probe) = immediate.map(|imm| imm.last_probe()).filter(|t| !t.is_zero())
                && now_unix.saturating_sub(last_probe) >= max_age
            {
                stale.push((peer, now_unix.saturating_sub(last_probe)));
            } else {
                measured.push(peer);
            }
        }

        self.samples.retain_peers(&seen);

        // The further below its threshold a peer sits, the more often it is reprobed, so the deepest
        // deficit leads the sample, followed by stale peers oldest-first.
        degraded.sort_by(|left, right| right.1.total_cmp(&left.1));
        stale.sort_by_key(|left| std::cmp::Reverse(left.1));

        let age_only = stale.iter().map(|(peer, _)| *peer).collect();
        let sample = uniform_shuffle(fresh)
            .into_iter()
            .chain(degraded.into_iter().map(|(peer, _)| peer))
            .chain(stale.into_iter().map(|(peer, _)| peer))
            .collect();
        self.samples.install(sample, measured, age_only);
    }
}

// Full route validations run by `LoopbackProber::carried_anomaly_is_valid` on this thread.
#[cfg(test)]
thread_local! {
    static FUNDING_VALIDATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Positive floor weight for a loop unvalued by routing (e.g. crossing a starved relay) so it
/// still receives recovery probes instead of being dropped at weight zero.
const UNVALUED_RECOVERY_WEIGHT: f64 = 0.05;

/// Bounded history of recently offered loopbacks used to rotate coverage across cycles without
/// growing DFS enumeration windows.
const RECENTLY_PROBED_CAP: usize = LOOPBACK_SAMPLE * 4;

/// Classified loopback candidate ready to be placed into its priority tier.
#[derive(Clone)]
struct LoopbackCandidate {
    route: WeightedRoute,
    path_id: PathId,
    has_anomaly: bool,
    has_unmeasured_latency: bool,
}

/// Focus and exploration buckets for a single priority tier (unmeasured or measured).
#[derive(Default)]
struct TierBuckets {
    forward: Vec<WeightedRoute>,
    returning: Vec<WeightedRoute>,
    all: Vec<WeightedRoute>,
}

impl TierBuckets {
    fn push_focused(&mut self, relevance: FocusRelevance, route: WeightedRoute) {
        match relevance {
            FocusRelevance::Forward => self.forward.push(route),
            FocusRelevance::Return => self.returning.push(route),
        }
    }

    fn into_pass(
        self,
        has_focus: bool,
        best_cap: usize,
        explore_share: f64,
        recent: &HashSet<PathId>,
    ) -> (Vec<WeightedRoute>, usize) {
        let prefer_fresh = |items: Vec<WeightedRoute>| -> Vec<WeightedRoute> {
            let (fresh, seen): (Vec<_>, Vec<_>) = items
                .into_iter()
                .partition(|(route, _)| route_path_id(route).is_none_or(|id| !recent.contains(&id)));
            if fresh.is_empty() { seen } else { fresh }
        };
        let by_weight = |mut paths: Vec<WeightedRoute>| {
            paths.sort_by(|left, right| right.1.total_cmp(&left.1));
            paths
        };

        let all = prefer_fresh(self.all);
        let ranked = if has_focus {
            let mut ranked = by_weight(prefer_fresh(self.forward));
            ranked.extend(by_weight(prefer_fresh(self.returning)));
            ranked
        } else {
            by_weight(all.clone())
        };
        let used = ranked.len().min(best_cap);
        (split_pass(ranked, all, best_cap, explore_share), used)
    }
}

/// Loopback probing on its own: which path to measure next.
///
/// Knows nothing about neighbors, and shares no state with them. It keeps the persistent cursor
/// over its candidate set and publishes what each completed pass saw.
struct LoopbackProber<U> {
    me: OffchainPublicKey,
    cfg: EgressConfig,
    graph: U,
    pass: LoopbackPass,
    coverage: Arc<CoverageCounters>,
    wake_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Bounded set of recently offered `PathId`s, deprioritized on the next cycle so successive
    /// bounded samples cover distinct regions of a dense graph in O(1) work per pass.
    recently_probed: HashSet<PathId>,
}

impl<U> LoopbackProber<U>
where
    U: NetworkGraphView<NodeId = OffchainPublicKey, Observed = Observations>
        + NetworkGraphTraverse<NodeId = OffchainPublicKey>
        + FocusedLoopback
        + Send
        + Sync
        + 'static,
{
    /// The directed edges of a `ProbeRouting::Looping` route, closing edge included.
    fn route_edges(&self, route: &ProbeRouting) -> Vec<(OffchainPublicKey, OffchainPublicKey)> {
        let ProbeRouting::Looping((
            DestinationRouting::Forward {
                forward_options: RoutingOptions::IntermediatePath(path),
                ..
            },
            _,
        )) = route
        else {
            return Vec::new();
        };
        let intermediates: Vec<OffchainPublicKey> = path
            .as_ref()
            .iter()
            .filter_map(|node| match node {
                NodeId::Offchain(key) => Some(*key),
                _ => None,
            })
            .collect();
        loopback_edge_pairs(self.me, &intermediates).collect()
    }

    /// Returns `true` when any edge of a `ProbeRouting::Looping` route currently shows a SURB anomaly.
    fn route_has_surb_anomaly(&self, route: &ProbeRouting) -> bool {
        self.route_edges(route)
            .iter()
            .any(|(src, dst)| self.graph.edge(src, dst).as_ref().is_some_and(edge_has_surb_anomaly))
    }

    /// The edges of the current pass that turned anomalous since they were last looked at.
    fn refresh_edge_anomalies(&mut self) -> HashSet<(OffchainPublicKey, OffchainPublicKey)> {
        let mut turned = HashSet::new();
        for (edge, anomalous) in &mut self.pass.edge_anomalies {
            let now = self
                .graph
                .edge(&edge.0, &edge.1)
                .as_ref()
                .is_some_and(edge_has_surb_anomaly);
            if now && !*anomalous {
                turned.insert(*edge);
            }
            *anomalous = now;
        }
        turned
    }

    /// Validates a carried `ProbeRouting::Looping` route against the current graph topology,
    /// closing-edge reachability, and loopback funding constraints (matching
    /// `simple_loopback_to_self`), returning `true` only when it is still routable and at least
    /// one edge shows a SURB anomaly.
    fn carried_anomaly_is_valid(&self, route: &ProbeRouting) -> bool {
        #[cfg(test)]
        FUNDING_VALIDATIONS.with(|count| count.set(count.get() + 1));
        let ProbeRouting::Looping((
            DestinationRouting::Forward {
                forward_options: RoutingOptions::IntermediatePath(path),
                ..
            },
            _,
        )) = route
        else {
            return false;
        };
        let intermediates: Vec<OffchainPublicKey> = path
            .as_ref()
            .iter()
            .filter_map(|node| match node {
                NodeId::Offchain(key) => Some(*key),
                _ => None,
            })
            .collect();
        if intermediates.len() != path.as_ref().len()
            || !(MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&intermediates.len())
            || intermediates.contains(&self.me)
        {
            return false;
        }
        let mut unique = HashSet::with_capacity(intermediates.len());
        if !intermediates.iter().all(|k| unique.insert(*k)) {
            return false;
        }
        let edges: Vec<_> = loopback_edge_pairs(self.me, &intermediates).collect();
        let Some(closing) = edges.last() else {
            return false;
        };
        // Closing edge `last_relay -> me` must still exist and not be known disconnected.
        let Some(closing_obs) = self.graph.edge(&closing.0, &closing.1) else {
            return false;
        };
        if closing_obs.immediate_qos().and_then(|imm| imm.is_connected()) == Some(false) {
            return false;
        }
        let has_anomaly = edge_has_surb_anomaly(&closing_obs)
            || edges[..edges.len() - 1]
                .iter()
                .any(|(src, dst)| self.graph.edge(src, dst).as_ref().is_some_and(edge_has_surb_anomaly));
        has_anomaly && self.loop_is_funded(&edges)
    }

    /// Whether every edge of the loop but the closing one passes the loopback funding constraint
    /// (matching `simple_loopback_to_self`). A missing edge fails it.
    fn loop_is_funded(&self, edges: &[(OffchainPublicKey, OffchainPublicKey)]) -> bool {
        let Some((_, interior)) = edges.split_last() else {
            return false;
        };
        let Some(count) = std::num::NonZeroUsize::new(edges.len()) else {
            return false;
        };
        let value_fn = EdgeValueFn::forward_without_self_loopback(
            count,
            hopr_network_graph::DEFAULT_EDGE_PENALTY,
            0.0,
            self.graph.ticket_face_value(),
        );
        let initial = value_fn.initial_value();
        let min_value = value_fn.min_value();
        let eval = value_fn.into_value_fn();
        for (idx, (src, dst)) in interior.iter().enumerate() {
            let Some(obs) = self.graph.edge(src, dst) else {
                return false;
            };
            // Each edge is judged on its own: a zero ack rate or score upstream would leave the
            // accumulated value at zero, and a later funding failure (`-0.0`) would pass `< min`.
            if min_value.is_some_and(|min| eval(initial, &obs, idx) < min) {
                return false;
            }
        }
        true
    }

    /// The next loopback path, taken from the persistent cursor over the current pass.
    fn next(&mut self, control: &ControlState) -> Option<ProbeRouting> {
        let current_gen = self.wake_generation.load(std::sync::atomic::Ordering::Acquire);
        let mut woken = self.pass.wake_generation != current_gen;
        // A wake that turns no edge of the pass anomalous reveals no new urgent work: it is consumed, and
        // the pass carries on from its cursor instead of starting over at the loops it already offered.
        if woken
            && !self.pass.is_spent(control.focus.as_deref(), self.pass.wake_generation)
            && self.refresh_edge_anomalies().is_empty()
            && !self.pass.unpromoted_anomaly
        {
            self.pass.wake_generation = current_gen;
            woken = false;
        }
        let carried_anomalies: Vec<WeightedRoute> = if woken {
            // A wake that did turn an edge rebuilds from a bounded sample that may not contain the loops that
            // already showed an anomaly, offered or not, the head included. Pool them from the outgoing pass;
            // the rebuild validates them.
            self.pass
                .paths
                .iter()
                .filter(|(route, _)| self.route_has_surb_anomaly(route))
                .cloned()
                .collect()
        } else if self
            .pass
            .paths
            .get(self.pass.cursor)
            .is_some_and(|(head, _)| !self.route_has_surb_anomaly(head))
        {
            // Only routes crossing an edge that turned anomalous need the full validation; a stable pass
            // just advances its cursor.
            let turned = self.refresh_edge_anomalies();
            if turned.is_empty() {
                Vec::new()
            } else {
                let promoted: Vec<WeightedRoute> = self.pass.paths[self.pass.cursor + 1..]
                    .iter()
                    .filter(|(route, _)| {
                        self.route_edges(route).iter().any(|edge| turned.contains(edge))
                            && self.carried_anomaly_is_valid(route)
                    })
                    .cloned()
                    .collect();
                // The edge is now recorded as turned, so a wake would see no transition: keep it pending.
                if promoted.is_empty() {
                    self.pass.unpromoted_anomaly = true;
                }
                promoted
            }
        } else {
            Vec::new()
        };

        if self.pass.is_spent(control.focus.as_deref(), current_gen) || !carried_anomalies.is_empty() {
            // A pass that ran to its end is a full cycle over the candidate set; report what it saw.
            if self.pass.is_complete() {
                tracing::debug!(
                    paths = self.pass.paths.len(),
                    edges_with_evidence = self.pass.evidence.len(),
                    "loopback cycle completed"
                );
                self.coverage.record_cycle(self.pass.evidence.len());
            }
            self.rebuild_pass(control, current_gen, carried_anomalies);
        }

        let route = self.pass.next()?;
        if let Some(id) = route_path_id(&route) {
            if self.recently_probed.len() >= RECENTLY_PROBED_CAP {
                self.recently_probed.clear();
            }
            self.recently_probed.insert(id);
        }
        Some(route)
    }

    /// Builds one full pass over the loopback candidates, ordered by urgency:
    /// 1. Loops intersecting an edge with a SURB anomaly (live collapse or severely degraded rate).
    /// 2. Loops containing interior edges that still lack a latency measurement.
    /// 3. Already-measured loops, keeping focus and best/explore weighting intact.
    fn rebuild_pass(&mut self, control: &ControlState, wake_generation: u64, carried_anomalies: Vec<WeightedRoute>) {
        let mut carried: Vec<WeightedRoute> = Vec::new();
        let mut anomalies: Vec<WeightedRoute> = Vec::new();
        let mut anomaly_ids: HashSet<PathId> = HashSet::new();
        let mut unmeasured = TierBuckets::default();
        let mut measured = TierBuckets::default();
        let mut evidence = HashSet::new();
        // What each edge showed when the route crossing it was classified. An edge that turns anomalous after
        // that is a change the pass has to see, so the first reading it was classified on is the baseline.
        let mut classified: HashMap<(OffchainPublicKey, OffchainPublicKey), bool> = HashMap::new();
        // Seed any still-valid anomalous routes detected in the outgoing pass so bounded resampling
        // in a large graph cannot drop them back out of Tier 1.
        for route in carried_anomalies {
            if self.carried_anomaly_is_valid(&route.0)
                && let Some(id) = route_path_id(&route.0)
                && anomaly_ids.insert(id)
            {
                for edge in self.route_edges(&route.0) {
                    let obs = self.graph.edge(&edge.0, &edge.1);
                    note_classified(
                        &mut classified,
                        &[(edge, obs.as_ref().is_some_and(edge_has_surb_anomaly))],
                    );
                    // The route was not weighed, so its healthy edges would otherwise miss the coverage.
                    if obs.as_ref().is_some_and(edge_has_healthy_surb_evidence) {
                        evidence.insert(edge);
                    }
                }
                carried.push(route);
            }
        }

        for hops in LOOPBACK_HOP_COUNTS {
            if let Some(exits) = control.focus.as_deref() {
                for (path, path_id, relevance) in self.graph.focused_loopback(hops, Some(LOOPBACK_SAMPLE), exits) {
                    if let Some(candidate) =
                        self.weigh_candidate(path, path_id, &control.weights, &mut evidence, &mut classified)
                    {
                        if candidate.has_anomaly {
                            if anomaly_ids.insert(candidate.path_id) {
                                anomalies.push(candidate.route);
                            }
                        } else if candidate.has_unmeasured_latency {
                            unmeasured.push_focused(relevance, candidate.route);
                        } else {
                            measured.push_focused(relevance, candidate.route);
                        }
                    }
                }
            }

            for (path, path_id) in self.graph.simple_loopback_to_self(hops, Some(LOOPBACK_SAMPLE)) {
                if let Some(candidate) =
                    self.weigh_candidate(path, path_id, &control.weights, &mut evidence, &mut classified)
                {
                    if candidate.has_anomaly {
                        if anomaly_ids.insert(candidate.path_id) {
                            anomalies.push(candidate.route);
                        }
                    } else if candidate.has_unmeasured_latency {
                        unmeasured.all.push(candidate.route);
                    } else {
                        measured.all.push(candidate.route);
                    }
                }
            }
        }

        // A window that spends fewer probes than the set holds cannot re-measure more paths than
        // that either, so the best set never exceeds the cap the consumer set for it.
        let best_cap = self
            .cfg
            .best_set_size
            .min(control.best_set_cap.unwrap_or(usize::MAX))
            .max(1);
        let explore_share = 1.0 - self.cfg.best_path_share;
        let has_focus = control.focus.is_some();

        // The carried routes and the fresh sample together stay within one sample, so repeated wakes cannot
        // grow the urgent tier toward every anomalous loop of the graph. Newly detected routes take their room
        // first, so a fresh collapse cannot lose its slot to routes the pass already knew.
        let mut urgent = weighted_shuffle(anomalies);
        urgent.truncate(LOOPBACK_SAMPLE);
        let mut carried = weighted_shuffle(carried);
        carried.truncate(LOOPBACK_SAMPLE - urgent.len());
        urgent.extend(carried);
        let mut paths = weighted_shuffle(urgent);
        paths.extend(ordinary_passes(
            unmeasured,
            measured,
            has_focus,
            best_cap,
            explore_share,
            &self.recently_probed,
        ));

        tracing::debug!(paths = paths.len(), explore_share, "rebuilt loopback probe pass");

        self.pass
            .install(paths, evidence, control.focus.as_deref().cloned(), wake_generation);
        self.pass.edge_anomalies = self
            .pass
            .paths
            .iter()
            .flat_map(|(route, _)| self.route_edges(route))
            .map(|edge| {
                let anomalous = classified.get(&edge).copied().unwrap_or_else(|| {
                    self.graph
                        .edge(&edge.0, &edge.1)
                        .as_ref()
                        .is_some_and(edge_has_surb_anomaly)
                });
                (edge, anomalous)
            })
            .collect();
        self.pass.edge_anomalies.extend(classified);
    }

    /// Weighs a candidate, skipping it only when every edge carries healthy SURB evidence and
    /// none shows a SURB anomaly.
    fn weigh_candidate(
        &self,
        path: Vec<OffchainPublicKey>,
        path_id: PathId,
        weights: &PathWeights,
        evidence: &mut HashSet<(OffchainPublicKey, OffchainPublicKey)>,
        classified: &mut HashMap<(OffchainPublicKey, OffchainPublicKey), bool>,
    ) -> Option<LoopbackCandidate> {
        let intermediates = strip_loopback_endpoints(path, &self.me);
        let edges: Vec<_> = loopback_edge_pairs(self.me, &intermediates).collect();
        let mut evidenced = Vec::new();
        let mut has_anomaly = false;
        let mut has_unmeasured_latency = false;
        let mut edge_anomalies = Vec::with_capacity(edges.len());

        for (idx, (src, dst)) in edges.iter().enumerate() {
            let obs = self.graph.edge(src, dst);
            let anomalous = obs.as_ref().is_some_and(edge_has_surb_anomaly);
            edge_anomalies.push(((*src, *dst), anomalous));
            if anomalous {
                has_anomaly = true;
            }
            if obs.as_ref().is_some_and(edge_has_healthy_surb_evidence) {
                evidenced.push((*src, *dst));
            }
            // Interior edges (`1..len-1`) are the remote relay-to-relay edges that only loopbacks
            // can measure for latency.
            if idx > 0
                && idx + 1 < edges.len()
                && obs
                    .as_ref()
                    .and_then(|o| o.intermediate_qos().and_then(|q| q.average_latency()))
                    .is_none()
            {
                has_unmeasured_latency = true;
            }
        }

        // Only healthy SURB evidence counts toward traffic coverage.
        evidence.extend(evidenced.iter().copied());
        // Skipped loops are recorded too: an edge of one that starts failing must still turn a wake into a rebuild.
        note_classified(classified, &edge_anomalies);

        let unmeasured = edges.len().saturating_sub(evidenced.len());
        if !has_anomaly && unmeasured == 0 {
            return None;
        }
        // The graph's own selection can still hand out a loop an unfunded channel makes unroutable.
        if !self.loop_is_funded(&edges) {
            return None;
        }

        // Starved or unvalued loops keep a positive recovery floor so they are not dropped when
        // routing assigns them zero or `None`.
        let base_weight = weights
            .weight_of(&intermediates, path_id)
            .unwrap_or(UNVALUED_RECOVERY_WEIGHT);
        let weight = base_weight * unmeasured.max(1) as f64;
        let route = ProbeRouting::Looping((loopback_routing(self.me.into(), intermediates)?, path_id));

        Some(LoopbackCandidate {
            route: (route, weight),
            path_id,
            has_anomaly,
            has_unmeasured_latency,
        })
    }
}

/// Folds the edge readings a route was classified on into `classified`, keeping a quiet reading over a later
/// anomalous one so an edge that turned in between still reads as turned.
fn note_classified(
    classified: &mut HashMap<(OffchainPublicKey, OffchainPublicKey), bool>,
    readings: &[((OffchainPublicKey, OffchainPublicKey), bool)],
) {
    for &(edge, anomalous) in readings {
        classified
            .entry(edge)
            .and_modify(|seen| *seen &= anomalous)
            .or_insert(anomalous);
    }
}

/// Whether `peer` still needs a probe under `probe_connected_only`.
fn neighbor_needs_probe<U>(
    graph: &U,
    me: OffchainPublicKey,
    probe_connected_only: bool,
    peer: &OffchainPublicKey,
) -> bool
where
    U: NetworkGraphView<NodeId = OffchainPublicKey, Observed = Observations>,
{
    if peer == &me {
        return false;
    }
    match graph.edge(&me, peer) {
        Some(obs) if probe_connected_only => !(obs.immediate_qos().and_then(|imm| imm.is_connected()) == Some(false)),
        // A node the graph knows but has no edge from `me` to is still worth a ping: it is the only
        // way the edge appears.
        Some(_) | None => true,
    }
}

/// Whether the edge carries healthy evidence from real SURB traffic, which probing has no reason
/// to duplicate. Dead or collapsing SURB streams return `false`.
fn edge_has_healthy_surb_evidence(obs: &Observations) -> bool {
    obs.intermediate_qos()
        .is_some_and(|intermediate| intermediate.has_healthy_surb_evidence())
}

/// Whether the edge carries a SURB anomaly (live collapse or severely degraded rate) that probing
/// should immediately verify via loopbacks.
fn edge_has_surb_anomaly(obs: &Observations) -> bool {
    obs.intermediate_qos()
        .is_some_and(|intermediate| intermediate.has_surb_anomaly())
}

/// A uniform random permutation.
fn uniform_shuffle<T>(items: Vec<T>) -> Vec<T> {
    WeightedCollection::new(items.into_iter().map(|item| (item, 1.0)).collect()).into_shuffled()
}

/// A random permutation in which heavier items come earlier more often.
fn weighted_shuffle(items: Vec<WeightedRoute>) -> Vec<WeightedRoute> {
    WeightedCollection::new(
        items
            .into_iter()
            .map(|item| {
                let weight = item.1;
                (item, weight)
            })
            .collect(),
    )
    .into_shuffled()
}

/// The path a loopback route was selected for, `None` for a route that is not a loopback.
fn route_path_id(route: &ProbeRouting) -> Option<PathId> {
    match route {
        ProbeRouting::Looping((_, path_id)) => Some(*path_id),
        ProbeRouting::Neighbor(_) => None,
    }
}

/// The unmeasured tier's pass followed by the measured tier's.
fn ordinary_passes(
    unmeasured: TierBuckets,
    measured: TierBuckets,
    has_focus: bool,
    best_cap: usize,
    explore_share: f64,
    recent: &HashSet<PathId>,
) -> Vec<WeightedRoute> {
    // One best-set budget for both tiers, spent in priority order; what a tier leaves out of its best
    // set stays eligible for exploration.
    let (mut paths, used) = unmeasured.into_pass(has_focus, best_cap, explore_share, recent);
    paths.extend(
        measured
            .into_pass(has_focus, best_cap.saturating_sub(used), explore_share, recent)
            .0,
    );
    paths
}

/// Splits the candidates into the best set and the exploration set, then interleaves them.
///
/// The best set is the highest-weighted paths (`ranked` must already be sorted by weight, which is
/// what makes membership follow the owner's valuation rather than a draw). The order within each
/// set is still random, so cycles do not replay the same sequence.
fn split_pass(
    ranked: Vec<WeightedRoute>,
    all: Vec<WeightedRoute>,
    best_cap: usize,
    explore_share: f64,
) -> Vec<WeightedRoute> {
    let mut ranked = ranked;
    // Ranked routes the cap leaves out are still candidates for exploration, focused ones included: they
    // are in no general sample.
    let displaced = ranked.split_off(best_cap.min(ranked.len()));
    let best = weighted_shuffle(ranked);
    let mut taken: HashSet<PathId> = best.iter().filter_map(|(route, _)| route_path_id(route)).collect();
    let explore = weighted_shuffle(
        all.into_iter()
            .chain(displaced)
            .filter(|(route, _)| route_path_id(route).is_none_or(|id| taken.insert(id)))
            .collect(),
    );

    interleave(best, explore, explore_share)
}

/// Interleaves `explore` among `best` so that every prefix holds the exploration share.
///
/// The generator cannot see the consumer's windows, so the share is carried by the order itself:
/// at every position the exploration set takes its turn as soon as it is behind by more than
/// `explore_share`, whatever the window boundaries turn out to be.
fn interleave(best: Vec<WeightedRoute>, explore: Vec<WeightedRoute>, explore_share: f64) -> Vec<WeightedRoute> {
    let mut best = VecDeque::from(best);
    let mut explore = VecDeque::from(explore);
    let mut pass = Vec::with_capacity(best.len() + explore.len());
    let mut explored = 0usize;

    while !best.is_empty() || !explore.is_empty() {
        let position = pass.len() + 1;
        let take_explore =
            !explore.is_empty() && (best.is_empty() || (explored as f64) < explore_share * position as f64);

        let next = if take_explore {
            explored += 1;
            explore.pop_front()
        } else {
            best.pop_front()
        };

        if let Some(candidate) = next {
            pass.push(candidate);
        }
    }

    pass
}

/// Resolves once the control, an explicit wake, or the idle re-read says to look again.
///
/// The graph offers no change notification, so a disconnect or a dropped rate is otherwise
/// invisible to an idle stream. [`EgressControl::wake_probing`](crate::EgressControl::wake_probing)
/// makes it immediate for a consumer that knows it just wrote, and `recheck` bounds how stale an
/// idle stream can get for one that does not. `false` means the control handle is gone and nothing
/// can steer probing any more.
async fn wait_for_wake(control: &mut watch::Receiver<ControlState>, wake: &Notify, recheck: Duration) -> bool {
    let woken = wake.notified();
    let rechecked = futures_time::task::sleep(recheck.into());
    let mut changed = std::pin::pin!(control.changed());
    let mut woken = std::pin::pin!(woken);
    let mut rechecked = std::pin::pin!(rechecked);

    match futures::future::select(
        std::future::poll_fn(|cx| changed.as_mut().poll(cx)),
        std::future::poll_fn(|cx| {
            if woken.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(true);
            }
            match rechecked.as_mut().poll(cx) {
                std::task::Poll::Ready(_) => std::task::Poll::Ready(true),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }),
    )
    .await
    {
        Either::Left((Ok(()), _)) => true,
        Either::Left((Err(_), _)) => false,
        Either::Right(_) => true,
    }
}

/// Stream of neighbor probes, one per pull, driven only by its own state.
///
/// Nothing is polled until the consumer pulls, and no timer runs between pulls. While every peer is
/// measured, it waits on the control handle rather than spinning.
fn neighbor_probes<U>(
    prober: NeighborProber<U>,
    control: watch::Receiver<ControlState>,
    wake: Arc<Notify>,
    recheck: Duration,
) -> impl futures::Stream<Item = ProbeRouting>
where
    U: NetworkGraphView<NodeId = OffchainPublicKey, Observed = Observations> + Send + Sync + 'static,
{
    futures::stream::unfold((prober, control), move |(mut prober, mut control)| {
        let wake = wake.clone();

        async move {
            loop {
                if let Some(peer) = prober.next().await {
                    return Some((neighbor_routing(peer), (prober, control)));
                }

                // Nothing to offer until the peer set or the wake says to look again.
                if !wait_for_wake(&mut control, &wake, recheck).await {
                    return futures::future::pending().await;
                }
            }
        }
    })
}

/// Stream of loopback probes, one per pull, driven only by its own state.
///
/// Nothing is polled until the consumer pulls, and no timer runs between pulls. While there is no
/// candidate path, it waits on the control handle rather than spinning.
fn loopback_probes<U>(
    prober: LoopbackProber<U>,
    control: watch::Receiver<ControlState>,
    wake: Arc<Notify>,
    recheck: Duration,
) -> impl futures::Stream<Item = ProbeRouting>
where
    U: NetworkGraphView<NodeId = OffchainPublicKey, Observed = Observations>
        + NetworkGraphTraverse<NodeId = OffchainPublicKey>
        + FocusedLoopback
        + Send
        + Sync
        + 'static,
{
    futures::stream::unfold((prober, control), move |(mut prober, mut control)| {
        let wake = wake.clone();

        async move {
            loop {
                let state = control.borrow_and_update().clone();
                if let Some(probe) = prober.next(&state) {
                    return Some((probe, (prober, control)));
                }

                // Nothing to offer until the graph or the wake says to look again.
                if !wait_for_wake(&mut control, &wake, recheck).await {
                    return futures::future::pending().await;
                }
            }
        }
    })
}

impl<U> ProbingTrafficGeneration for FullNetworkDiscovery<U>
where
    U: NetworkGraphView<NodeId = OffchainPublicKey, Observed = Observations>
        + NetworkGraphTraverse<NodeId = OffchainPublicKey>
        + FocusedLoopback
        + Clone
        + Send
        + Sync
        + 'static,
{
    /// Neighbor and loopback probing are separate streams with no shared state, merged fairly so
    /// neither can starve the other.
    fn build(&self) -> BoxStream<'static, ProbeRouting> {
        let neighbors = neighbor_probes(
            NeighborProber {
                me: self.me,
                cfg: self.cfg,
                graph: self.graph.clone(),
                samples: NeighborSamples::default(),
            },
            self.control.subscribe(),
            self.control.wake_neighbors_handle(),
            self.cfg.recheck_interval,
        );

        let loopbacks = loopback_probes(
            LoopbackProber {
                me: self.me,
                cfg: self.cfg,
                graph: self.graph.clone(),
                pass: LoopbackPass::default(),
                coverage: self.control.coverage_counters(),
                wake_generation: self.control.wake_generation_handle(),
                recently_probed: HashSet::new(),
            },
            self.control.subscribe(),
            self.control.wake_loopbacks_handle(),
            self.cfg.recheck_interval,
        );

        // Alternate which stream is polled first, so a peer that stays below its thresholds cannot
        // hold the pull order and stop loopbacks from being measured.
        futures::stream::select_with_strategy(neighbors, loopbacks, |next: &mut PollNext| next.toggle()).boxed()
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Arc, time::Duration};

    use anyhow::Context as _;
    use futures::{StreamExt, pin_mut};
    use hopr_api::{
        OffchainKeypair,
        ct::{ProbeRouting, ProbingTrafficGeneration},
        graph::{NetworkGraphUpdate, NetworkGraphWrite, traits::EdgeObservableWrite},
        types::{crypto::keypairs::Keypair, internal::NodeId},
    };
    use hopr_network_graph::ChannelGraph;
    use tokio::time::timeout;

    use super::*;
    use crate::EgressConfig;

    const TINY_TIMEOUT: Duration = Duration::from_millis(20);

    #[test]
    fn requested_loopback_hop_counts_must_all_be_routable() {
        // Regression guard. These values are *hop* counts, but the parameter they feed used to be
        // read as an edge count, so the set requested was {2,3,4} rather than {2,3}. A 4-hop path
        // exceeds what the HOPR packet format can route: candidates were enumerated and then
        // silently dropped when the routing options were built, wasting a third of every probe
        // round. Any value outside the routable range must fail here rather than at runtime.
        assert!(
            !LOOPBACK_HOP_COUNTS.is_empty(),
            "loopback probing requires at least one hop count"
        );

        for hops in LOOPBACK_HOP_COUNTS {
            assert!(
                (MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&hops),
                "{hops} hops is outside the routable range {MIN_LOOPBACK_HOPS}..={MAX_LOOPBACK_HOPS}"
            );
        }
    }

    fn fast_cfg() -> EgressConfig {
        EgressConfig {
            #[cfg(feature = "noise")]
            interval: Duration::from_millis(1),
            probe_connected_only: false,
            // Keep the re-add out of the way of the ordering assertions.
            readd_probability: 0.0,
            ..Default::default()
        }
    }

    fn random_key() -> OffchainPublicKey {
        *OffchainKeypair::random().public()
    }

    /// Helper: mark an edge as fully connected with capacity, so it passes all cost checks.
    fn mark_edge_ready(graph: &ChannelGraph, src: &OffchainPublicKey, dst: &OffchainPublicKey) {
        use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};
        graph.upsert_edge(src, dst, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(50))));
            obs.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
                1000u64,
            ))));
        });
    }

    /// Records `successes` answered probes followed by `failures` unanswered ones on an edge.
    fn record_probes(
        graph: &ChannelGraph,
        src: &OffchainPublicKey,
        dst: &OffchainPublicKey,
        successes: u32,
        failures: u32,
    ) {
        use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};
        graph.upsert_edge(src, dst, |obs| {
            for _ in 0..successes {
                obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(50))));
            }
            for _ in 0..failures {
                obs.record(EdgeWeightType::Immediate(Err(())));
            }
        });
    }

    /// Gives an edge SURB evidence: traffic crossed it and replies came back.
    fn record_surb_evidence(graph: &ChannelGraph, src: &OffchainPublicKey, dst: &OffchainPublicKey) {
        use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};
        graph.upsert_edge(src, dst, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 10,
            });
        });
    }

    /// `me → head → {b, c} → me`: two 2-relay loops that differ only in their last relay.
    #[allow(clippy::type_complexity)]
    fn two_loops() -> anyhow::Result<(
        OffchainPublicKey,
        OffchainPublicKey,
        OffchainPublicKey,
        OffchainPublicKey,
        Arc<ChannelGraph>,
    )> {
        let (me, head, b, c) = (random_key(), random_key(), random_key(), random_key());
        let graph = Arc::new(ChannelGraph::new(me));
        for node in [head, b, c] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, head), (head, b), (head, c), (b, me), (c, me)] {
            graph.add_edge(&src, &dst)?;
            mark_edge_ready(&graph, &src, &dst);
        }
        Ok((me, head, b, c, graph))
    }

    /// Nine loops ending at distinct exits, plus one unrelated loop: `(me, exits, unrelated, graph)`.
    #[allow(clippy::type_complexity)]
    fn focus_topology() -> anyhow::Result<(
        OffchainPublicKey,
        Vec<OffchainPublicKey>,
        OffchainPublicKey,
        Arc<ChannelGraph>,
    )> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let mut exits = Vec::new();

        for _ in 0..9 {
            let (head, exit) = (random_key(), random_key());
            for node in [head, exit] {
                graph.add_node(node);
            }
            for (src, dst) in [(me, head), (head, exit), (exit, me)] {
                graph.add_edge(&src, &dst)?;
                mark_edge_ready(&graph, &src, &dst);
            }
            exits.push(exit);
        }

        let (head, unrelated) = (random_key(), random_key());
        for node in [head, unrelated] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, head), (head, unrelated), (unrelated, me)] {
            graph.add_edge(&src, &dst)?;
            mark_edge_ready(&graph, &src, &dst);
        }

        Ok((me, exits, unrelated, graph))
    }

    /// `count` disjoint 2-relay loops, returned with their first relay.
    fn disjoint_loops(count: usize) -> anyhow::Result<(OffchainPublicKey, Vec<OffchainPublicKey>, Arc<ChannelGraph>)> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let mut heads = Vec::with_capacity(count);

        for _ in 0..count {
            let (head, last) = (random_key(), random_key());
            for node in [head, last] {
                graph.add_node(node);
            }
            for (src, dst) in [(me, head), (head, last), (last, me)] {
                graph.add_edge(&src, &dst)?;
                mark_edge_ready(&graph, &src, &dst);
            }
            heads.push(head);
        }

        Ok((me, heads, graph))
    }

    /// `count` relays, every pair connected both ways, each also connected to `me` both ways.
    fn full_mesh(count: usize) -> anyhow::Result<(OffchainPublicKey, Arc<ChannelGraph>)> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let relays: Vec<_> = (0..count).map(|_| random_key()).collect();
        for relay in &relays {
            graph.add_node(*relay);
        }

        for relay in &relays {
            for (src, dst) in [(me, *relay), (*relay, me)] {
                graph.add_edge(&src, &dst)?;
                mark_edge_ready(&graph, &src, &dst);
            }
            // A measured neighbor keeps the neighbor stream from holding the pull order.
            record_probes(&graph, &me, relay, fast_cfg().stable_samples, 0);
        }
        for from in &relays {
            for to in &relays {
                if from != to {
                    graph.add_edge(from, to)?;
                    mark_edge_ready(&graph, from, to);
                }
            }
        }
        Ok((me, graph))
    }

    /// Intermediates of a loopback probe, or `None` for a neighbor probe.
    fn loopback_path(routing: &ProbeRouting) -> Option<Vec<OffchainPublicKey>> {
        match routing {
            ProbeRouting::Looping((
                DestinationRouting::Forward {
                    forward_options: RoutingOptions::IntermediatePath(path),
                    ..
                },
                _,
            )) => Some(
                path.as_ref()
                    .iter()
                    .filter_map(|node| match node {
                        NodeId::Offchain(key) => Some(*key),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => None,
        }
    }

    /// Destinations of neighbor probes, in the order they were offered.
    fn neighbor_destinations(stream: impl futures::Stream<Item = ProbeRouting>) -> impl futures::Stream<Item = NodeId> {
        stream.filter_map(|r| {
            futures::future::ready(match r {
                ProbeRouting::Neighbor(DestinationRouting::Forward { destination, .. }) => Some(*destination),
                _ => None,
            })
        })
    }

    /// Pulls until `count` loopback probes have been offered, skipping neighbor probes.
    async fn loopbacks(
        stream: &mut (impl futures::Stream<Item = ProbeRouting> + Unpin),
        count: usize,
    ) -> anyhow::Result<Vec<Vec<OffchainPublicKey>>> {
        let mut found = Vec::with_capacity(count);
        while found.len() < count {
            let probe = timeout(TINY_TIMEOUT * 400, stream.next())
                .await
                .context("timed out waiting for a loopback probe")?
                .context("the probing stream ended")?;
            if let Some(path) = loopback_path(&probe) {
                found.push(path);
            }
        }
        Ok(found)
    }

    #[tokio::test]
    async fn the_stream_should_emit_nothing_without_pulls_and_hold_no_timer() -> anyhow::Result<()> {
        let (me, _, _, _, graph) = two_loops()?;

        // The default interval is 30 s. A pull-driven stream ignores it: a pull yields a probe at
        // once, and a stream nobody pulls yields nothing at all.
        let cfg = EgressConfig {
            probe_connected_only: false,
            ..Default::default()
        };
        #[cfg(feature = "noise")]
        assert_eq!(cfg.interval, Duration::from_secs(30));

        let prober = FullNetworkDiscovery::new(me, cfg, graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let started = std::time::Instant::now();
        let probe = timeout(TINY_TIMEOUT * 5, stream.next()).await?;
        assert!(probe.is_some(), "a pull must yield a probe at once");
        assert!(
            started.elapsed() < TINY_TIMEOUT * 5,
            "the stream must not wait out the configured interval"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_stream_should_be_lazy() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        for _ in 0..3 {
            graph.record_node(random_key());
        }

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        tokio::time::pause();

        // One pull yields one probe, and no timer produces more while nobody pulls.
        assert!(timeout(TINY_TIMEOUT * 20, stream.next()).await?.is_some());
        tokio::time::advance(Duration::from_hours(1)).await;
        assert!(timeout(TINY_TIMEOUT * 20, stream.next()).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_measured_peer_should_not_be_offered_again() -> anyhow::Result<()> {
        let me = random_key();
        let peer = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        graph.record_node(peer);
        mark_edge_ready(&graph, &me, &peer);

        // N successful outcomes, recorded before the stream is built.
        let outcomes = fast_cfg().stable_samples;
        record_probes(&graph, &me, &peer, outcomes, 0);

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        for _ in 0..100 {
            assert!(
                timeout(TINY_TIMEOUT, stream.next()).await.is_err(),
                "a measured, connected peer must not be offered again"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn offers_without_recorded_outcomes_are_not_samples() -> anyhow::Result<()> {
        let me = random_key();
        let peer = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        graph.record_node(peer);

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph.clone());
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        // Offered N times and more, but nothing was ever recorded: the peer is still unmeasured.
        let offers = fast_cfg().stable_samples as usize + 2;
        let destinations: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 200,
            neighbor_destinations(stream.by_ref()).take(offers).collect::<Vec<_>>(),
        )
        .await?;
        assert_eq!(
            destinations,
            vec![NodeId::from(peer); offers],
            "an offer is not a sample, so probing does not stop"
        );

        // Recording the outcomes is what measures the peer.
        record_probes(&graph, &me, &peer, fast_cfg().stable_samples, 0);
        prober.control().wake_probing();

        assert!(
            timeout(TINY_TIMEOUT * 20, neighbor_destinations(stream).next())
                .await
                .is_err(),
            "once N outcomes are recorded the peer is left alone"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_idle_stream_should_re_read_the_graph_without_a_wake() -> anyhow::Result<()> {
        let me = random_key();
        let peer = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        graph.record_node(peer);
        mark_edge_ready(&graph, &me, &peer);

        let outcomes = fast_cfg().stable_samples;
        record_probes(&graph, &me, &peer, outcomes, 0);

        let cfg = EgressConfig {
            // A short recheck keeps the test quick; `futures-time` has its own reactor, so a paused
            // tokio clock cannot drive it.
            recheck_interval: Duration::from_millis(5),
            ..fast_cfg()
        };
        let prober = FullNetworkDiscovery::new(me, cfg, graph.clone());
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        assert!(
            timeout(TINY_TIMEOUT, stream.next()).await.is_err(),
            "the peer starts measured, so the stream parks"
        );

        // A disconnect and reconnect written to the graph, with no control change and no wake.
        {
            use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};
            graph.upsert_edge(&me, &peer, |obs| obs.record(EdgeWeightType::Connected(false)));
            graph.upsert_edge(&me, &peer, |obs| obs.record(EdgeWeightType::Connected(true)));
        }

        let offered: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 200,
            neighbor_destinations(stream.by_ref())
                .take(outcomes as usize)
                .collect::<Vec<_>>(),
        )
        .await?;
        assert_eq!(
            offered,
            vec![NodeId::from(peer); outcomes as usize],
            "the reconnected peer must be sampled again, with no wake"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_reconnect_should_restart_the_sample_count() -> anyhow::Result<()> {
        let me = random_key();
        let peer = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        graph.record_node(peer);
        mark_edge_ready(&graph, &me, &peer);

        let outcomes = fast_cfg().stable_samples;
        record_probes(&graph, &me, &peer, outcomes, 0);

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph.clone());
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        assert!(
            timeout(TINY_TIMEOUT, stream.next()).await.is_err(),
            "the peer starts measured"
        );

        // The connection drops and comes back while the stream is idle.
        {
            use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};
            graph.upsert_edge(&me, &peer, |obs| obs.record(EdgeWeightType::Connected(false)));
        }
        prober.control().wake_probing();

        let after_reconnect: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 200,
            neighbor_destinations(stream.by_ref())
                .take(outcomes as usize)
                .collect::<Vec<_>>(),
        )
        .await?;
        assert_eq!(
            after_reconnect,
            vec![NodeId::from(peer); outcomes as usize],
            "a reconnected peer must be sampled again until it has N new outcomes"
        );

        // The reconnect is only measured once its outcomes are recorded, not by the offers.
        record_probes(&graph, &me, &peer, outcomes, 0);
        prober.control().wake_probing();

        assert!(
            timeout(TINY_TIMEOUT * 20, neighbor_destinations(stream).next())
                .await
                .is_err(),
            "probing stops again once the new outcomes are recorded"
        );
        Ok(())
    }

    #[tokio::test]
    async fn loopbacks_should_be_offered_while_a_peer_keeps_needing_probes() -> anyhow::Result<()> {
        // A peer whose probe rate stays below its threshold never leaves the neighbor sample, so the
        // neighbor stream is always ready. Merging without a fair strategy would let it hold every
        // pull, and an edge nothing else measures would stay unmeasured.
        let (me, head, _, _, graph) = two_loops()?;
        record_probes(&graph, &me, &head, 0, 6);

        let cfg = EgressConfig {
            min_success_rate: 0.9,
            ..fast_cfg()
        };
        let prober = FullNetworkDiscovery::new(me, cfg, graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let offered = loopbacks(&mut stream, 2).await?;

        assert_eq!(offered.len(), 2, "loopbacks must still be offered");
        Ok(())
    }

    #[tokio::test]
    async fn a_lower_rate_should_be_offered_sooner() -> anyhow::Result<()> {
        let me = random_key();
        let (deeper, shallower, at_threshold) = (random_key(), random_key(), random_key());
        let graph = Arc::new(ChannelGraph::new(me));
        for peer in [deeper, shallower, at_threshold] {
            graph.record_node(peer);
            mark_edge_ready(&graph, &me, &peer);
        }

        let cfg = EgressConfig {
            // Measured peers with a rate below this are probed again.
            min_success_rate: 0.8,
            ..fast_cfg()
        };
        let outcomes = cfg.stable_samples;

        // All three start measured at a full success rate.
        for peer in [deeper, shallower, at_threshold] {
            record_probes(&graph, &me, &peer, outcomes, 0);
        }
        // The rate is an EMA over five samples, so from 1.0 each failure moves it to 0.8, 0.64,
        // 0.512 and 0.4096: two drop below the threshold, one of them further, and one lands on it.
        record_probes(&graph, &me, &deeper, 0, 4);
        record_probes(&graph, &me, &shallower, 0, 2);
        record_probes(&graph, &me, &at_threshold, 0, 1);

        let prober = FullNetworkDiscovery::new(me, cfg, graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        prober.control().wake_probing();

        let first = timeout(TINY_TIMEOUT * 200, neighbor_destinations(stream.by_ref()).next())
            .await?
            .context("a degraded peer must be offered again")?;
        let second = timeout(TINY_TIMEOUT * 200, neighbor_destinations(stream.by_ref()).next())
            .await?
            .context("both degraded peers must be offered again")?;

        assert_eq!(
            first,
            NodeId::from(deeper),
            "the peer further below its threshold must lead the pull order"
        );
        assert_eq!(second, NodeId::from(shallower), "then the shallower one");

        let later: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 200,
            neighbor_destinations(stream.by_ref()).take(4).collect::<Vec<_>>(),
        )
        .await?;
        assert!(
            later.iter().all(|peer| peer != &NodeId::from(at_threshold)),
            "a peer exactly at the threshold is never offered again"
        );
        Ok(())
    }

    #[tokio::test]
    async fn fresh_surb_evidence_should_skip_only_a_fully_measured_loop() -> anyhow::Result<()> {
        // `me → head → b → me`, with evidence written onto one edge only.
        let (me, head, b, _c, graph) = two_loops()?;

        // Only `me → head` has evidence: the loop still measures `head → b` and `b → me`.
        record_surb_evidence(&graph, &me, &head);
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph.clone());
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);
        let offered = loopbacks(&mut stream, 4).await?;
        assert!(
            offered.iter().any(|path| path == &vec![head, b]),
            "a loop with an unmeasured edge must still be offered"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_loop_is_skipped_only_when_every_edge_has_evidence() -> anyhow::Result<()> {
        let (me, head, b, c, graph) = two_loops()?;

        // Every edge of the `head → b` loop carries evidence; the `head → c` loop has none.
        for (src, dst) in [(me, head), (head, b), (b, me)] {
            record_surb_evidence(&graph, &src, &dst);
        }

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph.clone());
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let offered = loopbacks(&mut stream, 6).await?;

        assert!(
            !offered.iter().any(|path| path.contains(&b)),
            "a loop whose every edge has evidence is not worth a probe"
        );
        assert!(
            offered.iter().any(|path| path.contains(&c)),
            "the unmeasured loop must still be offered"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_cursor_should_reach_paths_beyond_the_enumerated_prefix() -> anyhow::Result<()> {
        // 20 relays in a full mesh give 20 * 19 two-relay loops, while one pass holds at most
        // LOOPBACK_SAMPLE of them. The window has to walk the enumeration for the rest to be reached.
        let (me, graph) = full_mesh(20)?;
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let mut seen: HashSet<Vec<OffchainPublicKey>> = HashSet::new();
        let mut first_window = Vec::new();
        let mut second_window = Vec::new();

        for cycle in 0..10 {
            for pull in 0..200 {
                let path = loopbacks(&mut stream, 1).await?;
                let path = path[0].clone();
                if path.len() == 2 {
                    seen.insert(path.clone());
                    match cycle {
                        0 if pull < 50 => first_window.push(path),
                        1 if pull < 50 => second_window.push(path),
                        _ => {}
                    }
                }
            }
        }

        let total = 20 * 19;
        assert!(
            seen.len() * 5 >= total * 4,
            "at least 80% of the {total} two-relay loops must be reached, got {}",
            seen.len()
        );

        let overlap = first_window.iter().filter(|path| second_window.contains(path)).count();
        assert!(
            overlap < 25,
            "cycle 2 must not repeat cycle 1's first 50 loops, shared {overlap}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_cursor_should_cover_the_set_before_repeating() -> anyhow::Result<()> {
        let (me, heads, graph) = disjoint_loops(6)?;
        let cfg = EgressConfig {
            // Every pull explores, so the pass is one random permutation of the candidate set.
            best_path_share: 0.0,
            ..fast_cfg()
        };
        let prober = FullNetworkDiscovery::new(me, cfg, graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        // Three windows of two pulls each, all inside the first pass.
        let mut windows = Vec::new();
        for _ in 0..3 {
            let window: HashSet<_> = loopbacks(&mut stream, 2)
                .await?
                .iter()
                .filter_map(|path| path.first().copied())
                .collect();
            assert_eq!(window.len(), 2, "a window must not repeat a candidate");
            windows.push(window);
        }

        // Consecutive windows continue where the last stopped rather than starting over.
        for (left, right) in windows.iter().zip(windows.iter().skip(1)) {
            assert!(
                left.intersection(right).next().is_none(),
                "consecutive windows must cover different edges"
            );
        }

        // A full pass visits every candidate exactly once before repeating.
        let covered: HashSet<_> = windows.into_iter().flatten().collect();
        assert_eq!(
            covered,
            heads.iter().copied().collect::<HashSet<_>>(),
            "a cycle must cover every candidate"
        );
        Ok(())
    }

    #[test]
    fn the_exploration_share_should_hold_within_a_window() {
        // Tags at or above 1_000 identify the exploration candidates.
        let candidate = |tag: usize, weight: f64| {
            let routing = DestinationRouting::Forward {
                destination: Box::new(NodeId::Offchain(random_key())),
                pseudonym: None,
                forward_options: RoutingOptions::Hops(0u8.try_into().expect("0 is a valid u8")),
                return_options: None,
            };
            (ProbeRouting::Looping((routing, [tag as u64; 5])), weight)
        };
        let best: Vec<_> = (0..900).map(|tag| candidate(tag, 1.0)).collect();
        let explore: Vec<_> = (1_000..1_100).map(|tag| candidate(tag, 1.0)).collect();

        let pass = interleave(best, explore, 0.1);

        assert_eq!(pass.len(), 1_000);
        for window in pass.chunks(20) {
            let explored = window
                .iter()
                .filter(|(route, _)| route_path_id(route).is_some_and(|id| id[0] >= 1_000))
                .count();
            assert!(
                (1..=3).contains(&explored),
                "a twenty-pull window held {explored} explorations"
            );
        }

        // Over the whole pass the share is exact, give or take one.
        let explored = pass
            .iter()
            .filter(|(route, _)| route_path_id(route).is_some_and(|id| id[0] >= 1_000))
            .count();
        assert!((99..=101).contains(&explored), "the cycle held {explored}");
    }

    #[test]
    fn the_best_set_should_follow_the_weights() {
        // Ten paths the owner values, and a hundred and ninety it barely does.
        let candidate = |tag: usize, weight: f64| {
            let routing = DestinationRouting::Forward {
                destination: Box::new(NodeId::Offchain(random_key())),
                pseudonym: None,
                forward_options: RoutingOptions::Hops(0u8.try_into().expect("0 is a valid u8")),
                return_options: None,
            };
            (ProbeRouting::Looping((routing, [tag as u64; 5])), weight)
        };
        let heavy: Vec<_> = (0..10).map(|tag| candidate(tag, 1.0)).collect();
        let light: Vec<_> = (10..200).map(|tag| candidate(tag, 0.01)).collect();

        let mut best_slots = 0;
        let mut heavy_slots = 0;

        for _ in 0..20 {
            let mut all = heavy.clone();
            all.extend(light.clone());
            all.sort_by(|left, right| right.1.total_cmp(&left.1));

            let pass = split_pass(all.clone(), all, 10, 0.0);

            for candidate in pass.iter().take(10) {
                best_slots += 1;
                if candidate.1 == 1.0 {
                    heavy_slots += 1;
                }
            }
        }

        assert!(
            heavy_slots * 10 >= best_slots * 9,
            "at least 90% of the best-set slots must be the valued paths, got {heavy_slots} of {best_slots}"
        );
    }

    #[tokio::test]
    async fn the_coverage_metric_should_count_every_edge_with_evidence() -> anyhow::Result<()> {
        // Seven disjoint loops, one evidenced edge each: seven distinct edges in the cycle.
        let (me, heads, graph) = disjoint_loops(7)?;
        for head in &heads {
            record_surb_evidence(&graph, &me, head);
        }

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let control = prober.control();
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let before = control.coverage().map_or(0, |coverage| coverage.cycles);
        let mut rounds = 0;
        while control.coverage().map_or(0, |coverage| coverage.cycles) <= before && rounds < 40 {
            loopbacks(&mut stream, 1).await?;
            rounds += 1;
        }

        let coverage = control
            .coverage()
            .context("a completed cycle must publish its coverage")?;
        assert_eq!(coverage.edges_with_evidence, 7, "one evidenced edge per loop");
        assert_eq!(coverage.cycles, before + 1, "exactly one cycle completed");
        Ok(())
    }

    #[tokio::test]
    async fn the_coverage_metric_should_match_the_edges_with_evidence() -> anyhow::Result<()> {
        let (me, head, b, _c, graph) = two_loops()?;
        record_surb_evidence(&graph, &head, &b);

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let control = prober.control();
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        // One full pass, then the pass after it, which records the first one's coverage.
        let cycles_before = control.coverage().map_or(0, |coverage| coverage.cycles);
        let mut rounds = 0;
        while control.coverage().map_or(0, |coverage| coverage.cycles) == cycles_before && rounds < 20 {
            loopbacks(&mut stream, 1).await?;
            rounds += 1;
        }

        let coverage = control
            .coverage()
            .context("a completed cycle must publish its coverage")?;
        assert_eq!(
            coverage.edges_with_evidence, 1,
            "exactly one edge carried fresh evidence in the cycle"
        );
        Ok(())
    }

    #[tokio::test]
    async fn peers_should_not_be_passed_if_none_are_present() -> anyhow::Result<()> {
        let me = random_key();
        let prober = FullNetworkDiscovery::new(me, Default::default(), Arc::new(ChannelGraph::new(me)));
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        assert!(timeout(TINY_TIMEOUT, stream.next()).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn neighbors_should_be_covered_across_passes() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let (peer_a, peer_b) = (random_key(), random_key());
        graph.record_node(peer_a);
        graph.record_node(peer_b);

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let destinations: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 50,
            neighbor_destinations(stream).take(4).collect::<Vec<_>>(),
        )
        .await?;

        let unique: HashSet<NodeId> = destinations.iter().cloned().collect();
        let expected: HashSet<NodeId> = [peer_a, peer_b].into_iter().map(NodeId::from).collect();
        assert_eq!(unique, expected, "every pass must cover all known peers exactly once");
        Ok(())
    }

    #[tokio::test]
    async fn only_neighbor_probes_are_emitted_when_no_looping_paths_exist() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));

        let a = random_key();
        let b = random_key();
        graph.record_node(a);
        graph.record_node(b);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let items: Vec<ProbeRouting> = timeout(TINY_TIMEOUT * 50, stream.take(10).collect::<Vec<_>>()).await?;

        assert!(!items.is_empty(), "should produce neighbor probes");
        assert!(
            items.iter().all(|r| matches!(r, ProbeRouting::Neighbor(_))),
            "all probes should be Neighbor when no looping paths exist"
        );
        Ok(())
    }

    #[tokio::test]
    async fn loopback_probes_should_be_emitted_for_a_two_edge_path() -> anyhow::Result<()> {
        // Topology: me → a → b, b → me (connected neighbor)
        // Loopback: me → a → b → me
        let me = random_key();
        let a = random_key();
        let b = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        graph.add_node(a);
        graph.add_node(b);

        for (src, dst) in [(me, a), (a, b), (b, me), (me, b)] {
            graph.add_edge(&src, &dst)?;
            mark_edge_ready(&graph, &src, &dst);
        }

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let offered = loopbacks(&mut stream, 1).await?;

        assert_eq!(offered[0], vec![a, b], "the only loop is me → a → b → me");
        Ok(())
    }

    #[tokio::test]
    async fn no_loopback_probes_should_be_emitted_without_outgoing_channels() -> anyhow::Result<()> {
        use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};

        // `me → a → x → me` with `a → f` focused, and `me → f → y → me`. The relays fund their
        // channels, but `me` has none: its edges are only connected and pinged.
        let (me, a, x, f, y) = (random_key(), random_key(), random_key(), random_key(), random_key());
        let graph = Arc::new(ChannelGraph::new(me));
        for node in [a, x, f, y] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, a), (a, x), (x, me), (a, f), (me, f), (f, y), (y, me)] {
            graph.add_edge(&src, &dst)?;
            if src == me {
                graph.upsert_edge(&src, &dst, |obs| {
                    obs.record(EdgeWeightType::Connected(true));
                    obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(50))));
                });
            } else {
                mark_edge_ready(&graph, &src, &dst);
            }
        }
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        prober.control().set_focus([f]);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        // The two relays are sampled out and then left alone, so the stream goes quiet instead of
        // offering a loopback that could never be delivered.
        let mut items = Vec::new();
        while let Ok(Some(item)) = timeout(TINY_TIMEOUT * 10, stream.next()).await {
            items.push(item);
            if items.len() > 60 {
                break;
            }
        }

        assert!(!items.is_empty(), "neighbours should still be probed");
        assert!(
            items.iter().all(|r| matches!(r, ProbeRouting::Neighbor(_))),
            "a loopback without a channel on its first hop can never be delivered"
        );
        Ok(())
    }

    #[cfg(feature = "noise")]
    #[tokio::test]
    async fn cover_traffic_should_stay_pending_until_noise_is_switched_on() -> anyhow::Result<()> {
        let (me, _, _, _, graph) = two_loops()?;
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = CoverTrafficGeneration::build(&prober);
        pin_mut!(stream);

        assert!(
            timeout(TINY_TIMEOUT * 5, stream.next()).await.is_err(),
            "noise is off by default"
        );

        prober.control().set_noise(true);

        assert!(timeout(TINY_TIMEOUT * 50, stream.next()).await?.is_some());
        Ok(())
    }

    #[cfg(not(feature = "noise"))]
    #[tokio::test]
    async fn cover_traffic_should_produce_empty_stream() -> anyhow::Result<()> {
        let me = random_key();
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), Arc::new(ChannelGraph::new(me)));
        let stream = CoverTrafficGeneration::build(&prober);
        pin_mut!(stream);

        assert!(timeout(TINY_TIMEOUT, stream.next()).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn probing_should_not_depend_on_the_noise_switch() -> anyhow::Result<()> {
        let (me, _, _, _, graph) = two_loops()?;
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        assert!(!prober.control().noise());
        assert!(timeout(TINY_TIMEOUT * 50, stream.next()).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_focus_should_spend_the_best_share_on_the_exits() -> anyhow::Result<()> {
        let (me, exits, unrelated, graph) = focus_topology()?;
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        prober.control().set_focus(exits.clone());
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        // A pass holds nine focused loops and one unrelated loop, in the configured 90/10 split.
        let offered = loopbacks(&mut stream, exits.len() + 1).await?;

        let focused = offered
            .iter()
            .filter(|path| path.iter().any(|relay| exits.contains(relay)))
            .count();
        let explored = offered.iter().filter(|path| path.contains(&unrelated)).count();

        assert_eq!(focused, exits.len(), "every focused loop must be measured in the pass");
        assert_eq!(explored, 1, "the unrelated loop must keep its exploration share");
        Ok(())
    }

    #[tokio::test]
    async fn focus_on_an_unknown_exit_should_leave_default_probing_intact() -> anyhow::Result<()> {
        let (me, _, b, c, graph) = two_loops()?;
        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        prober.control().set_focus([random_key()]);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let offered = loopbacks(&mut stream, 6).await?;
        let heads: HashSet<_> = offered.iter().filter_map(|path| path.last().copied()).collect();

        assert!(
            heads.contains(&b) && heads.contains(&c),
            "an unknown exit must not skew the default sample"
        );
        Ok(())
    }

    #[tokio::test]
    async fn probe_connected_only_should_skip_peers_observed_down() -> anyhow::Result<()> {
        // `probe_connected_only` excludes peers *observed* to be down. A peer whose connectivity
        // was never observed must still be probed: skipping it would suppress the very probe that
        // would establish whether it is reachable.
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));

        let connected_peer = random_key();
        let unconnected_peer = random_key();
        graph.record_node(connected_peer);
        graph.record_node(unconnected_peer);

        mark_edge_ready(&graph, &me, &connected_peer);
        graph.upsert_edge(&me, &unconnected_peer, |obs| {
            use hopr_api::graph::traits::{EdgeObservableWrite, EdgeWeightType};
            obs.record(EdgeWeightType::Connected(false));
        });

        let cfg = EgressConfig {
            probe_connected_only: true,
            ..fast_cfg()
        };
        let prober = FullNetworkDiscovery::new(me, cfg, graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let destinations: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 50,
            neighbor_destinations(stream).take(3).collect::<Vec<_>>(),
        )
        .await?;

        let unique: HashSet<NodeId> = destinations.iter().cloned().collect();
        assert_eq!(unique.len(), 1, "only one peer should be probed");
        assert!(
            unique.contains(&NodeId::from(connected_peer)),
            "only the connected peer should be probed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn probe_connected_only_disabled_should_probe_all_peers() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));

        let connected_peer = random_key();
        let unconnected_peer = random_key();
        graph.record_node(connected_peer);
        graph.record_node(unconnected_peer);

        mark_edge_ready(&graph, &me, &connected_peer);

        let prober = FullNetworkDiscovery::new(me, fast_cfg(), graph);
        let stream = ProbingTrafficGeneration::build(&prober);
        pin_mut!(stream);

        let destinations: Vec<NodeId> = timeout(
            TINY_TIMEOUT * 50,
            neighbor_destinations(stream).take(4).collect::<Vec<_>>(),
        )
        .await?;

        let unique: HashSet<NodeId> = destinations.iter().cloned().collect();
        let expected: HashSet<NodeId> = [connected_peer, unconnected_peer]
            .into_iter()
            .map(NodeId::from)
            .collect();
        assert_eq!(
            unique, expected,
            "both peers should be probed when probe_connected_only is false"
        );
        Ok(())
    }

    #[test]
    fn loopback_routing_should_reject_full_path_with_me() -> anyhow::Result<()> {
        // Verify that loopback_routing rejects paths that are too long for BoundedVec.
        // simple_loopback_to_self returns [a, b, me] (no leading me); after
        // strip_loopback_endpoints this becomes [a, b], which is the correct input.
        let me = random_key();
        let a = random_key();
        let b = random_key();
        let me_node = NodeId::Offchain(me);

        // Path with too many elements: [a, b, c, me] — 4 elements exceeds BoundedVec<3>.
        let c = random_key();
        let oversized_path = vec![a, b, c, me];
        assert!(
            loopback_routing(me_node, oversized_path).is_none(),
            "path [a, b, c, me] should exceed BoundedVec<3> and return None"
        );

        // Stripped path (intermediates only): [a, b]
        let stripped_path = vec![a, b];
        assert!(
            loopback_routing(me_node, stripped_path).is_some(),
            "intermediates-only path should be routable"
        );
        Ok(())
    }

    #[tokio::test]
    async fn neighbor_recheck_age_should_measure_immediate_probe_freshness_despite_loopback_credits()
    -> anyhow::Result<()> {
        let me = random_key();
        let peer = random_key();
        let graph = Arc::new(ChannelGraph::new(me));

        // Establish stable immediate probe outcomes on `me -> peer`.
        mark_edge_ready(&graph, &me, &peer);
        graph.upsert_edge(&me, &peer, |obs| {
            for _ in 0..5 {
                obs.record(hopr_api::graph::traits::EdgeWeightType::Immediate(Ok(
                    Duration::from_millis(20),
                )));
            }
        });

        let cfg = EgressConfig {
            neighbor_recheck_age: Some(Duration::from_millis(25)),
            ..fast_cfg()
        };
        let mut prober = NeighborProber {
            me,
            cfg,
            graph: graph.clone(),
            samples: NeighborSamples::default(),
        };

        // Wait past `neighbor_recheck_age` while continuing intermediate loopback updates on `me -> peer`.
        tokio::time::sleep(Duration::from_millis(35)).await;
        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(hopr_api::graph::traits::EdgeWeightType::Intermediate(Ok(
                Duration::from_millis(25),
            )));
        });

        // Immediate probe freshness must still detect the peer as stale and re-queue it.
        assert_eq!(
            prober.next().await,
            Some(peer),
            "intermediate loopback updates must not mask stale immediate neighbor probes"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_sample_that_ran_out_should_be_refreshed_before_a_random_readd() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let peers: Vec<_> = (0..8).map(|_| random_key()).collect();
        for peer in &peers {
            graph.record_node(*peer);
            mark_edge_ready(&graph, &me, peer);
            record_probes(&graph, &me, peer, fast_cfg().stable_samples, 0);
            // Distinct probe times: the order they went stale in is the order they were recorded.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // No age limit yet: the first pull cannot see a stale peer, however late it is scheduled.
        let cfg = EgressConfig {
            readd_probability: 1.0,
            neighbor_recheck_age: None,
            ..fast_cfg()
        };
        let mut prober = NeighborProber {
            me,
            cfg,
            graph: graph.clone(),
            samples: NeighborSamples::default(),
        };

        // Nothing is stale yet: the first pull caches the measured peers and re-adds one of them.
        assert!(prober.next().await.is_some(), "the re-add fires at probability 1");

        // Every peer is older than this limit by construction, and the order they went stale in is fixed.
        tokio::time::sleep(Duration::from_millis(10)).await;
        prober.cfg.neighbor_recheck_age = Some(Duration::from_millis(1));

        let mut offered = Vec::new();
        for _ in 0..3 {
            offered.push(prober.next().await.context("a stale peer must be offered")?);
        }
        assert_eq!(
            offered,
            peers[..3].to_vec(),
            "stale peers must be offered oldest first, not drawn at random from the cached measured list"
        );
        Ok(())
    }

    #[test]
    fn a_zero_ack_rate_should_not_hide_an_unfunded_channel_on_a_carried_route() -> anyhow::Result<()> {
        use hopr_api::graph::traits::{Balance, EdgeObservableWrite, EdgeWeightType};

        let build = |funded: bool| -> anyhow::Result<(LoopbackProber<Arc<ChannelGraph>>, ProbeRouting)> {
            let me = random_key();
            let graph = Arc::new(ChannelGraph::new(me));
            let (a, b) = (random_key(), random_key());
            for (src, dst) in [(me, a), (a, b), (b, me)] {
                mark_edge_ready(&graph, &src, &dst);
            }
            // The first edge acknowledges nothing: its value reaches exactly zero.
            graph.upsert_edge(&me, &a, |obs| {
                obs.record(EdgeWeightType::ImmediateProtocolConformance {
                    num_packets: 10,
                    num_acks: 0,
                });
            });
            if !funded {
                graph.upsert_edge(&a, &b, |obs| {
                    obs.record(EdgeWeightType::Balance(Some(Balance::from(0u64))))
                });
            }
            graph.upsert_edge(&b, &me, |obs| {
                obs.record(EdgeWeightType::SurbRoundTrips {
                    expected: 50,
                    observed: 0,
                });
            });
            let control = EgressControl::default();
            let prober = LoopbackProber {
                me,
                cfg: fast_cfg(),
                graph,
                pass: LoopbackPass::default(),
                coverage: control.coverage_counters(),
                wake_generation: control.wake_generation_handle(),
                recently_probed: HashSet::new(),
            };
            let routing = loopback_routing(me.into(), vec![a, b]).context("routable loop")?;
            Ok((prober, ProbeRouting::Looping((routing, [1; 5]))))
        };

        let (prober, route) = build(true)?;
        assert!(
            prober.carried_anomaly_is_valid(&route),
            "a funded loop with a zero ack rate stays eligible for recovery probes"
        );
        let (prober, route) = build(false)?;
        assert!(
            !prober.carried_anomaly_is_valid(&route),
            "a zero ack rate upstream must not erase the funding failure of a later channel"
        );
        Ok(())
    }

    #[test]
    fn a_wake_should_keep_an_already_offered_anomalous_loop_in_a_large_graph() -> anyhow::Result<()> {
        // Far more loops than one bounded sample holds, so a rebuild cannot be relied on to rediscover one.
        let (me, _heads, graph) = disjoint_loops(LOOPBACK_SAMPLE * 15)?;
        let control = EgressControl::default();
        let mut prober = LoopbackProber {
            me,
            cfg: fast_cfg(),
            graph: graph.clone(),
            pass: LoopbackPass::default(),
            coverage: control.coverage_counters(),
            wake_generation: control.wake_generation_handle(),
            recently_probed: HashSet::new(),
        };
        let state = control.subscribe().borrow().clone();

        let offered = prober.next(&state).context("first loopback")?;
        let path = loopback_path(&offered).context("a loopback")?;
        graph.upsert_edge(&path[0], &path[1], |obs| {
            obs.record(hopr_api::graph::traits::EdgeWeightType::SurbRoundTrips {
                expected: 50,
                observed: 0,
            });
        });
        control.wake_probing();

        let next = prober.next(&state).context("urgent loopback")?;
        assert_eq!(
            loopback_path(&next),
            Some(path),
            "the collapsed loop was already offered, and a wake must not lose it to the new sample"
        );
        Ok(())
    }

    #[test]
    fn the_best_cap_should_be_shared_across_the_ordinary_tiers() {
        let candidate = |tag: usize, weight: f64| {
            let routing = DestinationRouting::Forward {
                destination: Box::new(NodeId::Offchain(random_key())),
                pseudonym: None,
                forward_options: RoutingOptions::Hops(0u8.try_into().expect("0 is a valid u8")),
                return_options: None,
            };
            (ProbeRouting::Looping((routing, [tag as u64; 5])), weight)
        };
        let tier = |tags: std::ops::Range<usize>, heavy: usize| {
            let mut tier = TierBuckets::default();
            for tag in tags {
                tier.all.push(candidate(tag, if tag == heavy { 1.0 } else { 1e-9 }));
            }
            tier
        };
        // Best-set membership is read from the budget each tier spends, which no random draw touches: the
        // unmeasured tier takes the only slot, so the measured tier has none left.
        let (_, used_unmeasured) = tier(0..2, 0).into_pass(false, 1, 1.0, &HashSet::new());
        assert_eq!(used_unmeasured, 1, "the unmeasured tier keeps the best slot");
        let (_, used_measured) = tier(10..12, 10).into_pass(false, 1 - used_unmeasured, 1.0, &HashSet::new());
        assert_eq!(
            used_measured, 0,
            "the measured tier must not get a second best slot of its own"
        );

        // Exploration share 1.0 puts a tier's best set after its exploration set, so the unmeasured tier's
        // order is fixed. The measured tier has no best slot left and is all exploration, so its heavy route
        // (weight 1.0 against 1e-9) leads; a measured tier given the full cap would put it last, as its best set.
        let pass = ordinary_passes(tier(0..2, 0), tier(10..12, 10), false, 1, 1.0, &HashSet::new());
        let tags: Vec<_> = pass
            .iter()
            .map(|(route, _)| route_path_id(route).expect("loopback")[0])
            .collect();
        assert_eq!(tags.len(), 4);
        assert_eq!(tags[1], 0, "the unmeasured tier keeps the best slot");
        assert_eq!(
            tags[2..],
            [10, 11],
            "the measured tier must reach its routes through exploration only"
        );
    }

    #[test]
    fn a_focused_route_displaced_by_the_best_cap_should_stay_explorable() {
        let candidate = |tag: usize, weight: f64| {
            let routing = DestinationRouting::Forward {
                destination: Box::new(NodeId::Offchain(random_key())),
                pseudonym: None,
                forward_options: RoutingOptions::Hops(0u8.try_into().expect("0 is a valid u8")),
                return_options: None,
            };
            (ProbeRouting::Looping((routing, [tag as u64; 5])), weight)
        };
        let focused = |tags: std::ops::Range<usize>| {
            let mut tier = TierBuckets::default();
            for tag in tags {
                tier.push_focused(FocusRelevance::Forward, candidate(tag, 1.0));
            }
            tier
        };
        // One best slot, taken by the unmeasured tier: the measured tier's only route is focused, and
        // is in no general sample.
        let pass = ordinary_passes(focused(0..1), focused(10..11), true, 1, 0.5, &HashSet::new());

        let tags: HashSet<_> = pass
            .iter()
            .map(|(route, _)| route_path_id(route).expect("loopback")[0])
            .collect();
        assert_eq!(
            tags,
            HashSet::from([0, 10]),
            "a displaced focused route must still be explored"
        );
    }

    #[test]
    fn wake_probing_should_invalidate_cached_loopback_pass_for_fresh_surb_anomaly() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));

        // Two disjoint measured 2-hop loops: me -> a1 -> a2 -> me and me -> b1 -> b2 -> me.
        let (a1, a2, b1, b2) = (random_key(), random_key(), random_key(), random_key());
        for (src, dst) in [(me, a1), (a1, a2), (a2, me), (me, b1), (b1, b2), (b2, me)] {
            mark_edge_ready(&graph, &src, &dst);
            graph.upsert_edge(&src, &dst, |obs| {
                obs.record(hopr_api::graph::traits::EdgeWeightType::Intermediate(Ok(
                    Duration::from_millis(25),
                )));
            });
        }

        let control = EgressControl::default();
        let mut prober = LoopbackProber {
            me,
            cfg: fast_cfg(),
            graph: graph.clone(),
            pass: LoopbackPass::default(),
            coverage: control.coverage_counters(),
            wake_generation: control.wake_generation_handle(),
            recently_probed: HashSet::new(),
        };

        // Pull one route so a multi-route cached pass is active and mid-consumption.
        let state = control.subscribe().borrow().clone();
        let first = prober.next(&state).context("expected first loopback")?;
        let first_is_a = loopback_path(&first).is_some_and(|p| p.contains(&a1));

        // Collapse SURB delivery on the ALREADY-CONSUMED loop, then call `wake_probing()`.
        // Ordinary cursor progress would emit the other loop; only pass invalidation can immediately
        // re-emit the already-consumed loop on the next pull.
        let (collapsed_src, collapsed_dst, collapsed_node) = if first_is_a { (a1, a2, a1) } else { (b1, b2, b1) };
        graph.upsert_edge(&collapsed_src, &collapsed_dst, |obs| {
            obs.record(hopr_api::graph::traits::EdgeWeightType::SurbRoundTrips {
                expected: 50,
                observed: 0,
            });
        });
        control.wake_probing();

        // The very next pull must rebuild the pass and immediately probe the collapsed loop.
        let next = prober.next(&state).context("expected urgent anomaly loopback")?;
        let next_covers_collapsed = loopback_path(&next).is_some_and(|p| p.contains(&collapsed_node));
        assert!(
            next_covers_collapsed,
            "wake_probing must invalidate the cached pass so the collapsed loop is probed next"
        );
        Ok(())
    }

    #[test]
    fn stable_loopback_pass_should_not_revalidate_its_remaining_routes_per_probe() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));

        // Four disjoint measured 2-hop loops without SURB evidence: every route stays in the pass.
        let loops: Vec<_> = (0..4).map(|_| (random_key(), random_key())).collect();
        for (x, y) in &loops {
            for (src, dst) in [(me, *x), (*x, *y), (*y, me)] {
                mark_edge_ready(&graph, &src, &dst);
                graph.upsert_edge(&src, &dst, |obs| {
                    obs.record(hopr_api::graph::traits::EdgeWeightType::Intermediate(Ok(
                        Duration::from_millis(25),
                    )));
                });
            }
        }

        let control = EgressControl::default();
        let mut prober = LoopbackProber {
            me,
            cfg: fast_cfg(),
            graph: graph.clone(),
            pass: LoopbackPass::default(),
            coverage: control.coverage_counters(),
            wake_generation: control.wake_generation_handle(),
            recently_probed: HashSet::new(),
        };
        let state = control.subscribe().borrow().clone();
        let validations = || FUNDING_VALIDATIONS.with(std::cell::Cell::get);

        prober.next(&state).context("first loopback")?;
        prober.next(&state).context("second loopback")?;
        assert_eq!(
            validations(),
            0,
            "a pass whose routes acquired no anomaly must advance without validating the routes behind the head"
        );

        // A route behind the head collapses: only now is it validated, and it jumps the queue.
        let tail = prober.pass.paths[prober.pass.cursor + 1].0.clone();
        let tail_path = loopback_path(&tail).context("tail is a loopback")?;
        graph.upsert_edge(&tail_path[0], &tail_path[1], |obs| {
            obs.record(hopr_api::graph::traits::EdgeWeightType::SurbRoundTrips {
                expected: 50,
                observed: 0,
            });
        });
        let next = prober.next(&state).context("anomalous loopback")?;
        assert_eq!(
            loopback_path(&next),
            Some(tail_path),
            "the collapsed route must be probed next"
        );
        assert!(
            validations() > 0,
            "the route that acquired an anomaly must be validated"
        );
        Ok(())
    }

    /// `count` disjoint loops `me -> head -> last -> me`, as (head, last) pairs.
    type LoopPairs = (
        OffchainPublicKey,
        Vec<(OffchainPublicKey, OffchainPublicKey)>,
        Arc<ChannelGraph>,
    );

    fn loop_pairs(count: usize) -> anyhow::Result<LoopPairs> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let mut pairs = Vec::with_capacity(count);
        for _ in 0..count {
            let (head, last) = (random_key(), random_key());
            for node in [head, last] {
                graph.add_node(node);
            }
            for (src, dst) in [(me, head), (head, last), (last, me)] {
                graph.add_edge(&src, &dst)?;
                mark_edge_ready(&graph, &src, &dst);
            }
            pairs.push((head, last));
        }
        Ok((me, pairs, graph))
    }

    fn collapse(graph: &ChannelGraph, src: &OffchainPublicKey, dst: &OffchainPublicKey) {
        graph.upsert_edge(src, dst, |obs| {
            obs.record(hopr_api::graph::traits::EdgeWeightType::SurbRoundTrips {
                expected: 50,
                observed: 0,
            });
        });
    }

    fn loopback_prober(
        me: OffchainPublicKey,
        graph: Arc<ChannelGraph>,
        control: &EgressControl,
    ) -> LoopbackProber<Arc<ChannelGraph>> {
        LoopbackProber {
            me,
            cfg: fast_cfg(),
            graph,
            pass: LoopbackPass::default(),
            coverage: control.coverage_counters(),
            wake_generation: control.wake_generation_handle(),
            recently_probed: HashSet::new(),
        }
    }

    #[test]
    fn a_wake_that_reveals_no_new_anomaly_should_not_restart_the_pass() -> anyhow::Result<()> {
        let (me, pairs, graph) = loop_pairs(2)?;
        collapse(&graph, &pairs[0].0, &pairs[0].1);
        let control = EgressControl::default();
        let mut prober = loopback_prober(me, graph.clone(), &control);
        let state = control.subscribe().borrow().clone();

        let first = prober.next(&state).context("first loopback")?;
        assert_eq!(
            loopback_path(&first),
            Some(vec![pairs[0].0, pairs[0].1]),
            "the anomaly leads"
        );

        // Another zero-delivery report on the same loop, then a wake: nothing newly anomalous.
        collapse(&graph, &pairs[0].0, &pairs[0].1);
        control.wake_probing();

        let next = prober.next(&state).context("second loopback")?;
        assert_eq!(
            loopback_path(&next),
            Some(vec![pairs[1].0, pairs[1].1]),
            "the wake must not send the pass back to the loop it just offered"
        );
        Ok(())
    }

    #[test]
    fn a_wake_should_rebuild_when_a_loop_left_out_of_the_pass_stops_delivering() -> anyhow::Result<()> {
        let (me, pairs, graph) = loop_pairs(4)?;
        // The first loop is fully covered by healthy SURB traffic, so the pass leaves it out.
        let covered = pairs[0];
        record_surb_evidence(&graph, &me, &covered.0);
        record_surb_evidence(&graph, &covered.0, &covered.1);
        record_surb_evidence(&graph, &covered.1, &me);
        let control = EgressControl::default();
        let mut prober = loopback_prober(me, graph.clone(), &control);
        let state = control.subscribe().borrow().clone();

        let first = prober.next(&state).context("first loopback")?;
        assert_ne!(
            loopback_path(&first),
            Some(vec![covered.0, covered.1]),
            "the covered loop is skipped"
        );

        collapse(&graph, &covered.0, &covered.1);
        control.wake_probing();

        let next = prober.next(&state).context("urgent loopback")?;
        assert_eq!(
            loopback_path(&next),
            Some(vec![covered.0, covered.1]),
            "the covered loop that stopped delivering must be probed next"
        );
        Ok(())
    }

    #[test]
    fn a_wake_should_rebuild_when_a_pull_already_saw_a_left_out_loop_collapse() -> anyhow::Result<()> {
        // Five disjoint loops, the first fully covered by healthy SURB traffic and so left out of the pass.
        let (me, pairs, graph) = loop_pairs(5)?;
        let covered = pairs[0];
        record_surb_evidence(&graph, &me, &covered.0);
        record_surb_evidence(&graph, &covered.0, &covered.1);
        record_surb_evidence(&graph, &covered.1, &me);
        let control = EgressControl::default();
        let mut prober = loopback_prober(me, graph.clone(), &control);
        let state = control.subscribe().borrow().clone();

        prober.next(&state).context("first loopback")?;

        collapse(&graph, &covered.0, &covered.1);
        // This pull sees the edge turn, finds no queued route crossing it, and offers an ordinary loop.
        let ordinary = prober.next(&state).context("ordinary loopback")?;
        assert_ne!(loopback_path(&ordinary), Some(vec![covered.0, covered.1]));

        control.wake_probing();
        let next = prober.next(&state).context("urgent loopback")?;
        assert_eq!(
            loopback_path(&next),
            Some(vec![covered.0, covered.1]),
            "a collapse an earlier pull already saw must still turn the wake into a rebuild"
        );
        Ok(())
    }

    #[test]
    fn a_new_collapse_should_keep_its_urgent_slot_against_a_full_set_of_carried_routes() -> anyhow::Result<()> {
        let (me, pairs, graph) = loop_pairs(2)?;
        for (head, last) in &pairs {
            collapse(&graph, head, last);
        }
        let control = EgressControl::default();
        let mut prober = loopback_prober(me, graph, &control);
        let state = control.subscribe().borrow().clone();

        // A full sample of carried routes on the first loop, so heavy that a joint weighted shuffle would
        // put them all ahead of anything freshly sampled.
        let carried = (0..LOOPBACK_SAMPLE)
            .map(|i| {
                let routing = loopback_routing(me.into(), vec![pairs[0].0, pairs[0].1]).context("routable loop")?;
                Ok((ProbeRouting::Looping((routing, [i as u64 + 1; 5])), 1e12))
            })
            .collect::<anyhow::Result<Vec<WeightedRoute>>>()?;
        prober.rebuild_pass(&state, 1, carried);

        assert!(prober.pass.paths.len() <= LOOPBACK_SAMPLE);
        assert!(
            prober
                .pass
                .paths
                .iter()
                .any(|(route, _)| loopback_path(route) == Some(vec![pairs[1].0, pairs[1].1])),
            "the newly sampled collapse must be in the urgent tier"
        );
        Ok(())
    }

    /// `me -> a -> b -> me` with a zero ack rate on the first edge and, when `unfunded`, no balance on `a -> b`.
    fn zero_ack_loop(unfunded: bool) -> anyhow::Result<(LoopbackProber<Arc<ChannelGraph>>, [OffchainPublicKey; 2])> {
        use hopr_api::graph::traits::{Balance, EdgeObservableWrite, EdgeWeightType};

        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let (a, b) = (random_key(), random_key());
        for node in [a, b] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, a), (a, b), (b, me)] {
            graph.add_edge(&src, &dst)?;
            mark_edge_ready(&graph, &src, &dst);
        }
        graph.upsert_edge(&me, &a, |obs| {
            obs.record(EdgeWeightType::ImmediateProtocolConformance {
                num_packets: 10,
                num_acks: 0,
            });
        });
        if unfunded {
            graph.upsert_edge(&a, &b, |obs| {
                obs.record(EdgeWeightType::Balance(Some(Balance::from(0u64))))
            });
        }
        let control = EgressControl::default();
        Ok((loopback_prober(me, graph, &control), [a, b]))
    }

    #[test]
    fn an_unfunded_loop_should_not_be_offered_as_a_fresh_candidate() -> anyhow::Result<()> {
        let control = EgressControl::default();
        let state = control.subscribe().borrow().clone();

        // Fresh selection: the funded loop is weighed and kept, the unfunded one is dropped even though the
        // graph still hands it out.
        let (prober, [a, b]) = zero_ack_loop(false)?;
        let weigh = |prober: &LoopbackProber<Arc<ChannelGraph>>, path| {
            prober.weigh_candidate(path, [1; 5], &state.weights, &mut HashSet::new(), &mut HashMap::new())
        };
        assert!(
            weigh(&prober, vec![a, b, prober.me]).is_some(),
            "a funded loop with a zero ack rate stays eligible"
        );

        let (mut prober, [a, b]) = zero_ack_loop(true)?;
        assert!(
            weigh(&prober, vec![a, b, prober.me]).is_none(),
            "a zero ack rate upstream must not erase the funding failure of a later channel"
        );
        prober.rebuild_pass(&state, 0, Vec::new());
        assert!(
            prober.pass.paths.is_empty(),
            "the rebuilt pass must not queue an unfunded loop"
        );
        Ok(())
    }

    #[test]
    fn a_rebuilt_urgent_tier_should_stay_bounded_by_the_sample() -> anyhow::Result<()> {
        let (me, pairs, graph) = loop_pairs(LOOPBACK_SAMPLE * 3 / 2)?;
        for (head, last) in &pairs {
            collapse(&graph, head, last);
        }
        let control = EgressControl::default();
        let mut prober = loopback_prober(me, graph, &control);
        let state = control.subscribe().borrow().clone();

        prober.next(&state).context("first loopback")?;
        let carried = prober.pass.paths.clone();
        assert_eq!(carried.len(), LOOPBACK_SAMPLE);

        // The carried loops plus a fresh sample that mostly names others.
        prober.rebuild_pass(&state, 1, carried);
        assert!(
            prober.pass.paths.len() <= LOOPBACK_SAMPLE,
            "carried and sampled anomalies together must stay within one sample, got {}",
            prober.pass.paths.len()
        );
        Ok(())
    }

    #[test]
    fn carried_routes_should_count_their_healthy_edges_as_coverage() -> anyhow::Result<()> {
        // Far more loops than one sample holds, so the sample cannot be relied on to name the carried ones.
        let (me, pairs, graph) = loop_pairs(LOOPBACK_SAMPLE * 3)?;
        let carried_pairs = &pairs[..10];
        for (head, last) in carried_pairs {
            record_surb_evidence(&graph, &me, head);
            collapse(&graph, head, last);
            record_surb_evidence(&graph, last, &me);
        }
        let control = EgressControl::default();
        let mut prober = loopback_prober(me, graph, &control);
        let state = control.subscribe().borrow().clone();

        let carried = carried_pairs
            .iter()
            .enumerate()
            .map(|(i, (head, last))| {
                let routing = loopback_routing(me.into(), vec![*head, *last]).context("routable loop")?;
                Ok((ProbeRouting::Looping((routing, [i as u64 + 1; 5])), 1.0))
            })
            .collect::<anyhow::Result<Vec<WeightedRoute>>>()?;
        prober.rebuild_pass(&state, 1, carried);

        for (head, last) in carried_pairs {
            for edge in [(me, *head), (*last, me)] {
                assert!(
                    prober.pass.evidence.contains(&edge),
                    "a carried route's healthy edge must count toward coverage"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_classified_route_should_remember_the_edge_state_it_was_classified_on() -> anyhow::Result<()> {
        let (me, pairs, graph) = loop_pairs(1)?;
        let control = EgressControl::default();
        let prober = loopback_prober(me, graph.clone(), &control);
        let state = control.subscribe().borrow().clone();

        let (path, id) = graph
            .simple_loopback_to_self(2, Some(LOOPBACK_SAMPLE))
            .into_iter()
            .next()
            .context("one loop")?;
        let mut classified = HashMap::new();
        let candidate = prober
            .weigh_candidate(path, id, &state.weights, &mut HashSet::new(), &mut classified)
            .context("an unmeasured loop is kept")?;

        // The edge collapses after the route was classified as ordinary.
        collapse(&graph, &pairs[0].0, &pairs[0].1);

        assert!(
            classified.values().all(|anomalous| !anomalous),
            "the snapshot is what the route was judged on, so the later collapse still reads as a change"
        );
        assert!(prober.route_has_surb_anomaly(&candidate.route.0));
        Ok(())
    }

    #[tokio::test]
    async fn a_queued_stale_peer_probed_meanwhile_should_not_be_offered_again() -> anyhow::Result<()> {
        let me = random_key();
        let graph = Arc::new(ChannelGraph::new(me));
        let peers: Vec<_> = (0..2).map(|_| random_key()).collect();
        for peer in &peers {
            graph.record_node(*peer);
            mark_edge_ready(&graph, &me, peer);
            record_probes(&graph, &me, peer, fast_cfg().stable_samples, 0);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let cfg = EgressConfig {
            neighbor_recheck_age: Some(Duration::from_millis(400)),
            ..fast_cfg()
        };
        let mut prober = NeighborProber {
            me,
            cfg,
            graph: graph.clone(),
            samples: NeighborSamples::default(),
        };

        tokio::time::sleep(Duration::from_millis(450)).await;
        assert_eq!(prober.next().await, Some(peers[0]), "both are stale, the older leads");

        // The offered peer is probed, and so is the second queued one before its turn.
        record_probes(&graph, &me, &peers[0], 1, 0);
        record_probes(&graph, &me, &peers[1], 1, 0);
        assert_eq!(
            prober.next().await,
            None,
            "a peer queued only for its age must be rechecked against its age before it is offered"
        );
        Ok(())
    }
}
