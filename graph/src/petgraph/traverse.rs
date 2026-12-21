use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Instant,
};

use hopr_api::{
    OffchainPublicKey,
    graph::{
        function::EdgeValueFn,
        traits::{EdgeNetworkObservableRead, EdgeObservableRead, ValueFn},
    },
    types::internal::routing::PathId,
};
use petgraph::{
    graph::NodeIndex,
    visit::{EdgeRef, NodeIndexable},
};

use crate::{
    ChannelGraph,
    algorithm::{BranchDecision, EdgeOrder, TargetSet, find_exact_length_paths},
    diagnostics::SearchRecord,
    graph::InnerGraph,
    petgraph::path_id,
};

/// Lowest number of intermediate relay hops used for loopback probing.
///
/// RFC-0010 §4.2.1.2 permits `n = 1`, but then the sole relay sees its predecessor and successor
/// are the same node, identifying the loop and its originator. Excluding it is a local privacy
/// decision, not an RFC requirement.
pub const MIN_LOOPBACK_HOPS: usize = 2;

/// Highest number of intermediate relay hops used for loopback probing.
///
/// Bounded by the packet format: RFC-0004 requires 0–3 hops.
pub const MAX_LOOPBACK_HOPS: usize = hopr_api::types::internal::routing::RoutingOptions::MAX_INTERMEDIATE_HOPS;

/// A shared cost function that computes a cumulative cost from edge observations.
pub(crate) type SharedValueFn<C> = Arc<dyn Fn(C, &crate::Observations, usize) -> C + Send + Sync>;

/// Whether a traversal walks an edge the graph has judged dead (see `Observations::is_starved`).
///
/// Routing leaves such an edge out (RFC-0010 §4.2.3, the active tier). Probing walks it: a returning loop
/// is the only way it can be seen to recover. This is a second place that acts on the verdict next to the
/// value functions in `hopr-api`, which floor a dead edge at `MEASURED_DEAD_FLOOR` instead of excluding it.
/// Both read the same verdict; if either definition of "dead" changes, the other has to follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StarvedEdges {
    Exclude,
    Walk,
}

/// Core path-finding routine that runs [`find_exact_length_paths`] on the inner petgraph.
#[allow(clippy::too_many_arguments)]
pub(crate) fn find_paths<C>(
    inner: &InnerGraph,
    source: NodeIndex,
    destinations: TargetSet<'_>,
    allowed_nodes: Option<&[bool]>,
    length: usize,
    take_count: Option<usize>,
    initial_value: C,
    min_value: Option<C>,
    value_fn: SharedValueFn<C>,
    starved: StarvedEdges,
    edge_penalty: f64,
    search: &mut SearchRecord,
) -> Vec<(Vec<OffchainPublicKey>, PathId, C)>
where
    C: Clone + PartialOrd,
{
    // A path of `length` edges spans `length + 1` nodes including the source, all of which must fit in a `PathId`.
    // Bail out before the DFS rather than collect paths that the conversion below would discard.
    if length == 0 || length >= PathId::default().len() {
        return Default::default();
    }

    let now = Instant::now();

    let selection_id = search.selection_id;
    let search_id = search.search_id;
    let phase = search.phase;
    let diagnostics = RefCell::new(search);
    let evaluation = Cell::new(0u64);
    let edge_order = match starved {
        StarvedEdges::Walk => EdgeOrder::Uniform,
        StarvedEdges::Exclude => EdgeOrder::Weighted(move |w: &crate::Observations| {
            let base = w.score_at(now).unwrap_or(edge_penalty);
            let health = w.health().unwrap_or(1.0);
            let s = (base * health).max(1e-3);
            s * s
        }),
    };
    let raw_paths = find_exact_length_paths(
        &inner.graph,
        &inner.weights,
        |from, to| inner.find_edge(from, to),
        source,
        destinations,
        None,
        allowed_nodes,
        length,
        take_count,
        initial_value,
        min_value,
        |c, w, i, from, to| {
            evaluation.set(evaluation.get().saturating_add(1));
            if tracing::enabled!(tracing::Level::TRACE) {
                let edge_evaluation_id = evaluation.get();
                let span = tracing::trace_span!("graph.edge_value", selection_id, search_id, phase, edge_evaluation_id,
                    edge_index=i, source=%inner.graph[from], destination=%inner.graph[to]);
                let _entered = span.enter();
                value_fn(c, w, i)
            } else {
                value_fn(c, w, i)
            }
        },
        // A starved edge is what probing must still reach, so only routing leaves it out.
        move |w| starved == StarvedEdges::Walk || !w.is_starved_at(now),
        |_, _| true,
        edge_order,
        |visited, edge_src, edge_dst, edge_weight, reason| {
            let mut search = diagnostics.borrow_mut();
            match reason {
                BranchDecision::Cycle => search.cycles_skipped += 1,
                BranchDecision::Excluded => search.excluded_skipped += 1,
                BranchDecision::BelowMinimum => search.below_minimum += 1,
                BranchDecision::TargetTooEarly => search.target_too_early += 1,
                BranchDecision::DepthLimit => search.depth_limited += 1,
            }
            let rejection = match reason {
                BranchDecision::BelowMinimum => Some("value_below_minimum"),
                BranchDecision::TargetTooEarly => Some("target_reached_before_requested_length"),
                BranchDecision::DepthLimit => Some("requested_length_exhausted_before_target"),
                _ => None,
            };
            if rejection.is_some()
                && (search.rejected_edge.is_none()
                    || (reason == BranchDecision::BelowMinimum && search.rejected_reason != rejection))
            {
                let mut prefix = [0; 5];
                for (i, index) in visited.iter().copied().chain(Some(edge_dst)).take(5).enumerate() {
                    prefix[i] = path_id::encode(&inner.graph[index]);
                }
                search.rejected_prefix = Some(prefix);
                search.rejected_prefix_nodes = Some(
                    visited
                        .iter()
                        .copied()
                        .chain(Some(edge_dst))
                        .take(5)
                        .map(|index| inner.graph[index].to_string())
                        .collect(),
                );
                search.rejected_reason = rejection;
                search.rejected_evaluation_id = (reason == BranchDecision::BelowMinimum).then(|| evaluation.get());
                search.rejected_prefix_truncated = visited.len() + 1 > prefix.len();
                search.rejected_edge = Some(super::diagnostics::present(inner, edge_src, edge_dst, edge_weight));
            }
            search.rejected_examples_omitted = search
                .below_minimum
                .saturating_add(search.target_too_early)
                .saturating_add(search.depth_limited)
                .saturating_sub(u64::from(search.rejected_edge.is_some()));
            // Branch observations are emitted only when TRACE survives static/runtime filters.
            if tracing::enabled!(tracing::Level::TRACE) {
                let observation = super::diagnostics::present(inner, edge_src, edge_dst, edge_weight);
                let mut prefix = [0; 5];
                for (i, index) in visited.iter().copied().chain(Some(edge_dst)).take(5).enumerate() {
                    prefix[i] = path_id::encode(&inner.graph[index]);
                }
                tracing::trace!(
                    event = "graph_branch_decision",
                    selection_id,
                    search_id,
                    phase,
                    edge_evaluation_id = (reason == BranchDecision::BelowMinimum).then(|| evaluation.get()),
                    ?prefix,
                    prefix_truncated = visited.len() + 1 > prefix.len(),
                    ?reason,
                    depth = visited.len(),
                    ?observation,
                    "graph branch was not eligible at this stage"
                );
            }
        },
    );

    raw_paths
        .into_iter()
        .filter_map(|(node_indices, final_cost)| {
            // Build the PathId along the path. Slots are key-derived via `path_id::encode`, so no
            // slot can collide with the reserved padding value `0` (RFC-0010 §4.3.3). The length comes
            // from the type rather than being restated here.
            let mut path_id: PathId = Default::default();
            for (i, &node_idx) in node_indices.iter().enumerate() {
                if i >= path_id.len() {
                    return None;
                }
                // Slots are key-derived, so a node removed mid-flight can never be confused with
                // whichever node petgraph moves into its index.
                path_id[i] = path_id::encode(&inner.graph[node_idx]);
            }

            // Convert node indices to public keys; strip `source` (first element).
            // path_id retains all indices including source for stable caching.
            let nodes: Vec<OffchainPublicKey> = node_indices.iter().skip(1).map(|&v| inner.graph[v]).collect();
            // After stripping source: intermediates + destination = length nodes.
            // `simple_paths` additionally pops the destination; the others return as-is.
            if nodes.len() != length {
                return None;
            }
            tracing::trace!(
                event = "graph_candidate",
                selection_id,
                search_id,
                phase,
                ?path_id,
                ?nodes,
                "graph traversal candidate returned to selector"
            );
            Some((nodes, path_id, final_cost))
        })
        .collect()
}

impl hopr_api::graph::NetworkGraphTraverse for ChannelGraph {
    type NodeId = OffchainPublicKey;
    type Observed = crate::Observations;

    fn simple_paths<C: ValueFn<Weight = Self::Observed>>(
        &self,
        source: &Self::NodeId,
        destination: &Self::NodeId,
        length: usize,
        take_count: Option<usize>,
        value_fn: C,
    ) -> Vec<(Vec<Self::NodeId>, PathId, C::Value)> {
        let started = Instant::now();
        let mut search = self.begin_search(
            "point_to_point",
            source,
            Some(destination),
            length,
            take_count,
            std::any::type_name::<C>(),
        );
        let span = tracing::trace_span!("graph.simple_paths", selection_id=search.selection_id, search_id=search.search_id, phase=search.phase, source=%search.source, destination=%destination, length=search.length, take_count=?take_count, returned_count=tracing::field::Empty, elapsed_us=tracing::field::Empty, reason=tracing::field::Empty);
        let _entered = span.enter();
        let paths: Vec<_> = (|| {
            if length == 0 {
                search.outcome = "invalid_length";
                return Default::default();
            }
            if take_count == Some(0) {
                search.outcome = "zero_limit";
                return Default::default();
            }

            let inner = self.inner.read();
            let Some(start) = inner.indices.get_by_left(source) else {
                search.outcome = "source_missing";
                return Default::default();
            };
            let Some(end) = inner.indices.get_by_left(destination) else {
                search.outcome = "destination_missing";
                return Default::default();
            };
            let end_idx = *end;

            // find_paths returns [intermediates…, destination]; pop destination since caller
            // supplies it as an explicit input argument and it must not repeat in the path body.
            find_paths(
                &inner,
                *start,
                TargetSet::Single(end_idx),
                None,
                length,
                take_count,
                value_fn.initial_value(),
                value_fn.min_value(),
                value_fn.into_value_fn(),
                StarvedEdges::Exclude,
                self.edge_penalty,
                &mut search,
            )
            .into_iter()
            .map(|(mut nodes, path_id, cost)| {
                nodes.pop(); // strip destination — caller already knows it
                (nodes, path_id, cost)
            })
            .collect()
        })();
        self.finish_search(
            search,
            started,
            Some(&span),
            paths.len(),
            paths.first().map(|p| (p.0.as_slice(), p.1)),
            Some(destination),
            take_count,
        );
        paths
    }

    fn simple_paths_from<C: ValueFn<Weight = Self::Observed>>(
        &self,
        source: &Self::NodeId,
        length: usize,
        take_count: Option<usize>,
        value_fn: C,
    ) -> Vec<(Vec<Self::NodeId>, PathId, C::Value)> {
        let started = Instant::now();
        let mut search = self.begin_search(
            "any_destination",
            source,
            None,
            length,
            take_count,
            std::any::type_name::<C>(),
        );
        let span = tracing::trace_span!("graph.simple_paths_from", selection_id=search.selection_id, search_id=search.search_id, phase=search.phase, source=%search.source, destination=?search.destination, length=search.length, take_count=?take_count, returned_count=tracing::field::Empty, elapsed_us=tracing::field::Empty, reason=tracing::field::Empty);
        let _entered = span.enter();
        let paths: Vec<_> = (|| {
            if length == 0 {
                search.outcome = "invalid_length";
                return Default::default();
            }
            if take_count == Some(0) {
                search.outcome = "zero_limit";
                return Default::default();
            }

            let inner = self.inner.read();
            let Some(start) = inner.indices.get_by_left(source) else {
                search.outcome = "source_missing";
                return Default::default();
            };

            find_paths(
                &inner,
                *start,
                TargetSet::AnyExcept(*start),
                None,
                length,
                take_count,
                value_fn.initial_value(),
                value_fn.min_value(),
                value_fn.into_value_fn(),
                StarvedEdges::Exclude,
                self.edge_penalty,
                &mut search,
            )
        })();
        self.finish_search(
            search,
            started,
            Some(&span),
            paths.len(),
            paths.first().map(|p| (p.0.as_slice(), p.1)),
            None,
            take_count,
        );
        paths
    }

    /// Generates loopback paths of exactly `hops` intermediate relay nodes.
    ///
    /// NOTE: `hops` counts relay nodes, **not edges** — the closed loop has `hops + 1` edges, since
    /// the closing edge is appended after path-finding.
    ///
    /// Requests outside [`MIN_LOOPBACK_HOPS`]`..=`[`MAX_LOOPBACK_HOPS`] yield no paths.
    fn simple_loopback_to_self(&self, hops: usize, take_count: Option<usize>) -> Vec<(Vec<Self::NodeId>, PathId)> {
        let started = Instant::now();
        let mut search = self.begin_search(
            "loopback",
            &self.me,
            Some(&self.me),
            hops.saturating_add(1),
            take_count,
            "loopback_edge_value",
        );
        let span = tracing::trace_span!("graph.simple_loopback_to_self", hops, selection_id=search.selection_id, search_id=search.search_id, phase=search.phase, source=%search.source, destination=?search.destination, length=search.length, take_count=?take_count, returned_count=tracing::field::Empty, elapsed_us=tracing::field::Empty, reason=tracing::field::Empty);
        let _entered = span.enter();
        let paths: Vec<_> = (|| {
            if (MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&hops) && take_count == Some(0) {
                search.outcome = "zero_limit";
                return vec![];
            }
            if (MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&hops) {
                let inner = self.inner.read();

                if let Some(me_idx) = inner.indices.get_by_left(&self.me) {
                    // The candidate set holds the *last* node before the appended closing `me`, so the
                    // edge that matters is `neighbor → me`, not `me → neighbor`. Since
                    // `MIN_LOOPBACK_HOPS` is 2, the destination is never the first hop, and the
                    // outgoing edge plays no part in the emitted loop. `resolve_loopback_edges` rejects
                    // a probe whose closing edge is absent, so requiring the incoming edge here is what
                    // keeps the probe attributable. A successful neighbor probe upserts both
                    // directions, so this excludes nothing that has actually been reached.
                    let connected_neighbors = closing_neighbors_mask(&inner, *me_idx);

                    // Deliberately more permissive than data path selection: probes still walk starved edges
                    // so they can be seen to recover. RFC-0010 §4.2.1.4 wants
                    // low-scoring edges probed *more* urgently; applying the production `min_ack_rate`
                    // here would instead prune them, so they would stop being probed, never be
                    // resampled, and stay excluded permanently.
                    let value_fn = EdgeValueFn::forward_without_self_loopback(
                        // The closing edge back to `me` is appended after path-finding.
                        std::num::NonZeroUsize::new(hops + 1).expect("hop range is non-zero"),
                        self.edge_penalty,
                        0.0,
                        // Whatever the producer last pushed; `None` until the first price is seen.
                        hopr_api::graph::NetworkGraphView::ticket_face_value(self),
                    );

                    return find_paths(
                        &inner,
                        *me_idx,
                        TargetSet::Mask(&connected_neighbors),
                        None,
                        hops,
                        take_count,
                        value_fn.initial_value(),
                        value_fn.min_value(),
                        value_fn.into_value_fn(),
                        StarvedEdges::Walk,
                        self.edge_penalty,
                        &mut search,
                    )
                    .into_iter()
                    .filter_map(|(mut a, mut b, _c)| {
                        // find_paths already strips the leading `me` (source), so `a` is
                        // [intermediates…, connected_neighbor]. Append `me` to close the loopback;
                        // this is the only sanctioned position where `me` appears as a "destination".
                        //
                        // b is filled by find_paths BEFORE skip(1), so b[0] = me_idx and
                        // b[1..=path_node_count] = path nodes. Closing me goes at b[path_node_count + 1].
                        //
                        // The hop range above guarantees the slot exists. Without the closing marker
                        // the PathId cannot be resolved back to a loop, so drop rather than emit it.
                        let path_node_count = a.len();
                        debug_assert!(
                            path_node_count + 1 < b.len(),
                            "loopback of {path_node_count} hops has no PathId slot for the closing node"
                        );
                        if path_node_count + 1 >= b.len() {
                            tracing::warn!(
                                hops = path_node_count,
                                "loopback path has no PathId slot for the closing node, dropping"
                            );
                            return None;
                        }
                        b[path_node_count + 1] = path_id::encode(&self.me);
                        a.push(self.me);
                        Some((a, b))
                    })
                    .collect();
                };
            }

            search.outcome = if !(MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&hops) {
                "invalid_hops"
            } else {
                "source_missing"
            };
            vec![]
        })();
        self.finish_search(
            search,
            started,
            Some(&span),
            paths.len(),
            paths.first().map(|p| (p.0.as_slice(), p.1)),
            None,
            take_count,
        );
        paths
    }
}

impl ChannelGraph {
    /// Finalizes a traversal's [`SearchRecord`], updates its tracing span if one was entered, and
    /// records the completed search into the diagnostics journal.
    #[allow(clippy::too_many_arguments)]
    fn finish_search(
        &self,
        mut search: SearchRecord,
        started: Instant,
        span: Option<&tracing::Span>,
        returned_count: usize,
        first_path: Option<(&[OffchainPublicKey], PathId)>,
        append_destination: Option<&OffchainPublicKey>,
        take_count: Option<usize>,
    ) {
        search.returned_path = first_path.map(|(_, path_id)| path_id);
        search.returned_path_nodes = first_path.map(|(nodes, _)| {
            std::iter::once(search.source.clone())
                .chain(nodes.iter().map(ToString::to_string))
                .take(5)
                .collect()
        });
        if let Some(dest) = append_destination
            && let Some(nodes) = &mut search.returned_path_nodes
            && nodes.len() < 5
        {
            nodes.push(dest.to_string());
        }
        search.returned_paths_omitted = returned_count.saturating_sub(1);
        if take_count == Some(0) && search.outcome == "no_eligible_paths" {
            search.outcome = "zero_limit";
        }
        let elapsed = started.elapsed();
        if let Some(span) = span {
            let elapsed_us = elapsed.as_micros().min(u64::MAX as u128) as u64;
            let reason = if returned_count == 0 {
                search.outcome
            } else {
                "completed"
            };
            span.record("returned_count", returned_count as u64)
                .record("elapsed_us", elapsed_us)
                .record("reason", reason);
            tracing::trace!(
                event = "graph_traversal_completed",
                returned_count,
                elapsed_us,
                reason,
                "graph traversal completed"
            );
        }
        self.searches.record(search, returned_count, elapsed);
    }

    fn begin_search(
        &self,
        kind: &'static str,
        source: &OffchainPublicKey,
        destination: Option<&OffchainPublicKey>,
        length: usize,
        take_count: Option<usize>,
        value_function: &'static str,
    ) -> SearchRecord {
        let context = crate::correlation::current_search_context().unwrap_or_else(|| {
            crate::correlation::SearchContext::new(crate::correlation::next_selection_id(), "unspecified")
        });
        SearchRecord {
            selection_id: context.selection_id,
            search_id: context.search_id,
            phase: context.phase,
            kind,
            direction: if matches!(kind, "loopback" | "focused_loopback") {
                "loopback"
            } else if *source == self.me {
                "forward"
            } else if destination == Some(&self.me) {
                "return"
            } else {
                "other"
            },
            source: source.to_string(),
            destination: destination.map(ToString::to_string),
            length,
            take_count,
            value_function,
            graph_ticket_face_value: hopr_api::graph::NetworkGraphView::ticket_face_value(self).map(|v| v.to_string()),
            graph_min_ack_rate: self.min_ack_rate,
            graph_edge_penalty: self.edge_penalty,
            outcome: "no_eligible_paths",
            returned: 0,
            limit_reached: false,
            cycles_skipped: 0,
            excluded_skipped: 0,
            below_minimum: 0,
            target_too_early: 0,
            depth_limited: 0,
            rejected_prefix: None,
            rejected_prefix_nodes: None,
            rejected_reason: None,
            rejected_evaluation_id: None,
            rejected_examples_omitted: 0,
            rejected_prefix_truncated: false,
            rejected_edge: None,
            returned_path: None,
            returned_path_nodes: None,
            returned_paths_omitted: 0,
            elapsed_us: 0,
            recorded_at_ms: 0,
            occurrences: 1,
        }
    }
}

/// Dense mask of nodes that can close a loopback at `me`: those with an edge to `me` not known to be down.
///
/// The closing edge must exist; its connectivity must merely not be known to be down. Excluding an
/// unchecked neighbour would stop it being probed, which is what would keep it unchecked.
fn closing_neighbors_mask(inner: &InnerGraph, me: NodeIndex) -> Vec<bool> {
    let mut mask = vec![false; inner.graph.node_bound()];
    for edge in inner.graph.edges_directed(me, petgraph::Direction::Incoming) {
        if inner
            .weights
            .get(edge.id().index())
            .and_then(|w| w.immediate_qos())
            .and_then(|imm| imm.is_connected())
            != Some(false)
        {
            mask[edge.source().index()] = true;
        }
    }
    mask
}

/// Loopback probe generation steered towards chosen exits.
///
/// Lets a caller that knows which exits it will use probe the subgraph around them, instead of
/// sampling every loop in the network. An exit is the final hop of a data path, so it needs no
/// channel: neither a channel into it nor an `exit → me` closing edge is required.
///
/// Every other edge of a returned loop, like those of `simple_loopback_to_self`, must have a
/// funding channel; only the closing `last relay → me` edge is exempt.
#[auto_impl::auto_impl(Arc)]
pub trait FocusedLoopback {
    /// Generates loopback paths of exactly `hops` relays around `exits`, each ranked by [`FocusRelevance`].
    ///
    /// The search runs on the subgraph around the exits' forward and return paths, so loops elsewhere
    /// in the network do not appear. `take_count` bounds the result after ranking: loops whose first relay is
    /// itself an exit-set member -- the only kind that crosses that member's own entry edge from `me` -- are
    /// fairly interleaved with every other loop, so each group keeps at least half of `take_count` (rounded
    /// in the crossing group's favor) rather than one crowding the other out regardless of its size; forward
    /// loops lead return loops within each group. The search lists at most ten times `take_count` loops before
    /// ranking, so in a neighborhood with more loops than that a focused loop may be left out even when fewer
    /// than `take_count` are returned. Every edge of the loop except
    /// the closing `last relay → me` edge follows `simple_loopback_to_self`: the first edge must be connected and
    /// its channel balance must fund the rest of the path, every later one must have a funding channel, and the
    /// closing edge must exist and not be known to be down.
    ///
    /// Requests outside [`MIN_LOOPBACK_HOPS`]`..=`[`MAX_LOOPBACK_HOPS`], unknown exits and an empty
    /// `exits` set yield nothing.
    fn focused_loopback(
        &self,
        hops: usize,
        take_count: Option<usize>,
        exits: &HashSet<OffchainPublicKey>,
    ) -> Vec<(Vec<OffchainPublicKey>, PathId, FocusRelevance)>;

    /// Peers other than `me` with at least one intermediate edge currently showing a SURB
    /// anomaly -- a live collapse or severely degraded delivery
    /// ([`TransportIntermediates::has_surb_anomaly`](crate::weight::TransportIntermediates::has_surb_anomaly)) --
    /// deduped.
    ///
    /// The peer attributed to an anomalous edge is its destination, except for an edge closing
    /// into `me` (a SURB round-trip report stamps every edge of the loop it crossed, closing
    /// edge included), where the source is used instead: `me` is never a loopback target, but the
    /// closing relay is exactly the peer a forced loopback would confirm.
    ///
    /// Lets a caller force a confirming loopback through a relay that stopped getting real
    /// traffic once its edge was scored down, instead of waiting indefinitely for one.
    ///
    /// Defaults to empty so adding this method does not break other implementors of this trait.
    fn surb_anomalous_peers(&self) -> Vec<OffchainPublicKey> {
        Vec::new()
    }
}

/// Most edges a path can have: [`MAX_LOOPBACK_HOPS`] relays plus the final hop.
const MAX_PATH_EDGES: usize = MAX_LOOPBACK_HOPS + 1;

/// How far around the exits' paths a focused loop may stray, in edges.
///
/// Loops need relays beyond the paths themselves: a closing relay for a forward prefix, or an entry
/// relay before a return component. Two steps cover every loop of up to three relays.
const FOCUS_RADIUS: usize = 2;

/// Loops one focused search enumerates before ranking, per loop the caller asks for. It bounds the work only; the
/// caller's `take_count` bounds the result.
const FOCUS_SEARCH_FACTOR: usize = 10;

/// How a loop relates to the exits it was focused on, ordered by how much it is worth probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FocusRelevance {
    /// The loop measures an edge of a return path from an exit back to `me`, at most [`MAX_LOOPBACK_HOPS`] relays long.
    Return,
    /// The loop's leading relays form a path to an exit: one of them has an edge into it.
    Forward,
}

/// Unreached sentinel for dense `NodeIndex` BFS distance tables.
const UNREACHED: u8 = u8::MAX;

/// Edge distances from `sources` along `direction`, up to [`MAX_PATH_EDGES`].
///
/// Stored as a dense `Vec<u8>` indexed by `NodeIndex::index()` instead of a `HashMap` to avoid
/// cryptographic hashing during BFS. `avoid` is reached but not expanded, since no path passes
/// through `me`.
fn distances(
    inner: &InnerGraph,
    sources: impl IntoIterator<Item = NodeIndex>,
    direction: petgraph::Direction,
    avoid: Option<NodeIndex>,
) -> Vec<u8> {
    let bound = inner.graph.node_bound();
    let mut dist = vec![UNREACHED; bound];
    let mut queue: VecDeque<NodeIndex> = VecDeque::new();

    for source in sources {
        let idx = source.index();
        if idx < bound && dist[idx] == UNREACHED {
            dist[idx] = 0;
            queue.push_back(source);
        }
    }

    while let Some(node) = queue.pop_front() {
        let reached = dist[node.index()];
        if usize::from(reached) >= MAX_PATH_EDGES || Some(node) == avoid {
            continue;
        }
        let next_dist = reached + 1;
        for next in inner.graph.neighbors_directed(node, direction) {
            let slot = &mut dist[next.index()];
            if *slot == UNREACHED {
                *slot = next_dist;
                queue.push_back(next);
            }
        }
    }
    dist
}

/// What links the exits to `me`: dense BFS distance tables for return edges and forward relays.
struct FocusPaths {
    from_exits: Vec<u8>,
    to_me: Vec<u8>,
    from_me: Vec<u8>,
    to_exits: Vec<u8>,
}

impl FocusPaths {
    fn new(inner: &InnerGraph, me: NodeIndex, exits: &[NodeIndex]) -> Self {
        use petgraph::Direction::{Incoming, Outgoing};

        let from_exits = distances(inner, exits.iter().copied(), Outgoing, Some(me));
        let to_me = distances(inner, [me], Incoming, None);
        let from_me = distances(inner, [me], Outgoing, None);
        let to_exits = distances(inner, exits.iter().copied(), Incoming, Some(me));

        Self {
            from_exits,
            to_me,
            from_me,
            to_exits,
        }
    }

    /// Whether directed edge `u -> v` lies on some return path from an exit to `me` of at most
    /// [`MAX_PATH_EDGES`] edges (`u != me`).
    #[inline]
    fn is_return_edge(&self, u: NodeIndex, v: NodeIndex, me: NodeIndex) -> bool {
        if u == me {
            return false;
        }
        let reached = self.from_exits.get(u.index()).copied().unwrap_or(UNREACHED);
        let left = self.to_me.get(v.index()).copied().unwrap_or(UNREACHED);
        reached != UNREACHED && left != UNREACHED && usize::from(reached) + 1 + usize::from(left) <= MAX_PATH_EDGES
    }

    /// Dense mask of the paths plus everything within [`FOCUS_RADIUS`] of them. `me` is kept but
    /// never grown from.
    fn neighborhood_mask(&self, inner: &InnerGraph, me: NodeIndex, exits: &[NodeIndex]) -> Vec<bool> {
        let bound = inner.graph.node_bound();
        let mut in_set = vec![false; bound];
        let mut frontier: Vec<NodeIndex> = Vec::new();

        let mut add = |node: NodeIndex| {
            let idx = node.index();
            if idx < bound && !in_set[idx] {
                in_set[idx] = true;
                if node != me {
                    frontier.push(node);
                }
            }
        };

        add(me);
        for &exit in exits {
            add(exit);
        }

        // Seed forward relays (`from_me[x] + to_exits[x] <= MAX_PATH_EDGES`) and return-path
        // vertices (`from_exits[x] + to_me[x] <= MAX_PATH_EDGES`). Every endpoint of a return edge
        // `(u, v)` with `from_exits[u] + 1 + to_me[v] <= MAX_PATH_EDGES` satisfies this bound by
        // shortest-path triangle inequality, avoiding an O(E) edge-pair HashSet construction.
        for idx in 0..bound {
            if idx == me.index() {
                continue;
            }
            let on_forward = self.from_me[idx] != UNREACHED
                && self.to_exits[idx] != UNREACHED
                && usize::from(self.from_me[idx]) + usize::from(self.to_exits[idx]) <= MAX_PATH_EDGES;
            let on_return = self.from_exits[idx] != UNREACHED
                && self.to_me[idx] != UNREACHED
                && usize::from(self.from_exits[idx]) + usize::from(self.to_me[idx]) <= MAX_PATH_EDGES;
            if on_forward || on_return {
                add(NodeIndex::new(idx));
            }
        }

        for _ in 0..FOCUS_RADIUS {
            let mut next_frontier = Vec::new();
            for node in frontier {
                for direction in [petgraph::Direction::Outgoing, petgraph::Direction::Incoming] {
                    for next in inner.graph.neighbors_directed(node, direction) {
                        let idx = next.index();
                        if next != me && idx < bound && !in_set[idx] {
                            in_set[idx] = true;
                            next_frontier.push(next);
                        }
                    }
                }
            }
            frontier = next_frontier;
        }

        in_set
    }
}

impl FocusedLoopback for ChannelGraph {
    fn focused_loopback(
        &self,
        hops: usize,
        take_count: Option<usize>,
        exits: &HashSet<OffchainPublicKey>,
    ) -> Vec<(Vec<OffchainPublicKey>, PathId, FocusRelevance)> {
        let started = Instant::now();
        let mut search = self.begin_search(
            "focused_loopback",
            &self.me,
            Some(&self.me),
            hops.saturating_add(1),
            take_count,
            "unscored",
        );
        let paths: Vec<_> = (|| {
            if !(MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&hops) || exits.is_empty() {
                return vec![];
            }

            let inner = self.inner.read();
            let Some(&me) = inner.indices.get_by_left(&self.me) else {
                return vec![];
            };
            let exit_indices: Vec<NodeIndex> = exits
                .iter()
                .filter_map(|key| inner.indices.get_by_left(key).copied())
                .filter(|idx| *idx != me)
                .collect();
            if exit_indices.is_empty() {
                return vec![];
            }

            let paths = FocusPaths::new(&inner, me, &exit_indices);
            let neighborhood = paths.neighborhood_mask(&inner, me, &exit_indices);
            let mut focused_closing = closing_neighbors_mask(&inner, me);
            let mut any_closing = false;
            for (slot, &in_hood) in focused_closing.iter_mut().zip(&neighborhood) {
                *slot = *slot && in_hood;
                any_closing |= *slot;
            }
            if !any_closing {
                return vec![];
            }
            // Only loops that can actually be sent may be probed: the same value function as
            // `simple_loopback_to_self` rejects an unfunded edge, except for the closing edge back to `me`
            // which is appended after path-finding.
            let value_fn = EdgeValueFn::forward_without_self_loopback(
                std::num::NonZeroUsize::new(hops + 1).expect("hop range is non-zero"),
                self.edge_penalty,
                0.0,
                hopr_api::graph::NetworkGraphView::ticket_face_value(self),
            );

            // Sparse index from each predecessor of an exit to the exits it has an edge into, built in
            // O(sum of deg_in(exit)) so forward-relevance checks are lookups, not per-exit node-sized masks.
            let mut exits_of_pred: HashMap<NodeIndex, smallvec::SmallVec<[NodeIndex; 2]>> = HashMap::new();
            for &exit in &exit_indices {
                for pred in inner.graph.neighbors_directed(exit, petgraph::Direction::Incoming) {
                    exits_of_pred.entry(pred).or_default().push(exit);
                }
            }
            let index_of = |key: &OffchainPublicKey| inner.indices.get_by_left(key).copied();
            let me_slot = path_id::encode(&self.me);

            let ranked = find_paths(
                &inner,
                me,
                TargetSet::Mask(&focused_closing),
                Some(&neighborhood),
                hops,
                // Unrelated loops inside the neighborhood come out in no useful order, so the bound applies after
                // ranking. The cap only limits the work of the search.
                take_count.map(|take| take.saturating_mul(FOCUS_SEARCH_FACTOR)),
                value_fn.initial_value(),
                value_fn.min_value(),
                value_fn.into_value_fn(),
                // Focused loops probe, so they walk starved edges too: a returning loop is how a relay recovers.
                StarvedEdges::Walk,
                self.edge_penalty,
                &mut search,
            )
            .into_iter()
            .filter_map(|(mut relays, mut path_id, _)| {
                let ids: smallvec::SmallVec<[NodeIndex; 4]> = relays.iter().map(&index_of).collect::<Option<_>>()?;
                if relays.len() != hops || ids.contains(&me) {
                    return None;
                }

                // A relay with an edge into an exit makes the relays up to it a path to that exit.
                let forward = ids.iter().enumerate().any(|(at, relay)| {
                    exits_of_pred
                        .get(relay)
                        .is_some_and(|reached| reached.iter().any(|exit| !ids[..=at].contains(exit)))
                });
                let returning = ids
                    .windows(2)
                    .map(|pair| (pair[0], pair[1]))
                    .chain(ids.last().map(|last| (*last, me)))
                    .any(|(u, v)| paths.is_return_edge(u, v, me));
                let relevance = match (forward, returning) {
                    (true, _) => FocusRelevance::Forward,
                    (false, true) => FocusRelevance::Return,
                    (false, false) => return None,
                };

                *path_id.get_mut(hops + 1)? = me_slot;
                relays.push(self.me);
                Some((relays, path_id, relevance))
            })
            .collect::<Vec<_>>();

            // A loop whose first relay is itself an exit-set member crosses that member's own entry edge
            // from `me` -- the one piece of evidence a caller probing that specific peer actually needs,
            // and no other kind of loop carries it. Forward loops lead return loops within each of the two
            // groups below, same as before; the sort is stable, so equals keep the search order.
            let (mut crossing, mut rest): (Vec<_>, Vec<_>) = ranked
                .into_iter()
                .partition(|(path, ..)| path.first().is_some_and(|first| exits.contains(first)));
            let forward_first = |list: &mut Vec<(Vec<OffchainPublicKey>, PathId, FocusRelevance)>| {
                list.sort_by_key(|(_, _, relevance)| matches!(relevance, FocusRelevance::Return));
            };
            forward_first(&mut crossing);
            forward_first(&mut rest);

            // Fairly interleaved rather than one group leading the other outright: each group keeps at least
            // `min(its own count, take_count / 2)` candidates once truncated below (crossing claims the odd
            // slot when `take_count` is odd), so neither is squeezed to zero by the other's sheer size as
            // long as `take_count >= 2`. A flat Forward-then-Return-style sort would let either group crowd
            // the other out completely -- crossing loops starving CT's own Forward bucket in a dense
            // multi-exit focus is exactly as wrong as the original bug, where Forward loops crowded a
            // genuinely-crossing candidate out.
            let mut ranked = Vec::with_capacity(crossing.len() + rest.len());
            let mut crossing = crossing.into_iter();
            let mut rest_iter = rest.into_iter();
            loop {
                match crossing.next() {
                    Some(item) => ranked.push(item),
                    None => {
                        ranked.extend(rest_iter);
                        break;
                    }
                }
                match rest_iter.next() {
                    Some(item) => ranked.push(item),
                    None => {
                        ranked.extend(crossing);
                        break;
                    }
                }
            }
            if let Some(take) = take_count {
                ranked.truncate(take);
            }
            ranked
        })();
        if !(MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS).contains(&hops) {
            search.outcome = "invalid_hops";
        }
        self.finish_search(
            search,
            started,
            None,
            paths.len(),
            paths.first().map(|p| (p.0.as_slice(), p.1)),
            None,
            take_count,
        );
        paths
    }

    fn surb_anomalous_peers(&self) -> Vec<OffchainPublicKey> {
        let inner = self.inner.read();
        let me_idx = inner.indices.get_by_left(&self.me).copied();
        let mut peers = HashSet::new();
        for edge_idx in inner.graph.edge_indices() {
            let has_anomaly = inner
                .edge_weight(edge_idx)
                .and_then(|w| w.intermediate_qos())
                .is_some_and(|q| q.has_surb_anomaly());
            if !has_anomaly {
                continue;
            }
            let Some((src_idx, dst_idx)) = inner.graph.edge_endpoints(edge_idx) else {
                continue;
            };
            // A SURB round-trip report stamps every edge of the loop that carried it, closing
            // edge included (`record_edge`'s `Surb` branch), so the closing `last relay -> me`
            // edge goes anomalous along with the rest of a collapsed loop. `me` is never a
            // loopback target, so the closing relay (the edge's source) is attributed instead of
            // `me`; every other edge keeps its destination, same as `set_node_health`'s "an
            // edge's weight judges its destination" convention.
            let peer_idx = if Some(dst_idx) == me_idx { src_idx } else { dst_idx };
            if Some(peer_idx) != me_idx
                && let Some(&peer) = inner.graph.node_weight(peer_idx)
            {
                peers.insert(peer);
            }
        }
        peers.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use hex_literal::hex;
    use hopr_api::{
        graph::{
            NetworkGraphTraverse, NetworkGraphWrite,
            function::EdgeValueFn,
            traits::{EdgeObservableWrite, EdgeWeightType},
        },
        types::{
            crypto::prelude::{Keypair, OffchainKeypair},
            internal::routing::PathId,
        },
    };

    use super::*;

    /// Deliberately different from the production default (0.5) so tests
    /// verify that the configured penalty is actually propagated.
    const TEST_EDGE_PENALTY: f64 = 0.73;
    /// Disabled in tests — no protocol conformance data is recorded.
    const TEST_MIN_ACK_RATE: f64 = 0.0;

    /// Fixed test secret keys (reused from the broader codebase).
    const SECRET_0: [u8; 32] = hex!("60741b83b99e36aa0c1331578156e16b8e21166d01834abb6c64b103f885734d");
    const SECRET_1: [u8; 32] = hex!("71bf1f42ebbfcd89c3e197a3fd7cda79b92499e509b6fefa0fe44d02821d146a");
    const SECRET_2: [u8; 32] = hex!("c24bd833704dd2abdae3933fcc9962c2ac404f84132224c474147382d4db2299");
    const SECRET_3: [u8; 32] = hex!("e0bf93e9c916104da00b1850adc4608bd7e9087bbd3f805451f4556aa6b3fd6e");
    const SECRET_4: [u8; 32] = hex!("cfc66f718ec66fb822391775d749d7a0d66b690927673634816b63339bc12a3c");
    const SECRET_5: [u8; 32] = hex!("203ca4d3c5f98dd2066bb204b5930c10b15c095585c224c826b4e11f08bfa85d");
    const SECRET_7: [u8; 32] = hex!("4ab03f6f75f845ca1bf8b7104804ea5bda18bda29d1ec5fc5d4267feca5fb8e1");

    /// Creates an OffchainPublicKey from a fixed secret.
    fn pubkey_from(secret: &[u8; 32]) -> OffchainPublicKey {
        *OffchainKeypair::from_secret(secret).expect("valid secret key").public()
    }

    /// Marks an edge as connected with an immediate probe measurement, satisfying the
    /// cost function's requirement for the last edge in a path.
    fn mark_edge_connected(graph: &ChannelGraph, src: &OffchainPublicKey, dest: &OffchainPublicKey) {
        graph.upsert_edge(src, dest, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        });
    }

    /// Connectivity observed and found absent — distinct from never having looked.
    fn mark_edge_disconnected(graph: &ChannelGraph, src: &OffchainPublicKey, dest: &OffchainPublicKey) {
        graph.upsert_edge(src, dest, |obs| {
            obs.record(EdgeWeightType::Connected(false));
        });
    }

    #[test]
    fn simple_paths_should_return_empty_without_searching_when_length_exceeds_path_id_slots() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct CountingValueFn(Arc<AtomicUsize>);

        impl ValueFn for CountingValueFn {
            type Value = f64;
            type Weight = crate::Observations;

            fn initial_value(&self) -> f64 {
                1.0
            }

            fn min_value(&self) -> Option<f64> {
                None
            }

            fn into_value_fn(self) -> Arc<dyn Fn(f64, &crate::Observations, usize) -> f64 + Send + Sync> {
                Arc::new(move |v, _, _| {
                    self.0.fetch_add(1, Ordering::Relaxed);
                    v
                })
            }
        }

        let keys = [SECRET_0, SECRET_1, SECRET_2, SECRET_3, SECRET_4, SECRET_5].map(|s| pubkey_from(&s));
        let graph = ChannelGraph::new(keys[0]);
        for pair in keys.windows(2) {
            graph.add_node(pair[1]);
            mark_edge_connected(&graph, &pair[0], &pair[1]);
        }

        // Five edges need six `PathId` slots including the source, but a `PathId` holds five.
        let evaluations = Arc::new(AtomicUsize::new(0));
        let paths = graph.simple_paths(&keys[0], &keys[5], 5, None, CountingValueFn(evaluations.clone()));

        assert!(paths.is_empty());
        assert_eq!(evaluations.load(Ordering::Relaxed), 0, "the search must not run");
    }

    #[test]
    fn unreachable_destination_should_return_empty() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let dest = pubkey_from(&SECRET_1);

        let graph = ChannelGraph::new(me);
        graph.add_node(dest);
        // No edge between me and dest

        let routes = graph.simple_paths(
            &me,
            &dest,
            1,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(1).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );

        assert!(routes.is_empty(), "should return no routes when unreachable");

        Ok(())
    }

    #[test]
    fn unknown_destination_should_return_empty() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let unknown = pubkey_from(&SECRET_1);

        let graph = ChannelGraph::new(me);
        let routes = graph.simple_paths(
            &me,
            &unknown,
            1,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(1).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );

        assert!(routes.is_empty());

        Ok(())
    }

    #[test]
    fn diamond_topology_should_yield_multiple_paths() -> anyhow::Result<()> {
        //   me -> a -> dest
        //   me -> b -> dest
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let dest = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(dest);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&a, &dest)?;
        graph.add_edge(&b, &dest)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_connected(&graph, &a, &dest);
        mark_edge_connected(&graph, &b, &dest);

        let routes = graph.simple_paths(
            &me,
            &dest,
            2,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(2).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert_eq!(routes.len(), 2, "diamond topology should yield two 2-edge routes");
        Ok(())
    }

    fn diamond(me: OffchainPublicKey) -> anyhow::Result<(ChannelGraph, [OffchainPublicKey; 3])> {
        //   me -> a -> dest
        //   me -> b -> dest
        let [a, b, dest] = [&SECRET_1, &SECRET_2, &SECRET_3].map(pubkey_from);
        let graph = ChannelGraph::new(me);
        for node in [a, b, dest] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, a), (me, b), (a, dest), (b, dest)] {
            graph.add_edge(&src, &dst)?;
        }
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_connected(&graph, &a, &dest);
        mark_edge_connected(&graph, &b, &dest);
        Ok((graph, [a, b, dest]))
    }

    fn two_hop_forward() -> anyhow::Result<EdgeValueFn<f64, crate::Observations>> {
        Ok(EdgeValueFn::forward(
            std::num::NonZeroUsize::new(2).context("should be non-zero")?,
            TEST_EDGE_PENALTY,
            TEST_MIN_ACK_RATE,
            None,
        ))
    }

    #[test]
    fn an_unusable_relayer_should_be_pruned_without_crowding_out_healthy_paths() -> anyhow::Result<()> {
        use hopr_api::graph::NetworkGraphUpdate;

        let me = pubkey_from(&SECRET_0);
        let (graph, [a, b, dest]) = diamond(me)?;
        graph.record_node_health(&a, 0.0);

        for _ in 0..20 {
            let routes = graph.simple_paths(&me, &dest, 2, Some(1), two_hop_forward()?);
            assert_eq!(
                1,
                routes.len(),
                "the healthy path must be found whatever the search order"
            );
            assert_eq!(
                vec![b],
                routes[0].0,
                "only the path through the healthy relayer survives"
            );
        }
        Ok(())
    }

    #[test]
    fn a_degraded_relayer_should_cost_its_paths_by_its_health() -> anyhow::Result<()> {
        use hopr_api::graph::NetworkGraphUpdate;

        let me = pubkey_from(&SECRET_0);
        let (graph, [a, b, dest]) = diamond(me)?;
        graph.record_node_health(&a, 0.5);

        let routes = graph.simple_paths(&me, &dest, 2, None, two_hop_forward()?);
        let cost_via = |relayer| {
            routes
                .iter()
                .find(|(path, ..)| path == &vec![relayer])
                .map(|(.., cost)| *cost)
        };
        let (via_a, via_b) = (cost_via(a).context("path via a")?, cost_via(b).context("path via b")?);
        assert!((via_a - via_b * 0.5).abs() < 1e-12, "{via_a} vs {via_b}");

        graph.record_node_health(&a, 1.0);
        let routes = graph.simple_paths(&me, &dest, 2, None, two_hop_forward()?);
        let restored = routes
            .iter()
            .find(|(path, ..)| path == &vec![a])
            .map(|(.., cost)| *cost);
        assert_eq!(Some(via_b), restored, "full health restores the cost");
        Ok(())
    }

    #[test]
    fn mismatched_edge_count_should_return_empty() -> anyhow::Result<()> {
        // me -> dest (1 edge), but ask for 2 edges
        let me = pubkey_from(&SECRET_0);
        let dest = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(dest);
        graph.add_edge(&me, &dest)?;

        let routes = graph.simple_paths(
            &me,
            &dest,
            2,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(2).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert!(routes.is_empty(), "no 2-edge route should exist for a single edge");
        Ok(())
    }

    #[test]
    fn zero_edge_should_always_return_empty() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let other = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);

        // length=0 returns empty before the cost fn is used; any NonZeroUsize value is fine
        let routes = graph.simple_paths(
            &me,
            &other,
            0,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(1).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert!(routes.is_empty(), "zero-edge path should find no routes");
        Ok(())
    }

    #[test]
    fn non_trivial_graph_should_find_all_simple_paths() -> anyhow::Result<()> {
        // Topology (7 nodes):
        //
        //   me(0) ──→ a(1)
        //   me(0) ──→ b(2)
        //   a(1)  ──→ c(3)   [capacity]
        //   a(1)  ──→ d(4)   [capacity]
        //   b(2)  ──→ c(3)   [capacity]
        //   b(2)  ──→ d(4)   [capacity]
        //   b(2)  ──→ e(5)   [capacity]
        //   c(3)  ──→ f(7)
        //   d(4)  ──→ f(7)
        //   e(5)  ──→ f(7)
        //
        // Valid 3-edge paths (me → ? → ? → f):
        //   1. me → a → c → f
        //   2. me → a → d → f
        //   3. me → b → c → f
        //   4. me → b → d → f
        //   5. me → b → e → f
        //
        // Blocked paths:
        //   - me → a → e → f : edge a→e missing
        //   - me → e → … → f : edge me→e missing

        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);
        let d = pubkey_from(&SECRET_4);
        let e = pubkey_from(&SECRET_5);
        let f = pubkey_from(&SECRET_7);

        let graph = ChannelGraph::new(me);
        for node in [a, b, c, d, e, f] {
            graph.add_node(node);
        }

        // Edges from me
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;

        // Edges from a
        graph.add_edge(&a, &c)?;
        graph.add_edge(&a, &d)?;

        // Edges from b
        graph.add_edge(&b, &c)?;
        graph.add_edge(&b, &d)?;
        graph.add_edge(&b, &e)?;

        // Edges to f (last hop)
        graph.add_edge(&c, &f)?;
        graph.add_edge(&d, &f)?;
        graph.add_edge(&e, &f)?;

        // Mark first edges with full QoS (connected + intermediate capacity)
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);

        // Mark middle edges with capacity (required by EdgeValueFn::forward)
        mark_edge_with_capacity(&graph, &a, &c);
        mark_edge_with_capacity(&graph, &a, &d);
        mark_edge_with_capacity(&graph, &b, &c);
        mark_edge_with_capacity(&graph, &b, &d);
        mark_edge_with_capacity(&graph, &b, &e);

        // Last edges (c→f, d→f, e→f) are lenient with EdgeValueFn::forward

        // --- 3-edge paths: should find exactly 5 ---
        let routes_3 = graph.simple_paths(
            &me,
            &f,
            3,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(3).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert_eq!(routes_3.len(), 5, "should find exactly 5 three-edge paths");

        // Verify all returned paths have positive cost.
        // simple_paths strips both src and dest, so a 3-edge path has 2 intermediates.
        for (path, _path_id, cost) in &routes_3 {
            assert!(*cost > 0.0, "path {path:?} should have positive cost, got {cost}");
            assert_eq!(
                path.len(),
                2,
                "3-edge path should contain 2 intermediates (src and dest stripped)"
            );
            assert!(!path.contains(&me), "path must not contain src");
            assert!(!path.contains(&f), "path must not contain dest");
        }

        // --- 1-edge path: no direct me→f edge ---
        let routes_1 = graph.simple_paths(
            &me,
            &f,
            1,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(1).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert!(routes_1.is_empty(), "no direct edge from me to f");

        Ok(())
    }

    #[test]
    fn three_edge_loop_should_return_empty_because_source_is_visited() -> anyhow::Result<()> {
        // Ring topology: me → a → b → me (3 edges forming a cycle)
        //
        // The underlying all_simple_paths_multi algorithm marks the source node
        // as visited before traversal begins. Because the destination equals the
        // source, the algorithm can never "reach" it — the visited-set check
        // (`visited.contains(&child)`) rejects the back-edge to source, and the
        // expansion guard (`to.iter().any(|n| !visited.contains(n))`) is always
        // false since the only target (source) is always visited.
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &me)?;
        mark_edge_connected(&graph, &b, &me);

        let routes = graph.simple_paths(
            &me,
            &me,
            3,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(3).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert!(
            routes.is_empty(),
            "simple_paths cannot discover cycles (source == destination) due to visited-set semantics"
        );

        Ok(())
    }

    #[test]
    fn path_id_should_carry_key_derived_slots_for_one_edge() -> anyhow::Result<()> {
        // me = node 0, dest = node 1
        let me = pubkey_from(&SECRET_0);
        let dest = pubkey_from(&SECRET_1);

        let graph = ChannelGraph::new(me);
        graph.add_node(dest);
        graph.add_edge(&me, &dest)?;
        mark_edge_loopback_ready(&graph, &me, &dest);

        let routes = graph.simple_paths(
            &me,
            &dest,
            1,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(1).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert_eq!(routes.len(), 1);

        let (_path, path_id, _cost) = &routes[0];
        assert_eq!(path_id[0], path_id::encode(&me), "first slot should be me");
        assert_eq!(path_id[1], path_id::encode(&dest), "second slot should be dest");
        assert_eq!(path_id[2..], [0, 0, 0], "unused positions should be padding");
        assert!(
            path_id[..2].iter().all(|&slot| slot != 0),
            "occupied slots must never hold the reserved padding value"
        );

        Ok(())
    }

    #[test]
    fn path_id_should_carry_key_derived_slots_for_three_edges() -> anyhow::Result<()> {
        // me = node 0, a = node 1, b = node 2, dest = node 3
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let dest = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(dest);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &dest)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_with_capacity(&graph, &a, &b);

        let routes = graph.simple_paths(
            &me,
            &dest,
            3,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(3).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert_eq!(routes.len(), 1);

        let (_path, path_id, _cost) = &routes[0];
        for (slot, key) in [me, a, b, dest].iter().enumerate() {
            assert_eq!(
                path_id[slot],
                path_id::encode(key),
                "slot {slot} should encode its node"
            );
        }
        assert_eq!(path_id[4], 0, "unused position should be padding");
        assert!(
            path_id[..4].iter().all(|&slot| slot != 0),
            "occupied slots must never hold the reserved padding value"
        );

        Ok(())
    }

    #[test]
    fn path_id_should_differ_for_distinct_paths_in_diamond() -> anyhow::Result<()> {
        //   me → a → dest
        //   me → b → dest
        // me = node 0, a = node 1, b = node 2, dest = node 3
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let dest = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(dest);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&a, &dest)?;
        graph.add_edge(&b, &dest)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_connected(&graph, &a, &dest);
        mark_edge_connected(&graph, &b, &dest);

        let routes = graph.simple_paths(
            &me,
            &dest,
            2,
            None,
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(2).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert_eq!(routes.len(), 2, "diamond should yield two 2-edge routes");

        let path_ids: Vec<PathId> = routes.iter().map(|(_, pid, _)| *pid).collect();
        assert_ne!(path_ids[0], path_ids[1], "distinct paths should have different PathIds");

        // Each path: [me(0), intermediate(1 or 2), dest(3)] then padding
        for pid in &path_ids {
            assert_eq!(pid[0], path_id::encode(&me), "first slot should be me");
            assert!(
                pid[1] == path_id::encode(&a) || pid[1] == path_id::encode(&b),
                "second slot should be a or b"
            );
            assert_eq!(pid[2], path_id::encode(&dest), "third slot should be dest");
            assert_eq!(pid[3..], [0, 0], "unused positions should be padding");
        }

        Ok(())
    }

    // ── return-path tests (EdgeValueFn::returning) ──────────────────────────

    #[test]
    fn return_path_one_edge_should_find_route() -> anyhow::Result<()> {
        // Return path: dest -> me (1 edge)
        // For length=1, path_index=0 matches the first-edge arm which requires capacity.
        let me = pubkey_from(&SECRET_0);
        let dest = pubkey_from(&SECRET_1);

        let graph = ChannelGraph::new(me);
        graph.add_node(dest);
        graph.add_edge(&dest, &me)?;
        // dest→me: for length=1 this is the last edge, requiring connectivity
        mark_edge_connected(&graph, &dest, &me);

        let routes = graph.simple_paths(
            &dest,
            &me,
            1,
            None,
            EdgeValueFn::returning(
                std::num::NonZeroUsize::new(1).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );

        assert_eq!(routes.len(), 1, "should find exactly one 1-edge return route");
        Ok(())
    }

    #[test]
    fn return_path_first_edge_without_capacity_should_be_pruned() -> anyhow::Result<()> {
        // Return path: dest -> relay -> me (2 edges)
        // dest→relay has no capacity → first-edge cost goes negative
        let me = pubkey_from(&SECRET_0);
        let relay = pubkey_from(&SECRET_1);
        let dest = pubkey_from(&SECRET_2);

        let graph = ChannelGraph::new(me);
        graph.add_node(relay);
        graph.add_node(dest);
        graph.add_edge(&dest, &relay)?;
        graph.add_edge(&relay, &me)?;
        // dest→relay: no capacity (default edge)
        // relay→me: connected
        mark_edge_connected(&graph, &relay, &me);

        let routes = graph.simple_paths(
            &dest,
            &me,
            2,
            None,
            EdgeValueFn::returning(
                std::num::NonZeroUsize::new(2).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );

        assert!(
            routes.is_empty(),
            "return path should be pruned when first edge lacks capacity"
        );
        Ok(())
    }

    #[test]
    fn return_path_diamond_should_yield_multiple_paths() -> anyhow::Result<()> {
        // Return paths: dest -> a -> me, dest -> b -> me
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let dest = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(dest);
        graph.add_edge(&dest, &a)?;
        graph.add_edge(&dest, &b)?;
        graph.add_edge(&a, &me)?;
        graph.add_edge(&b, &me)?;
        // First edges (dest→a, dest→b): need capacity
        mark_edge_with_capacity(&graph, &dest, &a);
        mark_edge_with_capacity(&graph, &dest, &b);
        // Last edges (a→me, b→me): need connectivity
        mark_edge_connected(&graph, &a, &me);
        mark_edge_connected(&graph, &b, &me);

        let routes = graph.simple_paths(
            &dest,
            &me,
            2,
            None,
            EdgeValueFn::returning(
                std::num::NonZeroUsize::new(2).context("should be non-zero")?,
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            ),
        );
        assert_eq!(
            routes.len(),
            2,
            "diamond topology should yield two 2-edge return routes"
        );
        Ok(())
    }

    // ── simple_loopback_to_self tests ──────────────────────────────────

    /// Marks an edge as connected AND with intermediate capacity so that it
    /// satisfies the `EdgeValueFn::forward_without_self_loopback` at edge index 0 (connected + capacity)
    /// and at any other index (capacity).
    fn mark_edge_loopback_ready(graph: &ChannelGraph, src: &OffchainPublicKey, dest: &OffchainPublicKey) {
        graph.upsert_edge(src, dest, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
            obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(50))));
            obs.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
                1000u64,
            ))));
        });
    }

    /// Marks an edge with intermediate capacity and probe data (no connected flag).
    /// Satisfies `EdgeValueFn::forward_without_self_loopback` at index > 0 but NOT at index 0.
    fn mark_edge_with_capacity(graph: &ChannelGraph, src: &OffchainPublicKey, dest: &OffchainPublicKey) {
        graph.upsert_edge(src, dest, |obs| {
            obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(50))));
            obs.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
                1000u64,
            ))));
        });
    }

    #[test]
    fn loopback_returns_empty_without_any_peers() {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        assert!(
            graph.simple_loopback_to_self(2, None).is_empty(),
            "no peers means no connected neighbors"
        );
    }

    #[test]
    fn loopback_returns_empty_when_first_hop_lacks_capacity() -> anyhow::Result<()> {
        // me → a → b, b → me (connected)
        // me→a is connected but has NO intermediate capacity → edge-0 cost goes negative
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &me)?;
        // me→a: connected but no capacity (only Connected + Immediate)
        mark_edge_connected(&graph, &me, &a);
        // a→b: has capacity
        mark_edge_with_capacity(&graph, &a, &b);
        // b→me: connected (makes b a loopback destination)
        mark_edge_connected(&graph, &b, &me);

        assert!(
            graph.simple_loopback_to_self(2, None).is_empty(),
            "edge me→a lacks intermediate capacity, so EdgeValueFn::forward_without_self_loopback prunes it"
        );

        Ok(())
    }

    #[test]
    fn loopback_returns_empty_when_intermediate_edge_lacks_capacity() -> anyhow::Result<()> {
        // me → a → b, b → me (connected)
        // me→a passes cost-0, but a→b has NO capacity → cost goes negative at edge-1
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &me)?;
        // me→a: connected + capacity (passes edge-0)
        mark_edge_loopback_ready(&graph, &me, &a);
        // a→b: NO capacity — default edge weight
        // b→me: connected
        mark_edge_connected(&graph, &b, &me);

        assert!(
            graph.simple_loopback_to_self(2, None).is_empty(),
            "edge a→b lacks capacity, so EdgeValueFn::forward_without_self_loopback prunes the path"
        );

        Ok(())
    }

    // ── focused_loopback tests ─────────────────────────────────────────

    #[test]
    fn focused_loopback_returns_empty_when_first_hop_lacks_capacity() -> anyhow::Result<()> {
        // me → a → b → me exists, and a → f makes me → a a forward path to the focused exit.
        // me→a is connected but has NO channel balance, so the loop cannot be sent.
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let f = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        for node in [a, b, f] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, a), (a, b), (b, me), (a, f)] {
            graph.add_edge(&src, &dst)?;
        }
        // me→a: connected but no capacity (only Connected + Immediate).
        mark_edge_connected(&graph, &me, &a);
        mark_edge_with_capacity(&graph, &a, &b);
        // b→me closes the loop and needs no channel.
        mark_edge_connected(&graph, &b, &me);
        mark_edge_connected(&graph, &a, &f);

        let exits = HashSet::from([f]);
        assert!(
            graph.focused_loopback(2, None, &exits).is_empty(),
            "edge me→a lacks a funding channel, so me→a→b→me cannot be sent"
        );

        Ok(())
    }

    #[test]
    fn focused_loopback_returns_empty_when_middle_edge_lacks_capacity() -> anyhow::Result<()> {
        // me → a → b → me exists, and a → f focuses the search. me→a is funded, but a→b has NO
        // channel balance, so the loop cannot be sent.
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let f = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        for node in [a, b, f] {
            graph.add_node(node);
        }
        for (src, dst) in [(me, a), (a, b), (b, me), (a, f)] {
            graph.add_edge(&src, &dst)?;
        }
        // me→a passes the first-edge check.
        mark_edge_loopback_ready(&graph, &me, &a);
        // a→b: connected but NO capacity.
        mark_edge_connected(&graph, &a, &b);
        // b→me closes the loop and needs no channel.
        mark_edge_connected(&graph, &b, &me);
        mark_edge_connected(&graph, &a, &f);

        let exits = HashSet::from([f]);
        assert!(
            graph.focused_loopback(2, None, &exits).is_empty(),
            "edge a→b lacks a funding channel, so me→a→b→me cannot be sent"
        );

        Ok(())
    }

    /// Builds `me → a → b → c → me` with every edge probe-ready, so loopbacks of 2 and 3 hops
    /// both exist and the requested hop count decides which is returned.
    fn chain_graph_for_hop_counts() -> anyhow::Result<ChannelGraph> {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(c);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &c)?;
        graph.add_edge(&b, &me)?;
        graph.add_edge(&c, &me)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_with_capacity(&graph, &a, &b);
        mark_edge_with_capacity(&graph, &b, &c);
        mark_edge_connected(&graph, &b, &me);
        mark_edge_connected(&graph, &c, &me);

        Ok(graph)
    }

    #[test]
    fn loopback_parameter_is_a_hop_count_not_an_edge_count() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = chain_graph_for_hop_counts()?;

        for hops in MIN_LOOPBACK_HOPS..=MAX_LOOPBACK_HOPS {
            let routes = graph.simple_loopback_to_self(hops, None);
            assert!(!routes.is_empty(), "{hops} hops should yield at least one loopback");

            for (path, _) in &routes {
                // The returned path is [intermediates…, closing me]: `hops` relays plus the
                // closing node. The closed loop therefore has `hops + 1` edges.
                assert_eq!(
                    path.len(),
                    hops + 1,
                    "a {hops}-hop loopback must carry {hops} relays plus the closing node"
                );
                assert_eq!(path.last(), Some(&me), "the loop must close back at me");

                let intermediates = &path[..path.len() - 1];
                assert_eq!(
                    intermediates.len(),
                    hops,
                    "intermediate relay count must equal the requested hop count"
                );
                assert!(
                    !intermediates.contains(&me),
                    "me must not appear as an intermediate relay"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn loopback_multiple_paths_through_diamond() -> anyhow::Result<()> {
        // Topology:
        //   me → a → c, me → b → c, c → me (connected)
        // Two 2-edge loopback paths: me → a → c → me, me → b → c → me
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(c);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&a, &c)?;
        graph.add_edge(&b, &c)?;
        graph.add_edge(&c, &me)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_with_capacity(&graph, &a, &c);
        mark_edge_with_capacity(&graph, &b, &c);
        mark_edge_connected(&graph, &c, &me);

        let routes = graph.simple_loopback_to_self(2, None);
        assert_eq!(routes.len(), 2, "diamond should yield two 2-edge loopback paths");

        for (path, _path_id) in &routes {
            // Leading `me` is stripped; path is [intermediate, c, me].
            assert_eq!(path.last(), Some(&me), "every path ends with me");
            assert_eq!(path[path.len() - 2], c, "penultimate node is c (loopback destination)");
        }

        // Verify distinct first intermediates (a and b)
        let intermediates: HashSet<_> = routes.iter().map(|(p, _)| p[0]).collect();
        assert!(intermediates.contains(&a), "should include path through a");
        assert!(intermediates.contains(&b), "should include path through b");

        Ok(())
    }

    #[test]
    fn loopback_to_multiple_connected_neighbors() -> anyhow::Result<()> {
        // Topology: me → a, me → b, a → me, b → me (all connected)
        // a and b are both loopback destinations: each has a closing edge back to me.
        // With length=2: me → a → b → me and me → b → a → me
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &a)?;
        graph.add_edge(&a, &me)?;
        graph.add_edge(&b, &me)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_with_capacity(&graph, &a, &b);
        mark_edge_with_capacity(&graph, &b, &a);
        mark_edge_connected(&graph, &a, &me);
        mark_edge_connected(&graph, &b, &me);

        let routes = graph.simple_loopback_to_self(2, None);
        assert_eq!(
            routes.len(),
            2,
            "should find loopback paths to both loopback destinations"
        );

        // Leading `me` is stripped; path is [intermediate, connected_neighbor, me].
        for (path, _) in &routes {
            assert_eq!(path.last(), Some(&me));
        }

        // Collect the loopback destinations (penultimate node)
        let destinations: HashSet<_> = routes.iter().map(|(p, _)| p[p.len() - 2]).collect();
        assert_eq!(destinations.len(), 2, "should reach both loopback destinations");
        assert!(destinations.contains(&a));
        assert!(destinations.contains(&b));

        Ok(())
    }

    #[test]
    fn loopback_disconnected_neighbor_is_excluded() -> anyhow::Result<()> {
        // me → a → b, me → a → c
        // b → me (connected), c → me (NOT connected)
        // length=2: only me → a → b → me should be found, not me → a → c → me
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(c);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&a, &c)?;
        graph.add_edge(&b, &me)?;
        graph.add_edge(&c, &me)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_with_capacity(&graph, &a, &b);
        mark_edge_with_capacity(&graph, &a, &c);
        // b→me: connected (b IS a loopback destination)
        mark_edge_connected(&graph, &b, &me);
        // c→me: observed down, so c is not a loopback destination
        mark_edge_disconnected(&graph, &c, &me);

        let routes = graph.simple_loopback_to_self(2, None);
        assert_eq!(
            routes.len(),
            1,
            "only the path to loopback destination b should be found"
        );

        let (path, _) = &routes[0];
        assert_eq!(path[path.len() - 2], b, "destination should be b, not c");

        Ok(())
    }

    #[test]
    fn loopback_take_count_limits_results() -> anyhow::Result<()> {
        // Create 3 possible loopback paths, but take_count=1
        //   me → a → d, me → b → d, me → c → d, d → me (connected)
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);
        let d = pubkey_from(&SECRET_4);

        let graph = ChannelGraph::new(me);
        for node in [a, b, c, d] {
            graph.add_node(node);
        }
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&me, &c)?;
        graph.add_edge(&d, &me)?;
        graph.add_edge(&a, &d)?;
        graph.add_edge(&b, &d)?;
        graph.add_edge(&c, &d)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_loopback_ready(&graph, &me, &c);
        mark_edge_with_capacity(&graph, &a, &d);
        mark_edge_with_capacity(&graph, &b, &d);
        mark_edge_with_capacity(&graph, &c, &d);
        mark_edge_connected(&graph, &d, &me);

        // Without limit: should find 3 paths
        let all_routes = graph.simple_loopback_to_self(2, None);
        assert_eq!(all_routes.len(), 3, "should find 3 loopback paths without limit");

        // With take_count=1: should return exactly 1
        let limited = graph.simple_loopback_to_self(2, Some(1));
        assert_eq!(limited.len(), 1, "take_count=1 should limit to 1 result");

        Ok(())
    }

    #[test]
    fn loopback_path_ids_differ_for_distinct_routes() -> anyhow::Result<()> {
        // me → a → c, me → b → c, c → me (connected)
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(c);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&a, &c)?;
        graph.add_edge(&b, &c)?;
        graph.add_edge(&c, &me)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_loopback_ready(&graph, &me, &b);
        mark_edge_with_capacity(&graph, &a, &c);
        mark_edge_with_capacity(&graph, &b, &c);
        mark_edge_connected(&graph, &c, &me);

        let routes = graph.simple_loopback_to_self(2, None);
        assert_eq!(routes.len(), 2);

        let path_ids: Vec<PathId> = routes.iter().map(|(_, pid)| *pid).collect();
        assert_ne!(
            path_ids[0], path_ids[1],
            "distinct loopback paths should have different PathIds"
        );

        Ok(())
    }

    #[test]
    fn loopback_mismatched_hops_returns_empty() -> anyhow::Result<()> {
        // Topology only supports 2-edge internal path, but we request 3
        // me → a → b, b → me (connected)
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &me)?;
        mark_edge_loopback_ready(&graph, &me, &a);
        mark_edge_with_capacity(&graph, &a, &b);
        mark_edge_connected(&graph, &b, &me);

        // length=2 works
        assert_eq!(graph.simple_loopback_to_self(2, None).len(), 1);
        // length=3 has no 3-edge path to any connected neighbor
        assert!(
            graph.simple_loopback_to_self(3, None).is_empty(),
            "no 3-edge internal path exists"
        );

        Ok(())
    }
    #[test]
    fn traversal_diagnostics_should_inherit_context_and_report_results() {
        use std::collections::BTreeMap;

        use tracing::{Event, Metadata, Subscriber, field::Visit, span};

        #[derive(Default)]
        struct Fields(BTreeMap<String, String>);
        impl Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.insert(field.name().into(), format!("{value:?}"));
            }

            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().into(), value.into());
            }
        }
        #[derive(Default)]
        struct Capture {
            spans: Vec<(&'static str, Option<span::Id>, Fields)>,
            metadata: Vec<&'static Metadata<'static>>,
            stack: Vec<span::Id>,
            events: Vec<(Option<span::Id>, Fields)>,
        }
        #[derive(Clone, Default)]
        struct Logs(Arc<parking_lot::Mutex<Capture>>);
        impl Subscriber for Logs {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }

            fn new_span(&self, attrs: &span::Attributes<'_>) -> span::Id {
                let mut capture = self.0.lock();
                let parent = attrs
                    .parent()
                    .cloned()
                    .or_else(|| attrs.is_contextual().then(|| capture.stack.last().cloned()).flatten());
                let mut fields = Fields::default();
                attrs.record(&mut fields);
                capture.metadata.push(attrs.metadata());
                capture.spans.push((attrs.metadata().name(), parent, fields));
                span::Id::from_u64(capture.spans.len() as u64)
            }

            fn record(&self, id: &span::Id, values: &span::Record<'_>) {
                values.record(&mut self.0.lock().spans[id.into_u64() as usize - 1].2);
            }

            fn current_span(&self) -> tracing_core::span::Current {
                let capture = self.0.lock();
                match capture.stack.last() {
                    Some(id) => {
                        tracing_core::span::Current::new(id.clone(), capture.metadata[id.into_u64() as usize - 1])
                    }
                    None => tracing_core::span::Current::none(),
                }
            }

            fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

            fn enter(&self, id: &span::Id) {
                self.0.lock().stack.push(id.clone());
            }

            fn exit(&self, id: &span::Id) {
                assert_eq!(self.0.lock().stack.pop().as_ref(), Some(id));
            }

            fn event(&self, event: &Event<'_>) {
                let mut fields = Fields::default();
                event.record(&mut fields);
                let mut capture = self.0.lock();
                let parent = capture.stack.last().cloned();
                capture.events.push((parent, fields));
            }
        }

        let me = pubkey_from(&SECRET_0);
        let dest = pubkey_from(&SECRET_1);
        let missing = pubkey_from(&SECRET_2);
        let graph = ChannelGraph::new(me);
        mark_edge_connected(&graph, &me, &dest);
        let value_fn = || {
            EdgeValueFn::forward(
                std::num::NonZeroUsize::new(1).unwrap(),
                TEST_EDGE_PENALTY,
                TEST_MIN_ACK_RATE,
                None,
            )
        };
        let missing_self = ChannelGraph::new(missing);
        missing_self.remove_node(&missing);
        // Keep two dispatchers alive so tracing checks callsite interest across subscribers.
        // Otherwise, a parallel test without a subscriber can cache a shared callsite as disabled.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let logs = Logs::default();
        tracing::subscriber::with_default(logs.clone(), || {
            let request = tracing::debug_span!("routing.resolve", request_id = 123);
            let _entered = request.enter();
            assert_eq!(tracing::Span::current().id(), request.id());
            graph.upsert_edge(&me, &dest, |_| {});
            assert_eq!(graph.simple_paths(&me, &dest, 1, Some(1), value_fn()).len(), 1);
            assert!(graph.simple_paths(&me, &dest, 0, None, value_fn()).is_empty());
            assert!(graph.simple_paths(&missing, &dest, 1, None, value_fn()).is_empty());
            assert!(graph.simple_paths(&me, &missing, 1, None, value_fn()).is_empty());
            assert!(graph.simple_paths(&dest, &me, 1, None, value_fn()).is_empty());
            assert!(graph.simple_paths_from(&me, 1, Some(0), value_fn()).is_empty());
            assert_eq!(graph.simple_paths_from(&me, 1, Some(1), value_fn()).len(), 1);
            assert!(graph.simple_loopback_to_self(0, None).is_empty());
            assert!(missing_self.simple_loopback_to_self(2, None).is_empty());
            assert!(graph.simple_loopback_to_self(2, None).is_empty());
        });
        let capture = logs.0.lock();
        let parent = span::Id::from_u64(1);
        assert_eq!(capture.spans[0].2.0["request_id"], "123");
        let completions: Vec<_> = capture
            .events
            .iter()
            .filter(|(_, fields)| {
                fields
                    .0
                    .get("event")
                    .is_some_and(|event| event == "graph_traversal_completed")
            })
            .collect();
        let traversals: Vec<_> = capture
            .spans
            .iter()
            .enumerate()
            .filter(|(_, (name, ..))| name.starts_with("graph.simple_"))
            .collect();
        assert_eq!(completions.len(), 10, "one TRACE completion per traversal");
        assert_eq!(traversals.len(), 10);
        for (i, (event_parent, fields)) in completions.into_iter().enumerate() {
            let (span_index, (_, span_parent, span_fields)) = traversals[i];
            assert_eq!(span_parent.as_ref(), Some(&parent));
            assert_eq!(
                event_parent.as_ref(),
                Some(&span::Id::from_u64((span_index + 1) as u64))
            );
            assert_eq!(fields.0["message"], "graph traversal completed");
            assert!(fields.0["elapsed_us"].parse::<u64>().is_ok());
            let (count, reason) = [
                ("1", "completed"),
                ("0", "invalid_length"),
                ("0", "source_missing"),
                ("0", "destination_missing"),
                ("0", "no_eligible_paths"),
                ("0", "zero_limit"),
                ("1", "completed"),
                ("0", "invalid_hops"),
                ("0", "source_missing"),
                ("0", "no_eligible_paths"),
            ][i];
            assert_eq!(fields.0["returned_count"], count);
            assert_eq!(fields.0["reason"], reason);
            assert_eq!(span_fields.0["returned_count"], count);
            assert_eq!(span_fields.0["reason"], reason);
            assert_eq!(span_fields.0["elapsed_us"], fields.0["elapsed_us"]);
        }
        let query = &traversals[0].1.2.0;
        assert_eq!(query["source"], me.to_string());
        assert_eq!(query["destination"], dest.to_string());
        assert_eq!(query["length"], "1");
        assert_eq!(query["take_count"], "Some(1)");
    }

    #[test]
    fn surb_anomalous_peers_returns_deduped_anomalous_peers_only() {
        let me = pubkey_from(&SECRET_0);
        let clean = pubkey_from(&SECRET_1);
        let anomalous = pubkey_from(&SECRET_2);
        let multi_edge_anomalous = pubkey_from(&SECRET_3);
        let second_source = pubkey_from(&SECRET_4);

        let graph = ChannelGraph::new(me);
        for node in [clean, anomalous, multi_edge_anomalous, second_source] {
            graph.add_node(node);
        }

        // Clean peer: healthy SURB delivery, no anomaly.
        graph.upsert_edge(&me, &clean, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 10,
            });
        });

        // One anomalous edge.
        graph.upsert_edge(&me, &anomalous, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 0,
            });
        });

        // Two anomalous edges into the same peer, from different sources: must be reported once.
        graph.upsert_edge(&me, &multi_edge_anomalous, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 0,
            });
        });
        graph.upsert_edge(&second_source, &multi_edge_anomalous, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 0,
            });
        });

        // Proves the setup above actually created two distinct incoming edges, so the
        // assertions below exercise dedup rather than coincidentally passing because
        // `multi_edge_anomalous` would already appear via one edge alone.
        let incoming_edge_count = {
            let inner = graph.inner.read();
            let &multi_idx = inner
                .indices
                .get_by_left(&multi_edge_anomalous)
                .expect("multi_edge_anomalous node exists");
            inner
                .graph
                .edges_directed(multi_idx, petgraph::Direction::Incoming)
                .count()
        };
        assert_eq!(
            incoming_edge_count, 2,
            "test setup must create two distinct incoming edges into multi_edge_anomalous"
        );

        let peers = graph.surb_anomalous_peers();
        let found: HashSet<_> = peers.iter().copied().collect();

        assert_eq!(
            found,
            HashSet::from([anomalous, multi_edge_anomalous]),
            "must include exactly the anomalous peers and exclude the clean one"
        );
        assert_eq!(
            peers.len(),
            2,
            "multi_edge_anomalous's two anomalous edges must collapse to a single entry"
        );
    }

    #[test]
    fn surb_anomalous_peers_attributes_a_closing_edge_to_its_relay_not_me() {
        // Only the closing edge (b -> me) goes anomalous, the way a real collapsed loop's SURB
        // round-trip report stamps every edge it crosses, closing edge included (`record_edge`'s
        // `Surb` branch). `me` must never come back as a peer to force a loopback through -- but
        // `b`, the relay that closed the loop, is exactly who a forced loopback should target,
        // and must still be reported.
        let me = pubkey_from(&SECRET_0);
        let b = pubkey_from(&SECRET_1);

        let graph = ChannelGraph::new(me);
        graph.add_node(b);
        graph.upsert_edge(&b, &me, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 0,
            });
        });

        assert_eq!(
            graph.surb_anomalous_peers(),
            vec![b],
            "the closing edge's relay must be reported in place of me"
        );
    }

    #[test]
    fn surb_anomalous_peers_forwards_through_arc() {
        let me = pubkey_from(&SECRET_0);
        let anomalous = pubkey_from(&SECRET_1);

        let graph = ChannelGraph::new(me);
        graph.add_node(anomalous);
        graph.upsert_edge(&me, &anomalous, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 0,
            });
        });

        let direct = graph.surb_anomalous_peers();
        let shared: Arc<ChannelGraph> = Arc::new(graph);
        let via_arc = shared.surb_anomalous_peers();

        assert_eq!(
            via_arc, direct,
            "Arc<ChannelGraph> must forward to ChannelGraph's real override, not the trait's empty default"
        );
        assert_eq!(via_arc, vec![anomalous]);
    }
}
