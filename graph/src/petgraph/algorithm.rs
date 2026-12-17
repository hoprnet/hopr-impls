//! Adaptation of the algorithm for `petgraph::algo::simple_path::all_simple_paths_multi` to accept
//! a cost function interacting with the edge weight.

use std::{
    collections::HashSet,
    hash::{BuildHasher, Hash},
    iter::from_fn,
};

use indexmap::IndexSet;
use petgraph::{
    Direction::{Incoming, Outgoing},
    graph::{EdgeIndex, NodeIndex},
    stable_graph::StableDiGraph,
    visit::{EdgeRef, IntoEdgeReferences, IntoEdgesDirected, NodeCount, NodeIndexable},
};
use rand::{RngExt, seq::SliceRandom};
use smallvec::SmallVec;

/// How outgoing edges at each DFS node are ordered before exploration.
pub(crate) enum EdgeOrder<W> {
    /// Uniform random permutation (used by probing to cover the topology without bias).
    Uniform,
    /// Weighted random permutation without replacement (Efraimidis-Spirakis via ascending
    /// exponential keys `-ln(U) / weight`), surfacing low-latency/high-score paths first under
    /// bounded `take_count` while preserving randomness.
    Weighted(W),
}

fn order_edges<E, W>(edges: &mut SmallVec<[E; 16]>, order: &EdgeOrder<W>, rng: &mut impl rand::Rng)
where
    E: EdgeRef,
    W: Fn(&E::Weight) -> f64,
{
    match order {
        EdgeOrder::Uniform => edges.shuffle(rng),
        EdgeOrder::Weighted(weight_fn) => {
            if edges.len() <= 1 {
                return;
            }
            let mut keyed: SmallVec<[(f64, E); 16]> = edges
                .drain(..)
                .map(|edge| {
                    let w = weight_fn(edge.weight());
                    let w = if w.is_finite() && w > 0.0 { w } else { 1e-6 };
                    let u = rng.random::<f64>().max(f64::MIN_POSITIVE);
                    (-u.ln() / w, edge)
                })
                .collect();
            keyed.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
            edges.extend(keyed.into_iter().map(|(_, edge)| edge));
        }
    }
}

/// Calculate all simple paths from a source node to any of several target nodes.
///
/// This function is a variant of `all_simple_paths` that accepts a `HashSet` of
/// target nodes instead of a single one. A path is yielded as soon as it reaches any
/// node in the `to` set.
///
/// # Performance Considerations
///
/// The efficiency of this function hinges on the graph's structure. It provides significant
/// performance gains on graphs where paths share long initial segments (e.g., trees and DAGs),
/// as the benefit of a single traversal outweighs the `HashSet` lookup overhead.
///
/// Conversely, in dense graphs where paths diverge quickly or for targets very close
/// to the source, the lookup overhead could make repeated calls to `all_simple_paths`
/// a faster alternative.
///
/// **Note**: If security is not a concern, a faster hasher (e.g., `FxBuildHasher`)
/// can be specified to minimize the `HashSet` lookup overhead.
///
/// # Arguments
/// * `graph`: an input graph.
/// * `from`: an initial node of desired paths.
/// * `to`: a `HashSet` of target nodes. A path is yielded as soon as it reaches any node in this set.
/// * `excluded_nodes`: an optional set of nodes to exclude from all returned paths. Excluded nodes are pre-seeded into
///   the visited set so the DFS never enters a branch containing them. Passing `Some(&empty)` or `None` is equivalent
///   to the default behavior (no exclusions). If `from` is in the excluded set, it is ignored — the source is always
///   reachable.
/// * `min_intermediate_nodes`: the minimum number of nodes in the desired paths.
/// * `max_intermediate_nodes`: the maximum number of nodes in the desired paths (optional).
/// * `initial_cost`: the starting cost value before any edges are traversed.
/// * `min_cost`: an optional threshold. If the accumulated cost drops below this value (via `PartialOrd`), the branch
///   is pruned — it is neither yielded nor explored further.
/// * `cost_fn`: an accumulator function `(accumulated_cost, &edge_weight, edge_count) -> new_cost` applied at each
///   edge. The `edge_count` is the 0-based hop number from the source (i.e., 0 for the first edge, 1 for the second,
///   etc.).
///
/// # Returns
/// Returns an iterator that produces `(path, cost)` tuples for all simple paths from `from` node to any node in the
/// `to` set, which contains at least `min_intermediate_nodes` and at most `max_intermediate_nodes` intermediate nodes,
/// if given, or limited by the graph's order otherwise. The cost is the result of folding `cost_fn` over the edge
/// weights along the path. Paths whose accumulated cost falls below `min_cost` at any point are excluded.
///
/// # Complexity
/// * Time complexity: for computing the first **k** paths, the running time will be **O(k|V| + k|E|)**.
/// * Auxiliary space: **O(|V|)**.
///
/// where **|V|** is the number of nodes and **|E|** is the number of edges.
///
/// # Example
/// ```rust,ignore
/// use petgraph::prelude::*;
/// use std::collections::HashSet;
/// use std::collections::hash_map::RandomState;
///
/// let mut graph = DiGraph::<&str, i32>::new();
///
/// let a = graph.add_node("a");
/// let b = graph.add_node("b");
/// let c = graph.add_node("c");
/// let d = graph.add_node("d");
/// graph.extend_with_edges(&[(a, b, 1), (b, c, 1), (b, d, 1)]);
///
/// // Find paths from "a" to either "c" or "d", accumulating edge costs.
/// let targets = HashSet::from_iter([c, d]);
/// let mut paths = all_simple_paths_multi::<Vec<_>, _, RandomState, _, _>(
///     &graph, a, &targets, None, 0, None, 0i32, None, |cost, weight, _| cost + weight,
/// )
///     .collect::<Vec<_>>();
///
/// paths.sort_by_key(|(p, _)| p.clone());
/// let expected_paths = vec![
///     (vec![a, b, c], 2),
///     (vec![a, b, d], 2),
/// ];
///
/// assert_eq!(paths, expected_paths);
/// ```
#[allow(clippy::too_many_arguments)]
pub fn all_simple_paths_multi<'a, TargetColl, G, S, F, C>(
    graph: G,
    from: G::NodeId,
    to: &'a HashSet<G::NodeId, S>,
    excluded_nodes: Option<&'a HashSet<G::NodeId, S>>,
    min_intermediate_nodes: usize,
    max_intermediate_nodes: Option<usize>,
    initial_cost: C,
    min_cost: Option<C>,
    cost_fn: F,
) -> impl Iterator<Item = (TargetColl, C)> + 'a
where
    G: NodeCount + IntoEdgesDirected + 'a,
    <G as IntoEdgesDirected>::EdgesDirected: 'a,
    G::NodeId: Eq + Hash,
    TargetColl: FromIterator<G::NodeId>,
    S: BuildHasher + Default,
    C: Clone + PartialOrd + 'a,
    F: Fn(C, &<<G as IntoEdgeReferences>::EdgeRef as EdgeRef>::Weight, usize) -> C + 'a,
{
    all_simple_paths_multi_where(
        graph,
        from,
        to,
        excluded_nodes,
        min_intermediate_nodes,
        max_intermediate_nodes,
        initial_cost,
        min_cost,
        cost_fn,
        |_| true,
    )
}

/// As [`all_simple_paths_multi`], but an edge for which `edge_allowed` is `false` is never walked.
///
/// A filter rather than a rejecting cost: the cost type is generic, so there is no value to return
/// that is certain to fall below `min_cost`.
#[allow(clippy::too_many_arguments)]
pub fn all_simple_paths_multi_where<'a, TargetColl, G, S, F, C, P>(
    graph: G,
    from: G::NodeId,
    to: &'a HashSet<G::NodeId, S>,
    excluded_nodes: Option<&'a HashSet<G::NodeId, S>>,
    min_intermediate_nodes: usize,
    max_intermediate_nodes: Option<usize>,
    initial_cost: C,
    min_cost: Option<C>,
    cost_fn: F,
    edge_allowed: P,
) -> impl Iterator<Item = (TargetColl, C)> + 'a
where
    G: NodeCount + IntoEdgesDirected + 'a,
    <G as IntoEdgesDirected>::EdgesDirected: 'a,
    G::NodeId: Eq + Hash,
    TargetColl: FromIterator<G::NodeId>,
    S: BuildHasher + Default,
    C: Clone + PartialOrd + 'a,
    F: Fn(C, &<<G as IntoEdgeReferences>::EdgeRef as EdgeRef>::Weight, usize) -> C + 'a,
    P: Fn(&<<G as IntoEdgeReferences>::EdgeRef as EdgeRef>::Weight) -> bool + 'a,
{
    all_simple_paths_multi_observed(
        graph,
        from,
        to,
        excluded_nodes,
        None,
        min_intermediate_nodes,
        max_intermediate_nodes,
        initial_cost,
        min_cost,
        move |c, w, i, _, _| cost_fn(c, w, i),
        edge_allowed,
        |_, _| true,
        EdgeOrder::<fn(&_) -> f64>::Uniform,
        |_, _, _| {},
    )
}

/// Decisions made by the DFS, not inferred later from graph state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BranchDecision {
    Cycle,
    Excluded,
    BelowMinimum,
    TargetTooEarly,
    DepthLimit,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn all_simple_paths_multi_observed<'a, TargetColl, G, S, F, C, P, N, W, O>(
    graph: G,
    from: G::NodeId,
    to: &'a HashSet<G::NodeId, S>,
    excluded_nodes: Option<&'a HashSet<G::NodeId, S>>,
    allowed_nodes: Option<&'a HashSet<G::NodeId, S>>,
    min_intermediate_nodes: usize,
    max_intermediate_nodes: Option<usize>,
    initial_cost: C,
    min_cost: Option<C>,
    cost_fn: F,
    edge_allowed: P,
    node_allowed: N,
    edge_order: EdgeOrder<W>,
    mut observe: O,
) -> impl Iterator<Item = (TargetColl, C)> + 'a
where
    G: NodeCount + IntoEdgesDirected + 'a,
    <G as IntoEdgesDirected>::EdgesDirected: 'a,
    G::NodeId: Eq + Hash,
    TargetColl: FromIterator<G::NodeId>,
    S: BuildHasher + Default,
    C: Clone + PartialOrd + 'a,
    F: Fn(C, &<<G as IntoEdgeReferences>::EdgeRef as EdgeRef>::Weight, usize, G::NodeId, G::NodeId) -> C + 'a,
    P: Fn(&<<G as IntoEdgeReferences>::EdgeRef as EdgeRef>::Weight) -> bool + 'a,
    N: Fn(&IndexSet<G::NodeId, S>, G::NodeId) -> bool + 'a,
    W: Fn(&<<G as IntoEdgeReferences>::EdgeRef as EdgeRef>::Weight) -> f64 + 'a,
    O: FnMut(&IndexSet<G::NodeId, S>, &<G as IntoEdgeReferences>::EdgeRef, BranchDecision) + 'a,
{
    let max_nodes = if let Some(l) = max_intermediate_nodes {
        l + 2
    } else {
        graph.node_count()
    };

    let min_nodes = min_intermediate_nodes + 2;

    // list of visited nodes
    let mut visited: IndexSet<G::NodeId, S> = IndexSet::from_iter(Some(from));
    // list of edges from currently exploring path nodes,
    // last elem is an ordered vec of edges of last visited node
    let mut rng = rand::rng();
    let mut initial: SmallVec<[_; 16]> = graph.edges_directed(from, Outgoing).collect();
    order_edges(&mut initial, &edge_order, &mut rng);
    let mut stack = Vec::with_capacity(max_nodes);
    stack.push(initial.into_iter());
    // accumulated cost at each depth level, parallel to visited
    let mut costs: Vec<C> = Vec::with_capacity(max_nodes);
    costs.push(initial_cost);

    from_fn(move || {
        while let Some(edges) = stack.last_mut() {
            if let Some(edge) = edges.next() {
                let child = edge.target();

                // Excluded nodes checked separately — not inserted into `visited` — so they
                // never appear in the yielded path. Excluding `from` is a no-op since it's
                // already in `visited` at position 0.
                if visited.contains(&child) {
                    observe(&visited, &edge, BranchDecision::Cycle);
                    continue;
                }
                if excluded_nodes.is_some_and(|excl| excl.contains(&child))
                    || allowed_nodes.is_some_and(|allowed| !allowed.contains(&child))
                    || !node_allowed(&visited, child)
                {
                    observe(&visited, &edge, BranchDecision::Excluded);
                    continue;
                }

                // Last, since the predicate can be costly (the starved verdict reads the evidence windows).
                if !edge_allowed(edge.weight()) {
                    continue;
                }

                // initialized by `from` so is always at least len 1
                let current_nodes = visited.len();
                let new_cost = cost_fn(
                    costs.last().unwrap().clone(),
                    edge.weight(),
                    current_nodes - 1,
                    edge.source(),
                    child,
                );

                // Prune branch if cost drops below threshold
                if let Some(ref min) = min_cost
                    && new_cost < *min
                {
                    observe(&visited, &edge, BranchDecision::BelowMinimum);
                    continue;
                }

                let mut valid_path: Option<(TargetColl, C)> = None;

                // Check if we've reached a target node
                if to.contains(&child) && (current_nodes + 1) >= min_nodes {
                    valid_path = Some((
                        visited.iter().cloned().chain(Some(child)).collect::<TargetColl>(),
                        new_cost.clone(),
                    ));
                }

                if to.contains(&child) && (current_nodes + 1) < min_nodes {
                    observe(&visited, &edge, BranchDecision::TargetTooEarly);
                }
                if current_nodes >= (max_nodes - 1) && !to.contains(&child) {
                    observe(&visited, &edge, BranchDecision::DepthLimit);
                }

                // Expand the search only if within max length and unexplored target nodes remain
                if (current_nodes < (max_nodes - 1)) && to.iter().any(|n| *n != child && !visited.contains(n)) {
                    visited.insert(child);
                    let mut child_edges: SmallVec<[_; 16]> = graph.edges_directed(child, Outgoing).collect();
                    order_edges(&mut child_edges, &edge_order, &mut rng);
                    stack.push(child_edges.into_iter());
                    costs.push(new_cost);
                }

                // yield the valid path if found
                if valid_path.is_some() {
                    return valid_path;
                }
            } else {
                // All edges of the current node have been explored
                stack.pop();
                visited.pop();
                costs.pop();
            }
        }
        None
    })
}

/// Target specification for exact-length path search on [`StableDiGraph`], avoiding `HashSet`
/// allocations for singleton, universal, or dense-mask target sets.
pub(crate) enum TargetSet<'a> {
    Single(NodeIndex),
    AnyExcept(NodeIndex),
    Mask(&'a [bool]),
}

impl TargetSet<'_> {
    #[inline]
    fn contains(&self, node: NodeIndex) -> bool {
        match self {
            Self::Single(dst) => node == *dst,
            Self::AnyExcept(excluded) => node != *excluded,
            Self::Mask(mask) => mask.get(node.index()).copied().unwrap_or(false),
        }
    }
}

/// Exact-length randomized simple-path search specialized for [`StableDiGraph`] (simple directed
/// graph with dense `NodeIndex`).
///
/// Preserves the exact Efraimidis-Spirakis / uniform permutation distribution over valid paths
/// while eliminating `HashSet` / `IndexSet` SipHash overhead, pre-filtering ineligible outgoing
/// edges before scoring/sorting, and using O(1) reverse-reachability lookups at the final and
/// penultimate hops.
#[allow(clippy::too_many_arguments)]
pub(crate) fn find_exact_length_paths<'a, NWeight, EWeight, F, C, P, N, W, O, L>(
    graph: &'a StableDiGraph<NWeight, ()>,
    weights: &'a [EWeight],
    edge_lookup: L,
    from: NodeIndex,
    to: TargetSet<'a>,
    excluded_nodes: Option<&'a HashSet<NodeIndex>>,
    allowed_nodes: Option<&'a [bool]>,
    length: usize,
    take_count: Option<usize>,
    initial_cost: C,
    min_cost: Option<C>,
    cost_fn: F,
    edge_allowed: P,
    node_allowed: N,
    edge_order: EdgeOrder<W>,
    mut observe: O,
) -> Vec<(SmallVec<[NodeIndex; 6]>, C)>
where
    C: Clone + PartialOrd,
    F: Fn(C, &EWeight, usize, NodeIndex, NodeIndex) -> C,
    P: Fn(&EWeight) -> bool,
    N: Fn(&[NodeIndex], NodeIndex) -> bool,
    W: Fn(&EWeight) -> f64,
    O: FnMut(&[NodeIndex], NodeIndex, NodeIndex, &EWeight, BranchDecision),
    L: Fn(NodeIndex, NodeIndex) -> Option<EdgeIndex>,
{
    if length == 0 || take_count == Some(0) {
        return Vec::new();
    }

    let bound = graph.node_bound();
    if from.index() >= bound {
        return Vec::new();
    }

    let limit = take_count.unwrap_or(usize::MAX);
    let mut results: Vec<(SmallVec<[NodeIndex; 6]>, C)> = Vec::with_capacity(take_count.unwrap_or(0).min(128));

    if let TargetSet::Single(dst) = to
        && (dst == from
            || dst.index() >= bound
            || excluded_nodes.is_some_and(|excl| excl.contains(&dst))
            || allowed_nodes.is_some_and(|allowed| !allowed.get(dst.index()).copied().unwrap_or(false)))
    {
        return Vec::new();
    }

    // Fast path for 1-edge paths to a single target: the caller's O(1) endpoint lookup (a scan of the
    // node's edge list on a hub otherwise), no DFS stack needed and no node-bound-sized predecessor table.
    if length == 1
        && let TargetSet::Single(dst) = to
    {
        if let Some(edge_idx) = edge_lookup(from, dst)
            && let Some(weight) = weights.get(edge_idx.index())
        {
            let visited = [from];
            if !node_allowed(&visited, dst) {
                observe(&visited, from, dst, weight, BranchDecision::Excluded);
            } else if edge_allowed(weight) {
                let new_cost = cost_fn(initial_cost, weight, 0, from, dst);
                if min_cost.as_ref().is_some_and(|min| new_cost < *min) {
                    observe(&visited, from, dst, weight, BranchDecision::BelowMinimum);
                } else {
                    let mut path = SmallVec::new();
                    path.push(from);
                    path.push(dst);
                    results.push((path, new_cost));
                }
            }
        }
        return results;
    }

    // No route can reach the target, so the search could stop here. For a two-edge path the first hop is the
    // penultimate one, so the base search still reports which of its edges fell below the minimum; walking
    // them costs one pass over the source's edges. Longer paths would need the whole prefix walk, so they stop.
    let reports_penultimate_rejections = length == 2 && min_cost.is_some();

    // For a singleton target `dst`, index incoming edges `u -> dst` once in O(deg_in(dst)).
    // This makes final-hop completion O(1) and prunes dead-end penultimate hops before `order_edges`.
    let incoming_to_single: Option<Vec<Option<EdgeIndex>>> = match to {
        TargetSet::Single(dst) => {
            let mut inc = vec![None; bound];
            let mut any_in = false;
            for edge in graph.edges_directed(dst, Incoming) {
                let src = edge.source().index();
                if src < bound {
                    inc[src] = Some(edge.id());
                    any_in = true;
                }
            }
            if !any_in && !reports_penultimate_rejections {
                return Vec::new();
            }
            Some(inc)
        }
        _ => None,
    };

    // For dense target masks with `length >= 2`, mark nodes that have at least one edge into
    // `target_mask` (with early-out once every node is marked) to prune dead-end penultimate hops.
    let can_reach_mask: Option<Vec<bool>> = match to {
        TargetSet::Mask(mask) if length >= 2 => {
            let mut can_reach = vec![false; bound];
            let node_count = graph.node_count();
            let mut marked = 0usize;
            for (t_idx, &is_target) in mask.iter().enumerate() {
                if !is_target {
                    continue;
                }
                for pred in graph.neighbors_directed(NodeIndex::new(t_idx), Incoming) {
                    let pi = pred.index();
                    if pi < bound && !can_reach[pi] {
                        can_reach[pi] = true;
                        marked += 1;
                    }
                }
                if marked >= node_count {
                    break;
                }
            }
            if marked == 0 && !reports_penultimate_rejections {
                return Vec::new();
            }
            Some(can_reach)
        }
        _ => None,
    };

    let mut rng = rand::rng();
    let mut visited: SmallVec<[NodeIndex; 8]> = SmallVec::new();
    visited.push(from);
    let mut visited_mask = vec![false; bound];
    visited_mask[from.index()] = true;

    let mut costs: SmallVec<[C; 8]> = SmallVec::new();
    costs.push(initial_cost);

    // Helper: collect, pre-filter, and randomly order eligible outgoing edges for `node` at
    // `depth` (where `depth = visited.len() - 1` is the 0-based hop index about to be traversed).
    let collect_ordered = |node: NodeIndex,
                           depth: usize,
                           visited: &[NodeIndex],
                           visited_mask: &[bool],
                           node_cost: &C,
                           rng: &mut rand::rngs::ThreadRng,
                           observe: &mut O|
     -> Vec<(NodeIndex, EdgeIndex)> {
        let is_final_hop = depth + 1 == length;
        let is_penultimate_hop = depth + 2 == length;

        // O(1) final hop for a singleton target: at most one edge `node -> dst`. The other edges out of `node`
        // are never looked at, so the observer hears nothing about them: a last-hop edge to a non-target
        // that the base search counts as below minimum goes unreported. Walking them would bring back the
        // scan this shortcut removes.
        if is_final_hop && let (TargetSet::Single(dst), Some(inc)) = (&to, &incoming_to_single) {
            if let Some(edge_idx) = inc[node.index()] {
                return vec![(*dst, edge_idx)];
            }
            return Vec::new();
        }

        let mut candidates: SmallVec<[(NodeIndex, EdgeIndex); 16]> = SmallVec::new();
        for edge in graph.edges_directed(node, Outgoing) {
            let child = edge.target();
            let c_idx = child.index();
            let edge_idx = edge.id();

            if visited_mask[c_idx] {
                if let Some(w) = weights.get(edge_idx.index()) {
                    observe(visited, node, child, w, BranchDecision::Cycle);
                }
                continue;
            }
            if excluded_nodes.is_some_and(|excl| excl.contains(&child))
                || allowed_nodes.is_some_and(|allowed| !allowed.get(c_idx).copied().unwrap_or(false))
                || !node_allowed(visited, child)
            {
                if let Some(w) = weights.get(edge_idx.index()) {
                    observe(visited, node, child, w, BranchDecision::Excluded);
                }
                continue;
            }
            let too_late = is_final_hop && !to.contains(child);
            let too_early = !is_final_hop && matches!(to, TargetSet::Single(dst) if child == dst);
            if too_late || too_early {
                // The edge cannot extend a path, but the base search ranks the length reasons after eligibility
                // and cost, so the observer sees an ineligible edge as nothing and a cheap one as below minimum.
                if let Some(w) = weights.get(edge_idx.index())
                    && edge_allowed(w)
                {
                    let below = min_cost
                        .as_ref()
                        .is_some_and(|min| cost_fn(node_cost.clone(), w, depth, node, child) < *min);
                    let reason = match (below, too_late) {
                        (true, _) => BranchDecision::BelowMinimum,
                        (false, true) => BranchDecision::DepthLimit,
                        (false, false) => BranchDecision::TargetTooEarly,
                    };
                    observe(visited, node, child, w, reason);
                }
                continue;
            }
            // Penultimate-hop dead-end pruning: skip `child` if it has no edge into the target set.
            // Dropping elements with zero valid completions before Efraimidis-Spirakis / uniform
            // permutation leaves the distribution over surviving valid paths identical.
            if is_penultimate_hop {
                let dead_end = incoming_to_single.as_ref().is_some_and(|inc| inc[c_idx].is_none())
                    || can_reach_mask.as_ref().is_some_and(|can_reach| !can_reach[c_idx]);
                if dead_end {
                    // The pruned edge would have been rejected by the minimum-cost check before the
                    // dead end was discovered; keep reporting that to the observer.
                    if let (Some(min), Some(w)) = (&min_cost, weights.get(edge_idx.index()))
                        && edge_allowed(w)
                        && cost_fn(node_cost.clone(), w, depth, node, child) < *min
                    {
                        observe(visited, node, child, w, BranchDecision::BelowMinimum);
                    }
                    continue;
                }
            }
            let Some(w) = weights.get(edge_idx.index()) else {
                continue;
            };
            if !edge_allowed(w) {
                continue;
            }
            candidates.push((child, edge_idx));
        }

        match &edge_order {
            EdgeOrder::Uniform => {
                candidates.shuffle(rng);
                candidates.into_vec()
            }
            EdgeOrder::Weighted(weight_fn) => {
                if candidates.len() <= 1 {
                    return candidates.into_vec();
                }
                let mut keyed: SmallVec<[(f64, NodeIndex, EdgeIndex); 16]> = candidates
                    .into_iter()
                    .map(|(child, edge_idx)| {
                        let w = weight_fn(&weights[edge_idx.index()]);
                        let w = if w.is_finite() && w > 0.0 { w } else { 1e-6 };
                        let u = rng.random::<f64>().max(f64::MIN_POSITIVE);
                        (-u.ln() / w, child, edge_idx)
                    })
                    .collect();
                keyed.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
                keyed
                    .into_iter()
                    .map(|(_, child, edge_idx)| (child, edge_idx))
                    .collect()
            }
        }
    };

    let initial = collect_ordered(from, 0, &visited, &visited_mask, &costs[0], &mut rng, &mut observe);
    let mut stack: Vec<std::vec::IntoIter<(NodeIndex, EdgeIndex)>> = Vec::with_capacity(length + 1);
    stack.push(initial.into_iter());

    while let Some(frame) = stack.last_mut() {
        if let Some((child, edge_idx)) = frame.next() {
            let current_nodes = visited.len();
            let depth = current_nodes - 1;
            let parent = visited[depth];
            let Some(weight) = weights.get(edge_idx.index()) else {
                continue;
            };

            // For the singleton O(1) final-hop shortcut, filters were not run in `collect_ordered`.
            let is_final_hop = current_nodes == length;
            if is_final_hop && matches!(to, TargetSet::Single(_)) {
                if visited_mask[child.index()] {
                    observe(&visited, parent, child, weight, BranchDecision::Cycle);
                    continue;
                }
                if !node_allowed(&visited, child) {
                    observe(&visited, parent, child, weight, BranchDecision::Excluded);
                    continue;
                }
                if !edge_allowed(weight) {
                    continue;
                }
            }

            let new_cost = cost_fn(costs.last().unwrap().clone(), weight, depth, parent, child);
            if let Some(ref min) = min_cost
                && new_cost < *min
            {
                observe(&visited, parent, child, weight, BranchDecision::BelowMinimum);
                continue;
            }

            if is_final_hop {
                let mut path: SmallVec<[NodeIndex; 6]> = SmallVec::with_capacity(length + 1);
                path.extend_from_slice(&visited);
                path.push(child);
                results.push((path, new_cost));
                if results.len() >= limit {
                    break;
                }
            } else {
                visited.push(child);
                visited_mask[child.index()] = true;
                let next_edges = collect_ordered(
                    child,
                    depth + 1,
                    &visited,
                    &visited_mask,
                    &new_cost,
                    &mut rng,
                    &mut observe,
                );
                if next_edges.is_empty() {
                    visited.pop();
                    visited_mask[child.index()] = false;
                } else {
                    stack.push(next_edges.into_iter());
                    costs.push(new_cost);
                }
            }
        } else {
            stack.pop();
            if let Some(popped) = visited.pop() {
                visited_mask[popped.index()] = false;
            }
            costs.pop();
        }
    }

    results
}

#[cfg(test)]
mod test {
    use std::collections::{HashSet, hash_map::RandomState};

    use petgraph::prelude::{DiGraph, UnGraph};

    use super::all_simple_paths_multi;

    /// Collect paths as sorted Vec<Vec<usize>> for deterministic snapshots.
    fn sorted_paths<T, I: Iterator<Item = (Vec<petgraph::graph::NodeIndex>, T)>>(iter: I) -> Vec<Vec<usize>> {
        let mut paths: Vec<Vec<usize>> = iter.map(|(v, _)| v.into_iter().map(|i| i.index()).collect()).collect();
        paths.sort();
        paths
    }

    #[test]
    fn exact_length_search_should_report_below_minimum_for_pruned_penultimate_hop() {
        use petgraph::stable_graph::StableDiGraph;

        use super::{BranchDecision, EdgeOrder, TargetSet, find_exact_length_paths};

        // S -> R, and R has no edge into T (only the unrelated X does): R is a dead-end penultimate hop.
        let mut graph = StableDiGraph::<(), ()>::new();
        let (s, r, t, x) = (
            graph.add_node(()),
            graph.add_node(()),
            graph.add_node(()),
            graph.add_node(()),
        );
        graph.add_edge(s, r, ());
        graph.add_edge(x, t, ());
        let weights = vec![1.0_f64, 1.0];

        let mut decisions = Vec::new();
        let paths = find_exact_length_paths(
            &graph,
            &weights,
            |from, to| graph.find_edge(from, to),
            s,
            TargetSet::Single(t),
            None,
            None,
            2,
            None,
            0.0_f64,
            Some(10.0),
            |cost, w, _, _, _| cost + *w,
            |_| true,
            |_, _| true,
            EdgeOrder::<fn(&f64) -> f64>::Uniform,
            |_, from, to, _, decision| decisions.push((from, to, decision)),
        );

        assert!(paths.is_empty());
        assert_eq!(decisions, vec![(s, r, BranchDecision::BelowMinimum)]);
    }

    #[test]
    fn exact_length_search_should_report_below_minimum_when_the_target_has_no_incoming_edge() {
        use petgraph::stable_graph::StableDiGraph;

        use super::{BranchDecision, EdgeOrder, TargetSet, find_exact_length_paths};

        // `T` is isolated, so no two-edge path exists, but `S -> R` is still under the minimum.
        let mut graph = StableDiGraph::<(), ()>::new();
        let (s, r, t) = (graph.add_node(()), graph.add_node(()), graph.add_node(()));
        graph.add_edge(s, r, ());
        let weights = vec![1.0_f64];

        let mut decisions = Vec::new();
        let paths = find_exact_length_paths(
            &graph,
            &weights,
            |from, to| graph.find_edge(from, to),
            s,
            TargetSet::Single(t),
            None,
            None,
            2,
            None,
            0.0_f64,
            Some(10.0),
            |cost, w, _, _, _| cost + *w,
            |_| true,
            |_, _| true,
            EdgeOrder::<fn(&f64) -> f64>::Uniform,
            |_, from, to, _, decision| decisions.push((from, to, decision)),
        );

        assert!(paths.is_empty());
        assert_eq!(decisions, vec![(s, r, BranchDecision::BelowMinimum)]);
    }

    #[test]
    fn one_edge_search_should_use_the_callers_edge_lookup() {
        use petgraph::stable_graph::StableDiGraph;

        use super::{EdgeOrder, TargetSet, find_exact_length_paths};

        let mut graph = StableDiGraph::<(), ()>::new();
        let (s, t) = (graph.add_node(()), graph.add_node(()));
        graph.add_edge(s, t, ());
        let weights = vec![1.0_f64];

        let search = |lookup: &dyn Fn(
            petgraph::graph::NodeIndex,
            petgraph::graph::NodeIndex,
        ) -> Option<petgraph::graph::EdgeIndex>| {
            find_exact_length_paths(
                &graph,
                &weights,
                lookup,
                s,
                TargetSet::Single(t),
                None,
                None,
                1,
                None,
                0.0_f64,
                None,
                |cost, w, _, _, _| cost + *w,
                |_| true,
                |_, _| true,
                EdgeOrder::<fn(&f64) -> f64>::Uniform,
                |_, _, _, _, _| {},
            )
        };

        assert_eq!(search(&|from, to| graph.find_edge(from, to)).len(), 1);
        // The lookup alone decides: an index that has no entry yields no path whatever the topology holds.
        assert!(search(&|_, _| None).is_empty());
    }

    /// Runs a two-edge search over `S -> T` and `S -> R -> {X, T}`, with `T` the only target (as a singleton or as
    /// a mask), and returns the decisions the observer saw.
    fn length_rejections(
        single: bool,
        min_cost: Option<f64>,
        edge_allowed: impl Fn(&f64) -> bool,
        node_allowed: impl Fn(&[petgraph::graph::NodeIndex], petgraph::graph::NodeIndex) -> bool,
    ) -> Vec<(usize, usize, super::BranchDecision)> {
        use petgraph::stable_graph::StableDiGraph;

        use super::{EdgeOrder, TargetSet, find_exact_length_paths};

        let mut graph = StableDiGraph::<(), ()>::new();
        let (s, r, t, x) = (
            graph.add_node(()),
            graph.add_node(()),
            graph.add_node(()),
            graph.add_node(()),
        );
        graph.add_edge(s, t, ());
        graph.add_edge(s, r, ());
        graph.add_edge(r, x, ());
        graph.add_edge(r, t, ());
        // Values multiply along a path. `S -> T` and `R -> X` fall under a minimum of 10; `S -> R` and `R -> T` do not.
        let weights = vec![1.0_f64, 20.0, 0.1, 20.0];
        let mask = [false, false, true, false];
        let to = if single {
            TargetSet::Single(t)
        } else {
            TargetSet::Mask(&mask)
        };

        let mut decisions = Vec::new();
        find_exact_length_paths(
            &graph,
            &weights,
            |from, to| graph.find_edge(from, to),
            s,
            to,
            None,
            None,
            2,
            None,
            1.0_f64,
            min_cost,
            |cost, w, _, _, _| cost * *w,
            edge_allowed,
            node_allowed,
            EdgeOrder::<fn(&f64) -> f64>::Uniform,
            |_, from, to, _, decision| decisions.push((from.index(), to.index(), decision)),
        );
        decisions.sort_by_key(|(from, to, _)| (*from, *to));
        decisions
    }

    #[test]
    fn exact_length_search_should_report_below_minimum_before_target_too_early() {
        use super::BranchDecision::{BelowMinimum, TargetTooEarly};

        // `S -> T` ends the path at one edge, but it is also under the minimum: the base search says so first.
        assert_eq!(
            length_rejections(true, Some(10.0), |_| true, |_, _| true)
                .into_iter()
                .filter(|(_, to, _)| *to == 2)
                .collect::<Vec<_>>(),
            vec![(0, 2, BelowMinimum)]
        );
        assert_eq!(
            length_rejections(true, None, |_| true, |_, _| true)
                .into_iter()
                .filter(|(_, to, _)| *to == 2)
                .collect::<Vec<_>>(),
            vec![(0, 2, TargetTooEarly)]
        );
    }

    #[test]
    fn exact_length_search_should_report_below_minimum_before_depth_limit() {
        use super::BranchDecision::{BelowMinimum, DepthLimit};

        // `R -> X` closes the path on a node that is no target and multiplies the value down to 2.
        let at = |min| {
            length_rejections(false, min, |_| true, |_, _| true)
                .into_iter()
                .filter(|(from, to, _)| (*from, *to) == (1, 3))
                .collect::<Vec<_>>()
        };
        assert_eq!(at(None), vec![(1, 3, DepthLimit)]);
        assert_eq!(at(Some(10.0)), vec![(1, 3, BelowMinimum)]);
    }

    #[test]
    fn exact_length_search_should_report_excluded_before_depth_limit() {
        use super::BranchDecision::Excluded;

        let x = 3;
        let decisions = length_rejections(false, None, |_| true, move |_, child| child.index() != x);
        assert!(decisions.contains(&(1, 3, Excluded)), "{decisions:?}");
    }

    #[test]
    fn exact_length_search_should_not_report_an_edge_the_predicate_rejects() {
        // The base search drops an ineligible edge silently, whatever its length.
        let decisions = length_rejections(false, None, |w| *w != 0.1, |_, _| true);
        assert!(
            decisions.iter().all(|(from, to, _)| (*from, *to) != (1, 3)),
            "{decisions:?}"
        );
    }

    #[test]
    fn undirected_graph_should_find_all_paths_to_multiple_targets() {
        let graph = UnGraph::<i32, i32>::from_edges([(0, 1), (1, 2), (2, 3), (2, 4)]);
        let targets = HashSet::from_iter([3.into(), 4.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn directed_graph_should_find_all_paths_to_multiple_targets() {
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 3), (2, 4)]);
        let targets = HashSet::from_iter([3.into(), 4.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn undirected_graph_should_respect_max_intermediate_nodes() {
        let graph = UnGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 3), (2, 4)]);
        let targets = HashSet::from_iter([3.into(), 4.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            Some(2),
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn max_intermediate_nodes_should_not_be_exceeded_when_target_connects_to_target() {
        // Chain: 0->1->2->3, targets={2,3}, max_intermediate_nodes=1
        // Only [0,1,2] is valid (1 intermediate node).
        // Bug: the algorithm also yields [0,1,2,3] (2 intermediate nodes) because
        // it expands through target 2 to reach target 3, pushing visited to max_nodes,
        // then yields the grandchild path without checking the max length.
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 3)]);
        let targets = HashSet::from_iter([2.into(), 3.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            Some(1),
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn directed_graph_should_respect_max_intermediate_nodes() {
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 3), (2, 4)]);
        let targets = HashSet::from_iter([3.into(), 4.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            Some(2),
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn inline_targets_should_yield_both_short_and_long_paths() {
        let graph = UnGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 3)]);
        let targets = HashSet::from_iter([2.into(), 3.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn cyclic_graph_should_yield_only_simple_paths() {
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 0), (1, 3)]);
        let targets = HashSet::from_iter([2.into(), 3.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn source_in_target_set_should_not_yield_zero_length_path() {
        let graph = UnGraph::<i32, ()>::from_edges([(0, 1), (1, 2)]);
        let targets = HashSet::from_iter([0.into(), 1.into(), 2.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn non_trivial_graph_should_find_all_simple_paths() {
        let graph = DiGraph::<i32, ()>::from_edges([
            (0, 1),
            (1, 2),
            (2, 3),
            (3, 4),
            (0, 5),
            (1, 5),
            (1, 3),
            (5, 4),
            (4, 2),
            (4, 3),
        ]);
        let targets = HashSet::from_iter([2.into(), 3.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            1.into(),
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn min_intermediate_nodes_should_exclude_shorter_paths() {
        let graph = UnGraph::<i32, ()>::from_edges([(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)]);
        let targets = HashSet::from_iter([1.into(), 3.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            None,
            2,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        insta::assert_yaml_snapshot!(paths);
    }

    #[test]
    fn multiplicative_cost_should_accumulate_along_path() {
        // 0 --0.9--> 1 --0.8--> 2 --0.7--> 3
        //                  \--0.6--> 4
        let mut graph = DiGraph::<(), f64>::new();
        let n: Vec<_> = (0..5).map(|_| graph.add_node(())).collect();
        graph.extend_with_edges([
            (n[0], n[1], 0.9),
            (n[1], n[2], 0.8),
            (n[2], n[3], 0.7),
            (n[1], n[4], 0.6),
        ]);

        let targets = HashSet::from_iter([n[3], n[4]]);
        let results: Vec<(Vec<_>, f64)> = all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            n[0],
            &targets,
            None,
            0,
            None,
            1.0,
            None,
            |c, w, _| c * w,
        )
        .map(|(v, cost): (Vec<_>, f64)| (v.into_iter().map(|i| i.index()).collect(), cost))
        .collect();

        // Path 0->1->2->3: cost = 1.0 * 0.9 * 0.8 * 0.7 = 0.504
        // Path 0->1->4:     cost = 1.0 * 0.9 * 0.6 = 0.54
        assert_eq!(results.len(), 2);
        for (path, cost) in &results {
            match path.as_slice() {
                [0, 1, 2, 3] => assert!((cost - 0.504).abs() < 1e-9),
                [0, 1, 4] => assert!((cost - 0.54).abs() < 1e-9),
                other => panic!("unexpected path: {other:?}"),
            }
        }
    }

    #[test]
    fn min_cost_should_prune_path_falling_below_threshold() {
        // 0 --0.9--> 1 --0.8--> 2 --0.7--> 3
        //                  \--0.6--> 4
        // With min_cost = 0.51, path 0->1->2->3 (cost 0.504) is pruned at the 2->3 edge,
        // but 0->1->4 (cost 0.54) survives.
        let mut graph = DiGraph::<(), f64>::new();
        let n: Vec<_> = (0..5).map(|_| graph.add_node(())).collect();
        graph.extend_with_edges([
            (n[0], n[1], 0.9),
            (n[1], n[2], 0.8),
            (n[2], n[3], 0.7),
            (n[1], n[4], 0.6),
        ]);

        let targets = HashSet::from_iter([n[3], n[4]]);
        let results: Vec<(Vec<_>, f64)> = all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            n[0],
            &targets,
            None,
            0,
            None,
            1.0,
            Some(0.51),
            |c, w, _| c * w,
        )
        .map(|(v, cost): (Vec<_>, f64)| (v.into_iter().map(|i| i.index()).collect(), cost))
        .collect();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, vec![0, 1, 4]);
        assert!((results[0].1 - 0.54).abs() < 1e-9);
    }

    #[test]
    fn min_cost_should_prune_entire_branch_on_low_first_edge() {
        // 0 --0.1--> 1 --0.9--> 2
        //      \--0.9--> 3 --0.9--> 2
        // With min_cost = 0.5, the 0->1 edge (cost 0.1) is pruned immediately,
        // so only 0->3->2 (cost 0.81) is found.
        let mut graph = DiGraph::<(), f64>::new();
        let n: Vec<_> = (0..4).map(|_| graph.add_node(())).collect();
        graph.extend_with_edges([
            (n[0], n[1], 0.1),
            (n[1], n[2], 0.9),
            (n[0], n[3], 0.9),
            (n[3], n[2], 0.9),
        ]);

        let targets = HashSet::from_iter([n[2]]);
        let results: Vec<(Vec<_>, f64)> = all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            n[0],
            &targets,
            None,
            0,
            None,
            1.0,
            Some(0.5),
            |c, w, _| c * w,
        )
        .map(|(v, cost): (Vec<_>, f64)| (v.into_iter().map(|i| i.index()).collect(), cost))
        .collect();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, vec![0, 3, 2]);
        assert!((results[0].1 - 0.81).abs() < 1e-9);
    }

    #[test]
    fn min_cost_should_yield_empty_when_all_paths_below_threshold() {
        // 0 --0.3--> 1 --0.3--> 2
        // With min_cost = 0.5, the 0->1 edge (cost 0.3) is pruned immediately,
        // so no paths are found.
        let mut graph = DiGraph::<(), f64>::new();
        let n: Vec<_> = (0..3).map(|_| graph.add_node(())).collect();
        graph.extend_with_edges([(n[0], n[1], 0.3), (n[1], n[2], 0.3)]);

        let targets = HashSet::from_iter([n[2]]);
        let results: Vec<(Vec<_>, f64)> = all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            n[0],
            &targets,
            None,
            0,
            None,
            1.0,
            Some(0.5),
            |c, w, _| c * w,
        )
        .map(|(v, cost): (Vec<_>, f64)| (v.into_iter().map(|i| i.index()).collect(), cost))
        .collect();

        assert!(results.is_empty());
    }

    #[test]
    fn excluded_nodes_should_prune_branches_containing_them() {
        // 0 → 1 → 2 → 3
        //      ↘ 4 → 3
        // Excluding node 2 forces the DFS to take only the 0→1→4→3 branch.
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2), (2, 3), (1, 4), (4, 3)]);
        let targets = HashSet::from_iter([3.into()]);
        let excluded: HashSet<petgraph::graph::NodeIndex, RandomState> = HashSet::from_iter([2.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            Some(&excluded),
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        assert_eq!(paths, vec![vec![0, 1, 4, 3]]);
    }

    #[test]
    fn excluded_target_yields_no_paths() {
        // If the only target is excluded, no paths should be returned.
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2)]);
        let targets = HashSet::from_iter([2.into()]);
        let excluded: HashSet<petgraph::graph::NodeIndex, RandomState> = HashSet::from_iter([2.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            Some(&excluded),
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        assert!(paths.is_empty());
    }

    #[test]
    fn complete_graph_should_yield_all_and_only_simple_paths() {
        use petgraph::graph::NodeIndex;

        // Build K5: complete directed graph on 5 nodes (every ordered pair gets an edge).
        let edges: Vec<(u32, u32)> = (0u32..5)
            .flat_map(|a| (0u32..5).filter(move |&b| b != a).map(move |b| (a, b)))
            .collect();
        let graph = DiGraph::<i32, ()>::from_edges(edges);

        let src: NodeIndex = 0.into();
        let dst: NodeIndex = 4.into();
        let targets = HashSet::from_iter([dst]);

        // ── Without exclusions ─────────────────────────────────────────────
        let all_paths: Vec<(Vec<NodeIndex>, i32)> = all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            src,
            &targets,
            None,
            0,
            None,
            0,
            None,
            |c, _, _| c,
        )
        .collect();

        // Intermediate pool = {1, 2, 3} (3 nodes).
        // Simple paths = P(3,0) + P(3,1) + P(3,2) + P(3,3) = 1 + 3 + 6 + 6 = 16.
        assert_eq!(all_paths.len(), 16, "expected 16 simple paths in K5 from 0 to 4");

        for (path, _) in &all_paths {
            assert_eq!(path.first(), Some(&src), "path must start at src: {path:?}");
            assert_eq!(path.last(), Some(&dst), "path must end at dst: {path:?}");
            // src and dst must not appear anywhere in the interior of the path.
            let interior = &path[1..path.len() - 1];
            assert!(!interior.contains(&src), "src repeated inside path: {path:?}");
            assert!(!interior.contains(&dst), "dst repeated inside path: {path:?}");
            // No node anywhere in the path (including src and dst) appears more than once.
            let unique: HashSet<&NodeIndex, RandomState> = path.iter().collect();
            assert_eq!(unique.len(), path.len(), "duplicate node in path: {path:?}");
        }

        // ── With excluded_nodes = {2} ──────────────────────────────────────
        let excluded: HashSet<NodeIndex, RandomState> = HashSet::from_iter([NodeIndex::from(2u32)]);
        let restricted: Vec<(Vec<NodeIndex>, i32)> = all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            src,
            &targets,
            Some(&excluded),
            0,
            None,
            0,
            None,
            |c, _, _| c,
        )
        .collect();

        // Intermediate pool shrinks to {1, 3} (2 nodes).
        // P(2,0) + P(2,1) + P(2,2) = 1 + 2 + 2 = 5.
        assert_eq!(restricted.len(), 5, "expected 5 paths when node 2 is excluded");

        for (path, _) in &restricted {
            assert!(
                !path.contains(&NodeIndex::from(2u32)),
                "excluded node 2 in path: {path:?}"
            );
            let unique: HashSet<&NodeIndex, RandomState> = path.iter().collect();
            assert_eq!(unique.len(), path.len(), "duplicate node in path: {path:?}");
        }

        // Restricted paths are a strict subset: every restricted path also appears in all_paths.
        let all_set: Vec<Vec<usize>> = all_paths
            .iter()
            .map(|(p, _)| p.iter().map(|n| n.index()).collect())
            .collect();
        for (path, _) in &restricted {
            let as_usize: Vec<usize> = path.iter().map(|n| n.index()).collect();
            assert!(
                all_set.contains(&as_usize),
                "restricted path not in all-paths: {path:?}"
            );
        }
    }

    #[test]
    fn excluded_from_should_be_ignored() {
        // Excluding the source itself must not prevent paths from starting.
        let graph = DiGraph::<i32, ()>::from_edges([(0, 1), (1, 2)]);
        let targets = HashSet::from_iter([2.into()]);
        let excluded: HashSet<petgraph::graph::NodeIndex, RandomState> = HashSet::from_iter([0.into()]);
        let paths = sorted_paths(all_simple_paths_multi::<_, _, RandomState, _, _>(
            &graph,
            0.into(),
            &targets,
            Some(&excluded),
            0,
            None,
            0,
            None,
            |c, _, _| c,
        ));
        assert_eq!(paths, vec![vec![0, 1, 2]]);
    }
}
