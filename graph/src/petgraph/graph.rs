use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use bimap::BiHashMap;
use hopr_api::OffchainPublicKey;
use parking_lot::RwLock;
use petgraph::{
    graph::{EdgeIndex, NodeIndex},
    stable_graph::StableDiGraph,
};
use validator::{Validate, ValidationError, ValidationErrors};

use crate::{
    AffiliationConfig, LatencyScoringParams, NodeAffiliation, Observations, StarvationParams, errors::ChannelGraphError,
};

/// Internal mutable state of a [`ChannelGraph`], protected by a lock.
///
/// Edge topology (`StableDiGraph<OffchainPublicKey, ()>`, ~20 B/edge) is stored separately from
/// `weights: Vec<Observations>` (indexed by `EdgeIndex::index()`) so topology-only walks (BFS,
/// `find_edge`, reachability pruning) stay cache-resident instead of striding across kilobyte-sized
/// observation structs.
#[derive(Debug, Clone, Default)]
pub(crate) struct InnerGraph {
    pub(crate) graph: StableDiGraph<OffchainPublicKey, ()>,
    pub(crate) weights: Vec<Observations>,
    /// O(1) endpoint-pair to edge index lookup, avoiding O(deg_out) linked-list walks on
    /// `edge`, `has_edge`, `upsert_edge`, and telemetry attribution.
    pub(crate) edge_index: HashMap<(NodeIndex, NodeIndex), EdgeIndex>,
    pub(crate) indices: BiHashMap<OffchainPublicKey, NodeIndex>,
    /// Reverse of [`path_id::encode`](crate::petgraph::path_id::encode), maintained beside `indices`.
    ///
    /// Resolution runs per node pair while a telemetry report holds the write lock, so scanning
    /// every node and re-encoding its key made one report cost time proportional to the size of the
    /// network. Slots are 64 bits wide and derived from keys we do not choose, so one can in
    /// principle be claimed twice; the entry keeps every claimant rather than the first, which is
    /// what lets resolution keep failing closed on an ambiguous slot instead of guessing.
    pub(crate) slots: std::collections::HashMap<u64, Vec<NodeIndex>>,
    /// Per-node operator and network affiliation metadata, removed alongside vertices in `remove_node`.
    pub(crate) affiliations: HashMap<NodeIndex, NodeAffiliation>,
}

impl InnerGraph {
    /// O(1) edge lookup by endpoint indices.
    #[inline]
    pub(crate) fn find_edge(&self, src: NodeIndex, dst: NodeIndex) -> Option<EdgeIndex> {
        self.edge_index.get(&(src, dst)).copied()
    }

    /// Returns the weight of a live edge, or `None` if the edge index is absent.
    #[inline]
    pub(crate) fn edge_weight(&self, edge: EdgeIndex) -> Option<&Observations> {
        self.graph.edge_weight(edge)?;
        self.weights.get(edge.index())
    }

    /// Returns a mutable reference to the weight of a live edge, or `None` if absent.
    #[inline]
    pub(crate) fn edge_weight_mut(&mut self, edge: EdgeIndex) -> Option<&mut Observations> {
        self.graph.edge_weight(edge)?;
        self.weights.get_mut(edge.index())
    }

    /// Inserts a directed edge with its initial observations, storing weights in the parallel table.
    pub(crate) fn add_edge_with_weight(&mut self, src: NodeIndex, dst: NodeIndex, weight: Observations) -> EdgeIndex {
        let edge_idx = self.graph.add_edge(src, dst, ());
        let idx = edge_idx.index();
        if idx >= self.weights.len() {
            self.weights.resize(idx + 1, Observations::default());
        }
        self.weights[idx] = weight;
        self.edge_index.insert((src, dst), edge_idx);
        edge_idx
    }

    /// Removes a directed edge from both the topology graph and the O(1) endpoint index.
    pub(crate) fn remove_edge_between(&mut self, src: NodeIndex, dst: NodeIndex) {
        if let Some(edge_idx) = self.edge_index.remove(&(src, dst)) {
            self.graph.remove_edge(edge_idx);
        }
    }

    /// Removes a node and all of its incident edges from both the topology graph and the O(1)
    /// endpoint index.
    pub(crate) fn remove_node_by_index(&mut self, idx: NodeIndex) {
        use petgraph::visit::EdgeRef;

        let incident: Vec<(NodeIndex, NodeIndex)> = self
            .graph
            .edges_directed(idx, petgraph::Direction::Outgoing)
            .chain(self.graph.edges_directed(idx, petgraph::Direction::Incoming))
            .map(|e| (e.source(), e.target()))
            .collect();
        for pair in incident {
            self.edge_index.remove(&pair);
        }
        self.graph.remove_node(idx);
    }

    /// Records a node's health on every edge into it; `1.0` clears it. An edge added later starts
    /// unjudged until the owner records again.
    pub(crate) fn set_node_health(&mut self, idx: NodeIndex, health: f64) {
        let health = (health < 1.0).then_some(health.max(0.0));
        let mut incoming = self
            .graph
            .neighbors_directed(idx, petgraph::Direction::Incoming)
            .detach();
        while let Some((edge, _)) = incoming.next(&self.graph) {
            if let Some(observations) = self.weights.get_mut(edge.index()) {
                observations.set_health(health);
            }
        }
    }

    /// Registers a node's slot claim. Idempotent for a key already registered at that index.
    pub(crate) fn claim_slot(&mut self, key: &OffchainPublicKey, idx: NodeIndex) {
        let claimants = self.slots.entry(crate::petgraph::path_id::encode(key)).or_default();
        if !claimants.contains(&idx) {
            claimants.push(idx);
        }
    }

    /// Releases a node's slot claim, dropping the entry once nothing claims it.
    pub(crate) fn release_slot(&mut self, key: &OffchainPublicKey, idx: NodeIndex) {
        let slot = crate::petgraph::path_id::encode(key);
        if let Some(claimants) = self.slots.get_mut(&slot) {
            claimants.retain(|held| *held != idx);
            if claimants.is_empty() {
                self.slots.remove(&slot);
            }
        }
    }

    /// Returns `true` when nodes `a` and `b` share any enabled affiliation signal under `config`.
    pub(crate) fn nodes_affiliated(&self, a: NodeIndex, b: NodeIndex, config: &AffiliationConfig) -> bool {
        if !config.enabled {
            return false;
        }
        match (self.affiliations.get(&a), self.affiliations.get(&b)) {
            (Some(aff_a), Some(aff_b)) => aff_a.shares_affiliation_with(aff_b, config),
            _ => false,
        }
    }

    /// Collects all node indices sharing any enabled affiliation signal with `target`, excluding
    /// any index listed in `keep` (such as path endpoints or `self.me`).
    pub(crate) fn affiliated_node_indices(
        &self,
        target: NodeIndex,
        keep: &[NodeIndex],
        config: &AffiliationConfig,
    ) -> HashSet<NodeIndex> {
        if !config.enabled {
            return HashSet::new();
        }
        let Some(target_aff) = self.affiliations.get(&target) else {
            return HashSet::new();
        };
        if target_aff.is_empty() {
            return HashSet::new();
        }
        self.affiliations
            .iter()
            .filter(|(idx, aff)| !keep.contains(idx) && aff.shares_affiliation_with(target_aff, config))
            .map(|(idx, _)| *idx)
            .collect()
    }
}

/// A directed graph representing logical channels between nodes.
///
/// The graph is directed, with nodes representing the physical nodes in the network using
/// their [`OffchainPublicKey`] as identifier and edges representing the logical channels
/// between them. Each logical channel aggregates different weighted properties, like
/// channel capacity (calculated from the on-chain channel balance, ticket price and ticket probability)
/// and evaluated transport network properties between the nodes.
///
/// Interior mutability is provided via an internal [`RwLock`] so that all trait
/// methods (which take `&self`) can safely read and write the graph. In production
/// code, the graph is expected to be shared behind an `Arc<ChannelGraph>`.
#[derive(Debug, Clone)]
pub struct ChannelGraph {
    pub(crate) me: OffchainPublicKey,
    pub(crate) edge_penalty: f64,
    pub(crate) min_ack_rate: f64,
    pub(crate) max_plausible_loopback_rtt: std::time::Duration,
    /// How the loops over an edge judge its relay; handed to every edge this graph creates.
    pub(crate) starvation: StarvationParams,
    /// How long the loops over an edge are counted; handed to every edge this graph creates.
    pub(crate) loopback_window: std::time::Duration,
    /// Latency curve, no-timing floors, and sliding-minimum window size; handed to every edge this graph creates.
    pub(crate) latency: LatencyScoringParams,
    /// Policy governing operator and subnet exclusion during exit-aware path traversal.
    pub(crate) affiliation: AffiliationConfig,
    /// Current single-hop ticket face value, pushed in whenever the price or winning probability
    /// changes. Held once for the whole graph so a change costs one write, not an edge sweep.
    pub(crate) ticket_face_value: Arc<RwLock<Option<hopr_api::graph::traits::Balance>>>,
    pub(crate) inner: Arc<RwLock<InnerGraph>>,
    pub(crate) searches: Arc<super::search_diagnostics::SearchJournal>,
    /// Direct StateDump polls share a baseline across cloned handles.
    #[cfg(feature = "serde")]
    pub(crate) dump_previous_empty: Arc<std::sync::atomic::AtomicU64>,
}

/// Multiplier applied to an edge with no probe observations, keeping it discoverable (RFC-0010
/// §4.2.3) rather than excluded.
pub const DEFAULT_EDGE_PENALTY: f64 = 0.5;

/// Acknowledgement floor below which data-path selection rejects an immediate peer.
pub const DEFAULT_MIN_ACK_RATE: f64 = 0.1;

/// Round-trip beyond which a loopback report is treated as clock skew rather than a measurement.
pub const DEFAULT_MAX_PLAUSIBLE_LOOPBACK_RTT: std::time::Duration = std::time::Duration::from_secs(30);

/// Construction parameters of a [`ChannelGraph`], validated once by [`ChannelGraph::with_config`].
///
/// Every field is fixed for the life of the graph. The defaults are the `DEFAULT_*` constants of this module,
/// [`StarvationParams::default`] and [`LOOPBACK_WINDOW`](crate::LOOPBACK_WINDOW).
#[derive(Debug, Clone, Copy, PartialEq, smart_default::SmartDefault)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct ChannelGraphConfig {
    /// Penalty multiplier for edges lacking probe-based quality observations. In `[0, 1]`.
    #[default(DEFAULT_EDGE_PENALTY)]
    pub edge_penalty: f64,
    /// Minimum acknowledgment rate for **data** path selection; deliberately not applied to loopback probe
    /// generation. In `[0, 1]`.
    #[default(DEFAULT_MIN_ACK_RATE)]
    pub min_ack_rate: f64,
    /// Upper bound on a loopback probe RTT considered plausible; measurements above it are discarded during
    /// attribution.
    ///
    /// The bound also takes into account that some SURBs are retained in a buffer and may not come back soon
    /// enough.
    #[default(DEFAULT_MAX_PLAUSIBLE_LOOPBACK_RTT)]
    #[cfg_attr(feature = "serde", serde(with = "humantime_serde"))]
    pub max_plausible_loopback_rtt: std::time::Duration,
    /// How the loops over an edge judge its relay.
    pub starvation: StarvationParams,
    /// How long the loops over an edge are counted.
    ///
    /// The loopback generator's interval must fit twice in it; check it with
    /// `EgressConfig::validate_against_loopback_window` in `hopr-ct-full-network`. A longer window delays
    /// noticing that a relay stopped returning loops by up to the added span. Outcomes expire by whole buckets
    /// (a twelfth of the window), so it is an approximate retention period.
    #[default(crate::LOOPBACK_WINDOW)]
    #[cfg_attr(feature = "serde", serde(with = "humantime_serde"))]
    pub loopback_window: std::time::Duration,
    /// Latency curve, no-timing floors, and sliding-minimum window size for edge scoring.
    pub latency: LatencyScoringParams,
    /// Policy governing operator and subnet exclusion during exit-aware path traversal.
    pub affiliation: AffiliationConfig,
}

impl Validate for ChannelGraphConfig {
    /// Rejects an edge parameter outside `[0, 1]`, a starvation policy, latency scoring parameters,
    /// or a loopback window that would silently break the graph.
    ///
    /// The probe RTT bound is not checked.
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();

        // `contains` is false for NaN, which no comparison satisfies.
        if !(0.0..=1.0).contains(&self.edge_penalty) {
            errors.add(
                "edge_penalty",
                ValidationError::new("edge_penalty must be between 0.0 and 1.0"),
            );
        }
        if !(0.0..=1.0).contains(&self.min_ack_rate) {
            errors.add(
                "min_ack_rate",
                ValidationError::new("min_ack_rate must be between 0.0 and 1.0"),
            );
        }
        if let Err(error) = self.starvation.validate() {
            errors.add(
                "starvation",
                ValidationError::new("starvation").with_message(error.into()),
            );
        }
        if let Err(error) = crate::validate_loopback_window(self.loopback_window) {
            errors.add(
                "loopback_window",
                ValidationError::new("loopback_window").with_message(error.into()),
            );
        }
        if let Err(error) = self.latency.validate() {
            errors.add("latency", ValidationError::new("latency").with_message(error.into()));
        }
        if let Err(error) = self.affiliation.validate() {
            errors.add(
                "affiliation",
                ValidationError::new("affiliation").with_message(error.into()),
            );
        }

        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }
}

impl ChannelGraph {
    /// Creates a new channel graph with the given self identity and default edge scoring
    /// parameters (edge_penalty = 0.5, min_ack_rate = 0.1).
    ///
    /// The `me` key represents the local node which is automatically added
    /// to the graph as the first node.
    ///
    /// Production code should prefer [`with_config`](Self::with_config) to
    /// receive values from its configuration.
    pub fn new(me: OffchainPublicKey) -> Self {
        Self::with_config(me, ChannelGraphConfig::default())
            // Held by the test `default_config_should_be_valid`.
            .expect("the default config is valid")
    }

    /// Creates a new channel graph with custom edge scoring parameters and the default starvation policy
    /// and loopback window.
    ///
    /// * `me` – offchain public key of the local node (added as the first graph node).
    /// * `edge_penalty` – penalty multiplier for edges lacking probe-based quality observations.
    /// * `min_ack_rate` – minimum acknowledgment rate for **data** path selection; deliberately not applied to loopback
    ///   probe generation.
    /// * `max_plausible_loopback_rtt` – upper bound on a loopback probe RTT considered plausible; measurements above it
    ///   are discarded during attribution.
    ///
    /// # Panics
    ///
    /// Panics when `edge_penalty` or `min_ack_rate` is outside `[0, 1]`, as [`with_config`](Self::with_config)
    /// rejects it.
    #[deprecated(
        since = "0.12.2",
        note = "use `ChannelGraph::with_config`, which returns an error instead of panicking"
    )]
    pub fn with_edge_params(
        me: OffchainPublicKey,
        edge_penalty: f64,
        min_ack_rate: f64,
        max_plausible_loopback_rtt: std::time::Duration,
    ) -> Self {
        Self::with_config(
            me,
            ChannelGraphConfig {
                edge_penalty,
                min_ack_rate,
                max_plausible_loopback_rtt,
                ..ChannelGraphConfig::default()
            },
        )
        .unwrap_or_else(|error| panic!("invalid edge parameters: {error}"))
    }

    /// Creates a new channel graph with the given self identity and `config`.
    ///
    /// # Errors
    ///
    /// Fails when `config` does not pass [`Validate::validate`].
    pub fn with_config(me: OffchainPublicKey, config: ChannelGraphConfig) -> Result<Self, String> {
        config.validate().map_err(|errors| errors.to_string())?;

        let mut graph = StableDiGraph::new();
        let mut indices = BiHashMap::new();

        let idx = graph.add_node(me);
        indices.insert(me, idx);
        let mut slots: std::collections::HashMap<u64, Vec<NodeIndex>> = std::collections::HashMap::new();
        slots
            .entry(crate::petgraph::path_id::encode(&me))
            .or_default()
            .push(idx);

        Ok(Self {
            me,
            edge_penalty: config.edge_penalty,
            min_ack_rate: config.min_ack_rate,
            max_plausible_loopback_rtt: config.max_plausible_loopback_rtt,
            starvation: config.starvation,
            loopback_window: config.loopback_window,
            latency: config.latency,
            affiliation: config.affiliation,
            ticket_face_value: Arc::new(RwLock::new(None)),
            inner: Arc::new(RwLock::new(InnerGraph {
                graph,
                weights: Vec::new(),
                edge_index: HashMap::new(),
                indices,
                slots,
                affiliations: HashMap::new(),
            })),
            searches: Arc::new(Default::default()),
            #[cfg(feature = "serde")]
            dump_previous_empty: Arc::new(Default::default()),
        })
    }

    /// This graph with `starvation` deciding when the loops over an edge starve its relay. The defaults
    /// stand otherwise. Call before the graph is shared; prefer [`with_config`](Self::with_config), which
    /// takes it with the other parameters.
    ///
    /// # Errors
    ///
    /// Fails when `starvation` does not pass [`StarvationParams::validate`]: a NaN or out-of-range rate would
    /// starve every relay, or none.
    pub fn with_starvation(mut self, starvation: StarvationParams) -> Result<Self, String> {
        starvation.validate()?;
        self.starvation = starvation;
        Ok(self)
    }

    /// Returns the self-identity key of this graph.
    pub fn me(&self) -> &OffchainPublicKey {
        &self.me
    }

    /// Returns the configured penalty multiplier for edges lacking probe observations.
    pub fn edge_penalty(&self) -> f64 {
        self.edge_penalty
    }

    /// Returns the configured minimum acknowledgement rate for data path selection.
    ///
    /// Exposed so data-path callers apply the same threshold the graph was built with. Not applied
    /// to loopback probe generation, which must reach edges data selection rejects.
    pub fn min_ack_rate(&self) -> f64 {
        self.min_ack_rate
    }

    /// Returns the configured affiliation exclusion policy.
    pub fn affiliation_config(&self) -> AffiliationConfig {
        self.affiliation
    }
}

/// Storage and query operations for per-node operator and network affiliation metadata.
///
/// Modeled on [`FocusedLoopback`](crate::FocusedLoopback) so callers holding a [`ChannelGraph`] or
/// [`SharedChannelGraph`](crate::SharedChannelGraph) can attach Safe, Safe owner, and announced IP
/// metadata without breaking `hopr-api` traits.
pub trait NodeAffiliationStore {
    /// Returns the affiliation exclusion policy active on this graph.
    fn affiliation_config(&self) -> AffiliationConfig;

    /// Records or replaces `node`'s affiliation metadata, adding `node` to the graph if absent.
    ///
    /// Passing an empty [`NodeAffiliation`] clears any previously recorded entry.
    fn set_node_affiliation(&self, node: &OffchainPublicKey, affiliation: NodeAffiliation);

    /// Removes any recorded affiliation metadata for `node`.
    fn clear_node_affiliation(&self, node: &OffchainPublicKey);

    /// Returns a snapshot of `node`'s recorded affiliation metadata, if present.
    fn node_affiliation(&self, node: &OffchainPublicKey) -> Option<NodeAffiliation>;

    /// Returns `true` when `candidate` shares any enabled affiliation signal with `exit`.
    fn is_affiliated_with(&self, candidate: &OffchainPublicKey, exit: &OffchainPublicKey) -> bool;

    /// Returns every node in the graph (excluding `exit` and the local node) affiliated with `exit`.
    fn affiliated_nodes(&self, exit: &OffchainPublicKey) -> HashSet<OffchainPublicKey>;
}

impl NodeAffiliationStore for ChannelGraph {
    fn affiliation_config(&self) -> AffiliationConfig {
        self.affiliation
    }

    fn set_node_affiliation(&self, node: &OffchainPublicKey, affiliation: NodeAffiliation) {
        if affiliation.is_empty() {
            return self.clear_node_affiliation(node);
        }
        let mut inner = self.inner.write();
        let idx = if let Some(&idx) = inner.indices.get_by_left(node) {
            idx
        } else {
            let idx = inner.graph.add_node(*node);
            inner.indices.insert(*node, idx);
            inner.claim_slot(node, idx);
            idx
        };
        inner.affiliations.insert(idx, affiliation);
    }

    fn clear_node_affiliation(&self, node: &OffchainPublicKey) {
        let mut inner = self.inner.write();
        if let Some(&idx) = inner.indices.get_by_left(node) {
            inner.affiliations.remove(&idx);
        }
    }

    fn node_affiliation(&self, node: &OffchainPublicKey) -> Option<NodeAffiliation> {
        let inner = self.inner.read();
        let idx = inner.indices.get_by_left(node)?;
        inner.affiliations.get(idx).cloned()
    }

    fn is_affiliated_with(&self, candidate: &OffchainPublicKey, exit: &OffchainPublicKey) -> bool {
        let inner = self.inner.read();
        let (Some(&cand_idx), Some(&exit_idx)) =
            (inner.indices.get_by_left(candidate), inner.indices.get_by_left(exit))
        else {
            return false;
        };
        inner.nodes_affiliated(cand_idx, exit_idx, &self.affiliation)
    }

    fn affiliated_nodes(&self, exit: &OffchainPublicKey) -> HashSet<OffchainPublicKey> {
        let inner = self.inner.read();
        let Some(&exit_idx) = inner.indices.get_by_left(exit) else {
            return HashSet::new();
        };
        let mut keep = vec![exit_idx];
        if let Some(&me_idx) = inner.indices.get_by_left(&self.me) {
            keep.push(me_idx);
        }
        inner
            .affiliated_node_indices(exit_idx, &keep, &self.affiliation)
            .into_iter()
            .filter_map(|idx| inner.indices.get_by_right(&idx).copied())
            .collect()
    }
}

impl<T: NodeAffiliationStore> NodeAffiliationStore for Arc<T> {
    fn affiliation_config(&self) -> AffiliationConfig {
        (**self).affiliation_config()
    }

    fn set_node_affiliation(&self, node: &OffchainPublicKey, affiliation: NodeAffiliation) {
        (**self).set_node_affiliation(node, affiliation);
    }

    fn clear_node_affiliation(&self, node: &OffchainPublicKey) {
        (**self).clear_node_affiliation(node);
    }

    fn node_affiliation(&self, node: &OffchainPublicKey) -> Option<NodeAffiliation> {
        (**self).node_affiliation(node)
    }

    fn is_affiliated_with(&self, candidate: &OffchainPublicKey, exit: &OffchainPublicKey) -> bool {
        (**self).is_affiliated_with(candidate, exit)
    }

    fn affiliated_nodes(&self, exit: &OffchainPublicKey) -> HashSet<OffchainPublicKey> {
        (**self).affiliated_nodes(exit)
    }
}

impl hopr_api::graph::NetworkGraphView for ChannelGraph {
    type NodeId = OffchainPublicKey;
    type Observed = Observations;

    fn ticket_face_value(&self) -> Option<hopr_api::graph::traits::Balance> {
        *self.ticket_face_value.read()
    }

    fn node_count(&self) -> usize {
        self.inner.read().indices.len()
    }

    fn contains_node(&self, key: &OffchainPublicKey) -> bool {
        self.inner.read().indices.contains_left(key)
    }

    fn nodes(&self) -> futures::stream::BoxStream<'static, Self::NodeId> {
        let keys: Vec<OffchainPublicKey> = {
            let inner = self.inner.read();
            inner.indices.left_values().copied().collect()
        };

        Box::pin(futures::stream::iter(keys))
    }

    fn has_edge(&self, src: &OffchainPublicKey, dest: &OffchainPublicKey) -> bool {
        let inner = self.inner.read();
        let (Some(src_idx), Some(dest_idx)) = (inner.indices.get_by_left(src), inner.indices.get_by_left(dest)) else {
            return false;
        };
        inner.find_edge(*src_idx, *dest_idx).is_some()
    }

    fn edge(&self, src: &Self::NodeId, dest: &Self::NodeId) -> Option<Self::Observed> {
        let inner = self.inner.read();
        let src_idx = inner.indices.get_by_left(src)?;
        let dest_idx = inner.indices.get_by_left(dest)?;
        let edge_idx = inner.find_edge(*src_idx, *dest_idx)?;
        inner.edge_weight(edge_idx).copied()
    }

    fn identity(&self) -> &OffchainPublicKey {
        &self.me
    }

    fn path_slot(&self, key: &OffchainPublicKey) -> Option<u64> {
        // The same value `find_paths` writes into a `PathId`, so ids assembled from keys and ids
        // handed out by path selection resolve identically. Key-derived rather than the node index:
        // RFC-0010 §4.3.3 reserves `0` for padding, which a zero-based index cannot honour.
        self.inner
            .read()
            .indices
            .contains_left(key)
            .then(|| crate::petgraph::path_id::encode(key))
    }
}

impl hopr_api::graph::NetworkGraphWrite for ChannelGraph {
    type Error = ChannelGraphError;
    type NodeId = OffchainPublicKey;
    type Observed = Observations;

    fn add_node(&self, key: OffchainPublicKey) {
        let mut inner = self.inner.write();
        if !inner.indices.contains_left(&key) {
            let idx = inner.graph.add_node(key);
            inner.indices.insert(key, idx);
            inner.claim_slot(&key, idx);
        }
    }

    /// Removes a node and all of its incident edges, releasing its slot claim.
    ///
    /// [`PathId`](hopr_api::types::internal::routing::PathId) slots are key-derived
    /// (`path_id::encode`), not petgraph indices, so removing the vertex cannot cause slot
    /// aliasing when petgraph reuses the vacated `NodeIndex`.
    fn remove_node(&self, key: &OffchainPublicKey) {
        let mut inner = self.inner.write();
        if let Some((_, idx)) = inner.indices.remove_by_left(key) {
            inner.release_slot(key, idx);
            inner.affiliations.remove(&idx);
            inner.remove_node_by_index(idx);
        }
    }

    fn add_edge(&self, src: &OffchainPublicKey, dest: &OffchainPublicKey) -> Result<(), ChannelGraphError> {
        let mut inner = self.inner.write();
        let src_idx = inner
            .indices
            .get_by_left(src)
            .copied()
            .ok_or(ChannelGraphError::PublicKeyNodeNotFound(*src))?;
        let dest_idx = inner
            .indices
            .get_by_left(dest)
            .copied()
            .ok_or(ChannelGraphError::PublicKeyNodeNotFound(*dest))?;

        if inner.find_edge(src_idx, dest_idx).is_none() {
            inner.add_edge_with_weight(
                src_idx,
                dest_idx,
                Observations::with_params(self.starvation, self.loopback_window, self.latency),
            );
        }

        Ok(())
    }

    fn remove_edge(&self, src: &OffchainPublicKey, dest: &OffchainPublicKey) {
        let mut inner = self.inner.write();
        if let (Some(src_idx), Some(dest_idx)) = (
            inner.indices.get_by_left(src).copied(),
            inner.indices.get_by_left(dest).copied(),
        ) {
            inner.remove_edge_between(src_idx, dest_idx);
        }
    }

    /// Mutably updates the edge observations between two nodes.
    ///
    /// If the edge does not exist, it gets created first.
    ///
    /// If the nodes do not exist, they are added as well.
    #[tracing::instrument(level = "trace", skip(self, f))]
    fn upsert_edge<F>(&self, src: &OffchainPublicKey, dest: &OffchainPublicKey, f: F)
    where
        F: FnOnce(&mut Observations),
    {
        let mut inner = self.inner.write();

        let src_idx = if let Some(src_idx) = inner.indices.get_by_left(src) {
            *src_idx
        } else {
            // src node missing, add it
            let idx = inner.graph.add_node(*src);
            inner.indices.insert(*src, idx);
            inner.claim_slot(src, idx);
            idx
        };

        let dest_idx = if let Some(dest_idx) = inner.indices.get_by_left(dest) {
            *dest_idx
        } else {
            // dest node missing, add it
            let idx = inner.graph.add_node(*dest);
            inner.indices.insert(*dest, idx);
            inner.claim_slot(dest, idx);
            idx
        };

        let edge_idx = inner.find_edge(src_idx, dest_idx).unwrap_or_else(|| {
            inner.add_edge_with_weight(
                src_idx,
                dest_idx,
                Observations::with_params(self.starvation, self.loopback_window, self.latency),
            )
        });

        if let Some(weight) = inner.edge_weight_mut(edge_idx) {
            f(weight);
            tracing::trace!(%src, %dest, ?weight, "updated edge weight with an observation");
        }
    }
}

impl hopr_api::graph::NetworkGraphConnectivity for ChannelGraph {
    type NodeId = OffchainPublicKey;
    type Observed = Observations;

    fn connected_edges(&self) -> Vec<(OffchainPublicKey, OffchainPublicKey, Observations)> {
        let inner = self.inner.read();
        inner
            .graph
            .edge_indices()
            .filter_map(|ei| {
                let (src_idx, dst_idx) = inner.graph.edge_endpoints(ei)?;
                let src = inner.graph.node_weight(src_idx)?;
                let dst = inner.graph.node_weight(dst_idx)?;
                let obs = inner.edge_weight(ei)?;
                Some((*src, *dst, *obs))
            })
            .collect()
    }

    fn reachable_edges(&self) -> Vec<(OffchainPublicKey, OffchainPublicKey, Observations)> {
        let inner = self.inner.read();
        let Some(&me_idx) = inner.indices.get_by_left(&self.me) else {
            return vec![];
        };

        let mut reachable = std::collections::HashSet::new();
        let mut bfs = petgraph::visit::Bfs::new(&inner.graph, me_idx);
        while let Some(node_idx) = bfs.next(&inner.graph) {
            reachable.insert(node_idx);
        }

        inner
            .graph
            .edge_indices()
            .filter_map(|ei| {
                let (src_idx, dst_idx) = inner.graph.edge_endpoints(ei)?;
                if !reachable.contains(&src_idx) || !reachable.contains(&dst_idx) {
                    return None;
                }
                let src = inner.graph.node_weight(src_idx)?;
                let dst = inner.graph.node_weight(dst_idx)?;
                let obs = inner.edge_weight(ei)?;
                Some((*src, *dst, *obs))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;
    use hopr_api::{
        graph::{
            EdgeLinkObservable, NetworkGraphConnectivity, NetworkGraphView, NetworkGraphWrite,
            traits::{EdgeObservableRead, EdgeObservableWrite, EdgeWeightType},
        },
        types::crypto::prelude::{Keypair, OffchainKeypair},
    };

    use super::*;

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

    #[test]
    fn new_graph_contains_self_node() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        assert!(graph.contains_node(&me));
        assert_eq!(graph.node_count(), 1);
        Ok(())
    }

    #[test]
    fn empty_affiliation_should_not_register_unknown_node_but_keep_existing_one() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let known = pubkey_from(&SECRET_1);
        let unknown = pubkey_from(&SECRET_2);
        let graph = ChannelGraph::new(me);
        graph.add_node(known);
        let safe = hopr_api::Address::from([3u8; 20]);
        graph.set_node_affiliation(&known, NodeAffiliation::default().with_safe(safe));

        graph.set_node_affiliation(&unknown, NodeAffiliation::default());
        assert!(!graph.contains_node(&unknown));
        assert_eq!(None, graph.path_slot(&unknown));
        assert_eq!(graph.node_count(), 2);

        graph.set_node_affiliation(&known, NodeAffiliation::default());
        assert!(graph.contains_node(&known));
        assert_eq!(None, graph.node_affiliation(&known));

        graph.set_node_affiliation(&unknown, NodeAffiliation::default().with_safe(safe));
        assert!(graph.contains_node(&unknown), "nonempty updates still auto-register");
        Ok(())
    }

    #[test]
    fn path_slot_should_be_none_for_a_node_the_graph_does_not_know() -> anyhow::Result<()> {
        let graph = ChannelGraph::new(pubkey_from(&SECRET_0));

        assert_eq!(None, graph.path_slot(&pubkey_from(&SECRET_1)));
        Ok(())
    }

    #[test]
    fn path_slot_should_hand_out_the_slot_a_path_id_carries() -> anyhow::Result<()> {
        // Load-bearing: SURB round-trips assemble a `PathId` out of public keys via `path_slot`,
        // while path selection builds one itself. Both must name the same value, or a reported
        // round-trip credits whichever edges the wrong numbers happen to name -- silently, since a
        // mismatched slot simply fails to resolve.
        //
        // Asserted against the encoding rather than against fixed numbers: a test pinning only one
        // side passes happily while the other moves, which is how the two came to disagree. That
        // `find_paths` writes this same encoding is pinned in `traverse.rs`; the end-to-end
        // agreement is covered by the integration suite.
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let known = pubkey_from(&SECRET_1);
        graph.add_node(known);

        for key in [me, known] {
            assert_eq!(
                graph.path_slot(&key),
                Some(crate::petgraph::path_id::encode(&key)),
                "path_slot must hand out the key-derived slot a PathId carries"
            );
        }
        assert_eq!(
            None,
            graph.path_slot(&pubkey_from(&SECRET_4)),
            "a node the graph does not know has no slot"
        );
        Ok(())
    }

    #[test]
    fn a_removal_should_neither_move_another_node_nor_hand_its_slot_on() -> anyhow::Result<()> {
        // The property SURB attribution rests on. Slots are resolved when a round-trip is minted
        // and reported an interval later, so a slot that came to mean a different node in between
        // would credit edges the round-trip never traversed -- and would look entirely ordinary
        // while doing it. A vacated slot must therefore stay vacant.
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let middle = pubkey_from(&SECRET_1);
        let last = pubkey_from(&SECRET_2);
        graph.add_node(middle);
        graph.add_node(last);
        let (me_slot, middle_slot, last_slot) =
            (graph.path_slot(&me), graph.path_slot(&middle), graph.path_slot(&last));

        graph.remove_node(&middle);

        assert_eq!(None, graph.path_slot(&middle), "the removed node resolves to nothing");
        assert_eq!(me_slot, graph.path_slot(&me), "self must not move");
        assert_eq!(
            last_slot,
            graph.path_slot(&last),
            "a surviving node must keep the slot it had"
        );

        // Nor may a newcomer inherit it, which is what would make a stale id resolve to a live node.
        let newcomer = pubkey_from(&SECRET_3);
        graph.add_node(newcomer);
        assert_ne!(
            middle_slot,
            graph.path_slot(&newcomer),
            "a freed slot must not be handed to a different node"
        );
        Ok(())
    }

    #[test]
    fn adding_a_node_increases_count() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        graph.add_node(peer);
        assert!(graph.contains_node(&peer));
        assert_eq!(graph.node_count(), 2);
        Ok(())
    }

    #[test]
    fn adding_duplicate_node_is_idempotent() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        graph.add_node(peer);
        graph.add_node(peer);
        assert_eq!(graph.node_count(), 2);
        Ok(())
    }

    #[test]
    fn removing_a_node_decreases_count() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        graph.add_node(peer);
        assert_eq!(graph.node_count(), 2);
        graph.remove_node(&peer);
        assert!(!graph.contains_node(&peer));
        assert_eq!(graph.node_count(), 1);
        Ok(())
    }

    #[test]
    fn removing_nonexistent_node_is_noop() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        graph.remove_node(&pubkey_from(&SECRET_7));
        assert_eq!(graph.node_count(), 1);
        Ok(())
    }

    #[test]
    fn adding_an_edge_between_nodes() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        graph.add_node(peer);
        graph.add_edge(&me, &peer)?;
        assert!(graph.has_edge(&me, &peer));
        assert!(!graph.has_edge(&peer, &me));
        Ok(())
    }

    #[test]
    fn adding_edge_to_missing_node_errors() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        assert!(graph.add_edge(&me, &pubkey_from(&SECRET_7)).is_err());
        Ok(())
    }

    #[test]
    fn removing_a_node_also_removes_its_edges() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        graph.add_node(peer);
        graph.add_edge(&me, &peer)?;
        assert!(graph.has_edge(&me, &peer));
        graph.remove_node(&peer);
        assert!(!graph.has_edge(&me, &peer));
        Ok(())
    }

    #[tokio::test]
    async fn view_nodes_returns_all_graph_nodes() -> anyhow::Result<()> {
        use futures::StreamExt;

        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peers: Vec<_> = [SECRET_1, SECRET_2, SECRET_3, SECRET_4, SECRET_5]
            .iter()
            .map(pubkey_from)
            .collect();
        for &peer in &peers {
            graph.add_node(peer);
        }
        let nodes: Vec<_> = graph.nodes().collect().await;
        assert_eq!(nodes.len(), 6);
        assert!(nodes.contains(&me));
        for peer in &peers {
            assert!(nodes.contains(peer));
        }
        Ok(())
    }

    #[test]
    fn view_edge_returns_observations_for_existing_edge() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        graph.add_node(peer);
        graph.add_edge(&me, &peer)?;
        assert!(graph.edge(&me, &peer).is_some());
        Ok(())
    }

    #[test]
    fn view_edge_returns_none_for_missing_edge() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let peer = pubkey_from(&SECRET_1);
        assert!(graph.edge(&me, &peer).is_none());
        Ok(())
    }

    #[test]
    fn me_returns_self_identity() {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        assert_eq!(*graph.me(), me);
    }

    #[test]
    fn removing_an_edge_disconnects_nodes() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        graph.add_edge(&me, &peer)?;
        assert!(graph.has_edge(&me, &peer));

        graph.remove_edge(&me, &peer);
        assert!(!graph.has_edge(&me, &peer));
        // Nodes should still exist
        assert!(graph.contains_node(&me));
        assert!(graph.contains_node(&peer));
        Ok(())
    }

    #[test]
    fn removing_nonexistent_edge_is_noop() {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        // No edge exists — should not panic
        graph.remove_edge(&me, &peer);
        assert!(!graph.has_edge(&me, &peer));
    }

    #[test]
    fn removing_edge_for_unknown_nodes_is_noop() {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let unknown = pubkey_from(&SECRET_7);
        // Neither node known — should not panic
        graph.remove_edge(&me, &unknown);
    }

    #[test]
    fn edge_should_not_be_present_when_nodes_not_in_graph() {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let unknown = pubkey_from(&SECRET_7);
        assert!(!graph.has_edge(&me, &unknown));
        assert!(!graph.has_edge(&unknown, &me));
    }

    #[test]
    fn edge_returns_none_when_nodes_not_in_graph() {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        let unknown = pubkey_from(&SECRET_7);
        assert!(graph.edge(&me, &unknown).is_none());
        assert!(graph.edge(&unknown, &me).is_none());
    }

    #[test]
    fn graph_should_hand_its_loopback_window_to_every_edge_it_creates() -> anyhow::Result<()> {
        let (me, peer, other, third) = (
            pubkey_from(&SECRET_0),
            pubkey_from(&SECRET_1),
            pubkey_from(&SECRET_2),
            pubkey_from(&SECRET_3),
        );
        let window = std::time::Duration::from_secs(120);
        let config = ChannelGraphConfig {
            loopback_window: window,
            ..ChannelGraphConfig::default()
        };
        let graph = ChannelGraph::with_config(me, config).map_err(anyhow::Error::msg)?;
        graph.add_node(peer);
        graph.add_node(other);

        graph.add_edge(&me, &peer)?;
        graph.upsert_edge(&me, &other, |_| {});

        // A clone is the same graph, so its edges get the window too.
        let clone = graph.clone();
        clone.add_node(third);
        clone.add_edge(&me, &third)?;

        for dest in [peer, other, third] {
            let obs = graph.edge(&me, &dest).expect("edge should exist");
            assert_eq!(obs.loopback_window(), window);
        }
        Ok(())
    }

    #[test]
    fn default_config_should_be_valid() {
        // `ChannelGraph::new` builds from it and cannot fail.
        assert!(ChannelGraphConfig::default().validate().is_ok());
    }

    #[test]
    fn graph_should_use_the_default_config_when_built_without_one() -> anyhow::Result<()> {
        let (me, peer) = (pubkey_from(&SECRET_0), pubkey_from(&SECRET_1));
        let defaults = ChannelGraphConfig::default();

        for graph in [
            ChannelGraph::new(me),
            ChannelGraph::with_config(me, defaults).map_err(anyhow::Error::msg)?,
        ] {
            assert_eq!(graph.edge_penalty(), defaults.edge_penalty);
            assert_eq!(graph.loopback_window, crate::LOOPBACK_WINDOW);
            graph.add_node(peer);
            graph.add_edge(&me, &peer)?;
            let obs = graph.edge(&me, &peer).expect("edge should exist");
            assert_eq!(obs.loopback_window(), crate::LOOPBACK_WINDOW);
        }
        Ok(())
    }

    #[test]
    #[allow(deprecated)]
    fn with_edge_params_should_keep_the_edge_parameters_it_is_given() {
        let graph =
            ChannelGraph::with_edge_params(pubkey_from(&SECRET_0), 0.25, 0.2, std::time::Duration::from_secs(10));
        assert_eq!(graph.edge_penalty(), 0.25);
        assert_eq!(graph.min_ack_rate, 0.2);
        assert_eq!(graph.max_plausible_loopback_rtt, std::time::Duration::from_secs(10));
    }

    #[test]
    fn graph_should_reject_a_config_with_a_loopback_window_outside_the_bounds() {
        let me = pubkey_from(&SECRET_0);
        for window in [
            std::time::Duration::ZERO,
            crate::MIN_LOOPBACK_WINDOW - std::time::Duration::from_millis(1),
            crate::MAX_LOOPBACK_WINDOW * 2,
        ] {
            assert!(
                ChannelGraph::with_config(
                    me,
                    ChannelGraphConfig {
                        loopback_window: window,
                        ..ChannelGraphConfig::default()
                    }
                )
                .is_err(),
                "{window:?} must be rejected"
            );
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn config_should_deserialize_with_the_defaults_for_what_it_omits() -> anyhow::Result<()> {
        let config: ChannelGraphConfig = serde_json::from_str(r#"{"loopback_window": "2m"}"#)?;

        assert_eq!(config.loopback_window, std::time::Duration::from_secs(120));
        assert_eq!(
            config,
            ChannelGraphConfig {
                loopback_window: std::time::Duration::from_secs(120),
                ..ChannelGraphConfig::default()
            }
        );
        Ok(())
    }

    #[cfg(feature = "serde")]
    #[test]
    fn config_should_refuse_an_unknown_field() {
        assert!(serde_json::from_str::<ChannelGraphConfig>(r#"{"loopback_windows": "2m"}"#).is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn config_should_survive_a_serialization_round_trip() -> anyhow::Result<()> {
        let config = ChannelGraphConfig::default();
        let back: ChannelGraphConfig = serde_json::from_str(&serde_json::to_string(&config)?)?;
        assert_eq!(back, config);
        Ok(())
    }

    #[test]
    fn graph_should_reject_a_config_with_an_edge_parameter_outside_zero_to_one() {
        let me = pubkey_from(&SECRET_0);
        for value in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            for config in [
                ChannelGraphConfig {
                    edge_penalty: value,
                    ..ChannelGraphConfig::default()
                },
                ChannelGraphConfig {
                    min_ack_rate: value,
                    ..ChannelGraphConfig::default()
                },
            ] {
                assert!(
                    ChannelGraph::with_config(me, config).is_err(),
                    "{value} must be rejected"
                );
            }
        }
    }

    #[test]
    fn graph_should_accept_the_edges_of_the_zero_to_one_range() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        for value in [0.0, 1.0] {
            let config = ChannelGraphConfig {
                edge_penalty: value,
                min_ack_rate: value,
                ..ChannelGraphConfig::default()
            };
            ChannelGraph::with_config(me, config).map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }

    #[test]
    #[allow(deprecated)]
    #[should_panic(expected = "edge_penalty")]
    fn with_edge_params_should_panic_when_an_edge_parameter_is_outside_zero_to_one() {
        let _ = ChannelGraph::with_edge_params(pubkey_from(&SECRET_0), 2.0, 0.1, std::time::Duration::ZERO);
    }

    #[test]
    fn graph_should_reject_a_config_with_an_invalid_starvation_policy() {
        let config = ChannelGraphConfig {
            starvation: StarvationParams {
                min_loopbacks_for_rate: 3,
                min_return_rate: f64::NAN,
            },
            ..ChannelGraphConfig::default()
        };
        assert!(ChannelGraph::with_config(pubkey_from(&SECRET_0), config).is_err());
    }

    #[test]
    fn graph_should_reject_a_config_with_invalid_affiliation_prefix_lengths() {
        let config_v4 = ChannelGraphConfig {
            affiliation: AffiliationConfig {
                ipv4_prefix_len: Some(33),
                ..AffiliationConfig::default()
            },
            ..ChannelGraphConfig::default()
        };
        assert!(ChannelGraph::with_config(pubkey_from(&SECRET_0), config_v4).is_err());

        let config_v6 = ChannelGraphConfig {
            affiliation: AffiliationConfig {
                ipv6_prefix_len: Some(0),
                ..AffiliationConfig::default()
            },
            ..ChannelGraphConfig::default()
        };
        assert!(ChannelGraph::with_config(pubkey_from(&SECRET_0), config_v6).is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn config_should_deserialize_affiliation_overrides_and_refuse_unknown_affiliation_fields() -> anyhow::Result<()> {
        let config: ChannelGraphConfig =
            serde_json::from_str(r#"{"affiliation": {"ipv4_prefix_len": 24, "fallback_when_exhausted": false}}"#)?;
        assert_eq!(config.affiliation.ipv4_prefix_len, Some(24));
        assert_eq!(config.affiliation.ipv6_prefix_len, Some(32));
        assert!(!config.affiliation.fallback_when_exhausted);
        assert!(config.affiliation.enforce_distinct_relays);

        assert!(serde_json::from_str::<ChannelGraphConfig>(r#"{"affiliation": {"unknown_toggle": true}}"#).is_err());
        Ok(())
    }

    #[test]
    fn affiliation_store_should_handle_upserts_empty_clears_missing_nodes_and_disabled_config() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let exit = pubkey_from(&SECRET_2);
        let missing = pubkey_from(&SECRET_3);
        let safe = hopr_api::Address::from([9u8; 20]);

        let default_graph = Arc::new(ChannelGraph::new(me));
        assert_eq!(default_graph.affiliation_config(), AffiliationConfig::default());
        assert!(!default_graph.affiliation_config().enabled);
        assert_eq!(
            NodeAffiliationStore::affiliation_config(&default_graph),
            AffiliationConfig::default()
        );

        let enabled_cfg = AffiliationConfig {
            enabled: true,
            ..AffiliationConfig::default()
        };
        let graph = Arc::new(
            ChannelGraph::with_config(
                me,
                ChannelGraphConfig {
                    affiliation: enabled_cfg,
                    ..ChannelGraphConfig::default()
                },
            )
            .map_err(anyhow::Error::msg)?,
        );
        assert_eq!(graph.affiliation_config(), enabled_cfg);

        // Missing nodes return false / empty cleanly.
        assert!(!graph.is_affiliated_with(&peer, &exit));
        assert!(graph.affiliated_nodes(&missing).is_empty());

        // `set_node_affiliation` auto-adds absent nodes and clears when passed an empty affiliation.
        graph.set_node_affiliation(&peer, NodeAffiliation::default().with_safe(safe));
        graph.set_node_affiliation(&exit, NodeAffiliation::default().with_safe(safe));
        assert!(graph.contains_node(&peer));
        assert!(graph.is_affiliated_with(&peer, &exit));
        assert_eq!(graph.affiliated_nodes(&exit), HashSet::from([peer]));

        graph.set_node_affiliation(&peer, NodeAffiliation::default());
        assert!(graph.node_affiliation(&peer).is_none());
        assert!(graph.affiliated_nodes(&exit).is_empty());

        // Clearing an unadded node is a no-op; an exit with no affiliation yields empty set.
        graph.clear_node_affiliation(&missing);
        graph.clear_node_affiliation(&exit);
        assert!(graph.affiliated_nodes(&exit).is_empty());

        // Disabled config short-circuits affiliation queries.
        let disabled_graph = ChannelGraph::with_config(
            me,
            ChannelGraphConfig {
                affiliation: AffiliationConfig {
                    enabled: false,
                    ..AffiliationConfig::default()
                },
                ..ChannelGraphConfig::default()
            },
        )
        .map_err(anyhow::Error::msg)?;
        disabled_graph.set_node_affiliation(&peer, NodeAffiliation::default().with_safe(safe));
        disabled_graph.set_node_affiliation(&exit, NodeAffiliation::default().with_safe(safe));
        assert!(!disabled_graph.is_affiliated_with(&peer, &exit));
        assert!(disabled_graph.affiliated_nodes(&exit).is_empty());
        Ok(())
    }

    #[test]
    fn upsert_edge_creates_edge_when_absent() {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);

        assert!(!graph.has_edge(&me, &peer));
        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        });
        assert!(graph.has_edge(&me, &peer));

        let obs = graph.edge(&me, &peer).expect("edge should exist after upsert");
        assert!(obs.immediate_qos().is_some());
    }

    #[test]
    fn upsert_edge_updates_existing_edge() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        graph.add_edge(&me, &peer)?;

        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(100))));
        });
        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(200))));
        });

        let obs = graph.edge(&me, &peer).expect("edge should exist");
        let latency = obs
            .immediate_qos()
            .expect("should have immediate QoS")
            .average_latency()
            .expect("should have latency");
        // After two updates (100ms and 200ms), average should be between 100 and 200
        assert!(latency > std::time::Duration::from_millis(100));
        assert!(latency < std::time::Duration::from_millis(200));
        Ok(())
    }

    #[test]
    fn upsert_edge_adds_missing_dest_node_and_creates_edge() {
        let me = pubkey_from(&SECRET_0);
        let unknown = pubkey_from(&SECRET_7);
        let graph = ChannelGraph::new(me);

        assert!(!graph.contains_node(&unknown));
        graph.upsert_edge(&me, &unknown, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        });
        assert!(graph.contains_node(&unknown), "dest node should be auto-added");
        assert!(graph.has_edge(&me, &unknown), "edge should be created");
        assert!(graph.edge(&me, &unknown).unwrap().immediate_qos().is_some());
    }

    #[test]
    fn upsert_edge_adds_missing_src_node_and_creates_edge() {
        let me = pubkey_from(&SECRET_0);
        let unknown = pubkey_from(&SECRET_7);
        let graph = ChannelGraph::new(me);

        assert!(!graph.contains_node(&unknown));
        graph.upsert_edge(&unknown, &me, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        });
        assert!(graph.contains_node(&unknown), "src node should be auto-added");
        assert!(graph.has_edge(&unknown, &me), "edge should be created");
        assert!(graph.edge(&unknown, &me).unwrap().immediate_qos().is_some());
    }

    #[test]
    fn upsert_edge_adds_both_missing_nodes_and_creates_edge() {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let graph = ChannelGraph::new(me);

        assert!(!graph.contains_node(&a));
        assert!(!graph.contains_node(&b));
        graph.upsert_edge(&a, &b, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        });
        assert!(graph.contains_node(&a), "src node should be auto-added");
        assert!(graph.contains_node(&b), "dest node should be auto-added");
        assert!(graph.has_edge(&a, &b), "edge should be created");
        assert!(graph.edge(&a, &b).unwrap().immediate_qos().is_some());
    }

    #[test]
    fn removing_non_last_node_preserves_other_nodes() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(c);
        assert_eq!(graph.node_count(), 4);

        // Remove a node that is not the last one (triggers index swap in petgraph)
        graph.remove_node(&a);
        assert_eq!(graph.node_count(), 3);
        assert!(!graph.contains_node(&a));
        assert!(graph.contains_node(&me));
        assert!(graph.contains_node(&b));
        assert!(graph.contains_node(&c));

        // Verify edges can still be added to remaining nodes
        graph.add_edge(&me, &b)?;
        graph.add_edge(&me, &c)?;
        assert!(graph.has_edge(&me, &b));
        assert!(graph.has_edge(&me, &c));
        Ok(())
    }

    #[test]
    fn removing_multiple_nodes_preserves_consistency() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let c = pubkey_from(&SECRET_3);
        let d = pubkey_from(&SECRET_4);

        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(b);
        graph.add_node(c);
        graph.add_node(d);

        graph.add_edge(&me, &a)?;
        graph.add_edge(&a, &b)?;
        graph.add_edge(&b, &c)?;
        graph.add_edge(&c, &d)?;

        // Remove middle nodes
        graph.remove_node(&b);
        graph.remove_node(&c);

        assert_eq!(graph.node_count(), 3);
        assert!(graph.contains_node(&me));
        assert!(graph.contains_node(&a));
        assert!(graph.contains_node(&d));

        // Edges through removed nodes should be gone
        assert!(!graph.has_edge(&a, &b));
        assert!(!graph.has_edge(&b, &c));
        assert!(!graph.has_edge(&c, &d));

        // Edge not involving removed nodes should survive
        assert!(graph.has_edge(&me, &a));
        Ok(())
    }

    #[test]
    fn edges_are_directed() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        graph.add_edge(&me, &peer)?;

        assert!(graph.has_edge(&me, &peer));
        assert!(!graph.has_edge(&peer, &me));

        assert!(graph.edge(&me, &peer).is_some());
        assert!(graph.edge(&peer, &me).is_none());
        Ok(())
    }

    #[test]
    fn connected_edges_should_exclude_isolated_nodes() {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let isolated = pubkey_from(&SECRET_2);
        let graph = ChannelGraph::new(me);
        graph.add_node(a);
        graph.add_node(isolated); // no edges
        graph.add_edge(&me, &a).unwrap();

        let edges = graph.connected_edges();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].0, me);
        assert_eq!(edges[0].1, a);

        // isolated node must not appear
        let all_keys: std::collections::HashSet<_> = edges.iter().flat_map(|(s, d, _)| [*s, *d]).collect();
        assert!(!all_keys.contains(&isolated));
    }

    #[test]
    fn connected_edges_should_preserve_observations() {
        let me = pubkey_from(&SECRET_0);
        let peer = pubkey_from(&SECRET_1);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(42))));
        });

        let edges = graph.connected_edges();
        assert_eq!(edges.len(), 1);
        let obs = &edges[0].2;
        assert!(obs.immediate_qos().is_some());
    }

    #[test]
    fn connected_edges_should_be_empty_when_no_edges() {
        let me = pubkey_from(&SECRET_0);
        let graph = ChannelGraph::new(me);
        graph.add_node(pubkey_from(&SECRET_1));
        assert!(graph.connected_edges().is_empty());
    }

    #[test]
    fn connected_edges_should_return_all_edges_in_diamond_topology() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);
        let dest = pubkey_from(&SECRET_3);
        let graph = ChannelGraph::new(me);
        for n in [a, b, dest] {
            graph.add_node(n);
        }
        graph.add_edge(&me, &a)?;
        graph.add_edge(&me, &b)?;
        graph.add_edge(&a, &dest)?;
        graph.add_edge(&b, &dest)?;

        let edges = graph.connected_edges();
        assert_eq!(edges.len(), 4);
        Ok(())
    }

    #[test]
    fn custom_latency_scoring_params_should_apply_to_graph_edges_and_validate() -> anyhow::Result<()> {
        let me = pubkey_from(&SECRET_0);
        let a = pubkey_from(&SECRET_1);
        let b = pubkey_from(&SECRET_2);

        // Validation rejects invalid latency parameters.
        for bad in [
            LatencyScoringParams {
                half_score_ms: 0.0,
                ..LatencyScoringParams::default()
            },
            LatencyScoringParams {
                half_score_ms: f64::NAN,
                ..LatencyScoringParams::default()
            },
            LatencyScoringParams {
                unmeasured_latency_score: 1.5,
                ..LatencyScoringParams::default()
            },
            LatencyScoringParams {
                intermediate_latency_window: 0,
                ..LatencyScoringParams::default()
            },
            LatencyScoringParams {
                intermediate_latency_window: crate::MAX_INTERMEDIATE_LATENCY_WINDOW + 1,
                ..LatencyScoringParams::default()
            },
        ] {
            let cfg = ChannelGraphConfig {
                latency: bad,
                ..ChannelGraphConfig::default()
            };
            assert!(
                ChannelGraph::with_config(me, cfg).is_err(),
                "invalid latency params must be rejected: {bad:?}"
            );
        }

        // Custom parameters drive half-score, unmeasured score, and window size.
        let cfg = ChannelGraphConfig {
            latency: LatencyScoringParams {
                half_score_ms: 50.0,
                unmeasured_latency_score: 0.3,
                intermediate_latency_window: 2,
            },
            ..ChannelGraphConfig::default()
        };
        let graph = ChannelGraph::with_config(me, cfg).map_err(anyhow::Error::msg)?;

        // 1. Half-score at 50 ms gives 0.5 on a 100%-successful immediate probe.
        graph.upsert_edge(&me, &a, |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(std::time::Duration::from_millis(50))));
        });
        let imm_score = graph.edge(&me, &a).and_then(|o| o.score()).unwrap();
        assert!(
            (imm_score - 0.5).abs() < 1e-9,
            "expected 0.5 at half_score_ms, got {imm_score}"
        );

        // 2. Unmeasured intermediate SURB-only edge uses configured unmeasured_latency_score (0.3).
        graph.upsert_edge(&a, &b, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 10,
                observed: 10,
            });
        });
        let surb_score = graph.edge(&a, &b).and_then(|o| o.score()).unwrap();
        assert!(
            (surb_score - 0.3).abs() < 1e-9,
            "expected configured unmeasured_latency_score=0.3, got {surb_score}"
        );

        // 3. Sliding minimum window of size 2 evicts the 10 ms sample after two 80 ms samples.
        graph.upsert_edge(&b, &a, |obs| {
            obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(10))));
            obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(80))));
        });
        let min_while_retained = graph
            .edge(&b, &a)
            .and_then(|o| o.intermediate_qos().and_then(|q| q.average_latency()));
        assert_eq!(min_while_retained, Some(std::time::Duration::from_millis(10)));

        graph.upsert_edge(&b, &a, |obs| {
            obs.record(EdgeWeightType::Intermediate(Ok(std::time::Duration::from_millis(80))));
        });
        let min_after_eviction = graph
            .edge(&b, &a)
            .and_then(|o| o.intermediate_qos().and_then(|q| q.average_latency()));
        assert_eq!(min_after_eviction, Some(std::time::Duration::from_millis(80)));

        Ok(())
    }
}
