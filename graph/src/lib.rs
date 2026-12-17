//! The library code containing the graph data structure for transport and incentivization layer (through the "channel
//! graph").
//!
//! `NetworkGraph` is the main data structure representing the network of nodes and channels. It combines 2 layers:
//! 1. The **channel graph** layer, which represents the network topology with nodes and channels as loaded from the
//!    chain.
//! 2. The **network layer**, which represents the nodes based on their physical connectability and QoS attributes.
//!
//! What does the graph look like:
//! - Nodes are represented as vertices in the graph.
//! - Possible connections, a combination of channel availability and or network usability are represented as edges
//!   between nodes.
//!
//! ## Weights
//! The weights accumulate different properties of the edges to represent the cost of using that edge for routing or
//! whether the edge can be used at all. Weights are represented as a struct containing different fields, each
//! representing a different property of the edge. The used properties are:
//! - presence of incentivization channel with remaining balance (`Option<Balance>`)
//! - presence of peer for immediate direct network connection and its quality (`Option<ImmediateQoS>`)
//! - presence of intermediate connection through other nodes (`Option<IntermediateQoS>`)

pub mod affiliation;
#[cfg(feature = "petgraph")]
pub mod petgraph;

#[cfg(all(feature = "serde", feature = "petgraph"))]
pub mod archive;
pub mod correlation;
#[cfg(feature = "petgraph")]
mod diagnostics;
pub mod errors;
#[cfg(feature = "graph-api")]
pub mod render;
#[cfg(all(feature = "serde", feature = "petgraph"))]
mod state_dump;
pub mod weight;

pub use affiliation::{
    AffiliationConfig, AffiliationMatch, DEFAULT_IPV4_PREFIX_LEN, DEFAULT_IPV6_PREFIX_LEN, NodeAffiliation,
};
use hopr_api::OffchainPublicKey;
#[cfg(feature = "petgraph")]
pub use petgraph::graph::NodeAffiliationStore;
#[cfg(feature = "petgraph")]
pub use petgraph::traverse::{FocusRelevance, FocusedLoopback, MAX_LOOPBACK_HOPS, MIN_LOOPBACK_HOPS};
#[cfg(feature = "petgraph")]
pub use petgraph::*;
pub use weight::{
    DEFAULT_INTERMEDIATE_LATENCY_WINDOW, DEFAULT_LATENCY_HALF_SCORE_MS, DEFAULT_MIN_LOOPBACK_RETURN_RATE,
    DEFAULT_MIN_LOOPBACKS_FOR_RATE, DEFAULT_UNMEASURED_LATENCY_SCORE, LOOPBACK_WINDOW, LatencyScoringParams,
    MAX_INTERMEDIATE_LATENCY_WINDOW, MAX_LOOPBACK_WINDOW, MIN_LOOPBACK_WINDOW, Observations,
    PROBE_SUCCESS_AVERAGING_WINDOW, StarvationParams, validate_loopback_window,
};

/// A thread-safe, shareable handle to a [`ChannelGraph`].
///
/// This is a convenience alias. Since [`ChannelGraph`] uses interior mutability,
/// wrapping it in `Arc` is sufficient for concurrent sharing without an
/// external `RwLock`.
#[cfg(feature = "petgraph")]
pub type SharedChannelGraph = std::sync::Arc<ChannelGraph>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GraphNode(OffchainPublicKey);

impl From<GraphNode> for OffchainPublicKey {
    fn from(val: GraphNode) -> Self {
        val.0
    }
}

#[cfg(all(feature = "serde", feature = "petgraph"))]
mod state_reporting;

#[cfg(test)]
mod node_tests {
    use hopr_api::types::crypto::prelude::{Keypair, OffchainKeypair};

    use super::*;

    #[test]
    fn graph_node_conversion_preserves_the_public_key() -> anyhow::Result<()> {
        let key = *OffchainKeypair::from_secret(&[3; 32])?.public();
        assert_eq!(OffchainPublicKey::from(GraphNode(key)), key);
        Ok(())
    }
}
