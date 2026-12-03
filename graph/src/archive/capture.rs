use std::time::Duration;

use hopr_api::OffchainPublicKey;
use serde::Serialize;

use super::row::{ArchiveEdge, ArchiveNode};
use crate::ChannelGraph;

/// Which edges an archive carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Every edge of the graph.
    Full,
    /// Every edge incident to this node, plus every edge updated at or after `since`.
    ///
    /// `since` is the `captured_at` of the previous archive. A `since` later than the clock reads now, as
    /// after a clock step backward, yields a full archive.
    Delta { since: Duration },
}

/// Whether an archive holds the whole graph or only the edges selected by a watermark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKind {
    Full,
    Delta,
}

/// A captured view of the graph, ready to encode. Nodes and edges are in a deterministic order.
#[derive(Clone, Debug)]
pub struct GraphArchive {
    pub kind: ArchiveKind,
    /// Wall clock at capture, as time since the Unix epoch.
    pub captured_at: Duration,
    /// The watermark of a delta archive.
    pub since: Option<Duration>,
    pub me: OffchainPublicKey,
    pub local_node_present: bool,
    /// Decimal token base units.
    pub ticket_face_value: Option<String>,
    pub edge_penalty: f64,
    pub min_ack_rate: f64,
    /// Totals of the whole graph, so a consumer of deltas can notice drift.
    pub graph_node_count: usize,
    pub graph_edge_count: usize,
    pub nodes: Vec<ArchiveNode>,
    pub edges: Vec<ArchiveEdge>,
}

impl ChannelGraph {
    /// Captures the graph for an archive.
    pub fn archive(&self, selection: Selection) -> GraphArchive {
        let _ = selection;
        GraphArchive {
            kind: ArchiveKind::Full,
            captured_at: Duration::ZERO,
            since: None,
            me: self.me,
            local_node_present: false,
            ticket_face_value: None,
            edge_penalty: self.edge_penalty,
            min_ack_rate: self.min_ack_rate,
            graph_node_count: 0,
            graph_edge_count: 0,
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Context;
    use hopr_api::{
        graph::{
            NetworkGraphView, NetworkGraphWrite,
            traits::{Balance, EdgeObservableWrite, EdgeWeightType},
        },
        types::crypto::prelude::{Keypair, OffchainKeypair},
    };

    use super::*;
    use crate::petgraph::diagnostics::observe;

    fn key(i: u8) -> anyhow::Result<OffchainPublicKey> {
        Ok(*OffchainKeypair::from_secret(&[i; 32])?.public())
    }

    #[test]
    fn archive_should_project_the_sampled_observation_when_an_edge_has_every_stream() -> anyhow::Result<()> {
        let (me, peer) = (key(1)?, key(2)?);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(15))));
            obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(40))));
            obs.record(EdgeWeightType::Balance(Some(Balance::from(5_000u64))));
        });
        let obs = graph.edge(&me, &peer).context("the edge was just created")?;

        let archive = graph.archive(Selection::Full);

        let row = archive
            .edges
            .iter()
            .find(|edge| archive.nodes[edge.src].key == me.to_string() && archive.nodes[edge.dst].key == peer.to_string())
            .context("the archive must hold the edge")?;
        assert_eq!(serde_json::to_value(&row.observation)?, serde_json::to_value(observe(&obs))?);
        assert_eq!(row.extras, obs.archive_extras());
        Ok(())
    }
}
