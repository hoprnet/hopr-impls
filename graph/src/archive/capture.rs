use std::{
    collections::{HashMap, HashSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hopr_api::OffchainPublicKey;
use petgraph::{
    graph::NodeIndex,
    visit::{EdgeRef, IntoEdgeReferences},
};

use super::row::{ArchiveEdge, ArchiveNode};
use crate::{ChannelGraph, Observations, petgraph::diagnostics::observe};

/// A captured view of the whole graph, ready to encode. Nodes and edges are in a deterministic order.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct GraphArchive {
    /// Wall clock at capture, as time since the Unix epoch.
    pub captured_at: Duration,
    /// The node the graph belongs to.
    pub me: OffchainPublicKey,
    /// Whether the graph holds `me`.
    pub local_node_present: bool,
    /// Decimal token base units.
    pub ticket_face_value: Option<String>,
    /// The graph's multiplier for an edge with no probe observations.
    pub edge_penalty: f64,
    /// The graph's acknowledgement floor, below which the data path rejects an edge.
    pub min_ack_rate: f64,
    /// Every node the graph has, by `n`, in key order.
    pub nodes: Vec<ArchiveNode>,
    /// Every edge of the graph, in `(src, dst)` order.
    pub edges: Vec<ArchiveEdge>,
}

impl ChannelGraph {
    /// Captures the whole graph for an archive.
    ///
    /// Reads the ticket face value, then takes the graph's read lock for one pass that copies every edge, and
    /// builds the rows after releasing it. This is the sequence of the sampled reporter, and the two locks are
    /// never held together. The read is synchronous: run it off the async executor. The lock is held for about
    /// half a microsecond per edge, so a graph of 400,000 edges blocks writers for about 190 ms.
    pub fn archive(&self) -> GraphArchive {
        let face = *self.ticket_face_value.read();
        let inner = self.inner.read();
        let captured_at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let me = inner.indices.get_by_left(&self.me).copied();

        let picked: Vec<(NodeIndex, NodeIndex, Observations)> = inner
            .graph
            .edge_references()
            .filter_map(|edge| {
                let obs = inner.edge_weight(edge.id())?;
                Some((edge.source(), edge.target(), *obs))
            })
            .collect();
        // The nodes the graph has, not its vertices: `remove_node` leaves an emptied vertex behind to hold its
        // slot, and a key that is added again gets a new vertex.
        let wanted: HashSet<NodeIndex> = inner.indices.right_values().copied().collect();
        let mut keys: Vec<(NodeIndex, OffchainPublicKey)> =
            wanted.into_iter().map(|index| (index, inner.graph[index])).collect();
        drop(inner);

        keys.sort_by(|(_, left), (_, right)| AsRef::<[u8]>::as_ref(left).cmp(AsRef::<[u8]>::as_ref(right)));
        let position: HashMap<NodeIndex, usize> = keys.iter().enumerate().map(|(n, (index, _))| (*index, n)).collect();
        let nodes = keys
            .iter()
            .enumerate()
            .map(|(n, (_, key))| ArchiveNode {
                n,
                key: key.to_string(),
            })
            .collect();
        // An edge never joins a removed node: `remove_node` drops its edges, so each endpoint is in `position`.
        // Consumed, so each copied `Observations` is freed as its row is built instead of living beside every row.
        let mut edges: Vec<ArchiveEdge> = picked
            .into_iter()
            .map(|(src, dst, obs)| ArchiveEdge {
                src: position[&src],
                dst: position[&dst],
                observation: observe(&obs),
                extras: obs.archive_extras(),
            })
            .collect();
        edges.sort_by_key(|edge| (edge.src, edge.dst));

        GraphArchive {
            captured_at,
            me: self.me,
            local_node_present: me.is_some(),
            ticket_face_value: face.map(|value| value.to_string()),
            edge_penalty: self.edge_penalty,
            min_ack_rate: self.min_ack_rate,
            nodes,
            edges,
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

        let archive = graph.archive();
        let sampled = serde_json::to_value(graph.state(None)?)?;

        let row = archive
            .edges
            .iter()
            .find(|edge| {
                archive.nodes[edge.src].key == me.to_string() && archive.nodes[edge.dst].key == peer.to_string()
            })
            .context("the archive must hold the edge")?;
        let sampled_edge = sampled["local_edges"]
            .as_array()
            .and_then(|edges| {
                edges
                    .iter()
                    .find(|edge| edge["source"] == me.to_string() && edge["destination"] == peer.to_string())
            })
            .context("the sampled reporter must hold the edge")?;
        assert_eq!(
            serde_json::to_value(&row.observation)?,
            sampled_edge["observation"],
            "the archive and the sampled reporter must project one edge the same way"
        );
        assert_eq!(row.extras, obs.archive_extras());
        Ok(())
    }

    #[test]
    fn observation_should_read_back_from_its_json_when_the_serde_feature_is_on() -> anyhow::Result<()> {
        let (me, peer) = (key(1)?, key(2)?);
        let graph = ChannelGraph::new(me);
        graph.add_node(peer);
        graph.upsert_edge(&me, &peer, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(15))));
            obs.record(EdgeWeightType::Balance(Some(Balance::from(5_000u64))));
        });
        let archive = graph.archive();
        let row = archive.edges.first().context("the archive must hold the edge")?;

        let json = serde_json::to_value(&row.observation)?;
        let read_back: crate::diagnostics::GraphObservation = serde_json::from_value(json.clone())?;

        assert_eq!(serde_json::to_value(&read_back)?, json);
        assert_eq!(read_back.balance.as_deref(), Some("5000"));
        Ok(())
    }
}
