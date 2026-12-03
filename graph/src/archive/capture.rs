use std::{
    collections::{HashMap, HashSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hopr_api::{OffchainPublicKey, graph::traits::EdgeObservableRead};
use petgraph::{
    graph::NodeIndex,
    visit::{EdgeRef, IntoEdgeReferences},
};
use serde::Serialize;

use super::row::{ArchiveEdge, ArchiveNode};
use crate::{ChannelGraph, Observations, petgraph::diagnostics::observe};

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
    ///
    /// Reads under the graph's locks in one pass, copying only the selected edges, and builds the rows
    /// after releasing them. The locks are taken in the order of the sampled reporter (ticket face value,
    /// then the graph), so a host that runs both never holds one while waiting for the other. The read
    /// is synchronous: run it off the async executor.
    pub fn archive(&self, selection: Selection) -> GraphArchive {
        let face = *self.ticket_face_value.read();
        let inner = self.inner.read();
        let captured_at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let since = match selection {
            Selection::Delta { since } if since <= captured_at => Some(since),
            Selection::Delta { .. } | Selection::Full => None,
        };
        let me = inner.indices.get_by_left(&self.me).copied();

        let picked: Vec<(NodeIndex, NodeIndex, Observations)> = inner
            .graph
            .edge_references()
            .filter(|edge| {
                since.is_none_or(|since| {
                    Some(edge.source()) == me || Some(edge.target()) == me || edge.weight().last_update() >= since
                })
            })
            .map(|edge| (edge.source(), edge.target(), *edge.weight()))
            .collect();
        let mut wanted: HashSet<NodeIndex> = picked.iter().flat_map(|(src, dst, _)| [*src, *dst]).collect();
        wanted.extend(me);
        if since.is_none() {
            wanted.extend(inner.graph.node_indices());
        }
        let mut keys: Vec<(NodeIndex, OffchainPublicKey)> =
            wanted.into_iter().map(|index| (index, inner.graph[index])).collect();
        let (graph_node_count, graph_edge_count) = (inner.indices.len(), inner.graph.edge_count());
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
        // Every endpoint of a picked edge is in `wanted`, so each lookup in `position` succeeds.
        let mut edges: Vec<ArchiveEdge> = picked
            .iter()
            .map(|(src, dst, obs)| ArchiveEdge {
                src: position[src],
                dst: position[dst],
                observation: observe(obs),
                extras: obs.archive_extras(),
            })
            .collect();
        edges.sort_by_key(|edge| (edge.src, edge.dst));

        GraphArchive {
            kind: since.map_or(ArchiveKind::Full, |_| ArchiveKind::Delta),
            captured_at,
            since,
            me: self.me,
            local_node_present: me.is_some(),
            ticket_face_value: face.map(|value| value.to_string()),
            edge_penalty: self.edge_penalty,
            min_ack_rate: self.min_ack_rate,
            graph_node_count,
            graph_edge_count,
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

        let archive = graph.archive(Selection::Full);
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
    fn archive_should_include_a_remote_edge_when_a_loopback_was_credited_to_it_after_the_watermark() -> anyhow::Result<()>
    {
        let (me, relay, exit) = (key(1)?, key(2)?, key(3)?);
        let graph = ChannelGraph::new(me);
        graph.add_node(relay);
        graph.add_node(exit);
        graph.upsert_edge(&relay, &exit, |obs| obs.record(EdgeWeightType::Connected(true)));
        let since = graph
            .edge(&relay, &exit)
            .context("the edge was just created")?
            .last_update()
            + Duration::from_nanos(1);
        for _ in 0..100_000 {
            graph.upsert_edge(&relay, &exit, Observations::credit_loopback);
            if graph
                .edge(&relay, &exit)
                .context("the edge exists")?
                .last_update()
                >= since
            {
                break;
            }
        }

        let archive = graph.archive(Selection::Delta { since });

        assert_eq!(archive.kind, ArchiveKind::Delta);
        assert_eq!(archive.edges.len(), 1, "a credited loopback changes the edge, and only it");
        Ok(())
    }
}
