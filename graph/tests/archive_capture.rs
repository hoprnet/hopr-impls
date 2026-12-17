//! What a graph archive holds: every edge and every live node, read without touching the graph.
#![cfg(feature = "serde")]

mod common;

use std::{collections::BTreeSet, time::Duration};

use anyhow::Context;
use common::Net;
use hopr_api::graph::{
    NetworkGraphConnectivity, NetworkGraphUpdate, NetworkGraphWrite,
    traits::{Balance, EdgeObservableRead, EdgeObservableWrite, EdgeWeightType},
};
use hopr_network_graph::archive::{ArchiveEdge, GraphArchive};

const PEERS: usize = 40;

/// `me` and `PEERS` peers linked in both directions, and three edges that never touch `me`.
fn star() -> anyhow::Result<Net> {
    let mut edges: Vec<serde_json::Value> = Vec::new();
    for i in 0..PEERS {
        edges.push(serde_json::json!({ "from": "me", "to": format!("p{i}"), "connected": true, "latency_ms": 20 }));
        edges.push(serde_json::json!({ "from": format!("p{i}"), "to": "me", "connected": true, "latency_ms": 20 }));
    }
    for (from, to) in [("p0", "p1"), ("p1", "p2"), ("p2", "p3")] {
        edges.push(serde_json::json!({ "from": from, "to": to, "relayed_ms": 30 }));
    }
    Net::from_json(&serde_json::json!({ "me": "me", "edges": edges }).to_string())
}

/// The archive's edges as `(from, to)` names.
fn edge_names(net: &Net, archive: &GraphArchive) -> BTreeSet<(String, String)> {
    let by_key: std::collections::HashMap<String, String> = std::iter::once("me".to_string())
        .chain((0..PEERS).map(|i| format!("p{i}")))
        .map(|name| (net.key(&name).to_string(), name))
        .collect();
    let name_of = |index: usize| by_key[&archive.nodes[index].key].clone();
    archive
        .edges
        .iter()
        .map(|edge| (name_of(edge.src), name_of(edge.dst)))
        .collect()
}

/// The row of one edge, found by the names of its ends.
fn row<'a>(net: &Net, archive: &'a GraphArchive, from: &str, to: &str) -> Option<&'a ArchiveEdge> {
    let (from, to) = (net.key(from).to_string(), net.key(to).to_string());
    archive
        .edges
        .iter()
        .find(|edge| archive.nodes[edge.src].key == from && archive.nodes[edge.dst].key == to)
}

#[test]
fn archive_should_return_every_edge_and_every_node_when_the_graph_has_local_and_remote_edges() -> anyhow::Result<()> {
    let net = star()?;

    let archive = net.graph.archive();

    let edges = edge_names(&net, &archive);
    let local = edges.iter().filter(|(from, to)| from == "me" || to == "me").count();
    assert_eq!(local, 2 * PEERS, "the sampled reporter caps local edges at 8");
    assert_eq!(archive.edges.len(), 2 * PEERS + 3);
    assert_eq!(archive.nodes.len(), PEERS + 1);
    assert!(archive.local_node_present);
    Ok(())
}

#[test]
fn archive_should_leave_every_update_time_untouched_when_it_only_reads() -> anyhow::Result<()> {
    let net = star()?;
    let times = || -> Vec<Duration> {
        net.graph
            .connected_edges()
            .iter()
            .map(|(_, _, obs)| obs.last_update())
            .collect()
    };
    let before = times();

    let _ = net.graph.archive();
    let _ = net.graph.archive();

    assert_eq!(before, times());
    Ok(())
}

#[test]
fn archive_should_report_the_local_node_absent_when_it_was_removed() -> anyhow::Result<()> {
    let net = star()?;
    net.graph.remove_node(&net.key("me"));

    let archive = net.graph.archive();

    assert!(!archive.local_node_present);
    let edges = edge_names(&net, &archive);
    assert_eq!(edges.len(), 3, "only the edges that never touched `me` remain");
    assert!(edges.iter().all(|(from, to)| from != "me" && to != "me"));
    Ok(())
}

#[test]
fn archive_should_not_deadlock_or_repeat_a_node_when_writers_and_the_sampler_run_concurrently() -> anyhow::Result<()> {
    let net = star()?;
    let (done, finished) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        let outcome = std::thread::scope(|scope| -> anyhow::Result<()> {
            let writer = scope.spawn(|| {
                for round in 0..300 {
                    let (from, to) = (net.key("p10"), net.key("p11"));
                    net.graph
                        .upsert_edge(&from, &to, |obs| obs.record(EdgeWeightType::Connected(round % 2 == 0)));
                    net.graph.set_ticket_face_value(Balance::from(round as u64 + 1));
                    if round % 50 == 0 {
                        net.graph.remove_node(&net.key("p39"));
                        net.graph.add_node(net.key("p39"));
                    }
                }
            });
            let sampler = scope.spawn(|| {
                (0..100)
                    .map(|_| net.graph.state(None).map(drop))
                    .collect::<Result<Vec<_>, _>>()
            });
            for _ in 0..100 {
                let archive = net.graph.archive();
                let keys: BTreeSet<&String> = archive.nodes.iter().map(|node| &node.key).collect();
                anyhow::ensure!(
                    keys.len() == archive.nodes.len(),
                    "a node key appears twice in one archive"
                );
                anyhow::ensure!(
                    archive
                        .edges
                        .iter()
                        .all(|edge| edge.src < archive.nodes.len() && edge.dst < archive.nodes.len()),
                    "an edge row refers to a node that is not in the archive"
                );
            }
            writer.join().map_err(|_| anyhow::anyhow!("writer panicked"))?;
            sampler.join().map_err(|_| anyhow::anyhow!("sampler panicked"))??;
            Ok(())
        });
        let _ = done.send(outcome);
    });

    finished
        .recv_timeout(Duration::from_secs(30))
        .context("archive, sampler and writers did not finish in 30 s")?
}

#[test]
fn archive_should_list_each_live_node_once_when_a_peer_was_removed_and_added_again() -> anyhow::Result<()> {
    let net = star()?;
    net.graph.remove_node(&net.key("p3"));
    net.graph.add_node(net.key("p3"));
    net.graph.remove_node(&net.key("p4"));

    let archive = net.graph.archive();

    let keys: BTreeSet<&String> = archive.nodes.iter().map(|node| &node.key).collect();
    assert_eq!(keys.len(), archive.nodes.len(), "a key must appear once");
    assert_eq!(archive.nodes.len(), PEERS, "`me` and the peers, less the removed p4");
    assert!(
        archive.nodes.iter().all(|node| node.key != net.key("p4").to_string()),
        "a removed peer is no node of the graph"
    );
    assert!(archive.nodes.iter().any(|node| node.key == net.key("p3").to_string()));
    Ok(())
}

#[test]
fn archive_should_carry_a_health_change_when_the_edge_is_remote() -> anyhow::Result<()> {
    let net = star()?;
    net.graph.record_node_health(&net.key("p2"), 0.4);

    let archive = net.graph.archive();

    let edge = row(&net, &archive, "p1", "p2").context("the archive holds the edge")?;
    assert_eq!(edge.observation.health, Some(0.4));
    Ok(())
}

#[test]
fn archive_should_write_null_for_every_component_when_an_edge_was_never_measured() -> anyhow::Result<()> {
    let net = star()?;
    net.graph.upsert_edge(&net.key("p5"), &net.key("p6"), |_| {});

    let archive = net.graph.archive();

    let edge = row(&net, &archive, "p5", "p6").context("the unmeasured edge is still an edge")?;
    let json = serde_json::to_value(edge)?;
    for field in [
        "balance",
        "is_connected",
        "ack_rate",
        "immediate_probe_rate",
        "intermediate_probe_rate",
        "immediate_latency_ms",
        "intermediate_latency_ms",
        "score",
        "health",
        "immediate_probe_samples",
        "intermediate_probe_samples",
        "disconnects",
        "is_starved",
        "loopback_rate",
        "traffic_rate",
        "surb_delivery_rate",
        "surb_trend",
    ] {
        assert!(
            json[field].is_null(),
            "{field} must be null for an edge nobody measured"
        );
    }
    assert_eq!(json["updated_at_ms"], 0, "no update has been recorded");
    Ok(())
}

#[test]
fn archive_should_write_a_measured_zero_as_zero_when_an_intermediate_probe_took_no_time() -> anyhow::Result<()> {
    let net = star()?;
    net.graph.upsert_edge(&net.key("p5"), &net.key("p6"), |obs| {
        obs.record(EdgeWeightType::Intermediate(Ok(Duration::ZERO)))
    });

    let archive = net.graph.archive();

    let edge = row(&net, &archive, "p5", "p6").context("the edge was just created")?;
    assert_eq!(edge.observation.intermediate_latency_ms, Some(0));
    Ok(())
}
