//! What a graph archive selects: local edges always, changed edges after a watermark, everything on a full one.
#![cfg(feature = "serde")]

mod common;

use std::{collections::BTreeSet, time::Duration};

use anyhow::Context;
use common::Net;
use hopr_api::graph::{
    NetworkGraphConnectivity, NetworkGraphUpdate, NetworkGraphView, NetworkGraphWrite,
    traits::{Balance, EdgeObservableRead, EdgeObservableWrite, EdgeWeightType},
};
use hopr_network_graph::{
    Observations,
    archive::{ArchiveKind, GraphArchive, Selection},
};

const PEERS: usize = 40;

/// `me` and `PEERS` peers linked in both directions, and three edges that never touch `me`.
fn star() -> anyhow::Result<(Net, Vec<String>)> {
    let names: Vec<String> = std::iter::once("me".to_string())
        .chain((0..PEERS).map(|i| format!("p{i}")))
        .collect();
    let mut edges: Vec<serde_json::Value> = Vec::new();
    for i in 0..PEERS {
        edges.push(serde_json::json!({ "from": "me", "to": format!("p{i}"), "connected": true, "latency_ms": 20 }));
        edges.push(serde_json::json!({ "from": format!("p{i}"), "to": "me", "connected": true, "latency_ms": 20 }));
    }
    for (from, to) in [("p0", "p1"), ("p1", "p2"), ("p2", "p3")] {
        edges.push(serde_json::json!({ "from": from, "to": to, "relayed_ms": 30 }));
    }
    let net = Net::from_json(&serde_json::json!({ "me": "me", "edges": edges }).to_string())?;
    Ok((net, names))
}

/// The latest `last_update` of any edge, so a watermark one tick after it excludes every edge so far.
fn latest_update(net: &Net) -> Duration {
    net.graph
        .connected_edges()
        .iter()
        .map(|(_, _, obs)| obs.last_update())
        .max()
        .unwrap_or_default()
}

/// Records on an edge until its update time reaches `since`, so a clock tick coarser than one
/// observation cannot leave it behind the watermark.
fn touch(net: &Net, from: &str, to: &str, since: Duration, record: impl Fn(&mut Observations)) -> anyhow::Result<()> {
    for _ in 0..100_000 {
        net.observe(from, to, &record);
        let obs = net
            .graph
            .edge(&net.key(from), &net.key(to))
            .context("edge must exist after an update")?;
        if obs.last_update() >= since {
            return Ok(());
        }
    }
    anyhow::bail!("the clock did not reach the watermark")
}

/// The archive's edges as `(from, to)` names.
fn edge_names(net: &Net, names: &[String], archive: &GraphArchive) -> BTreeSet<(String, String)> {
    let by_key: std::collections::HashMap<String, &String> =
        names.iter().map(|name| (net.key(name).to_string(), name)).collect();
    let name_of = |index: usize| by_key[&archive.nodes[index].key].clone();
    archive
        .edges
        .iter()
        .map(|edge| (name_of(edge.src), name_of(edge.dst)))
        .collect()
}

#[test]
fn archive_should_return_every_local_edge_when_a_delta_follows_all_updates() -> anyhow::Result<()> {
    let (net, names) = star()?;
    let since = latest_update(&net) + Duration::from_nanos(1);

    let archive = net.graph.archive(Selection::Delta { since });

    let edges = edge_names(&net, &names, &archive);
    assert_eq!(archive.kind, ArchiveKind::Delta);
    assert_eq!(edges.len(), 2 * PEERS, "the sampled reporter caps local edges at 8");
    assert!(edges.iter().all(|(from, to)| from == "me" || to == "me"));
    Ok(())
}

#[test]
fn archive_should_include_a_remote_edge_when_it_changed_after_the_watermark() -> anyhow::Result<()> {
    let (net, names) = star()?;
    let since = latest_update(&net) + Duration::from_nanos(1);
    touch(&net, "p5", "p6", since, |obs| {
        obs.record(EdgeWeightType::Connected(true))
    })?;

    let archive = net.graph.archive(Selection::Delta { since });

    let edges = edge_names(&net, &names, &archive);
    assert!(edges.contains(&("p5".to_string(), "p6".to_string())));
    assert!(!edges.contains(&("p0".to_string(), "p1".to_string())));
    assert_eq!(edges.len(), 2 * PEERS + 1);
    Ok(())
}

#[test]
fn archive_should_count_every_measurement_kind_as_a_change_when_it_is_recorded_on_a_remote_edge() -> anyhow::Result<()>
{
    type Record = fn(&mut Observations);
    let kinds: [(&str, Record); 6] = [
        ("connection", |obs| obs.record(EdgeWeightType::Connected(true))),
        ("immediate probe", |obs| {
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(10))))
        }),
        ("intermediate probe", |obs| {
            obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(10))))
        }),
        ("balance", |obs| {
            obs.record(EdgeWeightType::Balance(Some(Balance::from(1_000u64))))
        }),
        ("surb round trips", |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 4,
                observed: 3,
            })
        }),
        ("ack conformance", |obs| {
            obs.record(EdgeWeightType::ImmediateProtocolConformance {
                num_packets: 10,
                num_acks: 9,
            })
        }),
    ];

    for (kind, record) in kinds {
        let (net, names) = star()?;
        let since = latest_update(&net) + Duration::from_nanos(1);
        touch(&net, "p7", "p8", since, record)?;

        let edges = edge_names(&net, &names, &net.graph.archive(Selection::Delta { since }));

        assert!(
            edges.contains(&("p7".to_string(), "p8".to_string())),
            "a {kind} must put the edge into the next delta"
        );
    }
    Ok(())
}

#[test]
fn archive_should_return_every_edge_when_the_selection_is_full() -> anyhow::Result<()> {
    let (net, names) = star()?;

    let archive = net.graph.archive(Selection::Full);

    assert_eq!(archive.kind, ArchiveKind::Full);
    assert_eq!(archive.edges.len(), 2 * PEERS + 3);
    assert_eq!(archive.nodes.len(), PEERS + 1);
    assert_eq!(archive.graph_edge_count, archive.edges.len());
    assert_eq!(archive.graph_node_count, names.len());
    assert!(archive.local_node_present);
    Ok(())
}

#[test]
fn archive_should_return_a_full_archive_when_the_watermark_is_in_the_future() -> anyhow::Result<()> {
    let (net, _) = star()?;
    let in_an_hour = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)? + Duration::from_secs(3_600);

    let archive = net.graph.archive(Selection::Delta { since: in_an_hour });

    assert_eq!(archive.kind, ArchiveKind::Full);
    assert_eq!(archive.since, None);
    assert_eq!(archive.edges.len(), 2 * PEERS + 3);
    Ok(())
}

#[test]
fn archive_should_leave_every_update_time_untouched_when_it_only_reads() -> anyhow::Result<()> {
    let (net, _) = star()?;
    let before: Vec<Duration> = net
        .graph
        .connected_edges()
        .iter()
        .map(|(_, _, o)| o.last_update())
        .collect();

    let _ = net.graph.archive(Selection::Full);
    let _ = net.graph.archive(Selection::Delta { since: Duration::ZERO });

    let after: Vec<Duration> = net
        .graph
        .connected_edges()
        .iter()
        .map(|(_, _, o)| o.last_update())
        .collect();
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn archive_should_report_the_local_node_absent_when_it_was_removed() -> anyhow::Result<()> {
    let (net, names) = star()?;
    let since = latest_update(&net) + Duration::from_nanos(1);
    net.graph.remove_node(&net.key("me"));
    touch(&net, "p0", "p1", since, |obs| {
        obs.record(EdgeWeightType::Connected(true))
    })?;

    let archive = net.graph.archive(Selection::Delta { since });

    assert!(!archive.local_node_present);
    let edges = edge_names(&net, &names, &archive);
    assert_eq!(edges, BTreeSet::from([("p0".to_string(), "p1".to_string())]));
    Ok(())
}

#[test]
fn archive_should_not_deadlock_or_dangle_when_writers_and_the_sampler_run_concurrently() -> anyhow::Result<()> {
    let (net, _) = star()?;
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
            for round in 0..100 {
                let selection = if round % 2 == 0 {
                    Selection::Full
                } else {
                    Selection::Delta { since: Duration::ZERO }
                };
                let archive = net.graph.archive(selection);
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
