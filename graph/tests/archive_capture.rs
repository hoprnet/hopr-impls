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
    archive::{ArchiveEdge, ArchiveKind, GraphArchive, Selection},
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

/// A watermark one tick after every update so far, returned once the clock has reached it.
///
/// Waiting keeps the watermark from being in the future when an archive is taken straight away, which would
/// turn the delta under test into a full archive. Nothing is recorded to pass the time, because that would
/// change the selection.
fn since_after_all_updates(net: &Net) -> anyhow::Result<Duration> {
    let since = latest_update(net) + Duration::from_nanos(1);
    for _ in 0..1_000_000 {
        if std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)? >= since {
            return Ok(since);
        }
        std::thread::yield_now();
    }
    anyhow::bail!("the clock did not reach the watermark")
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
    let since = since_after_all_updates(&net)?;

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
    let since = since_after_all_updates(&net)?;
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
        let since = since_after_all_updates(&net)?;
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
    let since = since_after_all_updates(&net)?;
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
                let keys: BTreeSet<&String> = archive.nodes.iter().map(|node| &node.key).collect();
                anyhow::ensure!(
                    keys.len() == archive.nodes.len(),
                    "a node key appears twice in one archive"
                );
                anyhow::ensure!(
                    archive.kind == ArchiveKind::Delta || archive.nodes.len() == archive.graph_node_count,
                    "a full archive must list exactly the nodes the graph has"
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

/// The row of one edge, found by the names of its ends.
fn row<'a>(net: &Net, archive: &'a GraphArchive, from: &str, to: &str) -> Option<&'a ArchiveEdge> {
    let (from, to) = (net.key(from).to_string(), net.key(to).to_string());
    archive
        .edges
        .iter()
        .find(|edge| archive.nodes[edge.src].key == from && archive.nodes[edge.dst].key == to)
}

#[test]
fn archive_should_list_each_live_node_once_when_a_peer_was_removed_and_added_again() -> anyhow::Result<()> {
    let (net, _) = star()?;
    net.graph.remove_node(&net.key("p3"));
    net.graph.add_node(net.key("p3"));
    net.graph.remove_node(&net.key("p4"));

    let archive = net.graph.archive(Selection::Full);

    let keys: BTreeSet<&String> = archive.nodes.iter().map(|node| &node.key).collect();
    assert_eq!(keys.len(), archive.nodes.len(), "a key must appear once");
    assert_eq!(archive.nodes.len(), archive.graph_node_count);
    assert!(
        archive.nodes.iter().all(|node| node.key != net.key("p4").to_string()),
        "a removed peer is no node of the graph"
    );
    assert!(archive.nodes.iter().any(|node| node.key == net.key("p3").to_string()));
    Ok(())
}

#[test]
fn archive_should_keep_an_edge_whose_update_time_equals_the_watermark() -> anyhow::Result<()> {
    let (net, names) = star()?;
    let since = net
        .graph
        .edge(&net.key("p1"), &net.key("p2"))
        .context("the edge exists")?
        .last_update();

    let archive = net.graph.archive(Selection::Delta { since });

    let edges = edge_names(&net, &names, &archive);
    assert!(
        edges.contains(&("p1".to_string(), "p2".to_string())),
        "an update stamped in the tick of the previous capture must not be lost"
    );
    Ok(())
}

#[test]
fn archive_should_leave_a_health_only_change_to_the_full_archive_when_the_edge_is_remote() -> anyhow::Result<()> {
    let (net, names) = star()?;
    let since = since_after_all_updates(&net)?;
    net.graph.record_node_health(&net.key("p2"), 0.4);

    let delta = net.graph.archive(Selection::Delta { since });
    let full = net.graph.archive(Selection::Full);

    assert!(
        !edge_names(&net, &names, &delta).contains(&("p1".to_string(), "p2".to_string())),
        "a health change moves no update time, so a delta does not carry it"
    );
    let edge = row(&net, &full, "p1", "p2").context("the full archive holds the edge")?;
    assert_eq!(edge.observation.health, Some(0.4));
    Ok(())
}

#[test]
fn archive_should_write_null_for_every_component_when_an_edge_was_never_measured() -> anyhow::Result<()> {
    let (net, _) = star()?;
    net.graph.upsert_edge(&net.key("p5"), &net.key("p6"), |_| {});

    let archive = net.graph.archive(Selection::Full);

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
    let (net, _) = star()?;
    net.graph.upsert_edge(&net.key("p5"), &net.key("p6"), |obs| {
        obs.record(EdgeWeightType::Intermediate(Ok(Duration::ZERO)))
    });

    let archive = net.graph.archive(Selection::Full);

    let edge = row(&net, &archive, "p5", "p6").context("the edge was just created")?;
    assert_eq!(edge.observation.intermediate_latency_ms, Some(0));
    Ok(())
}
