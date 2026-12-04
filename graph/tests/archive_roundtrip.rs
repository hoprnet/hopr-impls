//! The NDJSON an archive writes: complete enough to rebuild the network, deterministic, and safe to fail.
#![cfg(feature = "serde")]

mod common;

use std::io::Write;

use anyhow::Context;
use common::Net;
use hopr_api::{
    graph::NetworkGraphConnectivity,
    types::crypto::prelude::{Keypair, OffchainKeypair},
};
use hopr_network_graph::{
    ChannelGraph,
    archive::{GraphArchive, SCHEMA_VERSION, Selection},
};
use serde_json::Value;

const RING: usize = 50;

fn ring() -> anyhow::Result<Net> {
    let mut edges: Vec<Value> = Vec::new();
    for i in 0..RING {
        let next = (i + 1) % RING;
        edges.push(serde_json::json!({
            "from": format!("n{i}"), "to": format!("n{next}"),
            "connected": true, "latency_ms": 20 + i, "balance": 1_000, "relayed_ms": 30
        }));
    }
    edges.push(serde_json::json!({ "from": "me", "to": "n0", "connected": true, "latency_ms": 12 }));
    edges.push(serde_json::json!({ "from": "n0", "to": "me", "connected": false }));
    Net::from_json(&serde_json::json!({ "me": "me", "edges": edges }).to_string())
}

fn encode(archive: &GraphArchive) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    archive.write_ndjson(&mut bytes).context("encoding failed")?;
    Ok(bytes)
}

fn lines(bytes: &[u8]) -> anyhow::Result<Vec<Value>> {
    String::from_utf8(bytes.to_vec())?
        .lines()
        .map(|line| serde_json::from_str(line).context("a line is not JSON"))
        .collect()
}

fn record<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
    lines.iter().filter(|line| line["record"] == kind).collect()
}

/// A line as the row it was written from: the `record` tag is the only field a row does not carry.
fn untagged(line: &Value) -> Value {
    let mut row = line.clone();
    if let Some(fields) = row.as_object_mut() {
        fields.remove("record");
    }
    row
}

#[test]
fn encoder_should_rebuild_the_adjacency_when_the_stream_is_decoded() -> anyhow::Result<()> {
    let net = ring()?;
    let archive = net.graph.archive(Selection::Full);

    let decoded = lines(&encode(&archive)?)?;

    let header = &decoded[0];
    assert_eq!(header["record"], "header");
    assert_eq!(header["schema_version"], SCHEMA_VERSION);
    assert_eq!(header["kind"], "full");
    assert_eq!(header["me"], archive.me.to_string());

    let nodes = record(&decoded, "node");
    let edges = record(&decoded, "edge");
    assert_eq!(nodes.len(), archive.nodes.len());
    assert_eq!(edges.len(), archive.edges.len());
    for (line, node) in nodes.iter().zip(&archive.nodes) {
        assert_eq!(untagged(line), serde_json::to_value(node)?);
    }
    for (line, edge) in edges.iter().zip(&archive.edges) {
        assert_eq!(untagged(line), serde_json::to_value(edge)?);
    }
    Ok(())
}

#[test]
fn encoder_should_rebuild_the_graphs_adjacency_when_node_indices_are_resolved_to_keys() -> anyhow::Result<()> {
    let net = ring()?;

    let decoded = lines(&encode(&net.graph.archive(Selection::Full))?)?;

    let keys: std::collections::HashMap<u64, String> = record(&decoded, "node")
        .iter()
        .filter_map(|node| Some((node["n"].as_u64()?, node["key"].as_str()?.to_string())))
        .collect();
    let rebuilt: std::collections::BTreeSet<(String, String)> = record(&decoded, "edge")
        .iter()
        .filter_map(|edge| {
            Some((
                keys.get(&edge["src"].as_u64()?)?.clone(),
                keys.get(&edge["dst"].as_u64()?)?.clone(),
            ))
        })
        .collect();
    let actual: std::collections::BTreeSet<(String, String)> = net
        .graph
        .connected_edges()
        .iter()
        .map(|(src, dst, _)| (src.to_string(), dst.to_string()))
        .collect();
    assert_eq!(actual.len(), RING + 2);
    assert_eq!(rebuilt, actual, "the stream alone must rebuild the graph's edges");
    Ok(())
}

#[test]
fn encoder_should_write_the_counts_of_the_lines_that_follow_when_the_archive_is_a_delta() -> anyhow::Result<()> {
    let net = ring()?;
    let archive = net.graph.archive(Selection::Delta {
        since: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?,
    });

    let decoded = lines(&encode(&archive)?)?;

    assert_eq!(decoded[0]["kind"], "delta");
    assert_eq!(decoded[0]["node_count"], record(&decoded, "node").len());
    assert_eq!(decoded[0]["edge_count"], record(&decoded, "edge").len());
    assert_eq!(decoded[0]["graph_edge_count"], RING + 2);
    Ok(())
}

#[test]
fn encoder_should_write_equal_bytes_when_the_same_archive_is_encoded_twice() -> anyhow::Result<()> {
    let archive = ring()?.graph.archive(Selection::Full);

    assert_eq!(encode(&archive)?, encode(&archive)?);
    Ok(())
}

#[test]
fn encoder_should_write_equal_rows_when_an_unchanged_graph_is_captured_twice() -> anyhow::Result<()> {
    let net = ring()?;

    let first = lines(&encode(&net.graph.archive(Selection::Full))?)?;
    let second = lines(&encode(&net.graph.archive(Selection::Full))?)?;

    // Only the header carries the capture time.
    assert_eq!(first[1..], second[1..]);
    Ok(())
}

#[test]
fn encoder_should_write_a_header_and_the_local_node_when_the_graph_has_no_edges() -> anyhow::Result<()> {
    let me = *OffchainKeypair::from_secret(&[7; 32])?.public();
    let archive = ChannelGraph::new(me).archive(Selection::Full);

    let decoded = lines(&encode(&archive)?)?;

    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0]["node_count"], 1);
    assert_eq!(decoded[0]["edge_count"], 0);
    assert_eq!(decoded[1]["key"], me.to_string());
    Ok(())
}

#[test]
fn encoder_should_return_an_error_when_the_writer_fails() -> anyhow::Result<()> {
    struct Failing {
        room: usize,
    }
    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.len() > self.room {
                return Err(std::io::Error::other("disk full"));
            }
            self.room -= buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let archive = ring()?.graph.archive(Selection::Full);

    for room in [0, 64, 4_096] {
        assert!(
            archive.write_ndjson(&mut Failing { room }).is_err(),
            "a writer with {room} bytes of room must fail the dump"
        );
    }
    Ok(())
}

#[test]
fn encoder_should_not_repeat_a_key_when_it_writes_an_edge() -> anyhow::Result<()> {
    let archive = ring()?.graph.archive(Selection::Full);

    let decoded = lines(&encode(&archive)?)?;

    for edge in record(&decoded, "edge") {
        let text = edge.to_string();
        assert!(
            archive.nodes.iter().all(|node| !text.contains(&node.key)),
            "edge rows name nodes by index only"
        );
    }
    Ok(())
}

#[test]
fn encoder_should_write_null_when_a_value_is_not_finite() -> anyhow::Result<()> {
    let mut archive = ring()?.graph.archive(Selection::Full);
    let edge = archive.edges.first_mut().context("the ring has edges")?;
    edge.observation.ack_rate = Some(f64::NAN);
    edge.observation.score = Some(f64::NAN);
    edge.extras.traffic_rate = Some(f64::INFINITY);

    let decoded = lines(&encode(&archive)?)?;

    let edge = record(&decoded, "edge")[0];
    assert!(edge["score"].is_null() && edge["ack_rate"].is_null() && edge["traffic_rate"].is_null());
    Ok(())
}

#[test]
fn encoder_should_keep_every_timestamp_exact_when_it_is_read_as_json() -> anyhow::Result<()> {
    let archive = ring()?.graph.archive(Selection::Full);

    let decoded = lines(&encode(&archive)?)?;

    let exact = 1u64 << 53;
    assert!(decoded[0]["collected_at_ms"].as_u64().is_some_and(|ms| ms < exact));
    for edge in record(&decoded, "edge") {
        assert!(edge["updated_at_ms"].as_u64().is_some_and(|ms| ms < exact));
    }
    Ok(())
}
