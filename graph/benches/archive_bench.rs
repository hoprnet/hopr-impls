//! What a graph archive costs: capture time, bytes per edge, and how long a capture makes a writer wait.
//!
//! Run with `cargo bench -p hopr-network-graph --features serde --bench archive_bench`. Each size prints one
//! JSON line. `writer_wait_*` is the time one `upsert_edge` call took on a thread that kept writing while the
//! capture ran, against the same writer with no capture running.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hopr_api::{
    OffchainKeypair, OffchainPublicKey,
    graph::{
        NetworkGraphWrite,
        traits::{Balance, EdgeObservableWrite, EdgeWeightType},
    },
    types::crypto::prelude::Keypair,
};
use hopr_network_graph::{ChannelGraph, Observations, archive::Selection};

const RUNS: usize = 30;

/// Deterministically derives a key from an index.
fn key_from_index(i: u32) -> OffchainPublicKey {
    let mut secret = [0x5Au8; 32];
    secret[..4].copy_from_slice(&i.to_le_bytes());
    *OffchainKeypair::from_secret(&secret)
        .expect("a deterministic secret is valid for Ed25519")
        .public()
}

/// A ring-plus-chords graph of `nodes` nodes with `min(nodes - 1, density)` observed edges leaving each node.
fn build_graph(nodes: usize, density: usize) -> (ChannelGraph, Vec<OffchainPublicKey>) {
    let per_node = (nodes - 1).min(density);
    let keys: Vec<OffchainPublicKey> = (0..nodes as u32).map(key_from_index).collect();
    let graph = ChannelGraph::new(keys[0]);
    for &key in &keys[1..] {
        graph.add_node(key);
    }
    for (i, src) in keys.iter().enumerate() {
        for step in 1..=per_node {
            graph.upsert_edge(src, &keys[(i + step) % nodes], |obs| {
                obs.record(EdgeWeightType::Connected(true));
                obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(50))));
                obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(50))));
                obs.record(EdgeWeightType::Balance(Some(Balance::from(1_000u64))));
            });
        }
    }
    (graph, keys)
}

fn micros(samples: &mut [Duration], percentile: usize) -> f64 {
    samples.sort_unstable();
    let rank = samples.len().saturating_sub(1) * percentile / 100;
    samples.get(rank).map_or(0.0, |d| d.as_secs_f64() * 1e6)
}

/// Percentiles of `samples`, or `null` when nothing was measured, which is not a latency of zero.
fn summary(mut samples: Vec<Duration>) -> serde_json::Value {
    if samples.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::json!({
        "runs": samples.len(),
        "p50_us": micros(&mut samples, 50),
        "p99_us": micros(&mut samples, 99),
        "max_us": micros(&mut samples, 100),
    })
}

/// How long a writer's `upsert_edge` took while `foreground` ran on this thread.
///
/// `foreground` starts once the writer has made its first call, so a writer that the scheduler is slow to
/// start cannot miss the whole run.
fn writer_waits(graph: &ChannelGraph, keys: &[OffchainPublicKey], foreground: impl FnOnce()) -> Vec<Duration> {
    let stop = AtomicBool::new(false);
    let ready = AtomicBool::new(false);
    thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut waits = Vec::new();
            while !stop.load(Ordering::Acquire) {
                let started = Instant::now();
                graph.upsert_edge(&keys[1], &keys[2], |obs| obs.record(EdgeWeightType::Connected(true)));
                waits.push(started.elapsed());
                ready.store(true, Ordering::Release);
            }
            waits
        });
        while !ready.load(Ordering::Acquire) {
            thread::yield_now();
        }
        foreground();
        stop.store(true, Ordering::Release);
        writer.join().expect("the writer thread does not panic")
    })
}

fn timed(runs: usize, mut work: impl FnMut()) -> Vec<Duration> {
    (0..runs)
        .map(|_| {
            let started = Instant::now();
            work();
            started.elapsed()
        })
        .collect()
}

/// Sizes to measure, from `ARCHIVE_BENCH_SIZES` as `NODESxDENSITY,...`, else two sizes around a real pilot graph.
/// A size needs at least three nodes, because the writer thread updates an edge between the second and the third,
/// and at least one edge per node; any other entry is left out.
fn sizes() -> Vec<(usize, usize)> {
    std::env::var("ARCHIVE_BENCH_SIZES").map_or_else(
        |_| vec![(100, 70), (101, 100)],
        |spec| {
            spec.split(',')
                .filter_map(|size| {
                    let (nodes, density) = size.split_once('x')?;
                    Some((nodes.trim().parse().ok()?, density.trim().parse().ok()?))
                })
                .filter(|&(nodes, density)| nodes >= 3 && density >= 1)
                .collect()
        },
    )
}

fn main() {
    for (nodes, density) in sizes() {
        let (graph, keys) = build_graph(nodes, density);
        // A large graph makes each run slow, and a few runs are enough to see its cost.
        let runs = if nodes * density.min(nodes - 1) > 100_000 {
            5
        } else {
            RUNS
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();

        let full = timed(runs, || {
            std::hint::black_box(graph.archive(Selection::Full));
        });
        let local_only = timed(runs, || {
            std::hint::black_box(graph.archive(Selection::Delta { since: now }));
        });
        let archive = graph.archive(Selection::Full);
        let encode = timed(runs, || {
            archive.write_ndjson(&mut std::io::sink()).expect("a sink never fails");
        });
        let mut bytes = Vec::new();
        archive.write_ndjson(&mut bytes).expect("a vector never fails");
        if let Ok(path) = std::env::var("ARCHIVE_BENCH_DUMP") {
            std::fs::write(path, &bytes).expect("the dump path is writable");
        }

        let idle = writer_waits(&graph, &keys, || thread::sleep(Duration::from_millis(300)));
        let during_full = writer_waits(&graph, &keys, || {
            for _ in 0..runs {
                std::hint::black_box(graph.archive(Selection::Full));
            }
        });

        println!(
            "{}",
            serde_json::json!({
                "edges": archive.edges.len(),
                "nodes": archive.nodes.len(),
                "observations_bytes": std::mem::size_of::<Observations>(),
                "ndjson_bytes": bytes.len(),
                "ndjson_bytes_per_edge": bytes.len() / archive.edges.len().max(1),
                "capture_full": summary(full),
                "capture_local_only": summary(local_only),
                "encode_to_sink": summary(encode),
                "writer_wait_idle": summary(idle),
                "writer_wait_during_full_capture": summary(during_full),
            })
        );
    }
}
