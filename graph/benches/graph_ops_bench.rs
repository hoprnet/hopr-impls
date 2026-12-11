use std::{
    collections::HashSet,
    hint::black_box,
    net::Ipv4Addr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use hopr_api::{
    Address, OffchainKeypair, OffchainPublicKey,
    graph::{
        EdgeTransportTelemetry, ForwardAndReturnPath, MeasurableEdge, MeasurablePath, NetworkGraphTraverse,
        NetworkGraphUpdate, NetworkGraphView, NetworkGraphWrite, SurbTelemetry,
        function::EdgeValueFn,
        traits::{EdgeObservableWrite, EdgeWeightType},
    },
    types::crypto::prelude::Keypair,
};
use hopr_network_graph::{ChannelGraph, FocusedLoopback, NodeAffiliation, NodeAffiliationStore, Observations};

const BENCH_EDGE_PENALTY: f64 = 0.5;
const BENCH_MIN_ACK_RATE: f64 = 0.0;

#[derive(Clone)]
struct BenchLoopbackPath {
    path_bytes: Vec<u8>,
    timestamp_ms: u128,
}

impl MeasurablePath for BenchLoopbackPath {
    fn id(&self) -> &[u8] {
        &[]
    }

    fn path(&self) -> &[u8] {
        &self.path_bytes
    }

    fn timestamp(&self) -> u128 {
        self.timestamp_ms
    }
}

#[derive(Clone)]
struct DummyPeer {
    peer: OffchainPublicKey,
    rtt: Duration,
}

impl hopr_api::graph::MeasurablePeer for DummyPeer {
    fn peer(&self) -> &OffchainPublicKey {
        &self.peer
    }

    fn rtt(&self) -> Duration {
        self.rtt
    }
}

fn key_from_index(i: u32) -> OffchainPublicKey {
    let mut secret = [0x5Au8; 32];
    secret[..4].copy_from_slice(&i.to_le_bytes());
    *OffchainKeypair::from_secret(&secret)
        .expect("deterministic secret is always valid for Ed25519")
        .public()
}

fn address_from_index(i: u32) -> Address {
    let mut bytes = [0u8; 20];
    bytes[..4].copy_from_slice(&i.to_le_bytes());
    Address::from(bytes)
}

fn build_graph(node_count: usize, density: usize, with_affiliations: bool) -> (ChannelGraph, Vec<OffchainPublicKey>) {
    let edges_per_node = (node_count - 1).min(density);
    let keys: Vec<OffchainPublicKey> = (0..node_count as u32).map(key_from_index).collect();

    let graph = ChannelGraph::new(keys[0]);
    for &key in &keys[1..] {
        graph.add_node(key);
    }

    for i in 0..node_count {
        for step in 1..=edges_per_node {
            let j = (i + step) % node_count;
            graph.upsert_edge(&keys[i], &keys[j], |obs| {
                obs.record(EdgeWeightType::Connected(true));
                obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(
                    20 + (step % 80) as u64,
                ))));
                obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(
                    20 + (step % 80) as u64,
                ))));
                obs.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
                    1_000u64,
                ))));
            });
        }
    }

    if with_affiliations {
        // Assign realistic operator / subnet groupings: every 3 consecutive nodes share a Safe/owner/subnet
        // bucket, exercising both static exit exclusion and dynamic pairwise distinctness.
        for (i, key) in keys.iter().enumerate() {
            let group = (i / 3) as u32;
            let oct2 = ((group / 250) % 250) as u8;
            let oct3 = (group % 250) as u8;
            let affiliation = NodeAffiliation::default()
                .with_safe(address_from_index(group))
                .with_safe_owners([address_from_index(10_000 + group)])
                .with_ipv4_addrs([Ipv4Addr::new(198, 51, oct2.max(1), oct3.max(1))]);
            graph.set_node_affiliation(key, affiliation);
        }
    }

    (graph, keys)
}

fn bench_search_extended(c: &mut Criterion) {
    eprintln!("size_of::<Observations>() = {} bytes", size_of::<Observations>());

    let mut group = c.benchmark_group("GraphSearch/extended");

    for &(size, density) in &[(100, 20), (500, 50), (1_000, 100)] {
        let (graph_plain, keys) = build_graph(size, density, false);
        let (graph_aff, _) = build_graph(size, density, true);
        let me = &keys[0];
        let epn = (size - 1).min(density);
        let dst = &keys[(2 * epn + 1).min(size - 1)];
        let param = format!("{size}nodes/{density}x");

        group.bench_with_input(BenchmarkId::new("simple_paths_3edge_take100", &param), &size, |b, _| {
            b.iter(|| {
                black_box(graph_plain.simple_paths(
                    me,
                    black_box(dst),
                    3,
                    Some(100),
                    EdgeValueFn::forward(
                        std::num::NonZeroUsize::new(3).expect("non-zero"),
                        BENCH_EDGE_PENALTY,
                        BENCH_MIN_ACK_RATE,
                        None,
                    ),
                ))
            });
        });

        group.bench_with_input(
            BenchmarkId::new("simple_paths_3edge_take100_affiliated", &param),
            &size,
            |b, _| {
                b.iter(|| {
                    black_box(graph_aff.simple_paths(
                        me,
                        black_box(dst),
                        3,
                        Some(100),
                        EdgeValueFn::forward(
                            std::num::NonZeroUsize::new(3).expect("non-zero"),
                            BENCH_EDGE_PENALTY,
                            BENCH_MIN_ACK_RATE,
                            None,
                        ),
                    ))
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("simple_paths_from_3edge_take100", &param),
            &size,
            |b, _| {
                b.iter(|| {
                    black_box(graph_plain.simple_paths_from(
                        me,
                        3,
                        Some(100),
                        EdgeValueFn::forward(
                            std::num::NonZeroUsize::new(3).expect("non-zero"),
                            BENCH_EDGE_PENALTY,
                            BENCH_MIN_ACK_RATE,
                            None,
                        ),
                    ))
                });
            },
        );

        let exits: HashSet<OffchainPublicKey> = [keys[size / 3], keys[size / 2], keys[size - 1]].into_iter().collect();
        group.bench_with_input(
            BenchmarkId::new("focused_loopback_2hop_take100", &param),
            &size,
            |b, _| {
                b.iter(|| black_box(graph_plain.focused_loopback(2, Some(100), black_box(&exits))));
            },
        );
    }

    group.finish();
}

fn bench_graph_ops(c: &mut Criterion) {
    let mut group = c.benchmark_group("GraphOps");
    let (graph, keys) = build_graph(1_000, 100, true);
    let me = &keys[0];
    let r1 = &keys[1];
    let r2 = &keys[2];
    // Ensure a closed 2-hop loopback (`me -> r1 -> r2 -> me`) and SURB return leg (`keys[3] -> r2 -> me`) exist.
    for (src, dst) in [(r2, me), (&keys[3], r2)] {
        graph.upsert_edge(src, dst, |obs| {
            obs.record(EdgeWeightType::Connected(true));
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(30))));
            obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(30))));
            obs.record(EdgeWeightType::Balance(Some(hopr_api::graph::traits::Balance::from(
                1_000u64,
            ))));
        });
    }

    // Pre-build realistic loopback and SURB telemetry payloads.
    let loop_paths = graph.simple_loopback_to_self(2, Some(1));
    let loop_path_id = loop_paths[0].1;
    let loop_bytes: Vec<u8> = loop_path_id.iter().flat_map(|s| s.to_le_bytes()).collect();

    let me_slot = graph.path_slot(me).unwrap();
    let r1_slot = graph.path_slot(r1).unwrap();
    let r2_slot = graph.path_slot(r2).unwrap();
    let exit_slot = graph.path_slot(&keys[3]).unwrap();
    let surb_paths = ForwardAndReturnPath {
        forward: [me_slot, r1_slot, exit_slot, 0, 0],
        reply: [exit_slot, r2_slot, me_slot, 0, 0],
    };

    group.bench_function("edge_read_1000nodes", |b| {
        b.iter(|| black_box(graph.edge(black_box(me), black_box(r1))));
    });

    group.bench_function("upsert_edge_immediate_1000nodes", |b| {
        b.iter(|| {
            graph.upsert_edge(black_box(me), black_box(r1), |obs| {
                obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(35))));
            });
        });
    });

    group.bench_function("record_edge_loopback_1000nodes", |b| {
        b.iter(|| {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            graph.record_edge::<DummyPeer, _>(MeasurableEdge::Probe(Ok(EdgeTransportTelemetry::Loopback(
                BenchLoopbackPath {
                    path_bytes: loop_bytes.clone(),
                    timestamp_ms: now_ms.saturating_sub(120),
                },
            ))));
        });
    });

    group.bench_function("record_edge_surb_1000nodes", |b| {
        b.iter(|| {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            graph.record_edge::<DummyPeer, BenchLoopbackPath>(MeasurableEdge::Surb(SurbTelemetry {
                paths: surb_paths,
                expected: 10,
                observed: 9,
                timestamp: now_ms,
            }));
        });
    });

    let health_batch: Vec<(OffchainPublicKey, f64)> = keys[1..101].iter().map(|k| (*k, 0.85)).collect();
    group.bench_function("record_nodes_health_100nodes_of_1000", |b| {
        b.iter(|| graph.record_nodes_health(black_box(&health_batch)));
    });

    group.finish();
}

criterion_group!(benches, bench_search_extended, bench_graph_ops);
criterion_main!(benches);
