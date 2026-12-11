//! Closed-loop acceptance tests for `hopr-ct-full-network` paired with `hopr-network-graph`.
//!
//! Covers pre-connection bootstrapping, SURB-vs-probing handoff, SURB anomaly re-probing,
//! recovery probing for starved relays, bounded dense-mesh traversal, and stream wakeup.

use std::{collections::HashSet, sync::Arc, time::Duration};

use futures::{StreamExt, pin_mut};
use hopr_api::{
    OffchainKeypair, OffchainPublicKey,
    ct::{ProbeRouting, ProbingTrafficGeneration},
    graph::{
        EdgeLinkObservable, EdgeTransportTelemetry, MeasurableEdge, MeasurablePath, MeasurablePeer, NetworkGraphUpdate,
        NetworkGraphView, NetworkGraphWrite,
        traits::{Balance, EdgeObservableRead, EdgeObservableWrite, EdgeWeightType},
    },
    types::{
        crypto::keypairs::Keypair,
        internal::{
            NodeId,
            routing::{DestinationRouting, RoutingOptions},
        },
    },
};
use hopr_ct_full_network::{EgressConfig, FullNetworkDiscovery, PathWeights};
use hopr_network_graph::ChannelGraph;
use tokio::time::timeout;

const STEP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct NeighborTelemetry {
    peer: OffchainPublicKey,
    rtt: Duration,
}

impl MeasurablePeer for NeighborTelemetry {
    fn peer(&self) -> &OffchainPublicKey {
        &self.peer
    }

    fn rtt(&self) -> Duration {
        self.rtt
    }
}

#[derive(Clone)]
struct LoopTelemetry {
    path: Vec<u8>,
    timestamp_ms: u128,
}

impl MeasurablePath for LoopTelemetry {
    fn id(&self) -> &[u8] {
        &[]
    }

    fn path(&self) -> &[u8] {
        &self.path
    }

    fn timestamp(&self) -> u128 {
        self.timestamp_ms
    }
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn random_key() -> OffchainPublicKey {
    *OffchainKeypair::random().public()
}

fn test_cfg() -> EgressConfig {
    EgressConfig {
        #[cfg(feature = "noise")]
        interval: Duration::from_millis(50),
        recheck_interval: Duration::from_secs(30),
        probe_connected_only: false,
        stable_samples: hopr_network_graph::PROBE_SUCCESS_AVERAGING_WINDOW as u32,
        min_success_rate: 0.5,
        min_ack_rate: 0.5,
        readd_probability: 0.0,
        best_path_share: 0.9,
        best_set_size: 100,
        neighbor_recheck_age: Some(Duration::from_secs(300)),
    }
}

fn fund_edge(graph: &ChannelGraph, src: &OffchainPublicKey, dst: &OffchainPublicKey, connected: bool) {
    graph.upsert_edge(src, dst, |obs| {
        if connected {
            obs.record(EdgeWeightType::Connected(true));
        }
        obs.record(EdgeWeightType::Balance(Some(Balance::from(100_000u64))));
    });
}

fn measure_neighbor(graph: &ChannelGraph, me: &OffchainPublicKey, peer: &OffchainPublicKey, samples: u32) {
    graph.upsert_edge(me, peer, |obs| {
        obs.record(EdgeWeightType::Connected(true));
        for _ in 0..samples {
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(20))));
        }
    });
    graph.upsert_edge(peer, me, |obs| {
        obs.record(EdgeWeightType::Connected(true));
        for _ in 0..samples {
            obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(20))));
        }
    });
}

fn loopback_intermediates(routing: &ProbeRouting) -> Option<Vec<OffchainPublicKey>> {
    match routing {
        ProbeRouting::Looping((
            DestinationRouting::Forward {
                forward_options: RoutingOptions::IntermediatePath(path),
                ..
            },
            _,
        )) => Some(
            path.as_ref()
                .iter()
                .filter_map(|node| match node {
                    NodeId::Offchain(key) => Some(*key),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    }
}

// ── Pre-connection bootstrap: neighbor pings -> 2-hop & 3-hop loopbacks ──

#[tokio::test]
async fn pre_connection_probing_should_bootstrap_neighbors_then_map_two_and_three_hop_loopbacks() -> anyhow::Result<()>
{
    let (me, a, b, c) = (random_key(), random_key(), random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    // Only on-chain channels exist initially; no direct connectivity or latency is measured yet.
    for (src, dst) in [(me, a), (a, b), (b, c), (b, me), (c, me)] {
        fund_edge(&graph, &src, &dst, false);
    }

    let discovery = FullNetworkDiscovery::new(me, test_cfg(), graph.clone());
    let control = discovery.control();
    let stream = discovery.build();
    pin_mut!(stream);

    let mut saw_2hop = false;
    let mut saw_3hop = false;

    for _ in 0..40 {
        let probe = timeout(STEP_TIMEOUT, stream.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("probe stream ended unexpectedly"))?;

        match probe {
            ProbeRouting::Neighbor(DestinationRouting::Forward { destination, .. }) => {
                if let NodeId::Offchain(peer) = *destination {
                    graph.record_edge(MeasurableEdge::Probe(Ok(EdgeTransportTelemetry::<
                        NeighborTelemetry,
                        LoopTelemetry,
                    >::Neighbor(
                        NeighborTelemetry {
                            peer,
                            rtt: Duration::from_millis(20),
                        },
                    ))));
                    control.wake_probing();
                }
            }
            ProbeRouting::Looping((
                DestinationRouting::Forward {
                    forward_options: RoutingOptions::IntermediatePath(path),
                    ..
                },
                path_id,
            )) => {
                let hops = path.as_ref().len();
                if hops == 2 {
                    saw_2hop = true;
                } else if hops == 3 {
                    saw_3hop = true;
                }
                // Simulate realistic per-edge RTT (~40ms per edge: 120ms for 2-hop, 160ms for 3-hop).
                let simulated_rtt_ms = ((hops + 1) as u128) * 40;
                let bytes: Vec<u8> = path_id.iter().flat_map(|s| s.to_le_bytes()).collect();
                graph.record_edge(MeasurableEdge::Probe(Ok(EdgeTransportTelemetry::<
                    NeighborTelemetry,
                    LoopTelemetry,
                >::Loopback(LoopTelemetry {
                    path: bytes,
                    timestamp_ms: now_ms().saturating_sub(simulated_rtt_ms),
                }))));
            }
            _ => {}
        }

        if saw_2hop && saw_3hop {
            break;
        }
    }

    assert!(
        saw_2hop,
        "closed-loop probing must discover and execute 2-hop loopbacks"
    );
    assert!(
        saw_3hop,
        "closed-loop probing must discover and execute 3-hop loopbacks"
    );
    assert!(
        graph
            .edge(&a, &b)
            .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()))
            .is_some(),
        "closed-loop probing must populate latency on remote edge a->b"
    );
    assert!(
        graph
            .edge(&b, &c)
            .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()))
            .is_some(),
        "closed-loop probing must populate latency on remote edge b->c"
    );
    Ok(())
}

// ── Healthy SURBs shift probing to uncovered edges ───────────────────────

#[tokio::test]
async fn healthy_surb_traffic_should_shift_loopback_probing_to_uncovered_edges() -> anyhow::Result<()> {
    let (me, a1, a2, b1, b2) = (random_key(), random_key(), random_key(), random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    for (src, dst) in [(me, a1), (a1, a2), (a2, me), (me, b1), (b1, b2), (b2, me)] {
        fund_edge(&graph, &src, &dst, true);
    }
    for peer in [a1, a2, b1, b2] {
        measure_neighbor(&graph, &me, &peer, test_cfg().stable_samples);
    }

    // Loop A is fully covered by healthy SURB traffic; Loop B has no traffic.
    for (src, dst) in [(me, a1), (a1, a2), (a2, me)] {
        graph.upsert_edge(&src, &dst, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 100,
                observed: 100,
            });
        });
    }

    let discovery = FullNetworkDiscovery::new(me, test_cfg(), graph.clone());
    let control = discovery.control();
    let stream = discovery.build();
    pin_mut!(stream);

    for _ in 0..4 {
        let probe = timeout(STEP_TIMEOUT, stream.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
        let hops = loopback_intermediates(&probe).expect("only loopback probes remain");
        assert_eq!(
            hops,
            vec![b1, b2],
            "healthy SURB-covered loop A must be skipped in favor of uncovered loop B"
        );
    }

    let coverage = control
        .coverage()
        .ok_or_else(|| anyhow::anyhow!("coverage must be reported after a completed cycle"))?;
    assert_eq!(coverage.edges_with_evidence, 3);
    Ok(())
}

// ── C1: SURB anomaly stops skipping and prioritizes affected loop ────────

#[tokio::test]
async fn surb_anomaly_should_stop_skipping_and_urgently_probe_affected_loop() -> anyhow::Result<()> {
    let (me, bad1, bad2, ok1, ok2) = (random_key(), random_key(), random_key(), random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    for (src, dst) in [(me, bad1), (bad1, bad2), (bad2, me), (me, ok1), (ok1, ok2), (ok2, me)] {
        fund_edge(&graph, &src, &dst, true);
    }
    for peer in [bad1, bad2, ok1, ok2] {
        measure_neighbor(&graph, &me, &peer, test_cfg().stable_samples);
    }

    // Loop `bad` has SURB telemetry showing 0% delivery (100 expected, 0 observed) on every edge.
    // Loop `ok` has no SURB evidence at all.
    for (src, dst) in [(me, bad1), (bad1, bad2), (bad2, me)] {
        graph.upsert_edge(&src, &dst, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 100,
                observed: 0,
            });
        });
    }

    let discovery = FullNetworkDiscovery::new(me, test_cfg(), graph.clone());
    let control = discovery.control();
    let stream = discovery.build();
    pin_mut!(stream);

    // The very first loopback probe must target the anomalous loop instead of skipping it!
    let first = timeout(STEP_TIMEOUT, stream.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
    let first_hops = loopback_intermediates(&first).expect("expected loopback probe");
    assert_eq!(
        first_hops,
        vec![bad1, bad2],
        "a loop with 0% SURB delivery is an anomaly and must be probed first, not skipped"
    );

    // Drain a full cycle to inspect coverage: dead SURB edges must not count as healthy evidence.
    let _second = timeout(STEP_TIMEOUT, stream.next()).await?;
    let _third = timeout(STEP_TIMEOUT, stream.next()).await?;
    let coverage = control
        .coverage()
        .ok_or_else(|| anyhow::anyhow!("coverage must be recorded"))?;
    assert_eq!(
        coverage.edges_with_evidence, 0,
        "anomalous 0% SURB edges must not be counted as healthy traffic coverage"
    );

    Ok(())
}

// ── C3: Starved relay still receives recovery probes under routing weights

#[tokio::test]
async fn starved_relay_should_still_receive_recovery_probes_under_routing_weights() -> anyhow::Result<()> {
    let (me, dead1, dead2) = (random_key(), random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    for (src, dst) in [(me, dead1), (dead1, dead2), (dead2, me)] {
        fund_edge(&graph, &src, &dst, true);
    }
    for peer in [dead1, dead2] {
        measure_neighbor(&graph, &me, &peer, test_cfg().stable_samples);
    }
    // Mark dead1->dead2 as starved.
    graph.upsert_edge(&dead1, &dead2, |obs| {
        for _ in 0..5 {
            obs.record(EdgeWeightType::Intermediate(Err(())));
        }
    });

    // Add 10 healthy, already-measured loops that the routing weigher values highly.
    for _ in 0..10 {
        let (g1, g2) = (random_key(), random_key());
        for (src, dst) in [(me, g1), (g1, g2), (g2, me)] {
            fund_edge(&graph, &src, &dst, true);
            graph.upsert_edge(&src, &dst, |obs| {
                obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(20))));
            });
        }
        for peer in [g1, g2] {
            measure_neighbor(&graph, &me, &peer, test_cfg().stable_samples);
        }
    }

    let cfg = EgressConfig {
        best_path_share: 0.9,
        best_set_size: 8,
        ..test_cfg()
    };
    let discovery = FullNetworkDiscovery::new(me, cfg, graph.clone());
    let control = discovery.control();

    // Realistic routing weigher: returns None (unroutable) for any path crossing dead1, and 1.0 for healthy loops.
    control.set_path_weights(PathWeights::new(
        move |path, _| {
            if path.contains(&dead1) { None } else { Some(1.0) }
        },
    ));

    let stream = discovery.build();
    pin_mut!(stream);

    // Over 30 pulls (~3 cycles), the starved loop must be probed for recovery rather than
    // being dropped at weight 0.0 behind healthy loops.
    let mut dead_probes = 0usize;
    for _ in 0..30 {
        let probe = timeout(STEP_TIMEOUT, stream.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
        if loopback_intermediates(&probe) == Some(vec![dead1, dead2]) {
            dead_probes += 1;
        }
    }

    assert!(
        dead_probes >= 2,
        "a starved/unvalued loop must still receive periodic recovery probes, got {dead_probes}/30"
    );
    Ok(())
}

// ── C3: Unmeasured loops prioritized ahead of already-measured loops ─────

#[tokio::test]
async fn unmeasured_loop_should_be_prioritized_ahead_of_already_measured_loops() -> anyhow::Result<()> {
    let (me, u1, u2) = (random_key(), random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    // One loop whose remote edge u1->u2 has NO intermediate latency measurement yet.
    for (src, dst) in [(me, u1), (u1, u2), (u2, me)] {
        fund_edge(&graph, &src, &dst, true);
    }
    for peer in [u1, u2] {
        measure_neighbor(&graph, &me, &peer, test_cfg().stable_samples);
    }

    // Eight loops that are already freshly measured by loopbacks.
    for _ in 0..8 {
        let (m1, m2) = (random_key(), random_key());
        for (src, dst) in [(me, m1), (m1, m2), (m2, me)] {
            fund_edge(&graph, &src, &dst, true);
            graph.upsert_edge(&src, &dst, |obs| {
                obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(25))));
            });
        }
        for peer in [m1, m2] {
            measure_neighbor(&graph, &me, &peer, test_cfg().stable_samples);
        }
    }

    let discovery = FullNetworkDiscovery::new(me, test_cfg(), graph.clone());
    let stream = discovery.build();
    pin_mut!(stream);

    // The unmeasured loop must appear immediately at the front of the pass, not buried
    // uniformly among 8 already-measured loops.
    let first = timeout(STEP_TIMEOUT, stream.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
    assert_eq!(
        loopback_intermediates(&first),
        Some(vec![u1, u2]),
        "unmeasured edges must be probed ahead of already-measured loops"
    );
    Ok(())
}

// ── C2: Dense mesh probing stays fast and covers diverse edges ───────────

#[tokio::test]
async fn dense_mesh_probing_should_remain_bounded_and_cover_diverse_relays() -> anyhow::Result<()> {
    let me = random_key();
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    let relays: Vec<_> = (0..18).map(|_| random_key()).collect();
    for r in &relays {
        fund_edge(&graph, &me, r, true);
        fund_edge(&graph, r, &me, true);
        measure_neighbor(&graph, &me, r, test_cfg().stable_samples);
    }
    for a in &relays {
        for b in &relays {
            if a != b {
                fund_edge(&graph, a, b, false);
            }
        }
    }

    let discovery = FullNetworkDiscovery::new(me, test_cfg(), graph.clone());
    let stream = discovery.build();
    pin_mut!(stream);

    let mut seen_relays = HashSet::new();
    let started = std::time::Instant::now();

    for _ in 0..350 {
        let probe = timeout(STEP_TIMEOUT, stream.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
        if let Some(hops) = loopback_intermediates(&probe) {
            seen_relays.extend(hops);
        }
    }

    assert!(
        started.elapsed() < Duration::from_secs(3),
        "350 loopback pulls on an 18-node mesh took {:?} (possible O(window^2) regression)",
        started.elapsed()
    );
    assert!(
        seen_relays.len() >= 15,
        "probing across cycles should reach most relays in the mesh, saw {}/18",
        seen_relays.len()
    );
    Ok(())
}

// ── C5: wake_probing must wake BOTH idle neighbor and loopback streams ───

#[tokio::test]
async fn wake_probing_should_wake_both_idle_neighbor_and_idle_loopback_streams() -> anyhow::Result<()> {
    let (me, a, b) = (random_key(), random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));
    graph.set_ticket_face_value(Balance::from(100u64));

    // Start with `a` measured and no loopbacks possible -> BOTH streams go idle on recheck_interval (60s).
    fund_edge(&graph, &me, &a, true);
    measure_neighbor(&graph, &me, &a, test_cfg().stable_samples);

    let cfg = EgressConfig {
        recheck_interval: Duration::from_secs(60),
        ..test_cfg()
    };
    let discovery = FullNetworkDiscovery::new(me, cfg, graph.clone());
    let control = discovery.control();
    let stream = discovery.build();
    pin_mut!(stream);

    // Park both streams in `wait_for_wake` by polling until timeout.
    assert!(
        timeout(Duration::from_millis(40), stream.next()).await.is_err(),
        "precondition: both streams must be idle"
    );

    // Now add a new unmeasured neighbor `b` AND complete a 2-hop loopback me->a->b->me.
    // A single `wake_probing()` call must wake BOTH streams so we see BOTH a neighbor probe for `b`
    // and a loopback probe for `[a, b]` without waiting 60s.
    fund_edge(&graph, &me, &b, true);
    fund_edge(&graph, &a, &b, false);
    fund_edge(&graph, &b, &me, true);

    control.wake_probing();

    let mut saw_neighbor_b = false;
    let mut saw_loopback_ab = false;

    for _ in 0..8 {
        let probe = timeout(Duration::from_millis(300), stream.next())
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "timed out waiting for both streams to wake (neighbor_b={saw_neighbor_b}, \
                     loopback_ab={saw_loopback_ab})"
                )
            })?
            .ok_or_else(|| anyhow::anyhow!("stream ended"))?;

        match &probe {
            ProbeRouting::Neighbor(DestinationRouting::Forward { destination, .. })
                if **destination == NodeId::from(b) =>
            {
                saw_neighbor_b = true;
                // Mark b measured so neighbor stream yields turn cleanly.
                measure_neighbor(&graph, &me, &b, cfg.stable_samples);
            }
            _ => {
                if loopback_intermediates(&probe) == Some(vec![a, b]) {
                    saw_loopback_ab = true;
                }
            }
        }

        if saw_neighbor_b && saw_loopback_ab {
            break;
        }
    }

    assert!(saw_neighbor_b, "neighbor stream must wake on wake_probing()");
    assert!(saw_loopback_ab, "loopback stream must wake on wake_probing()");
    Ok(())
}

// ── C4: Stale connected neighbor re-probing ──────────────────────────────

#[tokio::test]
async fn stale_connected_neighbor_should_be_reprobed_after_recheck_age() -> anyhow::Result<()> {
    let (me, peer) = (random_key(), random_key());
    let graph = Arc::new(ChannelGraph::new(me));

    let cfg = EgressConfig {
        neighbor_recheck_age: Some(Duration::from_millis(60)),
        readd_probability: 0.0,
        ..test_cfg()
    };

    fund_edge(&graph, &me, &peer, true);
    measure_neighbor(&graph, &me, &peer, cfg.stable_samples);

    let discovery = FullNetworkDiscovery::new(me, cfg, graph.clone());
    let control = discovery.control();
    let stream = discovery.build();
    pin_mut!(stream);

    // While fresh (<60ms), the measured connected neighbor stays quiet.
    assert!(
        timeout(Duration::from_millis(20), stream.next()).await.is_err(),
        "a freshly measured connected neighbor must not be immediately re-probed"
    );

    // Wait past `neighbor_recheck_age`, then wake probing: the stale neighbor must be re-probed.
    tokio::time::sleep(Duration::from_millis(70)).await;
    control.wake_probing();

    let probe = timeout(STEP_TIMEOUT, stream.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
    match probe {
        ProbeRouting::Neighbor(DestinationRouting::Forward { destination, .. }) => {
            assert_eq!(*destination, NodeId::from(peer));
        }
        other => anyhow::bail!("expected neighbor re-probe for stale peer, got {other:?}"),
    }
    Ok(())
}
