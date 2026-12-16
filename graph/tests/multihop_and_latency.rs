//! Acceptance tests for multi-hop (2-hop and 3-hop) routing, Phase-2 SURB telemetry, and
//! latency-optimized edge scoring and traversal.

mod common;

use std::{num::NonZeroUsize, time::Duration};

use common::Net;
use hopr_api::{
    OffchainPublicKey,
    graph::{
        EdgeLinkObservable, EdgeTransportTelemetry, ForwardAndReturnPath, MeasurableEdge, MeasurablePath,
        MeasurablePeer, NetworkGraphTraverse, NetworkGraphUpdate, NetworkGraphView, SurbTelemetry,
        function::EdgeValueFn,
        traits::{EdgeObservableRead, EdgeObservableWrite, EdgeWeightType},
    },
};

#[derive(Clone)]
struct Neighbor;

impl MeasurablePeer for Neighbor {
    fn peer(&self) -> &OffchainPublicKey {
        unreachable!("loopback telemetry carries no neighbor")
    }

    fn rtt(&self) -> Duration {
        unreachable!("loopback telemetry carries no neighbor")
    }
}

#[derive(Clone)]
struct Loop {
    path: Vec<u8>,
    timestamp_ms: u128,
}

impl MeasurablePath for Loop {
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

fn loop_sample(net: &Net, nodes: &[&str], rtt_ms: u128) -> Loop {
    let mut slots = [0u64; 5];
    for (i, name) in nodes.iter().enumerate() {
        slots[i] = net.slot(name).expect("node must have a slot");
    }
    Loop {
        path: slots.iter().flat_map(|s| s.to_le_bytes()).collect(),
        timestamp_ms: now_ms().saturating_sub(rtt_ms),
    }
}

fn record_loopback_ok(net: &Net, nodes: &[&str], rtt_ms: u128) {
    net.graph.record_edge(MeasurableEdge::Probe(Ok(
        EdgeTransportTelemetry::<Neighbor, Loop>::Loopback(loop_sample(net, nodes, rtt_ms)),
    )));
}

// ── Multi-hop (2-hop and 3-hop) forward & return routing ─────────────────

#[test]
fn two_hop_forward_and_return_should_enforce_funding_cascade_and_asymmetric_channels() -> anyhow::Result<()> {
    // Forward 2-hop: me -> r1 -> r2 -> exit requires >= 2*fv on me->r1 and >= 1*fv on r1->r2.
    // Reverse-only channel r2->r1 must not satisfy forward routing.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 1000,
      "edges": [
        { "from": "me",   "to": "r1",   "connected": true, "latency_ms": 20, "balance": 2000, "relayed_ms": 20, "packets": 10, "acks": 10 },
        { "from": "r1",   "to": "r2",   "balance": 1000, "relayed_ms": 20 },
        { "from": "r2",   "to": "exit", "balance": 1000, "relayed_ms": 20 },
        { "from": "me",   "to": "under", "connected": true, "latency_ms": 20, "balance": 1999, "relayed_ms": 20, "packets": 10, "acks": 10 },
        { "from": "under","to": "r2",   "balance": 1000, "relayed_ms": 20 },
        { "from": "me",   "to": "rev",  "connected": true, "latency_ms": 20, "balance": 5000, "relayed_ms": 20, "packets": 10, "acks": 10 },
        { "from": "r2",   "to": "rev",  "balance": 5000, "relayed_ms": 20 },
        { "from": "exit", "to": "ret1", "balance": 2000, "relayed_ms": 20 },
        { "from": "ret1", "to": "ret2", "balance": 1000, "relayed_ms": 20 },
        { "from": "ret2", "to": "me",   "connected": true, "latency_ms": 20, "balance": 1000, "relayed_ms": 20, "packets": 10, "acks": 10 },
        { "from": "exit", "to": "ret_low", "balance": 1999, "relayed_ms": 20 },
        { "from": "ret_low", "to": "ret2", "balance": 1000, "relayed_ms": 20 }
      ]
    }"#,
    )?;

    assert_eq!(
        net.forward("exit", 2).names(),
        vec![vec!["r1", "r2"]],
        "only the funded forward 2-hop chain must pass"
    );
    assert_eq!(
        net.returning("exit", 2).names(),
        vec![vec!["ret1", "ret2"]],
        "only the funded return 2-hop chain must pass"
    );
    Ok(())
}

#[test]
fn three_hop_forward_and_return_should_enforce_funding_cascade_and_exclude_dead_relay_at_every_position()
-> anyhow::Result<()> {
    let build = |b1: u64, b2: u64, b3: u64| -> anyhow::Result<Net> {
        Net::from_json(&format!(
            r#"{{
          "me": "me",
          "ticket_face_value": 1000,
          "edges": [
            {{ "from": "me",   "to": "r1",   "connected": true, "latency_ms": 20, "balance": {b1}, "relayed_ms": 20, "packets": 10, "acks": 10 }},
            {{ "from": "r1",   "to": "r2",   "balance": {b2}, "relayed_ms": 20 }},
            {{ "from": "r2",   "to": "r3",   "balance": {b3}, "relayed_ms": 20 }},
            {{ "from": "r3",   "to": "exit", "balance": 1000, "relayed_ms": 20 }},
            {{ "from": "me",   "to": "a1",   "connected": true, "latency_ms": 25, "balance": 5000, "relayed_ms": 25, "packets": 10, "acks": 10 }},
            {{ "from": "a1",   "to": "a2",   "balance": 5000, "relayed_ms": 25 }},
            {{ "from": "a2",   "to": "a3",   "balance": 5000, "relayed_ms": 25 }},
            {{ "from": "a3",   "to": "exit", "balance": 5000, "relayed_ms": 25 }},
            {{ "from": "exit", "to": "b1",   "balance": 3000, "relayed_ms": 20 }},
            {{ "from": "b1",   "to": "b2",   "balance": 2000, "relayed_ms": 20 }},
            {{ "from": "b2",   "to": "b3",   "balance": 1000, "relayed_ms": 20 }},
            {{ "from": "b3",   "to": "me",   "connected": true, "latency_ms": 20, "balance": 1000, "relayed_ms": 20, "packets": 10, "acks": 10 }}
          ]
        }}"#
        ))
    };

    // Exact boundary: 3*fv, 2*fv, 1*fv succeeds; one wei short at any position fails.
    assert!(
        build(3000, 2000, 1000)?
            .forward("exit", 3)
            .value_of(&["r1", "r2", "r3"])
            .is_some()
    );
    assert!(
        build(2999, 2000, 1000)?
            .forward("exit", 3)
            .value_of(&["r1", "r2", "r3"])
            .is_none()
    );
    assert!(
        build(3000, 1999, 1000)?
            .forward("exit", 3)
            .value_of(&["r1", "r2", "r3"])
            .is_none()
    );
    assert!(
        build(3000, 2000, 999)?
            .forward("exit", 3)
            .value_of(&["r1", "r2", "r3"])
            .is_none()
    );

    // Return 3-hop funding cascade succeeds.
    assert_eq!(
        build(3000, 2000, 1000)?.returning("exit", 3).names(),
        vec![vec!["b1", "b2", "b3"]]
    );

    // Starving any single hop along r1 -> r2 -> r3 excludes only that 3-hop path while keeping a1->a2->a3.
    for (src, dst) in [("me", "r1"), ("r1", "r2"), ("r2", "r3")] {
        let net = build(3000, 2000, 1000)?;
        net.observe(src, dst, |obs| {
            for _ in 0..10 {
                obs.record(EdgeWeightType::Intermediate(Err(())));
            }
        });
        assert_eq!(
            net.forward("exit", 3).names(),
            vec![vec!["a1", "a2", "a3"]],
            "starving {src}->{dst} must prune r1->r2->r3 while keeping the alternate 3-hop path"
        );
    }

    Ok(())
}

// ── Phase-2 multi-hop SURB telemetry without final-hop graph edge ────────

#[test]
fn phase_two_multihop_surb_telemetry_should_credit_relays_when_final_hop_has_no_graph_edge() -> anyhow::Result<()> {
    // RFC-0004 / RFC-0014 §4.4.1 Phase 2: final forward hop r_last -> exit needs no on-chain
    // channel and often has no graph edge. SURB round-trip telemetry must still credit all
    // monetized forward hops and all return hops instead of aborting on the missing final edge.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me",   "to": "r1",   "connected": true, "latency_ms": 20, "balance": 100000 },
        { "from": "r1",   "to": "r2",   "balance": 100000 },
        { "from": "r2",   "to": "r3",   "balance": 100000 },
        { "from": "exit", "to": "ret1", "balance": 100000 },
        { "from": "ret1", "to": "ret2", "balance": 100000 },
        { "from": "ret2", "to": "me",   "connected": true, "latency_ms": 20, "balance": 100000 }
      ]
    }"#,
    )?;

    assert!(
        !net.graph.has_edge(&net.key("r2"), &net.key("exit")),
        "precondition: final hop r2->exit has no channel edge"
    );
    assert!(
        !net.graph.has_edge(&net.key("r3"), &net.key("exit")),
        "precondition: final hop r3->exit has no channel edge"
    );

    let slot = |name: &str| net.slot(name).expect("node has a slot");

    // 2-hop forward (me -> r1 -> r2 -> exit) + 2-hop return (exit -> ret1 -> ret2 -> me)
    net.graph
        .record_edge::<Neighbor, Loop>(MeasurableEdge::Surb(SurbTelemetry {
            paths: ForwardAndReturnPath {
                forward: [slot("me"), slot("r1"), slot("r2"), slot("exit"), 0],
                reply: [slot("exit"), slot("ret1"), slot("ret2"), slot("me"), 0],
            },
            timestamp: now_ms(),
            expected: 50,
            observed: 50,
        }));

    for (from, to) in [
        ("me", "r1"),
        ("r1", "r2"),
        ("exit", "ret1"),
        ("ret1", "ret2"),
        ("ret2", "me"),
    ] {
        let rate = net
            .graph
            .edge(&net.key(from), &net.key(to))
            .and_then(|obs| obs.intermediate_qos().and_then(|q| q.surb_delivery_rate()));
        assert!(
            rate.is_some_and(|r| r > 0.9),
            "2-hop Phase-2 SURB telemetry must credit {from}->{to}, got {rate:?}"
        );
    }

    // 3-hop forward (me -> r1 -> r2 -> r3 -> exit) + 2-hop return (exit -> ret1 -> ret2 -> me)
    net.graph
        .record_edge::<Neighbor, Loop>(MeasurableEdge::Surb(SurbTelemetry {
            paths: ForwardAndReturnPath {
                forward: [slot("me"), slot("r1"), slot("r2"), slot("r3"), slot("exit")],
                reply: [slot("exit"), slot("ret1"), slot("ret2"), slot("me"), 0],
            },
            timestamp: now_ms(),
            expected: 50,
            observed: 50,
        }));

    let r2_r3 = net
        .graph
        .edge(&net.key("r2"), &net.key("r3"))
        .and_then(|obs| obs.intermediate_qos().and_then(|q| q.surb_delivery_rate()));
    assert!(
        r2_r3.is_some_and(|r| r > 0.9),
        "3-hop Phase-2 SURB telemetry must credit r2->r3, got {r2_r3:?}"
    );

    Ok(())
}

// ── Continuous latency scoring & latency-absence inversion ───────────────

#[test]
fn latency_scoring_should_be_strictly_monotonic_across_all_ranges_without_band_cliffs() -> anyhow::Result<()> {
    let latencies_ms = [5.0, 20.0, 50.0, 75.0, 76.0, 125.0, 126.0, 200.0, 500.0, 1500.0];
    let mut scores = Vec::with_capacity(latencies_ms.len());

    for ms in latencies_ms {
        let net = Net::from_json(&format!(
            r#"{{
          "me": "me",
          "ticket_face_value": 100,
          "edges": [
            {{ "from": "me", "to": "r1",   "connected": true, "latency_ms": {ms}, "balance": 100000, "relayed_ms": {ms}, "packets": 10, "acks": 10 }},
            {{ "from": "r1", "to": "exit", "balance": 100000, "relayed_ms": 20 }}
          ]
        }}"#
        ))?;
        let score = net.score("me", "r1").expect("edge is measured");
        scores.push((ms, score));
    }

    for pair in scores.windows(2) {
        let (fast_ms, fast_score) = pair[0];
        let (slow_ms, slow_score) = pair[1];
        assert!(
            fast_score > slow_score,
            "{fast_ms}ms ({fast_score}) must strictly outrank {slow_ms}ms ({slow_score})"
        );
    }

    // No cliff discontinuities at the former 75/76ms and 125/126ms band boundaries.
    let s75 = scores.iter().find(|(ms, _)| *ms == 75.0).unwrap().1;
    let s76 = scores.iter().find(|(ms, _)| *ms == 76.0).unwrap().1;
    let s125 = scores.iter().find(|(ms, _)| *ms == 125.0).unwrap().1;
    let s126 = scores.iter().find(|(ms, _)| *ms == 126.0).unwrap().1;

    assert!(
        (s75 - s76) < 0.02,
        "1ms step across 75->76ms must be smooth, got drop {:.4} ({s75} -> {s76})",
        s75 - s76
    );
    assert!(
        (s125 - s126) < 0.02,
        "1ms step across 125->126ms must be smooth, got drop {:.4} ({s125} -> {s126})",
        s125 - s126
    );

    Ok(())
}

#[test]
fn unmeasured_latency_remote_surb_edge_must_not_outrank_fast_measured_edge() -> anyhow::Result<()> {
    // Two remote relay-to-relay edges (neither has an immediate ping):
    // - r_fast -> mid has a measured 40ms loopback latency.
    // - r_surb -> mid has healthy SURB delivery [100, 100] but NO latency measurement.
    // The fast measured edge must outrank the unmeasured-latency SURB-only edge.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me",     "to": "r_fast", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 20, "packets": 10, "acks": 10 },
        { "from": "me",     "to": "r_surb", "connected": true, "latency_ms": 20, "balance": 100000, "relayed_ms": 20, "packets": 10, "acks": 10 },
        { "from": "r_fast", "to": "mid",    "balance": 100000, "relayed_ms": 40 },
        { "from": "r_surb", "to": "mid",    "balance": 100000, "surbs": [100, 100] },
        { "from": "mid",    "to": "exit",   "balance": 100000, "relayed_ms": 20 }
      ]
    }"#,
    )?;

    let fast_edge = net.score("r_fast", "mid").expect("r_fast->mid is measured");
    let surb_edge = net.score("r_surb", "mid").expect("r_surb->mid has SURB evidence");
    assert!(
        fast_edge > surb_edge,
        "a measured 40ms edge ({fast_edge}) must outrank an unmeasured-latency SURB-only edge ({surb_edge})"
    );

    let routes = net.forward("exit", 2);
    let fast_route = routes.value_of(&["r_fast", "mid"]).expect("fast route present");
    let surb_route = routes.value_of(&["r_surb", "mid"]).expect("surb route present");
    assert!(
        fast_route > surb_route,
        "2-hop route with measured 40ms middle edge ({fast_route}) must outrank unmeasured SURB-only ({surb_route})"
    );

    Ok(())
}

// ── Mixer-delay-resistant & 3-hop loopback attribution ───────────────────

#[test]
fn intermediate_loopback_latency_should_resist_mixer_delay_spikes() -> anyhow::Result<()> {
    // 2-hop loop me -> a -> b -> me:
    // me->a = 10ms, b->me = 10ms. True a->b propagation is 20ms, but HOPR relays inject random
    // exponential mixer delays (0..200ms) on most samples.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me", "to": "a",  "connected": true, "latency_ms": 10, "balance": 100000 },
        { "from": "a",  "to": "b",  "balance": 100000 },
        { "from": "b",  "to": "me", "connected": true, "latency_ms": 10, "balance": 100000 }
      ]
    }"#,
    )?;

    // 1 clean sample (residual = 20ms) + 4 samples carrying 140..200ms of random mixer delay.
    // The graph reads the wall clock when it records a sample, so any scheduling gap between building one
    // and recording it adds to its residual. The loop's own duration bounds that gap.
    let started = std::time::Instant::now();
    for total_rtt_ms in [40, 190, 210, 160, 220] {
        record_loopback_ok(&net, &["me", "a", "b", "me"], total_rtt_ms);
    }
    let scheduling_slack = started.elapsed();

    let estimated = net
        .graph
        .edge(&net.key("a"), &net.key("b"))
        .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()))
        .expect("a->b must have an attributed latency");

    assert!(
        estimated <= Duration::from_millis(40) + scheduling_slack,
        "windowed-min estimator must strip random mixer delay spikes and stay near 20ms, got {estimated:?} with \
         {scheduling_slack:?} of scheduling slack"
    );

    // Real sustained congestion (all 5 samples in the window elevated to 240ms -> residual 220ms)
    // must still be reflected once the clean sample ages out of the window.
    for _ in 0..5 {
        record_loopback_ok(&net, &["me", "a", "b", "me"], 240);
    }

    let congested = net
        .graph
        .edge(&net.key("a"), &net.key("b"))
        .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()))
        .expect("a->b must still have an attributed latency");

    assert!(
        congested >= Duration::from_millis(180),
        "sustained congestion across a full window must raise latency estimate, got {congested:?}"
    );

    Ok(())
}

#[test]
fn three_hop_loopback_should_attribute_latency_to_unmeasured_middle_edge() -> anyhow::Result<()> {
    // Case 1: b->c is already measured (100ms), a->b has no latency yet.
    // A 3-hop loopback me->a->b->c->me (total 400ms, outer 50ms each) leaves ~200ms residual for a->b.
    // Generous margins ensure OS scheduling jitter never flakes the assertion.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me", "to": "a",  "connected": true, "latency_ms": 50, "balance": 100000 },
        { "from": "a",  "to": "b",  "balance": 100000 },
        { "from": "b",  "to": "c",  "balance": 100000, "relayed_ms": 100 },
        { "from": "c",  "to": "me", "connected": true, "latency_ms": 50, "balance": 100000 }
      ]
    }"#,
    )?;

    record_loopback_ok(&net, &["me", "a", "b", "c", "me"], 400);

    let ab_lat = net
        .graph
        .edge(&net.key("a"), &net.key("b"))
        .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()));
    assert!(
        ab_lat.is_some_and(|d| d >= Duration::from_millis(150) && d <= Duration::from_millis(350)),
        "unmeasured middle edge a->b must receive ~200ms residual latency, got {ab_lat:?}"
    );

    // Case 2: BOTH a->b and b->c are unmeasured on a 3-hop loopback me->a->b->c->me.
    // A dirty first sample (900ms RTT -> 400ms each) followed by a clean sample (200ms RTT -> 50ms each)
    // must keep both jointly inferred edges eligible for joint remeasurement so the outlier does
    // not freeze both edges permanently.
    let net_both = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me", "to": "a",  "connected": true, "latency_ms": 50, "balance": 100000 },
        { "from": "a",  "to": "b",  "balance": 100000 },
        { "from": "b",  "to": "c",  "balance": 100000 },
        { "from": "c",  "to": "me", "connected": true, "latency_ms": 50, "balance": 100000 }
      ]
    }"#,
    )?;

    record_loopback_ok(&net_both, &["me", "a", "b", "c", "me"], 900);
    for (from, to) in [("a", "b"), ("b", "c")] {
        let lat = net_both
            .graph
            .edge(&net_both.key(from), &net_both.key(to))
            .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()));
        assert!(
            lat.is_some_and(|d| d >= Duration::from_millis(350) && d <= Duration::from_millis(550)),
            "both unmeasured interior edges must receive initial split residual (~400ms), {from}->{to} got {lat:?}"
        );
    }

    // Subsequent clean 200ms RTT (residual ~100ms -> ~50ms each) must lower both jointly inferred edges.
    record_loopback_ok(&net_both, &["me", "a", "b", "c", "me"], 200);
    for (from, to) in [("a", "b"), ("b", "c")] {
        let lat = net_both
            .graph
            .edge(&net_both.key(from), &net_both.key(to))
            .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_latency()));
        assert!(
            lat.is_some_and(|d| d >= Duration::from_millis(30) && d <= Duration::from_millis(120)),
            "clean 3-hop follow-up must remeasure jointly inferred {from}->{to} down to ~50ms, got {lat:?}"
        );
    }

    Ok(())
}

// ── Latency-aware bounded DFS traversal ──────────────────────────────────

#[test]
fn dense_graph_bounded_search_should_surface_fast_paths_over_slow_paths() -> anyhow::Result<()> {
    // 2 fast relays (10ms) and 40 slow relays (1000ms) all connecting me -> r_i -> exit.
    // Under uniform shuffle, taking 4 paths finds a fast relay in ~18% of trials.
    // Latency-weighted DFS must surface at least one fast relay in the vast majority of trials.
    let mut edges = Vec::new();
    for i in 0..2 {
        edges.push(format!(
            r#"{{ "from": "me", "to": "fast{i}", "connected": true, "latency_ms": 10, "balance": 100000, "relayed_ms": 10, "packets": 10, "acks": 10 }}"#
        ));
        edges.push(format!(
            r#"{{ "from": "fast{i}", "to": "exit", "balance": 100000, "relayed_ms": 10 }}"#
        ));
    }
    for i in 0..40 {
        edges.push(format!(
            r#"{{ "from": "me", "to": "slow{i}", "connected": true, "latency_ms": 1000, "balance": 100000, "relayed_ms": 1000, "packets": 10, "acks": 10 }}"#
        ));
        edges.push(format!(
            r#"{{ "from": "slow{i}", "to": "exit", "balance": 100000, "relayed_ms": 1000 }}"#
        ));
    }

    let net = Net::from_json(&format!(
        r#"{{ "me": "me", "ticket_face_value": 100, "edges": [{}] }}"#,
        edges.join(",")
    ))?;

    let fast_keys = [net.key("fast0"), net.key("fast1")];
    let mut hits = 0usize;
    let trials = 40usize;

    for _ in 0..trials {
        let value_fn = EdgeValueFn::forward(
            NonZeroUsize::new(2).expect("non-zero"),
            net.graph.edge_penalty(),
            net.graph.min_ack_rate(),
            net.graph.ticket_face_value(),
        );
        let found = net
            .graph
            .simple_paths(&net.key("me"), &net.key("exit"), 2, Some(4), value_fn);
        if found
            .iter()
            .any(|(nodes, ..)| nodes.iter().any(|k| fast_keys.contains(k)))
        {
            hits += 1;
        }
    }

    assert!(
        hits >= 25,
        "latency-weighted bounded DFS must surface fast relays far above uniform chance (~7/40), got {hits}/{trials}"
    );

    Ok(())
}
