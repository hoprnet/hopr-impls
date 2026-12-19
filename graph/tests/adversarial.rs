//! Adversarial acceptance tests for fast failure reaction, telemetry integrity, and
//! anti-gaming invariants in `hopr-network-graph`.

mod common;

use std::time::Duration;

use common::Net;
use hopr_api::{
    OffchainPublicKey,
    graph::{
        EdgeImmediateProtocolObservable, EdgeLinkObservable, EdgeTransportTelemetry, ForwardAndReturnPath,
        MeasurableEdge, MeasurablePath, MeasurablePeer, NetworkGraphUpdate, NetworkGraphView, NetworkGraphWrite,
        SurbTelemetry,
        traits::{Balance, EdgeObservableRead, EdgeObservableWrite, EdgeProtocolObservable, EdgeWeightType},
    },
    types::crypto::prelude::{Keypair, OffchainKeypair},
};
use hopr_network_graph::{DEFAULT_MIN_ACK_RATE, DEFAULT_MIN_LOOPBACKS_FOR_RATE, Observations};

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

fn loop_sample(slots: [u64; 5], rtt_ms: u128) -> Loop {
    Loop {
        path: slots.iter().flat_map(|s| s.to_le_bytes()).collect(),
        timestamp_ms: now_ms().saturating_sub(rtt_ms),
    }
}

// ── G1: Live SURB collapse must not be masked by stale green loopbacks ───

#[test]
fn live_surb_collapse_should_discount_immediately_despite_stale_green_loopback_window() -> anyhow::Result<()> {
    // A relay was probed healthy earlier (loopback window holds green returns), then carried
    // healthy SURB traffic, and then suddenly collapsed (recent SURB slices drop to 0).
    // Stale pre-collapse loopbacks must NOT veto the collapse; only a fresh loopback returning
    // *after* the collapse may restore loopback protection.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me",  "to": "r1",   "connected": true, "latency_ms": 20, "balance": 100000, "packets": 10, "acks": 10 },
        { "from": "r1",  "to": "exit", "balance": 100000, "relayed_ms": 30 },
        { "from": "me",  "to": "r2",   "connected": true, "latency_ms": 20, "balance": 100000, "packets": 10, "acks": 10 },
        { "from": "r2",  "to": "exit", "balance": 100000, "relayed_ms": 30 },
        { "from": "r1",  "to": "me",   "connected": true, "latency_ms": 20 },
        { "from": "r2",  "to": "me",   "connected": true, "latency_ms": 20 },
        { "from": "exit","to": "r1",   "balance": 100000 },
        { "from": "exit","to": "r2",   "balance": 100000 }
      ]
    }"#,
    )?;

    // Both relays pass initial loopback probing before any traffic flows.
    for relay in ["r1", "r2"] {
        net.observe("me", relay, |obs| {
            for _ in 0..5 {
                obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(30))));
            }
        });
    }

    // Both relays carry healthy SURBs in slice 0.
    for relay in ["r1", "r2"] {
        net.observe("me", relay, |obs| {
            obs.record(EdgeWeightType::SurbRoundTrips {
                expected: 100,
                observed: 100,
            });
        });
    }

    // Advance into a new 2s SURB bucket, then r1 collapses to 0/100 while r2 stays healthy.
    // Two 2s buckets cover SURB_RECENT_SLICES so recent delivery drops cleanly to 0.
    std::thread::sleep(Duration::from_millis(2100));
    net.observe("me", "r1", |obs| {
        obs.record(EdgeWeightType::SurbRoundTrips {
            expected: 100,
            observed: 0,
        });
    });
    net.observe("me", "r2", |obs| {
        obs.record(EdgeWeightType::SurbRoundTrips {
            expected: 100,
            observed: 100,
        });
    });

    std::thread::sleep(Duration::from_millis(2100));
    net.observe("me", "r1", |obs| {
        obs.record(EdgeWeightType::SurbRoundTrips {
            expected: 100,
            observed: 0,
        });
    });
    net.observe("me", "r2", |obs| {
        obs.record(EdgeWeightType::SurbRoundTrips {
            expected: 100,
            observed: 100,
        });
    });

    let r1_inter = net
        .graph
        .edge(&net.key("me"), &net.key("r1"))
        .and_then(|obs| obs.intermediate_qos().copied())
        .expect("r1 intermediate exists");
    let r2_inter = net
        .graph
        .edge(&net.key("me"), &net.key("r2"))
        .and_then(|obs| obs.intermediate_qos().copied())
        .expect("r2 intermediate exists");

    let r1_rate = r1_inter.average_probe_rate().expect("r1 has rate");
    let r2_rate = r2_inter.average_probe_rate().expect("r2 has rate");

    assert!(
        r1_rate < 0.2,
        "live SURB collapse must discount r1 immediately despite stale green loopbacks, got r1={r1_rate} vs \
         r2={r2_rate}"
    );
    assert!(r2_rate > 0.9, "steady r2 must stay healthy, got {r2_rate}");

    // Now suppose a fresh loopback probe returns over r1 *after* the collapse (proving r1 itself
    // still forwards, e.g. shared blame from another hop): r1 must regain loopback protection.
    net.observe("me", "r1", |obs| {
        obs.record(EdgeWeightType::Intermediate(Ok(Duration::from_millis(30))));
    });
    let r1_recovered = net
        .graph
        .edge(&net.key("me"), &net.key("r1"))
        .and_then(|obs| obs.intermediate_qos().and_then(|q| q.average_probe_rate()))
        .expect("r1 still has rate");
    assert!(
        r1_recovered > 0.8,
        "a fresh loopback returning after collapse must restore loopback protection, got {r1_recovered}"
    );

    Ok(())
}

// ── G4b: Loopback RTT underflow must still credit survival ───────────────

#[test]
fn loopback_underflow_on_unmeasured_edge_should_credit_survival_without_fabricating_zero_latency() -> anyhow::Result<()>
{
    // me->a = 50ms, b->me = 50ms, a->b has no latency yet.
    // Loopback returns in 80ms (< 100ms due to jitter on neighbor pings).
    // a->b must credit the returned loop (loopback_rate == Some(1.0)) without fabricating 0ms.
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me", "to": "a",  "connected": true, "latency_ms": 500, "balance": 100000 },
        { "from": "a",  "to": "b",  "balance": 100000 },
        { "from": "b",  "to": "me", "connected": true, "latency_ms": 500, "balance": 100000 }
      ]
    }"#,
    )?;

    let slots = [
        net.slot("me").unwrap(),
        net.slot("a").unwrap(),
        net.slot("b").unwrap(),
        net.slot("me").unwrap(),
        0,
    ];
    net.graph.record_edge(MeasurableEdge::Probe(Ok(
        EdgeTransportTelemetry::<Neighbor, Loop>::Loopback(loop_sample(slots, 80)),
    )));

    let ab = net
        .graph
        .edge(&net.key("a"), &net.key("b"))
        .and_then(|obs| obs.intermediate_qos().copied())
        .expect("a->b must receive loopback credit");

    assert_eq!(
        ab.loopback_rate(),
        Some(1.0),
        "returned loop must be credited even when other edges over-account for RTT"
    );
    assert_eq!(
        ab.average_latency(),
        None,
        "over-accounted RTT must not fabricate a 0ms latency"
    );

    Ok(())
}

// ── G5: 99%-lossy relay must not self-normalize to 1.0 ───────────────────

#[test]
fn severely_lossy_surb_relay_must_not_self_normalize_to_healthy() -> anyhow::Result<()> {
    // A relay delivering only 1% of SURBs (10 observed out of 1000 expected) must never read
    // as 100% healthy simply because its peak matches its own terrible delivery ratio.
    let mut obs = Observations::default();
    obs.record(EdgeWeightType::SurbRoundTrips {
        expected: 1000,
        observed: 10,
    });

    let rate = obs
        .intermediate_qos()
        .and_then(|q| q.surb_delivery_rate())
        .expect("SURB evidence is present");

    assert!(
        rate <= 0.15,
        "a 99%-lossy relay must stay heavily penalized, not normalize to {rate}"
    );
    Ok(())
}

// ── G6: Immediate score must agree with relay starvation ─────────────────

#[test]
fn immediate_score_should_agree_with_relay_starvation() -> anyhow::Result<()> {
    let mut obs = Observations::default();
    obs.record(EdgeWeightType::Connected(true));
    obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(20))));
    for _ in 0..5 {
        obs.record(EdgeWeightType::Intermediate(Err(())));
    }

    let imm = obs.immediate_qos().expect("immediate stream exists");
    let inter = obs.intermediate_qos().expect("intermediate stream exists");

    assert_eq!(inter.score(), Some(0.0), "intermediate stream is starved");
    assert_eq!(obs.score(), Some(0.0), "aggregate edge score is starved");
    assert_eq!(
        imm.average_latency(),
        None,
        "immediate latency is withheld while starved"
    );
    assert_eq!(
        imm.score(),
        Some(0.0),
        "immediate score must agree with starvation instead of reporting healthy ping score"
    );
    Ok(())
}

// ── G6b: A channel-less peer has no signal left once its loopbacks starve ─
//
// hopr-impls#173: a node with no outgoing channel to a peer cannot route a loop through it, so
// every loopback attempt times out regardless of how well the peer actually answers pings. G6
// above is correct for a *measured-dead* relay; this characterizes the gap for a peer that was
// never routable in the first place — there is currently no accessor that tells the two apart.
// A consumer deciding whether to open a first channel (hopr-strategy#215) cannot read "pings are
// healthy" here; `immediate_qos().score()` agrees with starvation exactly as it does for a
// genuinely dead relay. This test pins today's behavior as the regression anchor for #173: once a
// fix lands, it should gain a second assertion showing the new signal while these two keep
// agreeing with starvation.

#[test]
fn a_channel_less_peer_whose_loopbacks_all_failed_has_no_signal_distinct_from_measured_dead() -> anyhow::Result<()> {
    let mut obs = Observations::default();
    obs.record(EdgeWeightType::Connected(true));
    obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(20))));
    // No `EdgeWeightType::Balance` is ever recorded: this peer has no channel, so no loop through
    // it could ever complete — every attempt below times out for that reason alone.
    for _ in 0..DEFAULT_MIN_LOOPBACKS_FOR_RATE {
        obs.record(EdgeWeightType::Intermediate(Err(())));
    }

    assert_eq!(
        obs.intermediate_qos().and_then(|q| q.balance()),
        None,
        "precondition: this peer has no channel"
    );
    assert_eq!(
        obs.score(),
        Some(0.0),
        "the combined score cannot tell structurally-undeliverable loops from a measured-dead relay"
    );
    assert_eq!(
        obs.immediate_qos().and_then(|q| q.score()),
        Some(0.0),
        "the direct ping stream's own score is zeroed too, so a consumer has nothing left to read 'pings are healthy, \
         the loop just can't route' from"
    );
    Ok(())
}

// ── G6c: Starvation recorded under an open channel outlives the channel ──
//
// hopr-impls#173: hopr-strategy's channel-closing path never calls `wake_probing()`, so a
// loopback already in flight (or already selected into the probing pass) when a channel closes
// keeps running to its own timeout and gets recorded as a failure afterward. Genuine starvation
// recorded while a channel existed therefore outlives the channel itself, and reads identically
// to G6b's "never had one" case — distinguishing "really measured dead" from "stale from a
// channel that is already gone" needs more than today's accessors provide.

#[test]
fn starvation_recorded_while_a_channel_was_open_outlives_the_channel_closing() -> anyhow::Result<()> {
    let mut obs = Observations::default();
    obs.record(EdgeWeightType::Connected(true));
    obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(20))));
    obs.record(EdgeWeightType::Balance(Some(Balance::from(100_000u64))));
    for _ in 0..DEFAULT_MIN_LOOPBACKS_FOR_RATE {
        obs.record(EdgeWeightType::Intermediate(Err(())));
    }
    assert_eq!(
        obs.score(),
        Some(0.0),
        "precondition: this is genuine starvation, recorded against a funded channel"
    );

    // The channel closes; the indexer reports no balance.
    obs.record(EdgeWeightType::Balance(None));

    assert_eq!(
        obs.intermediate_qos().and_then(|q| q.balance()),
        None,
        "the channel is gone"
    );
    assert_eq!(
        obs.score(),
        Some(0.0),
        "closing the channel does not clear the starvation verdict recorded while it was open"
    );
    assert_eq!(
        obs.immediate_qos().and_then(|q| q.score()),
        Some(0.0),
        "so a fresh eligibility check right after the close reads identically to G6b's never-had-a-channel case, even \
         though this edge's starvation is stale rather than current"
    );
    Ok(())
}

// ── G8: ACK decay empty-report immunity & volume-drop demotion ───────────

#[test]
fn ack_rate_should_ignore_empty_reports_and_demote_promptly_after_volume_drop() -> anyhow::Result<()> {
    // 1. Empty (0, 0) reports must not decay a 0.0 ack rate back to None.
    let mut silent = Observations::default();
    silent.record(EdgeWeightType::ImmediateProtocolConformance {
        num_packets: 10,
        num_acks: 0,
    });
    assert_eq!(
        silent.immediate_qos().and_then(|q| q.ack_rate()),
        Some(0.0),
        "precondition: silent peer reads 0.0"
    );
    for _ in 0..50 {
        silent.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 0,
            num_acks: 0,
        });
    }
    assert_eq!(
        silent.immediate_qos().and_then(|q| q.ack_rate()),
        Some(0.0),
        "empty conformance reports must not erase a failing ack rate"
    );

    // 2. A peer with a 1000-packet burst that then goes silent at 1 packet/report must demote
    // below DEFAULT_MIN_ACK_RATE within 25 reports, not stay masked for 50+ reports.
    let mut burst_then_silent = Observations::default();
    burst_then_silent.record(EdgeWeightType::ImmediateProtocolConformance {
        num_packets: 1000,
        num_acks: 1000,
    });
    for _ in 0..25 {
        burst_then_silent.record(EdgeWeightType::ImmediateProtocolConformance {
            num_packets: 1,
            num_acks: 0,
        });
    }
    let rate = burst_then_silent
        .immediate_qos()
        .and_then(|q| q.ack_rate())
        .expect("ack rate must remain defined");
    assert!(
        rate < DEFAULT_MIN_ACK_RATE,
        "25 consecutive silent reports after a 1000-pkt burst must demote below {DEFAULT_MIN_ACK_RATE}, got {rate}"
    );
    Ok(())
}

// ── G9: Malformed SURB round-trip trailing padding rejected ──────────────

#[test]
fn malformed_surb_round_trip_with_nonzero_trailing_padding_should_be_rejected() -> anyhow::Result<()> {
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me",   "to": "r1",   "connected": true, "latency_ms": 20, "balance": 100000 },
        { "from": "r1",   "to": "exit", "balance": 100000 },
        { "from": "exit", "to": "r1",   "balance": 100000 },
        { "from": "r1",   "to": "me",   "connected": true, "latency_ms": 20, "balance": 100000 }
      ]
    }"#,
    )?;

    let slot = |name: &str| net.slot(name).expect("node has a slot");

    // Non-zero garbage after replier in `forward`
    net.graph
        .record_edge::<Neighbor, Loop>(MeasurableEdge::Surb(SurbTelemetry {
            paths: ForwardAndReturnPath {
                forward: [slot("me"), slot("r1"), slot("exit"), 0xDEAD_BEEF, 0],
                reply: [slot("exit"), slot("r1"), slot("me"), 0, 0],
            },
            timestamp: now_ms(),
            expected: 100,
            observed: 100,
        }));

    // Non-zero garbage after `me` in `reply`
    net.graph
        .record_edge::<Neighbor, Loop>(MeasurableEdge::Surb(SurbTelemetry {
            paths: ForwardAndReturnPath {
                forward: [slot("me"), slot("r1"), slot("exit"), 0, 0],
                reply: [slot("exit"), slot("r1"), slot("me"), 0xCAFE_BABE, 0],
            },
            timestamp: now_ms(),
            expected: 100,
            observed: 100,
        }));

    let rate = net
        .graph
        .edge(&net.key("me"), &net.key("r1"))
        .and_then(|obs| obs.intermediate_qos().and_then(|q| q.surb_delivery_rate()));
    assert_eq!(
        rate, None,
        "malformed SURB paths with non-zero trailing slots must be rejected"
    );
    Ok(())
}

// ── G10: Node churn must not misattribute stale slots ────────────────────

#[test]
fn removed_node_slot_should_be_rejected_across_churn() -> anyhow::Result<()> {
    let net = Net::from_json(
        r#"{
      "me": "me",
      "ticket_face_value": 100,
      "edges": [
        { "from": "me", "to": "r1", "connected": true, "latency_ms": 20, "balance": 100000 },
        { "from": "r1", "to": "r2", "balance": 100000 },
        { "from": "r2", "to": "me", "connected": true, "latency_ms": 20, "balance": 100000 }
      ]
    }"#,
    )?;

    let stale_slots = [
        net.slot("me").unwrap(),
        net.slot("r1").unwrap(),
        net.slot("r2").unwrap(),
        net.slot("me").unwrap(),
        0,
    ];

    net.graph.remove_node(&net.key("r1"));
    assert!(!net.graph.contains_node(&net.key("r1")));
    assert_eq!(net.graph.path_slot(&net.key("r1")), None);

    // Churn 100 nodes in and out of the graph to force index reuse in petgraph.
    for _ in 0..100 {
        let ephemeral = *OffchainKeypair::random().public();
        net.graph.add_node(ephemeral);
        net.graph.add_edge(&net.key("me"), &ephemeral)?;
        net.graph.add_edge(&ephemeral, &net.key("r2"))?;
        net.graph.remove_node(&ephemeral);
    }

    assert_eq!(net.graph.node_count(), 2, "only me and r2 remain");

    // Stale loopback telemetry referencing removed r1's slot must be silently dropped.
    net.graph.record_edge(MeasurableEdge::Probe(Ok(
        EdgeTransportTelemetry::<Neighbor, Loop>::Loopback(loop_sample(stale_slots, 60)),
    )));

    assert_eq!(
        net.graph
            .edge(&net.key("r2"), &net.key("me"))
            .and_then(|obs| obs.intermediate_qos().and_then(|q| q.loopback_rate())),
        None,
        "stale telemetry referencing a removed node must not credit surviving edges"
    );

    Ok(())
}
