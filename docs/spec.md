---
title: hopr-impls spec
kind: spec
project: hopr-impls
updated: 2026-12-10
---

# hopr-impls spec

As-built runtime behavior, invariants, and verification matrices for the routing-view pair (`hopr-network-graph` and
`hopr-ct-full-network`).

## Subsystem: Network Graph (`hopr-network-graph`)

Maintains the local node's directed view of the HOPR mixnet: on-chain channels (`Balance`), direct peer
reachability/latency/acknowledgements (`TransportImmediates`), and multi-hop relay delivery (`TransportIntermediates` from loopback probes
and SURB round-trips). Serves bounded path queries for data routing (`simple_paths`, `simple_paths_from`) and probing
(`simple_loopback_to_self`, `focused_loopback`).

**Decisions.**

- **Unobserved vs measured dead.** Never-observed edges return `score() == None` and stay discoverable via `edge_penalty`. Measured-dead
  relays (`is_starved()`) return `score() == Some(0.0)`, withhold immediate latency, set `immediate_qos().score() == Some(0.0)`, and are
  excluded from data routing (`StarvedEdges::Exclude`) while remaining walkable by probing (`StarvedEdges::Walk`).
- **Continuous latency scoring and mixer-delay resistance.** Measured latencies map smoothly via `1.0 / (1.0 + ms / 100.0)` with no band
  cliffs. Intermediate loopback latency uses a 5-sample sliding minimum (`MinLatencyWindow`) to strip strictly positive HOPR mixing delays
  while tracking sustained congestion. Remote SURB-only edges without measured latency use `UNMEASURED_LATENCY_SCORE = 0.5` (matching 100
  ms); edges with an immediate ping fall back to that measured latency. See
  [`continuous-latency-and-mixer-min.md`](decisions/continuous-latency-and-mixer-min.md).
- **SURB-vs-loopback precedence and starvation expiry.** Live SURB collapse (`SurbCollapseState::Unconfirmed`) discounts immediately instead
  of waiting up to 60 s for stale green loopbacks to expire; a loopback returning _after_ the collapse transitions to `ConfirmedByLoopback`
  and restores shared-blame protection. Cold-stock SURBs with no prior positive peak stay protected by returning loopbacks (`hoprnet#8650`).
  `MIN_SURB_PEAK_FLOOR = 0.10` prevents 99%-lossy relays from self-normalizing to `1.0`. Starvation expiry tracks the newest failing bucket
  without sliding forward on unrelated updates. See
  [`surb-collapse-and-anomaly-guided-probing.md`](decisions/surb-collapse-and-anomaly-guided-probing.md).
- **Multi-hop (2/3-hop) and Phase-2 attribution.** `resolve_round_trip_edges` rejects non-zero trailing padding, drops 0-hop direct pings
  (`total_hops <= 2`), and skips an absent channel-less final forward edge (`r_last -> replier`) instead of dropping telemetry for the whole
  loop. Loopback attribution targets unmeasured interior edges (`1..len-1`), splitting residual across both interior edges on 3-hop loops
  when neither is measured, and credits survival on RTT underflow without fabricating 0 ms. See
  [`multihop-attribution-and-cross-repo-boundaries.md`](decisions/multihop-attribution-and-cross-repo-boundaries.md).
- **ACK conformance hygiene.** Empty `(0, 0)` reports are ignored; historical volume is capped to `9x` the current report so a past burst
  cannot mask low-volume silence.
- **Latency-weighted bounded DFS and key-derived slots.** Data routing (`StarvedEdges::Exclude`) orders outgoing edges with
  Efraimidis-Spirakis weighted random sampling (`score^2`) so bounded `take_count` surfaces low-latency paths in dense meshes while
  preserving randomness. `PathId` slots are key-derived (`path_id::encode`), so `remove_node` frees vertices directly without tombstone
  leaks.

**Tests.**

- Positive:
  - 0/1/2/3-hop forward and return routing, directional channel checks, and exact `remaining_hops * ticket_face_value` funding cascades
    (`graph/tests/routing.rs`, `graph/tests/scoring.rs`, `graph/tests/multihop_and_latency.rs`).
  - 2-hop and 3-hop loopback generation, `PathId` conformance, focused exit neighborhoods, and 3-hop interior latency attribution
    (`graph/tests/probing.rs`, `graph/tests/focus.rs`, `graph/tests/multihop_and_latency.rs`).
  - Shared-blame protection and cold-stock preservation (`graph/tests/shared_blame.rs`, `graph/tests/loopback_first_hop.rs`).
- Adversarial:
  - Live SURB collapse under a stale green loopback window, followed by post-collapse loopback recovery
    (`graph/tests/adversarial.rs::live_surb_collapse_should_discount_immediately_despite_stale_green_loopback_window`).
  - Phase-2 multi-hop SURB telemetry with absent `r_last -> exit` edge
    (`graph/tests/multihop_and_latency.rs::phase_two_multihop_surb_telemetry_should_credit_relays_when_final_hop_has_no_graph_edge`).
  - Latency monotonicity without band cliffs, remote SURB-only latency inversion guard, 5-sample mixer-delay spike resistance, and
    dense-graph bounded latency discovery (`graph/tests/multihop_and_latency.rs`).
  - Loopback RTT underflow survival credit, 99%-lossy boiling-frog SURB guard, `immediate.score()` starvation agreement, exact starvation
    expiry non-extension, ACK empty-report and burst-then-silence demotion, malformed SURB trailing padding rejection, and node-churn slot
    isolation (`graph/tests/adversarial.rs`, `graph/src/weight/mod.rs`).
  - A channel-less peer's ping score reading identically to a funded, measured-dead relay's (hopr-impls#173), and a SURB collapse with no
    returning loopback recovering only once every bucket, good and bad alike, ages out of the window, bounded against a credited loopback's
    immediate recovery over the same scenario (`graph/tests/adversarial.rs`, `graph/src/weight/mod.rs`).

```mermaid
stateDiagram-v2
    [*] --> Clear: initial or healthy SURB trend
    Clear --> Unconfirmed: surb_trend < 0.5
    Unconfirmed --> ConfirmedByLoopback: loopback returns after collapse
    Unconfirmed --> Clear: SURB delivery recovers
    ConfirmedByLoopback --> Clear: SURB delivery recovers or window empties

    note right of Unconfirmed
        Stale green loopbacks do not veto discount.
        CT flags edge as anomaly and probes immediately.
    end note
```

## Subsystem: Probing and Cover Traffic (`hopr-ct-full-network`)

Drives pull-based network measurement (`ProbingTrafficGeneration`) and optional timed cover traffic (`CoverTrafficGeneration` under
`noise`). Combines an independent neighbor prober and loopback prober via fair alternating selection (`PollNext::toggle`), steered at
runtime by `EgressControl`.

**Decisions.**

- **Pre-connection bootstrapping and staleness recheck.** New neighbors are probed until `stable_samples` outcomes are recorded; disconnects
  reset the count; degraded success/ack rates re-enter deepest-deficit-first; connected neighbors older than `neighbor_recheck_age` (default
  5 min) re-enter oldest-first. Removed peers are pruned from per-peer state on every rebuild.
- **Three-tier loopback scheduling.** Each bounded loopback pass (`LOOPBACK_SAMPLE = 100` per hop count, no growing window pagination)
  schedules in strict priority order:
  1. Loops containing an edge with `has_surb_anomaly()` (live collapse or degraded/zero SURB delivery), weighted-shuffled first.
  2. Loops containing unmeasured interior edges (pre-connection latency discovery), split by focus/best/explore.
  3. Already-measured loops, split by focus/best/explore. Loops where every edge carries `has_healthy_surb_evidence()` are skipped and
     reported in `EgressControl::coverage()`. Starved or unvalued loops keep a positive `UNVALUED_RECOVERY_WEIGHT = 0.05` floor so they
     continue receiving recovery probes even when routing assigns them `None`. Bounded `recently_probed` tracking rotates coverage across
     dense meshes in O(1) work per pass. See
     [`surb-collapse-and-anomaly-guided-probing.md`](decisions/surb-collapse-and-anomaly-guided-probing.md).
- **Dual wakeup handles.** `EgressControl` holds separate `Arc<Notify>` handles for neighbor and loopback streams so a single
  `wake_probing()` wakes both idle streams without lost wakeups.

**Tests.**

- Positive:
  - Pre-connection closed-loop bootstrap from bare channels through neighbor pings to 2-hop and 3-hop loopback latency mapping
    (`ct/full-network/tests/probing_lifecycle.rs`).
  - Healthy SURB traffic offloading probing to uncovered loops and reporting accurate `Coverage`
    (`ct/full-network/tests/probing_lifecycle.rs`, `ct/full-network/src/discovery.rs`).
  - Focus share, best-set weighting, cursor coverage, and pull-driven laziness (`ct/full-network/src/discovery.rs`).
- Adversarial:
  - 0% or collapsing SURB delivery must NOT be skipped as fresh evidence, must not inflate `edges_with_evidence`, and must jump to the front
    of the loopback pass (`ct/full-network/tests/probing_lifecycle.rs::surb_anomaly_should_stop_skipping_and_urgently_probe_affected_loop`).
  - Unmeasured loops take priority ahead of already-measured loops; starved relays still receive recovery probes when `PathWeights` returns
    `None`; dense 18-node mesh remains bounded across cycles; stale connected neighbors re-probe after `neighbor_recheck_age`; one
    `wake_probing()` wakes both idle streams (`ct/full-network/tests/probing_lifecycle.rs`).

```mermaid
sequenceDiagram
    participant Graph as ChannelGraph
    participant CT as FullNetworkDiscovery
    participant Probe as Probe executor
    participant SURB as SURB telemetry

    Note over Graph,Probe: Phase 1: Pre-connection bootstrap
    CT->>Probe: Neighbor probes (unmeasured peers)
    Probe->>Graph: Neighbor RTT + Connected(true)
    CT->>Probe: Tier 2 Loopbacks (unmeasured 2/3-hop edges)
    Probe->>Graph: Loopback RTT into MinLatencyWindow

    Note over Graph,SURB: Phase 2: Established sessions
    SURB->>Graph: Healthy SURB round-trips
    Graph-->>CT: has_healthy_surb_evidence() = true
    CT->>Probe: Skip covered loops, probe uncovered edges

    Note over Graph,SURB: Phase 3: Anomaly & fast isolation
    SURB->>Graph: SURB collapse (trend < 0.5)
    Graph-->>CT: has_surb_anomaly() = true (immediate discount)
    CT->>Probe: Tier 1 urgent loopback probes on affected edges
    Probe->>Graph: Returning loop restores innocent peer, timeout starves dead relay
```
