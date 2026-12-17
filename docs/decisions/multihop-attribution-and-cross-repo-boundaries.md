---
title: Attribute Phase-2 SURBs without final-hop edges and target unmeasured interior edges on 3-hop loops
status: accepted
project: hopr-impls
updated: 2026-12-10
---

# Attribute Phase-2 SURBs without final-hop edges and target unmeasured interior edges on 3-hop loops

**Context.** Under RFC-0004 and RFC-0014 §4.4.1 Phase 2, the final forward hop (`r_last -> exit`) requires no on-chain payment channel and
frequently has no edge in `ChannelGraph`. Previously, `resolve_round_trip_edges` aborted whenever any hop lacked a graph edge, silently
dropping 100% of SURB telemetry for every Phase-2 multi-hop session. On 3-hop loopbacks (`me -> a -> b -> c -> me`), attribution always
targeted `edges[len - 2]` (`b -> c`), leaving non-neighbor middle edges (`a -> b`) permanently unmeasured for latency, and RTT underflows
returned early without crediting survival on unmeasured targets.

**Decision.**

1. In `resolve_round_trip_edges`, reject non-zero trailing padding on both legs and reject 0-hop direct pings (`total_hops <= 2`), require
   every node slot to resolve to a live node, and skip only the final forward edge (`forward[forward_end - 1] -> forward[forward_end]`) when
   absent from the graph.
2. In loopback attribution, select unmeasured or still-jointly-inferred interior edges (`1..edges.len()-1`) as attribution targets,
   splitting residual latency evenly across them when both interior edges of a 3-hop loop are unmeasured or jointly inferred until
   independent evidence isolates them, and falling back to `edges[len - 2]` once all interior edges have isolated measurements. On RTT
   underflow (`total_rtt < known_latency`), call `credit_loopback()` on every target edge so survival is recorded without fabricating 0 ms
   latency.
3. Keep `hopr-impls` changes scoped to this repository; track companion upstream/downstream findings separately:
   - `hopr-api` (`EdgeValueFn::forward` ignores `intermediate.score()` on channel-less final hops; `EdgeValueFn::returning` ignores
     `intermediate.score()` on closing `r_last -> me` and penalizes `ack_rate == None`).
   - `hoprnet` (`PathSelector::composite_weight` double-counts latency and substitutes `1.0` for missing hop latency;
     `compute_extended_forward_paths` lacks `compute_paths_spread`; `EgressControl` setters are not yet wired into `hoprd`/`edge-client`).

**Rejected alternatives.**

- Synthesizing a graph edge for an absent `r_last -> exit` final hop during SURB attribution was rejected because `ChannelGraph` edge
  existence represents channel or direct-transport topology; creating synthetic remote edges would alter path traversal for unrelated
  callers.

**Consequences.**

- Phase-2 1/2/3-hop sessions now populate SURB delivery rates on all monetized forward hops and all return hops.
- 3-hop loopbacks populate and continuously refine latencies on both interior edges (`a -> b` and `b -> c`) instead of leaving `a -> b`
  unmeasured or freezing both edges after an initial outlier.
- Full end-to-end latency optimality across the stack still requires the companion follow-up fixes in `hopr-api` and `hoprnet`.
