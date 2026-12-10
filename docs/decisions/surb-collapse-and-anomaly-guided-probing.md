---
title: Act immediately on live SURB collapse and prioritize anomaly and unmeasured loops in probing
status: accepted
project: hopr-impls
updated: 2026-12-10
---

# Act immediately on live SURB collapse and prioritize anomaly and unmeasured loops in probing

**Context.** Real session traffic (SURBs) reacts in seconds while loopback probing runs at a much lower background cadence. Two defects
broke their coordination:

1. When a previously probed relay carrying SURBs died, `surb_delivery_rate` collapsed in 4 s, but stale green loopbacks in the 60 s window
   vetoed the collapse and kept the edge at `1.0`. Worse, `hopr-ct-full-network` treated any `surb_delivery_rate().is_some()` (including
   `Some(0.0)`) as fresh evidence and skipped probing the dead edge, creating a 60 s dead-relay blind spot.
2. Because `surb_peak` decayed without a floor, a relay dropping 99% of traffic (absolute ratio `0.01`) eventually normalized back to `1.0`.
3. `LoopbackProber` used `window += 100` pagination over randomized DFS (O(window^2) wasted work under the read lock) and gave
   unvalued/starved loops weight `0.0`.

**Decision.**

1. Track `SurbCollapseState { Clear, Unconfirmed, ConfirmedByLoopback }` on `TransportIntermediates`[^hard-gate]. When `surb_trend` falls
   below `0.5`, state enters `Unconfirmed` and stale pre-collapse loopbacks no longer veto the collapsed traffic rate. Only a loopback
   returning _after_ the collapse transitions to `ConfirmedByLoopback` and restores shared-blame protection. Cold-stock edges with no prior
   positive SURB peak stay in `Clear` so `hoprnet#8650` protection remains intact.
2. Floor the relative peak denominator at `MIN_SURB_PEAK_FLOOR = 0.10` so severely lossy relays cannot self-normalize to `1.0` while healthy
   balancer surplus (~0.30-0.36) is unaffected.
3. Expose `has_healthy_surb_evidence()` and `has_surb_anomaly()` on `TransportIntermediates`. In `hopr-ct-full-network`, skip a loop only
   when every edge has healthy SURB evidence, and build each bounded pass (`LOOPBACK_SAMPLE = 100` per hop count, rotated via a bounded
   `recently_probed` set) in three tiers:
   - Tier 1: loops intersecting any `has_surb_anomaly()` edge.
   - Tier 2: loops containing unmeasured interior edges (pre-connection latency discovery).
   - Tier 3: already-measured loops, preserving focus and best/explore weighting, with `UNVALUED_RECOVERY_WEIGHT = 0.05` so starved relays
     still receive recovery probes.
4. Add `EgressConfig::neighbor_recheck_age` (default 5 min) and per-rebuild peer pruning in `NeighborProber`, plus separate `Arc<Notify>`
   handles so `wake_probing()` wakes both idle streams.

**Consequences.**

- Dead relays under active SURB traffic are discounted within 4 s and probed in the next loopback slot instead of waiting up to 60 s.
- Innocent return relays blamed by a dead forward relay recover as soon as one loopback returns over them.
- `EgressConfig` gains `neighbor_recheck_age: Option<Duration>` (semver minor bump on `hopr-ct-full-network`), and `TransportIntermediates`
  gains `has_healthy_surb_evidence()` and `has_surb_anomaly()` (semver minor bump on `hopr-network-graph`).

[^hard-gate]:
    Letting SURB `0.0` unconditionally override returning loopbacks was rejected because unspent SURBs waiting in a replier's cold
    stock look identical to lost SURBs (`hoprnet/hoprnet#8650`) and a dead forward relay causes shared blame on innocent return relays.
