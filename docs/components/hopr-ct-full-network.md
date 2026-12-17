---
title: hopr-ct-full-network
kind: component
project: hopr-impls
updated: 2026-12-10
component: hopr-ct-full-network
path: ct/full-network
depends-on: [hopr-network-graph]
---

# hopr-ct-full-network

## Purpose

`hopr-ct-full-network` generates pull-driven neighbor and 2/3-hop loopback probes (`ProbingTrafficGeneration`) and optional timed cover
traffic (`CoverTrafficGeneration` under `noise`) from a live `hopr-network-graph` view. It bootstraps latencies before connections exist,
offloads probing where healthy SURBs already measure edges, and prioritizes urgent loopback isolation on SURB anomalies.

## Structure

| Module      | Role                                                                                                                            |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `config`    | `EgressConfig` defaults, validation (`Validate`, `validate_against_loopback_window`), optional serde wire schema                |
| `control`   | `EgressControl`, `PathWeights`, `Coverage`, `watch::Sender<ControlState>`, dual `Notify` wakeup handles                         |
| `discovery` | `FullNetworkDiscovery`, `NeighborProber`, `LoopbackProber`, `TierBuckets`, `ProbingTrafficGeneration`, `CoverTrafficGeneration` |

## Public API

| Item                   | What it does                                                                                                                           |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `FullNetworkDiscovery` | Main generator implementing `ProbingTrafficGeneration` and `CoverTrafficGeneration`                                                    |
| `EgressConfig`         | Validated configuration (`interval`, `recheck_interval`, `stable_samples`, `neighbor_recheck_age`, `best_path_share`, `best_set_size`) |
| `EgressControl`        | Cloneable runtime handle (`wake_probing`, `set_path_weights`, `set_focus`, `clear_focus`, `set_best_set_cap`, `set_noise`, `coverage`) |
| `PathWeights`          | Caller-supplied loopback valuation callback aligning probing with routing                                                              |
| `Coverage`             | Snapshot of distinct edges with healthy SURB evidence on the last completed cycle                                                      |

## Interactions

- Reads `hopr-network-graph` via `NetworkGraphView<Observed = Observations>`, `NetworkGraphTraverse`, and `FocusedLoopback`.
- Emits `ProbeRouting::{Neighbor, Looping}` to the host's probe executor on demand (no probing clock inside the crate); emits
  `DestinationRouting` on `EgressConfig::interval` when `noise` feature and `set_noise(true)` are enabled.

## Flow

```mermaid
flowchart LR
    Graph["hopr-network-graph"] --> Neighbor["NeighborProber\n(fresh -> degraded -> stale)"]
    Graph --> Loopback["LoopbackProber\n(Tier 1 anomalies -> Tier 2 unmeasured -> Tier 3 measured)"]
    Control["EgressControl\n(weights, focus, dual Notify)"] --> Neighbor
    Control --> Loopback
    Neighbor --> Merge["Fair alternating merge\n(PollNext::toggle)"]
    Loopback --> Merge
    Merge --> Exec["Host Probe executor"]
```

## Decisions

- **Three-tier loopback priority with healthy-SURB offload.** Loops with `has_surb_anomaly()` lead every pass, followed by loops with
  unmeasured interior edges, followed by already-measured loops respecting focus and `best_path_share`; loops fully covered by
  `has_healthy_surb_evidence()` are skipped; starved/unvalued loops keep `UNVALUED_RECOVERY_WEIGHT = 0.05`. See
  [`surb-collapse-and-anomaly-guided-probing.md`](../decisions/surb-collapse-and-anomaly-guided-probing.md).
- **Bounded O(1) loopback sampling and dual wakeups.** Each pass requests a fixed `LOOPBACK_SAMPLE = 100` per hop count and rotates via a
  bounded `recently_probed` set instead of growing DFS windows. Separate `Arc<Notify>` handles wake both idle neighbor and idle loopback
  streams on one `wake_probing()` call.
- **Age-bounded neighbor rechecks and peer pruning.** Connected neighbors older than `neighbor_recheck_age` (default 5 min) are re-probed
  oldest-first, and removed peers are pruned from `NeighborSamples` on every rebuild.
