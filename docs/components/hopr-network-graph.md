---
title: hopr-network-graph
kind: component
project: hopr-impls
updated: 2026-12-10
component: hopr-network-graph
path: graph
depends-on: []
---

# hopr-network-graph

## Purpose

`hopr-network-graph` maintains the local node's directed view of the HOPR mixnet: on-chain channels and balances, direct neighbor
reachability/latency/acknowledgements, and multi-hop relay delivery from loopback probes and SURB round-trips. It scores edges and serves
bounded multi-hop path queries for data routing and probing.

## Structure

| Module                                       | Role                                                                                                                                                                         |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `weight/` (`mod`, `link`, `loopback`)        | `Observations`, `TransportImmediates`, `TransportIntermediates`, continuous latency scoring, 5-sample minimum window, SURB window/collapse state, loopback starvation window |
| `petgraph/graph`                             | `ChannelGraph`, `ChannelGraphConfig`, `InnerGraph`, key-derived slot index, `NetworkGraphView`/`Write`/`Connectivity`                                                        |
| `petgraph/update`                            | `NetworkGraphUpdate`: neighbor probes, loopback residual attribution, SURB round-trip attribution, relayer health                                                            |
| `petgraph/traverse`                          | `NetworkGraphTraverse` (`simple_paths`, `simple_paths_from`, `simple_loopback_to_self`) and `FocusedLoopback`                                                                |
| `petgraph/algorithm`                         | Bounded simple-path DFS with uniform (probing) and Efraimidis-Spirakis weighted-random (data) edge ordering                                                                  |
| `petgraph/path_id`                           | Key-derived non-zero 64-bit `PathId` slot encoding and fail-closed slot resolution                                                                                           |
| `diagnostics` / `correlation` / `state_dump` | Bounded `StateDump` snapshots, search journal, and thread-local `SearchContext`                                                                                              |
| `render` (`graph-api`)                       | Optional graph rendering helpers                                                                                                                                             |

## Public API

| Item                                           | What it does                                                                                                                                                                                                          |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ChannelGraph` / `SharedChannelGraph`          | Thread-safe (`RwLock`) directed graph implementing `hopr-api` graph traits                                                                                                                                            |
| `ChannelGraphConfig`                           | Validated graph construction config (`edge_penalty`, `min_ack_rate`, `starvation`, `loopback_window`)                                                                                                                 |
| `Observations`                                 | Per-edge observation record (`EdgeObservableRead` / `EdgeObservableWrite`)                                                                                                                                            |
| `TransportImmediates`                          | Direct neighbor connectivity, EMA(3) latency, probe/ack rates, disconnects                                                                                                                                            |
| `TransportIntermediates`                       | Channel balance, 5-sample min latency, SURB window/health/anomaly, loopback rate                                                                                                                                      |
| `StarvationParams`                             | Loopback starvation threshold (`min_loopbacks_for_rate`, `min_return_rate`)                                                                                                                                           |
| `FocusedLoopback` / `FocusRelevance`           | Exit-neighborhood loopback search fairly interleaving loops starting at an exit with the rest, `Forward` ahead of `Return` within each; `surb_anomalous_peers` lists peers (other than `me`) with a live SURB anomaly |
| `correlation::SearchContext`                   | Synchronous thread-local selection/search ID propagation                                                                                                                                                              |
| `LOOPBACK_WINDOW` / `validate_loopback_window` | Default 60 s loopback retention window and `[12s, 1h]` bounds validator                                                                                                                                               |
| `PROBE_SUCCESS_AVERAGING_WINDOW`               | Probe EMA window (`5` samples), floor for `EgressConfig::stable_samples`                                                                                                                                              |

## Interactions

- Implements `hopr_api::graph::{NetworkGraphView, NetworkGraphWrite, NetworkGraphUpdate, NetworkGraphTraverse, NetworkGraphConnectivity}`
  and `hopr_api::StateDump` (`serde` feature).
- Reads `HOPR_STATE_DUMP_INTERVAL` for optional periodic state reporting (`run_state_reporting`).
- No network I/O or background timers in the core graph; callers push chain/probe/SURB events and pull routes synchronously.

## Flow

```mermaid
flowchart LR
    Chain["Chain / Balance updates"] --> Write["NetworkGraphWrite & Update"]
    Probes["Neighbor & Loopback telemetry"] --> Write
    SURBs["SURB round-trip telemetry"] --> Write
    Write --> Store["InnerGraph (StableDiGraph + Observations)"]
    Store --> Data["simple_paths / simple_paths_from\n(StarvedEdges::Exclude, weighted DFS)"]
    Store --> Probe["simple_loopback_to_self / focused_loopback\n(StarvedEdges::Walk, uniform DFS)"]
    Store --> Dump["StateDump & SearchJournal"]
```

## Decisions

- **Continuous latency curve and 5-sample minimum estimator.** Measured latencies score as `1 / (1 + ms / 100)` with no band cliffs;
  intermediate loopback residuals use a 5-sample sliding minimum to strip HOPR mixing delays; unmeasured remote SURB edges use `0.5`
  (matching 100 ms). See [`continuous-latency-and-mixer-min.md`](../decisions/continuous-latency-and-mixer-min.md).
- **Immediate SURB collapse discount with post-collapse loopback recovery.** `SurbCollapseState` ends stale loopback veto on active SURB
  collapse while preserving cold-stock protection (`hoprnet#8650`) and shared-blame recovery; `MIN_SURB_PEAK_FLOOR = 0.10` blocks
  boiling-frog normalization. See [`surb-collapse-and-anomaly-guided-probing.md`](../decisions/surb-collapse-and-anomaly-guided-probing.md).
- **Phase-2 SURB and 3-hop loopback attribution.** SURB round-trips skip an absent channel-less final forward edge (`r_last -> exit`), and
  3-hop loopbacks target unmeasured interior edges and credit survival on RTT underflow. See
  [`multihop-attribution-and-cross-repo-boundaries.md`](../decisions/multihop-attribution-and-cross-repo-boundaries.md).
