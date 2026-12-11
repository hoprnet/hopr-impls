---
title: hopr-impls overview
kind: overview
project: hopr-impls
updated: 2026-12-10
---

# hopr-impls overview

`hopr-impls` provides the concrete Rust implementations of the HOPR mixnet traits defined in `hopr-api`. It supplies the in-memory channel
and QoS graph (`hopr-network-graph`), pull-driven probing and optional cover traffic (`hopr-ct-full-network`, `hopr-ct-immediate`), on-chain
connector (`hopr-chain-connector`), ticket manager (`hopr-ticket-manager`), session forwarder, and libp2p transport used by `hoprd` and
`edge-client`.

## Layout

| Path                        | Role                                                                          |
| --------------------------- | ----------------------------------------------------------------------------- |
| `graph/`                    | `hopr-network-graph`: directed channel/QoS graph, scoring, and path traversal |
| `ct/full-network/`          | `hopr-ct-full-network`: neighbor/loopback probing and optional cover traffic  |
| `ct/immediate/`             | `hopr-ct-immediate`: immediate-neighbor-only probing implementation           |
| `connector/`                | `hopr-chain-connector`: Blokli-backed on-chain state and transaction bridge   |
| `ticket-manager/`           | `hopr-ticket-manager`: ticket aggregation, storage, and redemption            |
| `transport/p2p/`            | `hopr-transport-p2p`: libp2p transport implementation                         |
| `session-server-forwarder/` | `hopr-session-server-forwarder`: exit-side session stream forwarder           |
| `docs/`                     | Architecture overview, subsystem spec, ADRs, and design notes                 |

## Stack

- Rust 2024 edition (`rustc 1.98`), Cargo workspace managed with Nix (`flake.nix`) and `direnv`.
- Graph core: `petgraph::StableDiGraph` behind `parking_lot::RwLock`, `bimap::BiHashMap`, `hopr-api` trait surface, `hopr-utilities`
  moving/windowed statistics.
- Probing core: pull-driven `futures::Stream` merging independent neighbor and loopback streams via `tokio::sync::{Notify, watch}`.
- Formatting and checks: `nix fmt` (treefmt), `cargo clippy`, `cargo shear`, `cargo machete`, `cargo test`.

## Build, test, check

```sh
nix develop -c true
nix fmt
cargo test -p hopr-network-graph -p hopr-ct-full-network
cargo clippy --workspace --all-targets
cargo shear && cargo machete
```

`hopr-network-graph` and `hopr-ct-full-network` are library crates published to crates.io and pinned by `hoprnet` (`hoprd`) and
`edge-client`.

## Diagram

```mermaid
flowchart LR
    subgraph External["Host node (hoprd / edge-client)"]
        Chain["On-chain indexer"]
        ProbeExec["Probe executor"]
        Transport["PathPlanner / PathSelector"]
        SurbTel["SURB telemetry"]
    end

    subgraph Impls["hopr-impls"]
        Graph["hopr-network-graph\nChannelGraph + Observations"]
        CT["hopr-ct-full-network\nFullNetworkDiscovery + EgressControl"]
    end

    Chain -->|"channels, balances, face value"| Graph
    ProbeExec -->|"neighbor & loopback RTT/timeouts"| Graph
    SurbTel -->|"round-trip expected/observed"| Graph
    Graph -->|"NetworkGraphView / Traverse / FocusedLoopback"| CT
    Graph -->|"simple_paths (latency-weighted DFS)"| Transport
    Transport -.->|"set_path_weights, set_focus, wake_probing (planned host wiring)"| CT
    CT -->|"ProbeRouting (Neighbor + Loopback)"| ProbeExec
```

## Pointers

- Subsystem spec and test matrix: [`spec.md`](spec.md)
- Component architecture pages: [`components/hopr-network-graph.md`](components/hopr-network-graph.md),
  [`components/hopr-ct-full-network.md`](components/hopr-ct-full-network.md)
- Architecture decision records: [`decisions/`](decisions/)
- Crate READMEs: [`graph/README.md`](../graph/README.md), [`ct/full-network/README.md`](../ct/full-network/README.md)
- Graph state-dump design note: [`graph-state-dump/graph-state-dump-plan.md`](graph-state-dump/graph-state-dump-plan.md)
