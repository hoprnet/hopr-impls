# Decision log: Graph state dump to file

The anti-re-litigation record. Each decision uses MADR fields (see `references/methodology.md`).

## Verified facts

| Fact                                                                                                                                                                                                                                                                             | How verified                                                                                        | Consequence                                                                                                         |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| 413 of 413 graph dumps (2026-12-01 to 2026-12-03) in the worker log have `local_edges: []`; the last has 477 nodes, 6,749 edges, 476 incoming, 476 outgoing, `local_edges_omitted` 952                                                                                           | parsed `~/Library/Logs/GnosisVPN/worker.log.2026-12-0{1,2,3}` with Python                           | the worker's dump cannot answer per-peer questions; 952 = 2 × 476 is the local set                                  |
| `main` already has a sampled graph reporter: `GraphDump`, `graph_state`, `GraphState`, `GraphObservation`, `present()`; local edges capped at 8 inside a 16 KiB budget                                                                                                           | codebase graph: `graph/src/state_dump.rs`, `diagnostics.rs`, `petgraph/diagnostics.rs` at `fada4d6` | the archive is a second path beside it, not a change to it                                                          |
| Commit `8a95720` (#137, graph 0.13.1) made the sampler trim search samples before local edges                                                                                                                                                                                    | `git show --stat 8a95720`                                                                           | the worker's empty `local_edges` matches the earlier behavior; its pinned version is unconfirmed (O8)               |
| `graph_state` takes the face-value lock, then `inner.read()`, once per record, and serializes after release; the host runs it in `spawn_blocking` with a 5 s timeout                                                                                                             | `petgraph/diagnostics.rs:26-108`, `state_dump.rs:39-55`, `state_reporting.rs:167-206`               | capture follows the same lock order and host pattern                                                                |
| `Observations` is `Copy` with `last_update`, `immediate_probe`, `intermediate_probe`, `health`, `starvation`, `loopback_window`; the streams add `probe_samples`, `disconnects`, SURB windows and peak, loopback window                                                          | `graph/src/weight.rs:108-118, 222-246, 334-357`                                                     | the type is large; a full copy under the lock needs measuring (O3)                                                  |
| `record()` sets `last_update` for every measurement type and `credit_loopback` does too; `set_health` does not; starvation expires with time                                                                                                                                     | `weight.rs:120-170` and prior read of `record`                                                      | health and starvation changes are invisible to a `last_update` delta (D4)                                           |
| `features serde` and `state-dump` exist; `serde` and `serde_json` are normal dependencies; no compression crate                                                                                                                                                                  | `graph/Cargo.toml:25-51`, workspace `Cargo.toml`                                                    | no new feature or dependency is needed (D6)                                                                         |
| The prober was rewritten (#118): every graph node except `me` is eligible; peers with fewer than `stable_samples` outcomes are probed first, degraded peers next, measured connected peers only by random re-add; `Connected(false)` excludes a peer when `probe_connected_only` | `ct/full-network/src/discovery.rs:362-476, 634-653`                                                 | the dump needs `probe_samples`, `disconnects`, `is_connected` per local edge to show why a peer is or is not probed |
| A successful or timed-out neighbor probe writes both `me→peer` and `peer→me`                                                                                                                                                                                                     | `graph/src/petgraph/update.rs` (`record_edge`, probe branches)                                      | local edges carry probe state for both directions                                                                   |

## Decisions

### D1: The graph crate produces data; the host does I/O

- **Status:** Proposed
- **Why:** REQ-8 and REQ-9 forbid new I/O dependencies and hot-path writes; the crate does no file I/O today.
- **Grounding:** `graph/Cargo.toml`; user constraints "no new heavy deps" and "never block the node" (2026-12-03).
- **Confirmation:** `cargo tree -p hopr-network-graph` shows no compression or storage crate; Block 4 documents the host contract.

### D2: NDJSON with a node table, edges by index; compression wraps the writer

- **Status:** Proposed
- **Why:** greppable, streams to any `Write`, and indices avoid repeating a 64-hex key twice per edge.
- **Grounding:** the worker log shows 64-hex keys on every sampled edge; NDJSON convention.
- **Confirmation:** Block 3 round-trip test rebuilds the adjacency from the stream alone.

### D3: "Traversed since the last dump" means "updated since the last dump"

- **Status:** Proposed
- **Why:** probes, SURB round-trips, loopbacks, balance and connection events all call `record()` or `credit_loopback` and set
  `last_update`; path-selection consideration is read-only and recording it would add hot-path writes, which the user ruled out.
- **Grounding:** `weight.rs` `record()`; user constraint "no graph hot-path writes".
- **Confirmation:** Block 2 test: an edge updated by each measurement kind appears in the next delta; an edge only read does not.

### D4: Do not bump `last_update` for health; health and starvation ride on the full dump and on local-edge inclusion

- **Status:** Proposed
- **Why:** changing `last_update` semantics touches probe and path code (REQ-9); local edges are always included, and the full dump covers
  the rest.
- **Grounding:** `weight.rs` `set_health`; `restamp_starved`.
- **Confirmation:** Block 2 test: a health-only change on a non-local edge is absent from a delta and present in the next full dump.

### D5: Capture is one bounded lock pass in `graph_state` order; the host runs it in `spawn_blocking`

- **Status:** Proposed
- **Why:** REQ-4; the same shape runs in production once a minute, and a different lock order could deadlock against it.
- **Grounding:** `petgraph/diagnostics.rs:27-28`, `state_dump.rs:39-55`.
- **Confirmation:** Block 2 test runs `archive` and `graph_state` concurrently against a writer; Block 4 states the `spawn_blocking`
  requirement.

### D6: Reuse the existing `serde` feature; add no feature and no dependency

- **Status:** Proposed
- **Why:** the feature and `serde_json` already exist; a new feature would split one concern in two.
- **Grounding:** `graph/Cargo.toml:25-51`.
- **Confirmation:** `cargo build -p hopr-network-graph --no-default-features --features petgraph` still builds without the archive;
  `cargo tree` unchanged.

### D7: Keep the sampled reporter and `assess`; the archive supersedes only its edge detail

- **Status:** Proposed
- **Why:** `assess` drives `analysis_required` and operators depend on it. The user chose "replace it" before the sampler's role was known.
  Replacing only the `local_edges` sample is a follow-up once the archive lands.
- **Grounding:** `state_dump.rs:57-108`; REQ-10.
- **Confirmation:** user answer to O7; Block 2 and 3 tests leave `GraphState` serialization byte-identical (snapshot test).

### D8: Deterministic order by node key bytes

- **Status:** Proposed
- **Why:** equal graphs produce byte-equal dumps, so dumps diff and tests are stable.
- **Grounding:** REQ-6.
- **Confirmation:** Block 3 test encodes the same capture twice and compares bytes.

### D9: Absence is `null`, never `0`

- **Status:** Proposed
- **Why:** the crate treats presence as meaning; `GraphObservation` already does (`Null is unknown; "0" is an observed empty channel`).
- **Grounding:** `graph/src/diagnostics.rs:149-163`; `weight.rs` link measurement docs.
- **Confirmation:** Block 1 test: a default `Observations` projects to all-null components.

### D10: Delta every minute, full every 30 minutes

- **Status:** Proposed
- **Why:** the user gave 30 minutes for the full dump; one minute matches the sampler's cadence. The user has not confirmed it.
- **Grounding:** `HOPR_STATE_DUMP_INTERVAL` default 60 s.
- **Confirmation:** user answer to O5; Block 4 states the cadence as the host contract.

### D11: The in-process watermark is a `Duration`, the file carries milliseconds

- **Status:** Proposed
- **Why:** epoch nanoseconds (about 1.8e18) exceed JSON's exact integer range (2^53).
- **Grounding:** `Observations.last_update` is a `Duration`.
- **Confirmation:** Block 2 test with timestamps differing by under 1 ms.

### D12: No `ChannelGraph::from_snapshot`

- **Status:** Proposed
- **Why:** nothing needs a live restore; a test-only decoder proves the format can rebuild the network.
- **Grounding:** the user asked for a format that allows building up the network, not a restore feature.
- **Confirmation:** Block 3 round-trip test uses a decoder under `#[cfg(test)]` or `tests/`.

### D13: Wrap `present()`; do not edit `GraphObservation`

- **Status:** Proposed
- **Why:** one projection means the archive and the sampled record cannot drift, and the log schema stays unchanged (REQ-10).
- **Grounding:** `petgraph/diagnostics.rs:142-167`.
- **Confirmation:** Block 1 test: for the same edge, the archive's observation fields equal the sampled `GraphObservation`.

## Considered and set aside

Do not re-propose without new information.

| Option                                                           | Why set aside                                                                         |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Raise the sampler's budget so `GraphState` holds all local edges | 32 KiB record budget, one log line per minute; 952 edges is about 280 KB              |
| Serialize `InnerGraph` with petgraph serde or bincode            | leaks slots and `Instant` windows; no stable schema                                   |
| Parquet or Arrow                                                 | heavy dependency; revisit if analysis volume outgrows NDJSON                          |
| Per-edge `last_considered` atomics for path selection            | adds hot-path writes, which the user ruled out; revisit if v1 deltas show blind spots |
| Replace the sampled reporter outright                            | removes `assess` and `analysis_required` (D7)                                         |
| Bump `last_update` on health changes                             | changes shared semantics for no archive benefit (D4)                                  |
| Compression inside the graph crate                               | new dependency (D1)                                                                   |
| A new `snapshot` cargo feature                                   | the `serde` feature already covers it (D6)                                            |
| Rebuild a live `ChannelGraph` from a dump                        | speculative (D12)                                                                     |

## Open items

| Item                                                           | Concrete close condition                                                                                             |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| O2: compression crate in the host                              | the host's `Cargo.toml` already has zstd or flate2, or the user picks one                                            |
| O3: `size_of::<Observations>()`, read-lock hold time, row size | the load-sim bench prints all three for 7k and 10k edges; threshold recorded in the spec                             |
| O4: do we need path-selection "considered" edges               | the first week of deltas is compared with the sampled searches; the user decides                                     |
| O5: delta cadence                                              | user confirms 1 minute or names another                                                                              |
| O6: serde_json writes NaN as `null`                            | Block 1 adversarial test passes, or the test shows another behavior and the projection maps non-finite values itself |
| O7: the sampler stays (D7)                                     | user confirms, or names the `local_edges` removal as part of this work                                               |
| O8: worker's pinned `hopr-network-graph` version               | its `Cargo.lock` is read and compared with 0.13.1                                                                    |
