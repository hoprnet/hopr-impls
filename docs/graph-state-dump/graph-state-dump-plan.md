# Graph state dump to file (graph-state-dump): plan

Scope and decisions for a complete, file-based dump of the `hopr-network-graph` state. Grounded on `main` at `fada4d6` (graph 0.13.1).

## Goal and non-goals

Goal: answer per-peer questions (probed? starved? disconnecting?) from a file. Each dump holds every edge incident to this node with all
observation components, plus every edge changed since the previous dump, or the whole graph. The graph crate also writes a full dump to a
file on a timer, driven by two environment variables; a host that wants deltas, retention or compression uses `archive` itself.

Non-goals:

- Replacing the sampled `component=graph` reporter or its `analysis_required` assessment.
- Recording edges that path selection considered.
- Restoring a live graph from a dump.
- Compression, retention and deltas inside the graph crate's own file dump.

## Current state (brief grounding)

- `GraphDump` / `graph_state` (`graph/src/state_dump.rs`, `graph/src/petgraph/diagnostics.rs:26`) emit one record per minute with at most 8
  local edges inside a 16 KiB budget. A node with 476 peers has 952 local edges.
- `present()` (`petgraph/diagnostics.rs:142`) projects an edge to `GraphObservation` (`graph/src/diagnostics.rs:150`), with `null` for
  unobserved.
- `Observations` (`graph/src/weight.rs:108`) is a large `Copy` type; `record()` sets `last_update` on every measurement, `set_health` does
  not.
- Features `serde` and `state-dump` exist and `serde_json` is a normal dependency; no compression crate is present.
- The pilot worker log shows `local_edges: []` and `local_edges_omitted: 952` in all 413 dumps from 2026-12-01 to 2026-12-03.

## Approach

A second path beside the sampler, in the graph crate:

1. **Capture.** `ChannelGraph::archive(Selection) -> GraphArchive`, with `Selection` as `Full` or `Delta { since }`. It takes the locks in
   `graph_state` order (face value, then `inner`), copies the selected edges in one pass, and does all projection and sorting after release.
2. **Edge rows.** Each row wraps `present()` (so the sampler and the archive cannot drift) and adds `probe_samples` for both streams,
   `disconnects`, `is_starved`, `loopback_rate`, `traffic_rate`, `surb_delivery_rate`, `surb_trend`. An exhaustive destructure of the
   observation types fails the build when a field is added.
3. **Selection.** Edges incident to `me`, plus edges with `last_update >= since`. `Full` returns all edges.
4. **Format.** NDJSON: a header, a node table keyed by public key, then edge rows referring to nodes by index. Output is deterministic and
   streams to any `Write`.
5. **File dump.** `ChannelGraph::run_archive_dumps`, driven by `HOPR_IMPLS_GRAPH_DUMP_STATE_PATH` (the file; unset, empty or blank means no
   dump) and `HOPR_IMPLS_GRAPH_DUMP_FREQUENCY` (humantime or seconds, 5 s to 24 h, default 600 s), writes a full dump at the start and at
   every interval in `spawn_blocking`: a temporary file with mode 0600, synced, renamed over the path. A failed dump is logged and the next
   is tried. A host that wants deltas, retention or compression calls `archive` and `write_ndjson` itself.

Decisions:

- **D1.** The crate produces the archive and one optional file on a timer; compression, retention and deltas stay with the host. Reason: no
  new heavy dependency and the node is never blocked.
- **D2.** Reuse the `serde` feature. No new feature, no new dependency.
- **D3.** "Traversed since the last dump" means "updated since the last dump" (probe, SURB, loopback, balance, connection). Recording
  path-selection consideration needs hot-path writes, which are ruled out.
- **D4.** Do not change `last_update` semantics. Health-only changes and time-expiring starvation reach the file through local-edge
  inclusion and the full dump.
- **D5.** Keep the sampler and `assess` unchanged. Removing its `local_edges` sample is a follow-up.
- **D6.** Absence is `null`, never `0`. The in-process watermark is a `Duration`, because epoch nanoseconds lose precision in JavaScript
  numbers.
- **D7.** Deltas carry no tombstones; header counts expose drift and the next full dump resets it.

Rejected: raising the sampler's budget (32 KiB record, one log line per minute); serializing `InnerGraph` (leaks slots and `Instant`
windows); Parquet or Arrow (heavy dependency); a live restore API (speculative).

## Acceptance tests

| Test                                         | Setup / Inject                                                     | Expected result                                                        |
| -------------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| Local edges unbounded (positive)             | `me` plus 40 peers, edges both directions, delta after all updates | all 80 local edges present, where the sampler caps at 8                |
| Delta selection (positive)                   | update one non-local edge after the watermark                      | it appears; unchanged non-local edges do not                           |
| Same projection as the sampler (positive)    | one edge with probes, connection and SURB data                     | archive observation fields equal `present()`                           |
| Round trip (positive)                        | encode a 50-node graph, decode with a test decoder                 | adjacency and components equal the capture; two encodes are byte-equal |
| Sampler untouched (positive)                 | serialize `GraphState` before and after                            | byte-identical                                                         |
| Concurrent writers and sampler (adversarial) | writer thread plus looped `archive` and `graph_state`              | no deadlock, no edge row without its node                              |
| New field breaks the build (adversarial)     | add a field to `Observations` without projecting it                | `cargo check` fails                                                    |
| Non-finite value (adversarial)               | NaN in a rate                                                      | row has `null`; the dump does not fail                                 |
| Clock stepped back (adversarial)             | `since` later than now                                             | result is a full dump                                                  |
| Failing writer (adversarial)                 | `Write` that errors mid-stream                                     | `Err` returned, no panic                                               |
| File dump (positive)                         | environment names a path; run for a few ticks                      | the file holds a valid full dump at the start and after each interval  |
| Two writers on one path (adversarial)        | two threads dump to one path in a loop                             | every read of the file is whole: header counts match the edge lines    |

Gate: on a 10,000-edge bench with a concurrent writer, record `size_of::<Observations>()`, the longest writer wait during `archive`, and
bytes per edge raw and compressed. The pilot sets the threshold after the first measurement.

## Open items

- Compression and retention of the dump file (zstd is not in this workspace): the host owner decides.

- Whether the sampler's `local_edges` is removed once the archive lands: the user decides after the first dumps.
- Whether the worker pins `hopr-network-graph` older than 0.13.1 (its empty `local_edges` matches the bug fixed there): read its
  `Cargo.lock`.
