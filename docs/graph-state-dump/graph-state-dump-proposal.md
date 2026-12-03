# Graph state dump to file: proposal

## 1. Purpose and non-goals

Give operators the whole picture of the network graph as seen by this node, so connectivity and probing questions ("which peers are probed,
which are starved, which disconnected?") can be answered from a file, not from a sample of eight edges. The design covers the
`hopr-network-graph` crate only. Scheduling, compression and file handling are a stated interface for the host.

This is explicitly NOT:

1. a replacement for the sampled `component=graph` record and its `analysis_required` assessment (D7);
2. a record of which edges path selection considered (deferred, D3);
3. a live-graph restore path (no `ChannelGraph::from_snapshot`, D12).

## 2. Where this plugs in today

On `origin/main` at `fada4d6` (graph 0.13.1):

- `GraphDump` (`graph/src/state_dump.rs:16`) wraps a graph; `collect_dump` runs `graph_state` in `spawn_blocking` and `assess` turns the
  result into `analysis_required` and a reason. The host's `Reporter` (`state_reporting.rs`) emits one record per `HOPR_STATE_DUMP_INTERVAL`
  (default 60 s) with a 5 s source timeout and a 32 KiB record budget.
- `ChannelGraph::graph_state` (`graph/src/petgraph/diagnostics.rs:26`) takes the ticket-face-value lock, then one `inner.read()`, counts
  incoming and outgoing local edges, and keeps at most `MAX_LOCAL_GRAPH_EDGES = 8` rows, trimmed further to a 16 KiB budget
  (`GraphState::bound_bytes`). Commit `8a95720` (#137) made it drop search samples before local edges.
- `present()` (`petgraph/diagnostics.rs:142`) projects an edge into
  `GraphEdge { source_slot, destination_slot, source, destination, status, observation: GraphObservation }`. `GraphObservation` holds
  `balance`, `is_connected`, `ack_rate`, both probe rates and latencies, `score`, `health`, `updated_at_ms`, with `null` for unobserved.
- `Observations` (`graph/src/weight.rs:108`) is `Copy` with `last_update`, `immediate_probe`, `intermediate_probe`, `health`, `starvation`,
  `loopback_window`. The immediate stream adds `probe_samples`, `disconnects` and a starved-until instant; the intermediate stream adds SURB
  windows, a SURB peak and a loopback window, with getters `surb_delivery_rate`, `surb_trend`, `loopback_rate`, `traffic_rate`,
  `is_starved`.
- Features `serde` and `state-dump` exist; `serde` and `serde_json` are normal dependencies. No compression crate is present.
- The pilot's worker log shows `local_edges: []` and `local_edges_omitted: 952` in all 413 dumps from 2026-12-01 to 2026-12-03. That matches
  the pre-#137 trimming, and shows that even a fixed sampler cannot list 952 edges.

## 3. Requirements (fixed constraints)

- REQ-1: When an archive is requested, the graph SHALL return every edge incident to `me` (incoming and outgoing), unbounded, with all
  observation components. (MUST)
- REQ-2: When a delta archive is requested with a watermark, the graph SHALL also return every edge whose `last_update` is at or after the
  watermark. (MUST)
- REQ-3: When a full archive is requested, the graph SHALL return every edge. (MUST)
- REQ-4: While capturing, the graph SHALL hold read locks only for one bounded pass, in the same order as `graph_state` (face value, then
  `inner`), and SHALL do no serialization or I/O under them. (MUST)
- REQ-5: The encoder SHALL emit NDJSON: a header line, node lines, then edge lines referring to nodes by index. The header SHALL carry
  `schema_version`, `kind`, `me`, `collected_at_ms`, `since_ms`, `ticket_face_value`, `edge_penalty`, `min_ack_rate`, `node_count`,
  `edge_count`, `local_node_present`. (MUST)
- REQ-6: The encoder SHALL emit nodes and edges in a deterministic order for equal input. (SHOULD)
- REQ-7: Unobserved components SHALL be `null`, never `0`. (MUST)
- REQ-8: The crate SHALL NOT gain a compression, storage or I/O dependency, and SHALL NOT add a cargo feature; the archive sits behind the
  existing `serde` feature. (MUST)
- REQ-9: The archive SHALL NOT add writes to probe, SURB, loopback or path-selection code. (MUST)
- REQ-10: The existing `GraphDump` record, its `schema_version`, and `assess` SHALL stay unchanged. (MUST)
- REQ-11: The edge row SHALL contain every field of `GraphObservation` (through the same `present()` projection) plus `probe_samples` for
  both streams, `disconnects`, `is_starved`, `loopback_rate`, `traffic_rate`, `surb_delivery_rate` and `surb_trend`. (MUST)
- REQ-12: The host SHALL write each dump to a temp file and rename it, create it with mode 0600, bound retention by count and bytes, log
  write failures without propagating them, run capture in `spawn_blocking`, and schedule a full dump every 30 minutes. (MUST; stated
  interface, built outside this crate)

## 4. Design

Candidates, differing on the module boundary:

- A. Raise the sampler's budget until `GraphState` carries all local edges.
- B. A separate archive path beside the sampler: pure-data capture, row projection reusing `present()`, NDJSON encoder to `impl Write`;
  compression, file and schedule in the host.
- C. Serialize `InnerGraph` (petgraph serde or bincode) directly.

Chosen: B. Each step is a consequence of the one before:

1. REQ-10 keeps the sampler as is, because `assess` drives `analysis_required` and operators depend on it. So the archive is a second path.
2. A fails on its own terms: the record has a 32 KiB budget and one record per minute goes through the log; 952 local edges at about 300
   bytes each is already about 280 KB.
3. REQ-8 and REQ-9 forbid new I/O dependencies and hot-path writes, so the crate reads existing state and hands out data; compression wraps
   the `Write` in the host.
4. REQ-11 needs the fields `GraphObservation` already projects plus the new diagnostic ones. Wrapping `present()` (not editing
   `GraphObservation`) keeps the log schema unchanged and the two projections from drifting.
5. REQ-4 is satisfied by reusing the capture shape `graph_state` already runs in production once a minute.
6. REQ-1 to REQ-3 make selection a function of `me`, a watermark and a kind; `last_update` is the only change marker.
7. REQ-5 to REQ-7 give a format a consumer can rebuild a graph from without the crate: node table keyed by public key, edge rows by index,
   nulls for absence.

**Considered and set aside:** A (budget), C (leaks slots and `Instant` windows, no stable schema).

## 5. Data model / history

One file per dump, named by the host. Line 1 is the header. Then one node line per node (`n`, `key`, `health`), then one edge line per edge:
`src`, `dst` (indices), the `GraphObservation` fields, and the extras from REQ-11. A delta has no tombstones: a removed edge appears only in
the next full dump, and `edge_count` in the header lets a consumer detect drift. `is_starved` and `relay_starved` expire with time without
any `last_update` change, so local edges are always included and the 30-minute full dump covers the rest.

## 6. Technology & licensing

| Technology                | Role                     | License                 | Status                                                                       |
| ------------------------- | ------------------------ | ----------------------- | ---------------------------------------------------------------------------- |
| serde + serde_json        | row and NDJSON encoding  | MIT or Apache-2.0       | already normal dependencies of `graph`; no change                            |
| zstd (or gzip via flate2) | compression, in the host | MIT / MIT or Apache-2.0 | not in this workspace; choice open (O2); license not re-checked this session |
| NDJSON                    | line format              | public convention       | cited, not re-fetched this session                                           |

## 7. Risks & technical debt

- A full pass copies up to 6,749 `Observations` under the read lock; the type is large, so the cost is unmeasured (the hinge, O3).
- Health-only changes do not bump `last_update` (D4); a delta can miss them until the next full dump.
- A lost delta file breaks a consumer's chain; `since_ms` matching the previous `collected_at_ms` detects it.
- Debt: the sampled `local_edges` in the log record becomes redundant once the archive lands; removing it is a follow-up (O7).

## 8. Open items and follow-up

- Sizing/validation the pilot must produce: `size_of::<Observations>()`, lock-hold time for 7k and 10k edges, bytes per edge row raw and
  compressed.
- Out of scope but committed later (gated at a phase): recording edges considered by path selection (gate: the v1 delta shows blind spots).

## 9. Rollout

1. Blocks 0 and 1 merged. Gate: row projection tests and the compile-time guard pass.
2. Blocks 2 and 3 merged. Gate: capture and round-trip tests pass.
3. Block 4 merged and a crate version released. Gate: the hinge threshold (spec, acceptance criteria) is met on the 10k-edge bench.
4. The host adopts it and runs the 30-minute schedule (outside this package). Gate: a full dump from the pilot shows all 952 local edges.

## 10. Validation pass (self-adversarial)

Problems this design opened and where each is handled:

1. Delta misses health-only changes: D4 accepts it; the full dump covers it.
2. Delta cannot show removed nodes or edges: header counts reveal drift; the next full dump resets.
3. Watermark gap: `collected_at` is taken under the same lock pass as the copy and selection uses `>=`, so no update falls between dumps;
   duplicates are harmless. The in-process watermark is a `Duration`, because epoch nanoseconds exceed JSON's 2^53 integer range.
4. NaN or infinite values: Block 1 tests that they become `null`; serde_json's behavior is believed, not yet verified.
5. Slot reuse after node removal: rows use keys and snapshot-local indices.
6. Lock inversion: capture takes the face-value lock before `inner`, as `graph_state` does; a test runs both concurrently.
7. Time-derived state (`is_starved`): not visible to `last_update`; local edges are always included.
8. Two projections drifting: the archive wraps `present()`; a test compares both outputs for the same edge.
9. Schema drift when `Observations` gains a field: an exhaustive destructure fails the build.
10. Clock stepping backward: a watermark later than now makes the archive full.
11. Privacy and disk growth: moved into REQ-12 for the host.

## 11. Unresolved questions

- O2: the user or host owner picks the compression crate.
- O5, O7, O8: the user confirms cadence, that the sampler stays, and the worker's pinned graph version.

## Sources

1. `graph/src/state_dump.rs`, `graph/src/diagnostics.rs`, `graph/src/petgraph/diagnostics.rs`, `graph/src/state_reporting.rs`,
   `graph/src/weight.rs`, `graph/Cargo.toml`, `graph/README.md` at hopr-impls `fada4d6`: read 2026-12-03 through codebase-memory-mcp and
   direct reads.
2. `ct/full-network/src/discovery.rs:362-476, 634-653` (current prober): read 2026-12-03.
3. `~/Library/Logs/GnosisVPN/worker.log.2026-12-01` to `2026-12-03`: dump contents and counts; parsed 2026-12-03.
4. Commit `8a95720` (#137, "retain local edges in state dumps"): `git show`, 2026-12-03.
5. NDJSON: http://ndjson.org/ (cited, not re-fetched).
6. parking_lot `RwLock`: https://docs.rs/parking_lot/latest/parking_lot/type.RwLock.html (cited, not re-fetched).
7. serde_json: https://docs.rs/serde_json/latest/serde_json/ (NaN behavior unverified).
