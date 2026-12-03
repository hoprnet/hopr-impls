# Graph state dump to file: spec

Design amendments (grounded deviations from the proposal) go here and supersede it.

## Block index

| #   | Block                                               | Runs on                         | Depends on | Write-set                                                          | Satisfies                                 |
| --- | --------------------------------------------------- | ------------------------------- | ---------- | ------------------------------------------------------------------ | ----------------------------------------- |
| 0   | Preconditions: archive module shell and bench entry | local dev shell (`direnv exec`) | -          | `graph/Cargo.toml`, `graph/src/lib.rs`, `graph/src/archive/mod.rs` | REQ-8                                     |
| 1   | Row model and projection                            | local dev shell                 | 0          | `graph/src/archive/row.rs`, `graph/src/weight.rs`                  | REQ-1, REQ-7, REQ-11                      |
| 2   | Capture and edge selection                          | local dev shell                 | 1          | `graph/src/archive/capture.rs`, `graph/tests/archive_capture.rs`   | REQ-1, REQ-2, REQ-3, REQ-4, REQ-9, REQ-10 |
| 3   | NDJSON encoder and round-trip                       | local dev shell                 | 1          | `graph/src/archive/encode.rs`, `graph/tests/archive_roundtrip.rs`  | REQ-5, REQ-6, REQ-7                       |
| 4   | Host contract and benchmark                         | local dev shell                 | 2, 3       | `graph/README.md`, `graph/benches/archive_bench.rs`                | REQ-4, REQ-12                             |

Write-sets are disjoint across blocks that can run together (blocks 2 and 3 run in parallel after block 1). Block 0 owns `graph/Cargo.toml`,
including block 4's `[[bench]]` entry.

**Destination:** issues · from the stated default (`references/work-packages.md`)

## Decomposition depth

Depth and scope come from the invocation or policy; the architect never picks a rung (`references/depth-dial.md`).

**Dialed rung:** components · **Scope:** hopr-network-graph crate (graph/); scheduler and worker wiring as a stated interface only

· **Given by:** the user, via invocation arg `--depth`

## Acceptance by rung

| Rung       | Acceptance criteria (ATDD)                                                                                                                                                                                                                                                       |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| interfaces | A host can request a full or delta archive of a `ChannelGraph` and write it as NDJSON to any `impl Write`. The header names the schema, kind, `me` and parameters. The host contract (REQ-12) is documented. The existing `GraphDump` record is byte-identical before and after. |
| modules    | Capture, selection and encoding are each testable alone: capture takes the locks in `graph_state` order and returns data; selection returns the right edge set for full, delta and local; the encoder is deterministic and streams.                                              |
| components | The row projection covers every `Observations` component and equals the sampled `GraphObservation` for the same edge, with `null` for absence; a new `Observations` field fails the build until it is projected; non-finite floats do not abort a dump.                          |

## Block 0: Preconditions

**Purpose.** Add an empty archive module and the bench entry so later blocks do not touch manifests.

**Architecture.** `lib.rs` declares `#[cfg(feature = "serde")] pub mod archive;`; `archive/mod.rs` re-exports the types later blocks add;
`graph/Cargo.toml` gets `[[bench]] name = "archive_bench" harness = false`. No feature or dependency is added (D6).

**Interfaces.** Input: none · Output: an empty `archive` module and bench entry · Config surface: none.

**Satisfies:** REQ-8.

**Blocked by:** none

**Blocks:** 1

Verification (positive) tests:

| Test                                | Setup / Inject                                                                 | Expected result  |
| ----------------------------------- | ------------------------------------------------------------------------------ | ---------------- |
| Builds with and without the feature | `cargo build -p hopr-network-graph --features serde` and with default features | both succeed     |
| Dependency tree unchanged           | `cargo tree -p hopr-network-graph -e normal` before and after                  | identical output |

Adversarial (negative) tests:

| Test                                 | Setup / Inject                                      | Expected result                                                                                                 |
| ------------------------------------ | --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| No compression or I/O crate leaks in | `cargo tree -p hopr-network-graph --features serde` | no zstd, flate2, ciborium, bincode or tempfile in normal deps (a stray dependency would be visible in the tree) |

## Block 1: Row model and projection

**Purpose.** Turn an edge into a plain, serializable row holding every component, with `null` for absence, sharing one projection with the
sampler.

**Architecture.** `archive/row.rs` defines `ArchiveEdge { src, dst, observation: GraphObservation, extras: ArchiveExtras }` and
`ArchiveNode { n, key, health }`, all `Serialize`. `observation` comes from `present()` (D13). `ArchiveExtras` holds
`immediate_probe_samples`, `intermediate_probe_samples`, `disconnects`, `is_starved`, `loopback_rate`, `traffic_rate`, `surb_delivery_rate`,
`surb_trend`. `weight.rs` gets one `pub(crate) fn archive_extras(&self) -> ArchiveExtras` that destructures `Observations`,
`TransportImmediates` and `TransportIntermediates` exhaustively (no `..`), so a new field is a compile error. Raw `Instant` windows are
never serialized.

**Interfaces.** Input: `&Observations` and endpoint keys · Output: `ArchiveEdge` · Config surface: none.

**Satisfies:** REQ-1, REQ-7, REQ-11.

**Blocked by:** 0

**Blocks:** 2, 3

Verification (positive) tests:

| Test                           | Setup / Inject                                                      | Expected result                                                                                                                     |
| ------------------------------ | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Default projects to nulls      | `Observations::default()`                                           | every optional component is `None`; the JSON has `null`, no `0`                                                                     |
| Same projection as the sampler | record probes, `Connected`, a balance and a SURB report on one edge | the archive's observation fields equal the `GraphObservation` of `present()` for that edge                                          |
| Extras match getters           | the same edge                                                       | `probe_samples`, `disconnects`, `is_starved`, `loopback_rate`, `traffic_rate`, `surb_delivery_rate`, `surb_trend` equal the getters |
| Measured zero stays zero       | record an intermediate success with 0 ms                            | latency is `0`, not `null`                                                                                                          |

Adversarial (negative) tests:

| Test                       | Setup / Inject                                 | Expected result                                                                                                                                                            |
| -------------------------- | ---------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| New field breaks the build | the exhaustive destructure in `archive_extras` | adding a field to `Observations`, `TransportImmediates` or `TransportIntermediates` without projecting it fails `cargo check` (compile-fail demonstration noted in the PR) |
| Non-finite value           | force a NaN and an infinity into a rate        | the row serializes with `null`, or the projection maps non-finite to `None`; the dump does not return an error (closes O6)                                                 |

## Block 2: Capture and edge selection

**Purpose.** Produce a `GraphArchive` for the three selections, from one bounded lock pass.

**Architecture.** `impl ChannelGraph { pub fn archive(&self, sel: Selection) -> GraphArchive }` in `capture.rs`. `Selection` is `Full` or
`Delta { since: Duration }`. Take the face-value lock, then `inner.read()`, as `graph_state` does. Under the locks: record `captured_at`,
copy the selected edges' `(src_index, dst_index, Observations)` (selection: `Full` all; `Delta` incident to `me` or `last_update >= since`),
copy endpoint keys and health, read `edge_penalty`, `min_ack_rate`. Whether to copy `Observations` or project under the lock is decided by
the O3 measurement; the default is copy, then project after release. Release, then project rows, sort by key bytes and assign node indices.
If `since > captured_at`, return `Full`. If `me` is absent, return no local edges and `local_node_present = false`.

**Interfaces.** Input: `Selection` · Output: `GraphArchive { kind, captured_at, since, me, params, nodes, edges }` · Config surface: none.

**Satisfies:** REQ-1, REQ-2, REQ-3, REQ-4, REQ-9, REQ-10.

**Blocked by:** 1

**Blocks:** 4

Verification (positive) tests:

| Test                                      | Setup / Inject                                                                                                         | Expected result                                                                      |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Local edges always present, unbounded     | `me` plus 40 peers with edges both directions, 3 edges between other peers, `Delta` with a watermark after all updates | all 80 local edges are present (the sampler would cap at 8), the 3 others are absent |
| Delta includes changed non-local edges    | update one non-local edge after the watermark                                                                          | it appears; unchanged non-local edges do not                                         |
| Each measurement kind counts as traversed | record probe, SURB, loopback credit, balance and connection status on separate non-local edges                         | each appears in the next delta (D3)                                                  |
| Full returns everything                   | `Full` on the same graph                                                                                               | all edges and all endpoint nodes                                                     |
| Equal timestamps are kept                 | edge `last_update` equals the watermark                                                                                | edge present (`>=`)                                                                  |
| Sampler untouched                         | serialize `GraphState` before and after adding the archive module                                                      | byte-identical (REQ-10)                                                              |

Adversarial (negative) tests:

| Test                            | Setup / Inject                                                                                      | Expected result                                                           |
| ------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Concurrent writers              | one thread runs `upsert_edge` and `remove_node` in a loop while another takes 1,000 archives        | every edge row refers to a node in the node table; no panic               |
| Lock order against the sampler  | one thread loops `archive`, another loops `graph_state`, a third writes ticket face value and edges | no deadlock within 10 s                                                   |
| Clock stepped back              | `since` later than now                                                                              | result has `kind = Full`                                                  |
| Health-only change              | call `record_node_health` only                                                                      | absent from a delta (non-local edge), present in the next full (D4)       |
| Read-only access leaves no mark | run `archive` and path searches, then compare `last_update` of every edge                           | unchanged (REQ-9)                                                         |
| `me` missing                    | graph built without `me`                                                                            | no panic; `local_node_present = false`; delta still returns changed edges |

## Block 3: NDJSON encoder and round-trip

**Purpose.** Write a `GraphArchive` as deterministic NDJSON to any `Write`, and prove it carries enough to rebuild the network.

**Architecture.** `encode.rs`: `GraphArchive::write_ndjson(&self, w: &mut impl Write) -> std::io::Result<()>`. Line 1 is the header
(`schema_version = 1`, `kind`, `me`, `collected_at_ms`, `since_ms`, parameters, `node_count`, `edge_count`, `local_node_present`). Then node
lines in key order, then edge lines in `(src, dst)` order. One `serde_json::to_writer` per line plus `\n`; the whole dump is never buffered.
A test-only decoder parses the stream back to an adjacency map.

**Interfaces.** Input: `&GraphArchive`, `impl Write` · Output: NDJSON bytes · Config surface: none.

**Satisfies:** REQ-5, REQ-6, REQ-7.

**Blocked by:** 1

**Blocks:** 4

Verification (positive) tests:

| Test          | Setup / Inject                                                        | Expected result                                             |
| ------------- | --------------------------------------------------------------------- | ----------------------------------------------------------- |
| Round trip    | capture a 50-node graph, encode, decode with the test decoder         | decoded adjacency and per-edge components equal the capture |
| Deterministic | encode the same archive twice, and two captures of an unchanged graph | byte-equal output                                           |
| Header counts | encode a delta                                                        | `node_count` and `edge_count` equal the lines that follow   |
| Empty graph   | graph with only `me`                                                  | header plus one node line, zero edge lines                  |

Adversarial (negative) tests:

| Test                | Setup / Inject                                  | Expected result                                                                   |
| ------------------- | ----------------------------------------------- | --------------------------------------------------------------------------------- |
| Failing writer      | a `Write` that errors after N bytes             | `write_ndjson` returns `Err`; no panic                                            |
| Keys not repeated   | encode a 477-node, 6,749-edge synthetic graph   | no edge line contains a 64-hex key (indices only); bytes per edge recorded for O3 |
| Timestamp precision | edges whose `last_update` differs by under 1 ms | decoded `last_update_ms` is monotone and no value exceeds 2^53                    |

## Block 4: Host contract and benchmark

**Purpose.** State what the host must do and measure the hinge.

**Architecture.** `graph/README.md` gains a "Dumping the whole graph" section: the call, how to wrap the writer in a compressor, and the
REQ-12 contract (run capture in `spawn_blocking` like `GraphDump::collect_dump`, temp file plus rename, mode 0600, retention by count and
bytes, failures logged not propagated, delta every minute, full every 30 minutes, `since` equals the previous `collected_at`).
`graph/benches/archive_bench.rs` prints `size_of::<Observations>()`, then times `archive` and `write_ndjson` on 7,000 and 10,000 edges with
a concurrent writer thread, and prints bytes per edge.

**Interfaces.** Input: none · Output: README section and bench · Config surface: none.

**Satisfies:** REQ-4, REQ-12.

**Blocked by:** 2, 3

**Blocks:** none

Verification (positive) tests:

| Test                 | Setup / Inject                                                             | Expected result                                                    |
| -------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| Doc example compiles | `cargo test -p hopr-network-graph --features serde --doc`                  | the README example (writing to a `Vec<u8>`) compiles and runs      |
| Bench runs           | `cargo bench -p hopr-network-graph --features serde --bench archive_bench` | prints type size, lock-hold time and bytes per edge for both sizes |

Adversarial (negative) tests:

| Test              | Setup / Inject                                                  | Expected result                                                                                      |
| ----------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Writer starvation | bench with a writer thread calling `upsert_edge` during capture | the longest writer wait is printed; exceeding the threshold fails the gate (see acceptance criteria) |
| Contract gaps     | review of the README section against REQ-12                     | every REQ-12 clause appears; a missing clause fails review                                           |

## Escalation appendix

Never hand-build a pipeline. Off-the-shelf options, each matched to a different shortfall:

| Tool                              | License                            | Adds                           | Cost                       | Reach for it when                                |
| --------------------------------- | ---------------------------------- | ------------------------------ | -------------------------- | ------------------------------------------------ |
| zstd crate                        | MIT (not re-checked)               | compression of the stream      | one dependency in the host | the host has no compressor (O2)                  |
| flate2                            | MIT or Apache-2.0 (not re-checked) | gzip, widely readable on macOS | one dependency in the host | zstd is unwelcome                                |
| tracing-appender                  | MIT (not re-checked)               | rotation of log files          | one dependency             | the host wants rotation without writing its own  |
| Apache Arrow / Parquet (arrow-rs) | Apache-2.0 (not re-checked)        | columnar files for analysis    | heavy dependency           | NDJSON size or parse time becomes the bottleneck |
| `petgraph::dot` or GraphML        | the petgraph license               | quick visual graph             | low                        | a one-off picture, not a dump format             |

## Acceptance criteria

End-to-end gate, all of:

1. All block tests pass with `cargo test -p hopr-network-graph --features serde`, and the default build and `cargo tree` are unchanged.
2. A full archive of a 477-node graph with 6,749 edges, written through a compressor in the host, contains all 952 local edges and 6,749
   edges in total; every edge row has every component present or `null`.
3. A decoder that sees only the file rebuilds the same adjacency and the same per-edge components (round-trip test).
4. Hinge (O3): on the 10,000-edge bench with a concurrent writer, the longest writer wait during `archive` stays below a threshold the pilot
   sets after its first measurement; until then the number is recorded, not gated. `size_of::<Observations>()` and bytes per edge, raw and
   compressed, are recorded for the same run.
5. Delta chain: `since` of each delta equals the previous dump's `collected_at`; a gap is detectable from the header alone.
6. The `GraphDump` record is byte-identical before and after, and no code under probe, SURB, loopback or path-selection modules changed
   (diff check for REQ-9, REQ-10).
