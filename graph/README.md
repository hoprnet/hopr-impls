# hopr-network-graph

Directed channel and QoS graph for the [HOPR](https://hoprnet.org/) mixnet.

`ChannelGraph` combines on-chain payment channels (`Balance`) with transport measurements (`TransportImmediates` from neighbor pings and
acks, `TransportIntermediates` from loopback probes and SURB round-trips) to score edges and serve bounded multi-hop path searches.

## Architecture and specification

- Workspace overview: [`docs/overview.md`](../docs/overview.md)
- Subsystem spec and test matrix: [`docs/spec.md`](../docs/spec.md)
- Decision records: [`docs/decisions/`](../docs/decisions/)

## Scoring and telemetry model

- **Unobserved vs measured dead.** Never-measured edges report `score() == None` and remain discoverable via `edge_penalty` (default `0.5`).
  Measured-dead relays (`is_starved()`) report `Some(0.0)`, withhold immediate latency, and are excluded from data paths while remaining
  walkable for loopback recovery probes.
- **Continuous latency scoring.** Measured latencies map smoothly via `1.0 / (1.0 + ms / 100.0)` (no step-band cliffs). Immediate neighbor
  pings use an EMA(3); intermediate loopback residuals use a 5-sample sliding minimum to strip random HOPR mixing delays while tracking
  sustained congestion. Remote SURB-only edges without measured latency use a `0.5` factor (matching 100 ms); edges with an immediate ping
  fall back to that ping latency.
- **SURB vs loopback precedence.** Healthy SURB traffic is preferred over loopbacks (`has_healthy_surb_evidence()`). A live SURB collapse
  (`surb_trend < 0.5`) discounts immediately even while stale green loopbacks remain in the 60 s window and flags `has_surb_anomaly()`; a
  fresh loopback returning after the collapse restores loopback protection. Unspent cold-stock SURBs with no prior peak stay protected by
  returning loopbacks. A peak floor (`0.10`) prevents severely lossy relays from self-normalizing to `1.0`.
- **Multi-hop attribution.** SURB round-trips skip an absent channel-less final forward hop (`r_last -> exit`, Phase 2) and credit all
  remaining forward and return edges. 3-hop loopbacks attribute residual latency to unmeasured interior edges (splitting across both when
  neither is measured) and credit survival without fabricating 0 ms on RTT underflow.
- **Latency-weighted traversal.** Data-path DFS (`simple_paths`, `simple_paths_from`) uses weighted-random edge ordering (`score^2`) so
  bounded `take_count` surfaces low-latency paths in dense meshes while preserving path diversity.

## Configuration

Construct via `ChannelGraph::with_config(me, ChannelGraphConfig { ... })` (validated once at construction):

- `edge_penalty`: multiplier for unobserved edges in `[0, 1]` (default `0.5`).
- `min_ack_rate`: acknowledgement floor for data-path selection in `[0, 1]` (default `0.1`, not applied to loopbacks).
- `max_plausible_loopback_rtt`: loopback RTT ceiling above which samples are discarded (default `30s`).
- `starvation`: `StarvationParams { min_loopbacks_for_rate: 3, min_return_rate: 0.1 }`.
- `loopback_window`: loopback evidence retention between `12s` and `1h` (default `60s`, 12 buckets). When pairing with
  `hopr-ct-full-network` cover traffic (`noise` feature), validate `EgressConfig::validate_against_loopback_window` so the cover-traffic
  interval fits twice inside the window.
- `affiliation`: `AffiliationConfig` controlling config-driven relay exclusion in `simple_paths` and `simple_paths_from` (default disabled,
  so path selection is unchanged until an operator sets `enabled`; matches on-chain Safe, Safe owners, and IP subnets at configurable prefix
  lengths, with defaults IPv4 `/16` and IPv6 `/32`; ignores non-global IPs; enforces Tor-style pairwise relay distinctness across multi-hop
  paths; falls back unconstrained with a warning when strict exclusion exhausts all paths, or hard-excludes when `fallback_when_exhausted`
  is `false`). Attach node metadata via `NodeAffiliationStore`; split-search callers pass the exit via
  `correlation::SearchContext::with_exit`. A scoped search never falls back on its own: when strict exclusion exhausts it returns no paths,
  even with `fallback_when_exhausted`. A caller retries the whole query with `SearchContext::with_relaxed_affiliation` only when
  `fallback_when_exhausted` is enabled; otherwise it keeps the empty result, because relaxation bypasses the affiliation checks regardless
  of that flag. Loopback probing is unaffected. Without `with_exit`, `simple_paths_from` treats a nonlocal source as the exit, so under hard
  exclusion relays affiliated with that source are removed: a continuation from relay `A` can lose relay paths through a neighbour sharing
  `A`'s Safe even when neither is affiliated with the real exit. Direct continuation callers must scope with `with_exit(actual exit)`;
  `simple_paths` infers an exit only when one endpoint is the local node.

`PROBE_SUCCESS_AVERAGING_WINDOW` (`5`) is the probe success-rate EMA window; callers stopping neighbor probing should wait at least this
many outcomes.

## Diagnostics and logging

- **INFO / `StateDump` (`serde` feature):** `ChannelGraph::dump()` and `graph.state_view(paths)` collect bounded snapshots (16 KiB JSON
  budget, up to 8 incident edges and 4 sampled path edges, plus cumulative `state.value.searches` counters and up to 2 query examples) off
  the async executor. Periodic reporting runs via `graph.run_state_reporting(instance, bounded_paths)` (`HOPR_STATE_DUMP_INTERVAL`, default
  `60s`, `0` disables, `5..=86400`).
- **DEBUG:** Empty traversals emit at most one `graph_search_failure` event per minute per shared graph; successful traversals emit no DEBUG
  output.
- **TRACE (compiled out of release builds):** Per-observation updates, `graph.simple_paths` / `graph.simple_paths_from` /
  `graph.simple_loopback_to_self` spans, `graph.edge_value` evaluations, branch decisions, and returned candidates.
  `correlation::SearchContext` propagates `selection_id`, `search_id`, and `phase` synchronously via `with_search_context`.

## Dumping the whole graph

The sampled reporter keeps a few local edges inside a fixed budget. For a complete dump, `ChannelGraph::archive` captures every edge and
every node of the graph, and `GraphArchive::write_ndjson` writes the result to any `Write`. The module needs the `serde` feature and adds no
dependency. It leaves the sampled reporter and its record unchanged. There is no partial or incremental archive: every dump holds the whole
graph.

Each row reuses the sampled projection (`GraphObservation`) and adds probe sample counts, disconnects, the starvation verdict, and the
loopback, traffic and SURB delivery rates. Unobserved values are `null`, never `0`, except `updated_at_ms`, which is `0` for an edge that
never recorded a measurement. A value that is not finite is written as `null`. Edge rows name nodes by index into the node table, so a
consumer rebuilds the network from the stream alone. A removed node is not in the node table, and a node that was removed and added again
appears once. The header carries the capture time, the local node, the graph's ticket face value, edge penalty and acknowledgement floor,
and the node and edge counts that follow.

A host that wants more control than the runner below can call `archive` and `write_ndjson` itself. It should:

1. Run the capture off the async executor, for example in `spawn_blocking`, as the sampled reporter does. `archive` takes the same locks as
   the sampled reporter and never holds two at once, and its temporary memory grows with the number of edges.
2. Write each dump to a temporary file in the target directory and rename it, create it with mode 0600 (it maps peer keys to this node's
   channels), and wrap the writer in a buffer or compressor.
3. Bound retention by file count and total bytes, and log a write failure without propagating it to the node.

A full dump is about 440 bytes per edge, and a capture holds the read lock for about 0.5 µs per edge, so a graph of 400,000 edges writes 175
MB and blocks writers for about 190 ms per dump. Choose the interval to match.

### Periodic dump from the environment

`ChannelGraph::run_archive_dumps` writes the archive to a file on a timer. Two environment variables drive it, and a host runs it next to
`run_state_reporting`:

```rust,ignore
let dumps = graph.clone();
tokio::spawn(async move { dumps.run_archive_dumps().await });
```

| Variable                           | Meaning                                                                                                                                                                                                   | Default             |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- |
| `HOPR_IMPLS_GRAPH_DUMP_STATE_PATH` | The file the dump is written to. Unset, empty or blank: nothing is written, and `run_archive_dumps` returns at once.                                                                                      | unset (no dump)     |
| `HOPR_IMPLS_GRAPH_DUMP_FREQUENCY`  | The time between two dumps: a humantime duration (`600s`, `10m`, `1h 30m`) or a whole number of seconds (`600`), from 5 seconds to 24 hours. Unset, empty or blank: `600s`. Only read when a path is set. | `600s` (10 minutes) |

The names, the default and the bounds are also exported from `hopr_network_graph::archive` as `PATH_VAR`, `FREQUENCY_VAR`,
`DEFAULT_FREQUENCY`, `MIN_FREQUENCY` and `MAX_FREQUENCY`. The runner reads only the environment: it takes no configuration object.

- The first dump is written at the start, and the next ones follow at every interval. The interval runs between two ticks, so a dump that
  takes longer than the interval is followed by the next one at once.
- Every dump is a full archive and replaces the previous file. The archive goes to `<path>.tmp`, is synced, and is renamed over the path, so
  a reader sees the previous dump or the new one, never half of either. On Unix the file is readable by its owner only, because it maps peer
  keys to this node's channels. The directory must exist; it is not created. A file at `<path>.tmp` is replaced at every dump. A relative
  path is resolved against the working directory at every dump. Writers in one process take turns; separate processes must not share a path,
  because the temporary name is fixed.
- The file is plain NDJSON, not compressed: about 440 bytes per edge, which is 2.9 MB for 6,749 edges and 175 MB for 400,000 edges, written
  again at every interval. Compress or ship the finished file with a process of your own.
- A dump that fails is logged at `warn` with its path and error, and the next one is tried at the next interval. A dump that succeeds is
  logged at `info` as `event=graph_state_dump` with `path`, `nodes`, `edges`, `bytes` and `elapsed_ms`.
- When a path is set, a frequency that is not UTF-8, not a duration, or outside the bounds makes `run_archive_dumps` return a
  `DumpConfigError` before anything is written, and logs it at `error`. Without a path the frequency is not checked. An unset, empty or
  blank variable is never an error.
- The capture and the file write run in `spawn_blocking`. The capture holds the graph's read lock once per dump for the copy (about 190 ms
  at 400,000 edges, see the benchmark).

`cargo bench -p hopr-network-graph --features serde --bench archive_bench` prints the size of `Observations`, capture time, bytes per edge,
and how long a concurrent writer waits during a capture. Set `ARCHIVE_BENCH_SIZES=NODESxDENSITY,...` to measure other graph sizes and
`ARCHIVE_BENCH_DUMP=<path>` to keep the NDJSON of the last size.

## License

GPL-3.0-only
