# hopr-network-graph

Implementation of the HOPR network graph

Part of the [HOPR](https://hoprnet.org/) protocol implementation.

## Logging

Individual observations, rejected reports, and stale-path attribution details are emitted at TRACE, including their update spans. Nodes and
edges can disappear while telemetry is in flight; those unattributable reports do not emit one DEBUG/WARN line per observation. Malformed
path structure still produces WARN diagnostics, and so does a missing local node in the SURB round-trip handler; the loopback handlers
report it at TRACE. Enable TRACE in a build that retains it for individual reports; the workspace compiles TRACE out of release builds.

## Traversal diagnostics

`simple_paths`, `simple_paths_from`, and `simple_loopback_to_self` create TRACE spans named `graph.simple_paths`, `graph.simple_paths_from`,
and `graph.simple_loopback_to_self` under the caller's active span. They carry query parameters and process-local selection/search
identifiers. Completion records `returned_count`, `elapsed_us` (including lock wait), and `reason` on the same span and emits a TRACE
completion event, including for early exits. Reasons include `completed`, `invalid_length`, `invalid_hops`, `zero_limit`, `source_missing`,
`destination_missing`, and `no_eligible_paths`.

Counts describe returned candidates, not all possible paths or the transport's final choice. TRACE candidates include canonical path IDs,
nodes and correlation identifiers; generic cost values are logged by the selector where concrete metrics are known. Search records retain
bounded decision-time evidence for operational dumps. Routine successes emit no DEBUG summary; empty-result DEBUG explanations share one
per-graph, per-minute limit. TRACE is compiled out of release builds; bounded operational dumps and limited failure summaries remain.

## Bounded graph diagnostics

Enable `serde` to implement `hopr_api::StateDump` on `ChannelGraph`. The asynchronous `dump().await` collects off the executor and returns
an opaque Serde-compatible object containing `state`, `analysis_required` and `reason`. For sampled paths, `graph.state_view(bounded_paths)`
returns an opaque configured view implementing the same trait. Concrete snapshot types and the graph read seam are private; the diagnostic
schema may change. The legacy `state-dump` feature enables `serde` too. There is no standalone diagnostic crate.

`graph.state(paths)` remains a synchronous inherent convenience method.

The on-demand method is synchronous and briefly locks the graph. For periodic reporting, run
`graph.run_state_reporting(instance, bounded_paths)` in the host runtime. The path provider runs with collection in a blocking task, must
bound its allocation, and must supply a non-draining view. The host owns cancellation and its tracing subscriber. Each reporting stream
keeps its own empty-search baseline; cumulative search diagnostics are never drained. Direct `ChannelGraph::dump()` polls share a baseline
across cloned handles; use a separate `state_view` for each independent reporting stream.

Missing local nodes, new empty searches, missing sampled path elements, degraded sampled observations and incomplete observations request
analysis. Missing probe measurements on optional remote path edges alone do not request analysis: those edges may only have chain
observations. Observed remote degradation and missing sampled path elements still request analysis. Incomplete local edge observations
request analysis with or without a path provider. This diagnostic assessment does not assign operational `ComponentState::Failed`.

The snapshot includes graph-wide node/edge counts, whether the local node exists, ticket face value, edge penalty and minimum ack rate. It
counts both incoming and outgoing local edges and samples up to eight incident edges, including healthy and transport-only edges. Each named
directed edge carries full endpoint public keys and canonical path slots, exact decimal balance, connectivity, acknowledgement rate,
immediate/intermediate probe rates and latencies, score, relayer health and last-update time. Unobserved values are null; an observed zero
balance or zero probe success rate remains distinct. Unknown streams are not treated as failed streams.

When supplied with paths, the reader inspects at most 32 forward/reply slot arrays and samples up to four unique directed edges from them,
including remote edges. `paths` is null when the path source is unavailable and reports zero counts for an available idle source. Missing
edges, missing nodes, ambiguous slots and invalid padding are explicit. These observations cover the supplied path sample, not all routes. A
host supplies paths using the `run_state_reporting` callback. Path sampling runs in the same blocking task; the provider must bound
allocation and supply a non-draining view. This avoids coupling the graph to a particular routing/SURB counter implementation.

Samples prioritize missing path components, underfunding, disconnection/low acknowledgement rates, and poor probes/health, with
deterministic endpoint ordering for ties. Both samples share a 16 KiB JSON budget, so fewer rows may fit than the count caps.
`local_edges_omitted` and `paths.edges_omitted` include both count-limit and byte-budget omissions; aggregate counts survive trimming.
Self-loops count once in the sample and once in each direction.

The implementation reads local adjacency and indexed path slots under one graph read lock. It does not enumerate remote topology or compute
routes, and temporary memory is bounded independently of network size. Serialization for the byte budget happens after releasing the lock.
The private reporter applies a 5-second deadline and a 32 KiB record budget, emitting `event=component_state` with `component=graph`, reason
and `analysis_required`. Graph observations are not atomic with any other component. `HOPR_STATE_DUMP_INTERVAL` defaults to 60 seconds,
accepts 5 through 86400, and disables reads at zero.

## Dumping the whole graph

The sampled reporter keeps a few local edges inside a fixed budget. For a complete dump, `ChannelGraph::archive` captures every edge
incident to this node, plus every edge updated at or after a watermark (`Selection::Delta { since }`), or all edges (`Selection::Full`), and
`GraphArchive::write_ndjson` writes the result to any `Write`. The module needs the `serde` feature and adds no dependency. It leaves the
sampled reporter and its record unchanged.

Each row reuses the sampled projection (`GraphObservation`) and adds probe sample counts, disconnects, the starvation verdict, and the
loopback, traffic and SURB delivery rates. Unobserved values are `null`, never `0`, except `updated_at_ms`, which is `0` for an edge that
never recorded a measurement. A value that is not finite is written as `null`. Edge rows name nodes by index into the node table, so a
consumer rebuilds the network from the stream alone. A delta carries no tombstones: a removed edge shows up in the next full dump, and the
header's `graph_node_count` and `graph_edge_count` let a consumer notice the drift. A delta whose `since` is later than the clock reads now,
as after a clock step backward, is written as a full dump. A backward step smaller than the interval between dumps can still hide an update
from one delta until the next full dump. The update time (`updated_at_ms`) of an edge changes on probes, SURB round-trips, credited
loopbacks, balance, connection and acknowledgement events. An edge that never recorded one has an update time of zero, so a delta carries it
only when it is local. A change of relayer health, or a starvation verdict that lapses with its window, changes no update time, so only
local edges and the full dump carry it.

The host owns everything outside the stream. It should:

1. Run the capture off the async executor, for example in `spawn_blocking`, as the sampled reporter does. `archive` takes the same locks as
   the sampled reporter and never holds two at once, and its temporary memory grows with the number of selected edges.
2. Pass `captured_at` of the previous dump as `since` of the next delta. A delta whose `since_ms` differs from the previous
   `collected_at_ms` shows a lost file.
3. Write each dump to a temporary file in the target directory and rename it, create it with mode 0600 (it maps peer keys to this node's
   channels), and wrap the writer in a buffer or compressor.
4. Bound retention by file count and total bytes, and log a write failure without propagating it to the node.
5. Dump a delta at the sampled reporter's cadence and a full dump every 30 minutes, if the host needs more than one file per interval. A
   full dump is about 440 bytes per edge, and a capture holds the read lock for about 0.5 µs per edge. The runner below does not do this: it
   writes only full dumps, one file at one interval, so at a large graph choose a longer `HOPR_IMPLS_GRAPH_DUMP_FREQUENCY` (175 MB per dump
   at 400,000 edges).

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
`DEFAULT_FREQUENCY`, `MIN_FREQUENCY` and `MAX_FREQUENCY`, and `DumpConfig::from_env` reads them.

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

## Loopback window

The graph counts the outcome of a loopback over an edge for `LOOPBACK_WINDOW`, 60 seconds by default, which suits most callers.
`ChannelGraph::with_config` takes a `ChannelGraphConfig` whose `loopback_window` sets another one between 12 seconds and 1 hour; it is
validated once and fixed for the life of the graph, and every edge gets it. `ChannelGraph::new` keeps the default. `with_edge_params` is
deprecated in favour of `with_config`. Outcomes expire by whole buckets (one twelfth of the window), so the window is an approximate
retention period: an outcome can expire up to one bucket early. The cover-traffic interval of `hopr-ct-full-network` must fit twice in the
window: check it with `EgressConfig::validate_against_loopback_window`. The graph does not call it: the caller that builds the graph must
also run that check, because `validate_against_probe_timeout` and `Validate::validate` only know the default window. Probe generation is
pull driven and has no interval of its own, so only cover traffic is bounded here. A longer window delays noticing that a relay stopped
returning loops by up to the added span.

`PROBE_SUCCESS_AVERAGING_WINDOW` is the averaging window of an edge's probe success rate, five samples. Probing that stops re-probing a
connected neighbour waits at least that many samples, so the decision rests on a measured rate instead of on noise.

## License

GPL-3.0-only

## Path-selection explanations by log level

- **INFO:** the graph component record includes `state.value.searches`: cumulative search/empty counts, bounded latest query examples,
  sample omission/contention counts and suppressed DEBUG count. The graph does not start another timer or install a subscriber.
- **DEBUG:** an unsuccessful traversal emits one bounded `graph_search_failure` explanation at most once per minute per shared graph,
  retaining the caller's context. Further failures remain counted in the INFO snapshot. Successful traversals emit no DEBUG event or span.
- **TRACE:** query spans, individual branch decisions, returned candidate paths and query completions remain available. Routine edge
  observations remain TRACE. TRACE requires a build that retains the static level.

Search examples identify forward, return, loopback or other queries relative to this node, their endpoints, requested length/result cap,
value-function type, returned count, whether the cap was reached, and counts of cycles, excluded nodes, value pruning, too-short target
visits and depth-limited branches. Counts describe the explored traversal, not every hypothetical complete path. A reached cap does not
claim that additional eligible paths exist or that the best paths were found.

A rejected example includes the visited prefix and actual edge observations captured at the pruning decision. The authoritative reason
`value_below_minimum` means the caller's supplied value function failed its threshold. Graph configuration at query time is included as
`graph_*` fields; opaque custom value functions may use different parameters, so diagnostics do not invent a more specific balance/ack
rejection reason. A graph update before the dump does not rewrite the decision-time evidence. Returned path examples include ordered
identities and canonical slots; candidates returned to the transport are not necessarily selected by its ranking or weighted draw.

At most two query examples are retained; repeated queries coalesce into their latest evidence and occurrence count. Recording never waits
for the diagnostic lock; contention preserves totals and increments an explicit lost-sample count. Forward/return coverage is preferred when
replacing samples. Examples share the existing 16 KiB graph budget with current edge samples; older/successful query examples and edge
detail may be omitted to fit. The cumulative search counters are not reset by snapshot reads and are not interval counters.

## Cross-stage identifiers

`correlation::SearchContext` gives each candidate-set computation a `selection_id` and each phase/query a `search_id`. A selector propagates
it with `with_search_context` around the synchronous graph call. The context is restored on return or unwind and never spans an async
suspension. Without a supplied context, the graph allocates IDs itself. IDs are allocated independently of log filters, are process-local,
and must be interpreted with the node identity and process lifetime.

Snapshots retain the IDs and phase. Query, candidate and branch TRACE records carry them explicitly. `graph.edge_value` spans add an
`edge_evaluation_id`, source/destination and edge index around the actual value-function call. A retained value-pruning example also records
that evaluation ID, allowing policy events emitted inside the value function to be matched to the exact attempted edge/prefix.
`correlation::candidate_id` uses the same canonical path slots as the graph, so transport validation, weighting, caching and draws can refer
to the same route without another graph lookup. It does not establish graph membership or guarantee collision-free identity.

The companion `hopr-api` patch emits specific TRACE gate reasons and the values checked by its built-in value functions; the graph itself
continues to report the factual `value_below_minimum` result for arbitrary opaque caller functions. No reason is inferred from a later graph
read. The companion transport patch carries selection IDs with cached candidate sets and records stage/reason fields for filtering,
validation, retention, weighting, cache refresh and the final weighted/exploratory draw. No extra routine DEBUG events are introduced.
