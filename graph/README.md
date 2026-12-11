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
- `affiliation`: `AffiliationConfig` controlling config-driven relay exclusion in `simple_paths` and `simple_paths_from` (default enabled;
  matches on-chain Safe, Safe owners, and IP subnets at configurable prefix lengths, with defaults IPv4 `/16` and IPv6 `/32`; ignores
  non-global IPs; enforces Tor-style pairwise relay distinctness across multi-hop paths; falls back unconstrained with a warning when strict
  exclusion exhausts all paths, or hard-excludes when `fallback_when_exhausted` is `false`). Attach node metadata via
  `NodeAffiliationStore`; split-search callers pass the exit via `correlation::SearchContext::with_exit`. Loopback probing is unaffected.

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

## License

GPL-3.0-only
