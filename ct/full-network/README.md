# hopr-ct-full-network

Pull-driven network probing and optional cover-traffic (`noise`) generator for the [HOPR](https://hoprnet.org/) mixnet, paired with
`hopr-network-graph`.

## Architecture and specification

- Workspace overview: [`docs/overview.md`](../../docs/overview.md)
- Subsystem spec and test matrix: [`docs/spec.md`](../../docs/spec.md)
- Decision records: [`docs/decisions/`](../../docs/decisions/)
- Protocol specification:
  [RFC-0010: Automatic Path Discovery](https://github.com/hoprnet/rfc/blob/main/rfcs/RFC-0010-automatic-path-discovery/0010-automatic-path-discovery.md)

## How probing works

`ProbingTrafficGeneration::build()` merges two independent pull-driven streams (`neighbor_probes` and `loopback_probes`) with fair
alternating selection (`PollNext::toggle`). Neither stream holds a pacing timer; the caller owns probe pacing and budget.

### Neighbor probing

1. Unmeasured peers are probed until `EgressConfig::stable_samples` recorded outcomes accumulate (dropped offers do not count; disconnects
   reset the counter).
2. Peers whose probe success rate or ack rate falls below `min_success_rate` / `min_ack_rate` are re-probed deepest-deficit first.
3. Connected peers whose last observation is older than `neighbor_recheck_age` (default `5m`, `None` disables) are re-probed oldest-first,
   in addition to the steady `readd_probability` draw. Removed peers are pruned automatically.

### Loopback probing and SURB coordination

Each bounded loopback pass samples 2-hop and 3-hop loops (`LOOPBACK_SAMPLE = 100` per hop count, rotated via a bounded `recently_probed`
set) and schedules in three priority tiers:

1. **SURB anomalies first:** Any loop touching an edge with `has_surb_anomaly()` (live SURB collapse or severely degraded/zero delivery)
   jumps to the front so probing isolates the faulty relay within one probe round.
2. **Pre-connection latency discovery:** Loops with unmeasured interior edges are probed ahead of already-measured loops, establishing
   baseline latencies before sessions depend on them.
3. **Steady maintenance and recovery:** Already-measured loops follow `PathWeights`, exit `focus`, and `best_path_share` / exploration
   interleaving. Loops unvalued by routing (e.g. crossing starved relays) keep a positive recovery floor so dead relays can still be seen to
   recover.

Loops where every edge already carries `has_healthy_surb_evidence()` are skipped so probe budget shifts to edges not covered by active SURB
traffic.

## Runtime control (`EgressControl`)

Call `FullNetworkDiscovery::control()` before handing the prober to the node. All changes apply immediately to running streams:

- `wake_probing()`: wakes both idle neighbor and idle loopback streams after graph updates.
- `set_path_weights(PathWeights)`: aligns loopback priorities with the path planner's weights.
- `set_focus(exits)` / `clear_focus()`: biases the best set toward loops around `exits` (forward loops first) while retaining the
  exploration share.
- `set_best_set_cap(Option<usize>)`: bounds the best set to one consumer window's capacity.
- `set_noise(bool)`: toggles timed cover traffic (`noise` feature, default off; paced by `EgressConfig::interval`).
- `coverage()`: returns distinct edges carrying healthy SURB evidence on the last completed loopback cycle.

## License

GPL-3.0-only
