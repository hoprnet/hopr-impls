---
title: Score latency on a smooth continuous curve with a 5-sample minimum for intermediate loopbacks
status: accepted
project: hopr-impls
updated: 2026-12-10
---

# Score latency on a smooth continuous curve with a 5-sample minimum for intermediate loopbacks

**Context.** Latency optimization is the primary routing objective for interactive HOPR sessions. Previously, `hopr-network-graph`
implemented the RFC-0014 §4.2 4-step band table (`0..=75 ms -> 1.0`, `76..=125 ms -> 0.7`, `126..=200 ms -> 0.3`, `>200 ms -> 0.15`), gave
SURB-only edges with no measured latency a `1.0` multiplier, and averaged intermediate loopback residuals with an EMA(3). That created three
latency defects:

1. Total blindness inside `0..=75 ms` and `>200 ms`, plus artificial 30-57% score cliffs across 1 ms boundaries (`75 -> 76 ms`,
   `125 -> 126 ms`).
2. Unmeasured-latency SURB-only remote edges scored `1.0` and outranked every measured link slower than 75 ms.
3. HOPR relays add strictly positive random exponential mixing delays (RFC-0006 §4, ~100 ms/hop), which inflated the intermediate EMA(3) by
   150-300 ms and dominated real propagation latency.

**Decision.**

1. Replace the 4-step band function with `latency_score(d) = 1.0 / (1.0 + ms / 100.0)`. It is strictly decreasing everywhere, smooth across
   all ranges, and equals `DEFAULT_EDGE_PENALTY` (`0.5`) at 100 ms.
2. Score an intermediate edge lacking measured latency using its immediate ping latency when present, or `UNMEASURED_LATENCY_SCORE = 0.5`
   (matching 100 ms) on remote edges. At equal delivery rate, measured links faster than 100 ms outrank unmeasured SURB-only edges while
   SURB-delivering edges still beat slow (>100 ms) or dead links.
3. Replace the intermediate loopback EMA(3) with a 5-sample sliding minimum (`MinLatencyWindow`, `K = 5`), keeping EMA(3) for direct
   neighbor pings (which carry no mixing delay).
4. Order outgoing edges during data-path DFS (`StarvedEdges::Exclude`) with Efraimidis-Spirakis weighted random sampling (`score^2`) so
   bounded `take_count` surfaces low-latency paths in dense meshes while keeping path diversity.

**Rejected alternatives.**

- Keeping the RFC-0014 §4.2 step bands was rejected because a 10 ms link and a 75 ms link tied at `1.0`, a 201 ms link and a 2000 ms link
  tied at `0.15`, and a 1 ms jitter change across 75 ms dropped path weight by 30%.
- Using EMA(3) or a rolling mean on intermediate loopback residuals was rejected because random mixing delays are one-sided (strictly
  positive); averaging converges to propagation delay plus mean mixer delay rather than true network latency.

**Consequences.**

- Deliberate deviation from the RFC-0014 §4.2 4-step table; RFC-0014 should be updated to reflect the continuous curve.
- `TransportIntermediates` grows by one 48-byte `MinLatencyWindow`, staying `Copy` and well within the per-edge footprint budget.
- Sustained congestion takes up to 5 loopback samples on an edge to push the old minimum out of the window, trading slower upward lag for
  immunity to single-packet mixing spikes.
