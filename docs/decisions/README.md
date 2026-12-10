---
title: hopr-impls decision records
kind: decisions-index
project: hopr-impls
updated: 2026-12-10
---

# Decision records

Why `hopr-network-graph` and `hopr-ct-full-network` are built the way they are, one file per active decision.

| Decision                                                                                            | Covers                                                                            |
| --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| [continuous-latency-and-mixer-min](continuous-latency-and-mixer-min.md)                             | Smooth latency curve, unmeasured latency factor, and 5-sample mixer-min estimator |
| [surb-collapse-and-anomaly-guided-probing](surb-collapse-and-anomaly-guided-probing.md)             | SURB collapse precedence, lossy-relay floor, and 3-tier anomaly-guided probing    |
| [multihop-attribution-and-cross-repo-boundaries](multihop-attribution-and-cross-repo-boundaries.md) | Phase-2 SURB attribution, 3-hop loopback splitting, and companion repo boundaries |
