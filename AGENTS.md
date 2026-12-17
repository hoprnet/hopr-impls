# AGENTS.md

## Read first

Start in [`docs/`](docs/) before changing `hopr-network-graph` or `hopr-ct-full-network`:

- [`docs/overview.md`](docs/overview.md): workspace purpose, layout, stack, and component diagram.
- [`docs/components/`](docs/components/): component architecture pages for [`hopr-network-graph`](docs/components/hopr-network-graph.md) and
  [`hopr-ct-full-network`](docs/components/hopr-ct-full-network.md).
- [`docs/spec.md`](docs/spec.md): as-built behavior, invariants, and positive/adversarial test matrices for `hopr-network-graph` and
  `hopr-ct-full-network`.
- [`docs/decisions/`](docs/decisions/): active architecture decisions and the rejected alternatives (read before changing scoring, latency
  estimation, SURB precedence, or probing priorities).

## Guiding principles (graph + CT)

- **Preserve unobserved vs measured dead.** Never collapse `score() == None` (unobserved, discoverable via `edge_penalty`) into `Some(0.0)`
  (measured dead / starved). Data routing excludes starved edges; probing must continue walking them so relays can recover.
- **Latency is continuous and mixer-delay-resistant.** Score measured latencies smoothly via `1 / (1 + ms / 100)` with no band cliffs. Keep
  EMA(3) for direct neighbor pings and the 5-sample sliding minimum for intermediate loopbacks. Score unmeasured-latency remote SURB edges
  with latency factor `0.5` (matching 100 ms) so at equal delivery rate they never outrank measured links faster than 100 ms (the composed
  score remains `rate * latency_factor`).
- **Pre-connection probing first, SURB-driven anomaly reaction after.** Probing establishes baseline latencies on unmeasured edges before
  connections depend on them. Once healthy SURB traffic covers an edge, probing skips it and shifts budget to uncovered edges. When SURBs
  collapse or read dead, discount immediately without waiting for stale loopbacks and prioritize loopback probes on the anomalous edges to
  isolate the failing relay while preserving cold-stock (`hoprnet#8650`) and post-collapse shared-blame recovery.
- **Keep 2-hop and 3-hop paths first-class.** Phase-2 SURB telemetry must tolerate an absent channel-less final forward hop
  (`r_last -> exit`), and 3-hop loopbacks must attribute latency to unmeasured interior edges instead of leaving middle hops permanently
  unmeasured.
- **Test behavior at boundaries and failure paths.** Keep unit tests in `src/` and declarative multi-hop/adversarial/closed-loop acceptance
  suites in `graph/tests/` and `ct/full-network/tests/`.

## Checks before a push

1. Run `nix develop -c true` once in each new worktree. It installs the pre-commit and pre-push hooks. Without it, commits skip
   `.pre-commit-config.yaml` and a format failure reaches CI.
2. Run `nix fmt`. CI runs treefmt with `--fail-on-change`, and it also formats `README.md`.
3. Run `cargo clippy --workspace --all-targets`, with and without `--no-default-features` for crates that have features.
4. Run `cargo shear` and `cargo machete`.
5. Bump the crate version in the PR that changes it, then `cargo update -p <crate>`. Never run a bare `cargo update`.

## Releases

`hopr-network-graph` and `hopr-ct-full-network` are pinned by edge-client and hoprd, which can be on a different `hopr-api` major than
`main`. Before pinning a downstream to a branch, follow the `hopr-release` skill and compare the `hopr-api` majors. A mismatch needs a
backport onto the matching release.
