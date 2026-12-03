# Graph state dump to file (graph-state-dump): START HERE

A design for a complete, file-based dump of the `hopr-network-graph` state: every edge incident to this node with all observation
components, plus every edge that changed since the previous dump, and a full dump every 30 minutes. It is additive to the sampled
`component=graph` reporter that already exists on `main` (`GraphDump`, at most 8 local edges inside a 16 KiB budget). It reuses that
reporter's edge projection, so the two cannot drift. It is NOT a replacement for the sampler's analysis signals (`analysis_required`,
searches, sampled paths), NOT a storage engine, and NOT a path-selection tracer.

## Read in this order

1. `graph-state-dump-proposal.md`: what and why
2. `decision-log.md`: why it is this way
3. `graph-state-dump-spec.md`: how, to ticket size

## Status

Structurally complete, NOT finalized. Grounded on `origin/main` at `fada4d6` (graph crate 0.13.1). Open items to close:

- O2: pick the compression crate in the host (zstd is not in this workspace).
- O3: measure `size_of::<Observations>()`, read-lock hold time and row size on a real graph (the hinge).
- O4: decide whether path-selection "considered" edges are needed (deferred, D3).
- O5: confirm the 1-minute delta cadence (D10 is Proposed).
- O7: confirm that the sampler stays (D7). You first said "replace it", before the sampler's role in `analysis_required` was known.
- O8: confirm which `hopr-network-graph` version the GnosisVPN worker pins; the empty `local_edges` in its log matches the bug fixed in
  0.13.1.

## The one decision the whole thing hinges on

Whether one read-lock pass over the selected edges is cheap enough that it never starves probe and SURB writers. `Observations` is a large
`Copy` type (SURB and loopback windows), so a full copy of 6,749 edges is not obviously cheap. Open: no measurement exists. The gate is O3,
set in the spec's acceptance criteria.

## Environments

- Pilot: the GnosisVPN worker on macOS (477 nodes, 6,749 edges on 2026-12-03); logs in `~/Library/Logs/GnosisVPN/`.
- Load-sim: a synthetic `ChannelGraph` of 10,000 edges in `graph/benches/`.
- Non-pilot (destructive controls): in-memory unit tests under `graph/tests/`; no real node touched.

## Repos referenced

- `hopr-impls` (this repo, default branch `main`), crate `graph/` = `hopr-network-graph`; indexed in codebase-memory-mcp as
  `Users-teebor-Fun-hoprnet.org-hopr-impls`.
- The host that runs the reporter is `edge-client` (`edgli::state_dump` in the worker log). Its checkout was 46 commits behind, so it was
  not inspected.
- Work on a worktree branch and open a PR; never push to `main`.
