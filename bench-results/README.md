# Benchmark result archive

This directory preserves the raw measurements used by the figures in
`benches/figures/`. Results include JSON and CSV summaries, per-run logs,
configuration files, and experiment manifests. Existing measurements are not
replaced by later graph revisions.

| Directory | Contents |
| --- | --- |
| `baseline/` | Full archived original Heli GCP result tree from the sibling `heli` checkout: `clients/`, `dropout/`, `matched/`, `round/`, and `target-2026-11-29/`. The target baseline used by the comparison plots has source revision `119e970`. |
| `experiments/` | Earlier Heli dropout extension experiments and their original summaries. |
| `improved-groth16-gcp-2026-11-29/` | Improved circuit capacity 16–128 GCP results. |
| `evaluation-3h-2026-11-29/` | Improved circuit three-hour GCP evaluation, including capacity 256 and 368 results. |
| `fair-baseline-manifest-2026-11-30/` | Configuration manifest for the matched original Heli rerun. |
| `fair-baseline-rerun-2026-11-30/` | Two original Heli repetitions for the November comparison figures. |
| `nine-scalability-additions-2026-12-09/` | Three additional 10% dropout client counts, with two original Heli repetitions and one improved warm proof each. |

The [nine-graph atlas](../benches/figures/nine-scalability-2026-11-30/README.md)
documents matched parameter coverage and comparison limits. In particular,
the saved improved server-work benchmark uses synthetic reports, while the
original Heli baseline processes full client reports. Its CPU curves are
descriptive scaling results, not a direct speedup measurement.

The plotting scripts in `benches/` default to files in this repository. They
write derived figures under `benches/figures/`; the raw results above remain
unchanged.
