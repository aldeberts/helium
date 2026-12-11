# Nine Heli scalability graphs

[Download the nine-page PDF atlas](nine_scalability_graphs.pdf). Each figure is also available as PNG and SVG.

| # | Graph | PNG | SVG |
| ---: | --- | --- | --- |
| 1 | Light-server CPU vs. dropout percentage | [PNG](01_light_cpu_vs_dropout_percent.png) | [SVG](01_light_cpu_vs_dropout_percent.svg) |
| 2 | Heavy-server CPU vs. dropout percentage | [PNG](02_heavy_cpu_vs_dropout_percent.png) | [SVG](02_heavy_cpu_vs_dropout_percent.svg) |
| 3 | Server-to-server bytes vs. dropout percentage | [PNG](03_bytes_vs_dropout_percent.png) | [SVG](03_bytes_vs_dropout_percent.svg) |
| 4 | Light-server CPU vs. clients | [PNG](04_light_cpu_vs_clients.png) | [SVG](04_light_cpu_vs_clients.svg) |
| 5 | Heavy-server CPU vs. clients | [PNG](05_heavy_cpu_vs_clients.png) | [SVG](05_heavy_cpu_vs_clients.svg) |
| 6 | Server-to-server bytes vs. clients | [PNG](06_bytes_vs_clients.png) | [SVG](06_bytes_vs_clients.svg) |
| 7 | Light-server CPU vs. measurements | [PNG](07_light_cpu_vs_measurements.png) | [SVG](07_light_cpu_vs_measurements.svg) |
| 8 | Heavy-server CPU vs. measurements | [PNG](08_heavy_cpu_vs_measurements.png) | [SVG](08_heavy_cpu_vs_measurements.svg) |
| 9 | Server-to-server bytes vs. measurements | [PNG](09_bytes_vs_measurements.png) | [SVG](09_bytes_vs_measurements.svg) |

## Measurement coverage

- Original Heli was rerun on its existing `n2-highmem-8` heavy and `n2-highmem-4` light GCP VMs at [the fixed-capacity manifest](../../../bench-results/fair-baseline-manifest-2026-11-30/manifest.json). The prior baseline and improved results were preserved. The baseline runner is [fair_original_baseline.py](../../fair_original_baseline.py).
- Graphs 1–3 hold 10,000 clients, 32 binary measurements, circuit capacity 256, and participation threshold 9,744. The paired warm improved points cover 10–256 actual dropouts (0.1%–2.56%). A warm modified CPU point at zero dropouts and points at 5% and 10% were not measured. Graph 1 replaces the first verification CPU observation in each saved light-round sample with the median of its nine subsequent verification repetitions. The 0.1% point changes from 20.823 to about 14.55 core-ms; the raw data are retained.
- Graphs 4–6 hold 10% dropouts and 32 binary measurements. Both versions have measured warm points at 100 and 1,000 clients. New matched points at 200, 500, and 2,000 clients are stored under [the December 9 additions](../../../bench-results/nine-scalability-additions-2026-12-09/). The improved 10,000-client run uses 256 dropouts (2.56%), so it is excluded from the 10% client graphs.
- Graphs 7–9 hold 10,000 clients, **256 dropouts (2.56%)**, circuit capacity 256, and one-bit measurements. The 1, 8, 32, 128, and 512 measurement points now include both the original and improved implementations. This uses the already measured improved circuit rather than extrapolating an unrun capacity-1,000 circuit.

## Comparison limits

- Both revisions use release builds with `opt-level=3` and thin LTO on the same GCP VM types. The original rerun holds the threshold fixed while dropout counts vary. The original execution includes client report submission, verification, and aggregation. The saved modified execution uses synthetic server work, so CPU curves are different workloads and should not be used to calculate a speedup.
- The saved modified harness selects the first `d` client IDs; original Heli's simulator selects the last `d` IDs. Client report values were generated independently. Thus the exact dropout-set and measurement-value matching requirements are not met by the preserved improved data. Matching only the counts and bitwidth does not repair this.
- Original Heli was measured twice at each of the 19 November manifest configurations; added client points are rerun with the same two-repetition rule. Its graphs show the median and observed range. Modified CPU points each have one proof sample; the light-CPU adjustment uses repeated verification timings, not repeated full rounds. Warm modified points are used; original Heli has no SNARK proof.
- Communication is the actual serialized request plus response between servers for both implementations, excluding client traffic and setup. It includes the modified proof and aggregate ciphertext.

Regenerate from the `helium` root with `uv run --with matplotlib python benches/plot_nine_scalability_graphs.py`. Original-run raw results are under [fair-baseline-rerun-2026-11-30](../../../bench-results/fair-baseline-rerun-2026-11-30/) and the December additions; saved modified results are under [evaluation-3h-2026-11-29](../../../bench-results/evaluation-3h-2026-11-29/) and the December additions.
