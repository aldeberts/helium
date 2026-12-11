# Original Heli versus improved Groth16: benchmark graphs

[Download the eight-page PDF atlas](heli_comparison_atlas.pdf). Each figure is also available as a PNG and an editable SVG.

| Experiment | PNG | SVG |
| --- | --- | --- |
| 1. Dropout scalability | [PNG](01_dropout_scalability.png) | [SVG](01_dropout_scalability.svg) |
| 2. Client scalability | [PNG](02_client_scalability.png) | [SVG](02_client_scalability.svg) |
| 3. Measurement scalability | [PNG](03_measurement_scalability.png) | [SVG](03_measurement_scalability.svg) |
| 4. Measurement bitwidth | [PNG](04_bitwidth_scalability.png) | [SVG](04_bitwidth_scalability.svg) |
| 5. Groth16 scalability | [PNG](05_snark_scalability.png) | [SVG](05_snark_scalability.svg) |
| 6. Setup and storage | [PNG](06_setup_scalability.png) | [SVG](06_setup_scalability.svg) |
| 7. Dropout computation breakdown | [PNG](07_dropout_breakdown.png) | [SVG](07_dropout_breakdown.svg) |
| 8. Aggregation latency scopes | [PNG](08_end_to_end_scopes.png) | [SVG](08_end_to_end_scopes.svg) |

## Sources and interpretation

- Original Heli: [archived GCP baseline](../../../bench-results/baseline/target-2026-11-29/RESULTS.md), commit `119e970`. Original timings include client report creation, verification, and ingestion where applicable.
- Improved circuit: [three-hour GCP evaluation](../../GCP_EVALUATION_3H_2026-11-29.md) and the earlier [capacity 16–128 results](../../../bench-results/improved-groth16-gcp-2026-11-29/). Modified round timings use a synthetic server-only path and omit client report work.
- The fixed-capacity improved dropout series reaches 256 dropouts of 10,000 clients. A separate capacity-368 point appears in the SNARK scalability graph. Original Heli reaches 1,000 dropouts in the comparable dropout series.
- Measurement and bitwidth series use 1,000 dropouts for original Heli and 256 for the improved circuit. The client series has matched 10% dropout points at 100 and 1,000 clients; its 10,000-client improved point uses 256 dropouts (2.56%).
- The end-to-end plot separates original client-to-result latency from modified server-only latency. These are different workloads, so the graphs do not claim a speedup.
- Original Heli has no Groth16 proof or setup. Storage in the setup graph distinguishes original heavy-server state from *additional* extension state.

Regenerate with `uv run --with matplotlib python benches/plot_heli_comparison.py` from the `helium` repository. The script accepts `--baseline-root` and `--output` to override its defaults.
