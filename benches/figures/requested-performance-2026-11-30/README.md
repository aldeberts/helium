# Requested Heli performance graphs

[Download all twelve graphs as a PDF](requested_performance_atlas.pdf). Each graph also has a PNG and an editable SVG.

| # | Graph | PNG | SVG |
| ---: | --- | --- | --- |
| 1 | Light-server CPU vs. dropouts | [PNG](01_light_cpu_vs_dropouts.png) | [SVG](01_light_cpu_vs_dropouts.svg) |
| 2 | Light-server CPU vs. registered clients | [PNG](02_light_cpu_vs_clients.png) | [SVG](02_light_cpu_vs_clients.svg) |
| 3 | Heavy-server CPU vs. dropouts | [PNG](03_heavy_cpu_vs_dropouts.png) | [SVG](03_heavy_cpu_vs_dropouts.svg) |
| 4 | Heavy-server CPU vs. registered clients | [PNG](04_heavy_cpu_vs_clients.png) | [SVG](04_heavy_cpu_vs_clients.svg) |
| 5 | Heavy-to-light communication vs. dropouts | [PNG](05_heavy_to_light_bytes.png) | [SVG](05_heavy_to_light_bytes.svg) |
| 6 | Cold and warm proof generation vs. capacity | [PNG](06_proof_generation.png) | [SVG](06_proof_generation.svg) |
| 7 | SNARK verification vs. capacity | [PNG](07_snark_verification.png) | [SVG](07_snark_verification.svg) |
| 8 | R1CS constraints vs. capacity | [PNG](08_r1cs_constraints.png) | [SVG](08_r1cs_constraints.svg) |
| 9 | R1CS constraints by component | [PNG](09_r1cs_breakdown.png) | [SVG](09_r1cs_breakdown.svg) |
| 10 | Peak prover memory vs. capacity | [PNG](10_peak_prover_memory.png) | [SVG](10_peak_prover_memory.svg) |
| 11 | Light-server computation breakdown | [PNG](11_light_server_breakdown.png) | [SVG](11_light_server_breakdown.svg) |
| 12 | Setup time vs. registered clients | [PNG](12_setup_vs_clients.png) | [SVG](12_setup_vs_clients.svg) |

## Data and limits

- Original Heli data come from the [archived GCP baseline](../../../bench-results/baseline/target-2026-11-29/RESULTS.md), revision `119e970`. Improved circuit data come from the [three-hour GCP evaluation](../../GCP_EVALUATION_3H_2026-11-29.md) and [earlier capacity 16–128 runs](../../../bench-results/improved-groth16-gcp-2026-11-29/), revision `2454ae2`. The original benchmark includes client report processing; the improved CPU sweep uses synthetic server-only work. The curves should not be interpreted as a direct speedup.
- Dropout curves hold 10,000 clients and 32 one-bit measurements fixed. The original series reaches 1,000 dropouts. The improved fixed-capacity series reaches 256; capacity 368 is measured separately for proof scalability.
- Client curves use 10% dropouts at 100 and 1,000 clients for both protocols. At 10,000 clients, the improved point uses 256 dropouts (2.56%) and is marked separately. Its low-client points are cold rounds and the 10,000-client point is warm.
- The communication graph uses original light-server **received** byte counts from the preserved `light.log` files and the improved protocol's request byte field. Both exclude the light-to-heavy response and setup traffic.
- The constraint profile is [saved as JSON](constraint_profile.json). The current circuit was locally synthesized at capacities 1, 4, 8 and 16 for a 10,000-client registry with a full-width constant modulus. Those totals are 15,392, 82,079, 170,995 and 348,827 R1CS constraints. The exact measured slope is 22,229 constraints per added slot. Graph 8 draws larger capacities with a dashed line computed from that slope; they were not locally synthesized. Graph 9 partitions the capacity-16 total into exclusive categories. Range checks are the dominant component.
- Proof and verification graphs use preserved GCP timing. The memory graph shows peak **process** RSS, which includes prover state beyond proof generation alone. Original Heli has no SNARK counterpart.
- The setup graph keeps extension wall time and original Heli setup CPU in separate panels because the baseline did not record equivalent setup wall time. Earlier extension points use an earlier capacity-1 circuit; the improved circuit has one measured capacity-1 setup point at 100,000 clients.
- Graph 11 uses improved verification and decryption medians and original Heli's single key-recovery samples. It compares stage costs across protocols rather than adding them into one protocol total.

Regenerate all figures from the `helium` root with `uv run --with matplotlib python benches/plot_requested_graphs.py`. The plotting script accepts `--baseline-root` and `--output`.
