# Server computation by wall-clock stage

The [PNG](server_wall_breakdown.png), [SVG](server_wall_breakdown.svg), and [PDF](server_wall_breakdown.pdf) show measured first-call stage wall times for the warm-proof cases at 10,000 clients, 32 one-bit measurements, and circuit capacity 256. The selected cases have 10, 50, 100, 200, and 256 actual dropouts. The cold zero-dropout proof is omitted.

The heavy panel sums Groth16 proof generation, the remaining proof operation, report aggregation, and aggregate decoding. The light panel sums Groth16 verification, Paillier decryption, the remaining verification operation, and mask generation. These are **active computation times**, not elapsed server-round time: network transfer and waiting for the other server are excluded. Heavy and light panels use seconds and milliseconds respectively.

All segments are derived from recorded wall-clock stage measurements, including the differences labeled "Other." No wall-to-CPU conversion is used. Source: [saved GCP result](../../../bench-results/evaluation-3h-2026-11-29/c256-grid/result.json). Regenerate from the repository root with `uv run --with matplotlib python benches/plot_server_wall_breakdown.py`.
