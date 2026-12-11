# Server CPU breakdown

The [PNG](server_cpu_breakdown.png), [SVG](server_cpu_breakdown.svg), and [PDF](server_cpu_breakdown.pdf) show measured warm per-round CPU at 10,000 clients, 32 one-bit measurements, and a fixed circuit capacity of 256. The selected cases have 10, 50, 100, 200, and 256 actual dropouts. The cold zero-dropout proof is omitted.

Heavy proof operation, report aggregation, and aggregate decoding use the recorded process CPU measurements. The proof operation includes Paillier ciphertext aggregation. Other is the difference from measured heavy-round CPU.

The benchmark records light verification plus decryption as one CPU value. The separate Groth16 and Paillier stage timings are wall time, so their CPU segments in this plot are **estimates**: the measured first-call CPU is divided according to the ratio of the ten-sample median wall times. Mask generation and the light-round total are measured process CPU. Other is the difference from measured light-round CPU; it includes protocol handling and first-call overhead. The chart should not be used as evidence of an independently measured decryption CPU value.

Source: [saved GCP result](../../../bench-results/evaluation-3h-2026-11-29/c256-grid/result.json). Regenerate from the repository root with `uv run --with matplotlib python benches/plot_server_cpu_breakdown.py`.
