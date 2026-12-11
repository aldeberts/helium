# Heli dropout extension: three-hour GCP evaluation

## Method

The heavy server ran on an n2-highmem-8 VM (8 vCPUs, 64 GiB) and the
light server on an n2-highmem-4 VM (4 vCPUs, 32 GiB), in project
`cs152-team13`, zone `us-central1-a`. Both ran the 2048-bit Paillier,
Groth16, and original Heli aggregation-only encryption implementation.
The production circuit was commit `2454ae2a47b407a67c1274bdf87b55527a89bb81`;
the benchmark harness had uncommitted case-grid and reporting changes.
The benchmark reuses one circuit setup and prover across case-grid
points, so the first proof is cold and later proofs are warm. Per-case
CPU means user plus system time across all process threads. Peak memory
is `/usr/bin/time -v` maximum resident set size. Each grid point has
one proof sample and ten verification repetitions, so proof times are
observations rather than confidence intervals. Server communication
counts Heli request and response messages, excluding benchmark control
messages and client reports.

The original Heli comparison executes its PRF dropout recovery and
aggregation-only mask on the same light VM for each case. Original Heli
server communication is estimated from its three-byte packed dropout
indices and the measured mask-response size. Heavy report aggregation
and aggregate decoding are common to both paths in the server-work
cases. This is a server-only comparison; client report generation,
verification, and network ingestion are outside the harness. Earlier
original Heli evaluation data remain in `artifact-eval/data`, and
earlier GCP results remain in `bench-results/experiments`.
The common heavy-server aggregation and decode CPU provides the
proof-free original Heli server-work baseline, excluding client report
verification and request preparation.

## 1. Dropout scalability

The fixed-capacity run used 10,000 clients, capacity 256, 32 binary
measurements, and ten verification repetitions per case. The requested
capacity 1,000 and 500/1,000-dropout points were not attempted because
the measured memory slope projects beyond the light VM's limit. CPU
figures below are per-round process CPU, not wall
time. The 0-dropout proof is cold; later proofs are warm.

| Dropouts | Light CPU ms | Original Heli light CPU ms | Heavy CPU core-s | SNARK proof s | Verify + decrypt median ms | Heli server bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 22.37 | 3.38 | 6,371.78 | 1,945.22 | 6.93 | 1,277 |
| 10 | 20.82 | 3.08 | 458.68 | 73.68 | 10.12 | 1,788 |
| 50 | 14.77 | 3.20 | 459.53 | 73.77 | 10.09 | 1,788 |
| 100 | 14.79 | 3.57 | 464.08 | 73.69 | 10.13 | 1,788 |
| 200 | 14.83 | 3.28 | 480.13 | 75.50 | 10.12 | 1,788 |
| 256 | 14.92 | 3.65 | 486.72 | 76.81 | 10.17 | 1,788 |

The nonempty proof and round communication are fixed at 192 and 1,788 bytes,
respectively, across this dropout range. The original packed-list
request grows by three bytes per dropout. The original baseline column
times PRF recovery plus mask generation; the extension's light CPU
also includes protocol handling. This is evidence of constant
dropout-dependent light-side work through 256 selected clients, not a
measurement at the requested 10% dropout rate.
At 32 measurements, the modeled original Heli round sends
`1,073 + 3d` bytes; the extension sends 1,788 bytes for nonempty
dropout sets, so its per-round communication becomes smaller at
239 or more dropouts.
The proof-free original Heli heavy aggregation-plus-decode CPU ranged
from 124 to 190 core-ms across these 32-measurement cases.

Source: [capacity-256 raw results](../bench-results/evaluation-3h-2026-11-29/c256-grid/).

## 2. Client scalability

The exact 10% dropout point on the improved circuit reached 1,000
clients. At 10,000 clients, the largest measured
dropout set is 256 (2.56%). The requested 10% circuits at 10,000,
100,000, and 1,000,000 clients were not run on these VMs.

| Clients | Dropouts | Capacity | Measurements | Light CPU ms | Original Heli light CPU ms | Heavy CPU core-s | Server bytes | Basis |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 100 | 10 | 10 | 1 | 18.02 | 0.06 | 217.88 | 796 | improved, cold |
| 100 | 10 | 10 | 32 | 14.69 | 2.84 | 17.27 | 1,788 | improved, warm |
| 1,000 | 100 | 100 | 1 | 17.68 | 0.08 | 2,569.11 | 796 | improved, cold |
| 1,000 | 100 | 100 | 32 | 14.68 | 3.31 | 199.25 | 1,788 | improved, warm |
| 10,000 | 256 | 256 | 32 | 14.92 | 3.65 | 486.72 | 1,788 | improved, warm; 2.56% |

The [original Heli saved 10%-dropout table](../artifact-eval/data/dropout_10.csv)
also covers 100 through 1,000,000 clients. Those preexisting values
were not measured on these GCP VMs and should not be compared
numerically with the new runs.

Sources: [100-client raw results](../bench-results/evaluation-3h-2026-11-29/n100-c10/)
and [1,000-client raw results](../bench-results/evaluation-3h-2026-11-29/n1000-c100/).

## 3. Measurement scalability

At 10,000 clients, 256 dropouts, and bitwidth 1:

| Measurements | Light CPU ms | Original Heli light CPU ms | Heavy CPU core-s | Report aggregation ms | Aggregate decode ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 10.66 | 0.05 | 485.45 | 2.04 | 41.01 |
| 8 | 12.29 | 0.99 | 486.38 | 18.77 | 38.79 |
| 32 | 14.92 | 3.65 | 486.72 | 68.90 | 67.20 |
| 128 | 25.03 | 10.02 | 474.90 | 252.96 | 165.04 |
| 512 | 64.73 | 47.34 | 476.59 | 979.07 | 561.81 |

The proof-free original Heli heavy aggregation-plus-decode CPU for
these five rows was 43.05, 57.57, 136.10, 417.96, and 1,540.67
core-ms, respectively. It excludes client ingestion and verification.

These are server-only measurements. The requested 1,000-dropout
setting was unavailable at this circuit capacity.

## 4. Measurement bitwidth scalability

At 10,000 clients, 256 dropouts, and one measurement:

| Bits | Light CPU ms | Original Heli light CPU ms | Heavy CPU core-s | Aggregate decode ms |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 10.66 | 0.05 | 485.45 | 41.01 |
| 2 | 10.66 | 0.05 | 475.06 | 41.59 |
| 4 | 10.74 | 0.06 | 479.51 | 40.18 |
| 8 | 10.76 | 0.05 | 475.67 | 56.39 |
| 16 | 10.65 | 0.05 | 476.23 | 277.68 |

The corresponding proof-free heavy aggregation-plus-decode CPU was
43.05, 43.68, 42.28, 58.45, and 279.75 core-ms.

The bitwidth changes Heli's aggregate discrete-log bound. It does not
change the fixed dropout circuit.

## 5. SNARK scalability

All points use 10,000 registered clients and the improved Groth16
circuit. The 1/4/32/64/128/368 points use two proofs for the same actual
dropout count. The capacity-16 and capacity-256 cold proofs used zero
dropouts, followed by warm proofs at their respective capacities. Verification
is Groth16 alone, excluding Paillier decryption. Memory is peak RSS
across the complete run.

| Capacity | Setup s | First proof s | Warm proof s | SNARK verify median ms | Heavy peak GB | Light peak GB | Proving key MB | Proof bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1.09 | 4.83 | 0.29 | 5.90 | 0.06 | 0.06 | 4.4 | 192 |
| 4 | 6.13 | 26.41 | 1.39 | 5.93 | 0.40 | 0.32 | 25.9 | 192 |
| 16 | 24.30 | 120.57 | 5.93 | 5.96 | 1.82 | 1.70 | 108.4 | 192 |
| 32 | 47.10 | 223.68 | 10.62 | 5.94 | 3.33 | 2.76 | 218.5 | 192 |
| 64 | 96.93 | 447.79 | 19.65 | 6.05 | 6.70 | 5.57 | 438.6 | 192 |
| 128 | 164.35 | 892.29 | 35.31 | 5.92 | 13.40 | 11.17 | 878.8 | 192 |
| 256 | 358.82 | 1,945.22 | 76.81 | 5.97 | 26.85 | 22.38 | 1,759.3 | 192 |
| 368 | 482.03 | 2,401.10 | 83.95 | 5.90 | 37.79 | 32.20 | 2,353.5 | 192 |

The raw files for 16–128 are in
[improved Groth16 results](../bench-results/improved-groth16-gcp-2026-11-29/),
and the [capacity-1](../bench-results/evaluation-3h-2026-11-29/c1/),
[capacity-4](../bench-results/evaluation-3h-2026-11-29/c4/),
[capacity-256](../bench-results/evaluation-3h-2026-11-29/c256-grid/)
and [capacity-368](../bench-results/evaluation-3h-2026-11-29/c368/)
files are in the new evaluation directory. At capacity 368, actual
dropouts equaled capacity, the warm proof used 521.21 core-s, and
verification plus Paillier decryption had a 10.07 ms median. The
light-side peak of 32.20 GB left little headroom on its 32 GiB VM.

## 6. Setup scalability

The earlier preserved capacity-1 GCP setup runs cover the complete
requested client range. The improved circuit was not yet deployed for
those runs; a new improved-circuit point at 100,000 clients is shown
separately. All times are seconds and state sizes are decimal MB.
These are extension-specific setup costs; original Heli has no
Paillier, Merkle registry, or Groth16 setup stage.

| Clients | Circuit | Paillier key generation | Groth16 setup | Key encryption | Merkle tree | Heavy additional state |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 100 | earlier | 0.08 | 5.06 | 0.21 | 0.06 | 25.57 |
| 1,000 | earlier | 0.05 | 5.16 | 2.09 | 0.55 | 26.43 |
| 10,000 | earlier | 0.11 | 5.14 | 20.77 | 6.05 | 31.63 |
| 100,000 | earlier | 0.04 | 5.37 | 209.34 | 57.52 | 78.82 |
| 100,000 | improved | 0.05 | 1.17 | 208.34 | 34.08 | 56.64 |
| 1,000,000 | earlier | 0.04 | 5.61 | 2,104.15 | 561.49 | 547.21 |

Serialized additional light-server state was about 0.0024 MB in the
earlier runs and 0.0017 MB in the new 100,000-client run. The
heavy-server column includes encrypted key records and the capacity-1
proving key.

Sources: [preserved setup results](../bench-results/experiments/setup/)
and [improved 100,000-client setup](../bench-results/evaluation-3h-2026-11-29/setup-n100k/).

## 7. Dropout computation breakdown

At 10,000 clients, capacity 256, and 32 binary measurements:

| Dropouts | Original PRF recovery ms | Paillier aggregation ms | Paillier decrypt ms | SNARK prove s | SNARK verify ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 (cold) | 0.00044 | 2.99 | 4.14 | 1,945.22 | 2.80 |
| 10 | 0.00270 | 2.47 | 4.16 | 73.68 | 5.96 |
| 50 | 0.00153 | 0.37 | 4.16 | 73.77 | 5.93 |
| 100 | 0.00216 | 0.36 | 4.17 | 73.69 | 5.95 |
| 200 | 0.00314 | 0.54 | 4.15 | 75.50 | 5.95 |
| 256 | 0.00368 | 0.62 | 4.18 | 76.81 | 5.97 |

Verification and decryption columns are medians of ten samples. The
Paillier aggregation and proving columns are one sample per case.
The requested one-dropout point was measured in a separate fixed-capacity
16 run with 32 measurements: original PRF recovery took 0.00077 ms,
warm SNARK proving 5.64 s, Groth16 verification 5.91 ms, and Paillier
decryption 4.16 ms. Its light CPU was 14.70 core-ms versus 2.96
core-ms for the original Heli light path. At the same capacity, light
CPU was 18.55, 14.39, and 14.59 core-ms at 0, 10, and 16 dropouts.
The zero-dropout proof in that run was cold. See the
[capacity-16 breakdown](../bench-results/evaluation-3h-2026-11-29/c16-grid/).

## 8. End-to-end server performance

At 100 clients, 10 dropouts, and 32 binary measurements, the warm
server round took 3.05 s. Light CPU was 14.69 core-ms versus 2.84
core-ms for the original Heli light path. Heavy CPU was 17.27 core-s
versus 6.32 core-ms for the original Heli aggregation-plus-decode
stage. Communication was 1,788 bytes.

At 1,000 clients, 100 dropouts, and 32 binary measurements, the warm
server round took 34.59 s. The light VM used 14.68 core-ms versus
3.31 core-ms for the original Heli PRF recovery and mask path. The
heavy VM used 199.25 core-s; the Heli request plus response was
1,788 bytes. Its one-measurement cold round took 776.96 s. The 32-input
run is the directly measured 10%-dropout end-to-end **server** point.
The proof-free original Heli heavy aggregation-plus-decode stage used
26.79 core-ms in the same 32-measurement case.

At 10,000 clients, 256 dropouts, 32 binary measurements, the measured
server round took 80.87 s after setup, including proof generation,
verification, mask transfer, synthetic report aggregation, and aggregate
decoding. The light VM used 14.92 core-ms, the heavy VM used 486.72
core-s, and the Heli request plus mask response totaled 1,788 bytes.
This is a server-only round, not client-to-result latency.
The corresponding proof-free original Heli heavy stage used 136.10
core-ms.

## Coverage and limits

The requested target configurations remain the reference plan in
`benches/experiments.py`. The fixed-capacity dropout sweep reached
2.56% at 10,000 clients, while the client and server-round sweeps
reached an exact 10% at 1,000 clients. All requested measurement counts
and bitwidths ran at the reduced 256-dropout setting. The preserved
capacity-1 setup series covers the complete 100-to-1,000,000-client
range. The 10%-dropout runs at 10,000 clients or more, and the
1,024-capacity SNARK point, were not run.

| Experiment | Completed coverage | Unreached target |
| --- | --- | --- |
| Dropouts | 0, 10, 50, 100, 200, 256 at fixed capacity 256; 368 at capacity 368 | 500 and 1,000 at capacity 1,000 |
| Clients | 100 and 1,000 at exactly 10%; 10,000 at 2.56% | 10,000–1,000,000 at 10% |
| Measurements | 1, 8, 32, 128, 512 at 10,000 clients | Requested 1,000-dropout setting |
| Bitwidth | 1, 2, 4, 8, 16 at 10,000 clients | Requested 1,000-dropout setting |
| SNARK | Capacities 1, 4, 16, 32, 64, 128, 256, 368 | 1,024 |
| Setup | 100–1,000,000 clients in preserved capacity-1 runs; improved-circuit repeat at 100,000 | New-revision repeat at 1,000,000 |
| Breakdown | 0, 10, 100 at capacity 256; 1 at capacity 16 | 1,000 at fixed capacity 1,000 |
| Server round | 1,000 clients at 10%; 10,000 at 2.56% | 10,000 and 100,000 at 10% |

The largest completed proof used capacity 368 and 368 actual dropouts
at 10,000 clients (3.68%). Its 32.20 GB light-side peak was close to
the VM's physical memory, so larger capacities were not launched in
the remaining three-hour window.

Capacity 256 used 22.38 GB peak light-side RSS and 26.85 GB heavy-side
RSS. Linear extrapolation to capacity 1,000 gives roughly 87 GB light
and 105 GB heavy, above these VMs' 32 and 64 GiB memory sizes. That is
an estimate, not a measured capacity-1,000 failure. Existing result
files were retained verbatim. The new runs completed within about
2 hours 55 minutes of wall time; both GCP VMs were confirmed
`TERMINATED` afterward.
