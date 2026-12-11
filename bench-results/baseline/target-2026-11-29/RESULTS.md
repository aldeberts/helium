# Original Heli: full target baseline on GCP

Run on 2026-11-29 using original Heli revision `119e970403aed007b2bd1202e65bcf772e3de8c5` in project `cs152-team13`, zone `us-central1-a`. The heavy VM was `n2-highmem-8`; the light VM was `n2-highmem-4`. Both baseline VMs were stopped after the experiments.

These are single exploratory samples. The simulated client shares the heavy VM; its CPU is excluded from server CPU counters, though it may contend for resources. Light and heavy CPU are sampled around the round. Client-observed aggregation latency includes report submission and result delivery. Server-to-server bytes exclude client traffic and one-time setup. Each experiment also includes pilot rows in its CSV.

## 1. Dropout scalability: 10,000 clients, 32 measurements, 1 bit

| Dropouts | Light CPU (core-ms) | Heavy CPU (core-s) | Recovery (ms) | Bytes | Latency (s) |
| --- | --- | --- | --- | --- | --- |
| 0 | 12.069 | 99.18 | 0.000747 | 1073 | 13.10 |
| 10 | 12.118 | 98.83 | 0.002200 | 1103 | 13.05 |
| 50 | 11.961 | 98.20 | 0.003936 | 1223 | 12.97 |
| 100 | 13.185 | 97.59 | 0.002961 | 1373 | 12.97 |
| 200 | 12.498 | 96.54 | 0.004203 | 1673 | 12.86 |
| 500 | 13.134 | 93.95 | 0.008368 | 2573 | 12.62 |
| 1000 | 12.630 | 89.08 | 0.014941 | 4073 | 11.78 |

Light-server round CPU was 12.0–13.2 core-ms across 0–1,000 dropouts. Original key recovery itself rose from 0.000747 ms to 0.014941 ms in these single samples. Protocol traffic increased with the dropout list.

## 2. Client scalability: 10% dropouts, 1 measurement, 1 bit

| Clients | Dropouts | Light CPU (core-ms) | Heavy CPU (core-s) | Bytes | Latency (s) |
| --- | --- | --- | --- | --- | --- |
| 100 | 10 | 3.674 | 0.03 | 111 | 0.06 |
| 1,000 | 100 | 3.425 | 0.40 | 381 | 0.11 |
| 10,000 | 1,000 | 2.143 | 3.64 | 3081 | 0.53 |
| 100,000 | 10,000 | 5.341 | 35.53 | 30081 | 5.01 |
| 1,000,000 | 100,000 | 26.078 | 420.43 | 300081 | 54.69 |

## 3. Measurement scalability: 10,000 clients, 1,000 dropouts, 1 bit

| Measurements | Light CPU (core-ms) | Heavy CPU (core-s) | Bytes | Latency (s) | Heavy peak (MB) |
| --- | --- | --- | --- | --- | --- |
| 1 | 2.473 | 4.18 | 3081 | 0.61 | 49.6 |
| 8 | 5.434 | 23.00 | 3305 | 3.09 | 220.8 |
| 32 | 11.531 | 90.42 | 4073 | 11.95 | 760.7 |
| 128 | 35.017 | 354.17 | 7145 | 46.75 | 3,205.9 |
| 512 | 127.273 | 1,405.97 | 19433 | 186.45 | 12,199.5 |

## 4. Bitwidth scalability: 10,000 clients, 1,000 dropouts, 1 measurement

| Bits | Light CPU (core-ms) | Heavy CPU (core-s) | Bytes | Latency (s) |
| --- | --- | --- | --- | --- |
| 1 | 4.133 | 4.17 | 3081 | 0.61 |
| 2 | 4.346 | 7.22 | 3081 | 1.01 |
| 4 | 4.154 | 8.10 | 3081 | 1.12 |
| 8 | 4.493 | 9.55 | 3081 | 1.32 |
| 16 | 4.315 | 12.10 | 3081 | 1.88 |

## 5. SNARK scalability

Not applicable to original Heli: it has no SNARK circuit, proof, verifier, or circuit dropout capacity. No baseline SNARK cases were run.

## 6. Setup scalability: original server CPU and storage

| Clients | Heavy setup CPU (core-s) | Light setup CPU (core-ms) | Heavy storage (MB) | Light storage (MB) |
| --- | --- | --- | --- | --- |
| 100 | 0.016 | 4.633 | 0.003 | 0.000243 |
| 1,000 | 0.080 | 4.511 | 0.032 | 0.000243 |
| 10,000 | 0.760 | 10.000 | 0.320 | 0.000243 |
| 100,000 | 7.503 | 20.000 | 3.200 | 0.000243 |
| 1,000,000 | 79.380 | 130.000 | 32.000 | 0.000243 |

Original Heli has no Paillier encryption, Merkle tree construction, SNARK setup, or additional extension storage. Their CSV fields are null, meaning inapplicable.

## 7. Dropout computation breakdown: original key recovery

| Dropouts | Recovery (ms) | Light round CPU (core-ms) | Heavy round CPU (core-s) |
| --- | --- | --- | --- |
| 0 | 0.000476 | 2.612 | 3.82 |
| 1 | 0.002630 | 4.378 | 3.83 |
| 10 | 0.002891 | 2.475 | 3.84 |
| 100 | 0.003301 | 2.542 | 3.79 |
| 1000 | 0.013038 | 4.074 | 3.45 |

Paillier aggregation/decryption and SNARK proving/verification do not exist in the baseline; their CSV fields are null. The recovery times are very short single samples and should not be treated as precise scaling estimates.

## 8. End-to-end performance: 32 one-bit measurements, 10% dropouts

| Clients | Dropouts | Latency (s) | Light CPU (core-ms) | Heavy CPU (core-s) | Bytes |
| --- | --- | --- | --- | --- | --- |
| 1,000 | 100 | 1.41 | 7.595 | 8.72 | 1373 |
| 10,000 | 1,000 | 11.92 | 12.094 | 90.24 | 4073 |
| 100,000 | 10,000 | 115.71 | 54.579 | 902.27 | 31073 |

## Raw results

Each experiment directory contains `plan.json`, `index.csv`, and per-step configuration, logs, and `result.json`. The profiles are `dropout`, `clients`, `measurements`, `bitwidth`, `setup`, `breakdown`, and `end-to-end`. The original Heli measurements here should be compared with modified Heli only when client count, dropout count, measurement count, bitwidth, and measured work match. The modified experiments previously saved under the sibling `helium` repository use a server-only synthetic workload for some cases, so latency and server CPU are not directly comparable to these full client-submission rounds.

