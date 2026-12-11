# Unmodified Heli matched baseline results

Run on 2026-11-29 in GCP project `cs152-team13`, `us-central1-a`, using `heli-baseline-heavy` (`n2-highmem-8`) and `heli-baseline-light` (`n2-highmem-4`). Both VMs were stopped after the run. Source revision: `119e970403aed007b2bd1202e65bcf772e3de8c5`.

The runner matched all **18 distinct original-protocol workloads** from the completed modified-version dropout, client, measurement, bitwidth, and end-to-end experiments in [`RESULTS.md`](../../../../helium/bench-results/experiments/RESULTS.md). Duplicated workloads were run once; each row’s `sources` field in [`matched/index.csv`](matched/index.csv) lists the source cases. The modified-only SNARK, Paillier setup, and extension breakdown cases were excluded as requested.

Each point is one exploratory sample. Original Heli runs a simulated client on the heavy VM, plus the aggregator and decryptor on separate VMs. Client CPU is excluded from server CPU, but client activity can contend with the heavy server. Light/heavy CPU below is sampled around the aggregate round; `total_*_cpu_*` in the raw JSON includes setup. Light and heavy server wall times are also in the raw JSON and CSV. Protocol bytes are the decryptor’s per-round sent plus received bytes. Aggregate latency includes client report submission and result delivery. The modified report’s synthetic server path excludes client generation, verification, and ingestion, so these latency and CPU values are **not a like-for-like speedup comparison**. Original Heli has no SNARK capacity, Paillier stage, or serialized SNARK proof; those fields are null in the raw results.

## 10,000-client dropout sweep

| Dropouts | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Aggregate latency (s) | Peak heavy memory (MB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 2.588 | 4.640 | 81 | 0.665 | 52.0 |
| 1 | 2.436 | 4.670 | 84 | 0.669 | 51.9 |
| 10 | 2.630 | 4.640 | 111 | 0.670 | 52.6 |
| 16 | 3.515 | 4.620 | 129 | 0.664 | 52.3 |

Original dropout-key recovery (ms): 0 dropouts = 0.000502, 1 dropouts = 0.002085, 10 dropouts = 0.002958, 16 dropouts = 0.002177. These microsecond-scale single samples are noisy.

## Client count at 10% dropouts

| Clients | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Aggregate latency (s) | Peak heavy memory (MB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 3.758 | 0.040 | 111 | 0.062 | 8.8 |
| 1,000 | 3.774 | 0.424 | 381 | 0.110 | 23.6 |

The 100-client, one-dropout pilot is step 2; the 1,000-client target is step 5. The modified report did not run larger client-count targets.

## Measurement bitwidth at 10,000 clients and one dropout

| Bits | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Aggregate latency (s) | Peak heavy memory (MB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2.436 | 4.670 | 84 | 0.669 | 51.9 |
| 2 | 4.463 | 7.980 | 84 | 1.104 | 52.7 |
| 4 | 4.718 | 9.040 | 84 | 1.248 | 55.8 |
| 8 | 4.402 | 10.720 | 84 | 1.470 | 57.1 |
| 16 | 5.001 | 13.610 | 84 | 2.087 | 60.1 |

## Measurements per client at 10,000 clients and one dropout

| Measurements | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Aggregate latency (s) | Peak heavy memory (MB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2.436 | 4.670 | 84 | 0.669 | 51.9 |
| 8 | 5.922 | 25.650 | 308 | 3.435 | 226.5 |
| 32 | 12.194 | 99.020 | 1,076 | 13.064 | 795.2 |
| 128 | 36.665 | 388.510 | 4,148 | 51.161 | 3,150.6 |
| 512 | 133.614 | 1546.750 | 16,436 | 205.212 | 12,571.4 |

## Completed 32-measurement server-path inputs

| Clients | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Aggregate latency (s) | Peak heavy memory (MB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 7.596 | 0.730 | 1,076 | 0.630 | 53.3 |
| 1,000 | 7.259 | 8.570 | 1,373 | 1.392 | 460.5 |

These last two rows use one dropout at 100 clients and 100 dropouts at 1,000 clients, exactly as in the modified raw cases. No larger end-to-end server-path target was completed there.

## Files

- [`matched/index.csv`](matched/index.csv): all 18 rows and source-case mappings.
- `matched/step-NN/`: config, raw client/server logs, and `result.json` for each row.
- The earlier setup-inclusive trial remains under `../matched/`; this report uses the round-only rerun.
