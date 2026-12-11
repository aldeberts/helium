# Two-VM Heli dropout benchmark results

Run on 2026-11-29 in GCP project `cs152-team13`, zone `us-central1-a`.
The heavy VM was `n2-highmem-8` (8 vCPUs, 64 GiB); the light VM was
`n2-highmem-4` (4 vCPUs, 32 GiB). Both VMs were stopped after the runs.
Each online point has one proof and one verification sample. These are
exploratory measurements, not confidence intervals.

The online workload runs the heavy and light servers on separate VMs. The
optional server-work path includes light Heli mask generation and heavy
synthetic report aggregation and aggregate decoding. It does not include
client encryption, client proof verification, or client report ingestion.
`server_communication_bytes` is the protocol request plus response per round;
it excludes setup transfer. `heavy_cpu_core_s` and `light_cpu_core_ms` are
per-round process CPU time across all threads. Every raw run has `result.json`,
`cases.csv`, `heavy.log`, and `light.log`. [all_cases.csv](all_cases.csv)
consolidates the online rows; the named profile `index.csv` files retain
target and pilot labels.

## 1. Dropout scalability

The requested 10,000-client, capacity-1,000 sweep was not run because the
measured capacity trend predicts light setup memory above the 32 GiB VM.
A reduced sweep used 10,000 clients and fixed capacity 16:

| Dropouts | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Proof (s) |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 17.7 | 1,261 | 285 | 365.8 |
| 1 | 19.9 | 1,260 | 796 | 364.7 |
| 10 | 25.2 | 1,264 | 796 | 365.3 |
| 16 | 21.2 | 1,263 | 796 | 365.4 |

The zero-dropout aggregate serializes to 9 bytes, versus 520 bytes for the
nonempty cases; the Groth16 proof is 192 bytes in every case. Raw data:
[scaled-dropout-c16/cases.csv](scaled-dropout-c16/cases.csv).

## 2. Client scalability

The requested 10% dropout target completed through 1,000 clients:

| Clients | Capacity / dropouts | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Proof (s) | Peak prover (GB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 10 | 20.3 | 704 | 796 | 207.3 | 2.49 |
| 1,000 | 100 | 23.5 | 6,704 | 796 | 1,993.1 | 23.94 |

The 10,000-, 100,000-, and 1,000,000-client online targets require capacities
1,000, 10,000, and 100,000 and were not run on this VM pair. The registration
setup sweep below did reach one million clients. Raw data:
[clients/index.csv](clients/index.csv).

## 3. Measurement scalability

The requested 10,000-client, 1,000-dropout target could not use its capacity-
1,000 circuit here. The reduced comparison keeps 10,000 clients but uses
capacity 1 and one dropout:

| Measurements/client | Light CPU (core-ms) | Heavy CPU (core-s) | Mask (ms) | Report aggregation (ms) | Decode (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20.2 | 79.9 | 1.1 | 2.8 | 1.1 |
| 8 | 22.1 | 89.5 | 1.7 | 15.8 | 6.5 |
| 32 | 24.3 | 81.3 | 1.7 | 59.7 | 18.4 |
| 128 | 34.1 | 80.7 | 3.7 | 236.6 | 71.9 |
| 512 | 76.0 | 91.0 | 13.0 | 1,004.1 | 360.9 |

Raw cases: `scaled-measurements/m{1,8,32,128,512}/cases.csv`.

## 4. Measurement bitwidth scalability

The reduced comparison keeps 10,000 clients, one measurement, capacity 1,
and one dropout:

| Bits | Light CPU (core-ms) | Heavy CPU (core-s) | Aggregate decode (ms) | Protocol bytes |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 20.5 | 79.3 | 0.8 | 796 |
| 2 | 20.6 | 89.0 | 2.2 | 796 |
| 4 | 20.4 | 88.8 | 3.1 | 796 |
| 8 | 20.2 | 89.2 | 19.2 | 796 |
| 16 | 20.4 | 89.1 | 236.9 | 796 |

The requested capacity-1,000, 1,000-dropout target was not run. Raw cases:
`scaled-bitwidth/b{1,2,4,8,16}/cases.csv`.

## 5. SNARK scalability

Requested targets completed through capacity 64 with 10,000 clients and
actual dropouts equal to capacity:

| Capacity | Proof (s) | Verification (ms) | Proof size (bytes) | Peak prover (GB) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 26.2 | 13.0 | 192 | 0.31 |
| 4 | 94.4 | 13.1 | 192 | 1.12 |
| 16 | 339.4 | 12.8 | 192 | 4.05 |
| 64 | 1,451.9 | 17.7 | 192 | 16.36 |

Capacities 256 and 1,024 were gated. The separate capacity-100 client case
used 15.2 million KiB peak light RSS (about 15.6 GB) and 23.94 GB peak
prover RSS. The observed growth projects capacity 256 beyond the light VM's
32 GiB memory; capacity 1,024 is much larger. This is a feasibility estimate,
not a measured capacity-256 failure. Raw data: [snark/index.csv](snark/index.csv).

## 6. Setup scalability

All requested client counts completed with capacity 1 and no online proof:

| Clients | Paillier encryption (s) | Merkle construction (s) | SNARK setup (s) | Heavy extra storage (MB) |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 0.21 | 0.06 | 5.06 | 25.6 |
| 1,000 | 2.09 | 0.55 | 5.16 | 26.4 |
| 10,000 | 20.77 | 6.05 | 5.14 | 31.6 |
| 100,000 | 209.34 | 57.52 | 5.37 | 78.8 |
| 1,000,000 | 2,104.15 | 561.49 | 5.61 | 547.2 |

The light's serialized extra dropout state was about 0.0024 MB in these
cases; the heavy storage estimate includes the proving key and encrypted
registry. Raw data: [setup/index.csv](setup/index.csv).

## 7. Dropout computation breakdown

The reduced fixed-capacity-16 sweep measures each stage at 10,000 clients:

| Dropouts | Original recovery (ms) | Paillier aggregation (ms) | Paillier decrypt (ms) | SNARK prove (s) | SNARK verify (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0.0004 | 3.12 | 4.18 | 365.8 | 10.4 |
| 1 | 0.0008 | 0.25 | 4.16 | 364.7 | 11.3 |
| 10 | 0.0013 | 31.34 | 4.34 | 365.3 | 14.6 |
| 16 | 0.0035 | 0.23 | 4.18 | 365.4 | 12.4 |

These are single samples; the sub-millisecond original and aggregation
timings are noisy. The requested fixed-capacity-1,000 points at 100 and
1,000 dropouts were not run. The separate 1,000-client/capacity-100 case
contains a 100-dropout breakdown but is not directly comparable to this
fixed-capacity table. Raw data:
[scaled-dropout-c16/cases.csv](scaled-dropout-c16/cases.csv).

## 8. End-to-end server path

The requested 1,000-client target completed with 100 dropouts, 32
measurements/client, and 1-bit values:

| Server round (s) | Light CPU (core-ms) | Heavy CPU (core-s) | Protocol bytes | Proof (s) | Mask (ms) | Report aggregation (ms) | Decode (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,980.27 | 25.5 | 6,670 | 1,788 | 1,980.01 | 2.07 | 5.80 | 14.52 |

The 10,000- and 100,000-client targets require capacities 1,000 and 10,000
and were not run on this VM pair. `server_end_to_end_s` excludes all client
work and report ingestion. Raw data: [end-to-end/index.csv](end-to-end/index.csv).

## Interpretation and limits

The measured light round performs one Groth16 verification and one Paillier
decryption; its CPU time stayed in the tens of core-ms across the fixed-
capacity dropout sweep. The heavy proof is the dominant cost and grows
steeply with configured capacity. These measurements do not establish that
clients genuinely dropped out or Heli's full malicious-server security
definition. They also do not make claims about statistical variance from
one sample per point.

The original requested grids could not all be completed on these VM sizes.
No capacity-256, capacity-1,000, or larger circuit was attempted after the
observed setup-memory and proof-time growth. The reduced-scale rows are
explicitly labeled and should not be plotted as the requested target grid.
