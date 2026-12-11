# Improved Groth16 dropout benchmark on GCP

The existing two-VM Heli benchmark ran on 2026-11-29 in project
cs152-team13, zone us-central1-a. The heavy VM was n2-highmem-8;
the light VM was n2-highmem-4. Both VMs were stopped after each run.
The benchmark used source revision
2454ae2a47b407a67c1274bdf87b55527a89bb81 with a local change to
the benchmark script that waits for SSH readiness after VM startup.
The production Groth16 circuit was unchanged during these GCP runs.

Each case had 10,000 registered clients, actual dropouts equal to
capacity, two proof iterations, and ten verification iterations. The first
proof in a process decodes the serialized proving key; the second reuses
it. Verification times include Groth16 verification and one Paillier
decryption. Times are single-run observations, not confidence intervals.

| Capacity | Groth16 setup | First proof | Warm proof | Warm heavy CPU | Light verification median | Heavy peak RSS | Light peak RSS | Proving key |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 24.3 s | 120.6 s | 5.93 s | 34.2 core-s | 10.13 ms | 1.82 GB | 1.70 GB | 108.4 MB |
| 32 | 47.1 s | 223.7 s | 10.62 s | 62.3 core-s | 10.11 ms | 3.33 GB | 2.76 GB | 218.5 MB |
| 64 | 96.9 s | 447.8 s | 19.65 s | 123.0 core-s | 10.23 ms | 6.70 GB | 5.57 GB | 438.6 MB |
| 128 | 164.4 s | 892.3 s | 35.31 s | 227.3 core-s | 9.70 ms | 13.40 GB | 11.17 GB | 878.8 MB |

The compressed Groth16 proof was 192 bytes at every capacity.
For each nonempty case, the protocol request and response totaled 796
bytes. Groth16 verification alone had medians of 5.96, 5.94, 6.05,
and 5.92 ms at capacities 16, 32, 64, and 128 respectively.

At fixed capacity 16, varying actual dropouts did not materially change
warm proving time. The empty case has a smaller aggregate ciphertext
and a 285-byte request and response.

| Actual dropouts | Warm Groth16 proof | Light verification median |
| ---: | ---: | ---: |
| 0 | 5.80 s | 6.98 ms |
| 1 | 5.80 s | 10.14 ms |
| 10 | 5.93 s | 10.20 ms |
| 16 | 5.93 s | 10.13 ms |

## Earlier benchmark comparison

The earlier GCP SNARK runs used a different, dirty source revision and
one proof sample per case. The old proof sample therefore represents a
cold process, while the new results record both first and warm proofs.
These comparisons show direction and scale, but they are not a controlled
same-revision A/B test.

| Capacity | Earlier single proof | Improved first proof | Improved warm proof | Earlier heavy peak RSS | Improved heavy peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 339.4 s | 120.6 s | 5.93 s | 4.05 GB | 1.82 GB |
| 64 | 1,451.9 s | 447.8 s | 19.65 s | 16.36 GB | 6.70 GB |

The warm proof is below one minute through capacity 128. This does not
establish that a 1,000-dropout circuit at 10,000 clients meets the
one-minute target. Key decoding remains a large one-time heavy-server
cost. The production proof relation and constant-size Groth16 light-side
verification were preserved.

Raw results, including result.json, cases.csv, heavy.log, and light.log,
are stored separately from the earlier benchmarks:

- [capacity 16](../bench-results/improved-groth16-gcp-2026-11-29/c16/)
- [capacity 32](../bench-results/improved-groth16-gcp-2026-11-29/c32/)
- [capacity 64](../bench-results/improved-groth16-gcp-2026-11-29/c64/)
- [capacity 128](../bench-results/improved-groth16-gcp-2026-11-29/c128/)

The earlier result files remain in
[bench-results/experiments](../bench-results/experiments/).
