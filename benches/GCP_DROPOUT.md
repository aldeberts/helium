# Two-VM dropout benchmark on GCP

The `dropout-two-vm-bench` binary measures the Paillier/Groth16 dropout path with the heavy prover and light verifier on separate VMs. It does not run Heli clients or time report generation. Optional server work measures Heli mask generation on the light VM and synthetic report aggregation and aggregate decoding on the heavy VM. Stage timings exclude network; the server round latency includes it.

The Cs356 project is named `cs356` in the GCP console and has project ID `cs152-team13`. The commands below use `us-central1-a`, where the project has N2 CPU and disk quota. The project's default VPC currently permits private traffic between VMs, so the benchmark listener does not need a public firewall rule.

## Automated workflow

### Choose and stage experiments

`benches/experiments.py` defines eight named profiles: `dropout`, `clients`, `measurements`, `bitwidth`, `snark`, `setup`, `breakdown`, and `end-to-end`. `plan` only prints cases and resource gates; it never starts VMs. `sweep` is the explicit GCP execution command. It runs one case at a time, saves each case under `bench-results/experiments/EXPERIMENT/step-NN`, maintains `index.csv`, skips completed steps on resume, and stops both VMs after every case.

```bash
python3 benches/experiments.py plan --experiment dropout
python3 benches/experiments.py plan --experiment measurements --experiment bitwidth

# Only when you decide to run a GCP benchmark:
python3 benches/experiments.py sweep --experiment dropout --through-step 1
python3 benches/experiments.py sweep --experiment dropout --through-step 2
```

The default sweep advances only through step 1. Later steps need an explicit `--through-step`. Conservative gates initially limit clients to 1,000, circuit capacity and actual dropouts to 4, measurements to 32, synthetic report additions to 100,000, and the discrete-log bound to 100,000. The remote light process has a 900-second timeout; the sweep stops when cumulative VM wall time reaches 1,800 seconds or observed peak prover memory exceeds 48,000 MB. Increase gates deliberately after inspecting each saved result, for example:

```bash
python3 benches/experiments.py plan --experiment dropout \
  --max-clients 10000 --max-capacity 16 --max-dropouts 16
python3 benches/experiments.py sweep --experiment dropout --through-step 5 \
  --max-clients 10000 --max-capacity 16 --max-dropouts 16
```

The target dropout, measurement, bitwidth, and breakdown sweeps use 10,000 clients and a **fixed capacity of 1,000**. Earlier pilot steps raise population and circuit capacity gradually and are labeled `pilot` in the index; they are not part of the fixed-capacity comparison. Client and end-to-end sweeps set capacity to 10% of each population. The SNARK sweep uses 10,000 clients and actual dropouts equal to capacity. The setup sweep uses capacity 1, runs no proofs, and reports encryption, Merkle, SNARK setup, and storage separately. Large capacities may exceed these VMs' practical memory or time budget; the plan includes them but default gates prevent launching them.

For `measurements`, `bitwidth`, and `end-to-end`, `--server-work` enables a server-only, report-ready workload: the heavy VM performs group additions for synthetic reports and Heli aggregate decoding, while the light VM computes the real Heli mask from the verified dropout correction. This measures the server path without client encryption, client proof verification, or network ingestion of reports. `server_end_to_end_s` spans the proof request through decoded aggregate on the two VMs; it is not a full client-to-result latency. Bitwidth 1 uses Heli's binary discrete-log bound; higher bitwidths use its range bound.

Run `prepare` again after changing the benchmark source before executing a sweep. Planning does not require preparation.

### Final-report runs

`benches/paper_runs.py` lists the runs behind the final report's figures, none above the 256-slot circuit that the heavy VM has proved. `plan` and `summarize` perform no cloud action. `run` executes one run at a time through `gcp_dropout.run_benchmark`, saves each under `bench-results/paper/NAME`, skips runs that already have results, and stops both VMs after every run. The default advances only through step 1, a 100-client pilot.

```bash
python3 benches/paper_runs.py plan
python3 benches/gcp_dropout.py prepare          # after any change to the benchmark source
python3 benches/paper_runs.py run                    # pilot only
python3 benches/paper_runs.py run --through-step 8   # capacity sweep, client sweep, dropout sweep
python3 benches/paper_runs.py run --through-step 11  # plus setup-only runs up to 100,000 clients
python3 benches/paper_runs.py summarize --plots
```

Each proving run generates 3 proofs and 20 verifications per dropout count. A run measures all of its dropout counts against one setup, so `dropout-256` generates the 256-slot parameters once for its five counts. Pass `--measurements` and `--server-work` to match the settings of an earlier run you want to compare against. `run` stops when cumulative VM wall time reaches `--max-vm-seconds` (10,800) or a run's peak prover memory exceeds `--max-peak-prover-mb` (48,000); each run's light process has a `--max-case-seconds` (3,600) timeout.

`summarize` writes `cases.csv`, `capacity.csv`, `setup.csv`, and `break_even.csv` under `bench-results/paper/summary`, and with `--plots` (which needs matplotlib) `capacity.pdf` and `break_even.pdf`. Its medians drop the first sample of each process, which includes decoding the proving or verifying key. The break-even divides Helium's median verification plus decryption time by Heli's per-dropout recovery time. The light process now times that recovery at 1,000 to 1,000,000 dropouts in every run (`original_recovery_sweep` in `result.json`), since a single recovery of at most 256 keys is too short to time reliably. The constraint counts in `paper_runs.py` are those of the 10,000-client circuit; rerun `cargo test --release --lib profile_constraint_categories -- --nocapture` if the circuit changes.

Run these commands from the repository root. `create` provisions and then stops the VMs. `prepare` starts them, copies the current working tree, installs Rust and build dependencies, compiles the benchmark, and stops them. Only `run` executes a benchmark; it saves raw logs, `result.json`, and `cases.csv` locally and stops both VMs even if a command fails.

```bash
python3 benches/gcp_dropout.py status
python3 benches/gcp_dropout.py create
python3 benches/gcp_dropout.py prepare
```

When ready to benchmark, explicitly run:

```bash
python3 benches/gcp_dropout.py run --clients 100 --capacity 4 --dropouts 0,1,2,4 \
  --prove-iterations 1 --verify-iterations 20 --output bench-results/n100-c4
```

Results appear under the chosen output directory. `cases.csv` has the requested metric columns, and `result.json` keeps individual samples and setup values. Per-case CPU time is user plus system time across all process threads from `getrusage`; heavy CPU is expressed in core-s and light CPU in core-ms. Per-case wall time measures the full heavy proof operation or the light verification and decryption operation. Whole-process CPU and wall totals from `/usr/bin/time -v` also appear separately; whole-process wall time includes waiting for the other VM.

`server_communication_bytes` is the sum of the framed Heli `DecryptMaskRequest` carrying the dropout proof and the framed `DecryptMaskResponse` carrying the mask. `total_server_communication_bytes` adds the dropout extension's setup data: the framed `DropoutSetup` message and the serialized encrypted key records. It excludes client key commitments and setup acknowledgments. The separate `benchmark_transport_bytes` column includes the harness's control and timing telemetry, so it should not be used as protocol communication. `proof_bytes` is the compressed Groth16 proof alone; `aggregate_ciphertext_bytes` is the bincode-serialized Paillier ciphertext alone. `original_recovery_ms` runs Heli's original PRF batch evaluation over the same selected client indices, outside the new protocol timing. Paillier aggregation and Groth16 generation are measured separately on the heavy VM; Groth16 verification and Paillier decryption are measured separately on the light VM.

`additional_setup_s` sums light Paillier and Groth16 key generation, light ciphertext registration and Merkle commitment, and heavy registry preparation. The individual setup stages remain in JSON. Additional storage is the serialized extra dropout state held by each server after setup, in decimal MB; it is a state-size estimate rather than measured filesystem usage. `peak_prover_memory_mb` converts the heavy process's peak RSS from `/usr/bin/time -v` to decimal MB. The script never runs a benchmark during `create` or `prepare`.

## Create the machines when ready to benchmark

Use an `n2-highmem-8` (8 vCPUs, 64 GiB) for heavy proving and an `n2-highmem-4` (4 vCPUs, 32 GiB) for light setup and verification. Each VM has a 50 GB balanced boot disk. The six-hour runtime limit automatically stops them if left running; disks still incur charges after a stop.

```bash
gcloud compute instances create heli-heavy \
  --project=cs152-team13 --zone=us-central1-a \
  --machine-type=n2-highmem-8 \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=50GB --boot-disk-type=pd-balanced \
  --no-service-account --no-scopes \
  --max-run-duration=6h --instance-termination-action=STOP \
  --labels=purpose=heli-dropout-benchmark

gcloud compute instances create heli-light \
  --project=cs152-team13 --zone=us-central1-a \
  --machine-type=n2-highmem-4 \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=50GB --boot-disk-type=pd-balanced \
  --no-service-account --no-scopes \
  --max-run-duration=6h --instance-termination-action=STOP \
  --labels=purpose=heli-dropout-benchmark
```

## Copy and build this working tree

From the repository root on the local machine, package the current source without `.git` or the local `target` directory. This includes uncommitted benchmark changes.

```bash
tar --exclude=.git --exclude=target -czf /tmp/heli-two-vm-src.tgz .
gcloud compute scp /tmp/heli-two-vm-src.tgz heli-heavy:~/ --project=cs152-team13 --zone=us-central1-a
gcloud compute scp /tmp/heli-two-vm-src.tgz heli-light:~/ --project=cs152-team13 --zone=us-central1-a
```

Connect to **each** VM with `gcloud compute ssh VM_NAME --project=cs152-team13 --zone=us-central1-a` and run:

```bash
sudo apt-get update
sudo apt-get install -y build-essential m4 pkg-config curl time
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
mkdir -p "$HOME/heli"
tar -xzf "$HOME/heli-two-vm-src.tgz" -C "$HOME/heli"
cd "$HOME/heli"
RUSTFLAGS='-C target-cpu=native' cargo build --release --locked --bin dropout-two-vm-bench
```

## Run a benchmark

Get the heavy VM's private IP on the local machine:

```bash
gcloud compute instances describe heli-heavy --project=cs152-team13 --zone=us-central1-a --format='get(networkInterfaces[0].networkIP)'
```

On `heli-heavy`, start the listener first:

```bash
cd "$HOME/heli"
/usr/bin/time -v ./target/release/dropout-two-vm-bench heavy --listen 0.0.0.0:9000 2>&1 | tee heavy.log
```

On `heli-light`, replace `HEAVY_PRIVATE_IP` with the value above:

```bash
cd "$HOME/heli"
/usr/bin/time -v ./target/release/dropout-two-vm-bench light \
  --connect HEAVY_PRIVATE_IP:9000 --clients 100 --capacity 4 \
  --dropouts 0,1,2,4 --prove-iterations 1 --verify-iterations 20 2>&1 | tee light.log
```

Hold `--clients` and `--capacity` fixed while varying `--dropouts` to compare per-round light work. Use separate runs to vary population and circuit capacity. `/usr/bin/time -v` records each process's peak resident memory. The light server creates the Groth16 parameters and Paillier key during every run, so a fresh run measures that setup as well.

## Stop or delete the VMs

```bash
gcloud compute instances stop heli-heavy heli-light --project=cs152-team13 --zone=us-central1-a
```

Once the results are copied elsewhere, delete both VMs to remove their auto-deleted boot disks:

```bash
gcloud compute instances delete heli-heavy heli-light --project=cs152-team13 --zone=us-central1-a
```
