#!/usr/bin/env python3
"""Plan, run, and summarize the two-VM runs behind the final report.

`plan` and `summarize` perform no cloud action. Only `run` starts the VMs. It
executes one named run at a time in the order listed, saves each under
`bench-results/paper/NAME`, skips runs that already have results, and stops
both VMs after every run.

Every proving run uses a circuit of at most 256 dropout slots, the largest the
64 GB heavy VM proved. Unlike `experiments.py`, a run here may measure several
dropout counts against one setup, so the Groth16 parameters are generated once
per circuit capacity.
"""

import argparse
import csv
import json
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import gcp_dropout as cloud


@dataclass(frozen=True)
class Run:
    name: str
    figure: str
    clients: int
    capacity: int
    dropouts: tuple = ()
    setup_only: bool = False


RUNS = (
    Run("pilot", "pipeline check", 100, 1, (0, 1)),
    Run("capacity-1", "capacity", 10_000, 1, (1,)),
    Run("capacity-4", "capacity", 10_000, 4, (4,)),
    Run("capacity-16", "capacity", 10_000, 16, (16,)),
    Run("capacity-64", "capacity", 10_000, 64, (64,)),
    Run("clients-100", "clients", 100, 10, (10,)),
    Run("clients-1000", "clients", 1_000, 100, (100,)),
    # Also the capacity-256 point, the stage breakdown, and the break-even.
    Run("dropout-256", "dropout", 10_000, 256, (10, 50, 100, 200, 256)),
    Run("setup-1000", "setup", 1_000, 1, setup_only=True),
    Run("setup-10000", "setup", 10_000, 1, setup_only=True),
    Run("setup-100000", "setup", 100_000, 1, setup_only=True),
)

# R1CS constraints of the dropout circuit at 10,000 clients, from
# `cargo test --release --lib profile_constraint_categories -- --nocapture`:
# 15,392 for one slot and 22,229 for each further slot.
CONSTRAINTS_FIRST_SLOT = 15_392
CONSTRAINTS_PER_SLOT = 22_229
# Heli names each dropped client with a 3-byte packed index.
HELI_BYTES_PER_DROPOUT = 3


def constraints(capacity):
    return CONSTRAINTS_FIRST_SLOT + CONSTRAINTS_PER_SLOT * (capacity - 1)


def run_by_name(name):
    for item in RUNS:
        if item.name == name:
            return item
    raise ValueError(f"unknown run {name}")


def load(folder, name):
    path = folder / name / "result.json"
    return json.loads(path.read_text()) if path.exists() else None


def matches(result, item):
    saved = (result["clients"], result["capacity"], result["setup_only"],
             tuple(case["dropouts"] for case in result["cases"]))
    return saved == (item.clients, item.capacity, item.setup_only, item.dropouts)


def print_plan(args):
    for step, item in enumerate(RUNS, 1):
        result = load(args.output, item.name)
        state = "pending" if result is None else (
            "complete" if matches(result, item) else "MISMATCHED saved parameters")
        work = "setup only" if item.setup_only else f"d={','.join(map(str, item.dropouts))}"
        if not item.setup_only and item.clients == 10_000:
            work += f"  {constraints(item.capacity):,} constraints"
        print(f"  {step:2} {item.name:13} {item.figure:15} n={item.clients:,} "
              f"cap={item.capacity:,}  {work}  [{state}]")


def run_all(args):
    if not (1 <= args.through_step <= len(RUNS)):
        raise ValueError(f"--through-step must be 1..{len(RUNS)}")
    spent = 0.0
    for step, item in enumerate(RUNS[:args.through_step], 1):
        folder = args.output / item.name
        metadata_path = folder / "run.json"
        result = load(args.output, item.name)
        if result is not None:
            if not matches(result, item):
                raise RuntimeError(f"{item.name} has mismatched saved parameters")
            if metadata_path.exists():
                spent += json.loads(metadata_path.read_text()).get("vm_wall_s", 0)
            print(f"step {step} {item.name}: already complete; skipping")
            continue
        if spent >= args.max_vm_seconds:
            raise RuntimeError(f"VM time budget reached ({spent:.0f}s >= {args.max_vm_seconds}s)")
        config = argparse.Namespace(**vars(args))
        config.clients = item.clients
        config.capacity = item.capacity
        config.dropouts = list(item.dropouts)
        config.setup_only = item.setup_only
        config.output = folder
        print(f"step {step}/{len(RUNS)}: {item.name} ({item.figure})", flush=True)
        started = time.monotonic()
        try:
            result = cloud.run_benchmark(config)
        except Exception as error:
            folder.mkdir(parents=True, exist_ok=True)
            metadata_path.write_text(json.dumps({"run": asdict(item), "status": "failed",
                                                 "error": str(error)}, indent=2) + "\n")
            raise
        duration = time.monotonic() - started
        spent += duration
        metadata_path.write_text(json.dumps({"run": asdict(item), "status": "complete",
                                             "vm_wall_s": duration}, indent=2) + "\n")
        peak = result.get("heavy_peak_prover_memory_mb")
        if peak is not None and peak > args.max_peak_prover_mb:
            raise RuntimeError(f"peak prover memory {peak:.0f} MB exceeded the {args.max_peak_prover_mb} MB stop limit")
        if spent >= args.max_vm_seconds and step < args.through_step:
            raise RuntimeError(f"VM time budget reached after step {step}: {spent:.0f}s")
    print(f"completed through step {args.through_step}; VMs are stopped")


def warm(samples):
    """The first sample of a process decodes keys; drop it when others exist."""
    return samples[1:] if len(samples) > 1 else samples


def median_ms(samples):
    return statistics.median(warm(samples)) / 1e6


def case_rows(result):
    rows = []
    for case in result["cases"]:
        rows.append({
            "clients": result["clients"],
            "capacity": result["capacity"],
            "dropouts": case["dropouts"],
            "samples_prove": len(case["snark_prove_nanos"]),
            "samples_verify": len(case["light_verify_nanos"]),
            "snark_prove_median_s": median_ms(case["snark_prove_nanos"]) / 1e3,
            "snark_prove_first_s": case["snark_prove_nanos"][0] / 1e9,
            "heavy_prove_cpu_median_core_s": median_ms(case["heavy_prove_cpu_nanos"]) / 1e3,
            "paillier_aggregation_median_ms": median_ms(case["aggregation_nanos"]),
            "light_verify_median_ms": median_ms(case["light_verify_nanos"]),
            "light_verify_p95_ms": cloud.p95_nanos(warm(case["light_verify_nanos"])) / 1e6,
            "light_verify_cpu_median_core_ms": median_ms(case["light_verify_cpu_nanos"]),
            "snark_verify_median_ms": median_ms(case["snark_verify_nanos"]),
            "paillier_decryption_median_ms": median_ms(case["decryption_nanos"]),
            "mask_ms": case["mask_nanos"] / 1e6,
            "original_recovery_ms": case["original_recovery_nanos"] / 1e6,
            "proof_bytes": case["proof_bytes"],
            "aggregate_ciphertext_bytes": case["aggregate_ciphertext_bytes"],
            "server_communication_bytes":
                case["protocol_request_bytes"] + case["protocol_response_bytes"],
        })
    return rows


def capacity_rows(results):
    """One row per circuit capacity, from the case that fills every slot."""
    rows = []
    for result in results:
        full = [case for case in case_rows(result) if case["dropouts"] == result["capacity"]]
        if result["clients"] != 10_000 or not full:
            continue
        rows.append({
            "capacity": result["capacity"],
            "constraints": constraints(result["capacity"]),
            "snark_setup_s": result["snark_setup_nanos"] / 1e9,
            "proving_key_mb": result["proving_key_bytes"] / 1e6,
            "snark_prove_median_s": full[0]["snark_prove_median_s"],
            "heavy_prove_cpu_median_core_s": full[0]["heavy_prove_cpu_median_core_s"],
            "peak_prover_memory_mb": result.get("heavy_peak_prover_memory_mb"),
            "snark_verify_median_ms": full[0]["snark_verify_median_ms"],
            "proof_bytes": full[0]["proof_bytes"],
        })
    return sorted(rows, key=lambda row: row["capacity"])


def setup_rows(results):
    return sorted(({
        "clients": result["clients"],
        "capacity": result["capacity"],
        "paillier_keygen_s": result["paillier_keygen_nanos"] / 1e9,
        "snark_setup_s": result["snark_setup_nanos"] / 1e9,
        "encryption_s": result["encryption_nanos"] / 1e9,
        "encryption_ms_per_client": result["encryption_nanos"] / 1e6 / result["clients"],
        "merkle_s": result["merkle_nanos"] / 1e9,
        "light_additional_storage_mb": result["light_additional_storage_mb"],
        "heavy_additional_storage_mb": result["heavy_additional_storage_mb"],
        "heavy_storage_kb_per_client":
            result["heavy_additional_storage_mb"] * 1e3 / result["clients"],
    } for result in results if result["setup_only"]), key=lambda row: row["clients"])


def fit_line(points):
    """Least-squares intercept and slope of y against x."""
    if len(points) < 2:
        return None
    mean_x = statistics.fmean(x for x, _ in points)
    mean_y = statistics.fmean(y for _, y in points)
    spread = sum((x - mean_x) ** 2 for x, _ in points)
    if spread == 0:
        return None
    slope = sum((x - mean_x) * (y - mean_y) for x, y in points) / spread
    return mean_y - slope * mean_x, slope


def recovery_nanos_per_dropout(result):
    """Heli's light-server cost per dropout, and where the figure came from."""
    sweep = result.get("original_recovery_sweep") or []
    if sweep:
        largest = max(sweep, key=lambda sample: sample["dropouts"])
        return (statistics.median(largest["nanos"]) / largest["dropouts"],
                f"sweep at {largest['dropouts']:,} dropouts")
    cases = [case for case in result["cases"] if case["dropouts"] > 0]
    if not cases:
        return None, "no recovery measurement"
    largest = max(cases, key=lambda case: case["dropouts"])
    return (largest["original_recovery_nanos"] / largest["dropouts"],
            f"one sample at {largest['dropouts']:,} dropouts; rerun with the current binary")


def break_even(result, capacity_table):
    """Dropout counts at which Helium's constant light cost matches Heli's."""
    cases = case_rows(result)
    if not cases:
        return None
    reference = max(cases, key=lambda case: case["dropouts"])
    per_dropout_nanos, source = recovery_nanos_per_dropout(result)
    if not per_dropout_nanos:
        return None
    fixed_ms = (reference["snark_verify_median_ms"]
                + reference["paillier_decryption_median_ms"])
    cpu_dropouts = fixed_ms * 1e6 / per_dropout_nanos
    fixed_bytes = reference["proof_bytes"] + reference["aggregate_ciphertext_bytes"]
    row = {
        "clients": result["clients"],
        "largest_proved_capacity": result["capacity"],
        "heli_recovery_ns_per_dropout": per_dropout_nanos,
        "heli_recovery_source": source,
        "helium_verify_plus_decrypt_ms": fixed_ms,
        "cpu_break_even_dropouts": cpu_dropouts,
        "cpu_break_even_over_capacity": cpu_dropouts / result["capacity"],
        "cpu_break_even_constraints": constraints(round(cpu_dropouts)),
        "helium_proof_plus_ciphertext_bytes": fixed_bytes,
        "communication_break_even_dropouts": fixed_bytes / HELI_BYTES_PER_DROPOUT,
    }
    line = fit_line([(r["capacity"], r["snark_prove_median_s"]) for r in capacity_table])
    if line:
        row["extrapolated_prove_s_at_cpu_break_even"] = line[0] + line[1] * cpu_dropouts
        row["prove_s_per_slot"] = line[1]
    return row


def write_csv(path, rows):
    if not rows:
        return
    fieldnames = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {path}")


def print_table(title, rows, columns):
    if not rows:
        print(f"\n{title}: no saved results")
        return
    print(f"\n{title}")
    print("  " + "  ".join(f"{name:>{width}}" for name, width, _ in columns))
    for row in rows:
        cells = []
        for name, width, form in columns:
            value = row.get(name)
            cells.append(f"{'-' if value is None else format(value, form):>{width}}")
        print("  " + "  ".join(cells))


def plot(folder, capacity_table, even):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib is not installed; skipping plots")
        return
    if capacity_table:
        figure, (left, right) = plt.subplots(1, 2, figsize=(8, 3))
        slots = [row["capacity"] for row in capacity_table]
        left.plot(slots, [row["snark_prove_median_s"] for row in capacity_table], marker="o")
        left.set_ylabel("Groth16 proving time (s)")
        memory = [(row["capacity"], row["peak_prover_memory_mb"] / 1e3)
                  for row in capacity_table if row["peak_prover_memory_mb"] is not None]
        right.plot(*zip(*memory), marker="o")
        right.set_ylabel("Peak prover memory (GB)")
        for axis in (left, right):
            axis.set_xscale("log", base=2)
            axis.set_yscale("log")
            axis.set_xlabel("Circuit capacity (dropout slots)")
        figure.tight_layout()
        figure.savefig(folder / "capacity.pdf")
        print(f"wrote {folder / 'capacity.pdf'}")
    if even:
        figure, axis = plt.subplots(figsize=(4, 3))
        counts = [10 ** (exponent / 4) for exponent in range(4, 29)]
        axis.plot(counts, [d * even["heli_recovery_ns_per_dropout"] / 1e6 for d in counts],
                  label="Heli: key recovery")
        axis.axhline(even["helium_verify_plus_decrypt_ms"], color="C1",
                     label="Helium: verify + decrypt")
        axis.axvline(even["largest_proved_capacity"], color="gray", linestyle=":",
                     label="Largest proved capacity")
        axis.set_xscale("log")
        axis.set_yscale("log")
        axis.set_xlabel("Dropouts")
        axis.set_ylabel("Light-server dropout work (ms)")
        axis.legend(fontsize=7)
        figure.tight_layout()
        figure.savefig(folder / "break_even.pdf")
        print(f"wrote {folder / 'break_even.pdf'}")


def summarize(args):
    saved = {item.name: load(args.output, item.name) for item in RUNS}
    results = [result for result in saved.values() if result is not None]
    if not results:
        raise RuntimeError(f"no saved results under {args.output}")
    folder = args.output / "summary"
    folder.mkdir(parents=True, exist_ok=True)
    proving = [result for result in results if not result["setup_only"]]
    cases = [row for result in proving for row in case_rows(result)]
    capacity_table = capacity_rows(proving)
    setup_table = setup_rows(results)
    reference = saved.get("dropout-256") or max(
        proving, key=lambda result: result["capacity"], default=None)
    even = break_even(reference, capacity_table) if reference else None

    write_csv(folder / "cases.csv", cases)
    write_csv(folder / "capacity.csv", capacity_table)
    write_csv(folder / "setup.csv", setup_table)
    write_csv(folder / "break_even.csv", [even] if even else [])

    print_table("Per-round cost (medians exclude each process's first sample)", cases, (
        ("clients", 8, ","), ("capacity", 8, ","), ("dropouts", 8, ","),
        ("snark_prove_median_s", 20, ".2f"), ("light_verify_median_ms", 22, ".2f"),
        ("snark_verify_median_ms", 22, ".2f"), ("paillier_decryption_median_ms", 29, ".2f"),
        ("paillier_aggregation_median_ms", 30, ".3f"), ("original_recovery_ms", 20, ".4f"),
        ("server_communication_bytes", 26, ","),
    ))
    print_table("Proving cost against circuit capacity (10,000 clients)", capacity_table, (
        ("capacity", 8, ","), ("constraints", 12, ","), ("snark_setup_s", 13, ".1f"),
        ("proving_key_mb", 14, ".0f"), ("snark_prove_median_s", 20, ".2f"),
        ("heavy_prove_cpu_median_core_s", 29, ".1f"), ("peak_prover_memory_mb", 21, ".0f"),
    ))
    print_table("One-time setup", setup_table, (
        ("clients", 9, ","), ("encryption_s", 12, ".1f"),
        ("encryption_ms_per_client", 24, ".3f"), ("merkle_s", 8, ".2f"),
        ("heavy_additional_storage_mb", 27, ".1f"), ("light_additional_storage_mb", 27, ".4f"),
    ))
    if even:
        print("\nBreak-even against Heli")
        print(f"  Heli recovery: {even['heli_recovery_ns_per_dropout']:.1f} ns per dropout "
              f"({even['heli_recovery_source']})")
        print(f"  Helium verify + decrypt: {even['helium_verify_plus_decrypt_ms']:.2f} ms")
        print(f"  Light-server time breaks even at {even['cpu_break_even_dropouts']:,.0f} dropouts, "
              f"{even['cpu_break_even_over_capacity']:,.0f}x the largest proved capacity "
              f"({even['cpu_break_even_constraints']:,} constraints)")
        if "extrapolated_prove_s_at_cpu_break_even" in even:
            print(f"  Extrapolated proving time there: "
                  f"{even['extrapolated_prove_s_at_cpu_break_even'] / 60:,.0f} min "
                  f"({even['prove_s_per_slot']:.3f} s per slot, linear fit)")
        print(f"  Communication breaks even at "
              f"{even['communication_break_even_dropouts']:,.0f} dropouts")
    if args.plots:
        plot(folder, capacity_table, even)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default=cloud.DEFAULT_PROJECT)
    parser.add_argument("--zone", default=cloud.DEFAULT_ZONE)
    parser.add_argument("--heavy", default="heli-heavy")
    parser.add_argument("--light", default="heli-light")
    parser.add_argument("--output", type=Path, default=cloud.ROOT / "bench-results" / "paper")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("plan")
    run = actions.add_parser("run", help="run the GCP benchmarks and stop both VMs after each")
    run.add_argument("--through-step", type=int, default=1)
    run.add_argument("--prove-iterations", type=int, default=3)
    run.add_argument("--verify-iterations", type=int, default=20)
    run.add_argument("--measurements", type=int, default=1)
    run.add_argument("--bitwidth", type=int, default=1)
    run.add_argument("--server-work", action="store_true")
    run.add_argument("--max-case-seconds", type=int, default=3_600)
    run.add_argument("--max-vm-seconds", type=int, default=10_800)
    run.add_argument("--max-peak-prover-mb", type=float, default=48_000)
    summary = actions.add_parser("summarize")
    summary.add_argument("--plots", action="store_true")
    args = parser.parse_args()
    if args.action == "plan":
        print_plan(args)
    elif args.action == "run":
        if args.max_case_seconds < 1 or args.max_vm_seconds < 1:
            parser.error("time limits must be positive")
        run_all(args)
    else:
        summarize(args)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
