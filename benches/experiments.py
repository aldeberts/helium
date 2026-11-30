#!/usr/bin/env python3
"""Plan and cautiously run named two-VM Heli server experiments.

`plan` performs no cloud action. Only `sweep` runs GCP benchmarks, one step at
a time, with resumable results and conservative resource limits.
"""

import argparse
import csv
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import gcp_dropout as cloud


NAMES = (
    "dropout", "clients", "measurements", "bitwidth",
    "snark", "setup", "breakdown", "end-to-end",
)


@dataclass(frozen=True)
class Case:
    phase: str
    label: str
    clients: int
    capacity: int
    dropouts: int
    measurements: int = 1
    bitwidth: int = 1
    server_work: bool = False
    setup_only: bool = False


def case(phase, label, clients, capacity, dropouts, **options):
    return Case(phase, label, clients, capacity, dropouts, **options)


def capacity_pilots(clients=10_000, target=1_000, **options):
    cases = [
        case("pilot", "small registry", 100, 1, 0, **options),
        case("pilot", "medium registry", 1_000, 1, 1, **options),
        case("pilot", "target registry", clients, 1, 1, **options),
    ]
    for capacity in (4, 16, 64, 256, target):
        if capacity <= target and capacity != 1:
            cases.append(case("pilot", f"capacity {capacity}", clients,
                              capacity, capacity, **options))
    return cases


def experiment(name):
    if name == "dropout":
        return capacity_pilots() + [
            case("target", f"{rate:g}% dropouts", 10_000, 1_000, count)
            for rate, count in ((0, 0), (0.1, 10), (0.5, 50), (1, 100),
                                (2, 200), (5, 500), (10, 1_000))
        ]
    if name == "clients":
        return [case("pilot", "capacity 1", 100, 1, 1)] + [
            case("target", f"{n:,} clients", n, n // 10, n // 10)
            for n in (100, 1_000, 10_000, 100_000, 1_000_000)
        ]
    if name == "measurements":
        options = {"server_work": True}
        return capacity_pilots(**options) + [
            case("target", f"{m} measurements", 10_000, 1_000, 1_000,
                 measurements=m, **options)
            for m in (1, 8, 32, 128, 512)
        ]
    if name == "bitwidth":
        options = {"server_work": True}
        return capacity_pilots(**options) + [
            case("target", f"{bits} bits", 10_000, 1_000, 1_000,
                 bitwidth=bits, **options)
            for bits in (1, 2, 4, 8, 16)
        ]
    if name == "snark":
        return [case("pilot", "small registry", 100, 1, 1)] + [
            case("target", f"capacity {capacity}", 10_000, capacity, capacity)
            for capacity in (1, 4, 16, 64, 256, 1_024)
        ]
    if name == "setup":
        return [case("target", f"{n:,} clients", n, 1, 0, setup_only=True)
                for n in (100, 1_000, 10_000, 100_000, 1_000_000)]
    if name == "breakdown":
        return capacity_pilots() + [
            case("target", f"{count} dropouts", 10_000, 1_000, count)
            for count in (0, 1, 10, 100, 1_000)
        ]
    if name == "end-to-end":
        options = {"measurements": 32, "bitwidth": 1, "server_work": True}
        return [
            case("pilot", "small server round", 100, 1, 1,
                 measurements=1, server_work=True),
            case("pilot", "measurement width", 100, 1, 1, **options),
        ] + [
            case("target", f"{n:,} clients", n, n // 10, n // 10, **options)
            for n in (1_000, 10_000, 100_000)
        ]
    raise ValueError(f"unknown experiment {name}")


def resource_reason(item, args):
    if item.clients > args.max_clients:
        return f"clients {item.clients:,} > --max-clients {args.max_clients:,}"
    if item.capacity > args.max_capacity:
        return f"capacity {item.capacity:,} > --max-capacity {args.max_capacity:,}"
    if item.dropouts > args.max_dropouts:
        return f"dropouts {item.dropouts:,} > --max-dropouts {args.max_dropouts:,}"
    if item.measurements > args.max_measurements:
        return f"measurements {item.measurements:,} > --max-measurements {args.max_measurements:,}"
    work = (item.clients - item.dropouts) * item.measurements if item.server_work else 0
    if work > args.max_work_units:
        return f"synthetic report additions {work:,} > --max-work-units {args.max_work_units:,}"
    bound = (item.clients - item.dropouts) * (1 if item.bitwidth == 1 else 1 << item.bitwidth)
    if item.server_work and bound > args.max_dlog_bound:
        return f"discrete-log bound {bound:,} > --max-dlog-bound {args.max_dlog_bound:,}"
    return None


def selected_names(args):
    return args.experiment or list(NAMES)


def print_plan(args):
    for name in selected_names(args):
        print(f"\n{name}")
        for step, item in enumerate(experiment(name), 1):
            reason = resource_reason(item, args)
            state = "allowed" if reason is None else f"blocked: {reason}"
            print(f"  {step:2} {item.phase:6} {item.label:22} "
                  f"n={item.clients:,} cap={item.capacity:,} d={item.dropouts:,} "
                  f"m={item.measurements} bits={item.bitwidth}  {state}")


def rebuild_index(folder):
    rows = []
    for step_dir in sorted(folder.glob("step-*")):
        result_file = step_dir / "result.json"
        if not result_file.exists():
            continue
        step = int(step_dir.name.split("-")[1])
        result = json.loads(result_file.read_text())
        label = json.loads((step_dir / "step.json").read_text())["case"]
        prefix = {"experiment": folder.name, "step": step,
                  "phase": label["phase"], "label": label["label"]}
        if result["setup_only"]:
            rows.append({**prefix, "clients": result["clients"],
                         "capacity": result["capacity"],
                         "paillier_keygen_s": result["paillier_keygen_nanos"] / 1e9,
                         "snark_setup_s": result["snark_setup_nanos"] / 1e9,
                         "encryption_s": result["encryption_nanos"] / 1e9,
                         "merkle_s": result["merkle_nanos"] / 1e9,
                         "light_additional_storage_mb": result["light_additional_storage_mb"],
                         "heavy_additional_storage_mb": result["heavy_additional_storage_mb"],
                         "peak_prover_memory_mb": result["heavy_peak_prover_memory_mb"]})
        else:
            with (step_dir / "cases.csv").open(newline="") as source:
                rows.extend({**prefix, **row} for row in csv.DictReader(source))
    if rows:
        fieldnames = list(dict.fromkeys(key for row in rows for key in row))
        with (folder / "index.csv").open("w", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)


def sweep_one(name, args):
    folder = args.output / name
    folder.mkdir(parents=True, exist_ok=True)
    plan = experiment(name)
    (folder / "plan.json").write_text(json.dumps([asdict(item) for item in plan], indent=2) + "\n")
    if not (1 <= args.through_step <= len(plan)):
        raise ValueError(f"--through-step must be 1..{len(plan)} for {name}")
    spent = 0.0
    for step, item in enumerate(plan[:args.through_step], 1):
        step_dir = folder / f"step-{step:02d}"
        result_path = step_dir / "result.json"
        metadata_path = step_dir / "step.json"
        if result_path.exists():
            previous = json.loads(result_path.read_text())
            expected = (item.clients, item.capacity, item.dropouts, item.measurements,
                        item.bitwidth, item.server_work, item.setup_only)
            actual = (
                previous["clients"], previous["capacity"],
                None if previous["setup_only"] else previous["cases"][0]["dropouts"],
                previous["measurements"], previous["bitwidth"],
                previous["server_work"], previous["setup_only"],
            )
            if item.setup_only:
                expected = (item.clients, item.capacity, None, item.measurements,
                            item.bitwidth, item.server_work, item.setup_only)
            if actual != expected:
                raise RuntimeError(f"step {step} has mismatched saved parameters")
            if metadata_path.exists():
                spent += json.loads(metadata_path.read_text()).get("vm_wall_s", 0)
            print(f"{name} step {step}: already complete; skipping")
            continue
        reason = resource_reason(item, args)
        if reason:
            raise RuntimeError(f"{name} step {step} blocked: {reason}. Raise that limit only after reviewing prior results")
        if spent >= args.max_vm_seconds:
            raise RuntimeError(f"VM time budget reached ({spent:.0f}s >= {args.max_vm_seconds}s)")
        config = argparse.Namespace(**vars(args))
        config.clients = item.clients
        config.capacity = item.capacity
        config.dropouts = [] if item.setup_only else [item.dropouts]
        config.measurements = item.measurements
        config.bitwidth = item.bitwidth
        config.server_work = item.server_work
        config.setup_only = item.setup_only
        config.output = step_dir
        config.prove_iterations = args.prove_iterations
        config.verify_iterations = args.verify_iterations
        print(f"{name} step {step}/{len(plan)}: {item.label} ({item.phase})", flush=True)
        started = time.monotonic()
        try:
            result = cloud.run_benchmark(config)
        except Exception as error:
            step_dir.mkdir(parents=True, exist_ok=True)
            metadata_path.write_text(json.dumps({"case": asdict(item), "status": "failed",
                                                 "error": str(error)}, indent=2) + "\n")
            raise
        duration = time.monotonic() - started
        spent += duration
        peak = result.get("heavy_peak_prover_memory_mb")
        metadata_path.write_text(json.dumps({"case": asdict(item), "status": "complete",
                                             "vm_wall_s": duration}, indent=2) + "\n")
        rebuild_index(folder)
        if peak is not None and peak > args.max_peak_prover_mb:
            raise RuntimeError(f"peak prover memory {peak:.0f} MB exceeded the {args.max_peak_prover_mb} MB stop limit")
        if spent >= args.max_vm_seconds and step < args.through_step:
            raise RuntimeError(f"VM time budget reached after step {step}: {spent:.0f}s")
    print(f"{name}: completed through step {args.through_step}; VMs are stopped")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default=cloud.DEFAULT_PROJECT)
    parser.add_argument("--zone", default=cloud.DEFAULT_ZONE)
    parser.add_argument("--heavy", default="heli-heavy")
    parser.add_argument("--light", default="heli-light")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("plan", "sweep"):
        command = sub.add_parser(action)
        command.add_argument("--experiment", action="append", choices=NAMES)
        command.add_argument("--max-clients", type=int, default=1_000)
        command.add_argument("--max-capacity", type=int, default=4)
        command.add_argument("--max-dropouts", type=int, default=4)
        command.add_argument("--max-measurements", type=int, default=32)
        command.add_argument("--max-work-units", type=int, default=100_000)
        command.add_argument("--max-dlog-bound", type=int, default=100_000)
    sweep = sub.choices["sweep"]
    sweep.add_argument("--through-step", type=int, default=1)
    sweep.add_argument("--max-case-seconds", type=int, default=900)
    sweep.add_argument("--max-vm-seconds", type=int, default=1_800)
    sweep.add_argument("--max-peak-prover-mb", type=float, default=48_000)
    sweep.add_argument("--prove-iterations", type=int, default=1)
    sweep.add_argument("--verify-iterations", type=int, default=1)
    sweep.add_argument("--output", type=Path, default=cloud.ROOT / "bench-results" / "experiments")
    args = parser.parse_args()
    if args.action == "plan":
        print_plan(args)
    else:
        if not args.experiment:
            parser.error("sweep requires at least one --experiment")
        if args.max_case_seconds < 1 or args.max_vm_seconds < 1:
            parser.error("time limits must be positive")
        for name in args.experiment:
            sweep_one(name, args)


if __name__ == "__main__":
    main()
