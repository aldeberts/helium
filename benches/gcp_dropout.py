#!/usr/bin/env python3
"""Provision, prepare, and run the two-VM dropout benchmark in Cs356.

Only the explicit ``run`` subcommand executes a cloud benchmark. Both ``prepare``
and ``run`` stop the VMs on exit, including after an error.
"""

import argparse
import csv
import concurrent.futures
import json
import math
import os
import re
import shlex
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RESULT_MARKER = "BENCH_JSON "
DEFAULT_PROJECT = "cs152-team13"
DEFAULT_ZONE = "us-central1-a"


def command(args, *, capture=False, check=True):
    print("$", shlex.join(map(str, args)), flush=True)
    return subprocess.run(
        list(map(str, args)),
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def gcloud(*args, config, capture=False, check=True):
    return command(
        ["gcloud", *args, f"--project={config.project}", f"--zone={config.zone}"],
        capture=capture,
        check=check,
    )


def instance_status(name, config):
    result = gcloud(
        "compute", "instances", "describe", name,
        "--format=value(status)", config=config, capture=True, check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def require_instances(config):
    for name in (config.heavy, config.light):
        if instance_status(name, config) is None:
            raise RuntimeError(f"{name} does not exist; run the create command first")


def stop_instances(config):
    running = [
        name for name in (config.heavy, config.light)
        if instance_status(name, config) == "RUNNING"
    ]
    if running:
        gcloud("compute", "instances", "stop", *running, "--quiet", config=config)


def start_instances(config):
    require_instances(config)
    statuses = {
        name: instance_status(name, config) for name in (config.heavy, config.light)
    }
    for name, status in statuses.items():
        if status not in {"RUNNING", "TERMINATED"}:
            raise RuntimeError(f"{name} is in unexpected state {status}")
    stopped = [name for name, status in statuses.items() if status == "TERMINATED"]
    if stopped:
        gcloud("compute", "instances", "start", *stopped, "--quiet", config=config)
    for name in (config.heavy, config.light):
        for _ in range(30):
            ready = ssh(name, "true", config, capture=True, check=False)
            if ready.returncode == 0:
                break
            time.sleep(5)
        else:
            raise RuntimeError(f"{name} did not become reachable over SSH")


def create_instances(config):
    machines = ((config.heavy, "n2-highmem-8"), (config.light, "n2-highmem-4"))
    for name, _ in machines:
        if instance_status(name, config) is not None:
            raise RuntimeError(f"{name} already exists")
    try:
        for name, machine_type in machines:
            gcloud(
                "compute", "instances", "create", name,
                f"--machine-type={machine_type}",
                "--image-family=ubuntu-2404-lts-amd64",
                "--image-project=ubuntu-os-cloud",
                "--boot-disk-size=50GB", "--boot-disk-type=pd-balanced",
                "--no-service-account", "--no-scopes",
                "--max-run-duration=6h", "--instance-termination-action=STOP",
                "--labels=purpose=heli-dropout-benchmark", "--quiet",
                config=config,
            )
    finally:
        stop_instances(config)


def ssh(name, remote_command, config, *, capture=False, check=True):
    return gcloud(
        "compute", "ssh", name, f"--command={remote_command}",
        config=config, capture=capture, check=check,
    )


def prepare(config):
    try:
        start_instances(config)
        with tempfile.TemporaryDirectory(prefix="heli-gcp-") as temp:
            archive = Path(temp) / "heli-src.tgz"
            with tarfile.open(archive, "w:gz") as bundle:
                for directory, subdirectories, files in os.walk(ROOT):
                    subdirectories[:] = [
                        name for name in subdirectories
                        if name not in {".git", "target", "bench-results", "__pycache__"}
                    ]
                    for filename in files:
                        path = Path(directory) / filename
                        bundle.add(path, arcname=path.relative_to(ROOT))
            def upload_and_build(name):
                gcloud(
                    "compute", "scp", str(archive), f"{name}:~/heli-src.tgz",
                    config=config,
                )
                script = """
set -euo pipefail
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential m4 pkg-config curl time
if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
fi
. "$HOME/.cargo/env"
mkdir -p "$HOME/heli"
tar -xzf "$HOME/heli-src.tgz" -C "$HOME/heli"
cd "$HOME/heli"
RUSTFLAGS='-C target-cpu=native' cargo build --release --locked --bin dropout-two-vm-bench
"""
                ssh(name, "bash -lc " + shlex.quote(script), config)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(upload_and_build, (config.heavy, config.light)))
    finally:
        stop_instances(config)


def peak_rss_kib(output):
    match = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", output)
    return int(match.group(1)) if match else None


def cpu_core_ms(output):
    user = re.search(r"User time \(seconds\):\s*([0-9.]+)", output)
    system = re.search(r"System time \(seconds\):\s*([0-9.]+)", output)
    if not user or not system:
        return None
    return round((float(user.group(1)) + float(system.group(1))) * 1000, 2)


def process_wall_seconds(output):
    match = re.search(r"^\s*Elapsed \(wall clock\) time .*\):\s*(\S+)", output, re.M)
    if not match:
        return None
    components = [float(part) for part in match.group(1).split(":")]
    seconds = 0.0
    for component in components:
        seconds = seconds * 60 + component
    return seconds


def p95_nanos(values):
    ordered = sorted(values)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def parse_result(output):
    lines = [line.split(RESULT_MARKER, 1)[1] for line in output.splitlines()
             if RESULT_MARKER in line]
    if len(lines) != 1:
        raise RuntimeError(f"expected one structured result, found {len(lines)}")
    return json.loads(lines[0])


def host_metadata(name, config):
    output = ssh(
        name,
        'grep -m1 "^model name" /proc/cpuinfo; "$HOME/.cargo/bin/rustc" --version',
        config,
        capture=True,
    ).stdout.splitlines()
    return {
        "cpu_model": output[0].split(":", 1)[1].strip(),
        "rustc": output[1].strip(),
    }


def write_results(result, heavy_log, light_log, config, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "heavy.log").write_text(heavy_log)
    (output_dir / "light.log").write_text(light_log)
    result["project"] = config.project
    result["zone"] = config.zone
    result["heavy_machine"] = "n2-highmem-8"
    result["light_machine"] = "n2-highmem-4"
    result["heavy_peak_rss_kib"] = peak_rss_kib(heavy_log)
    result["light_peak_rss_kib"] = peak_rss_kib(light_log)
    result["heavy_total_cpu_core_ms"] = cpu_core_ms(heavy_log)
    result["light_total_cpu_core_ms"] = cpu_core_ms(light_log)
    result["heavy_total_cpu_core_s"] = (
        result["heavy_total_cpu_core_ms"] / 1000
        if result["heavy_total_cpu_core_ms"] is not None else None
    )
    result["heavy_total_wall_s"] = process_wall_seconds(heavy_log)
    result["light_total_wall_s"] = process_wall_seconds(light_log)
    result["heavy_peak_prover_memory_mb"] = (
        result["heavy_peak_rss_kib"] * 1024 / 1e6
        if result["heavy_peak_rss_kib"] is not None else None
    )
    result["heavy_additional_storage_mb"] = result["heavy_storage_bytes"] / 1e6
    result["light_additional_storage_mb"] = result["light_storage_bytes"] / 1e6
    result["additional_setup_s"] = (
        result["light_setup_nanos"] + result["registration_nanos"]
        + result["heavy_setup_nanos"]
    ) / 1e9
    (output_dir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    with (output_dir / "cases.csv").open("w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=[
            "clients", "capacity", "dropouts", "measurements", "bitwidth", "server_work", "setup_only",
            "light_cpu_core_ms", "heavy_cpu_core_s", "server_communication_bytes",
            "light_wall_s", "heavy_wall_s",
            "original_recovery_ms", "original_light_ms", "original_light_cpu_core_ms",
            "original_server_communication_bytes_estimate",
            "paillier_aggregation_ms", "paillier_decryption_ms",
            "snark_prove_s", "snark_verify_ms", "proof_bytes", "aggregate_ciphertext_bytes",
            "paillier_keygen_s", "snark_setup_s", "encryption_s", "merkle_s",
            "mask_ms", "report_aggregation_ms", "aggregate_decode_ms", "server_end_to_end_s",
            "additional_setup_s", "light_additional_storage_mb",
            "heavy_additional_storage_mb", "peak_prover_memory_mb",
            "heavy_prove_mean_ms", "heavy_prove_median_ms", "heavy_prove_p95_ms",
            "heavy_prove_cpu_mean_core_ms", "heavy_prove_cpu_p95_core_ms",
            "light_verify_mean_ms", "light_verify_median_ms", "light_verify_p95_ms",
            "light_verify_cpu_mean_core_ms", "light_verify_cpu_p95_core_ms",
            "request_response_ms", "correction_ms",
            "heavy_peak_rss_kib", "light_peak_rss_kib",
            "heavy_total_cpu_core_ms", "light_total_cpu_core_ms",
            "heavy_total_cpu_core_s", "heavy_total_wall_s", "light_total_wall_s",
            "total_server_communication_bytes", "benchmark_transport_bytes",
        ])
        writer.writeheader()
        for case in result["cases"]:
            writer.writerow({
                "clients": result["clients"],
                "capacity": result["capacity"],
                "dropouts": case["dropouts"],
                "measurements": case.get("measurements", result["measurements"]),
                "bitwidth": case.get("bitwidth", result["bitwidth"]),
                "server_work": result["server_work"],
                "setup_only": result["setup_only"],
                "light_cpu_core_ms": case["light_round_cpu_nanos"] / 1e6,
                "heavy_cpu_core_s": case["heavy_round_cpu_nanos"] / 1e9,
                "server_communication_bytes": case["protocol_request_bytes"] + case["protocol_response_bytes"],
                "light_wall_s": (case["light_verify_nanos"][0] + case["mask_nanos"]) / 1e9,
                "heavy_wall_s": (case["heavy_prove_nanos"][0] + case["report_aggregation_nanos"] + case["aggregate_decode_nanos"]) / 1e9,
                "original_recovery_ms": case["original_recovery_nanos"] / 1e6,
                "original_light_ms": (
                    case["original_light_nanos"] / 1e6
                    if "original_light_nanos" in case else None
                ),
                "original_light_cpu_core_ms": (
                    case["original_light_cpu_nanos"] / 1e6
                    if "original_light_cpu_nanos" in case else None
                ),
                "original_server_communication_bytes_estimate":
                    (case["original_request_bytes_estimate"] +
                     case["protocol_response_bytes"])
                    if "original_request_bytes_estimate" in case else None,
                "paillier_aggregation_ms": statistics.mean(case["aggregation_nanos"]) / 1e6,
                "paillier_decryption_ms": statistics.mean(case["decryption_nanos"]) / 1e6,
                "snark_prove_s": statistics.mean(case["snark_prove_nanos"]) / 1e9,
                "snark_verify_ms": statistics.mean(case["snark_verify_nanos"]) / 1e6,
                "proof_bytes": case["proof_bytes"],
                "aggregate_ciphertext_bytes": case["aggregate_ciphertext_bytes"],
                "paillier_keygen_s": result["paillier_keygen_nanos"] / 1e9,
                "snark_setup_s": result["snark_setup_nanos"] / 1e9,
                "encryption_s": result["encryption_nanos"] / 1e9,
                "merkle_s": result["merkle_nanos"] / 1e9,
                "mask_ms": case["mask_nanos"] / 1e6,
                "report_aggregation_ms": case["report_aggregation_nanos"] / 1e6,
                "aggregate_decode_ms": case["aggregate_decode_nanos"] / 1e6,
                "server_end_to_end_s": case["server_round_nanos"] / 1e9,
                "additional_setup_s": result["additional_setup_s"],
                "light_additional_storage_mb": result["light_additional_storage_mb"],
                "heavy_additional_storage_mb": result["heavy_additional_storage_mb"],
                "peak_prover_memory_mb": result["heavy_peak_prover_memory_mb"],
                "heavy_prove_mean_ms": statistics.mean(case["heavy_prove_nanos"]) / 1e6,
                "heavy_prove_median_ms": statistics.median(case["heavy_prove_nanos"]) / 1e6,
                "heavy_prove_p95_ms": p95_nanos(case["heavy_prove_nanos"]) / 1e6,
                "heavy_prove_cpu_mean_core_ms": statistics.mean(case["heavy_prove_cpu_nanos"]) / 1e6,
                "heavy_prove_cpu_p95_core_ms": p95_nanos(case["heavy_prove_cpu_nanos"]) / 1e6,
                "light_verify_mean_ms": statistics.mean(case["light_verify_nanos"]) / 1e6,
                "light_verify_median_ms": statistics.median(case["light_verify_nanos"]) / 1e6,
                "light_verify_p95_ms": p95_nanos(case["light_verify_nanos"]) / 1e6,
                "light_verify_cpu_mean_core_ms": statistics.mean(case["light_verify_cpu_nanos"]) / 1e6,
                "light_verify_cpu_p95_core_ms": p95_nanos(case["light_verify_cpu_nanos"]) / 1e6,
                "request_response_ms": case["request_response_nanos"] / 1e6,
                "correction_ms": case["correction_nanos"] / 1e6,
                "heavy_peak_rss_kib": result["heavy_peak_rss_kib"],
                "light_peak_rss_kib": result["light_peak_rss_kib"],
                "heavy_total_cpu_core_ms": result["heavy_total_cpu_core_ms"],
                "light_total_cpu_core_ms": result["light_total_cpu_core_ms"],
                "heavy_total_cpu_core_s": result["heavy_total_cpu_core_s"],
                "heavy_total_wall_s": result["heavy_total_wall_s"],
                "light_total_wall_s": result["light_total_wall_s"],
                "total_server_communication_bytes": result["total_extension_communication_bytes"],
                "benchmark_transport_bytes": case["request_bytes"] + case["response_bytes"] + case["mask_wire_bytes"] + case["completion_wire_bytes"],
            })
    print(f"Saved results to {output_dir}")


def run_benchmark(config):
    if not (0 < config.clients <= 2**32 - 1 and 0 <= config.capacity <= config.clients):
        raise ValueError("clients or capacity out of range")
    if not (1 <= config.measurements and 1 <= config.bitwidth <= 16):
        raise ValueError("measurements or bitwidth out of range")
    grid = getattr(config, "case_grid", [])
    if grid and config.dropouts:
        raise ValueError("use either --case-grid or --dropouts")
    counts = [] if config.setup_only or grid else (config.dropouts or [0, config.capacity])
    if any(d < 0 or d > config.capacity for d in counts):
        raise ValueError("dropout count exceeds capacity")
    if grid and any(len(case.split(":")) != 3 or
                    not 0 <= int(case.split(":")[0]) <= config.capacity or
                    int(case.split(":")[1]) < 1 or
                    not 1 <= int(case.split(":")[2]) <= 16 for case in grid):
        raise ValueError("invalid --case-grid entry")
    try:
        start_instances(config)
        ip = gcloud(
            "compute", "instances", "describe", config.heavy,
            "--format=get(networkInterfaces[0].networkIP)",
            config=config, capture=True,
        ).stdout.strip()
        if not ip:
            raise RuntimeError("heavy VM has no private IP")
        heavy_script = (
            '/usr/bin/time -v "$HOME/heli/target/release/dropout-two-vm-bench" '
            'heavy --listen 0.0.0.0:9000 > "$HOME/heli-heavy.log" 2>&1; '
            'echo $? > "$HOME/heli-heavy.done"'
        )
        heavy_command = (
            'rm -f "$HOME/heli-heavy.done"; nohup bash -lc '
            + shlex.quote(heavy_script) + ' > /dev/null 2>&1 < /dev/null &'
        )
        ssh(config.heavy, heavy_command, config)
        for _ in range(30):
            ready = gcloud(
                "compute", "ssh", config.heavy,
                "--command=ss -ltn | grep -q ':9000'",
                config=config, capture=True, check=False,
            )
            if ready.returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError("heavy benchmark listener did not start")

        light_args = [
            "$HOME/heli/target/release/dropout-two-vm-bench", "light",
            "--connect", f"{ip}:9000", "--clients", str(config.clients),
            "--capacity", str(config.capacity), "--prove-iterations", str(config.prove_iterations),
            "--verify-iterations", str(config.verify_iterations),
            "--measurements", str(config.measurements), "--bitwidth", str(config.bitwidth),
        ]
        if counts:
            light_args.extend(["--dropouts", ",".join(map(str, counts))])
        if grid:
            light_args.extend(["--case-grid", ",".join(grid)])
        if config.server_work:
            light_args.append("--server-work")
        if config.setup_only:
            light_args.append("--setup-only")
        light_command = "/usr/bin/time -v " + " ".join(
            arg if arg.startswith("$HOME/") else shlex.quote(arg) for arg in light_args
        )
        if config.max_case_seconds:
            light_command = (
                f"timeout --signal=TERM --kill-after=10s {int(config.max_case_seconds)}s "
                + light_command
            )
        light_output = ssh(config.light, light_command, config, capture=True, check=False)
        if light_output.returncode != 0:
            config.output.mkdir(parents=True, exist_ok=True)
            (config.output / "light.log").write_text(light_output.stdout + light_output.stderr)
            heavy_log = ssh(
                config.heavy, 'cat "$HOME/heli-heavy.log"', config,
                capture=True, check=False,
            ).stdout
            (config.output / "heavy.log").write_text(heavy_log)
            raise RuntimeError(f"light benchmark exited {light_output.returncode}; logs saved to {config.output}")
        for _ in range(30):
            finished = ssh(
                config.heavy, 'test -f "$HOME/heli-heavy.done"',
                config, capture=True, check=False,
            )
            if finished.returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError("heavy benchmark did not finish after the light server exited")
        heavy_log = ""
        for _ in range(6):
            fetched = ssh(
                config.heavy, 'cat "$HOME/heli-heavy.log"', config,
                capture=True, check=False,
            )
            heavy_log = fetched.stdout
            if fetched.returncode == 0 and peak_rss_kib(heavy_log) is not None:
                break
            time.sleep(2)
        else:
            config.output.mkdir(parents=True, exist_ok=True)
            (config.output / "heavy.log").write_text(heavy_log)
            (config.output / "light.log").write_text(light_output.stdout + light_output.stderr)
            raise RuntimeError(f"could not read complete heavy timing log; saved available logs to {config.output}")
        heavy_exit = ssh(
            config.heavy, 'cat "$HOME/heli-heavy.done"', config, capture=True
        ).stdout.strip()
        light_log = light_output.stdout + light_output.stderr
        if light_output.returncode != 0 or heavy_exit != "0":
            config.output.mkdir(parents=True, exist_ok=True)
            (config.output / "heavy.log").write_text(heavy_log)
            (config.output / "light.log").write_text(light_log)
            raise RuntimeError(f"benchmark exited light={light_output.returncode}, heavy={heavy_exit}; logs saved to {config.output}")
        result = parse_result(light_log)
        result["heavy_host"] = host_metadata(config.heavy, config)
        result["light_host"] = host_metadata(config.light, config)
        result["source_revision"] = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
            capture_output=True, text=True,
        ).stdout.strip()
        result["source_dirty"] = bool(subprocess.run(
            ["git", "status", "--porcelain"], cwd=ROOT, check=True,
            capture_output=True, text=True,
        ).stdout.strip())
        write_results(result, heavy_log, light_log, config, config.output)
        return result
    finally:
        stop_instances(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default=DEFAULT_PROJECT)
    parser.add_argument("--zone", default=DEFAULT_ZONE)
    parser.add_argument("--heavy", default="heli-heavy")
    parser.add_argument("--light", default="heli-light")
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("status")
    actions.add_parser("create")
    actions.add_parser("prepare")
    actions.add_parser("stop")
    run = actions.add_parser("run", help="run the GCP benchmark and stop both VMs afterward")
    run.add_argument("--clients", type=int, default=100)
    run.add_argument("--capacity", type=int, default=4)
    run.add_argument("--dropouts", type=lambda value: [int(x) for x in value.split(",")], default=[])
    run.add_argument("--case-grid", type=lambda value: value.split(","), default=[])
    run.add_argument("--prove-iterations", type=int, default=1)
    run.add_argument("--verify-iterations", type=int, default=20)
    run.add_argument("--measurements", type=int, default=1)
    run.add_argument("--bitwidth", type=int, default=1)
    run.add_argument("--server-work", action="store_true")
    run.add_argument("--setup-only", action="store_true")
    run.add_argument("--max-case-seconds", type=int, default=900)
    run.add_argument("--output", type=Path, default=ROOT / "bench-results" / "latest")
    config = parser.parse_args()

    if config.action == "status":
        for name in (config.heavy, config.light):
            print(f"{name}: {instance_status(name, config) or 'absent'}")
    elif config.action == "create":
        create_instances(config)
    elif config.action == "prepare":
        prepare(config)
    elif config.action == "stop":
        stop_instances(config)
    elif config.action == "run":
        run_benchmark(config)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
