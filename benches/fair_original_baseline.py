#!/usr/bin/env python3
"""Rerun original Heli on its existing VMs at preserved improved-run settings.

The original protocol has no Paillier or SNARK stages. This copy of the
original baseline runner adds a capacity field to keep the participation
threshold fixed when actual dropout counts vary.
"""

import argparse
import csv
import json
import re
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATCH_RESULTS = Path.home() / "School/CS356/helium/bench-results/experiments"
MATCHED_GROUPS = frozenset({"dropout", "clients", "measurements", "bitwidth",
                            "end-to-end", "scaled-dropout-c16",
                            "scaled-measurements", "scaled-bitwidth"})
REVISION = "119e970403aed007b2bd1202e65bcf772e3de8c5"
ARCHIVE_SHA256 = "7623f8e357488a8f4244b84b64dda20f963b523f59afa7e5bf2b2ac9272e246e"
NAMES = ("dropout", "clients", "measurements", "bitwidth", "snark",
         "setup", "breakdown", "end-to-end", "matched")
UNAVAILABLE = ("paillier_aggregation_ms", "paillier_decryption_ms",
               "paillier_encryption_ms", "merkle_construction_ms",
               "snark_setup_s", "snark_proving_s", "snark_verification_ms",
               "snark_proof_bytes", "paillier_aggregate_bytes",
               "additional_setup_s", "additional_server_storage_mb",
               "peak_prover_memory_mb")


@dataclass(frozen=True)
class Case:
    phase: str
    label: str
    clients: int
    dropouts: int
    measurements: int = 1
    bitwidth: int = 1
    setup_only: bool = False
    supported: bool = True
    sources: tuple[str, ...] = ()
    capacity: int = 0


def case(phase, label, clients, dropouts, **kwargs):
    return Case(phase, label, clients, dropouts, **kwargs)


def experiment(name):
    pilot = [case("pilot", "100 clients", 100, 0),
             case("pilot", "1,000 clients", 1_000, 1)]
    if name == "dropout":
        return pilot + [case("target", f"{rate:g}%", 10_000, count,
                             measurements=32)
                        for rate, count in ((0, 0), (.1, 10), (.5, 50),
                                            (1, 100), (2, 200), (5, 500), (10, 1000))]
    if name == "clients":
        return [case("target", f"{n:,} clients", n, n // 10)
                for n in (100, 1_000, 10_000, 100_000, 1_000_000)]
    if name == "measurements":
        return pilot + [case("target", f"{m} measurements", 10_000, 1_000,
                             measurements=m) for m in (1, 8, 32, 128, 512)]
    if name == "bitwidth":
        return pilot + [case("target", f"{bits} bits", 10_000, 1_000,
                             bitwidth=bits) for bits in (1, 2, 4, 8, 16)]
    if name == "snark":
        return [case("target", f"capacity {c}", 10_000, c, supported=False)
                for c in (1, 4, 16, 64, 256, 1_024)]
    if name == "setup":
        return [case("target", f"{n:,} clients", n, 0, setup_only=True)
                for n in (100, 1_000, 10_000, 100_000, 1_000_000)]
    if name == "breakdown":
        return pilot + [case("target", f"{d} dropouts", 10_000, d)
                        for d in (0, 1, 10, 100, 1_000)]
    if name == "end-to-end":
        return [case("pilot", "100 clients, 1 measurement", 100, 10),
                case("pilot", "100 clients, 32 measurements", 100, 10, measurements=32)] + [
                    case("target", f"{n:,} clients", n, n // 10, measurements=32)
                    for n in (1_000, 10_000, 100_000)]
    raise ValueError(f"unknown experiment: {name}")


def matched_cases(folder):
    """Use every completed raw modified-version case, deduplicating workloads."""
    manifest = folder / "manifest.json"
    if manifest.is_file():
        return [Case("matched", item["label"], item["clients"],
                     item["dropouts"], measurements=item["measurements"],
                     bitwidth=item["bitwidth"], capacity=item["capacity"])
                for item in json.loads(manifest.read_text())]
    if not (folder / "RESULTS.md").is_file():
        raise ValueError(f"missing completed benchmark summary: {folder / 'RESULTS.md'}")
    found = {}
    for path in sorted(folder.glob("**/result.json")):
        data = json.loads(path.read_text())
        source = str(path.parent.relative_to(folder))
        if source.split("/")[0] not in MATCHED_GROUPS:
            continue
        clients = data["clients"]
        measurements = data.get("measurements", 1)
        bitwidth = data.get("bitwidth", 1)
        keys = [(clients, row["dropouts"], measurements, bitwidth, False)
                for row in data.get("cases", [])]
        for key in keys:
            found.setdefault(key, []).append(source)
    if not found:
        raise ValueError(f"no completed raw cases under {folder}")
    ordered = sorted(found, key=lambda x: (x[0], x[4], x[2], x[3], x[1]))
    return [Case("matched", "setup" if key[4] else "online", *key[:2],
                 measurements=key[2], bitwidth=key[3], setup_only=key[4],
                 sources=tuple(sorted(set(found[key])))) for key in ordered]


def gate(item, args):
    if not item.supported:
        return "original Heli has no SNARK circuit"
    for field in ("clients", "dropouts", "measurements"):
        value, limit = getattr(item, field), getattr(args, "max_" + field)
        if value > limit:
            return f"{field} {value:,} exceeds --max-{field.replace('_', '-')} {limit:,}"
    if item.capacity and item.capacity > args.max_dropouts:
        return f"capacity {item.capacity:,} exceeds --max-dropouts {args.max_dropouts:,}"
    if item.capacity and item.dropouts > item.capacity:
        return "actual dropouts exceed fixed capacity"
    work = (item.clients - item.dropouts) * item.measurements
    if not item.setup_only and work > args.max_work_units:
        return f"report values {work:,} exceeds --max-work-units {args.max_work_units:,}"
    bound = (item.clients - item.dropouts) * (1 if item.bitwidth == 1 else 1 << item.bitwidth)
    if not item.setup_only and bound > args.max_dlog_bound:
        return f"discrete-log bound {bound:,} exceeds --max-dlog-bound {args.max_dlog_bound:,}"
    return None


def run(command, *, timeout=None, input=None, check=True):
    result = subprocess.run(command, text=True, input=input, capture_output=True,
                            timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{shlex.join(command)} failed ({result.returncode}):\n{result.stderr[-2000:]}")
    return result


class Cloud:
    def __init__(self, args):
        self.args = args

    def gcloud(self, *parts, timeout=None, check=True):
        return run(["gcloud", *parts, f"--project={self.args.project}",
                    f"--zone={self.args.zone}", "--quiet"], timeout=timeout, check=check)

    def ssh(self, vm, command, *, timeout=None, check=True):
        result = self.gcloud("compute", "ssh", vm, f"--command={command}",
                             timeout=timeout, check=False)
        if check and result.returncode:
            raise RuntimeError(f"SSH command on {vm} failed ({result.returncode}):\n{result.stderr[-2000:]}")
        return result

    def wait_ready(self, vm):
        for attempt in range(18):
            try:
                result = self.ssh(vm, "true", timeout=15, check=False)
                if result.returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(5)
        raise RuntimeError(f"SSH on {vm} remained unavailable after boot")

    def status(self, vm):
        result = self.gcloud("compute", "instances", "describe", vm,
                             "--format=value(status)", check=False)
        if result.returncode:
            raise RuntimeError(f"VM {vm} is absent or inaccessible: {result.stderr[-500:]}")
        return result.stdout.strip()

    def start(self):
        stopped = [vm for vm in (self.args.heavy, self.args.light)
                   if self.status(vm) == "TERMINATED"]
        if stopped:
            self.gcloud("compute", "instances", "start", *stopped, timeout=240)
        for vm in (self.args.heavy, self.args.light):
            if self.status(vm) != "RUNNING":
                raise RuntimeError(f"{vm} did not start")
            self.wait_ready(vm)

    def stop(self):
        running = [vm for vm in (self.args.heavy, self.args.light)
                   if self.status(vm) == "RUNNING"]
        if running:
            self.gcloud("compute", "instances", "stop", *running, "--async", timeout=60)
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                if all(self.status(vm) == "TERMINATED" for vm in running):
                    return
                time.sleep(3)
            raise RuntimeError("baseline VMs did not stop within 240 seconds")

    def ip(self, vm):
        return self.gcloud("compute", "instances", "describe", vm,
                           "--format=value(networkInterfaces[0].networkIP)").stdout.strip()


def remote_dir(name, step):
    return f"/tmp/heli-baseline-{name}-{step:02d}"


def launch(cloud, vm, role, folder):
    exe = "exp_aggregator" if role == "heavy" else "exp_decryptor"
    script = (f"set -eu; mkdir -p {shlex.quote(folder)}; "
              f"cd {shlex.quote(folder)}; "
              f"nohup /home/nicholas/heli/target/release/{exe} config.json --clear-db "
              f"> {role}.log 2>&1 < /dev/null & echo $! > {role}.pid; cat {role}.pid")
    return int(cloud.ssh(vm, "bash -lc " + shlex.quote(script), timeout=30).stdout.strip().splitlines()[-1])


def wait_setup(cloud, folder, pids, deadline):
    for role, vm in (("heavy", cloud.args.heavy), ("light", cloud.args.light)):
        path = folder + "/" + role + ".log"
        while time.monotonic() < deadline:
            result = cloud.ssh(vm, f"grep -q 'Setup complete:' {shlex.quote(path)}",
                               timeout=30, check=False)
            if result.returncode == 0:
                break
            alive = cloud.ssh(vm, f"kill -0 {pids[role]}", timeout=30, check=False)
            if alive.returncode:
                raise RuntimeError(f"{role} server exited before setup completed")
            time.sleep(2)
        else:
            raise RuntimeError(f"{role} setup exceeded the case time limit")


def snapshot(cloud, vm, folder, role):
    script = f"""import json, os, pathlib
p = pathlib.Path({str(folder + '/' + role + '.pid')!r})
pid = int(p.read_text())
tasks = pathlib.Path(f'/proc/{{pid}}/task')
cpu_ns = 0
for task in tasks.iterdir():
    try:
        cpu_ns += int((task / 'schedstat').read_text().split()[0])
    except FileNotFoundError:
        pass
stat = pathlib.Path(f'/proc/{{pid}}/stat').read_text().rsplit(')', 1)[1].split()
cpu_ticks = int(stat[11]) + int(stat[12])
status = pathlib.Path(f'/proc/{{pid}}/status').read_text()
peak = next((int(x.split()[1]) for x in status.splitlines() if x.startswith('VmHWM:')), 0)
print(json.dumps({{'cpu_sched_s': cpu_ns / 1e9,
                   'cpu_ticks_s': cpu_ticks / os.sysconf('SC_CLK_TCK'),
                   'peak_mb': peak / 1000}}))"""
    for attempt in range(3):
        try:
            result = cloud.ssh(vm, "python3 -c " + shlex.quote(script), timeout=90)
            return json.loads(result.stdout.strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, RuntimeError):
            if attempt == 2:
                raise
            time.sleep(3)


def duration_s(value):
    match = re.fullmatch(r"([0-9.]+)(ns|µs|us|ms|s)", value)
    if not match:
        return None
    return float(match[1]) * {"ns": 1e-9, "µs": 1e-6, "us": 1e-6,
                              "ms": 1e-3, "s": 1}[match[2]]


def last_duration(log, label):
    matches = re.findall(re.escape(label) + r":\s*([0-9.]+(?:ns|µs|us|ms|s))", log)
    return duration_s(matches[-1]) if matches else None


def metrics(item, heavy, light, client, before, round_before, after):
    def cpu_delta(role, start, precise=False):
        ticks = after[role]["cpu_ticks_s"] - start[role]["cpu_ticks_s"]
        sched = after[role]["cpu_sched_s"] - start[role]["cpu_sched_s"]
        if precise and sched > 0:
            return sched
        return max(0, ticks, sched)

    traffic = re.findall(r"Sent (\d+)B, Recv (\d+)B", light)
    # The last decryptor counter is the aggregate round; setup is a separate counter.
    round_bytes = sum(map(int, traffic[-1])) if not item.setup_only and traffic else None
    result = {
        **asdict(item), "revision": REVISION,
        "light_cpu_core_ms": round(cpu_delta("light", round_before, True) * 1000, 3),
        "heavy_cpu_core_s": round(cpu_delta("heavy", round_before), 6),
        "total_light_cpu_core_ms": round(cpu_delta("light", before) * 1000, 3),
        "total_heavy_cpu_core_s": round(cpu_delta("heavy", before), 6),
        "server_to_server_bytes": round_bytes,
        "light_wall_s": last_duration(light, "Total"),
        "heavy_wall_s": last_duration(heavy, "Wall-clock time"),
        "aggregation_latency_s": None,
        "original_recovery_ms": None,
        "original_heavy_storage_mb": after["heavy"].get("storage_mb"),
        "original_light_storage_mb": after["light"].get("storage_mb"),
        "peak_heavy_memory_mb": after["heavy"]["peak_mb"],
    }
    recovery = last_duration(light, "Dropout key")
    result["original_recovery_ms"] = round(recovery * 1000, 6) if recovery is not None else None
    latency = re.findall(r"Aggregate complete: \d+ reports in ([0-9.]+(?:ns|µs|us|ms|s))", client)
    result["aggregation_latency_s"] = duration_s(latency[-1]) if latency else None
    result.update(dict.fromkeys(UNAVAILABLE))
    return result


def run_case(cloud, name, step, item, output, timeout):
    folder = remote_dir(name, step)
    config = {"num_clients": item.clients,
              "threshold": item.clients - (item.capacity or item.dropouts),
              "dropouts": item.dropouts, "length": item.measurements,
              "prover": {"type": "binary"} if item.bitwidth == 1 else
                        {"type": "range", "bitlength": item.bitwidth},
              "aggregator_addr": cloud.ip(cloud.args.heavy) + ":9000",
              "decryptor_addr": cloud.ip(cloud.args.light) + ":9001",
              "db_path": folder + "/server.db"}
    output.mkdir(parents=True, exist_ok=True)
    for stale_log in output.glob("client-*.log"):
        stale_log.unlink()
    (output / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    pids = {}
    try:
        for role, vm in (("heavy", cloud.args.heavy), ("light", cloud.args.light)):
            digest = cloud.ssh(vm, "sha256sum /home/nicholas/heli-baseline-119e970.tgz",
                               timeout=30).stdout.split()[0]
            if digest != ARCHIVE_SHA256:
                raise RuntimeError(f"{vm} source archive differs from baseline revision")
            cloud.ssh(vm, f"mkdir -p {shlex.quote(folder)}", timeout=30)
            cloud.gcloud("compute", "scp", str(output / "config.json"),
                         f"{vm}:{folder}/config.json", timeout=60)
            pids[role] = launch(cloud, vm, role, folder)
        time.sleep(2)
        before = {role: snapshot(cloud, vm, folder, role) for role, vm in
                  (("heavy", cloud.args.heavy), ("light", cloud.args.light))}
        client_logs = []
        round_before = None
        # Warm small runs to align with saved warm-proof observations. At
        # 10,000 clients a second full report pass made VM SSH unavailable,
        # so use the original single-round baseline procedure there.
        warmup = not item.setup_only and item.clients < 10_000
        modes = ("sim-setup",) if item.setup_only else (
            ("sim-setup", "sim-generate", "aggregate", "aggregate")
            if warmup else ("sim-setup", "sim-generate", "aggregate"))
        deadline = time.monotonic() + timeout
        for turn, mode in enumerate(modes):
            remaining = int(deadline - time.monotonic())
            if remaining < 1:
                raise RuntimeError(f"case exceeded {timeout}s workload limit before {mode}")
            command = (f"cd /home/nicholas/heli; RUST_LOG=info "
                       f"timeout {remaining}s ./target/release/exp_client "
                       f"{shlex.quote(folder + '/config.json')} --mode {mode} "
                       f"{'--clear-db' if mode == 'sim-setup' else ''}")
            result = cloud.ssh(cloud.args.heavy, command, timeout=remaining + 30, check=False)
            text = result.stdout + result.stderr
            log_name = ("client-warmup.log" if warmup and mode == "aggregate" and turn == 2
                        else f"client-{mode}.log")
            (output / log_name).write_text(text)
            client_logs.append(text)
            if result.returncode:
                raise RuntimeError(f"client {mode} failed ({result.returncode}); see {log_name}")
            if mode == "sim-setup":
                wait_setup(cloud, folder, pids, deadline)
            if (mode == "aggregate" and turn == 2 and warmup) or (
                mode == "sim-generate" and not warmup
            ):
                round_before = {role: snapshot(cloud, vm, folder, role) for role, vm in
                                (("heavy", cloud.args.heavy), ("light", cloud.args.light))}
        after = {role: snapshot(cloud, vm, folder, role) for role, vm in
                 (("heavy", cloud.args.heavy), ("light", cloud.args.light))}
        for role, vm in (("heavy", cloud.args.heavy), ("light", cloud.args.light)):
            result = cloud.ssh(vm, f"cat {shlex.quote(folder + '/' + role + '.log')}", timeout=30)
            (output / f"{role}.log").write_text(result.stdout)
            path = folder + "/server.db" + ("_decryptor" if role == "light" else "")
            size = cloud.ssh(vm, f"du -sb {shlex.quote(path)} | cut -f1", timeout=30, check=False)
            after[role]["storage_mb"] = (int(size.stdout.strip()) / 1e6
                                          if size.returncode == 0 and size.stdout.strip().isdigit() else None)
        result = metrics(item, (output / "heavy.log").read_text(),
                         (output / "light.log").read_text(), "\n".join(client_logs),
                         before, round_before or before, after)
        if not item.setup_only and any(result[key] is None for key in
                                       ("server_to_server_bytes", "light_wall_s",
                                        "heavy_wall_s", "aggregation_latency_s",
                                        "original_recovery_ms")):
            raise RuntimeError("required online metrics missing from server/client logs")
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return result
    finally:
        for role, vm in (("heavy", cloud.args.heavy), ("light", cloud.args.light)):
            if role in pids:
                log = cloud.ssh(vm, f"cat {shlex.quote(folder + '/' + role + '.log')}",
                                timeout=30, check=False)
                if log.returncode == 0:
                    (output / f"{role}.log").write_text(log.stdout)
                pid = pids[role]
                stop = (f"kill {pid} 2>/dev/null || true; "
                        f"for i in 1 2 3 4 5 6 7 8 9 10; do "
                        f"kill -0 {pid} 2>/dev/null || exit 0; sleep 0.2; done; "
                        f"kill -9 {pid} 2>/dev/null || true")
                cloud.ssh(vm, stop, timeout=30, check=False)


def index(folder):
    rows = [(int(path.parent.name.split("-")[-1]), json.loads(path.read_text()))
            for path in sorted(folder.glob("step-*/result.json"))]
    if rows:
        with (folder / "index.csv").open("w", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=["step", *rows[0][1].keys()])
            writer.writeheader()
            writer.writerows([{"step": n, **row} for n, row in rows])


def retryable_transport_error(folder, error):
    details = [str(error)]
    for path in folder.glob("client-*.log"):
        details.append(path.read_text(errors="replace")[-3000:])
    combined = "\n".join(details)
    return any(marker in combined for marker in (
        "gcloud crashed", "ConnectionResetError", "Connection reset by peer",
        "Timeout, server", "return code [255]", "timed out after 30 seconds"))


def run_case_with_retries(cloud, name, step, item, dest, timeout):
    for attempt in range(3):
        try:
            return run_case(cloud, name, step, item, dest, timeout)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            if attempt == 2 or not retryable_transport_error(dest, error):
                raise
            print(f"{name} step {step}: transient GCP transport error; "
                  f"retrying case from clean setup ({attempt + 1}/2)", flush=True)
            time.sleep(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default="cs152-team13")
    parser.add_argument("--zone", default="us-central1-a")
    parser.add_argument("--heavy", default="heli-baseline-heavy")
    parser.add_argument("--light", default="heli-baseline-light")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("plan", "sweep"):
        p = sub.add_parser(action)
        p.add_argument("--experiment", action="append", choices=NAMES)
        p.add_argument("--match-results-dir", type=Path, default=DEFAULT_MATCH_RESULTS)
        p.add_argument("--max-clients", type=int, default=1_000)
        p.add_argument("--max-dropouts", type=int, default=100)
        p.add_argument("--max-measurements", type=int, default=32)
        p.add_argument("--max-work-units", type=int, default=10_000)
        p.add_argument("--max-dlog-bound", type=int, default=100_000)
    sweep = sub.choices["sweep"]
    sweep.add_argument("--through-step", type=int, default=1)
    sweep.add_argument("--max-case-seconds", type=int, default=900)
    sweep.add_argument("--max-vm-seconds", type=int, default=1_800)
    sweep.add_argument("--max-peak-memory-mb", type=float, default=48_000)
    sweep.add_argument("--reuse-vms", action="store_true",
                       help="keep the VMs running across completed steps; always stop on exit")
    sweep.add_argument("--output", type=Path, default=ROOT / "bench-results" / "baseline")
    args = parser.parse_args()
    names = args.experiment or list(NAMES[:-1])
    plans = {name: matched_cases(args.match_results_dir) if name == "matched" else experiment(name)
             for name in names}
    if args.action == "plan":
        for name in names:
            print(f"\n{name}")
            for step, item in enumerate(plans[name], 1):
                reason = gate(item, args)
                print(f"  {step:2} {item.phase:6} {item.label:29} "
                      f"n={item.clients:,} d={item.dropouts:,} m={item.measurements} "
                      f"bits={item.bitwidth}: {'blocked: ' + reason if reason else 'allowed'}"
                      + (f" [{', '.join(item.sources)}]" if item.sources else ""))
        return
    if not args.experiment:
        parser.error("sweep requires --experiment")
    if min(args.max_case_seconds, args.max_vm_seconds, args.through_step) < 1:
        parser.error("time limits and --through-step must be positive")
    if any(not item.supported for name in names for item in plans[name][:args.through_step]):
        parser.error("SNARK experiments require the modified Heli runner; original Heli has no SNARK")
    cloud = Cloud(args)
    reuse_started = False
    try:
        for name in names:
            plan = plans[name]
            if args.through_step > len(plan):
                parser.error(f"{name} has only {len(plan)} steps")
            folder = args.output / name
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "plan.json").write_text(json.dumps([asdict(x) for x in plan], indent=2) + "\n")
            spent = 0.0
            for step, item in enumerate(plan[:args.through_step], 1):
                dest = folder / f"step-{step:02d}"
                result_path = dest / "result.json"
                if result_path.exists():
                    saved = json.loads(result_path.read_text())
                    if any(saved.get(field) != getattr(item, field) for field in
                           ("clients", "dropouts", "measurements", "bitwidth", "capacity")):
                        raise RuntimeError(f"{dest} has mismatched saved parameters")
                    print(f"{name} step {step}: already complete")
                    spent += json.loads((dest / "step.json").read_text()).get("vm_wall_s", 0)
                    continue
                reason = gate(item, args)
                if reason:
                    raise RuntimeError(f"{name} step {step} blocked: {reason}; inspect prior results before raising the gate")
                if spent >= args.max_vm_seconds:
                    raise RuntimeError("VM wall-time budget exhausted")
                start = time.monotonic()
                print(f"{name} step {step}/{len(plan)}: n={item.clients} d={item.dropouts} "
                      f"m={item.measurements} bits={item.bitwidth}", flush=True)
                if args.reuse_vms:
                    if not reuse_started:
                        reuse_started = True
                        cloud.start()
                    result = run_case_with_retries(
                        cloud, name, step, item, dest, args.max_case_seconds)
                else:
                    try:
                        cloud.start()
                        result = run_case_with_retries(
                            cloud, name, step, item, dest, args.max_case_seconds)
                    finally:
                        cloud.stop()
                elapsed = time.monotonic() - start
                spent += elapsed
                (dest / "step.json").write_text(json.dumps({"case": asdict(item),
                                                              "vm_wall_s": elapsed}, indent=2) + "\n")
                index(folder)
                if result["peak_heavy_memory_mb"] > args.max_peak_memory_mb:
                    raise RuntimeError("peak heavy-server memory exceeded the stop limit")
                if spent >= args.max_vm_seconds and step < args.through_step:
                    raise RuntimeError("VM wall-time budget exhausted after completed step")
            print(f"{name}: completed through step {args.through_step}")
    finally:
        if reuse_started:
            cloud.stop()


if __name__ == "__main__":
    main()
