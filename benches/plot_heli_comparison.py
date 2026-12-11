#!/usr/bin/env python3
"""Plot original Heli GCP targets beside the improved Groth16 experiments.

Run with: uv run --with matplotlib python benches/plot_heli_comparison.py
The baseline root defaults to this repository's archived original Heli results.
No source data is modified. Outputs are SVG, PNG, and one PDF in benches/figures/.
"""

import argparse
import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.ticker import FuncFormatter


ROOT = Path(__file__).resolve().parents[1]
BLUE = "#24527a"
ORANGE = "#d87524"
GRAY = "#677482"
GRID = "#dce3e9"
CAPACITIES = (1, 4, 16, 32, 64, 128, 256, 368)


def rows(path):
    with path.open(newline="") as source:
        return list(csv.DictReader(source))


def target_rows(baseline_root, name):
    path = baseline_root / "bench-results/baseline/target-2026-11-29" / name / "index.csv"
    return [row for row in rows(path) if row["phase"] == "target"]


def result(path):
    return json.loads(path.read_text())


def new_result(name):
    return result(ROOT / "bench-results/evaluation-3h-2026-11-29" / name / "result.json")


def f(row, key):
    return float(row[key])


def case_metric(case, name):
    if name == "light_cpu":
        return case["light_round_cpu_nanos"] / 1e6
    if name == "heavy_cpu":
        return case["heavy_round_cpu_nanos"] / 1e9
    if name == "bytes":
        return case["protocol_request_bytes"] + case["protocol_response_bytes"]
    if name == "round_s":
        return case["server_round_nanos"] / 1e9
    raise KeyError(name)


def style(ax, xlabel, ylabel, *, logx=False, logy=False):
    if logx:
        ax.set_xscale("log")
    if logy:
        ax.set_yscale("log")
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(labelsize=9)


def line(ax, xs, ys, label, color, *, linestyle="-", marker="o"):
    ax.plot(xs, ys, label=label, color=color, linestyle=linestyle,
            marker=marker, markersize=6, linewidth=2.1)


def finish(fig, name, title, note, output, pdf):
    fig.suptitle(title, fontsize=16, fontweight="bold", x=0.055, ha="left")
    fig.text(0.055, 0.025, note, fontsize=9, color="#45515c", va="bottom")
    fig.tight_layout(rect=(0.03, 0.09, 0.99, 0.90))
    fig.savefig(output / f"{name}.svg", bbox_inches="tight")
    fig.savefig(output / f"{name}.png", dpi=190, bbox_inches="tight")
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def chart_dropout(base, mod, output, pdf):
    original = sorted(target_rows(base, "dropout"), key=lambda r: int(r["dropouts"]))
    modified = [c for c in mod["cases"] if c["measurements"] == 32 and c["bitwidth"] == 1]
    xs_o = [int(r["dropouts"]) for r in original]
    xs_m = [c["dropouts"] for c in modified]
    fig, axs = plt.subplots(1, 3, figsize=(15, 4.5))
    specs = (
        ("light_cpu_core_ms", "light_cpu", "Light CPU (core-ms)"),
        ("server_to_server_bytes", "bytes", "Server-to-server bytes"),
        ("heavy_cpu_core_s", "heavy_cpu", "Heavy CPU (core-s)"),
    )
    for ax, (old_key, new_key, ylabel) in zip(axs, specs):
        line(ax, xs_o, [f(r, old_key) for r in original], "Original Heli", BLUE)
        if new_key == "heavy_cpu":
            line(ax, xs_m[1:], [case_metric(c, new_key) for c in modified[1:]],
                 "Improved SNARK, warm", ORANGE)
            ax.scatter([0], [case_metric(modified[0], new_key)], marker="D",
                       s=55, color=GRAY, label="SNARK, cold")
            ax.set_yscale("log")
        else:
            line(ax, xs_m, [case_metric(c, new_key) for c in modified],
                 "Improved SNARK, capacity 256", ORANGE)
        style(ax, "Actual dropouts of 10,000 clients", ylabel)
        ax.legend(fontsize=8, frameon=False, loc="best")
    finish(fig, "01_dropout_scalability", "1  Dropout scalability",
           "32 one-bit measurements. Original: full report processing; SNARK: server-only synthetic work. "
           "No SNARK samples above 256 dropouts.",
           output, pdf)


def chart_clients(base, small, medium, large, output, pdf):
    original = sorted(target_rows(base, "clients"), key=lambda r: int(r["clients"]))
    matched = [(100, small["cases"][0]), (1000, medium["cases"][0])]
    reduced = next(c for c in large["cases"] if c["dropouts"] == 256
                   and c["measurements"] == 1 and c["bitwidth"] == 1)
    xs_o = [int(r["clients"]) for r in original]
    fig, axs = plt.subplots(1, 3, figsize=(15, 4.5))
    specs = (
        ("light_cpu_core_ms", "light_cpu", "Light CPU (core-ms)"),
        ("server_to_server_bytes", "bytes", "Server-to-server bytes"),
        ("heavy_cpu_core_s", "heavy_cpu", "Heavy CPU (core-s)"),
    )
    for ax, (old_key, new_key, ylabel) in zip(axs, specs):
        line(ax, xs_o, [f(r, old_key) for r in original],
             "Original Heli, 10% dropouts", BLUE)
        line(ax, [x for x, _ in matched],
             [case_metric(c, new_key) for _, c in matched],
             "SNARK, 10% dropouts, cold", ORANGE)
        ax.scatter([10000], [case_metric(reduced, new_key)], marker="^",
                   s=75, color=ORANGE, label="SNARK, 2.56% dropouts, warm")
        style(ax, "Registered clients", ylabel, logx=True,
              logy=new_key in ("bytes", "heavy_cpu"))
        ax.set_xticks(xs_o)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
        ax.tick_params(axis="x", labelrotation=35)
        ax.legend(fontsize=8, frameon=False, loc="best")
    finish(fig, "02_client_scalability", "2  Client scalability",
           "One one-bit measurement. The 10,000-client SNARK marker uses 256 dropouts (2.56%), "
           "and is outside the matched 10% series. CPU spans different server work.",
           output, pdf)


def chart_measurements(base, mod, output, pdf):
    original = sorted(target_rows(base, "measurements"), key=lambda r: int(r["measurements"]))
    modified = sorted([c for c in mod["cases"] if c["dropouts"] == 256
                       and c["bitwidth"] == 1], key=lambda c: c["measurements"])
    xs = [int(r["measurements"]) for r in original]
    fig, axs = plt.subplots(1, 3, figsize=(15, 4.5))
    specs = (
        ("light_cpu_core_ms", "light_cpu", "Light CPU (core-ms)"),
        ("heavy_cpu_core_s", "heavy_cpu", "Heavy CPU (core-s)"),
        ("server_to_server_bytes", "bytes", "Server-to-server bytes"),
    )
    for ax, (old_key, new_key, ylabel) in zip(axs, specs):
        line(ax, xs, [f(r, old_key) for r in original],
             "Original Heli, 1,000 dropouts", BLUE)
        line(ax, [c["measurements"] for c in modified],
             [case_metric(c, new_key) for c in modified],
             "Improved SNARK, 256 dropouts", ORANGE)
        style(ax, "Measurements per client", ylabel, logx=True,
              logy=new_key == "heavy_cpu")
        ax.set_xticks(xs)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
        ax.legend(fontsize=8, frameon=False, loc="best")
    finish(fig, "03_measurement_scalability", "3  Measurement scalability",
           "10,000 clients, one-bit measurements. Dropout counts differ; original includes client "
           "report processing, SNARK run uses synthetic server work.",
           output, pdf)


def chart_bitwidth(base, mod, output, pdf):
    original = sorted(target_rows(base, "bitwidth"), key=lambda r: int(r["bitwidth"]))
    modified = sorted([c for c in mod["cases"] if c["dropouts"] == 256
                       and c["measurements"] == 1], key=lambda c: c["bitwidth"])
    xs = [int(r["bitwidth"]) for r in original]
    fig, axs = plt.subplots(1, 3, figsize=(15, 4.5))
    specs = (
        ("light_cpu_core_ms", "light_cpu", "Light CPU (core-ms)"),
        ("heavy_cpu_core_s", "heavy_cpu", "Heavy CPU (core-s)"),
        ("server_to_server_bytes", "bytes", "Server-to-server bytes"),
    )
    for ax, (old_key, new_key, ylabel) in zip(axs, specs):
        line(ax, xs, [f(r, old_key) for r in original],
             "Original Heli, 1,000 dropouts", BLUE)
        line(ax, [c["bitwidth"] for c in modified],
             [case_metric(c, new_key) for c in modified],
             "Improved SNARK, 256 dropouts", ORANGE)
        style(ax, "Measurement bitwidth", ylabel, logy=new_key == "heavy_cpu")
        ax.set_xticks(xs)
        ax.legend(fontsize=8, frameon=False, loc="best")
    finish(fig, "04_bitwidth_scalability", "4  Measurement bitwidth",
           "10,000 clients, one measurement. Dropout counts and server workloads differ; "
           "communication excludes client traffic.",
           output, pdf)


def snark_points():
    points = []
    for cap in CAPACITIES:
        if cap in (16, 32, 64, 128):
            run = result(ROOT / "bench-results/improved-groth16-gcp-2026-11-29"
                         / f"c{cap}/result.json")
            cold = run["cases"][0]
            warm = run["cases"][-1]
            cold_s = cold["snark_prove_nanos"][0] / 1e9
            warm_s = warm["snark_prove_nanos"][1] / 1e9
            verify = sorted(warm["snark_verify_nanos"])
        elif cap == 256:
            run = new_result("c256-grid")
            cold = run["cases"][0]
            warm = next(c for c in run["cases"] if c["dropouts"] == 256
                        and c["measurements"] == 32)
            cold_s = cold["snark_prove_nanos"][0] / 1e9
            warm_s = warm["snark_prove_nanos"][0] / 1e9
            verify = sorted(warm["snark_verify_nanos"])
        else:
            run = new_result(f"c{cap}")
            warm = run["cases"][0]
            cold_s = warm["snark_prove_nanos"][0] / 1e9
            warm_s = warm["snark_prove_nanos"][1] / 1e9
            verify = sorted(warm["snark_verify_nanos"])
        mid = (verify[4] + verify[5]) / 2e6
        points.append(dict(cap=cap, cold=cold_s, warm=warm_s, verify=mid,
                           heavy=run["heavy_peak_prover_memory_mb"] / 1000,
                           light=run["light_peak_rss_kib"] * 1024 / 1e9,
                           key=run["proving_key_bytes"] / 1e6))
    return points


def chart_snark(output, pdf):
    points = snark_points()
    xs = [p["cap"] for p in points]
    fig, axs = plt.subplots(2, 2, figsize=(12, 8))
    ax = axs[0, 0]
    line(ax, xs, [p["cold"] for p in points], "Cold", GRAY)
    line(ax, xs, [p["warm"] for p in points], "Warm", ORANGE)
    style(ax, "Circuit dropout capacity", "Proof generation (s)", logx=True, logy=True)
    ax.legend(frameon=False, fontsize=9)
    ax = axs[0, 1]
    line(ax, xs, [p["heavy"] for p in points], "Heavy VM", ORANGE)
    line(ax, xs, [p["light"] for p in points], "Light VM", BLUE)
    style(ax, "Circuit dropout capacity", "Peak RSS (GB)", logx=True)
    ax.legend(frameon=False, fontsize=9)
    ax = axs[1, 0]
    line(ax, xs, [p["verify"] for p in points], "Groth16 only", BLUE)
    style(ax, "Circuit dropout capacity", "Verification median (ms)", logx=True)
    ax.set_ylim(0, 8)
    ax = axs[1, 1]
    line(ax, xs, [p["key"] for p in points], "Serialized proving key", ORANGE)
    style(ax, "Circuit dropout capacity", "Proving key (MB)", logx=True)
    ax.text(0.03, 0.95, "Proof size: 192 bytes at every capacity",
            transform=ax.transAxes, va="top", fontsize=9, color=GRAY)
    for ax in axs.flat:
        ax.set_xticks(xs)
        ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
        ax.tick_params(axis="x", labelrotation=30)
    finish(fig, "05_snark_scalability", "5  Groth16 scalability",
           "10,000 registered clients. Capacities 16 and 256 first proved zero dropouts; their "
           "warm points used capacity. Others used dropouts equal to capacity. Original Heli has no SNARK.",
           output, pdf)


def chart_setup(base, output, pdf):
    original = sorted(target_rows(base, "setup"), key=lambda r: int(r["clients"]))
    old_runs = []
    for path in (ROOT / "bench-results/experiments/setup").glob("step-*/result.json"):
        old_runs.append(result(path))
    old_runs.sort(key=lambda r: r["clients"])
    improved = new_result("setup-n100k")
    xs = [int(r["clients"]) for r in original]
    fig, axs = plt.subplots(1, 2, figsize=(13, 4.8))
    ax = axs[0]
    line(ax, xs, [f(r, "original_heavy_storage_mb") for r in original],
         "Original Heli heavy state", BLUE)
    line(ax, [r["clients"] for r in old_runs],
         [r["heavy_additional_storage_mb"] for r in old_runs],
         "Extension extra state, earlier circuit", GRAY, linestyle="--")
    ax.scatter([100000], [improved["heavy_additional_storage_mb"]],
               marker="D", s=75, color=ORANGE,
               label="Extension extra state, improved")
    style(ax, "Registered clients", "Serialized heavy state (MB)", logx=True, logy=True)
    ax.set_xticks(xs)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax.tick_params(axis="x", labelrotation=30)
    ax.legend(fontsize=8, frameon=False)
    ax = axs[1]
    stages = (("Paillier keygen", "paillier_keygen_nanos"),
              ("Groth16 setup", "snark_setup_nanos"),
              ("Key encryption", "encryption_nanos"),
              ("Merkle tree", "merkle_nanos"))
    colors = (GRAY, BLUE, ORANGE, "#75a88b")
    bottom = 0
    for (label, key), color in zip(stages, colors):
        value = improved[key] / 1e9
        ax.bar(["100,000 clients"], [value], bottom=[bottom],
               label=label, color=color, width=0.48)
        bottom += value
    style(ax, "", "Improved extension setup wall time (s)")
    ax.legend(fontsize=8, frameon=False, loc="upper right")
    ax.text(0.03, 0.93, "Original Heli has none of these four stages",
            transform=ax.transAxes, va="top", fontsize=9, color=GRAY)
    finish(fig, "06_setup_scalability", "6  Setup and storage",
           "Original state and extension additional state are different quantities. Earlier extension "
           "capacity-1 data cover 100–1,000,000 clients; improved 100,000-client setup is measured separately.",
           output, pdf)


def chart_breakdown(base, mod, small, output, pdf):
    original = sorted(target_rows(base, "breakdown"), key=lambda r: int(r["dropouts"]))
    modified = [c for c in mod["cases"] if c["measurements"] == 32
                and c["bitwidth"] == 1]
    one = next(c for c in small["cases"] if c["dropouts"] == 1)
    fig, axs = plt.subplots(1, 3, figsize=(15, 4.5))
    ax = axs[0]
    line(ax, [int(r["dropouts"]) for r in original],
         [f(r, "original_recovery_ms") * 1000 for r in original],
         "Original Heli GCP", BLUE)
    ref = sorted([*modified, one], key=lambda c: c["dropouts"])
    line(ax, [c["dropouts"] for c in ref],
         [c["original_recovery_nanos"] / 1000 for c in ref],
         "Original PRF in SNARK harness", ORANGE)
    style(ax, "Actual dropouts", "PRF recovery (microseconds)", logy=True)
    ax.legend(fontsize=8, frameon=False)
    ax = axs[1]
    xs = [c["dropouts"] for c in modified]
    line(ax, xs, [c["aggregation_nanos"][0] / 1e6 for c in modified],
         "Paillier aggregation", GRAY)
    line(ax, xs, [sorted(c["decryption_nanos"])[4] / 1e6 for c in modified],
         "Paillier decryption", ORANGE)
    line(ax, xs, [sorted(c["snark_verify_nanos"])[4] / 1e6 for c in modified],
         "Groth16 verification", BLUE)
    style(ax, "Actual dropouts", "Light/aggregation stages (ms)", logy=True)
    ax.legend(fontsize=8, frameon=False)
    ax = axs[2]
    line(ax, xs[1:], [c["snark_prove_nanos"][0] / 1e9 for c in modified[1:]],
         "Warm proof, capacity 256", ORANGE)
    ax.scatter([0], [modified[0]["snark_prove_nanos"][0] / 1e9],
               marker="D", s=60, color=GRAY, label="Cold proof")
    style(ax, "Actual dropouts", "Groth16 proving (s)", logy=True)
    ax.legend(fontsize=8, frameon=False)
    finish(fig, "07_dropout_breakdown", "7  Dropout computation breakdown",
           "PRF microsecond timings are noisy single samples. Capacity-256 stages use 32 measurements; "
           "the one-dropout PRF reference is from a capacity-16 run.",
           output, pdf)


def chart_end_to_end(base, small, medium, large, output, pdf):
    original = sorted(target_rows(base, "end-to-end"), key=lambda r: int(r["clients"]))
    modified = [
        (100, next(c for c in small["cases"] if c["measurements"] == 32), 10),
        (1000, next(c for c in medium["cases"] if c["measurements"] == 32), 100),
        (10000, next(c for c in large["cases"] if c["dropouts"] == 256
                     and c["measurements"] == 32), 256),
    ]
    fig, axs = plt.subplots(1, 2, figsize=(12, 4.8))
    ax = axs[0]
    xs_o = [int(r["clients"]) for r in original]
    ys_o = [f(r, "aggregation_latency_s") for r in original]
    line(ax, xs_o, ys_o, "Original Heli", BLUE)
    for x, y, row in zip(xs_o, ys_o, original):
        ax.annotate(f"d={int(row['dropouts']):,}", (x, y), xytext=(5, 6),
                    textcoords="offset points", fontsize=8)
    style(ax, "Registered clients", "Client-to-result latency (s)", logx=True, logy=True)
    ax.set_xticks(xs_o)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax.set_title("Original: full client submission", fontsize=11)
    ax = axs[1]
    xs_m = [x for x, _, _ in modified]
    ys_m = [case_metric(c, "round_s") for _, c, _ in modified]
    line(ax, xs_m, ys_m, "Improved SNARK, warm", ORANGE)
    for x, y, d in zip(xs_m, ys_m, [d for _, _, d in modified]):
        ax.annotate(f"d={d:,}", (x, y), xytext=(5, 6),
                    textcoords="offset points", fontsize=8)
    style(ax, "Registered clients", "Server-only latency (s)", logx=True, logy=True)
    ax.set_xticks(xs_m)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax.set_title("Modified: proof and synthetic server work", fontsize=11)
    finish(fig, "08_end_to_end_scopes", "8  Aggregation latency scopes",
           "Separate axes intentionally: original includes client report submission, verification, and ingestion; "
           "modified excludes them. Its 10,000-client point has 256 dropouts, not 10%. Do not compute a speedup.",
           output, pdf)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-root", type=Path,
                        default=ROOT)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "benches/figures/heli-comparison-2026-11-30")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                         "axes.labelcolor": "#263543", "text.color": "#263543",
                         "figure.facecolor": "white", "axes.facecolor": "white"})
    large = new_result("c256-grid")
    small = new_result("n100-c10")
    medium = new_result("n1000-c100")
    one = new_result("c16-grid")
    with PdfPages(args.output / "heli_comparison_atlas.pdf") as pdf:
        chart_dropout(args.baseline_root, large, args.output, pdf)
        chart_clients(args.baseline_root, small, medium, large, args.output, pdf)
        chart_measurements(args.baseline_root, large, args.output, pdf)
        chart_bitwidth(args.baseline_root, large, args.output, pdf)
        chart_snark(args.output, pdf)
        chart_setup(args.baseline_root, args.output, pdf)
        chart_breakdown(args.baseline_root, large, one, args.output, pdf)
        chart_end_to_end(args.baseline_root, small, medium, large, args.output, pdf)
    print(f"Saved 8 comparison graphs and a PDF atlas to {args.output}")


if __name__ == "__main__":
    main()
