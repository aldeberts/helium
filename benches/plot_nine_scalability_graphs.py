#!/usr/bin/env python3
"""Plot nine measured scalings from original Heli and the improved SNARK."""

import argparse
import json
import statistics
import textwrap
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.ticker import FuncFormatter

from plot_heli_comparison import BLUE, ORANGE, GRID, ROOT, new_result


DEFAULT_RESULTS = ROOT / "bench-results/fair-baseline-rerun-2026-11-30"
DEFAULT_OUTPUT = ROOT / "benches/figures/nine-scalability-2026-11-30"
ADDITIONS = ROOT / "bench-results/nine-scalability-additions-2026-12-09"


def read_baseline(root):
    grouped = defaultdict(list)
    paths = sorted(root.glob("repetition-*/matched/step-*/result.json"))
    paths += sorted((ADDITIONS / "baseline").glob("repetition-*/matched/step-*/result.json"))
    for path in paths:
        row = json.loads(path.read_text())
        key = (row["clients"], row["capacity"], row["dropouts"],
               row["measurements"], row["bitwidth"])
        grouped[key].append(row)
    return grouped


def warm_light_cpu_ms(case):
    """Replace the first verification CPU sample with its measured warm median.

    The single full-round CPU observation includes the first verification;
    repeated verifications were taken immediately afterward. This adjustment
    removes first-use timing spikes without changing any saved raw result.
    """
    samples = case["light_verify_cpu_nanos"]
    if len(samples) < 2:
        raise ValueError("warm light CPU requires repeated verification samples")
    return (case["light_round_cpu_nanos"] - samples[0]
            + statistics.median(samples[1:])) / 1e6


def improved_value(case, metric, divisor):
    if metric == "light_round_cpu_nanos":
        return warm_light_cpu_ms(case)
    return case[metric] / divisor


def saved_improved():
    grid = new_result("c256-grid")
    for case in grid["cases"]:
        case["protocol_total_bytes"] = (case["protocol_request_bytes"]
                                        + case["protocol_response_bytes"])
    dropout = {(c["dropouts"], c["measurements"]): c for c in grid["cases"]
               if c["bitwidth"] == 1}
    client = {}
    for n, run in [(100, "n100-c10"), (1000, "n1000-c100")]:
        cases = new_result(run)["cases"]
        for case in cases:
            case["protocol_total_bytes"] = (case["protocol_request_bytes"]
                                            + case["protocol_response_bytes"])
        client[n] = next(c for c in cases if c["measurements"] == 32)
    for path in sorted((ADDITIONS / "modified").glob("n*-c*/result.json")):
        run = json.loads(path.read_text())
        cases = [c for c in run["cases"] if c["dropouts"] == run["capacity"]
                 and c["measurements"] == 32 and c["bitwidth"] == 1]
        if len(cases) != 1:
            raise ValueError(f"expected one warm 32-measurement case in {path}")
        case = cases[0]
        case["protocol_total_bytes"] = (case["protocol_request_bytes"]
                                        + case["protocol_response_bytes"])
        client[run["clients"]] = case
    measurement = {c["measurements"]: c for c in grid["cases"]
                   if c["dropouts"] == 256 and c["bitwidth"] == 1}
    return dropout, client, measurement


def stat(values):
    return statistics.median(values), min(values), max(values)


def setup_ax(ax, xlabel, ylabel, *, logx=False, logy=False):
    if logx:
        ax.set_xscale("log")
    if logy:
        ax.set_yscale("log")
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=9)


def finish(fig, number, slug, title, note, out, pdf):
    fig.suptitle(f"{number}. {title}", x=0.08, ha="left", fontsize=15,
                 fontweight="bold")
    fig.text(0.08, 0.02, textwrap.fill(note, width=100), va="bottom",
             color="#45515c", fontsize=8.5)
    fig.tight_layout(rect=(0.05, 0.16, 0.99, 0.90))
    stem = f"{number:02d}_{slug}"
    fig.savefig(out / f"{stem}.png", dpi=190, bbox_inches="tight")
    fig.savefig(out / f"{stem}.svg", bbox_inches="tight")
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def baseline_series(grouped, keys, metric):
    if missing := [key for key in keys if key not in grouped]:
        raise ValueError(f"Missing original Heli reruns: {missing}")
    triplets = [stat([float(row[metric]) for row in grouped[key]]) for key in keys]
    return [t[0] for t in triplets], [t[1] for t in triplets], [t[2] for t in triplets]


def lines_with_range(ax, xs, values, low, high, label):
    ax.plot(xs, values, color=BLUE, marker="o", markersize=6, linewidth=2,
            label=label)
    ax.fill_between(xs, low, high, color=BLUE, alpha=0.14, linewidth=0)


def dropout_graph(number, name, title, metric, ylabel, grouped, improved, out, pdf,
                  *, mod_metric, mod_divisor=1, logy=False):
    dropouts = [10, 50, 100, 200, 256]
    keys = [(10000, 256, d, 32, 1) for d in dropouts]
    baseline, low, high = baseline_series(grouped, keys, metric)
    xs = [d / 100 for d in dropouts]
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    lines_with_range(ax, xs, baseline, low, high,
                     "Original Heli; median and range")
    modified = [improved_value(improved[(d, 32)], mod_metric, mod_divisor)
                for d in dropouts]
    ax.plot(xs, modified, color=ORANGE, marker="o", linewidth=2,
            label="Improved SNARK, warm; one proof sample")
    setup_ax(ax, "Actual dropout percentage of 10,000 clients", ylabel, logy=logy)
    ax.set_xticks([0.1, 0.5, 1, 2, 2.56])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:g}%"))
    note = ("Improved CPU replaces first verification with median of nine repeated verifications. "
            if number == 1 else "")
    finish(fig, number, name, title,
           note + "Capacity 256; 32 one-bit measurements. Original uses last-d IDs and full reports; "
           "improved uses first-d IDs and synthetic work. No warm pair at 0%, 5% or 10%.", out, pdf)


def client_graph(number, name, title, metric, ylabel, grouped, improved, out, pdf,
                 *, mod_metric, mod_divisor=1, logy=False):
    ns = sorted(n for n in improved if (n, n // 10, n // 10, 32, 1) in grouped)
    keys = [(n, n // 10, n // 10, 32, 1) for n in ns]
    baseline, low, high = baseline_series(grouped, keys, metric)
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    lines_with_range(ax, ns, baseline, low, high,
                     "Original Heli; median and range")
    ax.plot(ns, [improved_value(improved[n], mod_metric, mod_divisor)
                 for n in ns],
            color=ORANGE, marker="o", linewidth=2,
            label="Improved SNARK, warm; one proof sample")
    setup_ax(ax, "Registered clients", ylabel, logx=True, logy=logy)
    ax.set_xticks(ns)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    note = ("Improved CPU uses warm verification median. " if number == 4 else "")
    finish(fig, number, name, title,
           note + "10% dropouts, 32 one-bit measurements. Dropout IDs and measured CPU work "
           "differ between implementations.", out, pdf)


def measurement_graph(number, name, title, metric, ylabel, grouped, improved,
                      out, pdf, *, mod_metric, mod_divisor=1, logy=False):
    ms = [1, 8, 32, 128, 512]
    keys = [(10000, 256, 256, m, 1) for m in ms]
    baseline, low, high = baseline_series(grouped, keys, metric)
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    lines_with_range(ax, ms, baseline, low, high,
                     "Original Heli; median and range")
    modified = [improved_value(improved[m], mod_metric, mod_divisor)
                for m in ms]
    ax.plot(ms, modified, color=ORANGE, marker="o", linewidth=2,
            label="Improved SNARK, warm; one proof sample")
    setup_ax(ax, "One-bit measurements per client", ylabel, logx=True, logy=logy)
    ax.set_xticks(ms)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    note = ("Improved CPU uses warm verification median. " if number == 7 else "")
    finish(fig, number, name, title,
           note + "10,000 clients, 256 dropouts (2.56%), bitwidth 1. Original full reports; "
           "improved synthetic server work. Both measured at capacity 256.", out, pdf)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    grouped = read_baseline(args.baseline_results)
    dropout, client, measurement = saved_improved()
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                         "axes.labelcolor": "#263543", "text.color": "#263543",
                         "figure.facecolor": "white", "axes.facecolor": "white"})
    with PdfPages(args.output / "nine_scalability_graphs.pdf") as pdf:
        dropout_graph(1, "light_cpu_vs_dropout_percent", "Light-server CPU versus dropout percentage",
                      "light_cpu_core_ms", "Light-server CPU (core-ms)", grouped, dropout,
                      args.output, pdf, mod_metric="light_round_cpu_nanos", mod_divisor=1e6)
        dropout_graph(2, "heavy_cpu_vs_dropout_percent", "Heavy-server CPU versus dropout percentage",
                      "heavy_cpu_core_s", "Heavy-server CPU (core-s)", grouped, dropout,
                      args.output, pdf, mod_metric="heavy_round_cpu_nanos", mod_divisor=1e9,
                      logy=True)
        dropout_graph(3, "bytes_vs_dropout_percent", "Server-to-server bytes versus dropout percentage",
                      "server_to_server_bytes", "Server-to-server bytes per round", grouped,
                      dropout, args.output, pdf, mod_metric="protocol_total_bytes")
        client_graph(4, "light_cpu_vs_clients", "Light-server CPU versus clients",
                     "light_cpu_core_ms", "Light-server CPU (core-ms)", grouped, client,
                     args.output, pdf, mod_metric="light_round_cpu_nanos", mod_divisor=1e6)
        client_graph(5, "heavy_cpu_vs_clients", "Heavy-server CPU versus clients",
                     "heavy_cpu_core_s", "Heavy-server CPU (core-s)", grouped, client,
                     args.output, pdf, mod_metric="heavy_round_cpu_nanos", mod_divisor=1e9,
                     logy=True)
        client_graph(6, "bytes_vs_clients", "Server-to-server bytes versus clients",
                     "server_to_server_bytes", "Server-to-server bytes per round", grouped,
                     client, args.output, pdf, mod_metric="protocol_total_bytes")
        measurement_graph(7, "light_cpu_vs_measurements", "Light-server CPU versus measurements",
                          "light_cpu_core_ms", "Light-server CPU (core-ms)", grouped,
                          measurement, args.output, pdf, mod_metric="light_round_cpu_nanos",
                          mod_divisor=1e6)
        measurement_graph(8, "heavy_cpu_vs_measurements", "Heavy-server CPU versus measurements",
                          "heavy_cpu_core_s", "Heavy-server CPU (core-s)", grouped,
                          measurement, args.output, pdf, mod_metric="heavy_round_cpu_nanos",
                          mod_divisor=1e9, logy=True)
        measurement_graph(9, "bytes_vs_measurements", "Server-to-server bytes versus measurements",
                          "server_to_server_bytes", "Server-to-server bytes per round", grouped,
                          measurement, args.output, pdf, mod_metric="protocol_total_bytes")
    print(f"Saved nine graphs and a PDF atlas to {args.output}")


if __name__ == "__main__":
    main()
