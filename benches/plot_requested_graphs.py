#!/usr/bin/env python3
"""Render the twelve requested Heli performance figures from preserved runs.

Run from helium: uv run --with matplotlib python benches/plot_requested_graphs.py
The R1CS figures use local-profile counts saved in constraint_profile.json.
"""

import argparse
import json
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.ticker import FuncFormatter

from plot_heli_comparison import BLUE, ORANGE, GRAY, GRID, ROOT, new_result, result, rows, snark_points, target_rows


DEFAULT_OUTPUT = ROOT / "benches/figures/requested-performance-2026-11-30"
GREEN = "#39846b"
PURPLE = "#7b5b9d"
RED = "#b75050"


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
    ax.legend(frameon=False, fontsize=9)


def line(ax, xs, ys, label, color, *, marker="o", linestyle="-"):
    ax.plot(xs, ys, label=label, color=color, marker=marker,
            linestyle=linestyle, markersize=6, linewidth=2)


def save(fig, number, slug, title, note, output, pdf):
    fig.suptitle(f"{number}. {title}", x=0.08, ha="left", fontsize=15,
                 fontweight="bold")
    fig.text(0.08, 0.025, note, va="bottom", color="#45515c", fontsize=8.5)
    fig.tight_layout(rect=(0.05, 0.10, 0.99, 0.91))
    stem = f"{number:02d}_{slug}"
    fig.savefig(output / f"{stem}.png", dpi=190, bbox_inches="tight")
    fig.savefig(output / f"{stem}.svg", bbox_inches="tight")
    pdf.savefig(fig, bbox_inches="tight")
    plt.close(fig)


def single():
    return plt.subplots(figsize=(9.5, 5.2))


def fixed_dropout_cases():
    return [c for c in new_result("c256-grid")["cases"]
            if c["measurements"] == 32 and c["bitwidth"] == 1]


def client_cases():
    a = new_result("n100-c10")["cases"][0]
    b = new_result("n1000-c100")["cases"][0]
    c = next(c for c in new_result("c256-grid")["cases"]
             if (c["dropouts"], c["measurements"], c["bitwidth"]) == (256, 1, 1))
    return [(100, a), (1000, b)], (10000, c)


def original_heavy_to_light(baseline, row):
    log = (baseline / "bench-results/baseline/target-2026-11-29/dropout"
           / f"step-{int(row['step']):02d}" / "light.log").read_text()
    traffic = re.findall(r"Sent (\d+)B, Recv (\d+)B", log)
    if not traffic:
        raise ValueError(f"No direction-specific traffic in step {row['step']}")
    sent, received = map(int, traffic[-1])
    assert sent + received == int(row["server_to_server_bytes"])
    return received


def graph_dropout_metric(number, slug, title, ylabel, base, improved,
                         original_key, modified_key, output, pdf, *, logy=False):
    fig, ax = single()
    line(ax, [int(r["dropouts"]) for r in base],
         [float(r[original_key]) for r in base], "Original Heli", BLUE)
    if modified_key == "heavy_round_cpu_nanos":
        line(ax, [c["dropouts"] for c in improved[1:]],
             [c[modified_key] / 1e9 for c in improved[1:]],
             "Improved SNARK, warm", ORANGE)
        ax.scatter([0], [improved[0][modified_key] / 1e9],
                   color=GRAY, marker="D", s=65, label="Improved SNARK, cold")
    else:
        line(ax, [c["dropouts"] for c in improved],
             [c[modified_key] / 1e6 for c in improved],
             "Improved SNARK, capacity 256", ORANGE)
    style(ax, "Actual dropouts among 10,000 clients", ylabel, logy=logy)
    save(fig, number, slug, title,
         "32 one-bit measurements. Original includes client report processing; improved uses synthetic server work. "
         "The improved fixed-capacity series ends at 256 dropouts.", output, pdf)


def graph_client_metric(number, slug, title, ylabel, base, output, pdf,
                        original_key, modified_key, *, scale, logy=False):
    matched, reduced = client_cases()
    fig, ax = single()
    line(ax, [int(r["clients"]) for r in base],
         [float(r[original_key]) for r in base], "Original Heli, 10% dropouts", BLUE)
    line(ax, [n for n, _ in matched],
         [c[modified_key] / scale for _, c in matched],
         "Improved SNARK, 10%, cold", ORANGE)
    ax.scatter([reduced[0]], [reduced[1][modified_key] / scale],
               color=ORANGE, marker="^", s=85,
               label="Improved SNARK, 2.56%, warm")
    style(ax, "Registered clients", ylabel, logx=True, logy=logy)
    ax.set_xticks([100, 1000, 10000, 100000, 1000000])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    save(fig, number, slug, title,
         "One one-bit measurement. The 10,000-client improved point has 256 dropouts; "
         "original has 1,000. CPU spans different server work.", output, pdf)


def graph_communication(base, improved, baseline, output, pdf):
    fig, ax = single()
    line(ax, [int(r["dropouts"]) for r in base],
         [original_heavy_to_light(baseline, r) for r in base],
         "Original Heli: light receive log", BLUE)
    line(ax, [c["dropouts"] for c in improved],
         [c["protocol_request_bytes"] for c in improved],
         "Improved SNARK: proof request", ORANGE)
    style(ax, "Actual dropouts among 10,000 clients", "Heavy-to-light bytes per round")
    save(fig, 5, "heavy_to_light_bytes", "Heavy-to-light communication",
         "Direction-specific application bytes; excludes light-to-heavy reply, client traffic, and one-time setup. "
         "The improved request is fixed-size for capacity 256.", output, pdf)


def graph_proofs(points, output, pdf):
    fig, ax = single()
    xs = [p["cap"] for p in points]
    line(ax, xs, [p["cold"] for p in points], "Cold proof", GRAY)
    line(ax, xs, [p["warm"] for p in points], "Warm proof", ORANGE)
    style(ax, "Circuit dropout capacity", "Proof generation wall time (s)", logx=True, logy=True)
    ax.set_xticks(xs)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    save(fig, 6, "proof_generation", "Cold and warm SNARK proof time",
         "10,000 clients. Cold at capacities 16 and 256 uses zero dropouts; warm uses full capacity. "
         "Original Heli has no SNARK.", output, pdf)


def graph_verify(points, output, pdf):
    fig, ax = single()
    xs = [p["cap"] for p in points]
    line(ax, xs, [p["verify"] for p in points], "Groth16 verification median", BLUE)
    style(ax, "Circuit dropout capacity", "Verification wall time (ms)", logx=True)
    ax.set_ylim(0, 8)
    ax.set_xticks(xs)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    save(fig, 7, "snark_verification", "SNARK verification time",
         "Groth16 verification only: excludes Paillier decryption and round framing. "
         "10,000 clients; original Heli has no SNARK.", output, pdf)


def profile_counts(output):
    profile = output / "constraint_profile.json"
    if not profile.exists():
        profile = DEFAULT_OUTPUT / "constraint_profile.json"
    data = json.loads(profile.read_text())
    return {int(row["capacity"]): row for row in data["rows"]
            if row["clients"] == 10000}


def graph_constraints(profile, output, pdf):
    measured = sorted(profile)
    assert len(measured) >= 2
    slope = (profile[measured[-1]]["total"] - profile[measured[0]]["total"]) / (measured[-1] - measured[0])
    assert all(profile[k]["total"] == profile[measured[0]]["total"] + slope * (k - measured[0])
               for k in measured)
    extrap = [32, 64, 128, 256, 368]
    fig, ax = single()
    line(ax, measured, [profile[k]["total"] for k in measured],
         "Locally synthesized", BLUE)
    line(ax, [measured[-1], *extrap],
         [profile[measured[-1]]["total"], *[profile[measured[-1]]["total"]
          + slope * (k - measured[-1]) for k in extrap]],
         "Derived from exact per-slot slope", ORANGE, linestyle="--")
    style(ax, "Circuit dropout capacity", "R1CS constraints", logx=True)
    xs = [1, 4, 8, 16, 32, 64, 128, 256, 368]
    ax.set_xticks(xs)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    save(fig, 8, "r1cs_constraints", "R1CS constraint count",
         f"10,000-client registry. Solid points are local synthesis; dashed points use the verified linear slope "
         f"({slope:,.0f} constraints per slot). No large-capacity synthesis is claimed.", output, pdf)


def graph_constraint_breakdown(profile, output, pdf):
    row = profile[max(profile)]
    other_range = (row["range"] - row["quotient_range"] - row["remainder_range"]
                   - row["carry_range"] - row["ciphertext_range"]
                   - row["aggregate_bound_range"])
    components = [
        ("Merkle authentication", row["merkle"], BLUE),
        ("Registered ciphertext range", row["ciphertext_range"], ORANGE),
        ("Quotient limb range", row["quotient_range"], ORANGE),
        ("Remainder limb range", row["remainder_range"], ORANGE),
        ("Carry range", row["carry_range"], ORANGE),
        ("Aggregate bound range", row["aggregate_bound_range"], ORANGE),
        ("Index / policy range", other_range, ORANGE),
        ("Paillier limb products", row["limb_products"], GREEN),
        ("Reduction equations", row["reduction"], PURPLE),
        ("Selection / padding", row["selection_padding"], RED),
    ]
    accounted = sum(v for _, v, _ in components)
    components.append(("Other / public binding", row["total"] - accounted, GRAY))
    assert all(v >= 0 for _, v, _ in components)
    fig, ax = plt.subplots(figsize=(10.5, 6.4))
    labels, values, colors = zip(*components)
    bars = ax.barh(labels[::-1], values[::-1], color=colors[::-1])
    for bar in bars:
        ax.text(bar.get_width() + row["total"] * 0.005,
                bar.get_y() + bar.get_height() / 2,
                f"{bar.get_width():,.0f}", va="center", fontsize=9)
    ax.set_xlim(0, max(values) * 1.22)
    ax.set_xlabel("R1CS constraints")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    save(fig, 9, "r1cs_breakdown", "R1CS constraint breakdown",
         f"Locally synthesized 10,000-client, capacity-{row['capacity']} circuit; total {row['total']:,}. "
         "Exclusive categories. Reduction equations exclude quotient, remainder and carry range checks; "
         "other includes public aggregate binding.", output, pdf)


def graph_memory(points, output, pdf):
    fig, ax = single()
    line(ax, [p["cap"] for p in points], [p["heavy"] for p in points],
         "Heavy VM peak RSS", ORANGE)
    style(ax, "Circuit dropout capacity", "Peak heavy-process RSS (decimal GB)", logx=True)
    ax.set_xticks([p["cap"] for p in points])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    save(fig, 10, "peak_prover_memory", "Peak prover memory",
         "10,000 clients. Peak process RSS includes prover state and registry; it is not isolated proof-only allocation.",
         output, pdf)


def graph_light_breakdown(base, improved, output, pdf):
    fig, ax = single()
    line(ax, [c["dropouts"] for c in improved],
         [sorted(c["snark_verify_nanos"])[len(c["snark_verify_nanos"]) // 2] / 1e6
          for c in improved], "SNARK verification, improved", BLUE)
    line(ax, [c["dropouts"] for c in improved],
         [sorted(c["decryption_nanos"])[len(c["decryption_nanos"]) // 2] / 1e6
          for c in improved], "Paillier decryption, improved", ORANGE)
    line(ax, [int(r["dropouts"]) for r in base],
         [float(r["original_recovery_ms"]) for r in base],
         "Key recovery, original Heli", GREEN)
    style(ax, "Actual dropouts among 10,000 clients", "Stage wall time (ms)", logy=True)
    save(fig, 11, "light_server_breakdown", "Light-server computation breakdown",
         "32 one-bit measurements. Verification/decryption are repeated-sample medians; original key recovery is "
         "one short sample. These stages belong to different protocols.", output, pdf)


def graph_setup(baseline, output, pdf):
    original = sorted(target_rows(baseline, "setup"), key=lambda r: int(r["clients"]))
    earlier = sorted((result(p) for p in
                      (ROOT / "bench-results/experiments/setup").glob("step-*/result.json")),
                     key=lambda r: r["clients"])
    improved = new_result("setup-n100k")
    xs = [r["clients"] for r in earlier]
    fig, axs = plt.subplots(1, 2, figsize=(12, 5.2))
    ax = axs[0]
    line(ax, xs, [r["additional_setup_s"] for r in earlier],
         "Earlier capacity-1 extension", GRAY)
    ax.scatter([100000], [improved["additional_setup_s"]],
               color=ORANGE, marker="D", s=75, label="Improved, capacity 1")
    style(ax, "Registered clients", "Extension setup wall time (s)", logx=True, logy=True)
    ax.set_title("Paillier + Groth16 + registry", fontsize=10)
    ax = axs[1]
    line(ax, [int(r["clients"]) for r in original],
         [float(r["heavy_cpu_core_s"]) for r in original],
         "Original Heli heavy-server setup", BLUE)
    style(ax, "Registered clients", "Original setup CPU (core-s)", logx=True, logy=True)
    ax.set_title("Original Heli (CPU, not wall time)", fontsize=10)
    for ax in axs:
        ax.set_xticks([100, 1000, 10000, 100000, 1000000])
        ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
        ax.tick_params(axis="x", labelrotation=30)
    save(fig, 12, "setup_vs_clients", "Setup time versus clients",
         "Separate panels and units: original Heli recorded setup CPU; extension recorded setup wall time. "
         "Earlier series uses a different circuit; improved 100,000-client point is capacity 1.", output, pdf)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                         "axes.labelcolor": "#263543", "text.color": "#263543",
                         "figure.facecolor": "white", "axes.facecolor": "white"})
    base_dropout = sorted(target_rows(args.baseline_root, "dropout"),
                          key=lambda r: int(r["dropouts"]))
    base_clients = sorted(target_rows(args.baseline_root, "clients"),
                          key=lambda r: int(r["clients"]))
    modified = fixed_dropout_cases()
    points = snark_points()
    profile = profile_counts(args.output)
    with PdfPages(args.output / "requested_performance_atlas.pdf") as pdf:
        graph_dropout_metric(1, "light_cpu_vs_dropouts", "Light-server CPU versus dropouts",
                             "Light-server CPU (core-ms)", base_dropout, modified,
                             "light_cpu_core_ms", "light_round_cpu_nanos", args.output, pdf)
        graph_client_metric(2, "light_cpu_vs_clients", "Light-server CPU versus clients",
                            "Light-server CPU (core-ms)", base_clients, args.output, pdf,
                            "light_cpu_core_ms", "light_round_cpu_nanos", scale=1e6)
        graph_dropout_metric(3, "heavy_cpu_vs_dropouts", "Heavy-server CPU versus dropouts",
                             "Heavy-server CPU (core-s)", base_dropout, modified,
                             "heavy_cpu_core_s", "heavy_round_cpu_nanos", args.output, pdf, logy=True)
        graph_client_metric(4, "heavy_cpu_vs_clients", "Heavy-server CPU versus clients",
                            "Heavy-server CPU (core-s)", base_clients, args.output, pdf,
                            "heavy_cpu_core_s", "heavy_round_cpu_nanos", scale=1e9, logy=True)
        graph_communication(base_dropout, modified, args.baseline_root, args.output, pdf)
        graph_proofs(points, args.output, pdf)
        graph_verify(points, args.output, pdf)
        graph_constraints(profile, args.output, pdf)
        graph_constraint_breakdown(profile, args.output, pdf)
        graph_memory(points, args.output, pdf)
        graph_light_breakdown(base_dropout, modified, args.output, pdf)
        graph_setup(args.baseline_root, args.output, pdf)
    print(f"Saved 12 PNGs, 12 SVGs, and PDF atlas to {args.output}")


if __name__ == "__main__":
    main()
