#!/usr/bin/env python3
"""Plot measured heavy and light server computation by wall-clock stage."""

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "bench-results/evaluation-3h-2026-11-29/c256-grid/result.json"
DEFAULT_OUTPUT = ROOT / "benches/figures/server-wall-breakdown-2026-11-30"
DROPOUTS = (10, 50, 100, 200, 256)
COLORS = ("#3267a8", "#42a5a1", "#99c5bd", "#adb8c1",
          "#e99b37", "#d35f4c", "#9b78bc")


def components(case):
    prove = case["heavy_prove_nanos"][0]
    snark_prove = case["snark_prove_nanos"][0]
    verify = case["light_verify_nanos"][0]
    snark_verify = case["snark_verify_nanos"][0]
    decrypt = case["decryption_nanos"][0]
    heavy = (snark_prove, prove - snark_prove,
             case["report_aggregation_nanos"], case["aggregate_decode_nanos"])
    light = (snark_verify, decrypt, verify - snark_verify - decrypt,
             case["mask_nanos"])
    if min(*heavy, *light) < 0:
        raise ValueError(f"Stage times exceed their operation at {case['dropouts']} dropouts")
    return [v / 1e9 for v in heavy], [v / 1e6 for v in light]


def stacked(ax, rows, names, colors, title, ylabel, ymax_factor):
    xs = range(len(DROPOUTS))
    bottoms = [0.0] * len(DROPOUTS)
    for index, (name, color) in enumerate(zip(names, colors)):
        values = [row[index] for row in rows]
        ax.bar(xs, values, bottom=bottoms, width=0.72, color=color,
               edgecolor="white", linewidth=0.5, label=name)
        bottoms = [a + b for a, b in zip(bottoms, values)]
    ax.set_title(title, loc="left", fontsize=13, fontweight="bold")
    ax.set_ylabel(ylabel)
    ax.set_xticks(list(xs), [str(d) for d in DROPOUTS])
    ax.set_ylim(0, max(bottoms) * ymax_factor)
    ax.grid(axis="y", alpha=0.22)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=8, loc="upper right")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    data = json.loads(args.input.read_text())
    selected = {c["dropouts"]: c for c in data["cases"]
                if c["measurements"] == 32 and c["bitwidth"] == 1
                and c["dropouts"] in DROPOUTS}
    if set(selected) != set(DROPOUTS):
        raise ValueError("Expected all five warm, 32-measurement dropout cases")
    rows = [components(selected[d]) for d in DROPOUTS]
    heavy, light = zip(*rows)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, axes = plt.subplots(2, 1, figsize=(10.5, 8.4))
    fig.subplots_adjust(left=0.11, right=0.98, top=0.89, bottom=0.16, hspace=0.42)
    fig.suptitle("Server computation by wall-clock stage", x=0.11, y=0.975,
                 ha="left", fontsize=18, fontweight="bold")
    stacked(axes[0], heavy,
            ("Groth16 proof generation", "Other proof work",
             "Report aggregation", "Aggregate decode"), COLORS[:4],
            "Heavy server", "Active computation (s)", 1.38)
    stacked(axes[1], light,
            ("Groth16 verification", "Paillier decryption",
             "Other verification work", "Mask generation"), COLORS[4:7] + (COLORS[1],),
            "Light server", "Active computation (ms)", 1.43)
    axes[1].set_xlabel("Actual dropouts (10,000 clients; capacity 256)")
    fig.text(0.11, 0.035,
             "All segments are measured first-call wall time for each warm-proof case. "
             "Active work is shown;\nnetwork and waiting time are excluded. "
             "Heavy and light panels use different units.",
             fontsize=8, color="#45515c")
    args.output.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "svg", "pdf"):
        fig.savefig(args.output / f"server_wall_breakdown.{ext}", dpi=190,
                    bbox_inches="tight")
    plt.close(fig)
    print(f"Saved server wall-time breakdown to {args.output}")


if __name__ == "__main__":
    main()
