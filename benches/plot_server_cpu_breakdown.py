#!/usr/bin/env python3
"""Plot warm per-round server CPU components from the saved GCP dropout run."""

import argparse
import json
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "bench-results/evaluation-3h-2026-11-29/c256-grid/result.json"
DEFAULT_OUTPUT = ROOT / "benches/figures/server-cpu-breakdown-2026-11-30"
COLORS = {
    "prove": "#3267a8",
    "aggregation": "#42a5a1",
    "decode": "#99c5bd",
    "verify": "#e99b37",
    "decrypt": "#d35f4c",
    "mask": "#9b78bc",
    "other": "#adb8c1",
}


def components(case):
    ns_to_s = 1e9
    ns_to_ms = 1e6
    prove = case["heavy_prove_cpu_nanos"][0] / ns_to_s
    aggregation = case["report_aggregation_cpu_nanos"] / ns_to_s
    decode = case["aggregate_decode_cpu_nanos"] / ns_to_s
    heavy_total = case["heavy_round_cpu_nanos"] / ns_to_s
    heavy_other = heavy_total - prove - aggregation - decode

    verify_and_decrypt = case["light_verify_cpu_nanos"][0] / ns_to_ms
    verify_wall = statistics.median(case["snark_verify_nanos"])
    decrypt_wall = statistics.median(case["decryption_nanos"])
    # Stage CPU was not collected separately. For this serial call, divide its
    # measured CPU using the ratio of repeated stage wall-time medians.
    verify = verify_and_decrypt * verify_wall / (verify_wall + decrypt_wall)
    decrypt = verify_and_decrypt - verify
    mask = case["mask_cpu_nanos"] / ns_to_ms
    light_total = case["light_round_cpu_nanos"] / ns_to_ms
    light_other = light_total - verify_and_decrypt - mask
    if min(heavy_other, light_other) < -0.000001:
        raise ValueError(f"Stage CPU exceeds round CPU at {case['dropouts']} dropouts")
    return ([prove, aggregation, decode, max(0, heavy_other)],
            [verify, decrypt, mask, max(0, light_other)],
            heavy_total, light_total)


def stacked(ax, xs, rows, keys, title, ylabel, total_index):
    bottoms = [0.0] * len(xs)
    for index, (name, color) in enumerate(keys):
        heights = [row[total_index][index] for row in rows]
        ax.bar(xs, heights, bottom=bottoms, color=COLORS[color], label=name,
               width=0.72, edgecolor="white", linewidth=0.5)
        bottoms = [a + b for a, b in zip(bottoms, heights)]
    ax.set_title(title, loc="left", fontsize=13, fontweight="bold")
    ax.set_ylabel(ylabel)
    ax.set_xticks(xs, [str(d) for d in (10, 50, 100, 200, 256)])
    ax.grid(axis="y", alpha=0.22)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=8, loc="upper right")
    ax.set_ylim(0, max(bottoms) * 1.38)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    data = json.loads(args.input.read_text())
    selected = {c["dropouts"]: c for c in data["cases"]
                if c["measurements"] == 32 and c["bitwidth"] == 1
                and c["dropouts"] in (10, 50, 100, 200, 256)}
    dropouts = (10, 50, 100, 200, 256)
    if set(selected) != set(dropouts):
        raise ValueError("Expected all five warm, 32-measurement dropout cases")
    rows = [components(selected[d]) for d in dropouts]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    fig, axes = plt.subplots(2, 1, figsize=(10.5, 8.4))
    fig.subplots_adjust(left=0.11, right=0.98, top=0.89, bottom=0.16, hspace=0.42)
    fig.suptitle("Server CPU by component", x=0.11, y=0.975, ha="left",
                 fontsize=18, fontweight="bold")
    xs = list(range(len(dropouts)))
    stacked(axes[0], xs, rows,
            [("Proof operation", "prove"), ("Report aggregation", "aggregation"),
             ("Aggregate decode", "decode"), ("Other", "other")],
            "Heavy server", "CPU (core-s per round)", 0)
    axes[0].text(0.02, 0.92, "Proof operation: >99.96% of heavy CPU",
                 transform=axes[0].transAxes, color="#263543", fontsize=9)
    stacked(axes[1], xs, rows,
            [("Groth16 verification · estimated", "verify"),
             ("Paillier decryption · estimated", "decrypt"),
             ("Mask generation", "mask"), ("Other", "other")],
            "Light server", "CPU (core-ms per round)", 1)
    axes[1].set_xlabel("Actual dropouts (10,000 clients; capacity 256)")
    fig.text(0.11, 0.035,
             "Warm proofs; 32 one-bit measurements. Light verification/decryption CPU split is estimated\n"
             "from stage wall-time medians. All round totals are measured process CPU.",
             fontsize=8, color="#45515c")
    args.output.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "svg", "pdf"):
        fig.savefig(args.output / f"server_cpu_breakdown.{ext}", dpi=190,
                    bbox_inches="tight")
    plt.close(fig)
    print(f"Saved server CPU breakdown to {args.output}")


if __name__ == "__main__":
    main()
