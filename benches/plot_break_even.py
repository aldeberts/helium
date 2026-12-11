#!/usr/bin/env python3
"""Plot where Helium's light-server time would cross Heli's key recovery.

Heli's points are the medians of the five key-recovery samples per dropout
count in a saved paper run (`original_recovery_sweep` in result.json). Helium's
points are the median verify-plus-decrypt times of the saved capacity-256 and
capacity-368 runs. Dashed segments are extrapolations, not measurements.

    python3 benches/plot_break_even.py            # needs matplotlib
"""

import argparse
import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Median light verify + decrypt (ms) by dropout count, 10,000 clients, from
# bench-results/evaluation-3h-2026-11-29/{c256-grid,c368}/cases.csv
# (column light_verify_median_ms; 32 measurements, except 368 with 1).
HELIUM_MS = {10: 10.118, 50: 10.088, 100: 10.125, 200: 10.116, 256: 10.167, 368: 10.075}
LARGEST_PROVED = 368

# Colors, sizes and layout follow benches/plot_nine_scalability_graphs.py on the
# results branch, so this figure matches the other evaluation figures.
BLUE, ORANGE, GRAY, GRID = "#24527a", "#d87524", "#677482", "#dce3e9"
TEXT, NOTE = "#263543", "#45515c"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--result", type=Path,
                        default=ROOT / "bench-results/paper/pilot/result.json")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "bench-results/paper/summary/break_even_figure")
    args = parser.parse_args()

    import textwrap

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FuncFormatter

    result = json.loads(args.result.read_text())
    sweep = sorted(result["original_recovery_sweep"], key=lambda s: s["dropouts"])
    heli_x = [s["dropouts"] for s in sweep]
    heli_ms = [statistics.median(s["nanos"]) / 1e6 for s in sweep]
    heli_low = [min(s["nanos"]) / 1e6 for s in sweep]
    heli_high = [max(s["nanos"]) / 1e6 for s in sweep]
    ns_per_dropout = heli_ms[-1] * 1e6 / heli_x[-1]

    verify = [n / 1e6 for case in result["cases"] if case["dropouts"] > 0
              for n in case["light_verify_nanos"][1:]]
    helium_ms = statistics.median(verify)
    break_even = helium_ms * 1e6 / ns_per_dropout

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                         "axes.labelcolor": TEXT, "text.color": TEXT,
                         "figure.facecolor": "white", "axes.facecolor": "white"})
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    x_low, x_high = 6, 2e7
    line = lambda x: x * ns_per_dropout / 1e6

    # Original Heli: measured between its first and last sweep point.
    ax.plot(heli_x, heli_ms, color=BLUE, marker="o", markersize=6, linewidth=2,
            label="Original Heli key recovery; median and range of five samples",
            zorder=3)
    ax.fill_between(heli_x, heli_low, heli_high, color=BLUE, alpha=0.14, linewidth=0)
    for a, b in [(x_low, heli_x[0]), (heli_x[-1], x_high)]:
        ax.plot([a, b], [line(a), line(b)], color=BLUE, linewidth=2,
                dashes=(4, 3), zorder=2)

    # Improved SNARK: measured up to the largest circuit, constant by design beyond.
    helium_x = sorted(HELIUM_MS)
    ax.plot(helium_x, [HELIUM_MS[x] for x in helium_x], color=ORANGE, marker="o",
            linewidth=2, label="Improved SNARK, warm verify + decrypt; median",
            zorder=3)
    ax.plot([LARGEST_PROVED, x_high], [helium_ms, helium_ms], color=ORANGE,
            linewidth=2, dashes=(4, 3), zorder=2)
    ax.plot([], [], color=GRAY, linewidth=2, dashes=(4, 3), label="Extrapolated")

    ax.axvline(LARGEST_PROVED, color=GRAY, linewidth=1.2, dashes=(4, 3), zorder=1)
    ax.text(LARGEST_PROVED * 1.18, 0.25, f"Largest circuit proved:\n{LARGEST_PROVED} dropouts",
            color=NOTE, fontsize=9, va="center", ha="left")

    ax.plot([break_even], [helium_ms], marker="o", markersize=13, markerfacecolor="none",
            markeredgecolor=TEXT, markeredgewidth=1.4, linestyle="none", zorder=4)
    rounded = round(break_even, -4)
    ax.annotate(f"Break-even ≈ {rounded:,.0f} dropouts", xy=(break_even, helium_ms),
                xytext=(1.2e5, 55), color=TEXT, fontsize=10, fontweight="bold",
                ha="right", va="center",
                arrowprops={"arrowstyle": "-", "color": GRAY, "linewidth": 1,
                            "shrinkA": 2, "shrinkB": 8})

    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(x_low, x_high)
    ax.set_ylim(5e-5, 3e2)
    ax.set_xlabel("Dropouts in a round")
    ax.set_ylabel("Light-server time (ms)")
    ax.set_xticks([10 ** k for k in range(1, 8)])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax.minorticks_off()
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=9, loc="lower right")

    note = (f"Original Heli: PRF key recovery only, {ns_per_dropout:.1f} ns per dropout on the "
            f"light VM. Improved: verification plus decryption, {helium_ms:.1f} ms, measured at "
            "capacity 256 and 368 with 10,000 clients. Dashed segments are not measured; the "
            "improved line is constant by design.")
    fig.suptitle("Light-server time versus dropouts: break-even", x=0.08, ha="left",
                 fontsize=15, fontweight="bold")
    fig.text(0.08, 0.02, textwrap.fill(note, width=100), va="bottom", color=NOTE,
             fontsize=8.5)
    fig.tight_layout(rect=(0.05, 0.16, 0.99, 0.90))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.output.with_suffix(".png"), dpi=190, bbox_inches="tight")
    fig.savefig(args.output.with_suffix(".svg"), bbox_inches="tight")
    fig.savefig(args.output.with_suffix(".pdf"), bbox_inches="tight")
    print(f"wrote {args.output.with_suffix('.png')} (and .svg, .pdf)")
    print(f"Heli {ns_per_dropout:.2f} ns/dropout, Helium {helium_ms:.2f} ms, "
          f"break-even {break_even:,.0f} dropouts")


if __name__ == "__main__":
    main()
