#!/usr/bin/env python3
"""Plot where Helium's light-server time would cross Heli's key recovery.

Heli's points are the medians of the key-recovery samples per dropout count
(first of five dropped as warm-up) in a saved paper run (`original_recovery_sweep` in result.json). Helium's
points are the median verify-plus-decrypt times of the saved capacity-256 and
capacity-368 runs. The dashed segment continues Helium's fixed cost past the
largest circuit that was proved; it is not a measurement.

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

# setup_ax and finish are copied from benches/plot_nine_scalability_graphs.py on
# the results branch, so this figure has the same look and key as that set.
BLUE, ORANGE, GRID = "#24527a", "#d87524", "#dce3e9"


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


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--result", type=Path,
                        default=ROOT / "bench-results/paper/pilot/result.json")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "bench-results/paper/summary/break_even_figure")
    parser.add_argument("--number", type=int,
                        help="number to put before the title, as in the nine-graph set")
    parser.add_argument("--plain", action="store_true",
                        help="leave out the title and footnote, for a figure with a LaTeX caption")
    args = parser.parse_args()

    import textwrap

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FuncFormatter

    result = json.loads(args.result.read_text())
    sweep = sorted(result["original_recovery_sweep"], key=lambda s: s["dropouts"])
    heli_x = [s["dropouts"] for s in sweep]
    # The first sample at each count is warm-up and is dropped, as the summary
    # in paper_runs.py does for verification times.
    warm = [s["nanos"][1:] for s in sweep]
    heli_ms = [statistics.median(n) / 1e6 for n in warm]
    low = [min(n) / 1e6 for n in warm]
    high = [max(n) / 1e6 for n in warm]
    ns_per_dropout = heli_ms[-1] * 1e6 / heli_x[-1]
    helium_x = sorted(HELIUM_MS)
    helium_ms = statistics.median(HELIUM_MS.values())
    break_even = helium_ms * 1e6 / ns_per_dropout

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                         "axes.labelcolor": "#263543", "text.color": "#263543",
                         "figure.facecolor": "white", "axes.facecolor": "white"})
    fig, ax = plt.subplots(figsize=(9.5, 3.9 if args.plain else 5.2))
    ax.plot(heli_x, heli_ms, color=BLUE, marker="o", markersize=6, linewidth=2,
            label="Heli" if args.plain else "Original Heli; median and range")
    ax.fill_between(heli_x, low, high, color=BLUE, alpha=0.14, linewidth=0)
    ax.plot(helium_x, [HELIUM_MS[x] for x in helium_x], color=ORANGE, marker="o",
            linewidth=2,
            label="Helium" if args.plain else "Improved SNARK, warm; one proof sample")
    x_high = 2.5e6
    ax.plot([LARGEST_PROVED, x_high], [HELIUM_MS[LARGEST_PROVED]] * 2, color=ORANGE,
            linewidth=2, linestyle="--")
    setup_ax(ax, "Actual dropouts", "Light-server time (ms)", logx=True, logy=True)
    ax.set_xlim(7, x_high)
    ax.set_xticks([10 ** k for k in range(1, 7)])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda x, _: f"{x:,.0f}"))
    ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{y:g}"))
    ax.minorticks_off()

    note = (f"Original is PRF key recovery only: five samples per count, first dropped as warm-up. "
            f"Improved is verification "
            f"plus decryption, measured up to {LARGEST_PROVED} dropouts (largest circuit proved); "
            f"dashed continues its fixed cost. The lines meet near {round(break_even, -4):,.0f} "
            "dropouts.")
    if args.plain:
        fig.tight_layout()
        args.output = args.output.with_name(args.output.name + "_plain")
    else:
        prefix = f"{args.number}. " if args.number else ""
        fig.suptitle(f"{prefix}Light-server time versus dropouts", x=0.08, ha="left",
                     fontsize=15, fontweight="bold")
        fig.text(0.08, 0.02, textwrap.fill(note, width=100), va="bottom",
                 color="#45515c", fontsize=8.5)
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
