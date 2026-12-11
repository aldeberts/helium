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

BLUE, ORANGE = "#257de0", "#f47230"
TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--result", type=Path,
                        default=ROOT / "bench-results/paper/pilot/result.json")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "bench-results/paper/summary/break_even_figure")
    args = parser.parse_args()

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    result = json.loads(args.result.read_text())
    sweep = sorted(result["original_recovery_sweep"], key=lambda s: s["dropouts"])
    heli_x = [s["dropouts"] for s in sweep]
    heli_ms = [statistics.median(s["nanos"]) / 1e6 for s in sweep]
    ns_per_dropout = heli_ms[-1] * 1e6 / heli_x[-1]

    verify = [n / 1e6 for case in result["cases"] if case["dropouts"] > 0
              for n in case["light_verify_nanos"][1:]]
    helium_ms = statistics.median(verify)
    break_even = helium_ms * 1e6 / ns_per_dropout

    plt.rcParams.update({"font.size": 8, "axes.edgecolor": MUTED,
                         "axes.labelcolor": TEXT, "xtick.color": MUTED,
                         "ytick.color": MUTED, "pdf.fonttype": 42})
    figure, axis = plt.subplots(figsize=(3.4, 2.6))
    x_low, x_high = 6, 2e7
    line = lambda x: x * ns_per_dropout / 1e6

    axis.axvline(LARGEST_PROVED, color=MUTED, linewidth=1, dashes=(4, 3), zorder=1)
    axis.text(LARGEST_PROVED / 1.3, 0.2, f"largest circuit\nproved: {LARGEST_PROVED}",
              color=MUTED, fontsize=7, va="center", ha="right", linespacing=1.15)

    # Heli: measured between its first and last sweep point, extrapolated outside.
    axis.plot([x_low, heli_x[0]], [line(x_low), line(heli_x[0])],
              color=BLUE, linewidth=1.5, dashes=(3, 2), zorder=2)
    axis.plot([heli_x[-1], x_high], [line(heli_x[-1]), line(x_high)],
              color=BLUE, linewidth=1.5, dashes=(3, 2), zorder=2)
    axis.plot(heli_x, heli_ms, color=BLUE, linewidth=1.5, marker="o", markersize=4.5,
              markeredgecolor="white", markeredgewidth=0.8, zorder=3)

    # Helium: measured up to the largest circuit, constant by design beyond it.
    helium_x = sorted(HELIUM_MS)
    axis.plot([LARGEST_PROVED, x_high], [helium_ms, helium_ms],
              color=ORANGE, linewidth=1.5, dashes=(3, 2), zorder=2)
    axis.plot(helium_x, [HELIUM_MS[x] for x in helium_x], color=ORANGE, linewidth=1.5,
              marker="s", markersize=4.5, markeredgecolor="white", markeredgewidth=0.8,
              zorder=3)

    axis.plot([break_even], [helium_ms], marker="o", markersize=8, markerfacecolor="none",
              markeredgecolor=TEXT, markeredgewidth=1.1, linestyle="none", zorder=4)
    rounded = round(break_even, -4)
    axis.annotate(f"break-even\n≈ {rounded:,.0f}", xy=(break_even, helium_ms),
                  xytext=(6e4, 2.4), color=TEXT, fontsize=7,
                  ha="right", va="center", linespacing=1.15,
                  arrowprops={"arrowstyle": "-", "color": MUTED, "linewidth": 0.7,
                              "shrinkA": 1, "shrinkB": 5})

    axis.text(LARGEST_PROVED * 1.3, helium_ms * 1.8,
              f"Helium: verify + decrypt\n({helium_ms:.1f} ms for any count)",
              color=TEXT, fontsize=7.5, va="bottom", ha="left", linespacing=1.15)
    axis.text(1.6e3, line(1.6e3) * 0.36,
              f"Heli: key recovery\n({ns_per_dropout:.0f} ns per dropout)",
              color=TEXT, fontsize=7.5, va="top", ha="left", linespacing=1.15)
    axis.text(0.985, 0.03, "dashed = extrapolated", transform=axis.transAxes,
              color=MUTED, fontsize=6.5, ha="right", va="bottom")

    axis.set_xscale("log")
    axis.set_yscale("log")
    axis.set_xlim(x_low, x_high)
    axis.set_ylim(5e-5, 3e2)
    axis.set_xlabel("Dropouts in a round")
    axis.set_ylabel("Light-server time (ms)")
    axis.grid(True, which="major", color=GRID, linewidth=0.6)
    axis.set_axisbelow(True)
    axis.minorticks_off()
    for side in ("top", "right"):
        axis.spines[side].set_visible(False)
    figure.tight_layout(pad=0.4)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    for suffix in (".pdf", ".png"):
        figure.savefig(args.output.with_suffix(suffix), dpi=300)
        print(f"wrote {args.output.with_suffix(suffix)}")
    print(f"Heli {ns_per_dropout:.2f} ns/dropout, Helium {helium_ms:.2f} ms, "
          f"break-even {break_even:,.0f} dropouts")


if __name__ == "__main__":
    main()
