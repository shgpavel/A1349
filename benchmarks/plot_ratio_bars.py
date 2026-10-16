#!/usr/bin/env python3
"""
plot_ratio_bars.py - Ratio-vs-baseline bar chart of a run_suite session.

One panel per level (light, moderate, stress). In each panel, the five
headline metrics of benchmarks/summarize.py (hackbench time, sysbench TPS,
schbench RPS, schbench request p99, schbench wakeup p99) as ratios against
the baseline scheduler, oriented so > 1 is better, plus the level's balanced
score (geomean of the five ratios). Bars start at 1 on a log axis.

Error bars are 95% CIs of the ratio, derived from each scheduler's per-level
mean/std/n in oneshot_summary.json: delta method on the log ratio,
se^2 = s_a^2/(n_a m_a^2) + s_b^2/(n_b m_b^2), Student t with Welch df. The
score CI combines the five log-ratio half-widths in quadrature, / 5.

Usage:
    plot_ratio_bars.py OUT.png [--root results/20261014_163808]
                 [--baseline default] [--scheds stock,A1349]
"""

import argparse
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, NullLocator
from scipy.stats import t as student_t

DEFAULT_ROOT = str(Path(__file__).resolve().parent.parent / "results" / "20261014_163808")
LEVELS = ("light", "moderate", "stress")
METRICS = [
    ("hackbench_time_sec", -1, "hackbench\ntime"),
    ("sysbench_tps", +1, "sysbench\nTPS"),
    ("schbench_avg_rps", +1, "schbench\nRPS"),
    ("schbench_request_p99_0_usec", -1, "request\np99"),
    ("schbench_wakeup_p99_0_usec", -1, "wakeup\np99"),
]
NAMES = {
    "default": "EEVDF",
    "stock": "A1349 @2be151e",
    "A1349": "A1349 new",
    "A1349_s5": "A1349 new, --sync-wait-us 5000",
}
SERIES = ["#eb6834", "#2a78d6", "#1baf7a", "#eda100"]
SURFACE = "#fcfcfb"
SHADE = "#f0efec"
GRID = "#e4e3df"
TEXT = "#0b0b0b"
TEXT2 = "#52514e"


def ratio_ci(v, b, sign):
    m_a, m_b = v["mean"], b["mean"]
    r = m_a / m_b if sign > 0 else m_b / m_a
    va = (v["std"] / m_a) ** 2 / v["n"] if v["n"] > 0 else 0.0
    vb = (b["std"] / m_b) ** 2 / b["n"] if b["n"] > 0 else 0.0
    se = math.sqrt(va + vb)
    if se == 0:
        return r, 0.0
    den = (va ** 2 / (v["n"] - 1) if v["n"] > 1 else 0) + (vb ** 2 / (b["n"] - 1) if b["n"] > 1 else 0)
    df = (va + vb) ** 2 / den if den > 0 else max(v["n"] + b["n"] - 2, 1)
    return r, student_t.ppf(0.975, df) * se


def load(root, base, scheds):
    out = {}
    for lv in LEVELS:
        d = json.loads((root / lv / "oneshot_summary.json").read_text())
        out[lv] = {}
        for s in scheds:
            rows = []
            for key, sign, _ in METRICS:
                rows.append(ratio_ci(d[s][key], d[base][key], sign))
            logs = [math.log(r) for r, _ in rows]
            sc = math.exp(sum(logs) / len(logs))
            hw = math.sqrt(sum(h * h for _, h in rows)) / len(rows)
            rows.append((sc, hw))
            out[lv][s] = rows
    return out


def fmt(r):
    return f"{r:.1f}x" if r >= 10 else f"{r:.2f}x"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--root", default=DEFAULT_ROOT)
    ap.add_argument("--baseline", default="default")
    ap.add_argument("--scheds", default="stock,A1349")
    ap.add_argument("--title", default="scx_A1349 vs EEVDF (the kernel default), Core Ultra 7 265K (8P+12E)")
    a = ap.parse_args()
    base = NAMES.get(a.baseline, a.baseline)
    root = Path(a.root)
    scheds = a.scheds.split(",")
    data = load(root, a.baseline, scheds)

    plt.rcParams.update({
        "font.size": 10.5, "text.color": TEXT, "axes.labelcolor": TEXT2,
        "xtick.color": TEXT2, "ytick.color": TEXT2, "axes.edgecolor": TEXT2,
    })
    fig, axes = plt.subplots(3, 1, figsize=(12, 11), sharex=True, sharey=True, facecolor=SURFACE)
    groups = [m[2] for m in METRICS] + ["score\n(geomean)"]
    xs = [i if i < len(METRICS) else i + 0.35 for i in range(len(groups))]
    n = len(scheds)
    w = 0.78 / n
    lo_lim, hi_lim = 0.45, 32.0

    for ax, lv in zip(axes, LEVELS):
        ax.set_facecolor(SURFACE)
        ax.axvspan(xs[-1] - 0.55, xs[-1] + 0.55, color=SHADE, zorder=0, lw=0)
        ax.set_yscale("log")
        ax.set_ylim(lo_lim, hi_lim)
        ticks = [0.5, 0.75, 1, 1.5, 2, 3, 5, 10, 20]
        ax.yaxis.set_major_locator(FixedLocator(ticks))
        ax.yaxis.set_minor_locator(NullLocator())
        ax.set_yticklabels([f"{t:g}" for t in ticks])
        ax.grid(axis="y", color=GRID, lw=0.8, zorder=1)
        ax.axhline(1.0, color=TEXT2, lw=1.2, zorder=4)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.spines["left"].set_color(GRID)
        ax.spines["bottom"].set_visible(False)
        ax.tick_params(axis="x", length=0, pad=6)
        ax.tick_params(axis="y", length=0)

        for k, s in enumerate(scheds):
            rows = data[lv][s]
            off = (k - (n - 1) / 2) * w
            for gi, (r, hw) in enumerate(rows):
                x = xs[gi] + off
                ax.bar(x, r - 1, bottom=1, width=w, color=SERIES[k],
                       edgecolor=SURFACE, linewidth=1.5, zorder=3,
                       label=NAMES.get(s, s) if gi == 0 else None)
                lo, hi = r * math.exp(-hw), r * math.exp(hw)
                if hw > 0:
                    ax.errorbar(x, r, yerr=[[r - lo], [hi - r]], fmt="none",
                                ecolor=TEXT, elinewidth=1, capsize=2.5, zorder=5)
                score = gi == len(rows) - 1
                if score or r >= 1.05 or r <= 1 / 1.05:
                    up = r >= 1
                    ax.annotate(fmt(r), (x, hi if up else lo),
                                xytext=(0, 3 if up else -3), textcoords="offset points",
                                ha="center", va="bottom" if up else "top",
                                fontsize=8.5 if not score else 9.5,
                                fontweight="bold" if score else "normal",
                                color=TEXT, zorder=6)

        ax.set_xticks(xs)
        ax.set_xticklabels(groups, fontsize=11, color=TEXT)
        ax.set_xlim(xs[0] - 0.6, xs[-1] + 0.6)
        ax.set_title(lv, fontsize=13, fontweight="bold", color=TEXT, loc="left", pad=6)

    fig.supylabel(f"ratio vs {base}, > 1 = better  (log scale)",
                  x=0.012, fontsize=11, color=TEXT2)
    fig.suptitle(a.title,
                 fontsize=14, fontweight="bold", color=TEXT, x=0.012, ha="left", y=0.99)
    fig.text(0.012, 0.947,
             f"Ratio of means over N=6 full-length runs per level; error bars are 95% CI of the ratio. "
             f"Labels: bars off by 5% or more, and every score.",
             fontsize=10, color=TEXT2, ha="left")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper left", ncol=n, frameon=False, fontsize=10.5,
               bbox_to_anchor=(0.005, 0.94), handlelength=1.2, handleheight=1.0)
    fig.text(0.012, 0.012,
             f"Time and p99 latencies: {base} / scheduler. Throughputs: scheduler / {base}. "
             "Score = geometric mean of the five ratios. "
             f"Data: {root.name} (oneshot_summary.json per level).",
             fontsize=8.8, color=TEXT2, ha="left")
    fig.subplots_adjust(left=0.07, right=0.99, top=0.865, bottom=0.085, hspace=0.22)
    fig.savefig(a.out, dpi=150, facecolor=SURFACE)


if __name__ == "__main__":
    main()
