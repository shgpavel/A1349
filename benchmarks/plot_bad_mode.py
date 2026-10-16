#!/usr/bin/env python3
"""
plot_bad_mode.py - Per-run tail chart; by default the stress-tail chart of
docs/case-study-i7-1260p.md.

One point per run: a one-shot metric (default schbench request p99) per
config, coloured and shaped by session, with a bad-mode cut-off and the count
of runs above it. Reads the run meta.json files of the sessions under
results/ (gitignored, so the default chart only works on the machine that ran
the i7-1260P sessions).

Usage:
    plot_bad_mode.py [OUT.png]     (default: docs/img/stress-request-p99-per-run.png)
    plot_bad_mode.py -o OUT.png --config 'LABEL' 'SESSION=GLOB' ['SESSION=GLOB' ...]
                     [--config ...] [--session 'SESSION=LEGEND'] [--cutoff MS]
                     [--title TEXT] [--note TEXT] [--ymax MS] [--metric KEY]

GLOB matches run directories (results/.../stress/run*/LABEL); relative globs
are relative to the repo. '\\n' in a label breaks the line. Without --config
the i7-1260P chart is drawn exactly as in the case study.
"""

import argparse
import glob
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
R = REPO / "results"
CUT = 85

CONFIGS = [
    ("as-is\n(no P/E fix)", [
        ("Oct 2", R / "20261002_194830/stress/run*/scx_A1349"),
        ("Oct 3", R / "tune/final_i7/stress/run*/scx_A1349_asis"),
        ("Oct 3", R / "tune/D_stress_tail/stress/run*/asis"),
    ]),
    ("P/E fix, 20 ms\n(stock)", [
        ("Oct 3", R / "tune/D_stress_tail/stress/run*/hyb20"),
        ("Oct 4", R / "20261004_003922/stress/run*/scx_A1349"),
    ]),
    ("P/E fix, 30 ms", [
        ("Oct 3", R / "tune/final_i7/stress/run*/scx_A1349"),
        ("Oct 3", R / "tune/D_stress_tail/stress/run*/hyb30"),
    ]),
]
# Session -> (colour, marker, legend label). Colours are validated categorical
# slots 1-3; the marker shape carries identity too.
SESSIONS = {
    "Oct 2": ("#2a78d6", "o", "Oct 2 (rc4)"),
    "Oct 3": ("#eb6834", "s", "Oct 3 (rc4)"),
    "Oct 4": ("#1baf7a", "^", "Oct 4 (rc5, LLVM 23)"),
}
TITLE = "Stress level, one point per full-length run (schbench -m 4 -t 32, 30 s)"
NOTE = "Kernel default on the same runs: 0.7-1.2 s (off-scale)."
YMAX = 120
# Further sessions take the remaining slots in order; the first three are the
# only ones validated for all pairs, the marker keeps the rest apart.
SLOTS = [("#2a78d6", "o"), ("#eb6834", "s"), ("#1baf7a", "^"), ("#eda100", "D"),
         ("#e87ba4", "v"), ("#008300", "P"), ("#6250d6", "X"), ("#e34948", "*")]
SURFACE, INK, INK2, MUTED, GRID, AXIS = (
    "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7")
METRIC = "schbench_request_p99_0_usec"


def p99_ms(pattern, metric=METRIC):
    vals = []
    for d in sorted(glob.glob(str(pattern))):
        metas = sorted(glob.glob(d + "/*.meta.json"))
        if not metas:
            continue
        m = json.loads(Path(metas[-1]).read_text())
        if m.get("complete") and m.get("sched_ext_ok") and m.get("oneshot_runs"):
            v = m["oneshot_runs"][0].get(metric)
            if v:
                vals.append(v / 1000)
    return vals


def parse_args():
    ap = argparse.ArgumentParser(
        description="One point per run of a one-shot tail metric, by config and session.")
    ap.add_argument("out", nargs="?", default=None,
                    help="Output image (default: docs/img/stress-request-p99-per-run.png "
                         "for the built-in i7-1260P chart; required with --config)")
    ap.add_argument("-o", "--output", default=None, help="Same as OUT")
    ap.add_argument("--config", nargs="+", action="append", default=[],
                    metavar=("LABEL", "SESSION=GLOB"),
                    help="A config: its x-axis label, then one SESSION=GLOB per set of "
                         "run directories; repeatable, drawn in order")
    ap.add_argument("--session", action="append", default=[], metavar="SESSION=LEGEND",
                    help="Legend text of a session (default: the session name)")
    ap.add_argument("--cutoff", type=float, default=CUT, help=f"Bad-mode cut-off, ms (default {CUT})")
    ap.add_argument("--title", default=None, help="Chart title")
    ap.add_argument("--note", default=None, help="Footnote under the chart")
    ap.add_argument("--ymax", type=float, default=None,
                    help=f"y-axis top, ms (default {YMAX} for the built-in chart, else fit)")
    ap.add_argument("--metric", default=METRIC,
                    help=f"oneshot_runs key, in microseconds (default {METRIC})")
    a = ap.parse_args()
    a.out = a.out or a.output

    if not a.config:
        a.configs, a.sessions = CONFIGS, SESSIONS
        a.out = Path(a.out) if a.out else REPO / "docs" / "img" / "stress-request-p99-per-run.png"
        a.title = TITLE if a.title is None else a.title
        a.note = NOTE if a.note is None else a.note
        a.ymax = a.ymax or YMAX
        return a
    if not a.out:
        ap.error("give the output image when using --config")
    legends = dict(s.split("=", 1) for s in a.session if "=" in s)
    a.configs, a.sessions = [], {}
    for cfg in a.config:
        sets = []
        for item in cfg[1:]:
            sess, sep, pat = item.partition("=")
            if not sep or not pat:
                ap.error(f"--config {cfg[0]!r}: expected SESSION=GLOB, got {item!r}")
            p = Path(pat).expanduser()
            sets.append((sess, p if p.is_absolute() else REPO / p))
            if sess not in a.sessions:
                col, mk = SLOTS[len(a.sessions) % len(SLOTS)]
                a.sessions[sess] = (col, mk, legends.get(sess, sess))
        if not sets:
            ap.error(f"--config {cfg[0]!r}: needs at least one SESSION=GLOB")
        a.configs.append((cfg[0].replace("\\n", "\n"), sets))
    a.out = Path(a.out)
    a.title = "One point per run" if a.title is None else a.title
    a.note = "" if a.note is None else a.note
    return a


def main():
    a = parse_args()
    out, cut = a.out, a.cutoff
    cut_s = f"{cut:g}"

    fig, ax = plt.subplots(figsize=(8, 4.6), dpi=200)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)

    seen = set()
    labels = []
    top = 0.0
    for i, (cfg, sets) in enumerate(a.configs):
        allv = []
        centers = [i] if len(sets) == 1 else [
            i - 0.27 + 0.54 * j / (len(sets) - 1) for j in range(len(sets))]
        for (sess, pat), cx in zip(sets, centers, strict=True):
            vals = p99_ms(pat, a.metric)
            allv += vals
            col, mk, lab = a.sessions[sess]
            xs = [cx + (k - (len(vals) - 1) / 2) * 0.045 for k in range(len(vals))]
            ax.scatter(xs, vals, s=46, marker=mk, color=col, edgecolors=SURFACE,
                       linewidths=1.6, zorder=3, label=None if sess in seen else lab)
            seen.add(sess)
        bad = sum(v > cut for v in allv)
        labels.append(f"{cfg}\n{bad} of {len(allv)} runs > {cut_s} ms")
        top = max([top, *allv])

    ymax = a.ymax or 1.25 * max(cut, top)
    ax.axhline(cut, color=INK2, lw=1.2, ls=(0, (4, 3)), zorder=2)
    ax.text(-0.55, cut + ymax / 48, f"bad-mode cut-off, {cut_s} ms", ha="left",
            va="bottom", color=INK2, fontsize=8.5)

    ax.set_xticks(range(len(a.configs)))
    ax.set_xticklabels(labels, color=INK, fontsize=9)
    ax.set_xlim(-0.6, len(a.configs) - 0.4)
    ax.set_ylim(0, ymax)
    ax.set_ylabel("schbench request p99 (ms)" if a.metric == METRIC else f"{a.metric} (ms)",
                  color=INK2, fontsize=9.5)
    ax.tick_params(axis="y", colors=MUTED, labelsize=8.5)
    ax.tick_params(axis="x", length=0, pad=8)
    ax.grid(axis="y", color=GRID, lw=0.8, zorder=0)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.set_title(a.title, loc="left", color=INK, fontsize=10.5, pad=12)
    ax.legend(loc="upper left", frameon=False, fontsize=8.5, labelcolor=INK2,
              handletextpad=0.3, borderaxespad=0.2)
    if a.note:
        fig.text(0.01, 0.01, a.note, color=MUTED, fontsize=8)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, facecolor=SURFACE)
    print(out, [lbl.replace("\n", " | ") for lbl in labels])
    return 0


if __name__ == "__main__":
    sys.exit(main())
