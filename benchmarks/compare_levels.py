#!/usr/bin/env python3
"""
compare_levels.py - Cross-workload-level comparative plots.

Reads aggregates from results/<session>/<level>/<sched>_aggregate.csv and
oneshot_summary.json; produces:
  - Grouped bar charts: metric per scheduler, grouped by level (with CI err bars)
  - Line plots: metric vs level ordinal, one line per scheduler
  - Summary table PDF: scheduler × level × metric grid
"""

import argparse
import json
import sys
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd
from scipy import stats

matplotlib.use("Agg")
# TrueType font embedding — default Type 3 fonts crash some PDF viewers.
matplotlib.rcParams["pdf.fonttype"] = 42
matplotlib.rcParams["ps.fonttype"] = 42
import matplotlib.pyplot as plt
import matplotlib.patheffects as pe

import sched_colors  # noqa: E402

CI_LEVEL = 0.95
WORKLOAD_PHASES = ("hackbench", "sysbench", "schbench")

# Cache raw run frames per (level_dir, sched) so we only parse CSVs once
# across all metrics. Keyed by resolved str(path).
_RUN_CACHE: dict[tuple[str, str], list[pd.DataFrame]] = {}

SCHED_COLORS = {
    "default": "#1f77b4",
    "scx_EEVDF": "#ff7f0e",
    "LAVD": "#8c564b",
    "scx_A1349": "#2ca02c",
}
SCHED_LABELS = {
    "default": "Linux EEVDF",
    "scx_EEVDF": "scx_EEVDF",
    "LAVD": "scx_LAVD",
    "scx_A1349": "scx_A1349",
}
SCHED_ORDER = ["default", "scx_EEVDF", "LAVD", "scx_A1349"]
LEVEL_ORDER = ["light", "moderate", "stress"]

# Metrics to compare across levels.
# (base column, label, lower_is_better or None)
TS_METRICS = [
    ("sched_delay_avg_ns", "Задержка планирования сред. (нс)", True),
    ("sched_delay_p99_ns", "Задержка планирования p99 (нс)", True),
    ("runqueue_avg_ns", "Очередь готовых сред. (нс)", True),
    ("runqueue_p99_ns", "Очередь готовых p99 (нс)", True),
    ("wakeup_p99_ns", "Пробуждение p99 (нс)", True),
    ("preemption_p99_ns", "Вытеснение p99 (нс)", True),
    ("idle_wakeup_p99_ns", "Пробуждение из простоя p99 (нс)", True),
    ("migration_p99_ns", "Миграция p99 (нс)", True),
    ("slice_avg_ns", "Длительность кванта сред. (нс)", None),
    ("cpu_util_pct", "Загрузка CPU (%)", None),
    ("ctx_switches_per_sec", "Переключения контекста/с", None),
    ("power_watts", "Мощность (Вт)", True),
]

ONESHOT_METRICS = [
    ("total_energy_joules", "Суммарная энергия CPU (Дж)", True),
    ("hackbench_time_sec", "Hackbench: время (с)", True),
    ("sysbench_tps", "Sysbench OLTP, транзакций в секунду", False),
    ("sysbench_qps", "Sysbench OLTP зпр/с", False),
    ("schbench_wakeup_p99_0_usec", "schbench: пробуждение p99 (мкс)", True),
    ("schbench_wakeup_p99_9_usec", "schbench: пробуждение p99.9 (мкс)", True),
    ("schbench_request_p99_0_usec", "schbench: запрос p99 (мкс)", True),
    ("schbench_avg_rps", "schbench: средний RPS", False),
]


def color_for(s):
    return sched_colors.color(s, SCHED_COLORS)


def label_for(s):
    return SCHED_LABELS.get(s, s)


def discover(session_root):
    """Return {level: {sched: aggregate_csv_path}}, {level: oneshot_summary dict}."""
    aggs = {}
    oneshots = {}
    for lvl_dir in session_root.iterdir():
        if not lvl_dir.is_dir():
            continue
        lvl = lvl_dir.name
        csvs = sorted(lvl_dir.glob("*_aggregate.csv"))
        if not csvs:
            continue
        aggs[lvl] = {}
        for c in csvs:
            sched = c.stem[: -len("_aggregate")]
            aggs[lvl][sched] = c
        sp = lvl_dir / "oneshot_summary.json"
        if sp.exists():
            try:
                oneshots[lvl] = json.loads(sp.read_text())
            except json.JSONDecodeError:
                oneshots[lvl] = {}
    return aggs, oneshots


def levels_present(aggs):
    present = set(aggs)
    return [lv for lv in LEVEL_ORDER if lv in present] + sorted(present - set(LEVEL_ORDER))


def scheds_present(aggs):
    s = set()
    for per_sched in aggs.values():
        s.update(per_sched.keys())
    return [x for x in SCHED_ORDER if x in s] + sorted(s - set(SCHED_ORDER))


def _run_skip_reason(meta_path):
    """Mirror aggregate.run_skip_reason: why the run described by meta_path
    must not be used (sched_ext_ok False / complete False), or None. Missing
    or older metas without these keys are accepted."""
    try:
        with open(meta_path) as f:
            meta = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(meta, dict):
        return None
    if meta.get("sched_ext_ok") is False:
        return (f"sched_ext check failed at {meta.get('sched_ext_failed_at')!r}: "
                f"{meta.get('sched_ext_error')}")
    if meta.get("complete") is False:
        if meta.get("interrupted"):
            return f"incomplete run (interrupted by {meta['interrupted']})"
        return "incomplete run (collect.py did not finish)"
    return None


def _load_run_frames(level_dir, sched):
    """Return cached list of raw per-run DataFrames (workload phases only).

    Per run dir, the newest CSV its meta.json doesn't mark bad — the same
    run aggregate.py picked for <sched>_aggregate.csv.
    """
    key = (str(level_dir), sched)
    if key in _RUN_CACHE:
        return _RUN_CACHE[key]

    frames = []
    for run_dir in sorted(level_dir.glob("run*")):
        sched_dir = run_dir / sched
        if not sched_dir.is_dir():
            continue
        csv_path = None
        for c in sorted(sched_dir.glob("*.csv"), reverse=True):
            why = _run_skip_reason(c.parent / (c.stem + ".meta.json"))
            if why is None:
                csv_path = c
                break
            print(f"  WARN: skipping {c}: {why}", file=sys.stderr)
        if csv_path is None:
            continue
        try:
            df = pd.read_csv(csv_path)
        except Exception:
            continue
        if "phase" in df.columns:
            df = df[df["phase"].isin(WORKLOAD_PHASES)].copy()
        frames.append(df)

    _RUN_CACHE[key] = frames
    return frames


def time_mean_ci(csv_path, base_col):
    """Per-run workload-phase means of base_col → t-interval across runs.

    Honest cross-level summary: for each run, compute the mean of base_col over
    workload-phase rows (one scalar per run), then t 95% CI across those N
    per-run scalars. Replaces the previous mean-of-per-timepoint-CIs which
    mixed within-run and between-run variance arbitrarily.

    The `csv_path` argument is still the aggregate CSV (kept for back-compat
    with existing callers); we derive `level_dir` and `sched` from it.
    """
    csv_path = Path(csv_path)
    level_dir = csv_path.parent
    sched = csv_path.stem[: -len("_aggregate")] if csv_path.stem.endswith("_aggregate") else csv_path.stem

    frames = _load_run_frames(level_dir, sched)
    if not frames:
        return None, None, None

    per_run_means = []
    for df in frames:
        if base_col not in df.columns:
            continue
        vals = pd.to_numeric(df[base_col], errors="coerce").dropna()
        if vals.empty:
            continue
        per_run_means.append(float(vals.mean()))

    if not per_run_means:
        return None, None, None

    arr = np.asarray(per_run_means, dtype=float)
    mean = float(arr.mean())
    if arr.size < 2:
        return mean, mean, mean
    std = float(arr.std(ddof=1))
    sem = std / np.sqrt(arr.size)
    lo, hi = stats.t.interval(CI_LEVEL, df=arr.size - 1, loc=mean, scale=sem)
    return mean, float(lo), float(hi)


# ---------------------------------------------------------------------------
# Plots
# ---------------------------------------------------------------------------


BASELINE_SCHED = "default"


def grouped_bar(ax, scheds, levels, values, errs_lo, errs_hi, title, ylabel, lower_better):
    """values[sched][level] = float; errs_* same shape.

    Annotates each bar with its value on top, plus a %-diff-vs-baseline
    (Linux EEVDF / `default`) inside the bar — same style as figure_combined.
    """
    n_lvl = len(levels)
    width = 0.78 / n_lvl
    x = np.arange(len(scheds))

    palette = ["#a6c8e0", "#5b8db8", "#2c5d8a"]
    if n_lvl <= len(palette):
        lvl_colors = palette[:n_lvl]
    else:
        lvl_colors = plt.cm.Blues(np.linspace(0.35, 0.85, n_lvl))

    bar_specs = []
    for i, lvl in enumerate(levels):
        vals = [values[s].get(lvl, np.nan) for s in scheds]
        elo = [errs_lo[s].get(lvl, 0) for s in scheds]
        ehi = [errs_hi[s].get(lvl, 0) for s in scheds]
        offsets = x - 0.39 + width * (i + 0.5)
        rects = ax.bar(
            offsets,
            vals,
            width,
            color=lvl_colors[i],
            label=lvl,
            edgecolor="white",
            linewidth=0.6,
            yerr=[elo, ehi],
            capsize=3,
            error_kw={"elinewidth": 0.8, "ecolor": "#444"},
        )
        for rect, s, v in zip(rects, scheds, vals, strict=True):
            bar_specs.append((rect, s, lvl, v))

    for rect, sched, lvl, val in bar_specs:
        if val is None or (isinstance(val, float) and np.isnan(val)):
            continue
        h = rect.get_height()
        cx = rect.get_x() + rect.get_width() / 2
        base = values.get(BASELINE_SCHED, {}).get(lvl)
        has_pct = (
            sched != BASELINE_SCHED
            and base is not None
            and not (isinstance(base, float) and (np.isnan(base) or base == 0))
        )
        val_str = f"{val:.2f}" if abs(val) < 1000 else f"{val:.0f}"
        ax.annotate(
            val_str,
            xy=(cx, h),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="bold",
            color="#1f1f1f",
            annotation_clip=False,
        )
        if has_pct:
            pct = (val - base) / abs(base) * 100
            better = (pct > 0) if lower_better is False else (pct < 0)
            sign_color = "#1a7f37" if better else "#b42318"
            ax.annotate(
                f"{pct:+.1f}%",
                xy=(cx, h),
                xytext=(0, 16),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
                fontweight="bold",
                color=sign_color,
                annotation_clip=False,
            )

    ymin, ymax = ax.get_ylim()
    ax.set_ylim(ymin, ymax * 1.28)

    note = (
        " (меньше — лучше)"
        if lower_better
        else (" (больше — лучше)" if lower_better is False else "")
    )
    ax.set_title(title + note, fontsize=14, pad=12)
    ax.set_ylabel(ylabel, fontsize=12)
    ax.set_xticks(x)
    ax.set_xticklabels([label_for(s) for s in scheds], rotation=0, fontsize=11)
    ax.tick_params(axis="y", labelsize=10)
    ax.grid(True, alpha=0.25, axis="y", linestyle="--", linewidth=0.6)
    ax.set_axisbelow(True)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    ax.spines["left"].set_color("#888")
    ax.spines["bottom"].set_color("#888")
    leg = ax.legend(
        title=f"Уровень нагрузки (% от {label_for(BASELINE_SCHED)})",
        fontsize=10,
        title_fontsize=10,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.12),
        ncol=n_lvl,
        frameon=False,
    )
    leg._legend_box.align = "center"


def plot_grouped_bar_metric(
    aggs, oneshots, scheds, levels, metric_kind, base_col, label, lower_better, output_dir, fname
):
    values = {s: {} for s in scheds}
    errs_lo = {s: {} for s in scheds}
    errs_hi = {s: {} for s in scheds}

    any_data = False
    for lvl in levels:
        if metric_kind == "ts":
            per_sched = aggs.get(lvl, {})
            for s in scheds:
                if s not in per_sched:
                    continue
                m, lo, hi = time_mean_ci(per_sched[s], base_col)
                if m is None:
                    continue
                values[s][lvl] = m
                errs_lo[s][lvl] = max(0, m - lo)
                errs_hi[s][lvl] = max(0, hi - m)
                any_data = True
        else:  # oneshot
            per_sched = oneshots.get(lvl, {})
            for s in scheds:
                entry = per_sched.get(s, {}).get(base_col)
                if not entry or entry.get("mean") is None:
                    continue
                m = entry["mean"]
                lo = entry.get("ci_lo", m)
                hi = entry.get("ci_hi", m)
                values[s][lvl] = m
                errs_lo[s][lvl] = max(0, m - lo)
                errs_hi[s][lvl] = max(0, hi - m)
                any_data = True

    if not any_data:
        return

    fig, ax = plt.subplots(figsize=(9, 5))
    grouped_bar(ax, scheds, levels, values, errs_lo, errs_hi, label, label, lower_better)
    fig.tight_layout()
    path = output_dir / f"{fname}.pdf"
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved {path.name}")


def plot_line_vs_level(
    aggs, oneshots, scheds, levels, metric_kind, base_col, label, lower_better, output_dir, fname
):
    fig, ax = plt.subplots(figsize=(8, 5))
    x = np.arange(len(levels))
    any_data = False

    for s in scheds:
        ys, los, his = [], [], []
        for lvl in levels:
            if metric_kind == "ts":
                agg = aggs.get(lvl, {}).get(s)
                if agg:
                    m, lo, hi = time_mean_ci(agg, base_col)
                else:
                    m = lo = hi = None
            else:
                entry = oneshots.get(lvl, {}).get(s, {}).get(base_col)
                if entry and entry.get("mean") is not None:
                    m = entry["mean"]
                    lo = entry.get("ci_lo", m)
                    hi = entry.get("ci_hi", m)
                else:
                    m = lo = hi = None
            ys.append(m if m is not None else np.nan)
            los.append(lo if lo is not None else np.nan)
            his.append(hi if hi is not None else np.nan)

        if not any(v is not None and not np.isnan(v) for v in ys):
            continue

        ax.plot(x, ys, marker="o", color=color_for(s), label=label_for(s), linewidth=1.5)

        # fill_between emits warnings on NaN pairs; mask them out. Masked
        # segments are simply skipped, the line plot still shows the point.
        los_arr = np.asarray(los, dtype=float)
        his_arr = np.asarray(his, dtype=float)
        valid = ~(np.isnan(los_arr) | np.isnan(his_arr))
        if valid.any():
            ax.fill_between(
                x[valid],
                los_arr[valid],
                his_arr[valid],
                color=color_for(s),
                alpha=0.12,
                linewidth=0,
            )
        any_data = True

    if not any_data:
        plt.close(fig)
        return

    note = (
        " (меньше — лучше)"
        if lower_better
        else (" (больше — лучше)" if lower_better is False else "")
    )
    ax.set_title(label + note, fontsize=10)
    ax.set_ylabel(label, fontsize=9)
    ax.set_xticks(x)
    ax.set_xticklabels(levels, fontsize=9)
    ax.set_xlabel("Уровень нагрузки", fontsize=9)
    ax.grid(True, alpha=0.3)
    ax.legend(fontsize=8)
    fig.tight_layout()
    path = output_dir / f"{fname}.pdf"
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved {path.name}")


def write_summary_table(aggs, oneshots, scheds, levels, output_dir):
    """One PDF: rows = metric, cols = per (level, sched) cell with mean (CI)."""
    rows = []
    headers = ["Метрика"] + [f"{lv}\n{label_for(s)}" for lv in levels for s in scheds]

    def fmt(m, lo, hi):
        if m is None or np.isnan(m):
            return "—"
        if lo is None or hi is None:
            return f"{m:.1f}"
        return f"{m:.1f}\n[{lo:.1f},{hi:.1f}]"

    for base, label, _lower in TS_METRICS:
        row = [label]
        any_cell = False
        for lvl in levels:
            for s in scheds:
                agg = aggs.get(lvl, {}).get(s)
                if agg:
                    m, lo, hi = time_mean_ci(agg, base)
                    cell = fmt(m, lo, hi)
                    if cell != "—":
                        any_cell = True
                else:
                    cell = "—"
                row.append(cell)
        if any_cell:
            rows.append(row)

    for base, label, _lower in ONESHOT_METRICS:
        row = [label]
        any_cell = False
        for lvl in levels:
            for s in scheds:
                entry = oneshots.get(lvl, {}).get(s, {}).get(base)
                if entry and entry.get("mean") is not None:
                    cell = fmt(entry["mean"], entry.get("ci_lo"), entry.get("ci_hi"))
                    any_cell = True
                else:
                    cell = "—"
                row.append(cell)
        if any_cell:
            rows.append(row)

    if not rows:
        return

    fig_w = max(12, 1.2 * len(headers))
    fig_h = 0.55 * len(rows) + 2
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    ax.axis("off")
    ax.set_title("Сводка результатов по уровням нагрузки (среднее [95% ДИ])", fontsize=11, pad=12)
    tbl = ax.table(cellText=rows, colLabels=headers, loc="center", cellLoc="center")
    tbl.auto_set_font_size(False)
    tbl.set_fontsize(7)
    tbl.scale(1, 1.5)

    for j in range(len(headers)):
        c = tbl[0, j]
        c.set_facecolor("#d9e2f3")
        c.set_text_props(weight="bold")
    for i in range(len(rows)):
        tbl[i + 1, 0].set_text_props(ha="left")

    fig.tight_layout()
    path = output_dir / "summary_grid.pdf"
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved {path.name}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("session_root", help="Path to results/<session>/")
    ap.add_argument("--output", default="plots/comparative")
    args = ap.parse_args()

    root = Path(args.session_root).resolve()
    output_dir = Path(args.output).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    aggs, oneshots = discover(root)
    if not aggs:
        print(f"No aggregates under {root}", file=sys.stderr)
        return 1

    levels = levels_present(aggs)
    scheds = scheds_present(aggs)

    print(f"Levels: {levels}")
    print(f"Schedulers: {scheds}")
    sched_colors.register(scheds, SCHED_COLORS)
    print(f"Output: {output_dir}")

    # Grouped bars + line-vs-level for each metric
    for base, label, lower in TS_METRICS:
        plot_grouped_bar_metric(
            aggs, oneshots, scheds, levels, "ts", base, label, lower, output_dir, f"bar_{base}"
        )
        plot_line_vs_level(
            aggs, oneshots, scheds, levels, "ts", base, label, lower, output_dir, f"line_{base}"
        )

    for base, label, lower in ONESHOT_METRICS:
        plot_grouped_bar_metric(
            aggs, oneshots, scheds, levels, "oneshot", base, label, lower, output_dir, f"bar_{base}"
        )
        plot_line_vs_level(
            aggs,
            oneshots,
            scheds,
            levels,
            "oneshot",
            base,
            label,
            lower,
            output_dir,
            f"line_{base}",
        )

    write_summary_table(aggs, oneshots, scheds, levels, output_dir)
    print("Comparative plots done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
