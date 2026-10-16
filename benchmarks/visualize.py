#!/usr/bin/env python3
"""
visualize.py - Scheduler benchmark visualization.

Reads CSV files produced by collect.py and generates comparison plots.

Dependencies: matplotlib, pandas

Usage:
    python3 visualize.py results/default_*.csv results/s3+_*.csv results/LAVD_*.csv --output plots/
"""

import argparse
import json
import sys
from pathlib import Path

import matplotlib
import pandas as pd

matplotlib.use("Agg")
# TrueType font embedding — default Type 3 fonts crash some PDF viewers.
matplotlib.rcParams["pdf.fonttype"] = 42
matplotlib.rcParams["ps.fonttype"] = 42
import matplotlib.pyplot as plt
import matplotlib.patheffects as pe

import sched_colors  # noqa: E402

# ---------------------------------------------------------------------------
# Color scheme per scheduler
# ---------------------------------------------------------------------------

SCHED_COLORS = {
    "default": "#1f77b4",   # blue
    "scx_EEVDF": "#ff7f0e", # orange
    "LAVD": "#8c564b",      # brown
    "scx_A1349": "#2ca02c", # green
}

SCHED_LABELS = {
    "default": "Linux EEVDF",
    "scx_EEVDF": "scx_EEVDF",
    "LAVD": "scx_LAVD",
    "scx_A1349": "scx_A1349",
}

SCHED_ORDER = ["default", "scx_EEVDF", "LAVD", "scx_A1349"]
LATENCY_PERCENTILES = [("avg", "-"), ("p99", ":")]
LATENCY_PLOTS = [
    ("sched_delay", "Задержка планирования", "latency_sched_delay"),
    ("runqueue", "Задержка в очереди готовых", "latency_runqueue"),
    ("wakeup", "Задержка пробуждения", "latency_wakeup"),
    ("preemption", "Задержка вытеснения", "latency_preemption"),
    ("idle_wakeup", "Пробуждение CPU из простоя", "latency_idle_wakeup"),
    ("migration", "Задержка миграции", "latency_migration"),
    ("slice", "Длительность кванта", "latency_slice"),
    ("sleep", "Длительность сна", "latency_sleep"),
]
THROUGHPUT_PLOTS = [
    (
        "hackbench_time_sec",
        "throughput_hackbench",
        "Hackbench: время выполнения",
        "время hackbench (с)",
        True,
    ),
    (
        "sysbench_tps",
        "throughput_sysbench_tps",
        "Sysbench OLTP: пропускная способность",
        "транзакций в секунду",
        False,
    ),
    (
        "sysbench_qps",
        "throughput_sysbench_qps",
        "Sysbench OLTP: запросы",
        "sysbench (зпр/с)",
        False,
    ),
    (
        "schbench_wakeup_p99_0_usec",
        "schbench_wakeup_p99",
        "schbench: задержка пробуждения p99",
        "пробуждение p99 (мкс)",
        True,
    ),
    (
        "schbench_wakeup_p99_9_usec",
        "schbench_wakeup_p99_9",
        "schbench: задержка пробуждения p99.9",
        "пробуждение p99.9 (мкс)",
        True,
    ),
    (
        "schbench_request_p99_0_usec",
        "schbench_request_p99",
        "schbench: задержка запроса p99",
        "запрос p99 (мкс)",
        True,
    ),
    (
        "schbench_avg_rps",
        "schbench_avg_rps",
        "schbench: средний RPS",
        "средний RPS",
        False,
    ),
]


def color_for(sched):
    return sched_colors.color(sched, SCHED_COLORS)


def label_for(sched):
    return SCHED_LABELS.get(sched, sched)


def add_no_data(ax):
    ax.text(
        0.5,
        0.5,
        "Нет данных",
        transform=ax.transAxes,
        ha="center",
        va="center",
        fontsize=11,
        color="gray",
        style="italic",
    )


def add_legend(ax, **kwargs):
    handles, labels = ax.get_legend_handles_labels()
    if handles:
        ax.legend(handles, labels, **kwargs)


def metric_series(frame, column):
    if column not in frame.columns:
        return None
    return pd.to_numeric(frame[column], errors="coerce")


def metric_has_data(frame, column):
    vals = metric_series(frame, column)
    return vals is not None and vals.notna().any()


def scheduler_has_metric_data(data, sched, column):
    frame = data[data["scheduler"] == sched]
    return metric_has_data(frame, column)


def require_metric_comparison(data, scheds, columns, plot_name):
    missing = []
    for sched in scheds:
        if isinstance(columns, str):
            has_data = scheduler_has_metric_data(data, sched, columns)
        else:
            has_data = all(scheduler_has_metric_data(data, sched, column) for column in columns)
        if not has_data:
            missing.append(sched)

    if missing:
        print(
            f"Skipping {plot_name}: missing comparison data for {', '.join(missing)}",
            file=sys.stderr,
        )
        return False
    return True


def iter_scheduler_series(data, scheds, column):
    if column not in data.columns:
        return

    for sched in scheds:
        sdf = data[data["scheduler"] == sched]
        vals = metric_series(sdf, column)
        if vals is not None and vals.notna().any():
            yield sched, sdf, vals


def ci_bounds(sdf, column):
    """Return (lo, hi) series for column if CI aux cols present, else (None, None)."""
    lo = metric_series(sdf, f"{column}_ci_lo")
    hi = metric_series(sdf, f"{column}_ci_hi")
    if lo is None or hi is None:
        return None, None
    if not lo.notna().any() or not hi.notna().any():
        return None, None
    return lo, hi


def scheduler_metric_means(data, scheds, column):
    for sched, _, vals in iter_scheduler_series(data, scheds, column):
        yield sched, vals.dropna().mean()


def plot_line_metric(
    data,
    scheds,
    output_dir,
    name,
    title,
    ylabel,
    column,
    *,
    ylim=None,
    log_scale=False,
    legend_fontsize=8,
    require_all_scheds=False,
):
    if require_all_scheds and not require_metric_comparison(data, scheds, column, name):
        return False

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.set_title(title)
    ax.set_ylabel(ylabel)
    ax.set_xlabel("Время (с)")

    has_data = False
    for sched, sdf, vals in iter_scheduler_series(data, scheds, column):
        ax.plot(
            sdf["elapsed_s"],
            vals,
            color=color_for(sched),
            label=label_for(sched),
            alpha=0.8,
        )
        lo, hi = ci_bounds(sdf, column)
        if lo is not None:
            ax.fill_between(
                sdf["elapsed_s"],
                lo,
                hi,
                color=color_for(sched),
                alpha=0.15,
                linewidth=0,
            )
        has_data = True

    if log_scale:
        ax.set_yscale("log")
    if ylim is not None:
        ax.set_ylim(*ylim)

    if has_data:
        add_legend(ax, fontsize=legend_fontsize)
    else:
        add_no_data(ax)

    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    save(fig, output_dir, name)
    return has_data


def plot_bar_metric(
    data,
    scheds,
    output_dir,
    name,
    title,
    ylabel,
    column,
    *,
    lower_better=False,
    require_all_scheds=False,
):
    if require_all_scheds and not require_metric_comparison(data, scheds, column, name):
        return False

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.set_title(title, fontsize=14)
    note = " (меньше — лучше)" if lower_better else " (больше — лучше)"
    ax.set_ylabel(ylabel + note, fontsize=12)
    ax.tick_params(axis="both", labelsize=11)

    values = []
    labels = []
    colors = []

    for sched, mean_value in scheduler_metric_means(data, scheds, column):
        values.append(mean_value)
        labels.append(label_for(sched))
        colors.append(color_for(sched))

    if values:
        bars = ax.bar(labels, values, color=colors, alpha=1.0, edgecolor="black")
        for bar, val in zip(bars, values, strict=True):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() * 0.5,
                f"{val:.2f}",
                ha="center",
                va="center",
                fontsize=10,
                color="white",
                fontweight="bold",
                path_effects=[
                    pe.Stroke(linewidth=1.6, foreground="black"),
                    pe.Normal(),
                ],
            )
        ymin, ymax = ax.get_ylim()
        ax.set_ylim(ymin, ymax * 1.05)
    else:
        add_no_data(ax)

    ax.grid(True, alpha=0.3, axis="y")
    fig.tight_layout()
    save(fig, output_dir, name)
    return bool(values)


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------


def _rename_aggregate(df, sched):
    """Collapse _mean cols -> base name; keep _ci_lo/_ci_hi; drop _std.

    Aggregate CSVs have columns like sched_delay_avg_ns_mean / _std / _ci_lo /
    _ci_hi for every numeric base column. Plots operate on base names, so
    rename _mean -> base while preserving the CI aux columns alongside.
    """
    rename = {}
    for c in df.columns:
        if c.endswith("_mean"):
            base = c[: -len("_mean")]
            rename[c] = base
    df = df.rename(columns=rename)
    df["scheduler"] = sched
    return df


def load_data(csv_files):
    """Load CSVs (raw or aggregate). Aggregate detected by *_aggregate.csv name."""
    frames = []
    for f in csv_files:
        try:
            df = pd.read_csv(f)
        except Exception as e:
            print(f"Warning: skipping {f}: {e}", file=sys.stderr)
            continue
        stem = Path(f).stem
        if stem.endswith("_aggregate"):
            sched = stem[: -len("_aggregate")]
            df = _rename_aggregate(df, sched)
        frames.append(df)

    if not frames:
        print("Error: no valid CSV files loaded", file=sys.stderr)
        sys.exit(1)

    data = pd.concat(frames, ignore_index=True)
    if "elapsed_s" in data.columns:
        data["elapsed_s"] = pd.to_numeric(data["elapsed_s"], errors="coerce")
    return data


def load_metadata(csv_files):
    """Load metadata JSON files adjacent to CSV files.

    Two modes:
      - Raw mode: per-CSV sibling <name>.meta.json (single-run).
      - Aggregate mode: oneshot_summary.json in same dir with per-sched stats.
        Synthesized into the same shape as raw meta so plotters keep working,
        with added ci_lo/ci_hi for error bars.
    """
    meta = {}
    summary_dirs = set()

    for csv_path in csv_files:
        p = Path(csv_path)
        # Aggregate CSV: look for oneshot_summary.json once per dir
        if p.stem.endswith("_aggregate"):
            summary_dirs.add(p.parent)
            continue
        meta_path = p.with_suffix("").with_suffix(".meta.json")
        if not meta_path.exists():
            meta_path = p.parent / (p.stem + ".meta.json")
        if meta_path.exists():
            try:
                with open(meta_path) as f:
                    m = json.load(f)
                sched = m.get("scheduler", "unknown")
                meta[sched] = m
            except (OSError, json.JSONDecodeError):
                pass

    for d in summary_dirs:
        sp = d / "oneshot_summary.json"
        if not sp.exists():
            continue
        try:
            with open(sp) as f:
                summary = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        for sched, per_key in summary.items():
            entry = meta.setdefault(sched, {"scheduler": sched})
            oneshot = entry.setdefault("oneshot", {})
            ci = entry.setdefault("oneshot_ci", {})
            for k, stats in per_key.items():
                if stats.get("mean") is not None:
                    oneshot[k] = stats["mean"]
                    ci[k] = (stats.get("ci_lo"), stats.get("ci_hi"))

    return meta


def schedulers_in(data):
    """Return scheduler names in display order."""
    present = set(data["scheduler"].unique())
    return [s for s in SCHED_ORDER if s in present] + sorted(present - set(SCHED_ORDER))


# ---------------------------------------------------------------------------
# Plot 1: Latency time series
# ---------------------------------------------------------------------------


def plot_latency_timeseries(data, scheds, output_dir):
    for prefix, title, name in LATENCY_PLOTS:
        for pct, _linestyle in LATENCY_PERCENTILES:
            col = f"{prefix}_{pct}_ns"
            plot_name = f"{name}_{pct}"
            if not require_metric_comparison(data, scheds, col, plot_name):
                continue

            fig, ax = plt.subplots(figsize=(10, 5))
            has_data = False
            for sched in scheds:
                sdf = data[data["scheduler"] == sched]
                vals = metric_series(sdf, col)
                if vals is None or not vals.notna().any():
                    continue
                ax.plot(
                    sdf["elapsed_s"],
                    vals,
                    color=color_for(sched),
                    label=label_for(sched),
                    alpha=0.8,
                )
                lo, hi = ci_bounds(sdf, col)
                if lo is not None:
                    ax.fill_between(
                        sdf["elapsed_s"],
                        lo,
                        hi,
                        color=color_for(sched),
                        alpha=0.15,
                        linewidth=0,
                    )
                has_data = True

            ax.set_title(f"{title} {pct.upper()} во времени")
            ax.set_ylabel("нс")
            ax.set_xlabel("Время (с)")
            if has_data:
                add_legend(ax, fontsize=8)
            else:
                add_no_data(ax)
            ax.grid(True, alpha=0.3)

            fig.tight_layout()
            save(fig, output_dir, plot_name)


# ---------------------------------------------------------------------------
# Plot 2: CPU utilization over time
# ---------------------------------------------------------------------------


def plot_cpu_util(data, scheds, output_dir):
    plot_line_metric(
        data,
        scheds,
        output_dir,
        "cpu_utilization",
        "Загрузка CPU во времени",
        "CPU %",
        "cpu_util_pct",
        ylim=(0, 105),
        require_all_scheds=True,
    )


# ---------------------------------------------------------------------------
# Plot 3: Context switch rate over time
# ---------------------------------------------------------------------------


def plot_ctx_switches(data, scheds, output_dir):
    plot_line_metric(
        data,
        scheds,
        output_dir,
        "ctx_switches",
        "Частота переключений контекста во времени",
        "Переключений/с",
        "ctx_switches_per_sec",
        require_all_scheds=True,
    )


# ---------------------------------------------------------------------------
# Plot 4: Power consumption over time
# ---------------------------------------------------------------------------


def plot_power(data, scheds, output_dir):
    col = "power_watts"
    if not metric_has_data(data, col):
        return

    plot_line_metric(
        data,
        scheds,
        output_dir,
        "power",
        "Потребляемая мощность во времени",
        "Вт",
        col,
        require_all_scheds=True,
    )


# ---------------------------------------------------------------------------
# Plot 5: Throughput comparison
# ---------------------------------------------------------------------------


def plot_throughput(data, scheds, output_dir, metadata=None):
    # Plot from time-series CSV if columns present (legacy support)
    for col, name, title, ylabel, lower_better in THROUGHPUT_PLOTS:
        if metric_has_data(data, col):
            plot_bar_metric(
                data,
                scheds,
                output_dir,
                name,
                title,
                ylabel,
                col,
                lower_better=lower_better,
                require_all_scheds=True,
            )

    # Plot from metadata one-shot results
    if not metadata:
        return

    for col, name, title, ylabel, lower_better in THROUGHPUT_PLOTS:
        values = []
        labels = []
        colors = []
        err_lo = []
        err_hi = []
        for sched in scheds:
            entry = metadata.get(sched, {})
            val = entry.get("oneshot", {}).get(col)
            if val is None:
                continue
            values.append(val)
            labels.append(label_for(sched))
            colors.append(color_for(sched))
            ci = entry.get("oneshot_ci", {}).get(col)
            if ci and ci[0] is not None and ci[1] is not None:
                err_lo.append(max(0.0, val - ci[0]))
                err_hi.append(max(0.0, ci[1] - val))
            else:
                err_lo.append(0)
                err_hi.append(0)

        if len(values) < 2:
            continue

        fig, ax = plt.subplots(figsize=(8, 5))
        ax.set_title(title)
        note = " (меньше — лучше)" if lower_better else " (больше — лучше)"
        ax.set_ylabel(ylabel + note)

        yerr = [err_lo, err_hi] if any(err_lo) or any(err_hi) else None
        bars = ax.bar(
            labels,
            values,
            color=colors,
            alpha=0.8,
            edgecolor="black",
            yerr=yerr,
            capsize=4,
            error_kw={"elinewidth": 1},
        )
        for bar, val in zip(bars, values, strict=True):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height(),
                f"{val:.2f}",
                ha="center",
                va="bottom",
                fontsize=7,
            )

        # Add top margin so labels don't clip
        ymin, ymax = ax.get_ylim()
        ax.set_ylim(ymin, ymax * 1.1)

        ax.grid(True, alpha=0.3, axis="y")
        fig.tight_layout()
        save(fig, output_dir, name)


# ---------------------------------------------------------------------------
# Summary statistics
# ---------------------------------------------------------------------------

SUMMARY_METRICS = [
    ("cpu_util_pct", "Загрузка CPU (%)", False),
    ("ctx_switches_per_sec", "Переключения контекста/с", None),
    ("power_watts", "Мощность (Вт)", True),
    ("sched_delay_avg_ns", "Задержка планирования сред. (нс)", True),
    ("sched_delay_p99_ns", "Задержка планирования p99 (нс)", True),
    ("runqueue_avg_ns", "Очередь готовых сред. (нс)", True),
    ("runqueue_p99_ns", "Очередь готовых p99 (нс)", True),
    ("wakeup_avg_ns", "Пробуждение сред. (нс)", True),
    ("wakeup_p99_ns", "Пробуждение p99 (нс)", True),
    ("preemption_avg_ns", "Вытеснение сред. (нс)", True),
    ("preemption_p99_ns", "Вытеснение p99 (нс)", True),
    ("idle_wakeup_avg_ns", "Пробуждение из простоя сред. (нс)", True),
    ("idle_wakeup_p99_ns", "Пробуждение из простоя p99 (нс)", True),
    ("migration_avg_ns", "Миграция сред. (нс)", True),
    ("migration_p99_ns", "Миграция p99 (нс)", True),
    ("slice_avg_ns", "Длительность кванта сред. (нс)", None),
    ("slice_p99_ns", "Длительность кванта p99 (нс)", None),
    ("sleep_avg_ns", "Длительность сна сред. (нс)", None),
    ("sleep_p99_ns", "Длительность сна p99 (нс)", None),
]


def write_summary(data, scheds, metadata, output_dir):
    """Write a PDF summary table with per-scheduler stats and relative %."""
    if not scheds:
        return

    baseline = scheds[0]

    # One-shot benchmarks from metadata
    oneshot_metrics = [
        ("hackbench_time_sec", "Hackbench (с)", True),
        ("sysbench_tps", "Sysbench OLTP (транзакций в секунду)", False),
        ("sysbench_qps", "Sysbench OLTP (зпр/с)", False),
        ("schbench_wakeup_p99_0_usec", "schbench пробуждение p99 (мкс)", True),
        ("schbench_wakeup_p99_9_usec", "schbench пробуждение p99.9 (мкс)", True),
        ("schbench_request_p99_0_usec", "schbench запрос p99 (мкс)", True),
        ("schbench_avg_rps", "schbench средний RPS", False),
    ]

    # Build table rows: each row = [metric_label, val_sched1, val_sched2, ...]
    col_headers = ["Метрика"] + [label_for(s) for s in scheds]
    table_rows = []

    # Time-series metrics
    for col, label, _lower_better in SUMMARY_METRICS:
        if col not in data.columns:
            continue
        vals_by_sched = {}
        for s in scheds:
            sdf = data[data["scheduler"] == s]
            v = pd.to_numeric(sdf[col], errors="coerce").dropna()
            if len(v) > 0:
                vals_by_sched[s] = v

        if not vals_by_sched:
            continue

        baseline_mean = vals_by_sched[baseline].mean() if baseline in vals_by_sched else None
        row = [label]
        for s in scheds:
            if s in vals_by_sched:
                v = vals_by_sched[s]
                mean = v.mean()
                std = v.std()
                cell = f"{mean:.1f} +/- {std:.1f}"
                if s != baseline and baseline_mean is not None and baseline_mean != 0:
                    pct = (mean - baseline_mean) / abs(baseline_mean) * 100
                    cell += f"\n({pct:+.1f}%)"
                row.append(cell)
            else:
                row.append("—")

        table_rows.append(row)

    # One-shot metrics from metadata
    for m_key, label, _lower_better in oneshot_metrics:
        has_data = any(m_key in metadata.get(s, {}).get("oneshot", {}) for s in scheds)
        if not has_data:
            continue

        baseline_val = metadata.get(baseline, {}).get("oneshot", {}).get(m_key)
        row = [label]
        for s in scheds:
            val = metadata.get(s, {}).get("oneshot", {}).get(m_key)
            if val is not None:
                cell = f"{val:.2f}"
                if s != baseline and baseline_val is not None and baseline_val != 0:
                    pct = (val - baseline_val) / abs(baseline_val) * 100
                    cell += f"\n({pct:+.1f}%)"
                row.append(cell)
            else:
                row.append("—")

        table_rows.append(row)

    if not table_rows:
        return

    # Render as PDF table
    fig, ax = plt.subplots(figsize=(10, 0.4 * len(table_rows) + 1.5))
    ax.axis("off")
    ax.set_title("Сводка результатов", fontsize=12, pad=10)

    table = ax.table(
        cellText=table_rows,
        colLabels=col_headers,
        loc="center",
        cellLoc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(7)
    table.scale(1, 1.4)

    # Style header row
    for j in range(len(col_headers)):
        cell = table[0, j]
        cell.set_facecolor("#d9e2f3")
        cell.set_text_props(weight="bold")

    # Left-align metric names
    for i in range(len(table_rows)):
        table[i + 1, 0].set_text_props(ha="left")

    fig.tight_layout()
    save(fig, output_dir, "summary")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def save(fig, output_dir, name):
    path = output_dir / f"{name}.pdf"
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved {name}.pdf")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(description="Visualize scheduler benchmark results")
    parser.add_argument("csv_files", nargs="+", help="CSV files from collect.py")
    parser.add_argument(
        "--output", default="plots", help="Output directory for plots (default: plots/)"
    )
    parser.add_argument(
        "--schedulers", nargs="+", default=None, help="Explicit scheduler order to compare"
    )
    parser.add_argument(
        "--require-schedulers",
        action="store_true",
        help="Fail if any explicitly requested scheduler is missing from the input CSVs",
    )

    args = parser.parse_args()
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    data = load_data(args.csv_files)
    metadata = load_metadata(args.csv_files)
    present = set(data["scheduler"].unique())
    if args.schedulers:
        missing = [sched for sched in args.schedulers if sched not in present]
        if missing and args.require_schedulers:
            print(
                f"Error: missing scheduler data for {', '.join(missing)}",
                file=sys.stderr,
            )
            return 1
        scheds = [sched for sched in args.schedulers if sched in present]
    else:
        scheds = schedulers_in(data)
    print(f"Schedulers: {', '.join(scheds)}")
    sched_colors.register(scheds, SCHED_COLORS)
    print(f"Total rows: {len(data)}")
    print(f"Generating plots in {output_dir}/...")

    plot_latency_timeseries(data, scheds, output_dir)
    plot_cpu_util(data, scheds, output_dir)
    plot_ctx_switches(data, scheds, output_dir)
    plot_power(data, scheds, output_dir)
    plot_throughput(data, scheds, output_dir, metadata=metadata)
    write_summary(data, scheds, metadata, output_dir)

    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
