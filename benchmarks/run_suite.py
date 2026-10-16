#!/usr/bin/env python3
"""
Run scheduler benchmark comparison: N runs × M workload levels × K schedulers.

Per run, scheduler order is randomized to avoid temporal bias (thermals,
background daemons). After all runs, per-(level,sched) CSVs are aggregated
into mean/std/Student's t 95% CI. Per-level plots + cross-level comparative
plots are generated.

The schedulers are SCHEDULERS below unless --sched is given, once per
scheduler:
    --sched default                                      the kernel scheduler
    --sched 'LABEL[:OPS]=PATH [FLAGS...]'                a sched_ext binary
e.g. --sched default --sched 'scx_A1349=impl/scx_A1349/build/scheds/c/scx_A1349 -v'.
The session's scheduler set (binary sha256, flags) is written to
results/<session>/suite.json; every run's meta.json records it too.
"""

import argparse
import atexit
import json
import os
import random
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import collect

DEFAULT_LEVELS = ["light", "moderate", "stress"]

# (label, binary relpath, sched_ext ops name the binary attaches — checked by
# collect.py against /sys/kernel/sched_ext/root/ops; None for default).
# Rust schedulers attach as "<name>_<version>[_g<sha>]_<target triple>"
# (e.g. "lavd_1.0.13_..."); collect.py accepts "<name>" plus any "_<suffix>".
SCHEDULERS = [
    ("default", None, None),
    #("scx_EEVDF", "impl/scx_EEVDF/build/scheds/c/scx_eevdf", "eevdf"),
    #("LAVD", None, "lavd"),  # binary filled in from --lavd-bin
    ("scx_A1349", "impl/scx_A1349/build/scheds/c/scx_A1349", "scx_A1349"),
]

# sched_ext ops name per binary file name, for --sched entries without ':OPS'.
KNOWN_OPS = {"scx_A1349": "scx_A1349", "scx_eevdf": "eevdf", "scx_lavd": "lavd"}


def run(cmd):
    """Run cmd, raise CalledProcessError if it fails.

    Not subprocess.run: on ^C it SIGKILLs the child after 0.25 s, so
    collect.py never gets to stop the sched_ext scheduler, sched_latency and
    the workload (all in their own sessions, out of the ^C's reach). The
    child is in our foreground process group and got the SIGINT too, unless
    the signal was sent to this pid alone (kill, IDE/CI stop button), so
    forward it once (collect.py's handler is idempotent); then wait for the
    child to finish tearing down and re-raise.  Never SIGKILL it.
    """
    print("+", " ".join(str(part) for part in cmd), flush=True)
    proc = subprocess.Popen(cmd)
    try:
        rc = proc.wait()
    except KeyboardInterrupt:
        try:
            proc.send_signal(signal.SIGINT)
        except ProcessLookupError:
            pass
        print(f"\nInterrupted; waiting for {Path(cmd[1]).name} (pid {proc.pid}) "
              f"to clean up...", file=sys.stderr, flush=True)
        while True:
            try:
                proc.wait()
                break
            except KeyboardInterrupt:
                print(f"Still waiting for pid {proc.pid} to exit...",
                      file=sys.stderr, flush=True)
        raise
    if rc != 0:
        raise subprocess.CalledProcessError(rc, cmd)


def prime_sudo():
    """Prompt once for sudo password, then keep credentials alive for the
    duration of the suite. Privileged subprocesses (scx scheduler +
    sched_latency) invoke sudo themselves; this avoids re-prompting mid-run.
    """
    if os.geteuid() == 0:
        return  # already root, nothing to do

    rc = subprocess.call(["sudo", "-v"])
    if rc != 0:
        print("sudo authentication failed", file=sys.stderr)
        sys.exit(1)

    stop = threading.Event()

    def refresh():
        while not stop.wait(60):
            subprocess.call(
                ["sudo", "-n", "-v"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    t = threading.Thread(target=refresh, daemon=True)
    t.start()
    atexit.register(stop.set)


def resolve(repo_root, s):
    p = Path(s).expanduser()
    if not p.is_absolute():
        p = repo_root / p
    return p.resolve()


def parse_sched(spec, repo_root, known_ops=KNOWN_OPS):
    """One --sched value -> (label, binary Path or None, flags, ops or None).

    'default' is the kernel scheduler. Otherwise 'LABEL[:OPS]=PATH [FLAGS...]',
    split like a shell command line; a relative PATH is relative to the repo.
    OPS is the sched_ext ops name collect.py checks the binary attaches as;
    without it, known_ops ({binary file name: ops}) is consulted, else any
    ops name is accepted.
    """
    if spec.strip() == "default":
        return "default", None, [], None
    head, sep, cmd = spec.partition("=")
    label, _, ops = head.strip().partition(":")
    try:
        words = shlex.split(cmd)
    except ValueError as e:
        raise ValueError(f"--sched {spec!r}: {e}") from None
    if not sep or not words or not re.fullmatch(r"[\w.+-]+", label):
        raise ValueError(f"--sched {spec!r}: expected 'default' or "
                         f"'LABEL[:OPS]=PATH [FLAGS...]' (LABEL of [A-Za-z0-9_.+-])")
    if label == "default":
        raise ValueError(f"--sched {spec!r}: label 'default' is the kernel scheduler")
    path = resolve(repo_root, words[0])
    if not ops:
        ops = known_ops.get(path.name)
    return label, path, words[1:], ops or None


def impl_dir_of(binary):
    """impl/<name> of a binary built in some checkout's impl/<name>/build/,
    else None."""
    parts = binary.parts
    for i in range(len(parts) - 2):
        if parts[i] == "impl" and "build" in parts[i + 2:]:
            return Path(*parts[:i + 2])
    return None


def impl_sources(impl_dir):
    """C sources, headers and Makefiles an impl/ scheduler is built from: its
    Makefile and scheds/ (not build/, not symlinks such as the vmlinux.h
    link; lib/ isn't linked in)."""
    top = impl_dir / "Makefile"
    if top.is_file():
        yield top
    scheds = impl_dir / "scheds"
    for d, dirs, files in os.walk(scheds if scheds.is_dir() else impl_dir):
        dirs[:] = [x for x in dirs if x != "build" and not x.startswith(".")]
        for f in files:
            p = Path(d, f)
            if (p.suffix in (".c", ".h") or f == "Makefile") and not p.is_symlink():
                yield p


def warn_if_stale(binary, sources, repo_root):
    """Print a loud warning to stderr if binary is older than any of sources
    (a binary not rebuilt after a pull measures old code). Returns the
    number of newer sources."""
    try:
        built = binary.stat().st_mtime
    except OSError:
        return 0
    newer = []
    for src in sources:
        try:
            if src.stat().st_mtime > built:
                newer.append(src)
        except OSError:
            pass
    if newer:
        newest = max(newer, key=lambda q: q.stat().st_mtime)

        def show(q):
            try:
                rel = q.relative_to(repo_root)
            except ValueError:
                rel = q
            when = datetime.fromtimestamp(q.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            return f"{rel} ({when})"

        print(f"\n!!! WARNING: STALE BINARY {show(binary)}\n"
              f"!!! is older than {len(newer)} of its source files, newest {show(newest)}.\n"
              f"!!! Rebuild it, or this session measures old code.\n",
              file=sys.stderr, flush=True)
    return len(newer)


def collect_one(
    py,
    collect_py,
    sched_latency_bin,
    label,
    sched_bin,
    sched_ops,
    level,
    phase_repeats,
    phase_cooldown,
    sysbench_duration,
    schbench_duration,
    interval,
    warmup,
    output_dir,
    sysbench_db,
    sched_args=(),
    extra_args=(),
):
    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        py,
        str(collect_py),
        "--scheduler", label,
        "--interval", str(interval),
        "--warmup", str(warmup),
        "--workload-level", level,
        "--phase-repeats", str(phase_repeats),
        "--phase-cooldown", str(phase_cooldown),
        "--sysbench-duration", str(sysbench_duration),
        "--schbench-duration", str(schbench_duration),
        "--output", str(output_dir),
        "--sched-latency-bin", str(sched_latency_bin),
        "--sysbench-db-driver", sysbench_db["driver"],
        "--sysbench-db-host", sysbench_db["host"],
        "--sysbench-db-port", str(sysbench_db["port"]),
        "--sysbench-db-user", sysbench_db["user"],
        "--sysbench-db-password", sysbench_db["password"],
        "--sysbench-db-name", sysbench_db["name"],
        "--sysbench-tables", str(sysbench_db["tables"]),
        "--sysbench-table-size", str(sysbench_db["table_size"]),
    ]
    if sched_bin is not None:
        cmd.extend(["--sched-bin", str(sched_bin)])
        if sched_ops is not None:
            cmd.extend(["--sched-ops", sched_ops])
        if sched_args:
            cmd.append(f"--sched-args={shlex.join(sched_args)}")
    cmd.extend(extra_args)
    run(cmd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=6)
    ap.add_argument(
        "--levels", default=",".join(DEFAULT_LEVELS), help="Comma-separated workload levels"
    )
    ap.add_argument("--phase-repeats", type=int, default=1,
                    help="Repetitions of hackbench→sysbench→schbench per run")
    ap.add_argument("--phase-cooldown", type=float, default=3.0,
                    help="Cooldown seconds between phases and iterations")
    ap.add_argument("--sysbench-duration", type=int, default=10,
                    help="sysbench oltp_read_only --time seconds")
    ap.add_argument("--sysbench-db-driver", default="pgsql")
    ap.add_argument("--sysbench-db-host", default="127.0.0.1")
    ap.add_argument("--sysbench-db-port", type=int, default=5432)
    ap.add_argument("--sysbench-db-user", default="sbtest")
    ap.add_argument("--sysbench-db-password", default="sbtest")
    ap.add_argument("--sysbench-db-name", default="sbtest")
    ap.add_argument("--sysbench-tables", type=int, default=4)
    ap.add_argument("--sysbench-table-size", type=int, default=100000)
    ap.add_argument("--schbench-duration", type=int, default=30,
                    help="schbench -r runtime seconds")
    ap.add_argument("--interval", type=int, default=1)
    ap.add_argument("--warmup", type=int, default=0)
    ap.add_argument("--cooldown", type=int, default=3,
                    help="Cooldown between schedulers within a run")
    ap.add_argument("--lavd-bin", default="../scx/target/release/scx_lavd")
    ap.add_argument("--results-root", default="results")
    ap.add_argument("--plots-root", default="plots")
    ap.add_argument(
        "--scheds", default=None, help="Comma-separated subset of schedulers (default: all)"
    )
    ap.add_argument(
        "--sched", action="append", default=[], metavar="'LABEL[:OPS]=PATH [FLAGS...]'",
        help="Scheduler to run instead of SCHEDULERS, repeatable: 'default' for the "
             "kernel scheduler, else a label, optionally ':' + its sched_ext ops name, "
             "'=', the binary and its flags (shell-quoted, one argument)",
    )
    ap.add_argument("--seed", type=int, default=None, help="Random seed for scheduler ordering")
    collect.add_quiet_gate_args(ap)
    ap.add_argument("--dry-run", action="store_true",
                    help="Print the scheduler set and the plan, check binaries, run nothing")
    args = ap.parse_args()

    rng = random.Random(args.seed)

    repo_root = Path(__file__).resolve().parent.parent
    bench_dir = repo_root / "benchmarks"
    collect_py = bench_dir / "collect.py"
    aggregate_py = bench_dir / "aggregate.py"
    visualize_py = bench_dir / "visualize.py"
    compare_py = bench_dir / "compare_levels.py"
    sl_bin = bench_dir / "build" / "sched_latency"
    lavd_bin = resolve(repo_root, args.lavd_bin)

    # Build scheduler list with resolved paths: (label, binary, flags, ops)
    scheds = []
    for label, relpath, ops in SCHEDULERS:
        if label == "LAVD":
            path = lavd_bin
        elif relpath is None:
            path = None
        else:
            path = repo_root / relpath
        scheds.append((label, path, [], ops))

    if args.sched:
        known_ops = {**KNOWN_OPS, lavd_bin.name: "lavd"}
        try:
            scheds = [parse_sched(spec, repo_root, known_ops) for spec in args.sched]
        except ValueError as e:
            ap.error(str(e))
        dup = sorted({s[0] for s in scheds if [t[0] for t in scheds].count(s[0]) > 1})
        if dup:
            ap.error(f"--sched labels must be unique: {', '.join(dup)}")

    if args.scheds:
        wanted = set(args.scheds.split(","))
        scheds = [s for s in scheds if s[0] in wanted]

    levels = [lv.strip() for lv in args.levels.split(",") if lv.strip()]

    # Sanity: binaries exist, and the impl/ ones are newer than their sources
    stale = {}
    for label, p, _, _ in scheds:
        src = impl_dir_of(p) if p is not None and p.is_file() else None
        if src is not None:
            stale[label] = warn_if_stale(p, impl_sources(src), repo_root)
    if sl_bin.is_file():
        warn_if_stale(sl_bin, [bench_dir / "sched_latency.bpf.c", bench_dir / "sched_latency.c",
                               bench_dir / "Makefile"], repo_root)
    missing = [str(p) for _, p, _, _ in scheds if p is not None and not p.is_file()]
    if not sl_bin.is_file():
        missing.append(str(sl_bin))
    if missing:
        print("Missing binaries:", file=sys.stderr)
        for m in missing:
            print(f"  {m}", file=sys.stderr)
        print("Run `make benchmarks-build` first.", file=sys.stderr)
        return 1

    session = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_root = (repo_root / args.results_root / session).resolve()
    plots_root = (repo_root / args.plots_root / session).resolve()

    sysbench_db = {
        "driver": args.sysbench_db_driver,
        "host": args.sysbench_db_host,
        "port": args.sysbench_db_port,
        "user": args.sysbench_db_user,
        "password": args.sysbench_db_password,
        "name": args.sysbench_db_name,
        "tables": args.sysbench_tables,
        "table_size": args.sysbench_table_size,
    }

    print(f"Session:     {session}")
    print(f"Runs:        {args.runs}")
    print(f"Levels:      {levels}")
    print(f"Schedulers:  {[s[0] for s in scheds]}")
    for label, path, flags, ops in scheds:
        if path is not None:
            print(f"  {label:<14} {shlex.join([str(path), *flags])}  (ops {ops or 'any'})")
    print(f"Results:     {results_root}")
    print(f"Plots:       {plots_root}")
    print(
        f"sysbench DB: {sysbench_db['driver']}://{sysbench_db['user']}@"
        f"{sysbench_db['host']}:{sysbench_db['port']}/{sysbench_db['name']} "
        f"(tables={sysbench_db['tables']} size={sysbench_db['table_size']})"
    )

    suite = {
        "session": session,
        "argv": sys.argv,
        "runs": args.runs,
        "levels": levels,
        "seed": args.seed,
        "quiet_gate": collect.quiet_gate_argv(args),
        "schedulers": [
            {"label": label, "path": str(path) if path else None,
             "sha256": collect.file_sha256(path) if path else None,
             "flags": flags, "ops": ops, "stale_sources": stale.get(label, 0)}
            for label, path, flags, ops in scheds
        ],
        "sched_latency": {"path": str(sl_bin), "sha256": collect.file_sha256(sl_bin)},
    }
    if args.dry_run:
        print(json.dumps(suite, indent=2))
        print("Dry run: nothing started.")
        return 0
    results_root.mkdir(parents=True, exist_ok=True)
    (results_root / "suite.json").write_text(json.dumps(suite, indent=2))

    prime_sudo()

    # Counter-balance level order across runs: randomize the full
    # (level, run_idx) sequence so thermal drift / background daemons
    # don't correlate with any single level. Within each (level, run),
    # the scheduler order is separately randomized.
    session_plan = [(lv, r) for lv in levels for r in range(1, args.runs + 1)]
    rng.shuffle(session_plan)

    # A failed collect.py run (scheduler didn't attach, sched_ext check
    # failed, ...) doesn't abort the session: note it and go on. Its partial
    # CSV, if any, is marked in its meta.json and skipped by aggregate.py.
    failed = []

    for plan_idx, (level, run_idx) in enumerate(session_plan, start=1):
        level_dir = results_root / level
        order = list(scheds)
        rng.shuffle(order)
        print(
            f"\n=== [{plan_idx}/{len(session_plan)}] "
            f"level={level}  run={run_idx}/{args.runs}  "
            f"order={[s[0] for s in order]} ==="
        )

        # Cooldown at plan-item boundary too — thermal state carries over
        # from the prior plan's last scheduler otherwise.
        if plan_idx > 1 and args.cooldown > 0:
            print(f"Plan-boundary cooldown {args.cooldown}s...", flush=True)
            time.sleep(args.cooldown)

        for i, (label, sched_bin, sched_args, sched_ops) in enumerate(order):
            if i > 0 and args.cooldown > 0:
                print(f"Cooldown {args.cooldown}s...", flush=True)
                time.sleep(args.cooldown)

            print(
                f"\n--- [plan {plan_idx}/{len(session_plan)}] "
                f"[sched {i+1}/{len(order)}] {label} "
                f"(level={level}, run={run_idx}/{args.runs}) ---",
                flush=True,
            )
            out = level_dir / f"run{run_idx:02d}" / label
            try:
                collect_one(
                    sys.executable,
                    collect_py,
                    sl_bin,
                    label,
                    sched_bin,
                    sched_ops,
                    level,
                    args.phase_repeats,
                    args.phase_cooldown,
                    args.sysbench_duration,
                    args.schbench_duration,
                    args.interval,
                    args.warmup,
                    out,
                    sysbench_db,
                    sched_args=sched_args,
                    extra_args=collect.quiet_gate_argv(args),
                )
            except subprocess.CalledProcessError as e:
                failed.append((level, run_idx, label, e.returncode, out))
                print(f"\nWARNING: collect.py FAILED (exit code {e.returncode}) for "
                      f"{label} level={level} run={run_idx}; continuing. See {out}",
                      file=sys.stderr, flush=True)

    # Aggregation
    print("\n=== Aggregating ===")
    run([sys.executable, str(aggregate_py), str(results_root)])

    # Per-level visualization (reads aggregate CSVs)
    any_aggs = False
    for level in levels:
        print(f"\n=== Plotting level={level} ===")
        level_dir = results_root / level
        plot_dir = plots_root / level
        plot_dir.mkdir(parents=True, exist_ok=True)
        agg_csvs = sorted(level_dir.glob("*_aggregate.csv"))
        if not agg_csvs:
            print(f"  (no aggregates for {level})")
            continue
        any_aggs = True
        run(
            [
                sys.executable,
                str(visualize_py),
                *[str(p) for p in agg_csvs],
                "--output",
                str(plot_dir),
            ]
        )

    # Cross-level comparative plots
    print("\n=== Comparative plots ===")
    if any_aggs:
        comp_dir = plots_root / "comparative"
        comp_dir.mkdir(parents=True, exist_ok=True)
        run([sys.executable, str(compare_py), str(results_root), "--output", str(comp_dir)])
    else:
        print("  (no aggregates)")

    print("\nSuite complete.")
    print(f"Results: {results_root}")
    print(f"Plots:   {plots_root}")
    if failed:
        print(f"\n{len(failed)} of {len(session_plan) * len(scheds)} collect.py runs FAILED:",
              file=sys.stderr)
        for level, run_idx, label, rc, out in failed:
            print(f"  level={level} run={run_idx:02d} {label}: exit code {rc}  ({out})",
                  file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
