#!/usr/bin/env python3
"""
overload.py - Overload / interactivity probe.

One process starts N CPU hogs (default 2 x nproc; each sleeps 0.3 s once, so
it wakes up like an interactive task, then spins: overload_hog.sh) and a
probe that sleeps P ms (default 5) in a loop for a fixed time (default 60 s),
recording how much later than asked every sleep returned
(time.perf_counter_ns). Optionally under a sched_ext scheduler, attached,
verified and stopped with collect.py's code; the scheduler's 'stats:' lines
are picked up every 5 s (scx_A1349 prints them every 5 s with -v).

Output (--output, JSON): oversleep in microseconds (n, mean, p50, p90, p99,
p99.9, max), 5 s windows with the probe's p99 / max and the scheduler's
latest stats counters, contamination_cpu (CPU used outside the harness, see
collect.ForeignCpu), the scheduler binary (sha256, flags) and provenance.

Usage:
    overload.py --output run.json [--sched-bin BIN [--sched-args='-v'] [--sched-ops OPS]]
                [--hogs N] [--hog-nice 10 [--nice-frac 0.5]] [--pin-hogs 8-19]
                [--period-ms 5] [--duration 60] [--quiet-gate]
    overload.py --output DIR --rounds 5 --sched default \\
                --sched 'scx_A1349=impl/scx_A1349/build/scheds/c/scx_A1349 -v'
        runs every --sched (run_suite.py syntax) once per round, in a fresh
        random order every round, each in a child process of its own:
        DIR/round<NN>/<label>.json, then DIR/summary.json with the medians
        over rounds.
"""

import argparse
import contextlib
import ctypes
import json
import os
import random
import re
import shlex
import signal
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import collect
from run_suite import impl_dir_of, impl_sources, parse_sched, prime_sudo, run, warn_if_stale

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
HOG = HERE / "overload_hog.sh"
WINDOW_S = 5.0
STAT_RE = re.compile(r"(\w+)=([\d.]+)")
SUMMARY_KEYS = ("mean", "p50", "p90", "p99", "p99_9", "max")
PR_SET_PDEATHSIG = 1


def oversleep_summary(samples_ns):
    """n, mean and percentiles (linear interpolation) of oversleep, in us."""
    if not samples_ns:
        return {"n": 0}
    s = sorted(samples_ns)

    def q(p):
        k = (len(s) - 1) * p
        lo = int(k)
        hi = min(lo + 1, len(s) - 1)
        return round((s[lo] + (s[hi] - s[lo]) * (k - lo)) / 1000, 1)

    return {"n": len(s), "mean": round(sum(s) / len(s) / 1000, 1), "p50": q(0.5),
            "p90": q(0.9), "p99": q(0.99), "p99_9": q(0.999), "max": round(s[-1] / 1000, 1)}


class StatsTail:
    """Latest 'stats:' line the scheduler wrote to its log since the last call."""

    def __init__(self, path):
        self.path = path
        self.pos = 0

    def latest(self):
        try:
            with open(self.path, "rb") as f:
                f.seek(self.pos)
                data = f.read()
        except OSError:
            return None
        end = data.rfind(b"\n") + 1
        self.pos += end
        lines = [ln for ln in data[:end].decode(errors="replace").splitlines()
                 if "stats:" in ln]
        return {k: float(v) for k, v in STAT_RE.findall(lines[-1])} if lines else None


def _die_with(parent):
    """preexec_fn of a hog: SIGKILL it when we die, even by SIGKILL, so no
    spinning hog outlives the probe and spoils the next measurement."""
    prctl = ctypes.CDLL(None).prctl

    def f():
        prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        if os.getppid() != parent:
            os._exit(1)
    return f


def start_hogs(n, nice, nice_frac, cpus):
    """Start n hogs in one process group; `nice` (if set) for round(n *
    nice_frac) of them, spread evenly; pinned to `cpus` if given. Returns
    (procs, pgid, number of niced hogs)."""
    n_nice = round(n * nice_frac) if nice is not None else 0
    niced = {j * n // n_nice for j in range(n_nice)} if n_nice else set()
    procs = []
    pgid = 0
    try:
        for i in range(n):
            p = subprocess.Popen(["/bin/sh", str(HOG)], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 process_group=pgid, preexec_fn=_die_with(os.getpid()))
            procs.append(p)
            pgid = pgid or p.pid
            if i in niced:
                os.setpriority(os.PRIO_PROCESS, p.pid, nice)
            if cpus:
                os.sched_setaffinity(p.pid, cpus)
    except OSError:
        stop_hogs(procs, pgid)
        raise
    return procs, pgid, n_nice


def stop_hogs(procs, pgid):
    if pgid:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pgid, signal.SIGKILL)
    for p in procs:
        p.wait()


def probe(duration_s, period_ms, exit_req, on_window):
    """Sleep period_ms at a time for duration_s; return the oversleep of each
    sleep (ns). on_window(t_s, samples of the window) runs every WINDOW_S
    seconds, between two sleeps, and stops the probe by returning False."""
    period = period_ms / 1000
    period_ns = round(period_ms * 1e6)
    window_ns = round(WINDOW_S * 1e9)
    samples = []
    t_start = time.perf_counter_ns()
    t_end = t_start + round(duration_s * 1e9)
    next_window = t_start + window_ns
    window_from = 0
    while not exit_req[0]:
        t0 = time.perf_counter_ns()
        if t0 >= t_end:
            break
        time.sleep(period)
        t1 = time.perf_counter_ns()
        samples.append(t1 - t0 - period_ns)
        if t1 >= next_window:
            if on_window((t1 - t_start) / 1e9, samples[window_from:]) is False:
                break
            window_from = len(samples)
            next_window += window_ns
    return samples


def run_once(a):
    """One probe run, optionally under --sched-bin; writes --output."""
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    sched_args = shlex.split(a.sched_args or "")
    cpus = collect.parse_cpu_list(a.pin_hogs) if a.pin_hogs else None
    expect_scx = bool(a.sched_bin)
    res = {
        "label": a.label or (Path(a.sched_bin).name if a.sched_bin else "default"),
        "start_time": datetime.now().isoformat(),
        "hogs": a.hogs,
        "hog_nice": a.hog_nice,
        "nice_hogs": 0,
        "probe_nice": os.getpriority(os.PRIO_PROCESS, 0),
        "pin_hogs": a.pin_hogs,
        "period_ms": a.period_ms,
        "duration_s": a.duration,
        "sched": collect.sched_identity(a.sched_bin, sched_args),
        "sched_ext_expected_ops": a.sched_ops,
        "sched_ext_ok": None,
        "complete": False,
        "interrupted": None,
        "quiet_gate": None,
        "contamination_cpu": None,
        "provenance": collect.system_provenance(),
    }

    def write():
        out.write_text(json.dumps(res, indent=2))

    if a.quiet_gate:
        try:
            res["quiet_gate"] = collect.wait_quiet(a.quiet_cpu, a.quiet_window, a.quiet_timeout)
        except KeyboardInterrupt:
            print("Interrupted during the quiet gate", file=sys.stderr)
            return 130

    start = collect.wait_sched_ext_settled()
    if start["state"] not in ("disabled", "unsupported"):
        print(f"sched_ext scheduler root/ops={start['ops']!r} is still attached "
              f"(state '{start['state']}'); stop it first", file=sys.stderr)
        return 1
    if expect_scx and start["state"] == "unsupported":
        print(f"Kernel has no sched_ext; cannot run {a.sched_bin}", file=sys.stderr)
        return 1

    # As in collect.py: from here on SIGINT/SIGTERM only set exit_req, and
    # the finally below stops the hogs and the scheduler.
    exit_req = [0]

    def handle_sig(sig, frame):
        exit_req[0] = sig

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    meter = collect.ForeignCpu()
    log_path = out.with_suffix(".scheduler.log")
    tail = StatsTail(log_path) if expect_scx else None
    sched_proc = log_fh = None
    hogs, pgid = [], 0
    rc = 0
    try:
        if expect_scx:
            print(f"Starting scheduler: {shlex.join([a.sched_bin, *sched_args])}", flush=True)
            log_fh = open(log_path, "w")
            sched_proc, st, err = collect.start_scheduler(
                a.sched_bin, sched_args, a.sched_ops, log_fh, start, exit_req)
            if err is not None:
                res["error"] = f"scheduler {err}"
                print(f"Scheduler {a.sched_bin} {err}; tail of {log_path}:\n"
                      f"{collect.log_tail(log_path)}", file=sys.stderr)
                return 128 + exit_req[0] if exit_req[0] else 1
            start = st
            meter.add_pid(sched_proc.pid)
            print(f"sched_ext: ops '{start['ops']}' attached", flush=True)
        res["sched_ext_state"] = start["state"]
        res["sched_ext_ops"] = start["ops"]

        def check():
            err = collect.sched_ext_mismatch(collect.read_sched_ext_state(), expect_scx,
                                             a.sched_ops, start["enable_seq"])
            if err is None and sched_proc is not None and sched_proc.poll() is not None:
                err = f"scheduler process exited with code {sched_proc.returncode}"
            return err

        windows = []

        def on_window(t_s, win):
            s = oversleep_summary(win)
            w = {"t_s": round(t_s, 1), "n": s["n"], "p99": s.get("p99"), "max": s.get("max")}
            stats = tail.latest() if tail else None
            if stats:
                w["stats"] = stats
            windows.append(w)
            print(f"  t={t_s:5.1f}s n={w['n']} p99={w['p99']}us max={w['max']}us", flush=True)
            err = check()
            if err:
                res["sched_ext_error"] = err
                res["sched_ext_failed_at"] = f"t={t_s:.1f}s"
                return False
            return True

        hogs, pgid, res["nice_hogs"] = start_hogs(a.hogs, a.hog_nice, a.nice_frac, cpus)
        print(f"{a.hogs} hogs started; probing every {a.period_ms} ms for {a.duration} s",
              flush=True)
        c0 = meter.snapshot() if meter.available() else None
        samples = probe(a.duration, a.period_ms, exit_req, on_window)
        if c0 is not None:
            res["contamination_cpu"] = round(collect.ForeignCpu.cpus(c0, meter.snapshot()), 3)
        err = res.get("sched_ext_error") or check()
        res["sched_ext_ok"] = err is None
        if err:
            res["sched_ext_error"] = err
            res.setdefault("sched_ext_failed_at", "end")
            rc = 1
        res["oversleep_us"] = oversleep_summary(samples)
        res["windows"] = windows
        if exit_req[0]:
            res["interrupted"] = signal.Signals(exit_req[0]).name
            rc = 128 + exit_req[0]
        res["complete"] = not exit_req[0]
    finally:
        stop_hogs(hogs, pgid)
        if sched_proc is not None and sched_proc.poll() is None:
            collect._kill_proc_tree(sched_proc, timeout=10)
        if log_fh is not None:
            log_fh.close()
            final = tail.latest()
            if final:
                res["final_stats"] = final
        write()

    o = res["oversleep_us"]
    print(f"{res['label']}: n={o['n']} p50={o.get('p50')} p99={o.get('p99')} "
          f"p99.9={o.get('p99_9')} max={o.get('max')} us, "
          f"contamination {res['contamination_cpu']} CPUs -> {out}")
    return rc


def summarize(out_dir, labels):
    """Medians over rounds per label -> DIR/summary.json (and a table)."""
    summary = {}
    for lb in labels:
        runs = []
        for f in sorted(out_dir.glob(f"round*/{lb}.json")):
            r = json.loads(f.read_text())
            if r.get("complete") and r.get("sched_ext_ok") is not False and r.get("oversleep_us"):
                runs.append(r)
        if not runs:
            continue
        summary[lb] = {"runs": len(runs)}
        for k in SUMMARY_KEYS:
            vals = [r["oversleep_us"][k] for r in runs if k in r["oversleep_us"]]
            if vals:
                summary[lb][k] = statistics.median(vals)
                summary[lb][f"{k}_all"] = vals
        cont = [r["contamination_cpu"] for r in runs if r.get("contamination_cpu") is not None]
        if cont:
            summary[lb]["contamination_cpu_max"] = max(cont)
    print("\noversleep, us (median over rounds)")
    print(f"{'label':<16}{'runs':>5}" + "".join(f"{k:>10}" for k in SUMMARY_KEYS)
          + f"{'contam max':>12}")
    for lb, s in summary.items():
        print(f"{lb:<16}{s['runs']:>5}" + "".join(f"{s.get(k, float('nan')):>10.1f}"
                                                  for k in SUMMARY_KEYS)
              + f"{s.get('contamination_cpu_max', float('nan')):>12.2f}")
    return summary


def run_rounds(a, ap):
    try:
        scheds = [parse_sched(spec, REPO) for spec in a.sched]
    except ValueError as e:
        ap.error(str(e))
    labels = [s[0] for s in scheds]
    if len(set(labels)) != len(labels):
        ap.error("--sched labels must be unique")
    missing = [str(p) for _, p, _, _ in scheds if p is not None and not p.is_file()]
    if missing:
        ap.error(f"missing scheduler binaries: {', '.join(missing)}")
    for _, p, _, _ in scheds:
        src = impl_dir_of(p) if p is not None else None
        if src is not None:
            warn_if_stale(p, impl_sources(src), REPO)

    out_dir = Path(a.output)
    common = ["--hogs", str(a.hogs), "--period-ms", str(a.period_ms),
              "--duration", str(a.duration), *collect.quiet_gate_argv(a)]
    if a.hog_nice is not None:
        common += ["--hog-nice", str(a.hog_nice), "--nice-frac", str(a.nice_frac)]
    if a.pin_hogs:
        common += ["--pin-hogs", a.pin_hogs]

    rng = random.Random(a.seed)
    plan = []
    for rd in range(1, a.rounds + 1):
        order = list(scheds)
        rng.shuffle(order)
        plan += [(rd, s) for s in order]

    def command(rd, label, path, flags, ops):
        cmd = [sys.executable, str(Path(__file__).resolve()),
               "--output", str(out_dir / f"round{rd:02d}" / f"{label}.json"),
               "--label", label, *common]
        if path is not None:
            cmd += ["--sched-bin", str(path)]
            if ops:
                cmd += ["--sched-ops", ops]
            if flags:
                cmd.append(f"--sched-args={shlex.join(flags)}")
        return cmd

    if a.dry_run:
        for rd, s in plan:
            print(shlex.join(command(rd, *s)))
        print("Dry run: nothing started.")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "plan.json").write_text(json.dumps({
        "argv": sys.argv, "rounds": a.rounds, "seed": a.seed,
        "order": [[rd, s[0]] for rd, s in plan],
        "schedulers": [{"label": lb, "path": str(p) if p else None,
                        "sha256": collect.file_sha256(p) if p else None,
                        "flags": fl, "ops": ops} for lb, p, fl, ops in scheds],
    }, indent=2))
    if any(p is not None for _, p, _, _ in scheds):
        prime_sudo()

    failed = []
    for i, (rd, s) in enumerate(plan):
        if i and a.cooldown > 0:
            time.sleep(a.cooldown)
        print(f"\n=== [{i + 1}/{len(plan)}] round {rd}/{a.rounds}: {s[0]} ===", flush=True)
        try:
            run(command(rd, *s))
        except subprocess.CalledProcessError as e:
            failed.append((rd, s[0], e.returncode))
            print(f"WARNING: round {rd} {s[0]} failed (exit code {e.returncode}); continuing",
                  file=sys.stderr, flush=True)

    summary = summarize(out_dir, labels)
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    if failed:
        print(f"\n{len(failed)} of {len(plan)} runs FAILED: "
              + ", ".join(f"round {rd} {lb} (exit {rc})" for rd, lb, rc in failed),
              file=sys.stderr)
        return 1
    return 0


def main():
    nproc = len(os.sched_getaffinity(0))
    ap = argparse.ArgumentParser(
        description="Overload / interactivity probe: N CPU hogs plus a sleep-oversleep probe.")
    ap.add_argument("--output", required=True,
                    help="Result JSON (one run), or the output directory with --sched")
    ap.add_argument("--label", default=None, help="Label stored in the result (one run)")
    ap.add_argument("--hogs", type=int, default=2 * nproc,
                    help=f"Number of CPU hogs (default 2 x nproc = {2 * nproc})")
    ap.add_argument("--hog-nice", type=int, default=None, metavar="N",
                    help="Nice value for a fraction of the hogs (negative needs root)")
    ap.add_argument("--nice-frac", type=float, default=0.5,
                    help="Fraction of hogs that get --hog-nice, spread evenly (default 0.5)")
    ap.add_argument("--pin-hogs", default=None, metavar="CPULIST",
                    help="Pin every hog to these CPUs, e.g. 8-19 (the probe stays unpinned)")
    ap.add_argument("--period-ms", type=float, default=5.0, help="Probe sleep, ms (default 5)")
    ap.add_argument("--duration", type=float, default=60.0, help="Probe time, s (default 60)")
    ap.add_argument("--sched-bin", default=None, help="sched_ext scheduler binary (one run)")
    ap.add_argument("--sched-args", default=None, metavar="'FLAGS...'",
                    help="Its flags as one string: --sched-args='-v --slice-us 20000'")
    ap.add_argument("--sched-ops", default=None,
                    help="sched_ext ops name it must attach as (see collect.py)")
    ap.add_argument("--sched", action="append", default=[],
                    metavar="'LABEL[:OPS]=PATH [FLAGS...]'",
                    help="Rounds mode, repeatable: 'default' or a scheduler as in "
                         "run_suite.py --sched")
    ap.add_argument("--rounds", type=int, default=1, help="Rounds over all --sched (default 1)")
    ap.add_argument("--seed", type=int, default=None, help="Seed of the per-round order")
    ap.add_argument("--cooldown", type=float, default=5.0,
                    help="Seconds between runs in rounds mode (default 5)")
    collect.add_quiet_gate_args(ap)
    ap.add_argument("--dry-run", action="store_true",
                    help="Print what would run (settings or the round plan) and exit")
    a = ap.parse_args()

    if a.hogs < 1:
        ap.error("--hogs must be >= 1")
    if a.period_ms <= 0 or a.duration <= 0:
        ap.error("--period-ms and --duration must be > 0")
    if not 0.0 <= a.nice_frac <= 1.0:
        ap.error("--nice-frac must be within [0, 1]")
    if a.hog_nice is not None:
        if not -20 <= a.hog_nice <= 19:
            ap.error("--hog-nice must be within [-20, 19]")
        if a.hog_nice < os.getpriority(os.PRIO_PROCESS, 0) and os.geteuid() != 0:
            ap.error("lowering the hogs' nice value needs root")
    if a.pin_hogs:
        try:
            cpus = set(collect.parse_cpu_list(a.pin_hogs))
        except ValueError:
            ap.error(f"--pin-hogs {a.pin_hogs!r}: expected a CPU list like 0-3,8")
        if not cpus or not cpus <= os.sched_getaffinity(0):
            ap.error(f"--pin-hogs {a.pin_hogs!r}: not a subset of our CPUs "
                     f"{collect.format_cpu_list(os.sched_getaffinity(0))}")
    if not HOG.is_file():
        ap.error(f"hog script {HOG} is missing")

    if a.sched:
        if a.sched_bin or a.sched_args or a.sched_ops:
            ap.error("--sched (rounds mode) excludes --sched-bin/--sched-args/--sched-ops")
        return run_rounds(a, ap)
    if a.rounds != 1:
        ap.error("--rounds needs --sched")
    if (a.sched_args or a.sched_ops) and not a.sched_bin:
        ap.error("--sched-args/--sched-ops need --sched-bin")
    if a.sched_bin and not Path(a.sched_bin).is_file():
        ap.error(f"--sched-bin {a.sched_bin}: no such file")
    if a.dry_run:
        n_nice = round(a.hogs * a.nice_frac) if a.hog_nice is not None else 0
        print(json.dumps({
            "output": a.output, "label": a.label, "hogs": a.hogs,
            "hog": shlex.join(["/bin/sh", str(HOG)]),
            "niced_hogs": sorted({j * a.hogs // n_nice for j in range(n_nice)}) if n_nice else [],
            "hog_nice": a.hog_nice, "pin_hogs": a.pin_hogs,
            "period_ms": a.period_ms, "duration_s": a.duration,
            "scheduler": (shlex.join([*collect.sudo_prefix(), a.sched_bin,
                                      *shlex.split(a.sched_args or "")])
                          if a.sched_bin else "default"),
            "sched_ops": a.sched_ops, "quiet_gate": collect.quiet_gate_argv(a),
        }, indent=2))
        print("Dry run: nothing started.")
        return 0
    return run_once(a)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
