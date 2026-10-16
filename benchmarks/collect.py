#!/usr/bin/env python3
"""
collect.py - Scheduler benchmark data collection orchestrator.

Polls multiple metric sources each interval and writes unified CSV output.
Runs as a normal user; the two privileged subprocesses (the sched_ext
scheduler binary and the sched_latency BPF tool) are spawned under sudo.

Usage:
    python3 collect.py --scheduler default --duration 300 --interval 1 --output results/
    python3 collect.py --scheduler scx_EEVDF --sched-bin ../impl/scx_EEVDF/build/scheds/c/scx_eevdf --sched-ops eevdf --duration 300
    python3 collect.py --scheduler scx_A1349 --sched-bin ../impl/scx_A1349/build/scheds/c/scx_A1349 --sched-args='-v --slice-us 20000'
    python3 collect.py --probe
"""

import argparse
import csv
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path


def sudo_prefix():
    """Return ['sudo', '--preserve-env=PATH'] if we aren't already root."""
    if os.geteuid() == 0:
        return []
    return ["sudo", "--preserve-env=PATH"]


def read_sysfs(path):
    """Stripped contents of a sysfs/procfs file, None if unreadable or missing."""
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return None


# ---------------------------------------------------------------------------
# CSV column definitions
# ---------------------------------------------------------------------------

CSV_COLUMNS = [
    "timestamp",
    "elapsed_s",
    "scheduler",
    # /proc/stat
    "cpu_util_pct",
    "ctx_switches_per_sec",
    "nr_running",
    # /proc/schedstat (pcount, run_delay)
    "timeslices_per_sec",
    "wait_ns_per_sec",
    # RAPL power
    "power_watts",
    "energy_joules",
    # BPF latency (sched_delay)
    "sched_delay_count",
    "sched_delay_avg_ns",
    "sched_delay_p99_ns",
    # BPF latency (runqueue)
    "runqueue_count",
    "runqueue_avg_ns",
    "runqueue_p99_ns",
    # BPF latency (wakeup)
    "wakeup_count",
    "wakeup_avg_ns",
    "wakeup_p99_ns",
    # BPF latency (preemption)
    "preemption_count",
    "preemption_avg_ns",
    "preemption_p99_ns",
    # BPF latency (idle_wakeup)
    "idle_wakeup_count",
    "idle_wakeup_avg_ns",
    "idle_wakeup_p99_ns",
    # BPF latency (migration)
    "migration_count",
    "migration_avg_ns",
    "migration_p99_ns",
    # BPF latency (slice duration)
    "slice_count",
    "slice_avg_ns",
    "slice_p99_ns",
    # BPF latency (sleep duration)
    "sleep_count",
    "sleep_avg_ns",
    "sleep_p99_ns",
    # BPF context switch counters
    "total_csw_per_sec",
    "voluntary_csw_per_sec",
    "involuntary_csw_per_sec",
    # schbench per-phase throughput (repeated values across rows of the phase)
    "schbench_wakeup_p50_0_usec",
    "schbench_wakeup_p99_0_usec",
    "schbench_wakeup_p99_9_usec",
    "schbench_request_p50_0_usec",
    "schbench_request_p99_0_usec",
    "schbench_request_p99_9_usec",
    "schbench_rps_p50_0_reqs",
    "schbench_rps_p99_0_reqs",
    "schbench_avg_rps",
    # hackbench / sysbench one-shot throughput (stamped on the final row of the phase)
    "hackbench_time_sec",
    "sysbench_tps",
    "sysbench_qps",
    # Phase: hackbench | sysbench | schbench | cooldown | warmup
    "phase",
    "iter",
]


# ---------------------------------------------------------------------------
# Metric source: /proc/stat
# ---------------------------------------------------------------------------


class ProcStatSource:
    """Reads CPU utilization, context switches, and nr_running from /proc/stat."""

    def __init__(self):
        self.prev_cpu = None
        self.prev_ctxt = None
        self.prev_time = None

    def available(self):
        return os.path.exists("/proc/stat")

    def name(self):
        return "/proc/stat"

    def read(self, interval):
        result = {}
        try:
            with open("/proc/stat") as f:
                lines = f.readlines()
        except OSError:
            return result

        now = time.monotonic()

        for line in lines:
            if line.startswith("cpu "):
                fields = list(map(int, line.split()[1:]))
                # user, nice, system, idle, iowait, irq, softirq, steal
                total = sum(fields[:8]) if len(fields) >= 8 else sum(fields)
                idle = fields[3] if len(fields) > 3 else 0
                if self.prev_cpu is not None:
                    d_total = total - self.prev_cpu[0]
                    d_idle = idle - self.prev_cpu[1]
                    if d_total > 0:
                        result["cpu_util_pct"] = round(100.0 * (1.0 - d_idle / d_total), 2)
                self.prev_cpu = (total, idle)

            elif line.startswith("ctxt "):
                ctxt = int(line.split()[1])
                if self.prev_ctxt is not None and self.prev_time is not None:
                    dt = now - self.prev_time
                    if dt > 0:
                        result["ctx_switches_per_sec"] = round((ctxt - self.prev_ctxt) / dt, 1)
                self.prev_ctxt = ctxt

            elif line.startswith("procs_running "):
                result["nr_running"] = int(line.split()[1])

        self.prev_time = now
        return result


# ---------------------------------------------------------------------------
# Metric source: /proc/schedstat
# ---------------------------------------------------------------------------


class SchedstatSource:
    """Reads timeslice count (pcount) and runqueue wait time (run_delay)
    from /proc/schedstat."""

    def __init__(self):
        self.prev = None
        self.prev_time = None

    def available(self):
        return os.path.exists("/proc/schedstat")

    def name(self):
        return "/proc/schedstat"

    def read(self, interval):
        result = {}
        try:
            with open("/proc/schedstat") as f:
                lines = f.readlines()
        except OSError:
            return result

        now = time.monotonic()
        total_slices = 0
        total_wait = 0

        for line in lines:
            if line.startswith("cpu"):
                parts = line.split()
                # "cpuN yld_count 0 sched_count sched_goidle ttwu_count
                #  ttwu_local rq_cpu_time run_delay pcount [...]"
                if len(parts) >= 10:
                    # parts[9] = pcount (# timeslices run on this cpu),
                    # parts[8] = run_delay (ns tasks spent waiting on the rq).
                    # parts[7] = rq_cpu_time (ns on CPU) is not used.
                    total_slices += int(parts[9])
                    total_wait += int(parts[8])

        if self.prev is not None and self.prev_time is not None:
            dt = now - self.prev_time
            if dt > 0:
                result["timeslices_per_sec"] = round((total_slices - self.prev[0]) / dt, 1)
                result["wait_ns_per_sec"] = round((total_wait - self.prev[1]) / dt, 0)

        self.prev = (total_slices, total_wait)
        self.prev_time = now
        return result


# ---------------------------------------------------------------------------
# Metric source: RAPL power
# ---------------------------------------------------------------------------


class RaplSource:
    """Reads package power from Intel RAPL sysfs."""

    def __init__(self):
        self.paths = []
        self.max_energy_range = 0
        self.prev = None
        self.prev_time = None
        self._discover()

    def _discover(self):
        base = Path("/sys/class/powercap")
        if not base.exists():
            return
        for d in sorted(base.iterdir()):
            if d.name.startswith("intel-rapl:") and ":" not in d.name[len("intel-rapl:") :]:
                ej = d / "energy_uj"
                if ej.exists():
                    self.paths.append(ej)
                    # Read platform-specific max range for wrap correction
                    mr = d / "max_energy_range_uj"
                    try:
                        self.max_energy_range += int(mr.read_text().strip())
                    except (OSError, ValueError):
                        self.max_energy_range += 1 << 32

    def available(self):
        return len(self.paths) > 0

    def name(self):
        return "RAPL energy"

    def read(self, interval):
        result = {}
        now = time.monotonic()
        total_uj = 0
        try:
            for p in self.paths:
                with open(p) as f:
                    total_uj += int(f.read().strip())
        except OSError:
            return result

        if self.prev is not None and self.prev_time is not None:
            dt = now - self.prev_time
            if dt > 0:
                d_uj = total_uj - self.prev
                if d_uj < 0:
                    d_uj += self.max_energy_range
                joules = d_uj / 1e6
                watts = joules / dt
                result["power_watts"] = round(watts, 2)
                result["energy_joules"] = round(joules, 4)

        self.prev = total_uj
        self.prev_time = now
        return result


# ---------------------------------------------------------------------------
# Metric source: hwmon power sensor (no RAPL: Apple Silicon under Asahi, ...)
# ---------------------------------------------------------------------------


class HwmonPowerSource:
    """System power from a hwmon power*_input sensor (microwatts), used when
    RAPL is missing.

    Picks a sensor labelled "Total System Power" (Asahi's macsmc_hwmon on
    Apple Silicon exposes the SMC's PSTR key under that label), else the
    first power sensor of macsmc_hwmon labelled like system/total power.
    The sensor reads instantaneous power, so a background thread samples it
    every `period` s and integrates it (trapezoids); read() then reports the
    energy and mean power since the previous read, the same columns
    RaplSource fills.
    """

    HWMON = Path("/sys/class/hwmon")
    TOTAL_RE = re.compile(r"total\s+system\s+power", re.I)
    SYSTEM_RE = re.compile(r"system|total", re.I)

    def __init__(self, path=None, period=0.1):
        self.path = Path(path) if path else self._discover()
        self.period = period
        self._lock = threading.Lock()
        self._joules = 0.0
        self._t = None
        self._stop = threading.Event()
        self._thread = None
        self.prev = None
        self.prev_time = None

    @classmethod
    def _discover(cls):
        best = None
        for hw in sorted(cls.HWMON.glob("hwmon*")):
            macsmc = read_sysfs(hw / "name") == "macsmc_hwmon"
            for inp in sorted(hw.glob("power*_input")):
                label = read_sysfs(inp.with_name(inp.name.replace("_input", "_label"))) or ""
                if cls.TOTAL_RE.search(label):
                    rank = 0
                elif macsmc and cls.SYSTEM_RE.search(label):
                    rank = 1
                else:
                    continue
                if best is None or rank < best[0]:
                    best = (rank, inp)
        return best[1] if best else None

    def label(self):
        if self.path is None:
            return None
        lbl = read_sysfs(self.path.with_name(self.path.name.replace("_input", "_label")))
        return f"{read_sysfs(self.path.parent / 'name')}:{self.path.name} ({lbl or 'no label'})"

    def _watts(self):
        v = read_sysfs(self.path)
        try:
            return int(v) / 1e6
        except (TypeError, ValueError):
            return None

    def available(self):
        return self.path is not None and self._watts() is not None

    def name(self):
        return f"hwmon power {self.label() or ''}".strip()

    def _sample(self):
        last = None
        while not self._stop.is_set():
            w = self._watts()
            t = time.monotonic()
            if w is not None:
                with self._lock:
                    if last is not None:
                        self._joules += (w + last[1]) / 2 * (t - last[0])
                    self._t = t
                last = (t, w)
            self._stop.wait(self.period)

    def read(self, interval):
        if self._thread is None:
            self._thread = threading.Thread(target=self._sample, daemon=True)
            self._thread.start()
        with self._lock:
            joules, t = self._joules, self._t
        result = {}
        if t is None:
            return result
        if self.prev is not None and t > self.prev_time:
            d_j = joules - self.prev
            result["power_watts"] = round(d_j / (t - self.prev_time), 2)
            result["energy_joules"] = round(d_j, 4)
        self.prev = joules
        self.prev_time = t
        return result

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


# ---------------------------------------------------------------------------
# Metric source: BPF sched_latency subprocess
# ---------------------------------------------------------------------------


class SchedLatencySource:
    """Runs sched_latency -c as a subprocess and parses CSV output."""

    def __init__(self, sched_latency_bin, log_dir=None):
        self.bin = sched_latency_bin
        self.proc = None
        self.latest = {}
        self._lock = threading.Lock()
        self._reader_thread = None
        self._log_dir = log_dir
        self._log_fh = None

    def available(self):
        return os.path.isfile(self.bin) and os.access(self.bin, os.X_OK)

    def name(self):
        return "BPF sched_latency"

    def start(self, interval):
        if not self.available():
            return
        cmd = [*sudo_prefix(), self.bin, "-c", "-i", str(interval)]
        if self._log_dir is not None:
            self._log_fh = open(Path(self._log_dir) / "sched_latency.log", "w")
            err = self._log_fh
        else:
            err = subprocess.DEVNULL
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=err,
                text=True,
                bufsize=1,
                start_new_session=True,
            )
            # Skip CSV header
            if self.proc.stdout:
                self.proc.stdout.readline()
        except OSError:
            self.proc = None
            return

        # Start background reader thread for reliable line consumption
        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()

    def _reader_loop(self):
        """Continuously read lines from subprocess stdout."""
        while self.proc and self.proc.stdout:
            line = self.proc.stdout.readline()
            if not line:
                break
            parsed = {}
            self._parse_line(line.strip(), parsed)
            if parsed:
                with self._lock:
                    self.latest.update(parsed)

    def stop(self):
        if self.proc:
            # Kill the whole process group — sudo is the direct child, the
            # actual sched_latency tool is its child and would outlive a
            # signal sent only to sudo.
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    self.proc.kill()
            self.proc = None
        if self._reader_thread:
            self._reader_thread.join(timeout=2)
            self._reader_thread = None
        if self._log_fh:
            self._log_fh.close()
            self._log_fh = None

    def _parse_line(self, line, result):
        """Parse one CSV line from sched_latency -c output."""
        # Format: timestamp,type,count,avg_ns,min_ns,max_ns,p99_ns,total_csw,voluntary_csw,involuntary_csw
        parts = line.split(",")
        if len(parts) < 7:
            return

        lat_type = parts[1]
        try:
            count = int(parts[2])
            avg = int(parts[3])
            # parts[4] = min_ns, parts[5] = max_ns (not stored in CSV)
            p99 = int(parts[6])
        except (ValueError, IndexError):
            return

        prefix = lat_type  # sched_delay, runqueue, wakeup, preemption, ...
        result[f"{prefix}_count"] = count
        result[f"{prefix}_avg_ns"] = avg
        result[f"{prefix}_p99_ns"] = p99

        # Context switch counters: per-second rate (sched_latency already
        # divides its interval delta by the -i interval before emitting).
        # Parse atomically — a partial assignment leaves inconsistent state.
        if len(parts) >= 10:
            try:
                total = int(parts[7]) if parts[7] else ""
                vol   = int(parts[8]) if parts[8] else ""
                invol = int(parts[9]) if parts[9] else ""
            except ValueError:
                pass
            else:
                result["total_csw_per_sec"] = total
                result["voluntary_csw_per_sec"] = vol
                result["involuntary_csw_per_sec"] = invol

    def read(self, interval):
        with self._lock:
            result = dict(self.latest)
            self.latest = {}
            return result


# ---------------------------------------------------------------------------
# Metric source: hackbench throughput
# ---------------------------------------------------------------------------


class HackbenchSource:
    """Runs hackbench and captures total time. Supports async start+wait so
    samplers can record metrics while it runs."""

    def __init__(self, args=None):
        self.args = args or ["-l", "1000"]

    def available(self):
        return shutil.which("hackbench") is not None

    def name(self):
        return "hackbench"

    def start(self):
        return subprocess.Popen(
            ["hackbench", *self.args],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )

    def parse(self, stdout):
        for line in stdout.splitlines():
            m = re.search(r"Time:\s+([\d.]+)", line)
            if m:
                return {"hackbench_time_sec": float(m.group(1))}
        return {}

    def run_once(self):
        try:
            p = self.start()
            out, _ = p.communicate(timeout=300)
            return self.parse(out)
        except (OSError, subprocess.TimeoutExpired):
            return {}


# ---------------------------------------------------------------------------
# Metric source: sysbench throughput
# ---------------------------------------------------------------------------


class SysbenchSource:
    """Runs sysbench OLTP (read-only) against a PostgreSQL backend.

    DB must be provisioned out-of-band (server running, user + database
    created, TCP reachable). We probe reachability; if the server is not
    reachable or prep fails, sysbench is marked unavailable and the phase
    is skipped so the rest of the suite keeps running.

    prep() seeds --tables × --table-size rows once per collect() invocation.
    If sbtest1 already has at least --table-size rows we skip prep to avoid
    the cost of reseeding on every run.
    """

    OLTP_SCRIPT = "oltp_read_only"

    def __init__(
        self,
        threads=1,
        db_driver="pgsql",
        db_host="127.0.0.1",
        db_port=5432,
        db_user="sbtest",
        db_password="sbtest",
        db_name="sbtest",
        tables=4,
        table_size=100000,
    ):
        self.threads = threads
        self.db_driver = db_driver
        self.db_host = db_host
        self.db_port = db_port
        self.db_user = db_user
        self.db_password = db_password
        self.db_name = db_name
        self.tables = tables
        self.table_size = table_size
        self._prepped = False

    def _db_args(self):
        return [
            f"--db-driver={self.db_driver}",
            f"--pgsql-host={self.db_host}",
            f"--pgsql-port={self.db_port}",
            f"--pgsql-user={self.db_user}",
            f"--pgsql-password={self.db_password}",
            f"--pgsql-db={self.db_name}",
            f"--tables={self.tables}",
            f"--table-size={self.table_size}",
        ]

    def _db_reachable(self):
        """pg_isready probe — cheap + doesn't require auth."""
        if self.db_driver != "pgsql":
            return False
        if shutil.which("pg_isready") is None:
            return True  # can't probe; assume OK and let sysbench fail loud
        try:
            rc = subprocess.call(
                [
                    "pg_isready",
                    "-h", str(self.db_host),
                    "-p", str(self.db_port),
                    "-U", self.db_user,
                    "-d", self.db_name,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return rc == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def available(self):
        if shutil.which("sysbench") is None:
            return False
        return self._db_reachable()

    def name(self):
        return f"sysbench oltp ({self.db_driver})"

    def _already_seeded(self):
        """Cheap: ask sysbench to count rows via prewarm; if it errors, reseed."""
        if shutil.which("psql") is None:
            return False
        env = os.environ.copy()
        env["PGPASSWORD"] = self.db_password
        try:
            out = subprocess.check_output(
                [
                    "psql",
                    "-h", str(self.db_host),
                    "-p", str(self.db_port),
                    "-U", self.db_user,
                    "-d", self.db_name,
                    "-t", "-A",
                    "-c", "SELECT COUNT(*) FROM sbtest1",
                ],
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=10,
            ).decode().strip()
            return int(out) >= self.table_size
        except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False

    def prep(self, log_dir=None):
        """Seed sbtest tables if missing. Safe to call multiple times."""
        if self._prepped:
            return True
        if not shutil.which("sysbench"):
            return False
        if self._already_seeded():
            self._prepped = True
            return True

        cmd = [
            "sysbench",
            *self._db_args(),
            f"--threads={max(1, self.threads)}",
            self.OLTP_SCRIPT,
            "prepare",
        ]
        log_fh = None
        stdout = subprocess.DEVNULL
        if log_dir is not None:
            log_fh = open(Path(log_dir) / "sysbench_prep.log", "w")
            stdout = log_fh
        try:
            rc = subprocess.call(cmd, stdout=stdout, stderr=subprocess.STDOUT, timeout=600)
        except (OSError, subprocess.TimeoutExpired):
            rc = -1
        finally:
            if log_fh is not None:
                log_fh.close()
        self._prepped = rc == 0
        return self._prepped

    def start(self, duration=10):
        return subprocess.Popen(
            [
                "sysbench",
                *self._db_args(),
                f"--threads={self.threads}",
                f"--time={duration}",
                "--report-interval=0",
                self.OLTP_SCRIPT,
                "run",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )

    def parse(self, stdout):
        out = {}
        for line in stdout.splitlines():
            m = re.search(r"transactions:\s+\d+\s+\(([\d.]+)\s+per sec\.\)", line)
            if m:
                out["sysbench_tps"] = float(m.group(1))
            m = re.search(r"queries:\s+\d+\s+\(([\d.]+)\s+per sec\.\)", line)
            if m:
                out["sysbench_qps"] = float(m.group(1))
        return out

    def run_once(self, duration=10):
        try:
            p = self.start(duration)
            out, _ = p.communicate(timeout=duration + 30)
            return self.parse(out)
        except (OSError, subprocess.TimeoutExpired):
            return {}


SCHBENCH_BIN_DEFAULT = str(Path(__file__).resolve().parent / "third_party" / "schbench" / "schbench")


class SchbenchSource:
    """Runs schbench (Facebook wakeup latency benchmark) for a fixed duration.

    Parses wakeup p50/p99/p99.9 and average RPS from stdout.
    Level controls -m (message threads) and -t (workers per msg thread).
    """

    def __init__(self, level, bin_path=None):
        self.level = level
        self.bin = bin_path or SCHBENCH_BIN_DEFAULT

    def available(self):
        return Path(self.bin).is_file() and os.access(self.bin, os.X_OK)

    def name(self):
        return "schbench"

    def _sizing(self):
        n = _nproc()
        if self.level == "light":
            return 1, max(1, n // 4)
        if self.level == "moderate":
            return 2, n
        if self.level == "stress":
            return 4, max(2, n * 2)
        raise ValueError(f"unknown workload level: {self.level}")

    def start(self, duration_s):
        m, t = self._sizing()
        return subprocess.Popen(
            [self.bin, "-m", str(m), "-t", str(t), "-r", str(duration_s)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )

    def parse(self, stdout):
        """Extract percentile + rps metrics."""
        out = {}
        section = None  # (name, suffix)
        for raw in stdout.splitlines():
            line = raw.strip()
            if line.startswith("Wakeup Latencies"):
                section = ("wakeup", "usec")
                continue
            if line.startswith("Request Latencies"):
                section = ("request", "usec")
                continue
            if line.startswith("RPS percentiles"):
                section = ("rps", "reqs")
                continue
            if section:
                m = re.match(r"\*?\s*(\d+\.\d+)th:\s+(\d+)", line)
                if m:
                    pct = m.group(1).replace(".", "_")
                    out[f"schbench_{section[0]}_p{pct}_{section[1]}"] = int(m.group(2))
            m = re.match(r"average rps:\s+([\d.]+)", line)
            if m:
                out["schbench_avg_rps"] = float(m.group(1))
        return out


# ---------------------------------------------------------------------------
# Workload levels: background load + oneshot bench sizing.
# ---------------------------------------------------------------------------


def _nproc():
    return os.cpu_count() or 1


def workload_profile(level):
    """Return (hackbench_args, sysbench_threads) for given level.

    Hackbench loops are sized so the phase runs long enough (~10s on a 20-core
    box at ~2M hackbench ops/s) for interval=1s sampling to collect a usable
    latency time series. Groups control *load*; loops control *duration*.

    schbench sizing is derived inside SchbenchSource from the level.
    """
    n = _nproc()
    if level == "light":
        return ["-l", "10000"], 1
    if level == "moderate":
        return ["-g", "4", "-l", "120000"], 4
    if level == "stress":
        return ["-g", "10", "-l", "50000"], n
    raise ValueError(f"unknown workload level: {level}")


def _kill_proc_tree(proc, timeout=5):
    """SIGTERM process group, SIGKILL on timeout."""
    if not proc:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()


# ---------------------------------------------------------------------------
# sched_ext state: which scheduler is the kernel actually running?
# ---------------------------------------------------------------------------

SCHED_EXT_SYSFS = Path("/sys/kernel/sched_ext")
SCHED_EXT_POLL = 0.2              # sysfs poll period (s)
SCHED_EXT_ATTACH_TIMEOUT = 10.0   # max wait for ops to attach / state to settle (s)


class SchedExtError(RuntimeError):
    """Attached sched_ext scheduler no longer matches this run's label."""

    def __init__(self, phase, error):
        super().__init__(f"{phase}: {error}")
        self.phase = phase
        self.error = error


def read_sched_ext_state():
    """Snapshot /sys/kernel/sched_ext (world-readable, no sudo needed).

    state:      enabled | disabled | enabling | disabling, or 'unsupported'
                when the kernel has no sched_ext at all.
    ops:        attached sched_ext_ops .name (root/ops), None when detached.
    enable_seq: count of successful scheduler enables since boot, None if
                the kernel doesn't expose it. A change between two checks
                means the scheduler was ejected and re-attached in between
                (e.g. a loader restart loop after hotplug).
    """
    if not SCHED_EXT_SYSFS.is_dir():
        return {"state": "unsupported", "ops": None, "enable_seq": None}

    def _read(rel):
        try:
            return (SCHED_EXT_SYSFS / rel).read_text().strip() or None
        except OSError:
            return None

    seq = _read("enable_seq")
    return {
        "state": _read("state") or "unknown",
        "ops": _read("root/ops"),
        "enable_seq": int(seq) if seq and seq.isdigit() else None,
    }


def wait_sched_ext_settled(timeout=SCHED_EXT_ATTACH_TIMEOUT):
    """Return sched_ext state once it leaves enabling/disabling (or timeout).

    A scheduler stopped by the previous run may still be tearing down."""
    deadline = time.monotonic() + timeout
    while True:
        st = read_sched_ext_state()
        if st["state"] not in ("enabling", "disabling") or time.monotonic() > deadline:
            return st
        time.sleep(SCHED_EXT_POLL)


def sched_ext_ops_match(ops, expect_ops):
    """True if root/ops `ops` is the scheduler named `expect_ops`.

    C schedulers attach under their bare ops name. Rust ones (scx_utils
    scx_ops_open!) append "_<version>[_g<sha>]_<target triple>", with chars
    outside [A-Za-z0-9._] replaced by '_' — scx_lavd attaches as e.g.
    "lavd_1.0.13_g1a2b3c4_x86_64_unknown_linux_gnu" — so accept `expect_ops`
    followed by a '_'-separated suffix too.
    """
    return ops is not None and (ops == expect_ops or ops.startswith(expect_ops + "_"))


def sched_ext_mismatch(st, expect_scx, expect_ops=None, enable_seq=None):
    """Return why `st` doesn't match the run's label, or None if it does.

    expect_scx: a sched_ext scheduler must be attached (else: none may be).
    expect_ops: required root/ops name (see sched_ext_ops_match); None
                accepts any attached ops.
    enable_seq: enable_seq seen when the run started; None skips the check.
    """
    state, ops = st["state"], st["ops"]
    if expect_scx:
        if state != "enabled":
            return f"sched_ext state is '{state}' (expected 'enabled'), root/ops={ops!r}"
        if expect_ops is not None and not sched_ext_ops_match(ops, expect_ops):
            return f"sched_ext root/ops is {ops!r} (expected {expect_ops!r}[_<suffix>])"
    elif state not in ("disabled", "unsupported"):
        return (f"sched_ext scheduler root/ops={ops!r} is attached (state '{state}') "
                f"but this run is labelled as the default scheduler")
    if (enable_seq is not None and st["enable_seq"] is not None
            and st["enable_seq"] != enable_seq):
        return (f"sched_ext enable_seq changed {enable_seq} -> {st['enable_seq']}: "
                f"a scheduler was (re-)attached since the run started")
    return None


def log_tail(path, n=20):
    """Last `n` lines of a log file ('' if unreadable)."""
    try:
        with open(path, errors="replace") as f:
            return "".join(deque(f, maxlen=n))
    except OSError:
        return ""


def start_scheduler(sched_bin, sched_args, expect_ops, log_fh, sched_ext_start, exit_req):
    """Start `sched_bin sched_args...` (under sudo) and wait for the kernel
    to report its ops attached.

    Returns (proc, state, err). On success err is None and state is the
    new sched_ext baseline (enable_seq bumped). Otherwise err says why and
    proc, None if it could not even be started, has been stopped.
    exit_req[0] != 0 (a caught signal) aborts the wait.
    """
    try:
        proc = subprocess.Popen(
            [*sudo_prefix(), sched_bin, *sched_args],
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True,
        )
    except OSError as e:
        return None, sched_ext_start, str(e)

    # Wait for the kernel to report our ops attached. A live process
    # proves nothing — BPF load/verify and attach happen after exec, and
    # sudo failure, missing binary or attach failure exit only later.
    deadline = time.monotonic() + SCHED_EXT_ATTACH_TIMEOUT
    while True:
        if exit_req[0]:
            err = "interrupted"
            break
        rc = proc.poll()
        if rc is not None:
            err = f"exited with code {rc} before attach"
            break
        st = read_sched_ext_state()
        err = sched_ext_mismatch(st, expect_scx=True, expect_ops=expect_ops)
        # The kernel bumps enable_seq just after publishing 'enabled';
        # wait for it too so it's a valid baseline for later checks.
        if (err is None and st["enable_seq"] is not None
                and st["enable_seq"] == sched_ext_start["enable_seq"]):
            err = "enable_seq not bumped yet"
        if err is None:
            return proc, st, None
        if time.monotonic() > deadline:
            err = f"not attached after {SCHED_EXT_ATTACH_TIMEOUT:.0f}s: {err}"
            break
        time.sleep(SCHED_EXT_POLL)

    if proc.poll() is None:
        _kill_proc_tree(proc, timeout=10)
    return proc, sched_ext_start, err


# ---------------------------------------------------------------------------
# Provenance: what ran, on which machine, configured how
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent
CPU_SYSFS = Path("/sys/devices/system/cpu")


def file_sha256(path):
    """Hex sha256 of a file, None if unreadable."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def sched_identity(sched_bin, sched_args=()):
    """Path, sha256, mtime and args of the scheduler binary a run starts.

    For a '#!' wrapper (tune.py bakes its flags into one) the binary and
    args of its last 'exec BIN ARGS...' line are recorded under 'exec'.
    """
    if not sched_bin:
        return None
    p = Path(sched_bin).resolve()
    ident = {"path": str(p), "sha256": file_sha256(p), "args": list(sched_args)}
    try:
        ident["mtime"] = datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds")
        with open(p, "rb") as f:
            head = f.read(4096)
    except OSError:
        return ident
    if head.startswith(b"#!"):
        execs = [ln for ln in head.decode(errors="replace").splitlines()
                 if ln.startswith("exec ")]
        try:
            words = shlex.split(execs[-1])[1:] if execs else []
        except ValueError:
            words = []
        if words:
            ident["exec"] = {"path": words[0], "sha256": file_sha256(words[0]),
                             "args": words[1:]}
    return ident


def parse_cpu_list(s):
    """'0-3,8,10-11' -> [0, 1, 2, 3, 8, 10, 11]."""
    cpus = []
    for part in s.split(","):
        part = part.strip()
        if part:
            lo, _, hi = part.partition("-")
            cpus.extend(range(int(lo), int(hi or lo) + 1))
    return cpus


def format_cpu_list(cpus):
    """[0, 1, 2, 3, 8] -> '0-3,8'."""
    runs = []
    for c in sorted(cpus):
        if runs and c == runs[-1][1] + 1:
            runs[-1][1] = c
        else:
            runs.append([c, c])
    return ",".join(f"{a}-{b}" if a != b else str(a) for a, b in runs)


def cpu_types():
    """{cpu: core type} of the online CPUs, from the first source that tells
    them apart: Intel hybrid PMUs (cpu_core / cpu_atom), cpu_capacity, the
    devicetree compatible (Apple: without capacity-dmips-mhz cpu_capacity is
    1024 everywhere, but E and P cores have their own compatible), the
    arm64 MIDR. One type ('') on a homogeneous machine."""
    cpus = parse_cpu_list(read_sysfs(CPU_SYSFS / "online") or "0")
    pmu = {}
    for name in ("cpu_core", "cpu_atom"):
        for c in parse_cpu_list(read_sysfs(f"/sys/devices/{name}/cpus") or ""):
            pmu[c] = name

    def capacity(c):
        v = read_sysfs(CPU_SYSFS / f"cpu{c}" / "cpu_capacity")
        return v and f"capacity {v}"

    def compatible(c):
        v = read_sysfs(CPU_SYSFS / f"cpu{c}" / "of_node" / "compatible")
        return v and v.split("\0")[0]

    def midr(c):
        v = read_sysfs(CPU_SYSFS / f"cpu{c}" / "regs" / "identification" / "midr_el1")
        return v and f"midr {v}"

    for src in (pmu.get, capacity, compatible, midr):
        types = {c: src(c) for c in cpus}
        if None not in types.values() and len(set(types.values())) > 1:
            return types
    return dict.fromkeys(cpus, "")


def cpu_model():
    """CPU model name (x86 /proc/cpuinfo), else the devicetree machine model."""
    m = re.search(r"^model name\s*:\s*(.+)$", read_sysfs("/proc/cpuinfo") or "", re.M)
    if m:
        return m.group(1).strip()
    dt = read_sysfs("/proc/device-tree/model")
    return dt.rstrip("\0") if dt else None


def cpufreq_policy(cpu):
    d = CPU_SYSFS / f"cpu{cpu}" / "cpufreq"
    if not d.is_dir():
        return None
    return {k: read_sysfs(d / k) for k in (
        "scaling_driver", "scaling_governor", "energy_performance_preference",
        "scaling_min_freq", "scaling_max_freq", "cpuinfo_max_freq")}


def rapl_limits():
    """Power limits of the top-level RAPL zones, None if none are readable."""
    out = {}
    for d in sorted(Path("/sys/class/powercap").glob("intel-rapl*:*")):
        if d.name.count(":") != 1:
            continue
        cons = {}
        for f in sorted(d.glob("constraint_*_name")):
            i = f.name.split("_")[1]
            uw = read_sysfs(d / f"constraint_{i}_power_limit_uw")
            win = read_sysfs(d / f"constraint_{i}_time_window_us")
            if uw and uw.isdigit():
                cons[read_sysfs(f) or i] = {
                    "power_limit_w": int(uw) / 1e6,
                    "time_window_us": int(win) if win and win.isdigit() else None,
                }
        if cons:
            out[f"{d.name} {read_sysfs(d / 'name')}"] = {
                "enabled": read_sysfs(d / "enabled"), **cons}
    return out or None


def git_state(repo=REPO_ROOT):
    """HEAD of the benchmark repo and whether tracked files differ from it."""
    def git(*a):
        try:
            r = subprocess.run(["git", "-C", str(repo), *a], capture_output=True,
                               text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return r.stdout.strip() if r.returncode == 0 else None

    rev = git("rev-parse", "HEAD")
    if rev is None:
        return None
    status = git("status", "--porcelain", "--untracked-files=no")
    return {
        "rev": rev,
        "dirty": None if status is None else bool(status),
        "dirty_paths": status.splitlines()[:50] if status else [],
    }


def system_provenance():
    """Kernel, CPU, frequency/power configuration and repo state of this run."""
    types = cpu_types()
    by_type = {}
    for c in sorted(types):
        by_type.setdefault(types[c], []).append(c)
    pstate = CPU_SYSFS / "intel_pstate"
    dt = read_sysfs("/proc/device-tree/compatible")
    return {
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "cmdline": read_sysfs("/proc/cmdline"),
        "cpu_model": cpu_model(),
        "dt_compatible": dt.rstrip("\0").split("\0") if dt else None,
        "nproc": len(os.sched_getaffinity(0)),
        "cpus_online": read_sysfs(CPU_SYSFS / "online"),
        "smt_active": read_sysfs(CPU_SYSFS / "smt" / "active"),
        "smt_control": read_sysfs(CPU_SYSFS / "smt" / "control"),
        "cpu_types": {t: format_cpu_list(cs) for t, cs in by_type.items()},
        # cpu0 and the first CPU of every other core type (Intel E, Apple P, ...)
        "cpufreq": {
            f"cpu{cs[0]}": {
                "type": t,
                "cpu_capacity": read_sysfs(CPU_SYSFS / f"cpu{cs[0]}" / "cpu_capacity"),
                "policy": cpufreq_policy(cs[0]),
            }
            for t, cs in by_type.items()
        },
        "cpufreq_boost": read_sysfs(CPU_SYSFS / "cpufreq" / "boost"),
        "platform_profile": read_sysfs("/sys/firmware/acpi/platform_profile"),
        "intel_pstate": ({k: read_sysfs(pstate / k) for k in ("status", "no_turbo")}
                         if pstate.is_dir() else None),
        "rapl_limits": rapl_limits(),
        "git": git_state(),
    }


# ---------------------------------------------------------------------------
# Foreign CPU: load from outside the harness (quiet gate, contamination)
# ---------------------------------------------------------------------------

CGROUP_ROOT = Path("/sys/fs/cgroup")
CLK_TCK = os.sysconf("SC_CLK_TCK")


def proc_cgroup(pid="self"):
    """cgroup v2 path of a process relative to CGROUP_ROOT ('' = the root
    cgroup); None without cgroup v2 or once the process is gone."""
    for line in (read_sysfs(f"/proc/{pid}/cgroup") or "").splitlines():
        if line.startswith("0::"):
            return line[3:].strip("/")
    return None


def cgroup_usage(cg):
    """usage_usec of cgroup `cg` in seconds, None if it is gone."""
    m = re.search(r"^usage_usec (\d+)", read_sysfs(CGROUP_ROOT / cg / "cpu.stat") or "", re.M)
    return int(m.group(1)) / 1e6 if m else None


def busy_cpu_seconds():
    """CPU time all CPUs have spent busy since boot: user, nice, system,
    irq, softirq and steal of /proc/stat's cpu line (guest time is part of
    user/nice already; iowait is idle)."""
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:9]]
    return (v[0] + v[1] + v[2] + v[5] + v[6] + v[7]) / CLK_TCK


def leaf_cgroup_usage():
    """{cgroup: usage s} of every leaf cgroup, to name the top consumers."""
    out = {}
    for d, subdirs, _ in os.walk(CGROUP_ROOT):
        if not subdirs:
            cg = os.path.relpath(d, CGROUP_ROOT)
            u = cgroup_usage(cg)
            if u is not None:
                out[cg] = u
    return out


class ForeignCpu:
    """CPU time spent outside the harness, in CPUs (cores' worth of busy time).

    foreign = busy time of all CPUs (/proc/stat) - usage_usec of the
    harness's own cgroups. Summing usage_usec over every other cgroup
    instead would be exact per cgroup but blind to what no cgroup below
    the root accounts for: kernel threads (kworkers, kswapd, writeback,
    ksoftirqd) and hard/soft IRQ time, much of the background noise this
    has to catch. The price: /proc/stat is tick-sampled while usage_usec is
    exact, a small error while the harness itself is busy and none while it
    idles (the quiet gate).

    Own cgroups are this process's plus, via add_pid(), those of children
    that left it (sudo's pam_systemd may put the scheduler and
    sched_latency into a session scope of their own). Whatever else shares
    the harness's cgroup (an editor in the same terminal scope) is
    invisible: run the harness under `systemd-run --user --scope` to give
    it one of its own. Workload cgroups (add_pid(workload=True), e.g. the
    PostgreSQL server behind sysbench) are kept apart so the caller can
    count them as workload only while they serve the benchmark.
    """

    def __init__(self):
        own = proc_cgroup()
        self.own = [own] if own else []
        self.workload = []

    def available(self):
        return bool(self.own) and cgroup_usage(self.own[0]) is not None

    def covers(self, cg):
        return any(cg == o or cg.startswith(o + "/") for o in self.own + self.workload)

    def add_pid(self, pid, workload=False):
        cg = proc_cgroup(pid)
        if cg and not self.covers(cg):
            (self.workload if workload else self.own).append(cg)

    def snapshot(self):
        """(monotonic s, busy CPU s, {own cg: usage s}, {workload cg: usage s})."""
        def usage(cgs):
            return {cg: u for cg in cgs if (u := cgroup_usage(cg)) is not None}

        return time.monotonic(), busy_cpu_seconds(), usage(self.own), usage(self.workload)

    @staticmethod
    def delta(a, b):
        """(wall s, foreign CPU s excluding workload, workload CPU s) from
        snapshot a to b. A cgroup missing from either counts as foreign."""
        own = sum(u - a[2][cg] for cg, u in b[2].items() if cg in a[2])
        wl = sum(u - a[3][cg] for cg, u in b[3].items() if cg in a[3])
        return b[0] - a[0], b[1] - a[1] - own - wl, wl

    @staticmethod
    def cpus(a, b, count_workload=True):
        wall, other, wl = ForeignCpu.delta(a, b)
        return (other + (wl if count_workload else 0.0)) / wall if wall > 0 else None


def top_foreign(meter, before, after, wall, n=5):
    """[[cgroup, CPUs]] of the n busiest leaf cgroups outside the harness
    between two leaf_cgroup_usage() snapshots."""
    if wall <= 0:
        return []
    rows = [(cg, (u - before[cg]) / wall) for cg, u in after.items()
            if cg in before and not meter.covers(cg)]
    rows.sort(key=lambda r: r[1], reverse=True)
    return [[cg, round(c, 3)] for cg, c in rows[:n] if c >= 0.005]


def cgroup_strangers(cg):
    """Comm names of the processes in cgroup `cg` that are neither ancestors
    nor descendants of this one: their CPU passes as the harness's."""
    def ppid(pid):
        st = read_sysfs(f"/proc/{pid}/stat") or ""
        try:
            return int(st.rsplit(")", 1)[1].split()[1])
        except (IndexError, ValueError):
            return 0

    me = os.getpid()
    ancestors, p = set(), me
    while p > 0 and p not in ancestors:
        ancestors.add(p)
        p = ppid(p)
    out = []
    for q in map(int, (read_sysfs(CGROUP_ROOT / cg / "cgroup.procs") or "").split()):
        if q in ancestors:
            continue
        p, seen = ppid(q), set()
        while p > 0 and p not in ancestors and p not in seen:
            seen.add(p)
            p = ppid(p)
        if p != me:
            out.append(read_sysfs(f"/proc/{q}/comm") or str(q))
    return out


_warned_shared = set()


def warn_shared_cgroup(cg):
    """Warn (once per cgroup) if cgroup `cg` holds processes besides ours;
    return their count."""
    strangers = cgroup_strangers(cg)
    if strangers and cg not in _warned_shared:
        _warned_shared.add(cg)
        names = ", ".join(sorted(set(strangers))[:6])
        print(f"WARNING: cgroup {cg} also holds {len(strangers)} unrelated processes "
              f"({names}); their CPU passes as the harness's and the quiet gate / "
              f"contamination_cpu can't see it. Start the harness under "
              f"`systemd-run --user --scope ...` to give it a cgroup of its own.",
              file=sys.stderr, flush=True)
    return len(strangers)


def postgres_pids():
    """PIDs of local PostgreSQL server processes (sysbench's backend)."""
    pids = []
    for d in Path("/proc").iterdir():
        if d.name.isdigit() and read_sysfs(d / "comm") in ("postgres", "postmaster"):
            pids.append(int(d.name))
    return pids


def wait_quiet(max_cpu=0.2, window=30.0, timeout=0.0, step=1.0, report_every=5.0):
    """Block until foreign CPU (see ForeignCpu) stayed below max_cpu CPUs in
    every `step`-second sample for `window` s in a row, printing progress.

    timeout > 0 gives up after that many seconds. Returns a summary for
    meta.json; 'passed' is None when foreign CPU can't be measured here.
    """
    meter = ForeignCpu()
    res = {"max_cpu": max_cpu, "window_s": window, "waited_s": 0.0, "passed": None}
    if not meter.available():
        print("quiet gate: not in a cgroup v2 cgroup of our own, can't tell foreign "
              "CPU apart; not waiting", file=sys.stderr, flush=True)
        return res
    print(f"quiet gate: waiting for foreign CPU < {max_cpu} for {window:.0f}s "
          f"(own cgroup {meter.own[0]})", flush=True)
    res["shared_cgroup_procs"] = warn_shared_cgroup(meter.own[0])
    t0 = last_report = quiet_since = time.monotonic()
    prev = meter.snapshot()
    leaves = leaf_cgroup_usage()
    while True:
        time.sleep(step)
        cur = meter.snapshot()
        cpu = ForeignCpu.cpus(prev, cur)
        prev = cur
        now = cur[0]
        if cpu >= max_cpu:
            quiet_since = now
        res["waited_s"] = round(now - t0, 1)
        res["last_cpu"] = round(cpu, 3)
        if now - quiet_since >= window:
            res["passed"] = True
            print(f"quiet gate: passed after {now - t0:.0f}s", flush=True)
            return res
        if timeout > 0 and now - t0 >= timeout:
            res["passed"] = False
            print(f"WARNING: quiet gate timed out after {timeout:.0f}s "
                  f"(foreign CPU {cpu:.2f}); measuring anyway", file=sys.stderr, flush=True)
            return res
        if now - last_report >= report_every:
            new = leaf_cgroup_usage()
            top = top_foreign(meter, leaves, new, now - last_report, n=1)
            busiest = f"; busiest {top[0][0]} {top[0][1]:.2f}" if top else ""
            print(f"quiet gate: foreign {cpu:.2f} CPUs, quiet for {now - quiet_since:.0f}"
                  f"/{window:.0f}s, waited {now - t0:.0f}s{busiest}", flush=True)
            leaves, last_report = new, now


def add_quiet_gate_args(parser):
    """The --quiet-* options, shared by collect.py, run_suite.py, tune.py and
    overload.py."""
    parser.add_argument(
        "--quiet-gate", action="store_true",
        help="Before each run, wait until CPU used outside the harness's own cgroup "
             "(all busy CPU time minus the harness's) stayed below --quiet-cpu for "
             "--quiet-window seconds",
    )
    parser.add_argument("--quiet-cpu", type=float, default=0.2, metavar="CPUS",
                        help="Quiet-gate threshold in CPUs (default: 0.2)")
    parser.add_argument("--quiet-window", type=float, default=30.0, metavar="S",
                        help="Quiet-gate window in seconds (default: 30)")
    parser.add_argument("--quiet-timeout", type=float, default=0.0, metavar="S",
                        help="Stop waiting after S seconds and measure anyway, "
                             "flagged in meta.json (default: 0, wait forever)")


def quiet_gate_argv(args):
    """args' --quiet-* options as collect.py / overload.py arguments."""
    if not args.quiet_gate:
        return []
    return ["--quiet-gate", "--quiet-cpu", str(args.quiet_cpu),
            "--quiet-window", str(args.quiet_window),
            "--quiet-timeout", str(args.quiet_timeout)]


# ---------------------------------------------------------------------------
# Probe mode
# ---------------------------------------------------------------------------


def run_probe(args):
    """Test each metric source and report availability."""
    sched_lat = SchedLatencySource(args.sched_latency_bin)
    sources = [
        ProcStatSource(),
        SchedstatSource(),
        RaplSource(),
        HwmonPowerSource(args.power_hwmon),
        sched_lat,
        HackbenchSource(),
        SysbenchSource(),
        SchbenchSource(level="light"),
    ]

    print("Metric source availability:")
    print("-" * 50)
    for src in sources:
        status = "OK" if src.available() else "NOT FOUND"
        print(f"  {src.name():30s} {status}")

    # Check enqueue hook availability
    funcs_path = Path("/sys/kernel/debug/tracing/available_filter_functions")
    if funcs_path.exists():
        try:
            funcs = funcs_path.read_text()
            for sym, label in [
                ("enqueue_task_fair", "enqueue_task_fair (CFS/EEVDF)"),
                ("scx_ops_enqueue_task", "scx_ops_enqueue (sched_ext)"),
            ]:
                if sym in funcs:
                    print(f"  {label:30s} OK")
                else:
                    print(f"  {label:30s} NOT AVAILABLE")
        except OSError:
            print(f"  {'enqueue hooks':30s} UNKNOWN (cannot read)")
    else:
        print(f"  {'enqueue hooks':30s} UNKNOWN (no debugfs)")

    st = read_sched_ext_state()
    print(f"  {'sched_ext':30s} state={st['state']} ops={st['ops'] or '-'}")
    meter = ForeignCpu()
    print(f"  {'foreign CPU (own cgroup)':30s} "
          f"{meter.own[0] if meter.available() else 'NOT AVAILABLE'}")


# ---------------------------------------------------------------------------
# Main collection loop
# ---------------------------------------------------------------------------


def collect(args):
    """Main data collection loop."""
    scheduler = args.scheduler
    interval = args.interval
    warmup = args.warmup
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = output_dir / f"{scheduler}_{ts_str}.csv"
    meta_path = output_dir / f"{scheduler}_{ts_str}.meta.json"

    level = getattr(args, "workload_level", "light") or "light"
    hb_args, sb_threads = workload_profile(level)
    repeats = max(1, getattr(args, "phase_repeats", 1))
    cooldown = max(0.0, getattr(args, "phase_cooldown", 3.0))
    sysbench_dur = max(1, getattr(args, "sysbench_duration", 10))
    schbench_dur = max(1, getattr(args, "schbench_duration", 30))
    schbench_bin = getattr(args, "schbench_bin", None) or SCHBENCH_BIN_DEFAULT

    # Initialize sources. Power: RAPL, else a hwmon sensor (Apple Silicon).
    proc_stat = ProcStatSource()
    schedstat = SchedstatSource()
    rapl = RaplSource()
    hwmon = None
    if not rapl.available():
        hwmon = HwmonPowerSource(getattr(args, "power_hwmon", None))
        if not hwmon.available():
            hwmon = None
    power = hwmon or rapl
    sched_lat = SchedLatencySource(args.sched_latency_bin, log_dir=output_dir)
    hackbench = HackbenchSource(args=hb_args)
    sysbench = SysbenchSource(
        threads=sb_threads,
        db_driver=getattr(args, "sysbench_db_driver", "pgsql"),
        db_host=getattr(args, "sysbench_db_host", "127.0.0.1"),
        db_port=getattr(args, "sysbench_db_port", 5432),
        db_user=getattr(args, "sysbench_db_user", "sbtest"),
        db_password=getattr(args, "sysbench_db_password", "sbtest"),
        db_name=getattr(args, "sysbench_db_name", "sbtest"),
        tables=getattr(args, "sysbench_tables", 4),
        table_size=getattr(args, "sysbench_table_size", 100000),
    )
    schbench = SchbenchSource(level=level, bin_path=schbench_bin)

    # sysbench OLTP needs a seeded DB. Prep once before phases start so
    # the seed cost isn't charged to the scheduler under test.
    if sysbench.available():
        if not sysbench.prep(log_dir=output_dir):
            print("sysbench prep failed; OLTP phase will be skipped", file=sys.stderr)

    # Rows are labelled `scheduler`, so check in sysfs which scheduler the
    # kernel actually runs: here before start, after attach, and around every
    # phase (check_sched_ext below). expect_ops=None accepts any ops name.
    expect_scx = bool(args.sched_bin)
    expect_ops = getattr(args, "sched_ops", None)
    sched_args = shlex.split(getattr(args, "sched_args", None) or "")
    sched_log_path = output_dir / "scheduler.log"

    # Quiet gate: wait for the rest of the machine to go idle before the
    # scheduler is attached and measuring starts.
    quiet_gate = None
    if getattr(args, "quiet_gate", False):
        try:
            quiet_gate = wait_quiet(args.quiet_cpu, args.quiet_window, args.quiet_timeout)
        except KeyboardInterrupt:
            print("Interrupted during the quiet gate", file=sys.stderr)
            return 130
    provenance = system_provenance()

    # Nothing may be attached yet: a default run would measure a leftover
    # scheduler, and an scx run would fail to attach — or, if the leftover
    # has the same ops name, pass the attach check below while measuring it.
    sched_ext_start = wait_sched_ext_settled()
    if sched_ext_start["state"] not in ("disabled", "unsupported"):
        print(f"sched_ext scheduler root/ops={sched_ext_start['ops']!r} is still "
              f"attached (state '{sched_ext_start['state']}'), probably leaked by a "
              f"previous run or started by scx_A1349.service; stop it before measuring "
              f"'{scheduler}' (sudo systemctl stop scx_A1349)", file=sys.stderr)
        return 1
    if expect_scx and sched_ext_start["state"] == "unsupported":
        print(f"Kernel has no sched_ext ({SCHED_EXT_SYSFS} missing); "
              f"cannot run {args.sched_bin}", file=sys.stderr)
        return 1

    # The scheduler, sched_latency and the workloads run in their own
    # sessions (start_new_session), so a terminal ^C reaches only us. From
    # here on SIGINT/SIGTERM just set exit_req (the signal number; 0 = keep
    # going), which every wait loop below checks; the finally at the end
    # stops whatever is running, also on errors, and a repeated ^C can't
    # cut that short.
    exit_req = [0]

    def handle_sig(sig, frame):
        exit_req[0] = sig

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    sched_proc = None
    sched_log_fh = None
    workload = [None]  # Popen of the workload phase in progress
    csvfile = None
    meta = None

    # CPU used outside the harness during the run (ForeignCpu): whole run,
    # per phase ([foreign CPU s, wall s]), and the busiest other cgroups.
    # The PostgreSQL server counts as workload while sysbench runs and as
    # foreign otherwise.
    meter = ForeignCpu()
    contam = {"start": None, "leaves": None, "strangers": None, "phases": {},
              "sysbench_db_s": 0.0}
    if meter.available() and sysbench.available():
        for pid in postgres_pids():
            meter.add_pid(pid, workload=True)

    def record_contamination():
        """Fill meta's contamination_* fields; call before teardown."""
        if contam["start"] is None:
            return
        wall, other, db = ForeignCpu.delta(contam["start"], meter.snapshot())
        if wall <= 0:
            return
        meta["contamination_cpu"] = round((other + db - contam["sysbench_db_s"]) / wall, 3)
        meta["contamination_by_phase"] = {
            ph: round(cpu_s / w, 3) for ph, (cpu_s, w) in contam["phases"].items() if w > 0}
        meta["contamination_top"] = top_foreign(meter, contam["leaves"],
                                                leaf_cgroup_usage(), wall)
        meta["contamination_cgroups"] = {"own": meter.own, "workload": meter.workload,
                                         "shared_cgroup_procs": contam["strangers"]}

    # Phase helpers; writer, csvfile and start_time are set in the try below
    # before their first call.
    def sample_row(phase, iter_idx):
        elapsed = time.monotonic() - start_time
        row = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "elapsed_s": round(elapsed, 2),
            "scheduler": scheduler,
            "phase": phase,
            "iter": iter_idx,
        }
        row.update(proc_stat.read(interval))
        row.update(schedstat.read(interval))
        row.update(power.read(interval))
        row.update(sched_lat.read(interval))
        return row

    def drain_metrics():
        """Discard pending deltas so the next phase starts clean."""
        proc_stat.read(interval)
        schedstat.read(interval)
        power.read(interval)
        sched_lat.read(interval)

    def run_proc_phase(phase_name, iter_idx, proc, parser, max_wait):
        """Sample every `interval` while proc runs; return parsed throughput.

        Drain stdout in a background thread — stdout=PIPE with an unread
        pipe deadlocks when a bench fills the 64 KiB kernel buffer.

        Caller is expected to call drain_metrics() right before invoking us
        so delta-based sources have a fresh baseline. We do NOT emit a row
        at t=0 — deltas over microseconds are garbage (cpu_util pinning to
        0 or 100, ctx_switches near-zero). Short-lived phases still yield
        a summary row with parsed throughput (see below).

        On exit_req the workload is killed at once instead of being given
        up to 10 s to finish.
        """
        workload[0] = proc
        stdout_chunks = []
        c0 = meter.snapshot() if contam["start"] is not None else None

        def _drain():
            if proc.stdout is None:
                return
            try:
                for chunk in iter(lambda: proc.stdout.read(4096), ""):
                    if not chunk:
                        break
                    stdout_chunks.append(chunk)
            except (OSError, ValueError):
                pass

        drainer = threading.Thread(target=_drain, daemon=True)
        drainer.start()

        rows = []
        deadline = time.monotonic() + max_wait
        while proc.poll() is None and not exit_req[0]:
            time.sleep(interval)
            row = sample_row(phase_name, iter_idx)
            writer.writerow(row)
            csvfile.flush()
            rows.append(row)
            if time.monotonic() > deadline:
                _kill_proc_tree(proc, timeout=5)
                break

        if exit_req[0]:
            _kill_proc_tree(proc, timeout=5)
        else:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _kill_proc_tree(proc, timeout=5)
        workload[0] = None

        if c0 is not None:
            wall, other, db = ForeignCpu.delta(c0, meter.snapshot())
            if phase_name == "sysbench":
                contam["sysbench_db_s"] += db
            else:
                other += db
            acc = contam["phases"].setdefault(phase_name, [0.0, 0.0])
            acc[0] += other
            acc[1] += wall

        drainer.join(timeout=5)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

        parsed = parser("".join(stdout_chunks)) if stdout_chunks else {}

        # Stamp throughput onto a synthetic summary row so CSV consumers
        # (visualize.py) can read it without cross-referencing meta.json.
        # Emit even when `rows` is empty — short phases (hackbench <1s)
        # would otherwise have no CSV trace at all.
        if parsed:
            if rows:
                last_ts = rows[-1]["timestamp"]
                last_elapsed = rows[-1]["elapsed_s"]
                rows[-1].update(parsed)
            else:
                last_ts = datetime.now().isoformat(timespec="seconds")
                last_elapsed = round(time.monotonic() - start_time, 2)
            summary = {
                "timestamp": last_ts,
                "elapsed_s": last_elapsed,
                "scheduler": scheduler,
                "phase": phase_name,
                "iter": iter_idx,
                **parsed,
            }
            writer.writerow(summary)
            csvfile.flush()

        return parsed

    def run_cooldown(iter_idx):
        if cooldown <= 0 or exit_req[0]:
            return
        print(f"    cooldown {cooldown}s", flush=True)
        end = time.monotonic() + cooldown
        while time.monotonic() < end and not exit_req[0]:
            time.sleep(interval)
            row = sample_row("cooldown", iter_idx)
            writer.writerow(row)
            csvfile.flush()

    def check_sched_ext(where):
        """Raise SchedExtError unless the kernel still runs the scheduler
        this run is labelled as (default: none attached). A changed
        enable_seq means it was ejected and re-attached since start."""
        err = sched_ext_mismatch(read_sched_ext_state(), expect_scx, expect_ops,
                                 sched_ext_start["enable_seq"])
        if err is None and sched_proc is not None and sched_proc.poll() is not None:
            err = f"scheduler process exited with code {sched_proc.returncode}"
        if err is not None:
            raise SchedExtError(where, err)

    exit_code = 0
    interrupted = 0
    try:
        # Manage sched_ext scheduler subprocess (needs root).
        if args.sched_bin:
            print(f"Starting scheduler: {shlex.join([args.sched_bin, *sched_args])}")
            sched_log_fh = open(sched_log_path, "w")
            sched_proc, st, err = start_scheduler(args.sched_bin, sched_args, expect_ops,
                                                  sched_log_fh, sched_ext_start, exit_req)
            if sched_proc is None:
                print(f"Failed to start scheduler: {err}", file=sys.stderr)
                return 1
            if err is None:
                sched_ext_start = st
                meter.add_pid(sched_proc.pid)
            else:
                sched_log_fh.close()
                if exit_req[0]:
                    print(f"Interrupted while {args.sched_bin} was attaching; stopped it",
                          file=sys.stderr)
                    return 128 + exit_req[0]
                print(f"Scheduler {args.sched_bin} {err}; tail of {sched_log_path}:\n"
                      f"{log_tail(sched_log_path)}", file=sys.stderr)
                return 1
            print(f"sched_ext: ops '{sched_ext_start['ops']}' attached")

        # Start BPF latency tool
        sched_lat.start(interval)
        if sched_lat.proc is not None:
            meter.add_pid(sched_lat.proc.pid)

        # Priming read (for delta-based sources)
        proc_stat.read(interval)
        schedstat.read(interval)
        power.read(interval)
        if meter.available():
            contam["start"] = meter.snapshot()
            contam["leaves"] = leaf_cgroup_usage()
            contam["strangers"] = warn_shared_cgroup(meter.own[0])

        # Write metadata (oneshot results filled in after phases run)
        meta = {
            "scheduler": scheduler,
            "workload_level": level,
            "hackbench_args": hb_args,
            "sysbench_threads": sb_threads,
            "sysbench_duration": sysbench_dur,
            "schbench_duration": schbench_dur,
            "phase_repeats": repeats,
            "phase_cooldown": cooldown,
            "start_time": datetime.now().isoformat(),
            "interval": interval,
            "warmup": warmup,
            "hostname": os.uname().nodename,
            "cpu_count": os.cpu_count(),
            # Scheduler binary actually started (sha256, args), machine and
            # repo state; see sched_identity() and system_provenance().
            "sched": sched_identity(args.sched_bin, sched_args),
            "provenance": provenance,
            # Quiet gate result (None: not requested) and foreign CPU during
            # the run in CPUs, filled in at the end (None: not measurable).
            "quiet_gate": quiet_gate,
            "contamination_cpu": None,
            # sched_ext identity: state/ops seen at start (ops None = default
            # scheduler). sched_ext_ok: True once the final check passed, False
            # (+ sched_ext_error / sched_ext_failed_at) if a check failed —
            # rows from that phase on are NOT from `scheduler`.
            "sched_ext_expected_ops": expect_ops,
            "sched_ext_state": sched_ext_start["state"],
            "sched_ext_ops": sched_ext_start["ops"],
            "sched_ext_ok": None,
            # complete: True once every phase ran and the final check passed.
            # interrupted: signal name if ^C / SIGTERM stopped the run early.
            "complete": False,
            "interrupted": None,
            "sources": {
                "/proc/stat": proc_stat.available(),
                "/proc/schedstat": schedstat.available(),
                "RAPL": rapl.available(),
                "hwmon_power": hwmon.label() if hwmon else None,
                "sched_latency": sched_lat.available(),
                "hackbench": hackbench.available(),
                "sysbench": sysbench.available(),
                "schbench": schbench.available(),
            },
            "oneshot_runs": [],
        }

        # Open CSV
        csvfile = open(csv_path, "w", newline="")
        writer = csv.DictWriter(csvfile, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        print(f"CSV output: {csv_path}")

        # Provisional meta (complete: False) next to the CSV right away, so a
        # run killed before the finally below (SIGKILL, OOM, crash) is not
        # later taken for a good one; the finally overwrites it.
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=2)

        start_time = time.monotonic()

        check_sched_ext("start")

        # Warmup: run + sample but tag phase=warmup so downstream can filter.
        if warmup > 0:
            print(f"Warming up for {warmup}s...", flush=True)
            drain_metrics()
            end = time.monotonic() + warmup
            while time.monotonic() < end and not exit_req[0]:
                time.sleep(interval)
                row = sample_row("warmup", 0)
                writer.writerow(row)
                csvfile.flush()
            check_sched_ext("after warmup")
            print("  Warmup complete.", flush=True)

        # Phased runs: hackbench → cooldown → sysbench → cooldown → schbench → cooldown.
        # Each workload phase is bracketed by check_sched_ext: a failed
        # "after" check taints that phase, a failed "before" check the
        # preceding cooldown only. On exit_req the remaining phases and
        # cooldowns are skipped.
        for it in range(1, repeats + 1):
            if exit_req[0]:
                break
            if repeats > 1:
                print(f"\n[iter {it}/{repeats}] workload_level={level}", flush=True)
            run_result = {"iter": it}

            if hackbench.available():
                print("  hackbench...", flush=True)
                check_sched_ext(f"before hackbench iter {it}")
                drain_metrics()
                run_result.update(run_proc_phase(
                    "hackbench", it, hackbench.start(), hackbench.parse, max_wait=300,
                ))
                check_sched_ext(f"after hackbench iter {it}")
            run_cooldown(it)
            if exit_req[0]:
                break

            if sysbench.available():
                print(f"  sysbench ({sysbench_dur}s)...", flush=True)
                check_sched_ext(f"before sysbench iter {it}")
                drain_metrics()
                run_result.update(run_proc_phase(
                    "sysbench", it, sysbench.start(sysbench_dur), sysbench.parse,
                    max_wait=sysbench_dur + 30,
                ))
                check_sched_ext(f"after sysbench iter {it}")
            run_cooldown(it)
            if exit_req[0]:
                break

            if schbench.available():
                print(f"  schbench ({schbench_dur}s, level={level})...", flush=True)
                check_sched_ext(f"before schbench iter {it}")
                drain_metrics()
                run_result.update(run_proc_phase(
                    "schbench", it, schbench.start(schbench_dur), schbench.parse,
                    max_wait=schbench_dur + 30,
                ))
                check_sched_ext(f"after schbench iter {it}")
            else:
                print(f"  schbench not found at {schbench_bin}; skipping phase", flush=True)
            run_cooldown(it)
            if exit_req[0]:
                break  # cut short: its throughput would be partial

            meta["oneshot_runs"].append(run_result)

        interrupted = exit_req[0]
        if interrupted:
            meta["interrupted"] = signal.Signals(interrupted).name
        check_sched_ext("end")
        meta["sched_ext_ok"] = True
        meta["complete"] = not interrupted

        # Aggregate throughput stats across iterations
        if meta["oneshot_runs"]:
            keys = set()
            for r in meta["oneshot_runs"]:
                keys.update(k for k in r if k != "iter")
            agg = {}
            for k in keys:
                vals = [r[k] for r in meta["oneshot_runs"] if k in r]
                if vals:
                    n = len(vals)
                    mean = sum(vals) / n
                    # Sample variance (ddof=1) to match aggregate.py t_ci;
                    # for n=1 std is undefined → report 0.
                    if n >= 2:
                        var = sum((v - mean) ** 2 for v in vals) / (n - 1)
                        std = var ** 0.5
                    else:
                        std = 0.0
                    agg[f"{k}_mean"] = mean
                    agg[f"{k}_stddev"] = std
            meta["oneshot_agg"] = agg
    except SchedExtError as e:
        # Stop here: every further phase would be mislabelled. The current
        # iteration's run_result is dropped (never appended above).
        exit_code = 1
        meta["sched_ext_ok"] = False
        meta["sched_ext_error"] = e.error
        meta["sched_ext_failed_at"] = e.phase
        print(f"\nERROR: sched_ext check failed at '{e.phase}': {e.error}\n"
              f"Stopping run; rows from that phase on are not from '{scheduler}'.",
              file=sys.stderr, flush=True)
    finally:
        # Foreign CPU first, while every own cgroup still exists. Then load,
        # measurement, the scheduler. workload is only still set if an
        # exception left run_proc_phase early.
        if meta is not None:
            try:
                record_contamination()
            except Exception as e:  # never let bookkeeping block the teardown
                print(f"WARNING: contamination not recorded: {e!r}", file=sys.stderr)
        if workload[0] is not None:
            _kill_proc_tree(workload[0], timeout=5)
        sched_lat.stop()
        if hwmon is not None:
            hwmon.stop()

        if sched_proc is not None and sched_proc.poll() is None:
            print("Stopping scheduler...")
            _kill_proc_tree(sched_proc, timeout=10)
        if sched_log_fh:
            sched_log_fh.close()

        if csvfile is not None:
            csvfile.close()
        if meta is not None:
            with open(meta_path, "w") as f:
                json.dump(meta, f, indent=2)
            print(f"Metadata: {meta_path}")
            # Read after the loader exited so its exit report (UEI reason) is in.
            if sched_log_fh and meta["sched_ext_ok"] is False:
                print(f"Tail of {sched_log_path}:\n{log_tail(sched_log_path)}",
                      file=sys.stderr)

    if exit_code:
        print(f"\nFAILED (sched_ext check). Partial results: {csv_path}", file=sys.stderr)
        return exit_code
    if interrupted:
        print(f"\nInterrupted ({meta['interrupted']}); remaining phases skipped. "
              f"Partial results: {csv_path}", file=sys.stderr)
        return 128 + interrupted
    print(f"\nDone. Results: {csv_path}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main():
    script_dir = Path(__file__).resolve().parent

    parser = argparse.ArgumentParser(description="Scheduler benchmark data collection")
    parser.add_argument(
        "--probe", action="store_true", help="Check metric source availability and exit"
    )
    parser.add_argument(
        "--scheduler", default="default", help="Scheduler name label (default, scx_EEVDF, LAVD, scx_A1349)"
    )
    parser.add_argument(
        "--sched-bin", default=None, help="Path to sched_ext scheduler binary to run"
    )
    parser.add_argument(
        "--sched-ops", default=None,
        help="sched_ext ops name --sched-bin must attach, as shown in "
             "/sys/kernel/sched_ext/root/ops (e.g. scx_A1349, eevdf, lavd). "
             "NAME followed by '_<suffix>' matches too: Rust schedulers attach "
             "as NAME_<version>[_g<sha>]_<target triple> (the full string is "
             "stored in the metadata). Default: accept any ops name, but "
             "still require state 'enabled'",
    )
    parser.add_argument(
        "--sched-args", default=None, metavar="'FLAGS...'",
        help="Flags for --sched-bin as one shell-quoted string; write it as "
             "--sched-args='-v --slice-us 20000' so a leading '-' isn't taken "
             "for an option of ours",
    )
    add_quiet_gate_args(parser)
    parser.add_argument(
        "--power-hwmon", default=None, metavar="PATH",
        help="hwmon power*_input sensor (microwatts) to use when RAPL is missing "
             "(default: a 'Total System Power' sensor, e.g. Asahi's macsmc_hwmon)",
    )
    parser.add_argument(
        "--interval", type=int, default=1, help="Sampling interval in seconds (default: 1)"
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=5,
        help="Warmup period in seconds before phased runs (default: 5)",
    )
    parser.add_argument("--output", default="results", help="Output directory (default: results/)")
    parser.add_argument(
        "--sched-latency-bin",
        default=str(script_dir / "build" / "sched_latency"),
        help="Path to sched_latency binary",
    )
    parser.add_argument(
        "--workload-level",
        choices=["light", "moderate", "stress"],
        default="moderate",
        help="schbench + hackbench/sysbench sizing (default: moderate)",
    )
    parser.add_argument(
        "--phase-repeats", type=int, default=1,
        help="Repetitions of hackbench→sysbench→schbench sequence (default: 1)",
    )
    parser.add_argument(
        "--phase-cooldown", type=float, default=3.0,
        help="Cooldown seconds between phases and iterations (default: 3.0)",
    )
    parser.add_argument(
        "--sysbench-duration", type=int, default=10,
        help="sysbench oltp_read_only --time seconds (default: 10)",
    )
    parser.add_argument("--sysbench-db-driver", default="pgsql")
    parser.add_argument("--sysbench-db-host", default="127.0.0.1")
    parser.add_argument("--sysbench-db-port", type=int, default=5432)
    parser.add_argument("--sysbench-db-user", default="sbtest")
    parser.add_argument("--sysbench-db-password", default="sbtest")
    parser.add_argument("--sysbench-db-name", default="sbtest")
    parser.add_argument("--sysbench-tables", type=int, default=4)
    parser.add_argument("--sysbench-table-size", type=int, default=100000)
    parser.add_argument(
        "--schbench-duration", type=int, default=30,
        help="schbench -r runtime seconds (default: 30)",
    )
    parser.add_argument(
        "--schbench-bin", default=None,
        help=f"Path to schbench binary (default: {SCHBENCH_BIN_DEFAULT})",
    )
    args = parser.parse_args()

    if args.sched_ops and not args.sched_bin:
        parser.error("--sched-ops requires --sched-bin")
    if args.sched_args and not args.sched_bin:
        parser.error("--sched-args requires --sched-bin")

    if args.probe:
        run_probe(args)
        return 0

    return collect(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
