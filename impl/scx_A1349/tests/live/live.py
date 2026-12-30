#!/usr/bin/env python3
"""live.py - liveness, fairness and latency-under-overload test of scx_A1349.

    live.py --bin BIN [--flags '...'] [--only a,b]    attach BIN (sudo), test, detach
    live.py --default [--only a,b]                    same loads on the kernel's scheduler

Prints 'PASS|FAIL name: measured (limit)' per test; exits 0 iff all passed.
load.c makes the load. gap = the longest a task that wanted to run did not,
start and end of the load included; a task that never ran has 0 ms of CPU.
"""
import argparse, contextlib, os, shlex, signal, struct, subprocess as sp, sys, tempfile, time
from functools import partial
from pathlib import Path
from types import SimpleNamespace

NCPU = os.cpu_count()
ALL = (1 << NCPU) - 1
PIN, PAIR, SAME_TIER = 1 << 3, 1 << 3 | 1 << 9, 0xf00     # i7-1260P: 0-7 P (SMT), 8-15 E
SPIN, PROBE, SHORT, SPAWN = (1, 0), (200, 5300), (2000, 50), (0, 0)     # run us, sleep us
LOADER_MAX_S = 58
WARMUP_US = 2500000                                       # until every spinner has shown it is one
LAT_MAX = 16384                                           # as in load.c


class LoadError(Exception):
    pass


def group(nr, load, nice=0, mask=ALL):
    return f"{nr},{load[0]},{load[1]},{nice},{mask:x}"


def run_load(tmp, ms, churn=0, **groups):
    """Run the groups for ms; per group: CPU and gap in ms, wake-up latency percentiles."""
    rec = Path(tmp, "rec")
    rec.unlink(missing_ok=True)
    p = sp.Popen([f"{tmp}/load", rec, str(ms), str(churn), *groups.values()], stdout=sp.PIPE,
                 text=True, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=ms / 1000 + 12)
    except sp.TimeoutExpired:
        raise LoadError("load still not done 12 s after its end")
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    if p.returncode:
        raise LoadError(f"load exit code {p.returncode}")
    res, pos, data = {"ops": int(out or 0)}, 0, rec.read_bytes()
    for name, spec in groups.items():
        recs, lat, steady = [], [], []
        nr, run_us, sleep_us = map(int, spec.split(",")[:3])
        for _ in range(nr):
            recs.append(struct.unpack_from("3Q", data, pos))
            one = struct.unpack_from(f"{min(recs[-1][2], LAT_MAX)}I", data, pos + 24)
            lat += one
            at = 0
            for us in one:
                at += run_us + sleep_us + us
                if at > WARMUP_US:
                    steady.append(us)
            pos += 24 + 4 * LAT_MAX
        cpu, gap, n = zip(*recs)
        lat, steady = sorted(lat) or [0], sorted(steady) or [0]
        res[name] = SimpleNamespace(
            cpu=sum(cpu) / 1e6, cpu_min=min(cpu) / 1e6, gap=max(gap) / 1e6, n=sum(n),
            p50=lat[len(lat) // 2] / 1e3, p99=lat[len(lat) * 99 // 100] / 1e3,
            max=lat[-1] / 1e3, steady99=steady[len(steady) * 99 // 100] / 1e3)
    return SimpleNamespace(**res)


def overload(load):
    r = load(7000, spin=group(30 * NCPU, SPIN), probe=group(1, PROBE))
    s, p = r.spin, r.probe
    return (s.cpu_min > 0 and s.gap < 2500 and p.max < 2000 and p.steady99 < 20,
            f"probe p50 {p.p50:.2f}, p99 after 2.5 s {p.steady99:.2f} ms (< 20), max {p.max:.0f} ms "
            f"(< 2000), {p.n} wakes; spinners min CPU "
            f"{s.cpu_min:.0f} ms (> 0), gap {s.gap:.0f} ms (< 2500)")


def realtime(load):
    """An RT thread that preempts a hog every 5 ms must not keep renewing its slice."""
    rt = sp.Popen(["sudo", "-n", "timeout", "6", "taskset", "-c", "2", "chrt", "-f", "50",
                   "sh", "-c", "while sleep 0.005; do :; done"], stderr=sp.DEVNULL)
    try:
        s = load(4000, spin=group(2, SPIN, mask=1 << 2)).spin
    finally:
        rt.wait()
    return (s.gap < 100 and s.cpu_min > 500,
            f"2 hogs on a CPU with an RT thread: gap {s.gap:.0f} ms (< 100), min CPU "
            f"{s.cpu_min:.0f} ms (> 500)")


def newcomer(load):
    """A hog that had a CPU to itself must share it with one that arrives later."""
    old = sp.Popen(["taskset", "-c", "2", "timeout", "9", "sh", "-c", "while :; do :; done"])
    try:
        time.sleep(4)
        s = load(3000, spin=group(1, SPIN, mask=1 << 2)).spin
    finally:
        old.terminate()
        old.wait()
    return (s.gap < 200 and s.cpu_min > 900,
            f"hog arriving after another ran alone for 4 s: gap {s.gap:.0f} ms (< 200), CPU "
            f"{s.cpu_min:.0f} ms of 3000 (> 900)")


def hotplug(load):
    """Take the last CPU offline and back twice; the loader must re-attach. Only with --only."""
    online = f"/sys/devices/system/cpu/cpu{NCPU - 1}/online"
    ok = []
    try:
        for state in "0101":
            sp.run(["sudo", "-n", "tee", online], input=state, text=True, stdout=sp.DEVNULL, check=True)
            time.sleep(3)
            ok.append(Path("/sys/kernel/sched_ext/state").read_text().strip() == "enabled")
    finally:
        sp.run(["sudo", "-n", "tee", online], input="1", text=True, stdout=sp.DEVNULL)
    return all(ok), f"re-attached after {sum(ok)} of 4 events"


def pinned(load, mask):
    r = load(3000, hog=group(4, SPIN, 0, PIN), bg=group(2 * NCPU, SPIN),
             probe=group(1, PROBE, 0, mask))
    p, h = r.probe, r.hog
    return (p.n > 0 and p.gap < 1000,
            f"max {p.gap:.1f} ms (< 1000), p50 {p.p50:.2f} p99 {p.p99:.2f} ms, {p.n} wakes; "
            f"pinned hogs min CPU {h.cpu_min:.0f} ms, gap {h.gap:.0f} ms")


def flood(load):
    r = load(5000, short=group(4 * NCPU, SHORT), hog=group(4, SPIN))
    h, s = r.hog, r.short
    return (h.cpu_min > 0 and h.gap < 2000,
            f"hog gap {h.gap:.0f} ms (< 2000), min CPU {h.cpu_min:.0f} ms, hogs got "
            f"{h.cpu / 5000:.2f} CPUs, short tasks {s.cpu / 5000:.2f} with p99 {s.p99:.1f} ms")


def nice(load):
    r = load(5000, n0=group(8, SPIN, 0, SAME_TIER), n10=group(8, SPIN, 10, SAME_TIER))
    ratio = r.n10.cpu / max(r.n0.cpu, 1e-3)
    return (0.005 <= ratio <= 1,
            f"nice10/nice0 CPU {ratio:.3f} (0.005..1), nice 10 gap {r.n10.gap:.0f} ms")


def churn(load):
    r = load(5000, fork=group(8, SPAWN), spin=group(2 * NCPU, SPIN), probe=group(NCPU, PROBE),
             churn=1)
    gap = max(r.fork.gap, r.spin.gap, r.probe.gap)
    return (gap < 4000 and r.spin.cpu_min > 0,
            f"gap {gap:.0f} ms (< 4000), {r.fork.n} forks, {r.ops} affinity/nice changes")


TESTS = {"overload": overload, "realtime": realtime, "newcomer": newcomer, "pinned": partial(pinned, mask=PIN),
         "pinned2": partial(pinned, mask=PAIR), "flood": flood, "nice": nice, "churn": churn, "hotplug": hotplug}


def scx(name):
    try:
        return Path("/sys/kernel/sched_ext", name).read_text().strip()
    except OSError:
        return None


def wait_attached(p):
    for _ in range(100):
        time.sleep(0.1)
        if scx("state") == "enabled" or p.poll() is not None:
            break
    time.sleep(0.3)
    return (scx("root/ops") or "").startswith("scx_A1349")


def detach(p):
    """timeout(1), the child of sudo, passes SIGINT on and kills the loader 5 s later."""
    if p.poll() is None:
        sp.call(["sudo", "-n", "pkill", "-INT", "-P", str(p.pid)])
    try:
        return p.wait(LOADER_MAX_S + 10)
    except sp.TimeoutExpired:
        return None


def verdict(ok, name, text):
    print(f"{'PASS' if ok else 'FAIL'} {name}: {text}", flush=True)
    return ok


def run_tests(names, tmp):
    want, ok = (scx("root/ops"), scx("enable_seq")), True
    for name in names:
        try:
            good, text = TESTS[name](partial(run_load, tmp))
        except LoadError as e:
            good, text = False, str(e)
        if name == "hotplug":
            want = want[0], scx("enable_seq")
        if (scx("root/ops"), scx("enable_seq")) != want:
            good, text = False, f"{text}; scheduler changed, ops {scx('root/ops')}"
        ok &= verdict(good, name, text)
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--bin")
    ap.add_argument("--flags", default="")
    ap.add_argument("--default", action="store_true")
    ap.add_argument("--only", default=",".join(t for t in TESTS if t != "hotplug"))
    a = ap.parse_args()
    names = a.only.split(",")
    if bool(a.bin) == a.default or set(names) - set(TESTS):
        ap.error(f"need one of --bin and --default; tests: {','.join(TESTS)}")
    if scx("state") != "disabled":
        sys.exit(f"sched_ext is {scx('state')} ({scx('root/ops')}), not touching it")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp, open(f"{tmp}/log", "w+") as log:
        sp.check_call(["cc", "-O2", "-Wall", "-Wextra", "-o", f"{tmp}/load",
                       Path(__file__).with_name("load.c")])
        if a.default:
            return not run_tests(names, tmp)
        p = sp.Popen(["sudo", "-n", "timeout", "-s", "INT", "-k", "5", str(LOADER_MAX_S), a.bin,
                      *shlex.split(a.flags)], stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT,
                     start_new_session=True)
        try:
            ok = verdict(wait_attached(p), "attach", scx("root/ops")) and run_tests(names, tmp)
        finally:
            rc = detach(p)
        log.seek(0)
        out = log.read().splitlines()
        end = ([l for l in out if l.startswith("EXIT")] or ["no EXIT line"])[-1]
        ok &= verdict(rc == 0 and "unregistered from user space" in end and
                      scx("state") == "disabled", "ejection", f"{end}, loader exit code {rc}")
        print(*[l for l in out if "stats:" in l][-1:], sep="\n")
        return not ok


if __name__ == "__main__":
    sys.exit(main())
