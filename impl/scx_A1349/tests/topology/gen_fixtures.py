#!/usr/bin/env python3
"""
gen_fixtures.py - Build the fake sysfs trees that test_topology runs on.

Each fixture is a directory <out>/<name>/ holding only the sysfs files the
loader's topology module reads (cpu online list, smt/active, cpu_capacity,
acpi_cppc/highest_perf, cpufreq/cpuinfo_max_freq, of_node/compatible,
cache/indexN/{level,size,shared_cpu_list} for L2 and up, and
/sys/devices/cpu_atom|cpu_core/cpus).  Missing files are deliberate.

Sources of the numbers:
  k265        read from a Core Ultra 7 265K on 7.3.0-rc6; identical to what
              --capture k265 writes on that machine.
  i7_1260p    docs/case-study-i7-1260p.md (SMT on, CPPC P=60 E=34).
  m1_t8103    cpu_capacity as mainline computes it from t8103.dtsi:
              714 * 2064 MHz / (1024 * 2988 MHz) * 1024 = 493 (turbo OPPs
              are #if 0, so 2988 MHz is the P cluster cpuinfo_max_freq).
  m4_*        t8132.dtsi (newsahi tree): donan-e 4 MiB L2, donan-p 16 MiB
              L2, no capacity-dmips-mhz, no cpufreq yet.
  m6_hypo_*   hypothetical (no Linux on M6), mtl_3tier modelled on Meteor
              Lake; see the comments below.

Usage:
    gen_fixtures.py [OUT]                 (default: fixtures/ next to this file)
    gen_fixtures.py --capture NAME [OUT]  snapshot this machine's /sys as NAME
"""

import re
import shutil
import sys
from pathlib import Path

CPU = "sys/devices/system/cpu"


def cpulist(cpus):
    cpus = sorted(set(cpus))
    out, i = [], 0
    while i < len(cpus):
        j = i
        while j + 1 < len(cpus) and cpus[j + 1] == cpus[j] + 1:
            j += 1
        out.append(str(cpus[i]) if i == j else f"{cpus[i]}-{cpus[j]}")
        i = j + 1
    return ",".join(out)


class Fixture:
    def __init__(self, online, smt=None):
        self.files = {}
        self.put(f"{CPU}/online", cpulist(online))
        if smt is not None:
            self.put(f"{CPU}/smt/active", str(smt))

    def put(self, rel, data):
        if isinstance(data, str):
            data = (data + "\n").encode()
        self.files[rel] = data

    def cpu(self, cpu, cap=None, perf=None, khz=None, compat=None, caches=()):
        base = f"{CPU}/cpu{cpu}"
        if cap is not None:
            self.put(f"{base}/cpu_capacity", str(cap))
        if perf is not None:
            self.put(f"{base}/acpi_cppc/highest_perf", str(perf))
        if khz is not None:
            self.put(f"{base}/cpufreq/cpuinfo_max_freq", str(khz))
        if compat is not None:
            self.put(f"{base}/of_node/compatible", compat.encode() + b"\0")
        for index, level, size_kb, shared in caches:
            d = f"{base}/cache/index{index}"
            self.put(f"{d}/level", str(level))
            self.put(f"{d}/size", f"{size_kb}K")
            self.put(f"{d}/shared_cpu_list", cpulist(shared))

    def hybrid(self, atom, core):
        self.put("sys/devices/cpu_atom/cpus", cpulist(atom))
        self.put("sys/devices/cpu_core/cpus", cpulist(core))


def r(a, b):
    return range(a, b + 1)


def k265():
    f = Fixture(r(0, 19), smt=0)
    for c in r(0, 7):
        f.cpu(c, cap=1024, perf=87, khz=5400000,
              caches=[(2, 2, 3072, [c]), (3, 3, 30720, r(0, 19))])
    for c in r(8, 19):
        lo = 8 + (c - 8) // 4 * 4
        f.cpu(c, cap=800, perf=68, khz=4800000,
              caches=[(2, 2, 4096, r(lo, lo + 3)), (3, 3, 30720, r(0, 19))])
    f.hybrid(atom=r(8, 19), core=r(0, 7))
    return f


def i7_1260p():
    f = Fixture(r(0, 15), smt=1)
    for c in r(0, 7):
        sib = [c & ~1, c | 1]
        f.cpu(c, cap=1024, perf=60, khz=4700000,
              caches=[(2, 2, 1280, sib), (3, 3, 18432, r(0, 15))])
    for c in r(8, 15):
        lo = 8 if c < 12 else 12
        f.cpu(c, cap=1024, perf=34, khz=3400000,
              caches=[(2, 2, 2048, r(lo, lo + 3)), (3, 3, 18432, r(0, 15))])
    f.hybrid(atom=r(8, 15), core=r(0, 7))
    return f


def i7_1260p_nocppc():
    # Like i7_1260p when acpi_cppc/highest_perf fails on P-cores (e.g. -EFAULT
    # on 7.4-rc2) and /dev/cpu/N/msr is absent: falls back to cpuinfo_max_freq.
    f = Fixture(r(0, 15), smt=1)
    for c in r(0, 7):
        sib = [c & ~1, c | 1]
        f.cpu(c, cap=1024, khz=4700000,
              caches=[(2, 2, 1280, sib), (3, 3, 18432, r(0, 15))])
    for c in r(8, 15):
        lo = 8 if c < 12 else 12
        f.cpu(c, cap=1024, perf=34, khz=3400000,
              caches=[(2, 2, 2048, r(lo, lo + 3)), (3, 3, 18432, r(0, 15))])
    f.hybrid(atom=r(8, 15), core=r(0, 7))
    return f


def i7_1260p_atom_only():
    # Intel hybrid with uniform cpu_capacity, no acpi_cppc, no cpufreq.
    f = Fixture(r(0, 15), smt=1)
    for c in r(0, 7):
        sib = [c & ~1, c | 1]
        f.cpu(c, cap=1024,
              caches=[(2, 2, 1280, sib), (3, 3, 18432, r(0, 15))])
    for c in r(8, 15):
        lo = 8 if c < 12 else 12
        f.cpu(c, cap=1024,
              caches=[(2, 2, 2048, r(lo, lo + 3)), (3, 3, 18432, r(0, 15))])
    f.hybrid(atom=r(8, 15), core=r(0, 7))
    return f


def amd_prefcore():
    # 8 cores x 2 threads, preferred-core rankings in highest_perf and a
    # matching per-core cpuinfo_max_freq; no cpu_atom, so not P/E.
    perf = [196, 191, 186, 181, 176, 171, 166, 196]
    f = Fixture(r(0, 15), smt=1)
    for c in r(0, 15):
        p = perf[c // 2]
        f.cpu(c, cap=1024, perf=p, khz=p * 26000,
              caches=[(2, 2, 1024, [c & ~1, c | 1]), (3, 3, 16384, r(0, 15))])
    return f


def vm_uniform():
    return Fixture(r(0, 7))


def apple(clusters, smt=0, caps=None, khz=None):
    """clusters: [(compat, cpus, l2_kb[, l2_shared])]; caps/khz per compat."""
    online = [c for _, cpus, *_ in clusters for c in cpus]
    f = Fixture(online, smt=smt)
    for compat, cpus, l2, *shared in clusters:
        for c in cpus:
            f.cpu(c, cap=(caps or {}).get(compat, 1024),
                  khz=(khz or {}).get(compat), compat=compat,
                  caches=[(2, 2, l2, shared[0] if shared else cpus)])
    return f


def m1_t8103():
    return apple([("apple,icestorm", r(0, 3), 4096),
                  ("apple,firestorm", r(4, 7), 12288)],
                 caps={"apple,icestorm": 493, "apple,firestorm": 1024},
                 khz={"apple,icestorm": 2064000, "apple,firestorm": 2988000})


def m4_t8132():
    return apple([("apple,donan-e", r(0, 5), 4096),
                  ("apple,donan-p", r(6, 9), 16384)])


def m4_binned9():
    return apple([("apple,donan-e", r(0, 5), 4096),
                  ("apple,donan-p", r(6, 8), 16384)])


def m4pro():
    return apple([("apple,donan-e", r(0, 3), 4096),
                  ("apple,donan-p", r(4, 8), 16384),
                  ("apple,donan-p", r(9, 13), 16384)])


# M6 has no Linux support: 6 efficiency + 4 performance + 2 super cores,
# E numbered first.  Compatibles, capacities and clocks are invented.  The
# super and performance cores share one L2, so only cpufreq orders them.
M6 = [("apple,m6-e", r(0, 5), 4096),
      ("apple,m6-p", r(6, 9), 16384, r(6, 11)),
      ("apple,m6-s", r(10, 11), 16384, r(6, 11))]


def m6_hypo_cap():
    return apple(M6, caps={"apple,m6-e": 450, "apple,m6-p": 800,
                           "apple,m6-s": 1024})


def m6_hypo_dt():
    return apple(M6, khz={"apple,m6-e": 2900000, "apple,m6-p": 4200000,
                          "apple,m6-s": 4800000})


def m6_hypo_nofreq():
    return apple(M6)


def dt_tie():
    # Two unknown core types, same (absent) L2, no cpufreq: nothing orders them.
    f = Fixture(r(0, 3), smt=0)
    for c in r(0, 3):
        f.cpu(c, cap=1024, compat="vendor,core-a" if c < 2 else "vendor,core-b")
    return f


def mtl_3tier():
    # Meteor Lake 6P+8E+2LP-E booted with nosmt: P threads 0-11 with the odd
    # siblings offline, E 12-19 (two L2 clusters), LP-E 20-21 on the SoC tile
    # without L3.  cpu_capacity is non-uniform because SMT is off.
    pcpus = list(range(0, 12, 2))
    l3 = pcpus + list(r(12, 19))
    f = Fixture(pcpus + list(r(12, 21)), smt=0)
    for c, cap in zip(pcpus, [1024, 1024, 1009, 1009, 1024, 1009]):
        f.cpu(c, cap=cap, caches=[(2, 2, 2048, [c]), (3, 3, 24576, l3)])
    for c in r(12, 19):
        lo = 12 if c < 16 else 16
        f.cpu(c, cap=704 if c < 16 else 697,
              caches=[(2, 2, 2048, r(lo, lo + 3)), (3, 3, 24576, l3)])
    for c in r(20, 21):
        f.cpu(c, cap=382, caches=[(2, 2, 2048, r(20, 21))])
    f.hybrid(atom=r(12, 21), core=r(0, 11))
    return f


FIXTURES = {
    "k265": k265,
    "i7_1260p": i7_1260p,
    "i7_1260p_nocppc": i7_1260p_nocppc,
    "i7_1260p_atom_only": i7_1260p_atom_only,
    "amd_prefcore": amd_prefcore,
    "vm_uniform": vm_uniform,
    "m1_t8103": m1_t8103,
    "m4_t8132": m4_t8132,
    "m4_binned9": m4_binned9,
    "m4pro": m4pro,
    "m6_hypo_cap": m6_hypo_cap,
    "m6_hypo_dt": m6_hypo_dt,
    "m6_hypo_nofreq": m6_hypo_nofreq,
    "dt_tie": dt_tie,
    "mtl_3tier": mtl_3tier,
}


def capture():
    """Copy the files the topology module reads from the live /sys."""
    files = {}

    def grab(rel):
        try:
            files[rel] = Path("/", rel).read_bytes()
        except OSError:
            pass

    grab(f"{CPU}/online")
    grab(f"{CPU}/smt/active")
    grab("sys/devices/cpu_atom/cpus")
    grab("sys/devices/cpu_core/cpus")
    online = files.get(f"{CPU}/online", b"").decode().strip()
    cpus = []
    for part in filter(None, online.split(",")):
        lo, _, hi = part.partition("-")
        cpus += range(int(lo), int(hi or lo) + 1)
    for c in cpus:
        base = f"{CPU}/cpu{c}"
        for name in ("cpu_capacity", "acpi_cppc/highest_perf",
                     "cpufreq/cpuinfo_max_freq", "of_node/compatible"):
            grab(f"{base}/{name}")
        for idx in range(16):
            d = f"{base}/cache/index{idx}"
            try:
                level = int(Path("/", d, "level").read_text())
            except OSError:
                continue
            if level >= 2:
                for name in ("level", "size", "shared_cpu_list"):
                    grab(f"{d}/{name}")
    return files


def write(out, name, files):
    root = out / name
    if root.exists():
        shutil.rmtree(root)
    for rel, data in sorted(files.items()):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def main():
    args = sys.argv[1:]
    here = Path(__file__).resolve().parent
    if args[:1] == ["--capture"]:
        # NAME becomes a directory that write() replaces, so keep it a plain
        # name: no "/", "..", or anything that could resolve outside OUT.
        if len(args) not in (2, 3) or not re.fullmatch(r"\w[\w.-]*", args[1]):
            sys.exit(__doc__)
        out = Path(args[2]) if len(args) > 2 else here / "fixtures"
        write(out, args[1], capture())
        return
    if len(args) > 1 or (args and args[0].startswith("-")):
        sys.exit(__doc__)
    out = Path(args[0]) if args else here / "fixtures"
    out.mkdir(parents=True, exist_ok=True)
    for name, build in FIXTURES.items():
        write(out, name, build().files)


if __name__ == "__main__":
    main()
