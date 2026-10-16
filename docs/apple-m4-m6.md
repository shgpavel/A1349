# scx_A1349 on Apple M4 and M6

Pavel Shago · 2026-10-15

## TL;DR

scx_A1349 now builds for arm64 and detects Apple CPU tiers from the device tree when `cpu_capacity` is flat. The auction model and the code now handle up to four capacity tiers, so the M6's three core types are covered. None of this has run on Apple hardware yet. On M4, sched_ext is not yet enabled in the newsahi kernel; M6 has no Linux at all. The code was checked against synthetic sysfs trees of M1, M4, M4 Pro and M6, its BPF object was built for arm64, and it ran on the Core Ultra 7 265K in emulated 4P+6E and three-tier layouts.

To run it on the newsahi Mac mini M4 kernel:

1. Merge [`newsahi-sched_ext.config`](newsahi-sched_ext.config) into `newsahi/linux/newsahi.config`. It turns off `DEBUG_INFO_REDUCED`, which arm64 defconfig sets and which blocks BTF. It also sets sched_ext and BTF, ftrace (which `benchmarks/sched_latency` needs for its `tp_btf` and `fentry` programs), and `HZ=1000`.
2. Build A1349 on the Mac with `make -C impl/scx_A1349`. This needs clang, bpftool and libbpf via pkg-config. If `/lib/modules/$(uname -r)/build/vmlinux.h` is missing, the build dumps `vmlinux.h` from `/sys/kernel/btf/vmlinux`.
3. Check what A1349 sees with `impl/scx_A1349/build/scheds/c/scx_A1349 --topology`, which needs no root. On M4 the E-core capacity is an estimate; pass `--cpu-cap` once a measured value exists.

## Platform status (October 2026)

| | M4 (T8132, Mac16,10) | M6 |
| --- | --- | --- |
| CPU | 10 cores: 4 P (`apple,donan-p`, 16 MiB L2) + 6 E (`apple,donan-e`, 4 MiB L2); binned 9-core = 3P+6E; M4 Pro has two P clusters | 12 cores: 2 super + 4 performance + 6 efficiency ([Apple, 2026-08-25](https://www.apple.com/newsroom/2026/08/apple-introduces-m6-and-m5-ultra-for-a-big-leap-in-performance-and-ai-compute/)) |
| Linux | Asahi bring-up in progress ([feature table](https://asahilinux.org/docs/platform/feature-support/m4/)). Device trees are minimal: no `capacity-dmips-mhz`, no OPP table, no cpufreq. newsahi boots it from the internal SSD | None |
| CPU order | E cores first: cpu0-5 E, cpu6-9 P (device-tree order, boot CPU = first E core) | Unknown |
| `cpu_capacity` | 1024 on every CPU (no dmips in the DT) | Unknown |

On arm64, `cpu_capacity` comes from `capacity-dmips-mhz × max frequency`, normalised to 1024. Without the DT property every CPU reads 1024. Until this work, A1349 then ran as a homogeneous scheduler. Its only fallback was Intel's CPPC path, and its idle scan picked the lowest-numbered idle CPU, which on Apple is an E core.

The newsahi kernel (`linux/newsahi.config` on top of arm64 defconfig) has `BPF_SYSCALL`, `BPF_JIT` and `DEBUG_INFO`. It lacks `SCHED_CLASS_EXT` and `DEBUG_INFO_BTF`, and runs `HZ=250` with 16K pages. sched_ext needs `DEBUG_INFO_BTF`, and that needs `DEBUG_INFO_REDUCED` off, which arm64 defconfig turns on. pahole 1.32 is already on the build host (BTF needs 1.22). A1349 uses no BPF arena or ringbuf, so 16K pages do not matter.

## What changed for Apple

| Area | Before | Now |
| --- | --- | --- |
| P/E detection | `cpu_capacity`, then Intel CPPC (gated on `cpu_atom`) | `topology.c`: `cpu_capacity` → Intel CPPC → device-tree `compatible` groups → uniform, plus a `--cpu-cap` override |
| Tiers | 2 (P/E) | Up to 4, split at `--tier-gap-pct` (90 %), capped by `--max-tiers` |
| CPU order | Idle scan over ids 0..63 testing "is P" | Tier-ordered rank list from the loader (fastest tier first, CPU id within a tier), scans bounded by `nr_cpu_ids` |
| Frequency | Kernel default `SCX_CPUPERF_ONE`: schedutil pins every cluster at max while A1349 is attached | `--cpuperf util` sets each CPU's cpuperf target at the tick from its busy fraction over the last ≥ 5 ms window (≥ 75 % busy → max). The default stays `max` |
| Build | x86 only, tracked `vmlinux.h` symlink rewritten every build | `TARGET_ARCH` from `uname -m`; per-build `vmlinux.h` from `VMLINUX_H=`, else `/lib/modules/$(uname -r)/build/vmlinux.h`, else `bpftool btf dump` of `/sys/kernel/btf/vmlinux`; `make arm64-check` |
| Harness power | Intel RAPL only | Falls back to hwmon power (`macsmc_hwmon` "Total System Power"), integrated over time |
| Run provenance | – | `meta.json` records kernel, cmdline, DT compatible, core types, cpufreq policy, git rev, scheduler sha256 and flags |

### Device-tree tier detection

This path runs when `cpu_capacity` is flat, the Intel CPPC path does not apply, and every online CPU has an `of_node/compatible` string with two to eight distinct values. The loader then groups CPUs by compatible and assigns capacities in this order:

1. **Every group is in the known-core table below:** the kernel's own formula, `capacity-dmips-mhz` × max frequency. The frequency comes from `cpuinfo_max_freq` when every group reports one, otherwise from the table.
2. **A core is unknown:** the `cpuinfo_max_freq` ratio, if every group reports one and the values differ.
3. **Otherwise:** the loader orders the groups by L2 size, then `cpuinfo_max_freq`, then the table, guesses 1024 / 512 / 384 / 256 down that order, and says so loudly.

Groups that cannot be ordered at all are treated as uniform.

| Core | dmips | MHz | Capacity | Source |
| --- | --- | --- | --- | --- |
| icestorm / firestorm (M1) | 714 / 1024 | 2064 / 2988 | 493 / 1024 | mainline t8103 |
| blizzard / avalanche (M2) | 756 / 1024 | 2424 / 3204 | 571 / 1024 | mainline t8112 |
| sawtooth / everest (M3) | 756 / 1024 | 2748 / 4056 | 512 / 1024 | estimate |
| donan-e / donan-p (M4) | 756 / 1024 | 2892 / 4464 | **489** / 1024 | estimate; clocks from the Mac16,10 ADT dump in newsahi `re/dumps` |

```
$ A1349_SYSFS_ROOT=impl/scx_A1349/tests/topology/fixtures/m4_t8132 \
    impl/scx_A1349/build/scheds/c/scx_A1349 --topology
scx_A1349: max_cap=1024 min_cap=489 sigma=2.094 cost_p=1024 cost_e=489 p_cores=4 e_cores=6 (heterogeneous, dt-compatible)
scx_A1349: tier0 cap=1024 cost=1024 cpus=4
scx_A1349: tier1 cap=489 cost=489 cpus=6
topology: source=dt-compatible online=0-9 (10) smt=off tiers=2 llcs=2
  tier0: cpus=6-9 n=4 cap=1024 sigma=1.000
  tier1: cpus=0-5 n=6 cap=489 sigma=2.094
  note: ESTIMATED sigma: apple,donan-p=1024 apple,donan-e=489 (no capacity-dmips-mhz upstream for these cores), check it or set --cpu-cap
```

`--cpu-cap LIST=CAP[,LIST=CAP]` replaces the estimate. LIST is `N` or `N-M`, several joined by `+`; CAP is 1..1024. CPUs left out keep their detected capacity, for example `--cpu-cap 0-5=520,6-9=1024`. Adding `capacity-dmips-mhz` to the newsahi T8132 device tree would make the kernel report real values and the override unnecessary.

The test suite (`make -C impl/scx_A1349 test-topology`: 13,735 checks, plus a check that `fixtures/` matches `gen_fixtures.py`) covers these fixtures:

- this 265K;
- the i7-1260P (CPPC);
- AMD preferred cores (stays uniform);
- a VM (uniform);
- M1, M4, and the M4 binned 9-core;
- M4 Pro (two P clusters, separate LLC ids);
- three hypothetical M6 variants: one with capacities, one from compatibles and frequency, one from compatibles alone with guessed capacities;
- two core types that cannot be ordered (falls back to uniform);
- Meteor Lake (three tiers).

With `--max-tiers 2` every fixture splits exactly as the old `cap ≥ 0.9 · max` rule did. Wherever the old loader could read capacities (`cpu_capacity`, CPPC, uniform), they are identical.

## The N-tier model

The model's κ ∈ {P, E} becomes κ ∈ {0, …, T−1}, T ≤ 4, with tier 0 the fastest and η_κ the mean capacity of tier κ. With T = 2 the formulas reduce to the previous ones, exactly when each tier has a single capacity, as on the 265K and the i7:

```math
\varphi_\kappa = 2w\,\frac{\eta_\kappa}{\eta_0} - c_\kappa\, l_q,\qquad c_\kappa = c_0\,\frac{\eta_\kappa}{\eta_0},\qquad m_\kappa(l) = \Big\lceil l\,\frac{\eta_0}{\eta_\kappa}\Big\rceil
```

Each tier has its own auction DSQ, its own \bar W_κ and its own VCG single-slot payment.

- **Routing:** κ* = argmax_κ φ_κ over the tiers the task may run on, with ties going to the faster tier. With the auto-derived costs, φ_κ ≈ (η_κ/η_0)·φ_0, so routing is a sign test: φ > 0 goes to tier 0, φ < 0 to the slowest tier, and an exact 0 ties and stays on tier 0.
- **Middle tiers:** they get work through three paths:
  - **spill:** when the chosen tier has at least as many queued tasks as CPUs, a tier that is not the slowest (in practice tier 0) overflows into the first slower tier with relative headroom. With three or more tiers the slowest tier overflows up into the nearest middle tier with headroom, never into tier 0;
  - **idle placement:** wake-ups scan every tier but the slowest, fastest first;
  - **steal:** nearest tier first, faster before slower.
- **M6:** the 2 super cores carry φ > 0 work, the 4 performance cores take its overflow, and the 6 efficiency cores carry φ < 0 work. `--max-tiers 2` falls back to an S | P+E split.

## Interactivity at HZ=250

The revocation of φ ≤ 0 incumbents (`--revoke`, on by default; see the [265K case study](case-study-core-ultra-7-265k.md)) acts at the scheduler tick. At newsahi's `HZ=250`, a waking interactive task can wait up to one 4 ms tick behind a CPU hog, or two if no hog it could displace has run `--revoke-min-us` (1 ms) by the first. At `HZ=1000` the 265K harness rounds measured a p99 of 0.71 ms. Neither bound was measured on Apple hardware. The config fragment switches to `HZ_1000`.

## Validation done on the 265K

Emulation is a logic test only. The cores are Arrow Lake, the cache topology differs, and σ is imposed with `--cpu-cap`.

Each row is one run of an earlier build that already had the final defaults (v9 in `results/adhoc_k265`, which has the first-review fixes; the final v11 adds the re-review fixes). Each run used:

- 2 × nproc hogs with a 12 s probe at 5 ms;
- schbench `-m 2 -t 10` (M4) or `-m 4 -t 40` (M6) for 10 s;
- sysbench `oltp_read_only` with nproc threads for 6 s;
- `hackbench -g 4 -l 10000`.

"New mechanisms off" is `--revoke 0 --fd-dispatch 0 --sync-local 0 --neutral-prior 0`, with `--idle-pick` left at its auto value.

| Layout | Config | Hog probe p99 | schbench RPS | sysbench TPS | hackbench |
| --- | --- | --- | --- | --- | --- |
| M4-like: CPUs 10-19 offline, `0-3=1024,4-9=489` | new defaults | 1.96 ms | 2136 | 32,922 | 1.56 s |
| | new mechanisms off | 133 ms | 1328 | 21,469 | 1.59 s |
| M6-like: 20 CPUs, `0-1=1024,2-7=830,8-19=450` | new defaults | 1.23 ms | 8544 | 59,057 | 0.82 s |
| | new mechanisms off | 133 ms | 7897 | 37,982 | 0.77 s |

In the three-tier run all three tier DSQs carried traffic. `enq_p`, `enq_e` and `enq_t2` count tiers 0, 1 and 2, so `enq_e` is the middle tier here. `spill` fired 212,969 times. With three tiers a spill tries the middle tier first, but the counter does not record where it went. The scheduler stayed attached through every phase. The raw output is in `results/adhoc_k265/raw_outputs.md` (L1271).

The final tree's arm64 BPF object builds against the scx tree's arm64 `vmlinux.h`. `make arm64-check` reports 13 struct_ops programs, and `topology.c` passes an aarch64 `-Wall -Wextra -Werror -fsyntax-only` check when `ARM64_SYSROOT` points at an aarch64 sysroot (`results/adhoc_k265/logs/arm64-check-final.log`). The loader was not cross-linked, because the build host has no aarch64 libbpf.

**Emulation caveat.** schbench sizes its per-CPU lock array by `get_nprocs()` but indexes it by `sched_getcpu()`. With CPUs offlined from the middle of the id range, it spins on out-of-bounds "locks" and never stops, under every scheduler including the kernel default. The M4 emulation above therefore offlines CPUs 10-19 and imposes the 4+6 split with `--cpu-cap`. Apple CPUs cannot be offlined (spin-table), so this does not affect real hardware.

## Open items

- Measure the real `cpu_capacity` ratio on M4 (for example single-thread loops pinned to cpu0 and cpu6) and either add `capacity-dmips-mhz` to the newsahi DT or replace the estimate in `topology.c`.
- Once newsahi has cpufreq for T8132, compare `--cpuperf util` and `max` against EEVDF under schedutil.
- A sweep on Apple hardware. The knob defaults were tuned on Intel (σ 1.28-1.77); Apple's σ is about 2.1.
- M4 Pro and Max have two P clusters behind one tier DSQ. Steal and spill do not prefer the same cluster yet.
- M6: no Linux, no device tree, no clocks. The three-tier path is tested only on synthetic and emulated layouts.
