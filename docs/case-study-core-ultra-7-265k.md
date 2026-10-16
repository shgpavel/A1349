# Case study: Core Ultra 7 265K

Pavel Shago · 2026-10-16

## Results

scx_A1349 with this work ("A1349 new") against scx_A1349 at `2be151e`, the version on `main` before it ("A1349 @2be151e"), and EEVDF, the kernel default, on an 8P+12E Arrow Lake desktop. All numbers come from quiet-gated runs on Oct 14-16: the N = 6 suite (`results/20261014_163808`), 10 more stress rounds and 5 overload rounds.

**Score against EEVDF** (per level: geometric mean of five metric ratios; overall: geometric mean of the three levels; > 1 is better):

| | Light | Moderate | Stress | Overall |
| --- | --- | --- | --- | --- |
| A1349 @2be151e | 1.005 | 1.385 | 1.758 | 1.347 |
| **A1349 new** | 1.036 | 1.437 | 1.938 | **1.424** |
| A1349 new (5 ms sync) | 1.050 | 1.437 | 1.969 | 1.438 |

![Ratios vs EEVDF per level, A1349 @2be151e and A1349 new](img/k265-final-ratios.png)

The chart shows the five scored metrics and the level score of the final suite for A1349 @2be151e and A1349 new. The table below adds the overload probe, migrations and the stress tail. "5 ms sync" is A1349 new with `--sync-wait-us 5000`: it scores slightly higher, but in dev runs it raised the max sysbench transaction latency from 3.5 ms to 10.5 ms (Finding 2), so 1 ms stays the default.

| | A1349 new | A1349 @2be151e | EEVDF |
| --- | --- | --- | --- |
| sysbench TPS, light / moderate / stress (mean of 6) | 4,870 / 19,145 / 67,415 | 4,143 / 16,445 / 41,455 | 4,213 / 16,724 / 70,109 |
| Wake-up p99 behind 40 CPU hogs (median of 5 rounds) | 0.71 ms | 105 ms | 0.053 ms |
| Stress sysbench migrations/s (median of 6) | 3,181 | 1,073,212 | 1 |
| Stress runs with a bimodal request-p99 tail (the i7's "bad mode"), of 16 | 0 | 0 | – |

- **Better than A1349 @2be151e:** sysbench TPS 1.18× light, 1.16× moderate and 1.63× stress; wake-up p99 behind CPU hogs 148× lower (0.71 against 105 ms); 337× fewer migrations in stress sysbench.
- **Costs against A1349 @2be151e:** light hackbench is 1% slower, and stress energy is 4% higher while completing 63% more sysbench transactions.
- **Unchanged:** schbench at moderate and stress, where A1349 @2be151e already beat EEVDF: 1.66-1.67× the requests, request p99 3.1× better at moderate and 22× at stress.
- **Still worse than EEVDF:** schbench wakeup p99 under load (0.94× moderate, 0.79× stress); wake-ups behind CPU hogs, 0.71 ms against 0.053 ms at p99 and 8.7-15.1 ms against 2.7-3.3 ms at worst, during the hogs' start-up; package power 7-8% higher under load; small losses in stress sysbench TPS (0.96×) and stress hackbench (0.97×).

In short, A1349 new is the better choice over EEVDF for request-serving servers, and for OLTP-style servers below saturation (at 20 clients on 20 CPUs it is 4% behind EEVDF), and the worse one for latency-critical wake-ups, fair sharing between tenants and power-capped machines; see [Conclusions](#conclusions). The full new-against-old table is in [A1349 new against A1349 @2be151e](#a1349-new-against-a1349-2be151e).

## What was wrong in A1349 @2be151e

On this machine A1349 @2be151e had three problems that the i7-1260P study either did not test or left open:

- **Interactive wake-ups behind CPU hogs:** p99 103-119 ms over five 60 s rounds, against 0.053 ms for EEVDF.
- **Stress sysbench:** 0.59× of EEVDF. About 88% of enqueues fall below the budget floor into one global STARVED FIFO, and tasks migrate about a million times a second during stress sysbench (a system-wide count), against single digits under EEVDF.
- **Light-load placement:** A1349 @2be151e picks prev_cpu if it is an idle P CPU, else the lowest-numbered idle P CPU, and reaches WAKE_SYNC handling only when no P CPU is idle.

Four changes, all inside the auction model, address these in A1349 new:

1. revocation of φ ≤ 0 allocations;
2. free-disposal dispatch across tiers;
3. a bounded sync handoff;
4. a neutral new-task prior.

`--idle-pick core` also becomes the default on non-SMT machines. The same work generalises the model from two to up to four capacity tiers and makes the loader detect Apple P/E clusters; see [apple-m4-m6.md](apple-m4-m6.md).

## Hardware & setup

| Item | Value |
| --- | --- |
| CPU | Intel Core Ultra 7 265K (Arrow Lake-S): 8 P-cores (CPUs 0-7, Lion Cove) + 12 E-cores (CPUs 8-19, Skymont), no SMT |
| Caches | P: private 3 MiB L2; E: 4-core modules with a shared 4 MiB L2 (8-11, 12-15, 16-19); one 30 MiB L3 over all 20 CPUs |
| `cpu_capacity` | P 1024, E 800 (σ = 1.28): read directly, the CPPC fallback is not needed |
| Max frequency | P 5.4 GHz, E 4.8 GHz |
| Memory | 31 GiB |
| Kernel | Arch 7.3.0-rc6-1, PREEMPT_DYNAMIC + PREEMPT_LAZY, HZ = 1000, `intel_idle` |
| Power | intel_pstate active, `powersave` governor, EPP `balance_performance`, RAPL PL1 = PL2 = 400 W |
| Toolchain | clang 23.1.1, bpftool, sysbench 1.0.20 (pgsql), PostgreSQL 18.6, hackbench (rt-tests 2.11), schbench (submodule) |
| Schedulers | EEVDF: the kernel default fair class (label `default` in `results/`); A1349 @2be151e: scx_A1349 at `2be151e` (`stock`); A1349 new: scx_A1349 with this work (`A1349`, sha256 `06d327af…`) |

Workload sizing from `benchmarks/collect.py` for 20 CPUs:

| Level | hackbench args | sysbench oltp_read_only threads | schbench -m × -t |
| --- | --- | --- | --- |
| light | `-l 10000` | 1 | 1 × 5 |
| moderate | `-g 4 -l 120000` | 4 | 2 × 20 |
| stress | `-g 10 -l 50000` | 20 | 4 × 40 |

Differences from the i7-1260P that matter:

- **E-majority:** 12 E-cores against 8 P-cores. The E cluster is the bigger one, so the P → E spill and E → P steal paths carry real load.
- **Strong E-cores:** σ = 1.28 here against 1.77 on the i7, and each 4-core E module has 4 MiB of shared L2 against 2 MiB.
- **No SMT:** `cpu_capacity` is populated, and the kernel's idle picker has no sibling logic.

## Finding 1: interactive tasks wait behind CPU hogs

**Test.** 40 busy-loop hogs (2 × nproc, each sleeps 0.3 s once at start) and one probe that sleeps 5 ms and records how late it wakes (`results/adhoc_k265/scripts/probe.py`, `hog.sh`). These are ad-hoc single runs with other sessions' load present (`results/adhoc_k265/raw_outputs.md`, `logs/ab1.log` lines 1 and 12, `logs/v11_probe_schbench_and_stageE.log`). The harness repeat with `benchmarks/overload.py` is under "Harness rounds" below.

| Scheduler | p50 | p99 | max |
| --- | --- | --- | --- |
| EEVDF | 0.05 ms | 0.15 ms | 2.8 ms |
| A1349 @2be151e (three runs) | 13-21 ms | 119-150 ms | 129-151 ms |

**Mechanism.** Traced in the code and in the kernel's sched_ext core:

1. Nothing in A1349 @2be151e preempts a running task. It never uses `SCX_ENQ_PREEMPT` or `SCX_KICK_PREEMPT` and has no `ops.tick`. A waking task waits until some CPU's slice ends.
2. Hogs have φ < 0 and go to the E DSQ with a 30 ms slice, which they keep when P-cores steal them. E-cores never look at the P DSQ while their own DSQ is non-empty, so a φ > 0 probe can only be served by the 8 P-cores, at their slice boundaries.
3. The budget binds only φ > 0 tasks: a winner pays its runner-up's φ, and a hog behind a hog pays ≤ 0. Sleep earns `sleep_ns · w / 6e6`, which is 83 per 5 ms sleep against 200 per contested win. The probe drains its budget and falls below the floor into STARVED.
4. STARVED is served only after its 100 ms age bound, because the tier DSQs never empty under load. That is the 100-150 ms tail.

Two no-rebuild proxies on A1349 @2be151e confirmed this. `--slice-e-pct 10` (2 ms hog slices) brought the probe to p99 1.0 ms. `--starved-wait 1` cut the tail from 150 ms to 57 ms, while the p50 stayed at 20 ms.

**Fix.** These stay inside the model; a φ ≤ 0 allocation adds no welfare (free disposal):

- **Revocation** (`--revoke`): at the tick, a running task loses the rest of its slice when three things hold. Its live φ on this tier is ≤ 0. It has run at least `--revoke-min-us` (1 ms) since it was last put on the CPU. And a φ > 0 bid that this CPU may run is waiting: one of the first eight φ > 0 entries of its own tier DSQ, or, with `--fd-dispatch`, of another tier DSQ or among the first four STARVED entries. That bid's VCG price against it is ≤ 0. Three guards apply:
  - φ > 0 tasks are never revoked, so contracts between positive bidders stay atomic;
  - a task that is short by its burst history is revocable only after `--revoke-hog-us` of live burst (default two quanta, 40 ms);
  - a waiting bid is claimed by CAS for at most one revocation per 2 × `--revoke-min-us` until it runs, and a task served by the STARVED age bound keeps its slice.
- **Free-disposal dispatch** (`--fd-dispatch`): a CPU whose own tier DSQ head is not a φ > 0 bid it may run serves another bid first: only the STARVED age bound runs earlier, and the bid goes before the incumbent's continuation and before any other φ ≤ 0 work. That bid is either the φ > 0 head of another tier DSQ (nearest tier first, faster before slower) or a φ > 0 entry among the first four in STARVED. Neither path runs an auction or charges a budget. Against φ ≤ 0 rivals the bid's VCG payment is ≤ 0, so it can always pay (Proposition 1).
- **Neutral prior** (`--neutral-prior`): tasks entering sched_ext start with length 0 instead of one quantum. Without it, fresh threads are φ < 0 for about six bursts and become revocable. In dev stage B this caused a lock-holder convoy in stress schbench (RPS 0.13×, request p99 4.5 s): schbench workers busy-spin on a per-CPU `pthread_mutex_trylock`, and revoking a lock holder makes every later worker spin.

| Probe, ad-hoc dev runs | Duration | p50 | p99 | max |
| --- | --- | --- | --- | --- |
| A1349 @2be151e | 25 s | 13.0 ms | 119 ms | 129 ms |
| new build, all new switches off (v1) | 25 s | 14.0 ms | 120 ms | 143 ms |
| v1 `--revoke 1` | 25 s | 1.0 ms | 2.0 ms | 103 ms |
| v1 `--revoke 1 --fd-dispatch 1` | 25 s | 1.0 ms | 2.0 ms | 3.0 ms |
| A1349 new (v11) | 20 s | 0.99 ms | 1.01 ms | 3.0 ms |

The 1 ms floor is the tick, where revocation runs. The probe sleeps relative to its own wake-up, so it can phase-lock to the tick: in the v11 run at a 5 ms period it waited almost a whole tick (p50 0.99 ms). The harness rounds use 5.3 ms, which moves the lock instead of breaking it. With the 50 µs timer slack the timer fires 5.35 ms after the sleep starts, about 0.35 ms after a tick, and the probe oversleeps 0.70 ms in all, a 6.0 ms cycle. After the hogs' start-up the bound is one tick plus the slack. On a `HZ=250` kernel it would be one 4 ms tick, or two if no hog has run `--revoke-min-us` by the first; this was not measured.

**Harness rounds** (`results/overload_k265`). The same test with `benchmarks/overload.py`: 40 hogs, a 5.3 ms probe period, 60 s, 5 rounds with the three schedulers in a fresh random order every round, each behind the quiet gate. Foreign load during the runs was at most 0.011 CPUs. Ranges over the 5 rounds:

| Scheduler | Probes in 60 s | p50 | p99 | p99.9 | max |
| --- | --- | --- | --- | --- | --- |
| EEVDF | 11,195-11,205 | 0.051 ms | 0.052-0.053 ms | 2.2-2.6 ms | 2.7-3.3 ms |
| A1349 @2be151e | 2,307-5,144 | 3.7-11.7 ms | 103-119 ms | 111-128 ms | 120-129 ms |
| A1349 new | 10,002-10,004 | 0.700 ms | 0.708 ms | 0.72 ms | 8.7-15.1 ms |

- EEVDF's p50 of 51 µs is the 50 µs timer slack, so it adds almost no scheduling delay. Its p99.9 is 2.2-2.6 ms in every round.
- A1349 new waits out the tick phase, 0.70 ms, on nearly every wake. Its max falls in the first 5 s window of every round, which holds the start of the 40 hogs. After that window its max is 0.74-1.05 ms, so its p99.9 and its later max are below EEVDF's, while its overall max is above it.
- Each late wake under A1349 @2be151e delays the next sleep, so it completes only 2,307-5,144 probes.
- A1349 new revoked 18,375-18,733 times per round and served 5,350-5,734 bids by free-disposal dispatch, and the STARVED age bound never fired. Under A1349 @2be151e it fired 124-278 times per round.

The ad-hoc runs, taken with other sessions' load present, agree on the tails: A1349 @2be151e p99 103-119 ms here against 119-150 ms there, and A1349 new 0.71 ms against 1.01 ms at the 5 ms period. EEVDF's p99 was 0.15 ms there.

## Finding 2: sysbench under stress, one global FIFO

**Symptom.** Stress sysbench (20 clients, 20 PostgreSQL backends) reached 0.55-0.62× of EEVDF in the dev stages, and 0.59× in the final suite.

**Mechanism.** Any sleep under 60 µs earns exactly 0 budget (integer truncation), while every contested win costs 200. The sysbench and PostgreSQL threads therefore sit below the starve floor almost permanently. In a 5 s stress-sysbench window of stage A, 88% of enqueues went to STARVED, about 1M/s. Phase 3 serves STARVED FIFO to whichever CPU dispatches, so nearly every wake-up migrates. From the final suite's CSV columns (migrations from `sched_latency`, context switches from `/proc/stat`), stress sysbench phase, median of 6 runs:

| | TPS | migrations/s | context switches per transaction |
| --- | --- | --- | --- |
| EEVDF | 70,042 | 1 | 30.3 |
| A1349 @2be151e | 41,481 | 1,073,212 | 29.8 |
| A1349 new | 67,407 | 3,181 | 32.0 |

Several knobs did not help. On A1349 @2be151e, removing the budget (`--budget-mul 100000 --starve-floor 0`) gave 25k TPS against 34k, and a 3 ms slice gave 34k. An equal-φ locality tie-break in the DSQs (`--tie-k`, on v1) dropped from 25k to 19k. The lever is placement.

**Fix: bounded sync handoff** (`--sync-local`). On a WAKE_SYNC wake-up with no idle CPU, the wakee goes to the waker CPU's local DSQ, provided that DSQ is empty and the wakee may run there. The waker's remaining slice is capped to `--sync-wait-us` (1 ms). This applies only while the auction is uncontested in time: the head of every tier DSQ, and the head of STARVED (its oldest entry), must have waited no longer than that bound. That is the same argument the existing wake-up pin uses: an uncontested lone winner pays (1 − δ^m)·W̄ ≈ 0. The waker must be a running sched_ext task that is not exiting, so RT and exiting wakers never hand off. When `--sync-local` is on, the same waker cap also applies, without the uncontested test, when the kernel's own WAKE_SYNC shortcut places the wakee on the waker's CPU.

| Stress sysbench, ad-hoc dev runs (8 s) | TPS | max transaction latency |
| --- | --- | --- |
| A1349 @2be151e, no handoff | 33-38k | – |
| bound 200 µs | 47.8k | 2.7 ms |
| bound 1 ms (default) | 54.8k | 3.5 ms |
| bound 5 ms | 61.6k | 10.5 ms |
| unbounded (dev build v3: no `uncontested()` test, no waker cap) | 68.8k | **577 ms** |

The unbounded handoff beats EEVDF, but it starves everything queued: CPUs feed themselves from their local DSQs, `ops.dispatch` almost never runs, and queued tasks wait for the 500 ms tier age bound (`demote = 308` in 8 s). The bound is what keeps it safe. The i7 study measured the same budget pattern (half or more of all enqueues below the starve floor) but did not connect it to sysbench.

## Finding 3: light-load placement

`--idle-pick core` was opt-in because on the SMT i7 it cost light wakeup p99 (81 → 111 µs). It calls `scx_bpf_select_cpu_and()` on each tier but the slowest, fastest first, then on all allowed CPUs, honouring WAKE_SYNC, prev_cpu and SMT. On this non-SMT part, in dev stages A-C, it gave +16-19% light and +31-40% moderate sysbench against EEVDF, with no light wakeup cost. It is now the default when SMT is inactive (`smt/active` missing or 0) and stays `pscan` on SMT machines, so the i7's recommendation is unchanged.

## Method

**Dev stages** (`benchmarks/tune.py`) ran 3 short rounds (stage E: 2) of sysbench 6 s, schbench 12 s and a 2 s cooldown per level, with every config interleaved against EEVDF in a fresh random order. Foreign load from other sessions was present: stage C saw 0.05-5.2 CPUs and stage E 1.4-9.8; A and B recorded none. The stages were used only to choose between variants. In stage E the same binary and flags ran under two labels, and their per-level scores differed by up to 0.20, with one metric 2.5× apart (light wakeup p99 185 vs 459 µs), so stage scores rank nothing finer than that.

| Stage | Config | Light | Moderate | Stress | Overall |
| --- | --- | --- | --- | --- | --- |
| B | A1349 @2be151e | 0.96 | 1.62 | 1.44 | 1.31 |
| B | new build, all new switches off | 0.96 | 1.78 | 1.56 | 1.39 |
| B | revoke + fd (old prior) | 0.97 | 1.82 | **0.32** | 0.83 |
| B | sync 1 ms | 0.98 | 1.60 | 1.73 | 1.39 |
| C | A1349 @2be151e | 1.00 | 1.43 | 1.85 | 1.39 |
| C | revoke + fd + neutral prior | 1.00 | 1.57 | 1.69 | 1.38 |
| C | + sync 1 ms | 1.00 | 1.61 | 2.05 | 1.49 |
| C | + sync 1 ms + idle-pick core | 1.04 | 1.66 | 2.01 | 1.52 |
| C | + sync 5 ms + idle-pick core | 1.06 | 1.66 | 2.11 | 1.55 |

Revocation, free-disposal dispatch and the neutral prior alone cut stress sysbench to 0.40-0.41×, with migrations per transaction unchanged (25.4-25.9 against 24.6-26.1 for A1349 @2be151e in stages B and C). The sync handoff is what restores it.

**Final campaign** (`run_suite.py --runs 6 --seed 1349`, N = 6 as in the thesis):

- full-length phases: sysbench 10 s, schbench 30 s, 3 s cooldowns;
- levels and scheduler order randomised per run;
- the harness in its own systemd scope;
- the quiet gate (`--quiet-gate --quiet-cpu 0.3 --quiet-window 20 --quiet-timeout 0`) waits, with no timeout, before every scheduler's measurement in every run, until foreign CPU has stayed under 0.3 CPUs for 20 s.

Each measurement's `meta.json` records the foreign CPU it actually saw. All 72 gates passed. In-run contamination had a median of 0.07 CPUs, and 3 of 72 runs exceeded 0.3: moderate run03 of A1349 new at 1.56, and light run04 and run06 of EEVDF at 0.34 and 0.43. Only the first is visible, as the lowest moderate A1349 new RPS (−2%). Re-deriving the order from seed 1349 matches the run start times in 18 of 18 plan items. Schedulers:

- EEVDF (`default`);
- A1349 @2be151e (`stock`);
- A1349 new (`A1349`);
- A1349 new with `--sync-wait-us 5000`, "A1349 new (5 ms sync)" (`A1349_s5`).

The stress tail and the overload rounds followed the suite behind the same gate. Tail round 1 ran on Oct 14. Round 2's EEVDF run then waited 9.5 hours for the gate and exited with rc=120 and no data, probably because the disk had filled up: the journal shows `No space left on device` at 01:39 and 02:33 that night, and 120 is Python's exit code for a failed flush at exit. After a reboot on Oct 16, `tune.py --resume` kept round 1 and re-ran rounds 2-10 in the same seeded order, and the overload rounds followed (`results/adhoc_k265/scripts/campaign_resume.sh`). All 30 tail runs and 15 overload runs completed.

## Final suite per level

`results/20261014_163808`; means of 6 runs (95% CIs in the `summarize.py` output). Each cell is A1349 new / EEVDF, then the ratio oriented so > 1 favours A1349 new. The last two columns give the same ratio for A1349 new (5 ms sync) and for A1349 @2be151e. Power and energy are RAPL package figures over the workload phases. They are not part of the score.

**Light**

| Metric | A1349 new / EEVDF | 5 ms sync | A1349 @2be151e |
| --- | --- | --- | --- |
| hackbench time (s) | 1.82 / 1.79 (0.98) | 1.05 | 1.00 |
| sysbench TPS | 4,870 / 4,213 (1.16) | 1.16 | 0.98 |
| schbench avg RPS | 587 / 592 (0.99) | 0.99 | 0.99 |
| schbench request p99 | 8.47 / 8.46 ms (1.00) | 1.00 | 1.00 |
| schbench wakeup p99 | 170 / 180 µs (1.06) | 1.06 | 1.06 |
| avg power | 60.6 / 62.1 W | | |
| **Level score** | **1.036** | 1.050 | 1.005 |

**Moderate**

| Metric | A1349 new / EEVDF | 5 ms sync | A1349 @2be151e |
| --- | --- | --- | --- |
| hackbench time (s) | 8.60 / 9.59 (1.12) | 1.12 | 1.08 |
| sysbench TPS | 19,145 / 16,724 (1.14) | 1.14 | 0.98 |
| schbench avg RPS | 8,570 / 5,142 (1.67) | 1.67 | 1.67 |
| schbench request p99 | 10.86 / 33.30 ms (3.07) | 3.07 | 3.07 |
| schbench wakeup p99 | 3.10 / 2.91 ms (0.94) | 0.94 | 0.94 |
| avg power | 163.2 / 150.7 W | | |
| **Level score** | **1.437** | 1.437 | 1.385 |

**Stress**

| Metric | A1349 new / EEVDF | 5 ms sync | A1349 @2be151e |
| --- | --- | --- | --- |
| hackbench time (s) | 9.12 / 8.82 (0.97) | 1.04 | 0.98 |
| sysbench TPS | 67,415 / 70,109 (0.96) | 0.97 | 0.59 |
| schbench avg RPS | 8,624 / 5,201 (1.66) | 1.66 | 1.66 |
| schbench request p99 | 23.5 / 528.1 ms (22.4) | 22.4 | 22.0 |
| schbench wakeup p99 | 16.7 / 13.2 ms (0.79) | 0.79 | 0.79 |
| avg power | 196.2 / 183.3 W | | |
| **Level score** | **1.938** | 1.969 | 1.758 |

| | Light | Moderate | Stress | Overall |
| --- | --- | --- | --- | --- |
| A1349 @2be151e | 1.005 | 1.385 | 1.758 | 1.347 |
| A1349 new | 1.036 | 1.437 | 1.938 | **1.424** |
| A1349 new (5 ms sync) | 1.050 | 1.437 | 1.969 | **1.438** |

[A1349 new against A1349 @2be151e](#a1349-new-against-a1349-2be151e) below compares the two versions directly. **A1349 new (5 ms sync) against A1349 new:** hackbench is 1.07× better at light and 1.08× at stress, stress sysbench is +1% and stress energy is 1% lower (9.90 vs 9.99 kJ); the rest overlaps.

**No bad mode.** The i7's bimodal stress tail did not appear. All 18 sched_ext stress request p99 values lie between 23.3 and 24.2 ms, max/min over 6 runs is ≤ 1.02 for request p99 and sysbench TPS and ≤ 1.04 for wakeup p99, against 1.09 for EEVDF's request p99 (502-546 ms).

**Stress tail** (`results/tune/k265_F_tail`). Ten more full-length stress rounds, with the same phases and quiet gate and EEVDF, A1349 @2be151e and A1349 new in a fresh random order each round, bring the count to 16 stress runs per scheduler. None of them is in a bad mode. Ranges over all 16:

| Scheduler | sysbench TPS | schbench avg RPS | schbench request p99 | schbench wakeup p99 |
| --- | --- | --- | --- | --- |
| EEVDF | 69.9k-70.5k | 4,586-5,926 | 491-564 ms | 12.8-13.7 ms |
| A1349 @2be151e | 39.9k-42.0k | 8,549-8,657 | 23.0-24.2 ms | 15.8-17.1 ms |
| A1349 new | 67.0k-68.5k | 8,602-8,659 | 22.9-23.8 ms | 16.0-17.1 ms |

Zero bad runs in 16 puts the bad-mode rate below 17% at 95% confidence (one-sided), against 39% from the suite's 6 runs alone. The tail's stress scores, from the per-metric medians of its 10 rounds (1.919 for A1349 new, 1.744 for A1349 @2be151e), match the suite's 1.938 and 1.758. One ratio moved. EEVDF's stress RPS was higher in the tail (median 5,733 against 5,185 in the suite) while A1349 new's was not (8,656 against 8,630), so A1349 new's RPS ratio there is 1.51× instead of 1.66×. Tail rounds 2-10 ran in a fresh boot at a median of 0.004 CPUs of foreign load, against about 0.07 during the suite, and every scheduler's median stress TPS was 0.5-1.1% higher there. A1349 @2be151e's low of 39.9k is tail round 1, at 0.29 CPUs of foreign load; its rounds 2-10 ran at 41.7k-42.0k.

## Where A1349 new wins and loses against EEVDF

Against EEVDF, means of 6 runs. Verdict: Win/Loss if the 95% CIs do not overlap and the ratio is ≥ 1.05 or ≤ 0.95; small if the CIs separate within 0.95-1.05; neutral if they overlap.

| Level | Metric | A1349 new | A1349 @2be151e | Verdict |
| --- | --- | --- | --- | --- |
| stress | schbench request p99 | 22.4× | 22.0× | Win (23.5 vs 528 ms) |
| moderate | schbench request p99 | 3.07× | 3.07× | Win |
| moderate | schbench avg RPS | 1.67× | 1.67× | Win |
| stress | schbench avg RPS | 1.66× | 1.66× | Win |
| light | sysbench TPS | 1.16× | 0.98× | Win, new |
| moderate | sysbench TPS | 1.14× | 0.98× | Win, new |
| moderate | hackbench time | 1.12× | 1.08× | Win |
| light | schbench wakeup p99 | 1.06× | 1.06× | Win (170 vs 180 µs) |
| light | schbench request p99, hackbench | 1.00×, 0.98× | 1.00× | Neutral |
| light | schbench avg RPS | 0.99× | 0.99× | Small loss |
| stress | hackbench time | 0.97× | 0.98× | Small loss (5 ms sync: 1.04×) |
| stress | sysbench TPS | 0.96× | 0.59× | Small loss (was a large one) |
| moderate | schbench wakeup p99 | 0.94× | 0.94× | Loss (3.10 vs 2.91 ms) |
| stress | schbench wakeup p99 | 0.79× | 0.79× | Loss (16.7 vs 13.2 ms) |
| overload | probe p99, p99.9, max | 0.075×, 3.6×, 0.32× | 0.0005×, 0.022×, 0.023× | Loss, win, loss; not scored (medians of 5 rounds, ranges do not overlap) |
| moderate, stress | average power | 0.92×, 0.93× | 0.91×, 0.98× | Loss, not scored (per-run means) |

The remaining wakeup-tail loss under load is FIFO rotation among equal-φ schbench workers (160 workers on 20 CPUs at stress). This work does not touch it: revocation never preempts between φ > 0 tasks. That rule is deliberate, because schbench's busy-spinning per-CPU lock punishes preempting a positive holder.

## Fairness: A1349 is not proportional-share

One nice-0 CPU hog among 160 φ > 0 schbench workers on 20 CPUs got 1.82 s of CPU in 14 s under EEVDF, close to an even split (280 CPU·s over 165 threads is about 1.7 s). Under the new code (dev builds v8 and v9) it got 0.34-0.37 s. A1349 @2be151e was not measured. A φ ≤ 0 task loses every auction against positive bids, so it runs only through the 500 ms tier age bound plus the STARVED bound. That is the liveness backstop, not a share. Unlike in the i7 runs, the tier age bound does fire here under A1349 new (`demote` 2-15 per light or moderate run; 0 in every A1349 @2be151e run). Nice values act through φ, where the value term 2w is set against 1024 per quantum of length, and through the budget size (B_max = 16w), not as proportional CPU shares. A1349 implements no `ops.cgroup_*`, so cgroup `cpu.weight` is ignored.

## A1349 new against A1349 @2be151e

Ratios oriented so > 1 favours A1349 new. Suite rows are means of 6 runs, with the same verdict rule as the table against EEVDF: Win/Loss needs non-overlapping 95% CIs and a ratio ≥ 1.05 or ≤ 0.95, small means the CIs separate within 0.95-1.05, neutral means they overlap.

| Metric | Light | Moderate | Stress | Verdict |
| --- | --- | --- | --- | --- |
| sysbench TPS (PostgreSQL OLTP) | 1.18× | 1.16× | 1.63× | Win at every level |
| hackbench time | 0.99× | 1.03× | 0.98× | Small loss at light (25 ms), small win at moderate, neutral at stress |
| schbench avg RPS | 1.00× | 1.00× | 1.00× | Neutral |
| schbench request p99 | 1.00× | 1.00× | 1.02× | Neutral, small win at stress |
| schbench wakeup p99 | 1.00× | 1.00× | 1.00× | Neutral |
| schbench wakeup p99.9 | 1.00× | 0.98× | 0.89× | Neutral (the stress CIs just overlap) |
| energy over the level | 1.01× | 1.02× | 0.96× | Neutral at light, small win at moderate, small loss at stress |
| level score against EEVDF | 1.036 vs 1.005 | 1.437 vs 1.385 | 1.938 vs 1.758 | Overall 1.424 vs 1.347 |

The other measurements:

| Test | A1349 new | A1349 @2be151e | Verdict |
| --- | --- | --- | --- |
| Probe behind 40 CPU hogs, p99 (medians of 5 rounds) | 0.71 ms | 105 ms | Win, 148× (EEVDF: 0.053 ms) |
| Same probe, p99.9 and max | 0.72 ms, 8.7 ms | 119 ms, 121 ms | Win, 165× and 14× |
| Probes completed in 60 s | 10,003 | 3,946 | Win (EEVDF: 11,199) |
| Stress sysbench migrations/s (median of 6) | 3,181 | 1,073,212 | 337× fewer (EEVDF: 1) |
| Stress tail, 16 runs each | no bad mode, 67.0k-68.5k TPS | no bad mode, 39.9k-42.0k TPS | Both stable |
| CPU share of one hog among 160 schbench workers | 0.34-0.37 s of 14 s | not measured | Unknown (EEVDF: 1.82 s) |

Against its own old version, A1349 new is 1% slower on light hackbench and uses 4% more energy at stress, while completing 63% more stress sysbench transactions.

## Conclusions

The data comes from synthetic benchmarks (hackbench, sysbench `oltp_read_only` against PostgreSQL, schbench) on one hybrid desktop. "Server" below means these workload shapes, not a measured production service.

A1349 new suits:

- **Throughput servers with many short request-handling threads.** This is where A1349 beats EEVDF most, in both versions. schbench, a request/worker model, serves 1.66-1.67× the requests with a 3.1× (moderate) to 22× (stress) better request p99. PostgreSQL OLTP is where the new version moved: from 0.98×, 0.98× and 0.59× of EEVDF at light, moderate and stress to 1.16×, 1.14× and 0.96×.
- **Machines that run CPU hogs next to interactive work**, for example a CPU-bound batch job next to a shell. A1349 @2be151e stalled such wake-ups for 100 ms and more at p99. A1349 new keeps them within about one tick once the hogs are running, p99 0.71 ms.

It suits less well than EEVDF:

- **Latency-critical wake-ups** such as audio, input handling or control loops. Wakeup p99 under load is 0.94× (moderate) and 0.79× (stress) of EEVDF, and behind CPU hogs it is 0.71 ms against 0.053 ms. Revocation is tick-bound, so on a `HZ=250` kernel such as the stock newsahi Asahi kernel (the fragment in [newsahi-sched_ext.config](newsahi-sched_ext.config) switches it to `HZ=1000`) the bound grows to one or two 4 ms ticks.
- **Fair sharing between tenants or batch jobs.** A1349 is not proportional-share: a CPU hog among positive bidders got about a fifth of an even share (ad-hoc runs of dev builds v8 and v9), and cgroup `cpu.weight` is ignored. It does not suit container hosts or anything that relies on CPU weights or quotas.
- **Power-capped machines.** Package power is 7-8% higher than EEVDF's under load. The sysbench and schbench phases have a fixed length and A1349 new completes more work in them, so energy per unit of work was not measured.

## Review

The two scheduler review passes used independent agents and a refuting verifier per lens; the harness and topology changes each had one independent reviewer, which also applied the fixes.

- **First pass:** a five-lens review (BPF semantics, liveness, HEAD equivalence, N-tier, loader/build) confirmed 20 findings, about 13 of them distinct, and all were fixed:
  - a head pinned to a busy CPU disabled the auction for the rest of its tier;
  - revocation could cut short the liveness slice of a STARVED-served task;
  - every CPU revoked for the same single bid;
  - the sync handoff also ran behind RT or exiting wakers.
- **Re-review of those fixes:** 3 medium and 10 low findings, all fixed: an `aged` flag race, the kernel WAKE_SYNC shortcut bypassing the waker cap, one claim per tick, and others.
- **Harness and topology reviewers:** they fixed hog cleanup on SIGKILL, atomic staging of stage binaries, and unsafe paths in the fixture generator.
- **Final pass on this document:** every number was re-derived from `results/` and from the code.

## Caveats

- **schbench and sparse CPU ids:** schbench sizes its per-CPU lock array by online CPUs but indexes it by CPU id. With CPUs offlined from the middle of the range it livelocks under every scheduler, including EEVDF, so CPU-offlining emulations must keep the online ids contiguous.
- **Not re-run on the i7-1260P:** revocation, free-disposal dispatch, the neutral prior and the sync handoff are on by default there too, but its case study describes `09fb5cf`. The new `--quantum-us` separates the φ length quantum and the wait-bound unit from `--slice-us`. They default to the same value, so the i7 flag table keeps its meaning.
- **No re-sweep of the old knobs:** the knobs the i7 study swept (slice, budget, waits) were not swept again here.
- **One machine:** one desktop, AC power, `balance_performance`. The suite and tail round 1 ran in one boot, tail rounds 2-10 and the overload rounds in the next.

## Reproduce / artifacts

The `results/` and `plots/` paths are gitignored and exist only on the benchmark machine.

| Artifact | Path |
| --- | --- |
| Binaries (sha256 in each run's `meta.json`) | `results/bin/scx_A1349-2be151e`, `results/bin/scx_A1349-new` |
| Final suite | `results/20261014_163808`, `plots/20261014_163808` |
| Stress tail, overload | `results/tune/k265_F_tail`, `results/overload_k265` (`summary.json`) |
| Dev stages | `results/tune/k265_A_baseline`, `k265_B_dev`, `k265_C_dev`, `k265_E_v11` |
| Ad-hoc probes, dev builds, raw outputs | `results/adhoc_k265` (see its README) |

```
python3 benchmarks/summarize.py results/20261014_163808 default
python3 benchmarks/summarize.py results/20261014_163808 stock
python3 benchmarks/tune.py k265_C_dev --report
python3 benchmarks/tune.py k265_F_tail --report
python3 -m json.tool results/overload_k265/summary.json
python3 benchmarks/plot_ratio_bars.py docs/img/k265-final-ratios.png --root results/20261014_163808
```
