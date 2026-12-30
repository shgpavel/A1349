# scx_A1349 v3: the aged-bid auction

v3 replaces the auction of v1 and v2 with one rule: **every waiting task has a fixed key, and a CPU takes the smallest one.** The scheduler is 911 lines of C (v1: 3,124), has two scheduling tunables, slice and κ (v1: over 20), and its wait bounds are proved in Lean ([theory/lean](../theory/lean/README.md#v3-spec)).

## The model

A task of weight `w` starts to wait at time `a` with a *handicap* `h`. Its bid at time `t` is how long it has waited, minus the handicap:

```math
b(t) = (t - a) - h = t - k, \qquad k = a + h
```

Every bid grows at the same rate, so the order of two waiting tasks never changes. The highest bid is always the smallest key `k`, and the kernel's sorted queue (DSQ) can hold the auction without ever re-ranking it.

The handicap is the price of CPU time. Work `s` costs

```math
c(s) = \kappa\, s\, \frac{100}{w}, \qquad \kappa = 5
```

- **Wake-up:** the task pays in advance for its predicted next burst: `k = now + c(predicted)`. A burst under 1 ms is free.
- **Requeue** (slice used up, or preempted): the task pays for what it used: `k = k_start + c(used)`, kept between `now` and `now + c(slice)`.

Work is measured in time on the fastest tier, so a slice is the same amount of work on a P-core and an E-core.

**Predicting a burst.** A task often alternates between a tiny burst (send a message) and a long one (do the work), and an average of the two describes neither. v3 keeps two averages, one for bursts that follow a tiny burst and one for bursts that follow a long one, like a one-bit branch predictor.

**Hogs.** A task whose burst, predicted or running, reaches two slices is a hog. A task that has never slept is one after a quarter slice. Two rules apply to hogs:

1. A CPU serves waiting short tasks first, and a short wake-up may preempt a hog.
2. A hog whose key has passed gets a *turn* ahead of the short tasks once every two slices on each CPU, with a quarter slice protected from preemption.

The first rule keeps wake-ups fast under any number of hogs. The second bounds how long a hog waits.

Two slices is not arbitrary. With one slice, schbench under load collapses: a request holds a per-CPU spinlock, and if its thread is preempted, the threads that spin on the lock look like hogs and are preempted too.

## From the model to the code

| Model | Function in `scx_A1349.bpf.c` |
|---|---|
| `c(s)`, 0 for per-CPU kernel threads | `weigh`, `charge` |
| key at wake-up, at requeue | `wake_key`, `requeue_key` |
| start of a stint: `k_start = max(k, now)` | `auction_running` |
| burst prediction | `length`, `auction_quiescent` |
| hog | `is_hog` |
| choice of the task, turns, whether the previous task stays | `auction_dispatch` |
| a short wake-up preempts a hog; a waiting short task ends a hog's slice | `claim_hog`, `auction_tick` |

There are three kinds of queue: one for short tasks, one for hogs, and one per CPU for short tasks that may only run there (mostly kernel threads).

Two shortcuts bypass the queues:

- **Handoff.** On a synchronous wake-up the woken task runs next on the waker's CPU, and the waker keeps at most 1 ms. This stops as soon as a queued task that this CPU could run is 1.5 slices overdue, or if the waker is a hog.
- **Idle CPU.** Otherwise the task goes to an idle CPU. Each tier is tried in turn, fastest first: a whole idle core, then any idle CPU. On the i7-1260P the second thread of a P-core is a better choice than an idle E-core.

All other times derive from the slice `S`: rounding of predictions `S/2`, first slice of a new task `S/4`, hog `2S`, turn period `2S`, protected part of a turn `S/4`, handoff limit `3S/2`.

## What became of the thesis's terms

| Thesis | v3 |
|---|---|
| value minus cost `φ = v − c·l` | the handicap; waiting time takes the place of `v`, and weight sets the price of work |
| budget `B`, refilled over time | `c(slice) − max(k − now, 0)`: the same token bucket, stored as a time (`budget_wait`, `budget_run`) |
| second price | not charged; a task pays for measured work. The winner's lead `k_j − k_i` is still the second-price surplus (`surplus_static`) |
| continuation value `W̄`, discount `δ` | dropped in v2: they cancel when every bid is for one slice |
| E-core routing by `φ` | gone; see idle CPU above |
| STARVED queue, exile, aging scan, spill | gone; the fixed key and the turns bound every wait |

## What is proved

With `m` the number of competing tasks of the same class per CPU, at nice 0 and default settings:

- a short task waits at most about `100 + 45·m` ms;
- a hog waits at most about `100 + 80·m` ms, and always gets a share of the CPU.

The proof assumes how often a CPU calls `ops.dispatch`, which was read off the kernel source. The [Lean README](../theory/lean/README.md#v3-spec) lists every assumption. Typical waits are far shorter than these bounds; see the results.

## Results

i7-1260P laptop (4P+8E, 28 W sustained), Linux 7.4.0-1, 2026-12-30. `benchmarks/tune.py`, 5 interleaved rounds, sysbench 10 s, schbench 30 s, medians. After these runs only `ops.init` changed (a queue for every possible CPU). v1 is the installed build (sha256 `2c1122ed`), which has the same flags as `main` at `cfe8372`.

| Load | Metric | kernel default | v1 (installed) | v3 |
|---|---|---|---|---|
| light | hackbench, s | 4.31 | 4.26 | 4.00 |
|  | sysbench, tps | 2,694 | 2,893 | 3,061 |
|  | schbench, requests/s | 1,540 | 1,131 | 1,610 |
|  | schbench, request p99 | 4.18 ms | 4.44 ms | 2.68 ms |
|  | schbench, wake-up p99 | 102 µs | 62 µs | 13 µs |
| moderate | hackbench, s | 27.48 | 25.92 | 24.61 |
|  | sysbench, tps | 6,741 | 7,821 | 9,420 |
|  | schbench, requests/s | 1,577 | 2,555 | 2,549 |
|  | schbench, request p99 | 28.3 ms | 13.8 ms | 13.9 ms |
|  | schbench, wake-up p99 | 2.8 ms | 6.66 ms | 12 µs |
| stress | hackbench, s | 28.51 | 28.06 | 27.04 |
|  | sysbench, tps | 14,042 | 13,487 | 13,909 |
|  | schbench, requests/s | 666 | 2,546 | 2,545 |
|  | schbench, request p99 | 757 ms | 106 ms | 54.2 ms |
|  | schbench, wake-up p99 | 16 ms | 73.9 ms | 30 µs |

Geometric mean of the ratios to the kernel default: v1 1.18, v3 3.83. Most of that is wake-up latency; without it: v1 1.44, v3 1.70.

**What the wake-up numbers mean.** schbench is a closed loop: each worker sends a message, waits, works for about 5 ms and starts again. At equal throughput the total waiting time is fixed (`closed_loop` in the Lean model), so v3 does not remove waiting. It moves it from the wake-ups, which are followed by a tiny burst, to the start of the work. Under stress the median request therefore takes 52 ms, against 15 ms on v1, while its p99 halves from 106 to 54 ms.

The stress wake-up p99 sits at the edge of a steep tail: the 30 s runs gave 19-83 µs, but 20 runs of 10 s gave 0.09-7.4 ms. The p99.9 is 2-14 ms. In those 20 runs and 10 full-length ones the throughput never collapsed.

Workloads outside the tuning score, 3 rounds, medians. The run beside CPU hogs did guide one fix.

| Workload | kernel default | v1 (installed) | v3 | runs |
|---|---|---|---|---|
| kernel build (`kernel/ mm/`), s | 31.0 | 31.8 | 32.3 | 3 |
| schbench beside that build, requests/s | 208 | 568 | 572 | 3 |
| … request p99 | 33 ms | 8.01 ms | 8.01 ms | 3 |
| 160 short compiles, s | 9.35 | 9.20 | 9.56 | 3 |
| schbench beside 16 CPU hogs, requests/s | 202 | 547 | 546 | 3 |
| … request p99 | 33.3 ms | 8.17 ms | 8.21 ms | 3 |
| schbench at a fixed 2,000 requests/s, achieved | 1,765 | 2,111 | 2,036 | 3 |
| … request p99 | 28.3 ms | 41.2 ms | 13.7 ms | 3 |
| … wake-up p99 | 857 µs | 16.9 ms | 7.14 ms | 3 |
| pipe ping-pong, µs per round trip | 1.10 | 0.84 | 1.01 | 3 |

At a fixed rate schbench sends its requests in bursts of about 32. On 16 CPUs half of them wait for a whole request to finish, which is the 7 ms wake-up p99; the kernel default cuts requests into slices instead and pays with twice the request p99.

Under 480 CPU hogs an interactive task wakes up in 0.01 ms (median), with a p99 of about 1 ms once every hog is known as one. On v1 the median is 370-490 ms. In 1 of about 8 runs that phase lasts longer and the p99 reaches 10 ms (`tests/live`).

## Known limits

- **Parallel builds are 2-4 % slower than on the kernel default.** Tiny wake-ups preempt compiler jobs thousands of times a second, and a preempted job usually resumes on another CPU with cold caches: 218,000 migrations in one kernel build, against 9,400. Letting the job wait on its CPU and finish its slice there ("parking") recovered the 3 %, but 1 of 5 full-length stress runs then collapsed to 820 requests/s, so it is not in.
- **Tiny bursts are free.** A task that sleeps between bursts of under 1 ms never pays. The bounds protect the others from it, but it can take more than its fair share.
- **480 tasks that turn into hogs at once.** Until each has used two slices, short tasks queue behind them: up to about 0.9 s in `tests/live` (1.7 s on the emulated three-tier layout). The kernel default shows up to 0.4 s in the same test.
- **Measured on one machine.** Everything here is from an i7-1260P laptop with `HZ=1000`. One-tier and three-tier layouts passed the liveness tests in emulation only. v3 has not been run on the 265K or on Apple hardware.
