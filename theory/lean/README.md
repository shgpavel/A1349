# A1349 auction model in Lean 4

A Lean 4 model of the A1349 auction model, `theory/s4/main.tex` §«Аукционная модель A1349» (lines 1249–1618), plus the formulas the thesis gives for the implementation (lines 1814–2560). Every claim is either proved or refuted by a concrete counterexample. Mathlib v4.36.0, over `ℝ`; no `sorry`, only the standard axioms.

```
cp -al ~/dev/git/math/.lake/packages .lake/packages   # or: lake exe cache get
lake build
```

`A1349/Model.lean` holds the definitions: `m_κ`, `cost`, `φ`, the implementation's `φImpl`, eq. (single-unit-payment), the action/reward of one decision slot, and `BellmanSol`, a bounded Bellman solution for an arbitrary transition kernel. `A1349/Claims.lean` holds the claims. `A1349/V2/` is the hardened spec the next scheduler refactor implements. `A1349/V3/` is the spec of the current scheduler, aged bids; it uses neither the thesis model nor v2.

| Claim (line in s4 `main.tex`) | Verdict | Theorem |
|---|---|---|
| `x^t ∈ {0..⌈Lσ⌉−1}^K` (1322) | holds | `m_bounds`, `xNext_bound` |
| E cheaper ⟺ `⌈lσ⌉/l < γ`; choice depends on `l` (1417–1427) | holds | `E_cheaper_iff`, `choice_depends_on_l` |
| single-unit payment follows from `p = W₋ᵢ − W + φᵢ` (1460–1529) | holds under the cluster-local reduction | `single_unit_payment_derivation` |
| uniform amortisation `< p`, gap `O((m−1)(1−δ)p)` (1476–1493) | holds for `m ≥ 2`; equality at `m = 1`; gap `≤ (m−1)(1−δ)p/2` | `amortised_lt`, `amortised_one`, `amortised_gap_le` |
| `B^{t+m} ≥ 0` after amortisation (1305) | holds | `budget_nonneg_amortised` |
| `\|W\| ≤ φ_max N_max/(1−δ)` (1401) | **false**: `N_max` bounds arrivals, not the backlog | `bellman_bound_false`; correct: `bellman_bound_corrected` (`0 ≤ W ≤ K φ_max/(1−δ)`) |
| IR, `j` = second by `φ` (1497, 1572–1576) | **false** when ranked by `φ`; holds iff the winner maximises `φ + δ^m W̄` | `ir_fails_under_phi_ranking`, `ir_iff` |
| overbidding raises the payment (1566) | **false**: the winner's payment has no own-value term; truthful is dominant anyway | `payment_indep_of_report`, `truthful_dominant` |
| budget exclusion breaks monotonicity in `v_i` (1597) | **false** in the single-slot model (public budgets) | `allocation_monotone` |
| budgets stop weight inflation (1891–1897) | **false**: budget ∝ `w`; a runner-up with `φ ≤ 0` and equal `m` makes the winner pay `0` | `impl_overbid_only_helps`, `hog_pays_nothing` |
| Prop. 1, `ã` budget-feasible optimum (1578–1594) | tautological; `ã` can itself break a budget | `prop1_allocation_breaks_budget` |
| E value discount ≡ model's `c_E⌈lσ⌉` (2200–2204) | **false for routing**: with `γ = σ`, code picks E iff `φ_P < 0`, model never strictly prefers E | `impl_prefers_E_iff`, `impl_vs_model`, `impl_and_model_disagree_265k` |
| `φ_P ≥ φ_E` for average weight (2417) | only for `l_q = 0` (bursts < 10 ms) | `avg_weight_prefers_P_iff` |
| long tasks drift to E via `m_E` (`events/final` 806–808) | only if `γ > σ`; default `γ = σ` bounds the gap in `[0, c_E)` | `E_better_for_long_of_σ_lt_γ`, `gap_bounded_of_calibrated` |
| choice depends on small `v_i` (`events/final` 761) | `v` cancels | `phi_gap` |
| `encode(φ)` order-reversing, fits `u64` (1939–1957) | holds | `encodePhi_strictAnti`, `encodePhi_u64` |
| cross-multiplied spill test (2392–2399) | holds | `spill_crossmul` |
| STARVED floor, `W̄ ≥ 0` (2253, 2329) | holds | `starve_floor`, `ewma_bounds` |

## v2 spec

### Layer 1: one dispatch round (`V2/Mechanism.lean`)

Bidders are the tasks queued in a tier, plus a free-core bidder worth `W̄_κ`. The bid is capped by the budget net of the contract's cost, `e = min(φ, B − c_κ·m)`, and the queue is ranked by `e + δ^m·W̄_κ`. The head wins if it beats the best rival, the free core included. It pays the critical value `p = R − δ^m·W̄_κ` and is charged `p + c_κ·m`.

| Property | Theorem |
|---|---|
| at most one winner; it has the top score and beats the free core | `wins_unique`, `wins_efficient` |
| `p` is the critical value; `p ≥ (1 − δ^m)·W̄ ≥ 0` | `wins_iff_price_lt`, `price_ge_free`, `price_nonneg` |
| reduces to eq. (single-unit-payment) and the lone-winner form | `price_eq_thesis`, `price_lone` |
| the winner can always pay: no exile, no retry | `v2_budget_feasible` |
| IR: `v − charge = φ − p > 0` | `v2_ir` |
| truthful is dominant, budgets included; allocation monotone | `v2_truthful`, `v2_monotone` |
| charge `≥ c_κ·m` whatever `W̄` is | `v2_charge_ge_cost` |
| v1 exile-and-retry is manipulable: the runner-up prices the leader out and wins at `5 < 6` | `exileRetry_manipulable` |
| route by `φ_κ − (1 − δ^{m_κ})·W̄_κ`, the welfare of serving on κ versus leaving it free; `v` cancels | `route_welfare`, `route_indep_v` |
| with `γ > σ`, every task of length `≥ l* = ⌈c_E/(c_P − c_E σ)⌉` is better on E; below `l*`, routing to P loses `< c_E` | `E_better_above_lstar`, `P_regret_below_lstar` |
| the loader's cost `c_E = L·c_P/(1 + Lσ)` (`γ = σ + 1/L`) gives `l* = L` | `lstar_of_cost` |
| the φ argmax is not monotone in `l` below `l*` (σ=1.28, γ=1.4: 3 quanta → E, 4 → P) | `phi_route_not_monotone` |

**Why the code has no `W̄` and no `δ`.** The `W̄` of v1 is a moving average of realised φ. The model's `W̄` is the value of a free core, all future work included: on a busy core `1/(1 − δ)` = 50 times larger. The scheduler reruns the auction at every slice, so a win commits the core for one slice, the same for every bid, and the real `W̄` cancels.

| Property | Theorem |
|---|---|
| a core earning φ per quantum has `W̄ = φ/(1 − δ)` | `busy_core_value` |
| one-slice contracts: same winner and same price as with `W̄ = 0`, for every `W̄` | `slice_wins_iff`, `slice_price_eq` |
| burst-long contracts: the real `W̄` adds more than 4000 to a price (δ = 0.98, 200 per quantum) | `full_contract_wbar_matters` |
| bids below 0 never set a winner or a price, so they can be ranked by φ | `filler_order_free` |

### Layer 2: budget dynamics (`V2/Budget.lean`)

One task's token bucket as `budget_replenish`/`budget_charge` run it, over arbitrary traces of sleeps and runs.

| Property | Theorem |
|---|---|
| `0 ≤ B ≤ B^max` along every trace | `step_mem`, `final_mem` |
| paid + left ≤ start + sleep credit | `paid_add_final_le`, `paid_le` |
| wins costing `≥ π > 0` are at most `(B₀ + credit)/π`; no sleep: `B₀/π` | `nPaid_le`, `nPaid_le_of_no_sleep` |
| v2 wins: at most `(B₀ + credit)/π`, `π = min c_κ·m`, whatever `W̄` and rivals do | `nPaid_eq_runs`, `v2_wins_le` |
| wins asking `c ≤ 0` never drain the budget | `free_wins_forever` |
| hog-only load: `W̄ ← 15W̄/16` decays to 0, and v1 and v2 prices are `≤ W̄`, so no floor tied to `W̄` survives | `ewmaZero_iter`, `payment_le_wbar`, `price_le_wbar`, `wbar_floor_vanishes` |

| charged `χ` per unit of time run, a budget funds at most `(B₀ + ρ·sleep)/χ` of CPU time | `funded_time_le` |
| with today's constants a nice-0 task is funded for 125/384 ns of P time per ns of sleep (25 % duty) | `nice0_duty` |

### Layer 3: liveness (`V2/Liveness.lean`)

The tier DSQs, `age_tier_dsqs`, STARVED and `serve_expired_starved` as an event trace. Everything else the scheduler does with a queued task is an arbitrary take or exile, so the bounds hold for any auction rule.

`Q`, `CW`, `SW` are `AGE_SCAN_PERIOD_NS`, `CLUSTER_MAX_WAIT_NS`, `STARVED_MAX_WAIT_NS`. `D` is the longest gap between two dispatches of a CPU that may serve STARVED first, `r` the number of CPUs the task may run on, `N` the number of tasks that share one of them, `m ≥ N/r`.

| Property | Theorem |
|---|---|
| a task leaves its tier DSQ within `CW + Q + D` | `tier_bound` |
| an expired STARVED task is served within `m·D`, where `m > (tasks ahead)/r` | `starved_bound` |
| every enqueued task leaves the queue within `CW + Q + D + SW + m·D` | `wait_bound` |
| without exile and budget floor (v2) and `SW ≤ CW`: `CW + Q + D + m·D`, `SW` drops out | `v2_wait_bound` |
| the hypotheses can be met together | `exTrace`, `exTrace_fair` |
| CPUs racing for the same STARVED entry: giving up serves one task in total; going on to the next entry (the code) serves the `K` oldest | `race_first`, `race_next` |
| prices alone give no liveness: a task whose sleep earns back each charge wins any number of times | `sleeper_wins_forever` |

Assumed, not proved:

- **`D`.** The kernel (v7.4, `kernel/sched/ext/ext.c`) calls `ops.dispatch` only when the slice is used up and the local DSQ is empty. From reading the code, the worst case is a sync handoff (1 ms), the wakee's slice, then a `wake_preempt` run: about `2·SLICE_E + 1 ms = 61 ms` plus tick rounding. While φ > 0 work waits, a CPU serves STARVED first at most once per `AGED_PERIOD_NS = 2·SLICE_E`, so `D ≈ 121 ms`. RT and deadline tasks are ignored.
- **Atomic dispatch.** `scx_bpf_dsq_move` can lose a race. The code then goes on to the next entry (`race_next`).
- A dequeue and re-enqueue from outside (renice, affinity change) restarts the wait.

With the default constants and `D = 121 ms` the bound is `741 + 121·m` ms, below the 30 s watchdog for `m ≤ 241`.

Not covered: the exact dynamic MDP (Banach, Clarke payments ≥ 0).

## v3 spec

This is the model of `scx_A1349.bpf.c` as it is now. It proves how long a queued task can wait and how much CPU time it gets, whatever the other tasks do.

**Rules**

- **Key.** Every waiting task has a key, a point in time. Its bid at time `t` is `t − key`, so a bid grows while the task waits, and the smallest key is the highest bid. The key is computed once per wait.
- **Charge.** Work costs `κ·100/w` per unit for weight `w`. A task that wakes up at `a` gets the key `a + h`, where `h` is the charge for 0, half a slice or a slice of work, by its predicted burst. A stint from `T` to `t` that cost `x` moves the key to `max(key, T) + x`, kept in `[t, t + C]`. `C` is the charge of a full slice.
- **Classes.** A hog is a task with a burst, predicted or running, of at least two slices of work at nice 0 (a quarter slice if it has never slept). All others are short. Among the waiting tasks it may run, a CPU serves the short one with the smallest key, and a hog only if there is no short one.
- **Turns.** A hog whose key has passed is overdue. On each CPU it gets a turn before the waiting short tasks once per `P`, two slices.
- **Previous task.** It stays on the CPU if its new key is smaller than that of the task chosen, but a hog never stays when a short task was chosen.
- **Per-CPU kernel threads** are charged nothing and are never hogs: `C = 0`, so their key is the time they start to wait.

`S` is the slice (`slice_ns`, 20 ms) and `κ` is 5, so `C = 5S` at nice 0. On a CPU of speed `v` (1 on the fastest tier) slices and `P` take `1/v` times longer.

### Results

| Claim | Theorem | Code |
|---|---|---|
| for work up to a slice the charge is between 0 and `C`; it is at most `(κ·100/w)·s` for work `s` | `charge_bounds` | `charge` |
| a new key is in `[t, t + C]` | `requeue_bounds` | `requeue_key` |
| the budget `B = C − max(key − t, 0)` is a token bucket: waiting `Δ` gives `min(C, B + Δ)`; a stint of length `r` and cost `x` gives `B + r − x`, kept in `[0, C]` | `budget_wait`, `budget_run`, `bid_eq_budget` | `requeue_key`, `auction_running` |
| preemption is neutral while no clamp binds: two stints cost what one costs, if the first charge is not capped and the second starts before the key is overdue again | `split_eq` | same |
| the order of two bids never changes, so a fixed DSQ key runs the auction; the winner's margin is constant | `bid_le_iff`, `surplus_static` | `scx_bpf_dsq_insert_vtime` |
| if the second-highest bid were charged, reporting the true handicap would be optimal. The code measures work instead | `truthful` | none |
| serving the shorter of two adjacent stints first lowers the total wait by the difference of the lengths | `totalStart_swap` | why `h` grows with the burst |
| key order minimises the largest bid at completion | `key_order_minmax` | why waiting counts |
| at fixed throughput the waits before tiny and long stints have a fixed sum: ranking only moves time between them | `closed_loop` | what benchmarks can show |
| a CPU of an overdue task `i` serves `i` or a task of its class with no larger key. Exceptions: turns, if `i` is short; less than `P` after a turn, if `i` is a hog | `Step.overtake` | `auction_dispatch` |
| a short task leaves the queue by `key + m·(D + E)`, if `E < P` | `short_bound` | `auction_dispatch`, `auction_tick` |
| a hog leaves the queue by `key + m·(P + D)` | `long_bound` | `auction_dispatch` |
| a task that always wants to run and leaves within `B` of each key gets at least `σ/(c·σ + B)` of a CPU, `c = max(κ·100/w, 1)`, `σ` its shortest stint | `service_floor` | `requeue_key` |
| the hypotheses can be met, for both classes | `exTrace_wait` | none |

`D` is the longest time between two dispatches of a CPU, `E` the same after a turn. `m` is any number above `N/r`: `r` CPUs may run the task, and `N` tasks of its class with no larger key compete for them once its key has passed. Tasks may arrive for ever, and preemption, dequeues, renice and affinity changes may happen at any time.

### Bounds

At nice 0 on the fastest tier, `D` is about `S` for a waiting short task and `2S` for a hog, and `E` is at most about `S/4 + S`. These are read off the code, not measured, and leave out a few ticks (1 ms) per `m`.

| | From the start of the wait | `S` = 20 ms, `κ` = 5 |
|---|---|---|
| short task | `(κ + 9/4·m)·S` | 100 + 45·m ms |
| hog | `(κ + 4·m)·S` | 100 + 80·m ms |
| share of a hog that runs only in turns, `σ = S/4` | `1/(κ + 16·m)` | 1/21 at `m = 1` |

### How the budget of the thesis reappears

`C − max(key − t, 0)` is the thesis's `B_i^t`, stored as a time, so nothing has to be replenished. Four things differ. It refills at rate 1 for every task, and weight enters through the price of work and through `C`. It refills whenever time passes, not only during sleep. A stint costs its measured work, not a second price, and a task without budget can still run if nobody bids more. And sleep drops the debt, since `wake_key` starts afresh. So the budget does not limit a task that sleeps between tiny bursts; the bounds above protect the others from it.

### Assumed, not proved

- **`D`.** The kernel calls `ops.dispatch` only when the slice is used up and the local DSQ is empty. Only hogs can be preempted by a wake-up; the new task's slice then comes on top. A task of weight below 50 becomes a hog within its slice, so a chain of such wake-ups can make `D` longer. Sync handoffs bypass the queues until a task the CPU may run is overdue by `3/2·S`.
- **`E < P`.** The first tick after `S/4` ends a turn (`claim_waiter`) if one of the first 8 tasks of the pinned or the shared queue may run on that CPU. If not, the hog runs its whole slice, and with a wake-up at the end of it `E` can reach `P`.
- **Atomic dispatch.** Another CPU can take a task between the comparison of the keys and the move. The hog's turn is then used up; the next one comes after `P`.
- **Scan limit.** After `SCAN_MAX = 8` entries it may not run, a CPU uses the key of the eighth, a lower bound. This matters only for a pinned short task: its CPU may then take a later task from the shared queue first.
- **A dispatched task runs** before it queues again; only then does it get a new key.
- **Prediction.** The bounds hold for any predicted burst. A wrong one costs order, not liveness.
- **Stint length.** `S/4` is guaranteed only in a turn. Any other hog can be preempted after `MIN_RUN`, 0.5 ms.
