/* SPDX-License-Identifier: GPL-2.0
 *
 * scx_A1349 — Pure VCG Auction Scheduler for Heterogeneous CPUs (A1349).
 *
 * Direct mapping of the A1349 mathematical model (theory §2.4) onto sched_ext.
 * Unlike the legacy hybrid s4 implementation, this contains NO virtual time
 * machinery (V(t), ve, vd, lag).  Tasks are ordered inside per-tier DSQs
 * by their effective auction value φ_κ; the VCG payment is computed exactly
 * from a peek of the top-1 / top-2 candidates at dispatch time, per the
 * single-slot formula (eq:single-unit-payment):
 *
 *   p_{i*} = φ_κ(θ_j) + (δ^{m_κ(l_j)} − δ^{m_κ(l_{i*})}) · \bar W_κ
 *
 * where:
 *   φ_κ(θ_i)  effective value of task i on tier κ ∈ {0 … T−1} (tier 0 = P,
 *             the fastest; T = 2 is the P/E case), as coded:
 *               φ_κ = 2·v_i · η_κ/η_0 − c_κ · l_q
 *             (theory eq:phi uses the unscaled v_i on both clusters and
 *             charges ⌈l_i · σ⌉ quanta on E; see phi_on())
 *   l_q         task length in quanta, from the CPU burst estimate
 *   j           runner-up task in the same tier queue
 *   m_κ(l)      contract length in quanta on tier κ
 *   δ           discount factor (model §2.4, MDP Bellman)
 *   \bar W_κ    EWMA of realised φ_κ on tier κ — proxy for the expected
 *               future welfare when the core returns to the free pool
 *
 * Budget discipline (theory Proposition 1):  if p_{i*} > B_{i*}^t, the
 * winner cannot afford the auction.  i* is moved to AUCTION_DSQ_STARVED;
 * the core falls through to j and re-runs the auction.  STARVED is FIFO by
 * exile time and its head is served once it has waited STARVED_MAX_WAIT_NS,
 * so a budget-exhausted task always makes progress.
 */

#include <scx/common.bpf.h>
#include "scx_A1349.h"

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

/* ── tuneables ───────────────────────────────────────────────────────────── */

#define CAPACITY_SCALE      1024u

/* Fallback per-quantum cost c_0 if userspace left it unset. */
#define C_P_DEF             COST_P_DEF

/*
 * φ value-term scale shift: v_i = p->scx.weight << PHI_VALUE_SHIFT.
 *
 * p->scx.weight is on the cgroup scale (nice 0 = 100, range 1..10000), not
 * the 1024-based CFS scale.  With the default c_P = 1024 a nice-0 task
 * therefore has φ_P = 200 − 1024 · l_q: positive only while l_q = 0
 * (burst < QUANTUM/2), negative for anything longer.
 */
#define PHI_VALUE_SHIFT     1u


/*
 * Budget token bucket (theory §2.4 budget mechanism).
 *   B_i^max     = w_i · BUDGET_MUL
 *   replenish   = min(sleep_ns, REPLENISH_IDLE_CAP) · w_i / REPLENISH_DIV
 *
 * Only sleep earns credit: time spent running or waiting in a queue does
 * not.  Credited once per wake-up.
 */
const volatile u64 budget_mul       = BUDGET_MUL_DEF;
const volatile u64 replenish_div    = REPLENISH_DIV_DEF;
const volatile u32 starve_floor_pct = STARVE_FLOOR_PCT_DEF;

#define BUDGET_MUL          budget_mul
#define REPLENISH_DIV       replenish_div
#define REPLENISH_IDLE_CAP  1000000000ULL

/*
 * Tier-conditioned slice grants (same dual-slice rationale as s4).
 *   SLICE_P  20 ms on tier 0.
 *   SLICE_E  1.5× larger on every slower tier, amortises preempt overhead.
 *
 * The φ length quantum is quantum_ns, by default equal to SLICE_P.  The
 * two are separate so that the dispatch slice can be swept without
 * re-ranking tasks or moving the wait bounds below.
 */
const volatile u64 slice_p_ns  = SLICE_P_US_DEF * 1000ULL;
const volatile u32 slice_e_pct = SLICE_E_PCT_DEF;
const volatile u64 quantum_ns  = SLICE_P_US_DEF * 1000ULL;

#define AUCTION_SLICE_P     slice_p_ns
#define AUCTION_SLICE_E     (slice_p_ns * slice_e_pct / 100)
#define QUANTUM             quantum_ns

/*
 * φ encoding for the kernel DSQ (which sorts by ascending u64 vtime).
 *
 *   key = PHI_BIAS − φ           if φ ≥ 0   (smaller key ⇒ higher priority)
 *   key = PHI_BIAS + |φ|         if φ < 0
 *
 * PHI_BIAS = 1<<62 keeps the result inside u64 for any |φ| ≤ 2^62.  |φ| is
 * bounded by 2 · 10000 + c_P · MAX_CONTRACT_LENGTH, far inside that range.
 */
#define PHI_BIAS            (1ULL << 62)

/*
 * Burst lengths above L quanta are clamped: l_i ∈ {1, …, L} in the model,
 * and δ^m has floored long before that.
 */
#define LEN_CAP_NS          ((u64)MAX_CONTRACT_LENGTH * QUANTUM)

/* \bar W_κ EWMA: \bar W ← ((W_BAR_EWMA_DEN − 1) · \bar W + W_realised) / DEN. */
const volatile u32 w_bar_ewma_den = W_BAR_EWMA_DEN_DEF;

#define W_BAR_EWMA_DEN      w_bar_ewma_den

/* DSQ identifiers: one auction DSQ per tier, plus STARVED. */
#define TIER_DSQ_BASE       1ULL
#define AUCTION_DSQ_STARVED 16ULL

/*
 * Bound on how long the head of AUCTION_DSQ_STARVED may wait before it is
 * served ahead of the auction.  Without it STARVED only ran when every
 * tier DSQ was empty, and sustained load starved it until the sched_ext
 * watchdog ejected the scheduler.
 */
const volatile u32 starved_wait_slices = STARVED_WAIT_SLICES_DEF;

#define STARVED_MAX_WAIT_NS ((u64)starved_wait_slices * QUANTUM)
#define AGED_PERIOD_NS      (2 * AUCTION_SLICE_E)

/*
 * Bound on how long a task may keep losing the auction in a tier DSQ.
 * Tier DSQs are strict φ priority and a winner whose runner-up has
 * φ ≤ 0 pays nothing, so budgets alone cannot stop a set of higher-φ tasks
 * (or a task stranded in a tier its affinity excludes) from starving
 * a queued task forever.  Past the bound the task is demoted to STARVED,
 * keyed by its original enqueue time, where STARVED_MAX_WAIT_NS applies.
 * Tier DSQs are scanned at most once per AGE_SCAN_PERIOD_NS system-wide.
 */
const volatile u32 cluster_wait_slices = CLUSTER_WAIT_SLICES_DEF;

#define CLUSTER_MAX_WAIT_NS ((u64)cluster_wait_slices * QUANTUM)
#define AGE_SCAN_PERIOD_NS  QUANTUM

const volatile u32  idle_pick     = IDLE_PICK_PSCAN;
const volatile bool revoke_neg    = REVOKE_DEF;
const volatile u64  revoke_min_ns = REVOKE_MIN_US_DEF * 1000ULL;
const volatile u64  revoke_hog_ns = 2ULL * SLICE_P_US_DEF * 1000ULL;
const volatile bool fd_dispatch   = FD_DISPATCH_DEF;
const volatile u32  tie_k         = TIE_K_DEF;
const volatile bool neutral_prior = NEUTRAL_PRIOR_DEF;
const volatile u32  cpuperf_mode  = CPUPERF_MAX;
const volatile bool sync_local    = SYNC_LOCAL_DEF;
const volatile u64  sync_wait_ns  = SYNC_WAIT_US_DEF * 1000ULL;
const volatile bool wake_preempt  = WAKE_PREEMPT_DEF;
const volatile bool starved_bypass = STARVED_BYPASS_DEF;
const volatile u32  hog_slices    = HOG_SLICES_DEF;
const volatile u64  hog_min_run_ns = HOG_MIN_RUN_US_DEF * 1000ULL;

#define HOG_LEN_NS          ((u64)hog_slices * QUANTUM)
#define STARVED_BYPASS_SCAN 16u

/* Maximum auction retries per dispatch tick (top, runner, …). */
#define DISPATCH_AUCTION_TRIES 3

#define SCAN_MAX            8u
#define CPUPERF_PERIOD_NS   (5ULL * 1000 * 1000)

/* ── maps ────────────────────────────────────────────────────────────────── */

/*
 * BPF-owned runtime estimator state.  Userspace must NOT update.
 *   w_bar[κ]  EWMA of realised φ_κ per tier, fixed point (× DELTA_SCALE).
 *             Approximates the Bellman expectation \bar W_κ of theory
 *             §2.4.  Kept in fixed point so that small samples move it: in
 *             plain φ units (15·W̄ + r)/16 never leaves 0 for r ≤ 15.
 */
struct auction_runtime {
	u64 w_bar[MAX_TIERS];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct auction_ctx));
} global_data SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct auction_runtime));
} runtime_data SEC(".maps");

/*
 * Precomputed discount table.  delta_table[m] = round(δ^m · DELTA_SCALE).
 * Populated by userspace before attach; BPF treats it as RO.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CONTRACT_LENGTH);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
} delta_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
} cpu_capacity SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u8));
} cpu_tier_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
} cpu_rank SEC(".maps");

struct tier_mask_val {
	struct bpf_cpumask __kptr *mask;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_TIERS);
	__type(key, u32);
	__type(value, struct tier_mask_val);
} tier_masks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_NR);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
} stats SEC(".maps");

struct cpu_ctx {
	u64 aged_at;
	u64 run_at;
	u64 busy_ns;
	u64 prev_busy;
	u64 last_eval;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct cpu_ctx);
} cpu_ctxs SEC(".maps");

/*
 * Per-CPU: bpf_ktime at which the task running there is a preemptible hog
 * (burst/EWMA past hog_len_threshold() and run time past hog_min_run_ns).
 * 0 = idle, never becomes a hog, aged STARVED slice, or already claimed.
 * Written by the owning CPU in ops.running / ops.stopping; claimed remotely
 * (CAS to 0) by wake_preempt.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
} cpu_hog_at SEC(".maps");

/*
 * Per-task auction state.
 *
 *   budget         remaining B_i^t (theory §2.4)
 *   budget_max     B_i (w_i · BUDGET_MUL)
 *   sleep_start_ns bpf_ktime when the task last blocked; 0 once the sleep
 *                  has been credited to the budget
 *   exec_at_run    p->se.sum_exec_runtime when the current run was last
 *                  accounted (ops.running, or a keep_prev() extension)
 *   burst_ns       CPU time consumed since the task last woke up
 *   len_est_ns     EWMA of completed bursts (wake-up → sleep) — proxy for l_i
 *   enq_at_ns      bpf_ktime of the last insert into a tier DSQ
 *   phi_enq        φ_κ chosen at enqueue; the runner-up value j in payments
 *   m_enq          contract length m_κ(l_i) used in the VCG payment
 *   weight_cached  stale-safe copy of p->scx.weight
 *   wake_prev_cpu  prev_cpu captured in select_cpu (cache-warm hint)
 *   wake_hint      CPU the task is expected to run on next: the waker's
 *                  CPU for a WAKE_SYNC wake-up, else where it last ran
 *   ran_tier       tier of the CPU the current/last run is on
 *   on_cpu         1 between ops.running and ops.stopping
 *   ran            1 once the task has stopped at least once
 *   yielded        1 after sched_yield() until the task next runs
 *   aged           1 while running on a slice granted by the STARVED age
 *                  bound; not revocable
 *   revoke_claim_ns  bpf_ktime of the last revocation made on behalf of
 *                  this queued task, so one bid ends one incumbent's slice
 */
struct auction_task_ctx {
	u64 budget;
	u64 budget_max;
	u64 sleep_start_ns;
	u64 exec_at_run;
	u64 burst_ns;
	u64 len_est_ns;
	u64 enq_at_ns;
	s64 phi_enq;
	u32 m_enq;
	u32 weight_cached;
	s32 wake_prev_cpu;
	s32 wake_hint;
	u64 revoke_claim_ns;
	u8  ran_tier;
	u8  on_cpu;
	u8  ran;
	u8  yielded;
	u8  aged;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct auction_task_ctx);
} task_ctx_map SEC(".maps");

/* bpf_ktime of the last tier DSQ age scan (see CLUSTER_MAX_WAIT_NS). */
static u64 age_scan_last;

/* ── helpers ─────────────────────────────────────────────────────────────── */

static __always_inline struct auction_ctx *
get_ctx(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&global_data, &key);
}

static __always_inline struct auction_runtime *
get_rt(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&runtime_data, &key);
}

/* Task storage is allocated in ops.init_task; hot paths only look it up. */
static __always_inline struct auction_task_ctx *
get_task_ctx(struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctx_map, p, 0, 0);
}

static __always_inline void
stat_inc(u32 idx)
{
	u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		(*cnt)++;
}

static __always_inline u32
nr_cpu_bound(void)
{
	u32 n = scx_bpf_nr_cpu_ids();

	return n < MAX_CPUS ? n : MAX_CPUS;
}

static __always_inline u32
nr_tiers_of(const struct auction_ctx *gdata)
{
	u32 n = gdata ? gdata->nr_tiers : 1;

	if (n < 1)
		return 1;
	return n < MAX_TIERS ? n : MAX_TIERS;
}

static __always_inline u64
tier_dsq(u32 tier)
{
	return TIER_DSQ_BASE + tier;
}

/*
 * True for CPUs the loader classified: it only writes cpu_capacity for CPUs
 * online at attach (hotplug restarts the scheduler with fresh maps), so a
 * zero entry is an offline or absent CPU.
 */
static __always_inline bool
cpu_known(u32 cpu)
{
	u32 *cap = bpf_map_lookup_elem(&cpu_capacity, &cpu);

	return cap && *cap;
}

static __always_inline u32
cpu_tier(u32 cpu)
{
	u8 *t;

	if (!cpu_known(cpu))
		return MAX_TIERS;
	t = bpf_map_lookup_elem(&cpu_tier_map, &cpu);
	return t && *t < MAX_TIERS ? *t : MAX_TIERS;
}

static __always_inline u32
cpu_tier_clamped(u32 cpu, u32 nt)
{
	u32 t = cpu_tier(cpu);

	return t < nt ? t : nt - 1;
}

static __always_inline const struct cpumask *
tier_cpumask(u32 tier)
{
	struct tier_mask_val *v;
	u32 key = tier;

	v = bpf_map_lookup_elem(&tier_masks, &key);
	return v ? cast_mask(v->mask) : NULL;
}

static __always_inline s32
task_hint(struct task_struct *p)
{
	struct auction_task_ctx *t = get_task_ctx(p);

	return t ? t->wake_hint : -1;
}

/*
 * Encode signed φ into an unsigned DSQ vtime key such that a larger φ
 * yields a smaller key (kernel DSQ sorts ascending → highest φ served first).
 */
static __always_inline u64
encode_phi(s64 phi)
{
	if (phi >= 0)
		return PHI_BIAS - (u64)phi;
	return PHI_BIAS + (u64)(-phi);
}

static __always_inline bool
key_positive(u64 key)
{
	return key < PHI_BIAS;
}

/*
 * Length l_i used for φ and m.  The completed-burst EWMA lags a task whose
 * current burst is already longer, so the running burst is a lower bound:
 * a CPU hog that never sleeps is priced by how long it has actually held
 * the CPU, not by a stale estimate.
 */
static __always_inline u64
len_with_burst(const struct auction_task_ctx *tctx, u64 burst)
{
	u64 len = tctx->len_est_ns > burst ? tctx->len_est_ns : burst;

	return len < LEN_CAP_NS ? len : LEN_CAP_NS;
}

static __always_inline u64
task_len_ns(const struct auction_task_ctx *tctx)
{
	return len_with_burst(tctx, tctx->burst_ns);
}

/*
 * φ_κ and m_κ of a task on tier κ (eq:phi, rescaled to weight-units).
 *
 *   l_q  = round(len_ns / QUANTUM)     (length in quanta, integer)
 *   φ_κ  = 2·w · η_κ/η_0 − c_κ · l_q
 *   m_0(l) = l,  m_κ(l) = ⌈l · η_0/η_κ⌉,  l = ⌈len_ns / QUANTUM⌉ ≥ 1,
 *   saturating at MAX_CONTRACT_LENGTH − 1 (lookup-table bound).
 *
 * Earlier (weight × ns) formulation produced |φ| ≈ 1e10, which dominated
 * the budget scale and pushed VCG payments to either clamp at zero (free)
 * or drain the bucket in a single dispatch.  Dividing by the quantum
 * normalises φ to the same magnitude as the weight, making the budget and
 * replenishment constants from s4 directly reusable.
 *
 * Integer-quantum discretisation of the cost term: sub-quantum tasks
 * collapse to l_q=0 (cost=0), so same-weight short tasks share a single φ
 * key and the DSQ falls back to insertion order within that bucket —
 * restores hackbench's natural FIFO producer-consumer pairing that the
 * original ns-precision cost destroyed.  Long-running tasks (l_q ≥ 1)
 * still rank by integer quanta.  v_i is scaled by PHI_VALUE_SHIFT; cost
 * stays at native scale, so the sign of φ still flips once the contract
 * dominates the value.
 */
static __always_inline s64
phi_on(const struct auction_ctx *gdata, u32 weight, u64 len_ns, u32 tier,
       u32 *m_out)
{
	u32 t = tier < MAX_TIERS ? tier : MAX_TIERS - 1;
	u64 cap0 = gdata->tier_cap[0] ?: CAPACITY_SCALE;
	u64 capt = gdata->tier_cap[t] ?: cap0;
	u64 cost = gdata->tier_cost[t] ?: C_P_DEF * capt / cap0;
	u64 v = (u64)weight * capt / cap0;
	u64 l_q = (len_ns + QUANTUM / 2) / QUANTUM;

	if (m_out) {
		u64 l_p = (len_ns + QUANTUM - 1) / QUANTUM;
		u64 m;

		if (l_p < 1)
			l_p = 1;
		m = t ? (l_p * cap0 + capt - 1) / capt : l_p;
		if (m >= MAX_CONTRACT_LENGTH)
			m = MAX_CONTRACT_LENGTH - 1;
		*m_out = (u32)m;
	}
	return ((s64)v << PHI_VALUE_SHIFT) - (s64)(cost * l_q);
}

/*
 * Shortest length (ns) at which φ_κ of a @weight task on @tier turns
 * negative, ~0ULL if it never does (len is capped at LEN_CAP_NS).
 */
static __always_inline u64
neg_len_threshold(const struct auction_ctx *gdata, u32 weight, u32 tier)
{
	u32 t = tier < MAX_TIERS ? tier : MAX_TIERS - 1;
	u64 cap0 = gdata->tier_cap[0] ?: CAPACITY_SCALE;
	u64 capt = gdata->tier_cap[t] ?: cap0;
	u64 cost = gdata->tier_cost[t] ?: C_P_DEF * capt / cap0;
	u64 v = (u64)weight * capt / cap0;
	u64 lq_min = cost ? (v << PHI_VALUE_SHIFT) / cost + 1
			  : MAX_CONTRACT_LENGTH + 1;

	if (lq_min > MAX_CONTRACT_LENGTH)
		return ~0ULL;
	return lq_min * QUANTUM - QUANTUM / 2;
}

/*
 * Length threshold (ns) at which a @weight task on @tier is classified as a
 * sustained hog: both multi-slice (≥ HOG_LEN_NS) and φ_κ < 0, so high-weight
 * tasks whose φ is still positive are never preempted as hogs.
 */
static __always_inline u64
hog_len_threshold(const struct auction_ctx *gdata, u32 weight, u32 tier)
{
	u64 neg = neg_len_threshold(gdata, weight, tier);
	u64 hog = HOG_LEN_NS;

	if (neg == ~0ULL)
		return ~0ULL;
	return neg > hog ? neg : hog;
}

static __always_inline u64
hog_at_ns(const struct auction_ctx *gdata, const struct auction_task_ctx *tctx,
	  u32 weight, u32 tier, u64 now)
{
	u64 thr, min_at, at;

	if (tctx->aged)
		return 0;
	thr = hog_len_threshold(gdata, weight, tier);
	if (thr == ~0ULL)
		return 0;
	min_at = now + hog_min_run_ns;
	if (tctx->len_est_ns >= thr || tctx->burst_ns >= thr)
		return min_at;
	at = now + (thr - tctx->burst_ns);
	return at < min_at ? min_at : at;
}

static __always_inline void
set_cpu_hog_at(u64 val)
{
	u32 key = bpf_get_smp_processor_id();
	u64 *slot = bpf_map_lookup_elem(&cpu_hog_at, &key);

	if (slot)
		*slot = val;
}

static __always_inline u64
live_len(struct task_struct *prev, const struct auction_task_ctx *tp)
{
	u64 exec  = prev->se.sum_exec_runtime;
	u64 burst = tp->burst_ns;

	if (tp->on_cpu && exec > tp->exec_at_run)
		burst += exec - tp->exec_at_run;
	return len_with_burst(tp, burst);
}

/*
 * wake_preempt: find an allowed CPU whose current task has been a preemptible
 * hog the longest, preferring @want_tier, and claim it so concurrent wake-ups
 * pick different victims.  Returns -1 if none.
 */
static __always_inline s32
claim_hog_cpu(struct task_struct *p, const struct auction_ctx *gdata,
	      u32 want_tier, u64 now)
{
	u64 best_at = ~0ULL, other_at = ~0ULL;
	s32 best = -1, other = -1;
	u32 n = gdata->nr_ranked;
	u64 *slot;
	u32 i, key;

	if (n > MAX_CPUS)
		n = MAX_CPUS;
	bpf_for(i, 0, n) {
		u32 *cp;
		u64 at;
		u32 c;

		key = i;
		cp = bpf_map_lookup_elem(&cpu_rank, &key);
		if (!cp)
			break;
		c = *cp;
		slot = bpf_map_lookup_elem(&cpu_hog_at, &c);
		if (!slot)
			continue;
		at = READ_ONCE(*slot);
		if (!at || at > now)
			continue;
		if (!bpf_cpumask_test_cpu(c, p->cpus_ptr))
			continue;
		if (cpu_tier(c) == want_tier) {
			if (at < best_at) {
				best_at = at;
				best = (s32)c;
			}
		} else if (at < other_at) {
			other_at = at;
			other = (s32)c;
		}
	}
	if (best < 0) {
		best = other;
		best_at = other_at;
	}
	if (best < 0)
		return -1;

	key = (u32)best;
	slot = bpf_map_lookup_elem(&cpu_hog_at, &key);
	if (!slot || __sync_val_compare_and_swap(slot, best_at, 0) != best_at)
		return -1;
	return best;
}

static __always_inline u64
delta_pow(u32 m)
{
	u32 key = (m < MAX_CONTRACT_LENGTH) ? m : (MAX_CONTRACT_LENGTH - 1);
	u64 *v = bpf_map_lookup_elem(&delta_table, &key);
	/* Fallback δ^? ≈ 1 if userspace forgot to populate. */
	return v ? *v : DELTA_SCALE;
}

/*
 * Credit the last sleep to the budget.  Token bucket capped at budget_max.
 * Mirrors theory §2.4 "Аллокация задаче … допустима, если p_i ≤ B_i^t":
 * sleep accrues credit; the budget cap prevents permanent stockpiling.
 *
 * sleep_start_ns is set only when the task blocks (ops.quiescent with
 * SCX_DEQ_SLEEP) and cleared here, so each sleep is credited exactly once
 * whichever path woke the task (ops.enqueue, or ops.running after a
 * select_cpu direct dispatch that skipped enqueue).  Time spent running or
 * waiting in a DSQ is never credited.
 */
static __always_inline void
budget_replenish(struct auction_task_ctx *tctx, u64 now)
{
	u64 idle_ns, add;

	if (!tctx->sleep_start_ns)
		return;
	if (now <= tctx->sleep_start_ns) {
		tctx->sleep_start_ns = 0;
		return;
	}

	idle_ns = now - tctx->sleep_start_ns;
	if (idle_ns > REPLENISH_IDLE_CAP)
		idle_ns = REPLENISH_IDLE_CAP;

	add = idle_ns * (u64)(tctx->weight_cached ?: 1) / REPLENISH_DIV;
	tctx->budget += add;
	if (tctx->budget > tctx->budget_max)
		tctx->budget = tctx->budget_max;

	tctx->sleep_start_ns = 0;
}

/* Deduct a VCG payment.  Negative payments are clamped: VCG never credits. */
static __always_inline void
budget_charge(struct auction_task_ctx *tctx, s64 payment)
{
	u64 charge = payment > 0 ? (u64)payment : 0;

	if (tctx->budget >= charge)
		tctx->budget -= charge;
	else
		tctx->budget = 0;
}

/*
 * VCG payment in the single-slot regime (eq:single-unit-payment):
 *
 *   p = φ_j  +  (δ^{m_j} − δ^{m_i}) · \bar W_κ
 *
 * with δ^m and \bar W_κ both in DELTA_SCALE fixed point, so the product is
 * shifted down by 2 · DELTA_SHIFT.  |diff| ≤ 2^20 and \bar W ≤ 2·10^4 · 2^20,
 * so the product stays below 2^55.
 *
 * If the runner-up j is absent, φ_j ≡ 0 and m_j ≡ 0 (so δ^0 = 1), which
 * collapses the payment to the "lonely winner" form
 *   p = (1 − δ^{m_i}) · \bar W_κ.
 * (The single-task fast path in auction_dispatch() does not run the
 * auction, so a lone queued task is not charged it.)
 *
 * Returned as a signed s64.  A negative payment (the externality benefits
 * the rest of the system, e.g. when m_i < m_j) is clamped to zero at the
 * budget check — we never credit budget.
 */
static __always_inline s64
vcg_payment(s64 phi_j, u32 m_j, u32 m_i, u64 w_bar_fp)
{
	u64 dj = m_j ? delta_pow(m_j) : DELTA_SCALE;   /* δ^0 = 1 */
	u64 di = delta_pow(m_i);
	s64 diff = (s64)dj - (s64)di;
	s64 ext;

	/* (diff · w_bar_fp) >> 2·DELTA_SHIFT, sign-preserving. */
	if (diff >= 0)
		ext = (s64)(((u64)diff * w_bar_fp) >> (2 * DELTA_SHIFT));
	else
		ext = -(s64)(((u64)(-diff) * w_bar_fp) >> (2 * DELTA_SHIFT));

	return phi_j + ext;
}

/*
 * Fold the CPU time since exec_at_run into the current burst and into
 * \bar W_κ of the tier the task is running on, and restart the
 * measurement.  sum_exec_runtime is brought up to date by update_curr_scx()
 * before both callers (ops.stopping, and ops.dispatch for @prev), so this
 * is correct on every dispatch path and across kernel slice refills.
 *
 * \bar W_κ sample = max(φ_κ, 0) · min(ran, QUANTUM) / QUANTUM (fixed
 * point, × DELTA_SCALE), with φ_κ evaluated at the length the task was
 * running with.  A φ < 0 task adds no welfare: the core could have idled
 * instead (free disposal), so \bar W_κ stays ≥ 0 and bounded by the
 * largest φ.
 */
static __always_inline void
account_run(struct task_struct *p, struct auction_task_ctx *tctx,
	    struct auction_runtime *rt, const struct auction_ctx *gdata)
{
	u64 exec = p->se.sum_exec_runtime;
	u64 ran = exec > tctx->exec_at_run ? exec - tctx->exec_at_run : 0;
	u32 t = tctx->ran_tier < MAX_TIERS ? tctx->ran_tier : MAX_TIERS - 1;
	s64 phi = phi_on(gdata, tctx->weight_cached ?: 1, task_len_ns(tctx),
			 t, NULL);
	u64 frac = ran < QUANTUM ? ran : QUANTUM;
	u64 phi_realised = phi > 0 ?
		((u64)phi << DELTA_SHIFT) * frac / QUANTUM : 0;

	rt->w_bar[t] = (rt->w_bar[t] * (W_BAR_EWMA_DEN - 1) + phi_realised) /
		       W_BAR_EWMA_DEN;

	tctx->burst_ns   += ran;
	tctx->exec_at_run = exec;
}

/*
 * Tiers @p may run on, as a bitmask.  Unrestricted tasks are the common
 * case and skip the scan; per-CPU tasks resolve in O(1).  CPUs the loader
 * did not classify are ignored.
 */
static __always_inline u32
task_tiers(struct task_struct *p, u32 nt)
{
	u32 all = (1u << nt) - 1;
	u32 mask = 0;
	u32 n;
	s32 c;

	if (p->nr_cpus_allowed >= (int)scx_bpf_nr_cpu_ids())
		return all;

	if (p->nr_cpus_allowed == 1) {
		u32 t = cpu_tier(bpf_cpumask_first(p->cpus_ptr));

		return t < nt ? 1u << t : all;
	}

	n = nr_cpu_bound();
	bpf_for(c, 0, n) {
		u32 t;

		if (!bpf_cpumask_test_cpu(c, p->cpus_ptr))
			continue;
		t = cpu_tier(c);
		if (t < nt)
			mask |= 1u << t;
		if (mask == all)
			break;
	}
	return mask ?: all;
}

/*
 * A task just moved to STARVED: make sure a CPU that may run it looks at
 * STARVED soon, rather than waiting for one of its CPUs to dispatch for
 * some other reason (a pinned task's only CPU may be idle).
 */
static __always_inline void
kick_for(struct task_struct *p)
{
	s32 cpu = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);

	if (cpu >= 0)
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
}

static __always_inline struct cpu_ctx *
get_cpu_ctx(void)
{
	u32 key = 0;

	return bpf_map_lookup_elem(&cpu_ctxs, &key);
}

static __always_inline void
cpuperf_update(s32 cpu, u64 now)
{
	struct cpu_ctx *cc = get_cpu_ctx();
	u64 dt, util;

	if (!cc)
		return;
	if (cc->run_at && now > cc->run_at) {
		cc->busy_ns += now - cc->run_at;
		cc->run_at = now;
	}
	if (!cc->last_eval) {
		cc->last_eval = now;
		cc->prev_busy = cc->busy_ns;
		return;
	}
	if (now <= cc->last_eval || now - cc->last_eval < CPUPERF_PERIOD_NS)
		return;

	dt = now - cc->last_eval;
	util = (cc->busy_ns - cc->prev_busy) * SCX_CPUPERF_ONE / dt;
	if (util >= SCX_CPUPERF_ONE - SCX_CPUPERF_ONE / 4)
		util = SCX_CPUPERF_ONE;
	scx_bpf_cpuperf_set(cpu, util);
	cc->last_eval = now;
	cc->prev_busy = cc->busy_ns;
}

static __always_inline bool
uncontested(u32 nt, u64 now)
{
	struct task_struct *head;
	u32 t;

	head = __COMPAT_scx_bpf_dsq_peek(AUCTION_DSQ_STARVED);
	if (head && now > head->scx.dsq_vtime &&
	    now - head->scx.dsq_vtime > sync_wait_ns)
		return false;
	bpf_for(t, 0, nt) {
		struct auction_task_ctx *th;

		head = __COMPAT_scx_bpf_dsq_peek(tier_dsq(t));
		if (!head)
			continue;
		th = get_task_ctx(head);
		if (!th || (now > th->enq_at_ns &&
			    now - th->enq_at_ns > sync_wait_ns))
			return false;
	}
	return true;
}

/* ── sched_ext ops ───────────────────────────────────────────────────────── */

s32
BPF_STRUCT_OPS(auction_select_cpu,
	       struct task_struct *p,
	       s32                 prev_cpu,
	       u64                 wake_flags)
{
	struct auction_ctx *gdata = get_ctx();
	struct auction_task_ctx *tctx;
	bool is_idle = false;
	s32 cpu = -1;
	u32 nt = nr_tiers_of(gdata);
	u32 i, n, prev_tier;

	tctx = get_task_ctx(p);
	if (tctx) {
		tctx->wake_prev_cpu = prev_cpu;
		tctx->wake_hint = (wake_flags & SCX_WAKE_SYNC) ?
			(s32)bpf_get_smp_processor_id() : prev_cpu;
	}

	if (idle_pick == IDLE_PICK_CORE) {
		u32 t;

		bpf_for(t, 0, nt - 1) {
			const struct cpumask *tm = tier_cpumask(t);

			if (!tm)
				continue;
			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
						     tm, SCX_PICK_IDLE_CORE);
			if (cpu >= 0)
				break;
		}
		if (cpu < 0)
			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
						     p->cpus_ptr,
						     SCX_PICK_IDLE_CORE);
		if (cpu < 0)
			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
						     p->cpus_ptr, 0);
		if (cpu < 0) {
			cpu = prev_cpu;
			goto no_idle;
		}
		is_idle = true;
		goto have_cpu;
	}

	/*
	 * Fast-tier scan (model §2.4 Allocation rule, refined):  prefer an
	 * idle CPU of the fastest tiers first — "land on the strongest core
	 * that's free".  Avoids the select_cpu_dfl bias toward prev_cpu which
	 * routinely strands single-threaded passmark workers on E-cores.
	 *
	 * Fast path: cache-warm prev_cpu wins if it is an idle tier-0 CPU.
	 */
	if (prev_cpu >= 0 && cpu_tier((u32)prev_cpu) == 0 &&
	    bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr) &&
	    scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
		cpu = prev_cpu;
		is_idle = true;
		goto have_cpu;
	}

	/*
	 * Scan the loader's capacity-ordered CPU list, every tier but the
	 * slowest (all CPUs on a homogeneous machine).
	 */
	n = gdata ? gdata->nr_ranked : 0;
	if (n > MAX_CPUS)
		n = MAX_CPUS;
	prev_tier = prev_cpu >= 0 ? cpu_tier((u32)prev_cpu) : MAX_TIERS;
	bpf_for(i, 0, n) {
		u32 key = i;
		u32 *c = bpf_map_lookup_elem(&cpu_rank, &key);
		u32 t;

		if (!c)
			break;
		t = cpu_tier(*c);
		if (nt > 1 && t + 1 >= nt)
			break;
		if (t && t == prev_tier) {
			prev_tier = MAX_TIERS;
			if (bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr) &&
			    scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
				cpu = prev_cpu;
				is_idle = true;
				break;
			}
		}
		if (!bpf_cpumask_test_cpu(*c, p->cpus_ptr))
			continue;
		if (scx_bpf_test_and_clear_cpu_idle(*c)) {
			cpu = *c;
			is_idle = true;
			break;
		}
	}

	/* No idle fast CPU: fall back to default selector (lets idle E be picked). */
	if (cpu < 0)
		cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

no_idle:
	if (sync_local && !is_idle && (wake_flags & SCX_WAKE_SYNC) &&
	    uncontested(nt, bpf_ktime_get_ns())) {
		s32 w = bpf_get_smp_processor_id();

		if (bpf_cpumask_test_cpu(w, p->cpus_ptr) &&
		    !scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)w)) {
			struct task_struct *waker = bpf_get_current_task_btf();

			if ((waker->scx.flags & SCX_TASK_QUEUED) &&
			    !(waker->flags & PF_EXITING)) {
				if (waker->scx.slice > sync_wait_ns)
					scx_bpf_task_set_slice(waker, sync_wait_ns);
				stat_inc(STAT_SYNC_HANDOFF);
				scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL,
						   cpu_tier((u32)w) == 0 ?
						   AUCTION_SLICE_P : AUCTION_SLICE_E,
						   0);
				return w;
			}
		}
	}

have_cpu:
	if (cpu >= 0 && is_idle && sync_local && (wake_flags & SCX_WAKE_SYNC) &&
	    cpu == (s32)bpf_get_smp_processor_id()) {
		struct task_struct *waker = bpf_get_current_task_btf();

		if ((waker->scx.flags & SCX_TASK_QUEUED) &&
		    waker->scx.slice > sync_wait_ns)
			scx_bpf_task_set_slice(waker, sync_wait_ns);
	}
	if (cpu >= 0 && is_idle) {
		stat_inc(STAT_DIRECT_IDLE);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL,
				   cpu_tier((u32)cpu) == 0 ? AUCTION_SLICE_P
							   : AUCTION_SLICE_E,
				   0);
	}

	return cpu;
}

void
BPF_STRUCT_OPS(auction_enqueue, struct task_struct *p, u64 enq_flags)
{
	struct auction_ctx      *gdata = get_ctx();
	struct auction_task_ctx *tctx  = get_task_ctx(p);
	u32 weight, tiers, nt, best, tier, m, t;
	u64 now, len_ns, slice_ns, dsq_id, vtime;
	s64 best_phi = 0;
	bool is_wakeup, from_select;

	/*
	 * ops.enqueue must always hand the task to some DSQ; returning
	 * without inserting leaves it runnable but unqueued until the
	 * watchdog ejects the scheduler.
	 */
	if (!gdata || !tctx) {
		stat_inc(STAT_NO_CTX);
		scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, AUCTION_SLICE_P,
				   enq_flags);
		return;
	}

	now     = bpf_ktime_get_ns();
	weight  = p->scx.weight       ?: 1;
	tctx->weight_cached = weight;
	is_wakeup = (enq_flags & SCX_ENQ_WAKEUP) || !tctx->ran;
	from_select = is_wakeup && tctx->wake_prev_cpu >= 0;
	if (!from_select)
		tctx->wake_hint = scx_bpf_task_cpu(p);

	/* Credits the preceding sleep; no-op for preempt re-enqueues. */
	budget_replenish(tctx, now);

	/*
	 * Tier routing: κ* = argmax_κ φ_κ over the tiers the task may run on,
	 * ties to the faster tier, re-evaluated on every enqueue.  Within one
	 * burst l_i only grows, so φ only falls and a preempted task moves to
	 * a slower tier at most once per burst — no ping-pong.  A task whose
	 * affinity excludes a tier is never queued there: that tier's CPUs
	 * could not run it and the other tiers' CPUs only look at it when
	 * their own DSQ is empty.
	 */
	nt     = nr_tiers_of(gdata);
	len_ns = task_len_ns(tctx);
	tiers  = task_tiers(p, nt);
	best   = MAX_TIERS;
	bpf_for(t, 0, nt) {
		s64 phi;

		if (!(tiers & (1u << t)))
			continue;
		phi = phi_on(gdata, weight, len_ns, t, NULL);
		if (best == MAX_TIERS || phi > best_phi) {
			best = t;
			best_phi = phi;
		}
	}
	if (best >= nt)
		best = 0;
	tier = best;

	/*
	 * Latency guard (wake_preempt): an established φ > 0 SCHED_NORMAL
	 * wake-up (tctx->ran ensures newly forked neutral-prior hogs do not
	 * preempt) takes over a CPU running a sustained hog past
	 * hog_min_run_ns.  Against a hog its VCG payment is ≤ 0, so this runs
	 * before the budget floor.
	 */
	if (wake_preempt && (enq_flags & SCX_ENQ_WAKEUP) && tctx->ran &&
	    !p->policy && best_phi > 0) {
		s32 victim = claim_hog_cpu(p, gdata, best, now);

		if (victim >= 0) {
			u32 v_tier = cpu_tier_clamped((u32)victim, nt);
			u32 v_m;

			tctx->phi_enq = phi_on(gdata, weight, len_ns, v_tier,
					       &v_m);
			tctx->m_enq   = v_m;
			tctx->wake_prev_cpu = -1;
			stat_inc(STAT_PREEMPT);
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)victim,
					   v_tier ? AUCTION_SLICE_E
						  : AUCTION_SLICE_P,
					   enq_flags | SCX_ENQ_PREEMPT);
			return;
		}
	}

	/*
	 * Budget admissibility (theory Proposition 1), cheap conservative
	 * form: a task whose bucket is below starve_floor_pct of B_i^max goes
	 * straight to STARVED instead of wasting a dispatch tick on an auction
	 * it will probably lose.  The exact p ≤ B check happens at dispatch.
	 */
	if (tctx->budget_max &&
	    tctx->budget * 100 < tctx->budget_max * starve_floor_pct) {
		tctx->phi_enq = phi_on(gdata, weight, len_ns, tier, &m);
		tctx->m_enq   = m;
		dsq_id   = AUCTION_DSQ_STARVED;
		slice_ns = AUCTION_SLICE_P;
		vtime    = now;               /* STARVED is FIFO by exile time */
		stat_inc(STAT_ENQ_STARVED);
		goto insert;
	}

	/*
	 * Asymmetric spill to a slower tier (extension §X.1 mirrored from
	 * s4).  When the chosen tier's queue is saturated and relatively more
	 * crowded than a slower tier in normalised depth, route the task to
	 * the first such tier to keep all cores busy on big-P / small-E and
	 * big-E / small-P silicon alike.  Cross-multiplied to avoid a 64-bit
	 * divide on the hot path:
	 *   Q_κ · K_j > Q_j · K_κ  ⇒  κ is the bottleneck, spill to j.
	 */
	{
		u32 k = best < MAX_TIERS ? best : 0;
		u32 kk = gdata->tier_cpus[k];
		u64 qk = scx_bpf_dsq_nr_queued(tier_dsq(k));
		u32 j;

		if (kk && qk >= kk && k + 1 == nt && nt > 2) {
			u32 d;

			bpf_for(d, 1, nt - 1) {
				u32 kj;
				u64 qj;

				j = nt - 1 - d;
				if (!(tiers & (1u << j)) || j >= MAX_TIERS)
					continue;
				kj = gdata->tier_cpus[j];
				if (!kj)
					continue;
				qj = scx_bpf_dsq_nr_queued(tier_dsq(j));
				if (qj < kj || qk * kj > qj * kk) {
					tier = j;
					stat_inc(STAT_SPILL);
					break;
				}
			}
		} else if (kk && qk >= kk) {
			bpf_for(j, k + 1, nt) {
				u32 kj;
				u64 qj;

				if (!(tiers & (1u << j)) || j >= MAX_TIERS)
					continue;
				kj = gdata->tier_cpus[j];
				if (!kj)
					continue;
				qj = scx_bpf_dsq_nr_queued(tier_dsq(j));
				if (qj < kj || qk * kj > qj * kk) {
					tier = j;
					stat_inc(STAT_SPILL);
					break;
				}
			}
		}
	}

	tctx->phi_enq = phi_on(gdata, weight, len_ns, tier, &m);
	tctx->m_enq   = m;
	dsq_id   = tier_dsq(tier);
	slice_ns = tier ? AUCTION_SLICE_E : AUCTION_SLICE_P;
	vtime    = encode_phi(tctx->phi_enq);

	/*
	 * Cache-warm pin on wake-up (extension §X.5 mirrored from s4).  If
	 * the task is waking and its previously-used CPU is in the chosen
	 * tier and currently idle, dispatch directly to that CPU's local
	 * DSQ — bypasses the auction queue but only when the resource is
	 * uncontested (consistent with theory §2.4: φ-argmax binds only when
	 * K_κ^t < |eligible tasks|).  Empirically saves a queue-trip + an
	 * IPI when the prev_cpu is already hot.
	 */
	if (is_wakeup) {
		s32 prev_cpu = tctx->wake_prev_cpu;
		tctx->wake_prev_cpu = -1;
		/* select_task_rq() skips ops.select_cpu for single-CPU tasks. */
		if (prev_cpu < 0 && p->nr_cpus_allowed == 1)
			prev_cpu = scx_bpf_task_cpu(p);
		if (prev_cpu >= 0 && cpu_tier((u32)prev_cpu) == tier &&
		    bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr) &&
		    scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
			stat_inc(STAT_PIN);
			scx_bpf_dsq_insert(p,
				SCX_DSQ_LOCAL_ON | (u64)prev_cpu,
				slice_ns, enq_flags);
			if ((s32)bpf_get_smp_processor_id() != prev_cpu)
				scx_bpf_kick_cpu(prev_cpu, SCX_KICK_IDLE);
			return;
		}
	}

	stat_inc(STAT_ENQ_T0 + (tier < MAX_TIERS ? tier : 0));
	tctx->enq_at_ns = now;

insert:
	scx_bpf_dsq_insert_vtime(p, dsq_id, slice_ns, vtime, enq_flags);

	/*
	 * Work-conservation kick: wake any idle CPU in the task's allowed set
	 * so a newly queued task does not wait for a peer's slice expiry.
	 */
	{
		s32 idle_cpu = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);
		if (idle_cpu >= 0 &&
		    idle_cpu != (s32)bpf_get_smp_processor_id())
			scx_bpf_kick_cpu(idle_cpu, SCX_KICK_IDLE);
	}

}

/*
 * Run one auction round on `src_dsq`.  Reads the head and the runner-up
 * (the next task this CPU may run) via a DSQ iterator, computes the VCG
 * payment for the winner, and:
 *   - dispatches it to SCX_DSQ_LOCAL if the payment fits the budget; or
 *   - moves it to AUCTION_DSQ_STARVED otherwise.
 * With tie_k set, an equal-φ task among the tie_k entries after the head
 * whose wake hint is this CPU wins instead of the head; φ_j is then the
 * head's, which is the same value, so the payment does not change.
 *
 * Returns true if a task was dispatched (SCX_DSQ_LOCAL got something) and
 * the caller should stop trying.
 *
 * MUST be __always_inline:  (1) the BPF verifier requires non-inlined
 * subprograms to return scalar int, not bool; (2) more importantly, the
 * bpf_iter_scx_dsq_* reference must be released along every control-flow
 * path of the enclosing function, which is awkward to express across a
 * subprogram boundary.
 */
static __always_inline bool
auction_try_round(u64 src_dsq, u64 w_bar, s32 cpu)
{
	struct bpf_iter_scx_dsq it;
	struct task_struct *p_head, *p_top, *p_runner = NULL, *p;
	struct auction_task_ctx *t_top, *t_runner;
	s64 phi_runner = 0;
	s64 payment;
	u32 m_top = 0, m_runner = 0;
	bool dispatched = false;
	bool head_local;
	u32 i;
	int err;

	/*
	 * Allocate the iter unconditionally — BPF verifier tracks the
	 * reference even on failure, so destroy MUST be called on every path.
	 */
	err = bpf_iter_scx_dsq_new(&it, src_dsq, 0);
	if (err)
		goto out;

	p_head = bpf_iter_scx_dsq_next(&it);
	if (!p_head)
		goto out;

	/*
	 * CPU-affinity guard.  scx_bpf_dsq_move(&it, p, SCX_DSQ_LOCAL, 0)
	 * unconditionally targets the *calling* CPU's local DSQ; the kernel
	 * crashes with "SCX_DSQ_LOCAL[_ON] target CPU N not allowed" if p is
	 * pinned away from us (typical case: per-CPU kworkers).  Redirect
	 * such tasks to an idle allowed CPU's local DSQ and treat this round
	 * as a non-dispatch.  With no idle allowed CPU the task stays queued
	 * (committing it to a busy CPU's local DSQ would make it wait out that
	 * CPU's slice while another allowed CPU may go idle first) and the
	 * auction runs on the first entry this CPU may run.
	 *
	 * Auction math is intentionally skipped here — the task was never a
	 * legitimate candidate for the current core, so it never competed.
	 * Routing to an idle peer is pure work conservation and does not
	 * touch budget or \bar W_κ.
	 */
	if (!bpf_cpumask_test_cpu((u32)cpu, p_head->cpus_ptr)) {
		s32 dst = scx_bpf_pick_idle_cpu(p_head->cpus_ptr, 0);
		if (dst >= 0) {
			scx_bpf_dsq_move(&it, p_head,
					 SCX_DSQ_LOCAL_ON | (u64)dst, 0);
			scx_bpf_kick_cpu(dst, SCX_KICK_IDLE);
			goto out;
		}
		p_head = NULL;
		bpf_for(i, 0, SCAN_MAX) {
			p = bpf_iter_scx_dsq_next(&it);
			if (!p)
				break;
			if (bpf_cpumask_test_cpu((u32)cpu, p->cpus_ptr)) {
				p_head = p;
				break;
			}
		}
		if (!p_head)
			goto out;
	}

	p_top = p_head;
	head_local = !tie_k || task_hint(p_head) == cpu;
	bpf_for(i, 0, SCAN_MAX) {
		p = bpf_iter_scx_dsq_next(&it);
		if (!p)
			break;
		if (!bpf_cpumask_test_cpu((u32)cpu, p->cpus_ptr))
			continue;
		if (!head_local && i < tie_k &&
		    p->scx.dsq_vtime == p_head->scx.dsq_vtime &&
		    task_hint(p) == cpu) {
			p_top = p;
			p_runner = p_head;
			stat_inc(STAT_TIE_LOCAL);
			break;
		}
		if (!p_runner)
			p_runner = p;
		if (head_local || i + 1 >= tie_k ||
		    p->scx.dsq_vtime != p_head->scx.dsq_vtime)
			break;
	}

	t_top = get_task_ctx(p_top);
	if (!t_top)
		goto out;

	m_top = t_top->m_enq;

	if (p_runner) {
		t_runner = get_task_ctx(p_runner);
		if (t_runner) {
			phi_runner = t_runner->phi_enq;
			m_runner   = t_runner->m_enq;
		}
	}

	payment = vcg_payment(phi_runner, m_runner, m_top, w_bar);

	/*
	 * Budget check (theory §2.4, Proposition 1).
	 * Negative payments are clamped to zero: VCG never credits budget.
	 */
	if (payment <= 0 || (u64)payment <= t_top->budget) {
		/*
		 * SCX_DSQ_LOCAL is a built-in per-CPU FIFO queue — kernel
		 * rejects vtime ordering on it, so the bare move() is correct.
		 * The tier DSQ is shared: another CPU may have taken p_top
		 * since the iterator saw it, in which case the move fails and
		 * nothing is charged.
		 */
		if (scx_bpf_dsq_move(&it, p_top, SCX_DSQ_LOCAL, 0)) {
			budget_charge(t_top, payment);
			stat_inc(STAT_AUCTION_WIN);
			dispatched = true;
		}
	} else {
		/*
		 * Cannot afford the auction — exile to STARVED.
		 *
		 * STARVED is a PRIQ DSQ (every insert uses a vtime), so a bare
		 * scx_bpf_dsq_move() would FIFO-insert and crash with "DSQ
		 * already had PRIQ-enqueued tasks".  The vtime is the exile
		 * time: STARVED is FIFO so its head is always the task that
		 * has waited longest, which is what the age bound in
		 * auction_dispatch() relies on.
		 */
		scx_bpf_dsq_move_set_vtime(&it, bpf_ktime_get_ns());
		if (scx_bpf_dsq_move_vtime(&it, p_top, AUCTION_DSQ_STARVED, 0)) {
			stat_inc(STAT_EXILE);
			kick_for(p_top);
		}
	}

out:
	bpf_iter_scx_dsq_destroy(&it);
	return dispatched;
}

/*
 * True once the head of STARVED has waited longer than STARVED_MAX_WAIT_NS.
 * STARVED is ordered by exile time, so the head's vtime is its exile stamp,
 * and if the head has not expired nothing behind it has.  Lockless peek:
 * cheap enough for every dispatch.
 */
static __always_inline bool
starved_head_expired(u64 now)
{
	struct task_struct *p = __COMPAT_scx_bpf_dsq_peek(AUCTION_DSQ_STARVED);
	u64 since;

	if (!p)
		return false;
	since = p->scx.dsq_vtime;
	return now > since && now - since > STARVED_MAX_WAIT_NS;
}

/*
 * Serve the oldest STARVED task this CPU may run, if it has itself waited
 * longer than STARVED_MAX_WAIT_NS.  The expired head may be pinned
 * elsewhere; move_to_local() would then hand this CPU the first runnable
 * task behind it whether or not that one had expired.
 */
static __always_inline bool
serve_expired_starved(s32 cpu, u64 now, bool protect)
{
	struct task_struct *p;
	bool served = false;

	if (!starved_head_expired(now))
		return false;

	bpf_for_each(scx_dsq, p, AUCTION_DSQ_STARVED, 0) {
		u64 since = p->scx.dsq_vtime;
		struct auction_task_ctx *t;

		if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
			continue;
		if (now <= since || now - since <= STARVED_MAX_WAIT_NS)
			break;
		if (!scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, SCX_DSQ_LOCAL, 0))
			continue;
		t = get_task_ctx(p);
		if (t)
			t->aged = protect;
		served = true;
		break;
	}
	return served;
}

static __always_inline bool
starved_entry_ok(struct task_struct *p, s32 cpu, bool positive)
{
	struct auction_task_ctx *t;

	if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
		return false;
	if (!positive)
		return true;
	t = get_task_ctx(p);
	return t && t->phi_enq > 0;
}

static __always_inline bool
starved_take(s32 cpu, bool positive)
{
	struct bpf_iter_scx_dsq it;
	struct task_struct *p, *pick = NULL;
	u32 scan = positive ? STARVED_BYPASS_SCAN : tie_k + 1;
	bool moved = false;
	u32 i;

	if (!positive && !tie_k)
		return scx_bpf_dsq_move_to_local(AUCTION_DSQ_STARVED, 0);
	if (scan > STARVED_BYPASS_SCAN)
		scan = STARVED_BYPASS_SCAN;
	if (bpf_iter_scx_dsq_new(&it, AUCTION_DSQ_STARVED, 0))
		goto out;
	bpf_for(i, 0, STARVED_BYPASS_SCAN) {
		if (i >= scan)
			break;
		p = bpf_iter_scx_dsq_next(&it);
		if (!p)
			break;
		if (!starved_entry_ok(p, cpu, positive))
			continue;
		if (!pick)
			pick = p;
		if (!tie_k || task_hint(p) == cpu) {
			if (p != pick)
				stat_inc(STAT_TIE_LOCAL);
			pick = p;
			break;
		}
	}
	if (pick)
		moved = scx_bpf_dsq_move(&it, pick, SCX_DSQ_LOCAL, 0);
out:
	bpf_iter_scx_dsq_destroy(&it);
	if (!moved && !positive)
		moved = scx_bpf_dsq_move_to_local(AUCTION_DSQ_STARVED, 0);
	return moved;
}

/*
 * Move every task that has waited in tier DSQ @dsq_id for longer than
 * CLUSTER_MAX_WAIT_NS to STARVED, keyed by its original enqueue time so it
 * lands ahead of later exiles and is picked up by the STARVED age bound.
 */
static __always_inline void
demote_expired(u64 dsq_id, u64 now)
{
	struct task_struct *p;

	bpf_for_each(scx_dsq, p, dsq_id, 0) {
		struct auction_task_ctx *t = get_task_ctx(p);
		u64 at;

		if (!t)
			continue;
		at = t->enq_at_ns;
		if (!at || now <= at || now - at <= CLUSTER_MAX_WAIT_NS)
			continue;
		scx_bpf_dsq_move_set_vtime(BPF_FOR_EACH_ITER, at);
		if (scx_bpf_dsq_move_vtime(BPF_FOR_EACH_ITER, p,
					   AUCTION_DSQ_STARVED, 0)) {
			stat_inc(STAT_DEMOTE);
			kick_for(p);
		}
	}
}

/* Rate-limited: one CPU scans every tier DSQ per AGE_SCAN_PERIOD_NS. */
static __always_inline void
age_tier_dsqs(u64 now, u32 nt)
{
	u64 last = age_scan_last;
	u32 t;

	if (now - last < AGE_SCAN_PERIOD_NS)
		return;
	if (__sync_val_compare_and_swap(&age_scan_last, last, now) != last)
		return;

	bpf_for(t, 0, nt)
		demote_expired(tier_dsq(t), now);
}

static __always_inline bool
head_positive_for(u64 dsq_id, s32 cpu)
{
	struct task_struct *head = __COMPAT_scx_bpf_dsq_peek(dsq_id);

	return head && key_positive(head->scx.dsq_vtime) &&
	       bpf_cpumask_test_cpu(cpu, head->cpus_ptr);
}

static __always_inline s32
steal_tier(u32 t, u32 d, u32 nt, bool faster)
{
	if (faster)
		return t >= d ? (s32)(t - d) : -1;
	return t + d < nt ? (s32)(t + d) : -1;
}

/*
 * Free disposal across tiers: a CPU whose own tier DSQ holds no φ > 0
 * bid serves one from another tier DSQ (nearest tier first, faster before
 * slower) or an admissible φ > 0 STARVED task before any φ ≤ 0 work.
 * Against φ ≤ 0 rivals a positive bidder's VCG price is ≤ 0, so it can
 * pay (Proposition 1).
 */
static __always_inline bool
positive_elsewhere(s32 cpu, u32 t, u32 nt)
{
	u32 d;

	bpf_for(d, 1, nt) {
		s32 x;

		x = steal_tier(t, d, nt, true);
		if (x >= 0 && head_positive_for(tier_dsq(x), cpu) &&
		    scx_bpf_dsq_move_to_local(tier_dsq(x), 0))
			return true;
		x = steal_tier(t, d, nt, false);
		if (x >= 0 && head_positive_for(tier_dsq(x), cpu) &&
		    scx_bpf_dsq_move_to_local(tier_dsq(x), 0))
			return true;
	}
	return starved_take(cpu, true);
}

/*
 * Latency guard (starved_bypass): when the best queued work this CPU would
 * otherwise run is a sustained hog (len ≥ HOG_LEN_NS and φ ≤ 0) and @prev is
 * not a non-hog incumbent, serve the oldest runnable non-hog STARVED task.
 * Covers non-hog tasks with φ ≤ 0 (e.g. ~10-20 ms UI frames) that fd_dispatch
 * skips, while leaving single-slice bursts (< HOG_LEN_NS) untouched.
 */
static __always_inline bool
serve_starved_over_hogs(s32 cpu, struct task_struct *prev, u64 self_dsq,
			u32 tier, u32 nt, const struct auction_ctx *gdata)
{
	struct task_struct *head, *p;
	struct auction_task_ctx *th;
	bool served = false;
	u32 d, n = 0;

	if (!starved_bypass || !scx_bpf_dsq_nr_queued(AUCTION_DSQ_STARVED))
		return false;

	head = __COMPAT_scx_bpf_dsq_peek(self_dsq);
	if (!head) {
		bpf_for(d, 1, nt) {
			s32 x = steal_tier(tier, d, nt, true);

			if (x >= 0)
				head = __COMPAT_scx_bpf_dsq_peek(tier_dsq(x));
			if (head)
				break;
			x = steal_tier(tier, d, nt, false);
			if (x >= 0)
				head = __COMPAT_scx_bpf_dsq_peek(tier_dsq(x));
			if (head)
				break;
		}
	}
	if (!head || key_positive(head->scx.dsq_vtime))
		return false;

	th = get_task_ctx(head);
	if (!th || task_len_ns(th) < HOG_LEN_NS)
		return false;

	if (prev && (prev->scx.flags & SCX_TASK_QUEUED)) {
		struct auction_task_ctx *tp = get_task_ctx(prev);

		if (tp && !tp->yielded) {
			u64 llen = live_len(prev, tp);

			if (llen < HOG_LEN_NS ||
			    phi_on(gdata, prev->scx.weight ?: 1, llen, tier,
				   NULL) > 0)
				return false;
		}
	}

	bpf_for_each(scx_dsq, p, AUCTION_DSQ_STARVED, 0) {
		struct auction_task_ctx *t;

		if (++n > STARVED_BYPASS_SCAN)
			break;
		if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
			continue;
		t = get_task_ctx(p);
		if (!t || task_len_ns(t) >= HOG_LEN_NS)
			continue;
		served = scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p,
					  SCX_DSQ_LOCAL, 0);
		break;
	}
	return served;
}

/*
 * Incumbent continuation.  @prev has used up its slice but is still
 * runnable; it competes with the first task of this CPU's tier DSQ that
 * may run here, as if it were queued there.  If its φ is strictly higher
 * and it can afford the VCG payment with that task as runner-up, extend
 * its slice and keep it on the CPU (cache-warm, no queue round-trip).
 * Ties go to the queue, so equal-φ tasks still round-robin; a task that
 * called sched_yield() always gives way.
 *
 * A kept task gets no ops.stopping/ops.running pair, so it is priced by
 * its live burst (including the run in progress) — its φ must fall as the
 * burst grows, or one incumbent could hold the core indefinitely on a
 * stale length — and that run is folded into the accounting only if it is
 * actually kept (otherwise ops.stopping does it).
 */
static __always_inline bool
keep_prev(struct task_struct *prev, s32 cpu, u64 dsq_id, u32 tier, u64 w_bar,
	  struct auction_runtime *rt, const struct auction_ctx *gdata)
{
	struct auction_task_ctx *tp, *th;
	struct task_struct *head = NULL, *p;
	s64 phi_prev, phi_head = 0, payment;
	u32 m_prev, m_head = 0;
	u64 exec, burst;
	u32 seen = 0;

	if (!prev || !(prev->scx.flags & SCX_TASK_QUEUED))
		return false;

	tp = get_task_ctx(prev);
	if (!tp || tp->yielded)
		return false;

	head = __COMPAT_scx_bpf_dsq_peek(dsq_id);
	if (!head)
		return false;
	if (!bpf_cpumask_test_cpu(cpu, head->cpus_ptr)) {
		head = NULL;
		bpf_for_each(scx_dsq, p, dsq_id, 0) {
			if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr)) {
				head = p;
				break;
			}
			if (++seen >= SCAN_MAX)
				break;
		}
		if (!head)
			return false;
	}

	exec  = prev->se.sum_exec_runtime;
	burst = tp->burst_ns;
	if (tp->on_cpu && exec > tp->exec_at_run)
		burst += exec - tp->exec_at_run;

	phi_prev = phi_on(gdata, prev->scx.weight ?: 1, len_with_burst(tp, burst),
			  tier, &m_prev);
	if (encode_phi(phi_prev) >= head->scx.dsq_vtime)
		return false;

	th = get_task_ctx(head);
	if (th) {
		phi_head = th->phi_enq;
		m_head   = th->m_enq;
	}

	payment = vcg_payment(phi_head, m_head, m_prev, w_bar);
	if (payment > 0 && (u64)payment > tp->budget)
		return false;

	if (tp->on_cpu)
		account_run(prev, tp, rt, gdata);
	budget_charge(tp, payment);
	tp->phi_enq = phi_prev;
	tp->m_enq   = m_prev;
	prev->scx.slice = tier ? AUCTION_SLICE_E : AUCTION_SLICE_P;
	return true;
}

void
BPF_STRUCT_OPS(auction_dispatch, s32 cpu, struct task_struct *prev)
{
	struct auction_runtime *rt = get_rt();
	struct auction_ctx *gdata = get_ctx();
	struct cpu_ctx *cc;
	u32 nt, tier, d;
	u64 self_dsq, w_bar_self, now;
	int attempt;

	if (!rt || !gdata)
		return;

	nt         = nr_tiers_of(gdata);
	tier       = cpu_tier_clamped((u32)cpu, nt);
	self_dsq   = tier_dsq(tier);
	w_bar_self = rt->w_bar[tier < MAX_TIERS ? tier : 0];

	if (prev && (prev->scx.flags & SCX_TASK_QUEUED)) {
		struct auction_task_ctx *tp = get_task_ctx(prev);

		if (tp)
			tp->aged = 0;
	}

	/*
	 * Phase 0 — liveness.  Tasks that have lost the tier auction for
	 * CLUSTER_MAX_WAIT_NS are demoted to STARVED, and the STARVED head
	 * gets the CPU once it has waited STARVED_MAX_WAIT_NS: at most once
	 * per AGED_PERIOD_NS on each CPU while φ > 0 work is waiting, and
	 * ahead of any φ ≤ 0 work otherwise.
	 */
	now = bpf_ktime_get_ns();
	age_tier_dsqs(now, nt);
	cc = get_cpu_ctx();
	if (cc && now - cc->aged_at >= AGED_PERIOD_NS &&
	    serve_expired_starved(cpu, now, true)) {
		cc->aged_at = now;
		stat_inc(STAT_STARVED_AGED);
		return;
	}

	if (!head_positive_for(self_dsq, cpu)) {
		if (fd_dispatch && positive_elsewhere(cpu, tier, nt)) {
			stat_inc(STAT_FD_SERVE);
			return;
		}
		if (serve_expired_starved(cpu, now, false)) {
			stat_inc(STAT_STARVED_AGED);
			return;
		}
	}

	/* Phase 0a — non-hog STARVED tasks never wait behind sustained hogs. */
	if (serve_starved_over_hogs(cpu, prev, self_dsq, tier, nt, gdata)) {
		stat_inc(STAT_STARVED_HOG);
		return;
	}

	/* Phase 0b — the incumbent defends its core against the queue head. */
	if (keep_prev(prev, cpu, self_dsq, tier, w_bar_self, rt, gdata)) {
		stat_inc(STAT_KEEP_PREV);
		return;
	}

	/*
	 * Phase 1 — auction on the local tier.  Run up to N rounds: each
	 * losing round (STARVED exile) consumes the current top, so the next
	 * round operates on the previous runner-up.  Bounded by
	 * DISPATCH_AUCTION_TRIES for the BPF verifier.  Fast-path: when there
	 * is at most one queued task the auction is degenerate (no runner-up)
	 * — short-circuit via move_to_local, saving an iter alloc + destroy
	 * round-trip.  move_to_local silently skips a task this CPU may not
	 * run; the auction round's affinity guard then redirects it.
	 */
	{
		u64 nr = scx_bpf_dsq_nr_queued(self_dsq);

		if (nr == 1 && scx_bpf_dsq_move_to_local(self_dsq, 0))
			return;
		if (nr >= 1) {
			bpf_for(attempt, 0, DISPATCH_AUCTION_TRIES) {
				if (!scx_bpf_dsq_nr_queued(self_dsq))
					break;
				if (auction_try_round(self_dsq, w_bar_self, cpu))
					return;
			}
			/*
			 * Every round was spent on redirects or exiles.  Do not
			 * leave this CPU idle while its own tier still has a
			 * task it may run (e.g. one pinned here, queued behind
			 * tasks pinned elsewhere): take the best such task.
			 */
			if (scx_bpf_dsq_nr_queued(self_dsq) &&
			    scx_bpf_dsq_move_to_local(self_dsq, 0))
				return;
		}
	}

	/*
	 * Phase 2 — cross-tier steal (theory §2.4 work-conservation: an
	 * unused quantum is lost forever), nearest tier first, faster before
	 * slower.  Use the plain FIFO drain on the foreign DSQ — the auction
	 * was already evaluated when those tasks were enqueued for THAT tier,
	 * so re-running VCG with the wrong \bar W_κ would introduce noise.
	 * move_to_local skips tasks incompatible with the calling CPU's
	 * affinity automatically.
	 */
	bpf_for(d, 1, nt) {
		s32 x = steal_tier(tier, d, nt, true);

		if (x >= 0 && scx_bpf_dsq_move_to_local(tier_dsq(x), 0)) {
			stat_inc(STAT_STEAL);
			return;
		}
		x = steal_tier(tier, d, nt, false);
		if (x >= 0 && scx_bpf_dsq_move_to_local(tier_dsq(x), 0)) {
			stat_inc(STAT_STEAL);
			return;
		}
	}

	/*
	 * Phase 3 — STARVED queue, when no tier has anything for this CPU.
	 * Bypasses the VCG check entirely: tasks here have already been
	 * rejected once.  Oldest exile first.
	 */
	if (starved_take(cpu, false))
		stat_inc(STAT_STARVED_IDLE);
}

static __always_inline bool
claim_bid(struct task_struct *p, u64 now)
{
	struct auction_task_ctx *t = get_task_ctx(p);
	u64 last;

	if (!t)
		return false;
	last = t->revoke_claim_ns;
	if (last && (s64)(now - last) < (s64)(2 * revoke_min_ns))
		return false;
	return __sync_val_compare_and_swap(&t->revoke_claim_ns, last, now) == last;
}

static __always_inline bool
claim_in_tier(u64 dsq_id, s32 cpu, u64 now)
{
	struct task_struct *p;
	u32 seen = 0;

	bpf_for_each(scx_dsq, p, dsq_id, 0) {
		if (!key_positive(p->scx.dsq_vtime) || ++seen > SCAN_MAX)
			break;
		if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr) && claim_bid(p, now))
			return true;
	}
	return false;
}

static __always_inline bool
claim_waiting_bid(s32 cpu, u32 t, u32 nt, u64 now)
{
	struct task_struct *p;
	u32 d, seen = 0;

	if (claim_in_tier(tier_dsq(t), cpu, now))
		return true;
	if (!fd_dispatch)
		return false;

	bpf_for(d, 1, nt) {
		s32 x = steal_tier(t, d, nt, true);

		if (x >= 0 && claim_in_tier(tier_dsq(x), cpu, now))
			return true;
		x = steal_tier(t, d, nt, false);
		if (x >= 0 && claim_in_tier(tier_dsq(x), cpu, now))
			return true;
	}

	bpf_for_each(scx_dsq, p, AUCTION_DSQ_STARVED, 0) {
		if (starved_entry_ok(p, cpu, true) && claim_bid(p, now))
			return true;
		if (++seen >= SCAN_MAX / 2)
			break;
	}
	return false;
}

/*
 * Revocable φ ≤ 0 allocations.  A running task whose live φ on this tier
 * has fallen to ≤ 0 adds no welfare (free disposal); once it has held the
 * core for revoke_min_ns, and a φ > 0 bid that this CPU's dispatch would
 * serve is waiting, its slice ends at this tick.  φ > 0 tasks are never
 * revoked, so contracts between positive bidders stay atomic.
 */
void
BPF_STRUCT_OPS(auction_tick, struct task_struct *p)
{
	struct auction_ctx *gdata;
	struct auction_task_ctx *tctx;
	u64 exec, ran;
	u32 nt, tier;
	s32 cpu;
	s64 phi;

	if (cpuperf_mode == CPUPERF_UTIL)
		cpuperf_update(bpf_get_smp_processor_id(), bpf_ktime_get_ns());

	if (!revoke_neg || !p->scx.slice)
		return;

	gdata = get_ctx();
	tctx  = get_task_ctx(p);
	if (!gdata || !tctx || !tctx->on_cpu || tctx->aged)
		return;

	exec = p->se.sum_exec_runtime;
	ran  = exec > tctx->exec_at_run ? exec - tctx->exec_at_run : 0;
	if (ran < revoke_min_ns)
		return;

	nt   = nr_tiers_of(gdata);
	cpu  = scx_bpf_task_cpu(p);
	tier = cpu_tier_clamped((u32)cpu, nt);
	if (tctx->burst_ns + ran < revoke_hog_ns &&
	    phi_on(gdata, tctx->weight_cached ?: 1, tctx->len_est_ns, tier,
		   NULL) > 0)
		return;
	phi  = phi_on(gdata, tctx->weight_cached ?: 1,
		      len_with_burst(tctx, tctx->burst_ns + ran), tier, NULL);
	if (phi > 0)
		return;

	if (!claim_waiting_bid(cpu, tier, nt, bpf_ktime_get_ns()))
		return;

	scx_bpf_task_set_slice(p, 0);
	stat_inc(STAT_REVOKE);
}

void
BPF_STRUCT_OPS(auction_running, struct task_struct *p)
{
	struct auction_ctx *gdata = get_ctx();
	struct auction_task_ctx *tctx = get_task_ctx(p);
	u64 now = bpf_ktime_get_ns();

	if (cpuperf_mode == CPUPERF_UTIL) {
		struct cpu_ctx *cc = get_cpu_ctx();

		if (cc)
			cc->run_at = now;
	}

	if (!tctx) {
		set_cpu_hog_at(0);
		return;
	}

	/* Wake-ups placed by select_cpu skip ops.enqueue; credit them here. */
	budget_replenish(tctx, now);

	tctx->exec_at_run = p->se.sum_exec_runtime;
	tctx->revoke_claim_ns = 0;
	tctx->ran_tier    = cpu_tier_clamped((u32)scx_bpf_task_cpu(p),
					     nr_tiers_of(gdata));
	tctx->on_cpu      = 1;
	tctx->yielded     = 0;

	set_cpu_hog_at(gdata ? hog_at_ns(gdata, tctx, p->scx.weight ?: 1,
					 tctx->ran_tier, now) : 0);
}

void
BPF_STRUCT_OPS(auction_stopping, struct task_struct *p, bool runnable)
{
	struct auction_ctx      *gdata = get_ctx();
	struct auction_runtime  *rt    = get_rt();
	struct auction_task_ctx *tctx  = get_task_ctx(p);

	set_cpu_hog_at(0);

	if (cpuperf_mode == CPUPERF_UTIL) {
		struct cpu_ctx *cc = get_cpu_ctx();
		u64 now = bpf_ktime_get_ns();

		if (cc && cc->run_at && now > cc->run_at)
			cc->busy_ns += now - cc->run_at;
		if (cc)
			cc->run_at = 0;
	}

	if (!gdata || !rt || !tctx)
		return;

	if (tctx->on_cpu) {
		account_run(p, tctx, rt, gdata);
		tctx->on_cpu = 0;
	}
	tctx->ran  = 1;
	tctx->aged = 0;
}

/*
 * l_i is the length of a CPU burst: runtime accumulated from wake-up to the
 * next sleep, across any number of preemptions.  Only a completed burst
 * feeds the EWMA, l̂ ← (7·l̂ + min(burst, L)) / 8 (α = 1/8 — same as s4); an
 * ongoing one is visible through task_len_ns().
 *
 * Keyed on SCX_DEQ_SLEEP rather than ops.stopping(runnable=false), which
 * also fires when a running task is dequeued for a property change
 * (affinity, nice, …) and immediately re-enqueued.  ops.stopping, and with
 * it the final account_run(), runs before this.
 */
void
BPF_STRUCT_OPS(auction_quiescent, struct task_struct *p, u64 deq_flags)
{
	struct auction_task_ctx *tctx;
	u64 burst;

	if (!(deq_flags & SCX_DEQ_SLEEP))
		return;

	tctx = get_task_ctx(p);
	if (!tctx)
		return;

	burst = tctx->burst_ns < LEN_CAP_NS ? tctx->burst_ns : LEN_CAP_NS;
	tctx->len_est_ns     = (tctx->len_est_ns * 7 + burst) >> 3;
	tctx->burst_ns       = 0;
	tctx->sleep_start_ns = bpf_ktime_get_ns();
}

/*
 * sched_yield(): with ops.yield implemented the kernel no longer zeroes the
 * slice itself.  Do that, and flag the task so keep_prev() does not hand
 * the CPU straight back to it.  yield_to() (@to != NULL) is not supported.
 */
bool
BPF_STRUCT_OPS(auction_yield, struct task_struct *from, struct task_struct *to)
{
	struct auction_task_ctx *tctx;

	if (to)
		return false;

	tctx = get_task_ctx(from);
	if (tctx)
		tctx->yielded = 1;
	from->scx.slice = 0;
	return false;
}

s32
BPF_STRUCT_OPS(auction_set_weight, struct task_struct *p, u32 new_weight)
{
	struct auction_task_ctx *tctx = get_task_ctx(p);
	u64 bmax_new;

	if (!tctx)
		return 0;
	if (!new_weight)
		new_weight = 1;

	bmax_new = (u64)new_weight * BUDGET_MUL;

	/*
	 * Proportionally scale the residual budget so a re-nice neither
	 * strips credit nor refills a drained bucket.
	 */
	if (tctx->budget_max) {
		u64 ratio = tctx->budget * bmax_new / tctx->budget_max;
		tctx->budget = ratio > bmax_new ? bmax_new : ratio;
	} else {
		tctx->budget = bmax_new;
	}
	tctx->budget_max    = bmax_new;
	tctx->weight_cached = new_weight;
	return 0;
}

/*
 * Allocate per-task storage where failure can be reported: ops.init_task
 * may sleep and its error aborts the fork / scheduler load cleanly, while
 * an allocation failure on a hot path would lose the task.
 */
s32
BPF_STRUCT_OPS_SLEEPABLE(auction_init_task, struct task_struct *p,
			 struct scx_init_task_args *args)
{
	if (!bpf_task_storage_get(&task_ctx_map, p, 0,
				  BPF_LOCAL_STORAGE_GET_F_CREATE))
		return -ENOMEM;
	return 0;
}

/*
 * (Re)entering sched_ext: reset the auction state.  Storage is kept across
 * disable/enable cycles (e.g. SCHED_FIFO and back) and freed with the task.
 */
void
BPF_STRUCT_OPS(auction_enable, struct task_struct *p)
{
	struct auction_task_ctx *tctx = get_task_ctx(p);
	u32 weight;

	if (!tctx)
		return;

	weight = p->scx.weight ?: 1;
	tctx->weight_cached  = weight;
	tctx->budget_max     = (u64)weight * BUDGET_MUL;
	tctx->budget         = tctx->budget_max;          /* fully funded at admission */
	tctx->len_est_ns     = neutral_prior ? 0 : QUANTUM;
	tctx->burst_ns       = 0;
	tctx->sleep_start_ns = 0;
	tctx->exec_at_run    = 0;
	tctx->wake_prev_cpu  = -1;
	tctx->wake_hint      = -1;
	tctx->revoke_claim_ns = 0;
	tctx->aged           = 0;
	tctx->phi_enq        = 0;
	tctx->m_enq          = 0;
	tctx->enq_at_ns      = 0;
	tctx->ran_tier       = 0;
	tctx->on_cpu         = 0;
	tctx->ran            = 0;
	tctx->yielded        = 0;
}

static __always_inline s32
init_tier_masks(void)
{
	u32 n = nr_cpu_bound();
	u32 t;

	bpf_for(t, 0, MAX_TIERS) {
		struct bpf_cpumask *m = bpf_cpumask_create();
		struct tier_mask_val *v;
		u32 key = t;
		s32 c;

		if (!m)
			return -ENOMEM;
		bpf_for(c, 0, n)
			if (cpu_tier((u32)c) == t)
				bpf_cpumask_set_cpu((u32)c, m);
		v = bpf_map_lookup_elem(&tier_masks, &key);
		if (!v) {
			bpf_cpumask_release(m);
			return -ENOENT;
		}
		m = bpf_kptr_xchg(&v->mask, m);
		if (m)
			bpf_cpumask_release(m);
	}
	return 0;
}

s32
BPF_STRUCT_OPS_SLEEPABLE(auction_init)
{
	struct auction_ctx *gdata = get_ctx();
	s32 ret;
	u32 t;

	ret = init_tier_masks();
	if (ret)
		return ret;

	if (gdata) {
		if (!gdata->nr_tiers)
			gdata->nr_tiers = 1;
		if (!gdata->tier_cap[0])
			gdata->tier_cap[0] = CAPACITY_SCALE;
		if (!gdata->tier_cost[0])
			gdata->tier_cost[0] = C_P_DEF;
	}

	bpf_for(t, 0, MAX_TIERS) {
		ret = scx_bpf_create_dsq(tier_dsq(t), -1);
		if (ret)
			return ret;
	}
	return scx_bpf_create_dsq(AUCTION_DSQ_STARVED, -1);
}

void
BPF_STRUCT_OPS(auction_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(auction_ops,
	       .select_cpu = (void *)auction_select_cpu,
	       .enqueue    = (void *)auction_enqueue,
	       .dispatch   = (void *)auction_dispatch,
	       .tick       = (void *)auction_tick,
	       .running    = (void *)auction_running,
	       .stopping   = (void *)auction_stopping,
	       .quiescent  = (void *)auction_quiescent,
	       .yield      = (void *)auction_yield,
	       .set_weight = (void *)auction_set_weight,
	       .init_task  = (void *)auction_init_task,
	       .enable     = (void *)auction_enable,
	       .init       = (void *)auction_init,
	       .exit       = (void *)auction_exit,
	       .name       = "scx_A1349");
