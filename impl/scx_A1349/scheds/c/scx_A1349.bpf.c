/* SPDX-License-Identifier: GPL-2.0 */
#include <scx/common.bpf.h>
#include "scx_A1349.h"

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

#define MSEC		1000000ULL
#define NICE0_WEIGHT	100ULL

#define SHORT_DSQ	0ULL
#define LONG_DSQ	1ULL
#define CPU_DSQ(cpu)	(2 + (u64)(cpu))

#define QUANTUM		(slice_ns / 2)
#define TRIAL_SLICE	(slice_ns / 4)
#define HOG_LEN		(2 * slice_ns)
#define TURN_PERIOD	(2 * slice_ns)
#define TURN_RUN	(slice_ns / 4)
#define FRESH		(slice_ns * 3 / 2)

#define TINY		(1 * MSEC)
#define MIN_RUN		(MSEC / 2)
#define WAKER_SLICE	(1 * MSEC)
#define CLAIM_PERIOD	(2 * MSEC)
#define PERF_PERIOD	(5 * MSEC)
#define BURST_MAX	(1000 * MSEC)
#define CHARGE_MAX	(2000 * MSEC)

#define NO_KEY		(~0ULL >> 1)
#define SCAN_MAX	8u

const volatile u64  slice_ns     = 20 * MSEC;
const volatile u64  kappa        = 5;
const volatile bool cpuperf_util = false;

const volatile u32 nr_tiers = 1;
const volatile u32 nr_ranked;
const volatile u32 tier_speed[MAX_TIERS] = { SPEED_ONE, SPEED_ONE, SPEED_ONE, SPEED_ONE };
const volatile u8  cpu_tiers[MAX_CPUS];
const volatile u32 cpu_rank[MAX_CPUS];

struct task_ctx {
	u64 est_ns[2];
	u64 burst_ns;
	u64 stint_ns;
	u64 exec_at;
	u64 key;
	u64 claim_at;
	s32 prev_cpu;
	u8  phase;
	u8  queued;
	u8  slept;
	u8  yielded;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctxs SEC(".maps");

struct cpu_ctx {
	u64 turn_at;
	u64 busy_ns;
	u64 perf_at;
	u64 hold;
} __attribute__((aligned(64)));

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__type(key, u32);
	__type(value, struct cpu_ctx);
} cpu_ctxs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_CPUS);
	__type(key, u32);
	__type(value, u64);
} claimable_at SEC(".maps");

struct tier_mask {
	struct bpf_cpumask __kptr *mask;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_TIERS);
	__type(key, u32);
	__type(value, struct tier_mask);
} tier_masks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_NR);
	__type(key, u32);
	__type(value, u64);
} stats SEC(".maps");

static __always_inline void
stat_inc(u32 idx)
{
	u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		(*cnt)++;
}

static __always_inline struct task_ctx *
task_ctx(struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctxs, p, 0, 0);
}

static __always_inline struct cpu_ctx *
cpu_ctx(u32 cpu)
{
	return bpf_map_lookup_elem(&cpu_ctxs, &cpu);
}

static __always_inline u64 *
claim_slot(u32 cpu)
{
	return bpf_map_lookup_elem(&claimable_at, &cpu);
}

static __always_inline u32
tier_of(u32 cpu)
{
	barrier_var(cpu);
	return cpu_tiers[cpu & (MAX_CPUS - 1)] & (MAX_TIERS - 1);
}

static __always_inline u64
to_work(u64 ns, u32 cpu)
{
	return ns * tier_speed[tier_of(cpu)] / SPEED_ONE;
}

static __always_inline u64
to_time(u64 work, u32 cpu)
{
	return work * SPEED_ONE / (tier_speed[tier_of(cpu)] ?: 1);
}

static __always_inline u64
length(const struct task_ctx *t, u64 burst)
{
	u64 est = t->est_ns[t->phase & 1];

	return est > burst ? est : burst;
}

static __always_inline u64
weigh(const struct task_struct *p, u64 work)
{
	if ((p->flags & PF_KTHREAD) && p->nr_cpus_allowed == 1)
		return 0;
	return work * NICE0_WEIGHT / (p->scx.weight ?: 1);
}

static __always_inline bool
is_hog(const struct task_struct *p, const struct task_ctx *t, u64 burst)
{
	return weigh(p, length(t, burst)) >= (t->slept ? HOG_LEN : TRIAL_SLICE);
}

static __always_inline u64
charge(const struct task_struct *p, u64 work)
{
	u64 ns = weigh(p, work) * kappa;

	return ns < CHARGE_MAX ? ns : CHARGE_MAX;
}

static __always_inline u64
wake_key(const struct task_struct *p, const struct task_ctx *t, u64 now)
{
	u64 len = length(t, 0);

	if (len < TINY)
		return now;
	return now + charge(p, len <= QUANTUM ? QUANTUM : slice_ns);
}

static __always_inline u64
requeue_key(const struct task_struct *p, const struct task_ctx *t, u64 now)
{
	u64 key = t->key + weigh(p, t->stint_ns) * kappa, max = now + charge(p, slice_ns);

	return key < now ? now : key < max ? key : max;
}

static __always_inline u64
ran_since(const struct task_struct *p, const struct task_ctx *t)
{
	u64 exec = p->se.sum_exec_runtime;

	return exec > t->exec_at ? exec - t->exec_at : 0;
}

static __always_inline void
account(struct task_struct *p, struct task_ctx *t, struct cpu_ctx *c)
{
	u64 ran = ran_since(p, t), work = to_work(ran, scx_bpf_task_cpu(p));

	if (cpuperf_util)
		c->busy_ns += ran;
	t->exec_at   = p->se.sum_exec_runtime;
	t->stint_ns += work;
	t->burst_ns += work;
	if (t->burst_ns > BURST_MAX)
		t->burst_ns = BURST_MAX;
}

static __always_inline u64
best_key(u64 dsq, s32 cpu)
{
	struct task_struct *p = __COMPAT_scx_bpf_dsq_peek(dsq);
	u32 seen = 0;

	if (!p)
		return NO_KEY;
	if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
		return p->scx.dsq_vtime;
	bpf_for_each(scx_dsq, p, dsq, 0)
		if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr) || ++seen >= SCAN_MAX)
			return p->scx.dsq_vtime;
	return NO_KEY;
}

static __always_inline bool
queues_fresh(s32 cpu, u64 now)
{
	return best_key(SHORT_DSQ, cpu) + FRESH >= now &&
	       best_key(LONG_DSQ, cpu) + FRESH >= now &&
	       best_key(CPU_DSQ(cpu), cpu) + FRESH >= now;
}

static __always_inline bool
claim(struct task_struct *p, u64 now)
{
	struct task_ctx *t = task_ctx(p);
	u64 last;

	if (!t)
		return false;
	last = t->claim_at;
	return now - last >= CLAIM_PERIOD &&
	       __sync_val_compare_and_swap(&t->claim_at, last, now) == last;
}

static __always_inline bool
claim_waiter(u64 dsq, s32 cpu, u64 now)
{
	struct task_struct *p = __COMPAT_scx_bpf_dsq_peek(dsq);
	u32 seen = 0;

	if (!p)
		return false;
	if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
		return claim(p, now);
	bpf_for_each(scx_dsq, p, dsq, 0) {
		if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
			return claim(p, now);
		if (++seen >= SCAN_MAX)
			break;
	}
	return false;
}

static __always_inline s32
claim_hog(struct task_struct *p, u64 now)
{
	u64 best_rank = ~0ULL, best_at = 0, at, rank, *slot;
	s32 best = -1;
	u32 i, cpu;

	bpf_for(i, 0, nr_ranked) {
		if (i >= MAX_CPUS)
			break;
		cpu = cpu_rank[i];
		if (!(slot = claim_slot(cpu)))
			continue;
		at = READ_ONCE(*slot);
		if (!at || at > now || !bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
			continue;
		rank = at + tier_of(cpu) * now;
		if (rank < best_rank) {
			best_rank = rank;
			best_at   = at;
			best      = cpu;
		}
	}
	if (best < 0 || !(slot = claim_slot(best)) ||
	    __sync_val_compare_and_swap(slot, best_at, ~0ULL) != best_at)
		return -1;
	return best;
}

static __always_inline bool
none_idle(void)
{
	const struct cpumask *idle = scx_bpf_get_idle_cpumask();
	bool none = bpf_cpumask_empty(idle);

	scx_bpf_put_idle_cpumask(idle);
	return none;
}

static __always_inline s32
pick_idle(struct task_struct *p, s32 prev, u64 wake_flags)
{
	struct tier_mask *m;
	u32 i, tier;
	s32 cpu;

	if (none_idle())
		return -1;
	bpf_for(i, 0, 2 * nr_tiers) {
		tier = i / 2;
		m = bpf_map_lookup_elem(&tier_masks, &tier);
		if (!m || !m->mask)
			break;
		cpu = scx_bpf_select_cpu_and(p, prev, wake_flags, cast_mask(m->mask),
					     i & 1 ? 0 : SCX_PICK_IDLE_CORE);
		if (cpu >= 0)
			return cpu;
	}
	return -1;
}

static __always_inline bool
handoff(struct task_struct *p, s32 cpu, u64 wake_flags)
{
	struct task_struct *waker = bpf_get_current_task_btf();
	u64 *hog = claim_slot(cpu);

	if (!(wake_flags & SCX_WAKE_SYNC) || (waker->flags & PF_EXITING) ||
	    !(waker->scx.flags & SCX_TASK_QUEUED) || !hog || *hog ||
	    !bpf_cpumask_test_cpu(cpu, p->cpus_ptr) ||
	    scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | (u64)cpu) ||
	    !queues_fresh(cpu, scx_bpf_now()))
		return false;
	if (waker->scx.slice > WAKER_SLICE)
		scx_bpf_task_set_slice(waker, WAKER_SLICE);
	return true;
}

s32
BPF_STRUCT_OPS(auction_select_cpu, struct task_struct *p, s32 prev, u64 wake_flags)
{
	s32 cpu = bpf_get_smp_processor_id();
	struct task_ctx *t = task_ctx(p);

	if (t)
		t->prev_cpu = prev;
	if (handoff(p, cpu, wake_flags)) {
		stat_inc(STAT_HANDOFF);
	} else {
		cpu = pick_idle(p, prev, wake_flags & ~(u64)SCX_WAKE_SYNC);
		if (cpu < 0)
			return prev;
		stat_inc(STAT_IDLE);
	}
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);
	return cpu;
}

void
BPF_STRUCT_OPS(auction_enqueue, struct task_struct *p, u64 enq_flags)
{
	bool pinned = p->nr_cpus_allowed == 1;
	s32 home = scx_bpf_task_cpu(p), prev, cpu;
	struct task_ctx *t = task_ctx(p);
	u64 now = scx_bpf_now(), dsq;

	if (!t) {
		scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
		return;
	}
	if (!t->queued) {
		t->key    = t->stint_ns ? requeue_key(p, t, now) : wake_key(p, t, now);
		t->queued = 1;
	}
	prev = pinned ? home : t->prev_cpu;
	t->prev_cpu = -1;

	if (enq_flags & SCX_ENQ_WAKEUP) {
		if (prev >= 0 && bpf_cpumask_test_cpu(prev, p->cpus_ptr) &&
		    scx_bpf_test_and_clear_cpu_idle(prev)) {
			stat_inc(STAT_IDLE);
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)prev,
					   SCX_SLICE_DFL, enq_flags);
			return;
		}
		if (t->slept && !p->policy && !is_hog(p, t, 0) &&
		    (cpu = claim_hog(p, now)) >= 0) {
			stat_inc(STAT_PREEMPT);
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)cpu,
					   SCX_SLICE_DFL, enq_flags | SCX_ENQ_PREEMPT);
			return;
		}
	}

	dsq = is_hog(p, t, t->burst_ns) ? LONG_DSQ : pinned ? CPU_DSQ(home) : SHORT_DSQ;
	stat_inc(dsq == LONG_DSQ ? STAT_LONG : STAT_SHORT);
	scx_bpf_dsq_insert_vtime(p, dsq, SCX_SLICE_DFL, t->key, enq_flags);

	cpu = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);
	if (cpu >= 0)
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
}

void
BPF_STRUCT_OPS(auction_dispatch, s32 cpu, struct task_struct *prev)
{
	u64 pinned_key = best_key(CPU_DSQ(cpu), cpu);
	u64 short_key  = best_key(SHORT_DSQ, cpu);
	u64 long_key   = best_key(LONG_DSQ, cpu);
	u64 first = pinned_key < short_key ? CPU_DSQ(cpu) : SHORT_DSQ, dsq = first;
	u64 key = pinned_key < short_key ? pinned_key : short_key;
	u64 now = scx_bpf_now(), prev_key;
	bool contested = key < NO_KEY, turn;
	struct cpu_ctx *c = cpu_ctx(cpu);
	struct task_ctx *t;

	if (!c)
		return;
	turn = long_key < now && now - c->turn_at >= to_time(TURN_PERIOD, cpu);
	if (!contested || turn) {
		key = long_key;
		dsq = LONG_DSQ;
	}
	if (key >= NO_KEY)
		return;

	if (prev && (prev->scx.flags & SCX_TASK_QUEUED) &&
	    (t = task_ctx(prev)) && !t->yielded) {
		account(prev, t, c);
		prev_key = requeue_key(prev, t, now);
		if (prev_key < key && (dsq == LONG_DSQ || !is_hog(prev, t, t->burst_ns))) {
			stat_inc(STAT_KEEP);
			t->key          = prev_key;
			t->stint_ns     = 0;
			prev->scx.slice = to_time(slice_ns, cpu);
			return;
		}
	}

	if (contested && turn)
		c->turn_at = now;
	if (scx_bpf_dsq_move_to_local(dsq, 0)) {
		if (contested && turn) {
			stat_inc(STAT_TURN);
			c->hold = now + TURN_RUN;
		}
		return;
	}
	if (!scx_bpf_dsq_move_to_local(first, 0) &&
	    !scx_bpf_dsq_move_to_local(first == SHORT_DSQ ? CPU_DSQ(cpu) : SHORT_DSQ, 0))
		scx_bpf_dsq_move_to_local(LONG_DSQ, 0);
}

void
BPF_STRUCT_OPS(auction_running, struct task_struct *p)
{
	s32 cpu = scx_bpf_task_cpu(p);
	u64 now = scx_bpf_now(), *at = claim_slot(cpu);
	struct cpu_ctx *c = cpu_ctx(cpu);
	struct task_ctx *t = task_ctx(p);

	if (!c || !t || !at)
		return;
	if (p->scx.slice == SCX_SLICE_DFL) {
		p->scx.slice = to_time(t->slept || t->burst_ns ? slice_ns : TRIAL_SLICE, cpu);
		t->stint_ns  = 0;
		if (t->key < now)
			t->key = now;
		if (c->hold < now + MIN_RUN)
			c->hold = now + MIN_RUN;
	}
	t->exec_at  = p->se.sum_exec_runtime;
	t->claim_at = 0;
	t->queued   = 0;
	t->yielded  = 0;
	if (is_hog(p, t, t->burst_ns))
		*at = now > c->hold ? now : c->hold;
}

static __always_inline void
update_perf(struct cpu_ctx *c, s32 cpu, u64 ran, u64 now)
{
	u64 dt = now - c->perf_at, util;

	if (dt < PERF_PERIOD)
		return;
	util = (c->busy_ns + ran) * SCX_CPUPERF_ONE / dt;
	if (dt < 4 * PERF_PERIOD)
		scx_bpf_cpuperf_set(cpu, util * 4 < SCX_CPUPERF_ONE * 3 ? util :
				    SCX_CPUPERF_ONE);
	c->busy_ns = -ran;
	c->perf_at = now;
}

void
BPF_STRUCT_OPS(auction_tick, struct task_struct *p)
{
	s32 cpu = scx_bpf_task_cpu(p);
	u64 now = scx_bpf_now(), ran, *at = claim_slot(cpu);
	struct cpu_ctx *c = cpu_ctx(cpu);
	struct task_ctx *t = task_ctx(p);

	if (!c || !t || !at)
		return;
	ran = ran_since(p, t);
	if (cpuperf_util)
		update_perf(c, cpu, ran, now);
	if (!*at && is_hog(p, t, t->burst_ns + to_work(ran, cpu)))
		*at = now;
	if (*at && now >= *at &&
	    (claim_waiter(CPU_DSQ(cpu), cpu, now) || claim_waiter(SHORT_DSQ, cpu, now))) {
		stat_inc(STAT_REVOKE);
		scx_bpf_task_set_slice(p, 0);
	}
}

void
BPF_STRUCT_OPS(auction_stopping, struct task_struct *p, bool runnable)
{
	s32 cpu = scx_bpf_task_cpu(p);
	struct cpu_ctx *c = cpu_ctx(cpu);
	struct task_ctx *t = task_ctx(p);
	u64 *at = claim_slot(cpu);

	if (!c || !t || !at)
		return;
	if (*at)
		*at = 0;
	account(p, t, c);
}

void
BPF_STRUCT_OPS(auction_quiescent, struct task_struct *p, u64 deq_flags)
{
	struct task_ctx *t;
	u64 *est;

	if (!(deq_flags & SCX_DEQ_SLEEP) || !(t = task_ctx(p)))
		return;
	est  = &t->est_ns[t->phase & 1];
	*est = *est - *est / 8 + t->burst_ns / 8;
	t->phase    = t->burst_ns >= TINY;
	t->burst_ns = 0;
	t->stint_ns = 0;
	t->slept    = 1;
}

void
BPF_STRUCT_OPS(auction_update_idle, s32 cpu, bool idle)
{
	if (idle && (best_key(CPU_DSQ(cpu), cpu) < NO_KEY ||
		     best_key(SHORT_DSQ, cpu) < NO_KEY ||
		     best_key(LONG_DSQ, cpu) < NO_KEY))
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
}

bool
BPF_STRUCT_OPS(auction_yield, struct task_struct *from, struct task_struct *to)
{
	struct task_ctx *t = to ? NULL : task_ctx(from);

	if (t) {
		t->yielded = 1;
		from->scx.slice = 0;
	}
	return false;
}

s32
BPF_STRUCT_OPS_SLEEPABLE(auction_init_task, struct task_struct *p,
			 struct scx_init_task_args *args)
{
	return bpf_task_storage_get(&task_ctxs, p, 0,
				    BPF_LOCAL_STORAGE_GET_F_CREATE) ? 0 : -ENOMEM;
}

void
BPF_STRUCT_OPS(auction_enable, struct task_struct *p)
{
	struct task_ctx *t = task_ctx(p);

	if (t)
		*t = (struct task_ctx){ .prev_cpu = -1 };
}

static __always_inline s32
init_tier(u32 tier)
{
	struct bpf_cpumask *mask = bpf_cpumask_create();
	struct tier_mask *m;
	u32 i;

	if (!mask)
		return -ENOMEM;
	bpf_for(i, 0, nr_ranked)
		if (i < MAX_CPUS && tier_of(cpu_rank[i]) == tier)
			bpf_cpumask_set_cpu(cpu_rank[i], mask);
	m = bpf_map_lookup_elem(&tier_masks, &tier);
	if (m)
		mask = bpf_kptr_xchg(&m->mask, mask);
	if (mask)
		bpf_cpumask_release(mask);
	return m ? 0 : -ENOENT;
}

s32
BPF_STRUCT_OPS_SLEEPABLE(auction_init)
{
	s32 ret = scx_bpf_create_dsq(SHORT_DSQ, -1) ?: scx_bpf_create_dsq(LONG_DSQ, -1);
	u32 i;

	bpf_for(i, 0, nr_tiers)
		ret = ret ?: init_tier(i);
	bpf_for(i, 0, scx_bpf_nr_cpu_ids())
		ret = ret ?: scx_bpf_create_dsq(CPU_DSQ(i), -1);
	return ret;
}

void
BPF_STRUCT_OPS(auction_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(auction_ops,
	       .select_cpu  = (void *)auction_select_cpu,
	       .enqueue     = (void *)auction_enqueue,
	       .dispatch    = (void *)auction_dispatch,
	       .running     = (void *)auction_running,
	       .tick        = (void *)auction_tick,
	       .stopping    = (void *)auction_stopping,
	       .quiescent   = (void *)auction_quiescent,
	       .update_idle = (void *)auction_update_idle,
	       .yield       = (void *)auction_yield,
	       .init_task   = (void *)auction_init_task,
	       .enable      = (void *)auction_enable,
	       .init        = (void *)auction_init,
	       .exit        = (void *)auction_exit,
	       .flags       = SCX_OPS_KEEP_BUILTIN_IDLE,
	       .name        = "scx_A1349");
