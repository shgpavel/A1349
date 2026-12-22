/* SPDX-License-Identifier: GPL-2.0
 *
 * Definitions shared between scx_A1349.bpf.c and the scx_A1349 loader.
 * Anything both sides must agree on (map value layouts, table sizes,
 * fixed-point scales, stat slots) lives here so the two cannot drift.
 */
#ifndef __SCX_A1349_H
#define __SCX_A1349_H

/* Burst length cap L in quanta (theory §2.4: l_i ∈ {1, …, L}). */
#define MAX_CONTRACT_LENGTH 32u

/* Default per-quantum P-core cost c_P. */
#define COST_P_DEF          1024u

/* Budgets are kept in units of 2^-BUDGET_SHIFT. */
#define BUDGET_SHIFT        10

#define SLICE_P_US_DEF          20000u
#define SLICE_E_PCT_DEF         150u
#define BUDGET_MUL_DEF          16u
#define REPLENISH_DIV_DEF       6000000u
#define CLUSTER_WAIT_SLICES_DEF 25u
#define REVOKE_MIN_US_DEF       1000u
#define REVOKE_DEF              1u
#define FD_DISPATCH_DEF         1u
#define NEUTRAL_PRIOR_DEF       1u
#define SYNC_LOCAL_DEF          1u
#define SYNC_WAIT_US_DEF        1000u
#define TIE_K_DEF               0u
#define WAKE_PREEMPT_DEF        1u
#define HOG_SLICES_DEF          3u
#define HOG_MIN_RUN_US_DEF      500u

#define MAX_TIERS           4u
#define MAX_CPUS            512u

enum idle_pick_mode {
	IDLE_PICK_PSCAN,
	IDLE_PICK_CORE,
};

enum cpuperf_mode {
	CPUPERF_MAX,
	CPUPERF_UTIL,
};

/*
 * Userspace-owned configuration (RO from BPF), written by the loader before
 * attach.  Tier 0 is the fastest; tier_cap is the mean capacity of a tier.
 */
struct auction_ctx {
	__u32 nr_tiers;
	__u32 nr_ranked;
	__u32 tier_cap[MAX_TIERS];
	__u32 tier_cost[MAX_TIERS];
	__u32 tier_cpus[MAX_TIERS];
};

/* Per-CPU event counters (stats map), summed by the loader. */
enum auction_stat {
	STAT_ENQ_T0,         /* enqueued on the tier-0 (P) DSQ          */
	STAT_ENQ_T1,
	STAT_ENQ_T2,
	STAT_ENQ_T3,
	STAT_CAPPED,         /* φ > 0 enqueue bidding its budget        */
	STAT_SPILL,          /* spill to a slower tier                  */
	STAT_PIN,            /* wake-up pinned to idle prev_cpu         */
	STAT_DIRECT_IDLE,    /* select_cpu direct dispatch to idle CPU  */
	STAT_AUCTION_WIN,    /* auction winner dispatched               */
	STAT_KEEP_PREV,      /* incumbent won against the queue head    */
	STAT_STEAL,          /* cross-tier steal                        */
	STAT_AGED,           /* AGED task served                        */
	STAT_DEMOTE,         /* tier DSQ wait bound hit → AGED          */
	STAT_NO_CTX,         /* enqueue without task ctx → global DSQ   */
	STAT_REVOKE,
	STAT_FD_SERVE,
	STAT_TIE_LOCAL,
	STAT_SYNC_HANDOFF,
	STAT_PREEMPT,        /* bidding wake-up preempted a hog         */
	STAT_NR,
};

#endif /* __SCX_A1349_H */
