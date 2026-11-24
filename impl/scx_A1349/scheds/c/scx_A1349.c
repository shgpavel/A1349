/* SPDX-License-Identifier: GPL-2.0
 *
 * scx_A1349 — userspace agent for the pure-auction VCG scheduler (A1349 s4+).
 *
 * Responsibilities:
 *   1. Discover the CPU topology (topology.c): per-CPU capacities, grouped
 *      into up to MAX_TIERS capacity tiers, tier 0 the fastest.
 *   2. Auto-derive c_κ = c_P · η_κ / η_0 so γ_κ = σ_κ unless the operator
 *      overrides the slowest tier's cost via -e.
 *   3. Precompute δ^m · DELTA_SCALE for m ∈ [0, MAX_CONTRACT_LENGTH) and
 *      ship it to BPF via the delta_table map.  Avoids BPF-side fp math.
 *   4. Periodic topology check.  A change re-attaches the scheduler with
 *      fresh maps, as does CPU hotplug (the kernel ejects the scheduler
 *      with a restart request).
 *   5. Notice when the kernel ejects the scheduler (watchdog, runtime
 *      error), print the reason and exit non-zero.
 */

#include <bpf/bpf.h>
#include <scx/common.h>
#include <signal.h>
#include <libgen.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include <getopt.h>

#include "scx_A1349.h"
#include "topology.h"
#include "scx_A1349.bpf.skel.h"

static volatile int exit_req;

static void
sigint_handler(int dummy)
{
	(void)dummy;
	exit_req = 1;
}

static const char *const stat_names[STAT_NR] = {
	[STAT_ENQ_T0]       = "enq_p",
	[STAT_ENQ_T1]       = "enq_e",
	[STAT_ENQ_T2]       = "enq_t2",
	[STAT_ENQ_T3]       = "enq_t3",
	[STAT_ENQ_STARVED]  = "enq_starved",
	[STAT_SPILL]        = "spill",
	[STAT_PIN]          = "pin",
	[STAT_DIRECT_IDLE]  = "direct_idle",
	[STAT_AUCTION_WIN]  = "auction_win",
	[STAT_EXILE]        = "exile",
	[STAT_KEEP_PREV]    = "keep_prev",
	[STAT_STEAL]        = "steal",
	[STAT_STARVED_AGED] = "starved_aged",
	[STAT_STARVED_IDLE] = "starved_idle",
	[STAT_DEMOTE]       = "demote",
	[STAT_NO_CTX]       = "no_ctx",
	[STAT_REVOKE]       = "revoke",
	[STAT_FD_SERVE]     = "fd_serve",
	[STAT_TIE_LOCAL]    = "tie_local",
	[STAT_SYNC_HANDOFF] = "sync_handoff",
	[STAT_PREEMPT]      = "preempt",
	[STAT_STARVED_HOG]  = "starved_hog",
};

/*
 * Populate the δ^m lookup table.  Computed in double precision; written as
 * fixed-point u64 with DELTA_SCALE = 2^20.  The table is RO from BPF.
 */
static int
populate_delta_table(struct scx_A1349 *skel, double delta)
{
	int fd = bpf_map__fd(skel->maps.delta_table);
	double cur = 1.0;

	for (__u32 m = 0; m < MAX_CONTRACT_LENGTH; m++) {
		__u64 fp = (__u64)llround(cur * (double)DELTA_SCALE);
		__u32 key = m;
		if (bpf_map_update_elem(fd, &key, &fp, BPF_ANY)) {
			fprintf(stderr, "delta_table[%u] update failed: %s\n",
				m, strerror(errno));
			return -1;
		}
		cur *= delta;
	}
	return 0;
}

static __u32
tier_cost(const struct a1349_topo *t, int k, __u32 cost_p, __u32 cost_e,
	  bool cost_e_user)
{
	__u64 c;

	if (!k)
		return cost_p;
	if (cost_e_user && k == t->nr_tiers - 1)
		return cost_e;
	c = (__u64)cost_p * t->tier_cap[k] / (t->tier_cap[0] ?: 1);
	return c ? (__u32)c : 1;
}

/*
 * Write the topology into the BPF maps: cpu_capacity / cpu_tier_map for
 * every online CPU, the capacity-ordered cpu_rank list and global_data.
 * Offline CPUs keep capacity 0, which the BPF side reads as unknown.
 */
static int
apply_topology(struct scx_A1349 *skel, const struct a1349_topo *t,
	       __u32 cost_p, __u32 cost_e, bool cost_e_user)
{
	int cap_fd  = bpf_map__fd(skel->maps.cpu_capacity);
	int tier_fd = bpf_map__fd(skel->maps.cpu_tier_map);
	int rank_fd = bpf_map__fd(skel->maps.cpu_rank);
	int gmap_fd = bpf_map__fd(skel->maps.global_data);
	struct auction_ctx ctx = {};
	__u32 gkey = 0;

	for (int c = 0; c < t->nr_cpus && c < (int)MAX_CPUS; c++) {
		__u32 key = (__u32)c;
		__u32 cap = t->online[c] ? t->cap[c] : 0;
		__u8 tier = t->online[c] ? t->tier[c] : 0;

		if (bpf_map_update_elem(cap_fd, &key, &cap, BPF_ANY) ||
		    bpf_map_update_elem(tier_fd, &key, &tier, BPF_ANY))
			return -1;
	}
	for (int i = 0; i < t->nr_ranked && i < (int)MAX_CPUS; i++) {
		__u32 key = (__u32)i;
		__u32 cpu = (__u32)t->rank[i];

		if (bpf_map_update_elem(rank_fd, &key, &cpu, BPF_ANY))
			return -1;
	}

	ctx.nr_tiers  = (__u32)t->nr_tiers;
	ctx.nr_ranked = (__u32)t->nr_ranked;
	for (int k = 0; k < t->nr_tiers && k < (int)MAX_TIERS; k++) {
		ctx.tier_cap[k]  = t->tier_cap[k];
		ctx.tier_cost[k] = tier_cost(t, k, cost_p, cost_e, cost_e_user);
		ctx.tier_cpus[k] = t->tier_cnt[k];
	}
	return bpf_map_update_elem(gmap_fd, &gkey, &ctx, BPF_ANY);
}

static void
print_topology(const struct a1349_topo *t, __u32 cost_p, __u32 cost_e,
	       bool cost_e_user)
{
	int last = t->nr_tiers - 1;
	__u32 slower = 0;
	double sigma;

	for (int k = 1; k < t->nr_tiers; k++)
		slower += t->tier_cnt[k];
	sigma = t->tier_cap[last] ? (double)t->tier_cap[0] / t->tier_cap[last]
				  : 1.0;
	printf("scx_A1349: max_cap=%u min_cap=%u sigma=%.3f "
	       "cost_p=%u cost_e=%u p_cores=%u e_cores=%u (%s, %s)\n",
	       t->tier_cap[0], t->tier_cap[last], sigma, cost_p,
	       tier_cost(t, last, cost_p, cost_e, cost_e_user),
	       t->tier_cnt[0], slower,
	       t->nr_tiers > 1 ? "heterogeneous" : "homogeneous", t->source);
	for (int k = 0; k < t->nr_tiers; k++)
		printf("scx_A1349: tier%d cap=%u cost=%u cpus=%u\n", k,
		       t->tier_cap[k], tier_cost(t, k, cost_p, cost_e, cost_e_user),
		       t->tier_cnt[k]);
	a1349_topo_print(t, stdout);
}

/* Sum the per-CPU stats map and print one line. */
static void
print_stats(struct scx_A1349 *skel, int nr_tiers)
{
	int fd = bpf_map__fd(skel->maps.stats);
	int ncpu = libbpf_num_possible_cpus();
	__u64 vals[ncpu > 0 ? ncpu : 1];

	printf("scx_A1349 stats:");
	for (__u32 i = 0; i < STAT_NR; i++) {
		__u64 sum = 0;

		if ((i == STAT_ENQ_T2 && nr_tiers < 3) ||
		    (i == STAT_ENQ_T3 && nr_tiers < 4))
			continue;
		if (ncpu > 0 && !bpf_map_lookup_elem(fd, &i, vals))
			for (int c = 0; c < ncpu; c++)
				sum += vals[c];
		printf(" %s=%llu", stat_names[i], (unsigned long long)sum);
	}

	/* \bar W_κ, stored × DELTA_SCALE by the BPF side. */
	{
		__u64 w_bar[MAX_TIERS] = {0};
		__u32 key = 0;

		if (!bpf_map_lookup_elem(bpf_map__fd(skel->maps.runtime_data),
					 &key, w_bar)) {
			printf(" w_bar_p=%.2f w_bar_e=%.2f",
			       (double)w_bar[0] / DELTA_SCALE,
			       (double)w_bar[1] / DELTA_SCALE);
			for (int k = 2; k < nr_tiers && k < (int)MAX_TIERS; k++)
				printf(" w_bar_t%d=%.2f", k,
				       (double)w_bar[k] / DELTA_SCALE);
		}
	}
	printf("\n");
	fflush(stdout);
}

static bool
parse_u32(const char *s, __u32 *out)
{
	char *end;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 0);
	if (errno || end == s || *end || v > UINT32_MAX)
		return false;
	*out = (__u32)v;
	return true;
}

enum {
	OPT_SLICE_US = 256,
	OPT_SLICE_E_PCT,
	OPT_QUANTUM_US,
	OPT_BUDGET_MUL,
	OPT_REPLENISH_DIV,
	OPT_STARVE_FLOOR,
	OPT_STARVED_WAIT,
	OPT_CLUSTER_WAIT,
	OPT_WBAR_DEN,
	OPT_IDLE_PICK,
	OPT_REVOKE,
	OPT_REVOKE_MIN_US,
	OPT_FD_DISPATCH,
	OPT_TIE_K,
	OPT_NEUTRAL_PRIOR,
	OPT_CPUPERF,
	OPT_CPU_CAP,
	OPT_TIER_GAP,
	OPT_MAX_TIERS,
	OPT_TOPOLOGY,
	OPT_SYNC_LOCAL,
	OPT_SYNC_WAIT_US,
	OPT_REVOKE_HOG_US,
	OPT_WAKE_PREEMPT,
	OPT_STARVED_BYPASS,
	OPT_HOG_SLICES,
	OPT_HOG_MIN_RUN_US,
};

static const struct option long_opts[] = {
	{ "slice-us",      required_argument, NULL, OPT_SLICE_US },
	{ "slice-e-pct",   required_argument, NULL, OPT_SLICE_E_PCT },
	{ "quantum-us",    required_argument, NULL, OPT_QUANTUM_US },
	{ "budget-mul",    required_argument, NULL, OPT_BUDGET_MUL },
	{ "replenish-div", required_argument, NULL, OPT_REPLENISH_DIV },
	{ "starve-floor",  required_argument, NULL, OPT_STARVE_FLOOR },
	{ "starved-wait",  required_argument, NULL, OPT_STARVED_WAIT },
	{ "cluster-wait",  required_argument, NULL, OPT_CLUSTER_WAIT },
	{ "wbar-den",      required_argument, NULL, OPT_WBAR_DEN },
	{ "idle-pick",     required_argument, NULL, OPT_IDLE_PICK },
	{ "revoke",        required_argument, NULL, OPT_REVOKE },
	{ "revoke-min-us", required_argument, NULL, OPT_REVOKE_MIN_US },
	{ "fd-dispatch",   required_argument, NULL, OPT_FD_DISPATCH },
	{ "tie-k",         required_argument, NULL, OPT_TIE_K },
	{ "neutral-prior", required_argument, NULL, OPT_NEUTRAL_PRIOR },
	{ "cpuperf",       required_argument, NULL, OPT_CPUPERF },
	{ "cpu-cap",       required_argument, NULL, OPT_CPU_CAP },
	{ "tier-gap-pct",  required_argument, NULL, OPT_TIER_GAP },
	{ "max-tiers",     required_argument, NULL, OPT_MAX_TIERS },
	{ "topology",      no_argument,       NULL, OPT_TOPOLOGY },
	{ "sync-local",    required_argument, NULL, OPT_SYNC_LOCAL },
	{ "sync-wait-us",  required_argument, NULL, OPT_SYNC_WAIT_US },
	{ "revoke-hog-us", required_argument, NULL, OPT_REVOKE_HOG_US },
	{ "wake-preempt",  required_argument, NULL, OPT_WAKE_PREEMPT },
	{ "starved-bypass", required_argument, NULL, OPT_STARVED_BYPASS },
	{ "hog-slices",    required_argument, NULL, OPT_HOG_SLICES },
	{ "hog-min-run-us", required_argument, NULL, OPT_HOG_MIN_RUN_US },
	{ "help",          no_argument,       NULL, 'h' },
	{ NULL, 0, NULL, 0 },
};

struct knobs {
	__u32 slice_us;
	__u32 slice_e_pct;
	__u32 quantum_us;
	__u32 budget_mul;
	__u32 replenish_div;
	__u32 starve_floor_pct;
	__u32 starved_wait_slices;
	__u32 cluster_wait_slices;
	__u32 w_bar_ewma_den;
	__u32 idle_pick;
	__u32 revoke;
	__u32 revoke_min_us;
	__u32 fd_dispatch;
	__u32 tie_k;
	__u32 neutral_prior;
	__u32 cpuperf;
	__u32 sync_local;
	__u32 sync_wait_us;
	__u32 revoke_hog_us;
	__u32 wake_preempt;
	__u32 starved_bypass;
	__u32 hog_slices;
	__u32 hog_min_run_us;
};

#define IDLE_PICK_AUTO 0xffu

static const char *const idle_pick_names[] = {
	[IDLE_PICK_PSCAN] = "pscan",
	[IDLE_PICK_CORE]  = "core",
};

static const char *const cpuperf_names[] = {
	[CPUPERF_MAX]  = "max",
	[CPUPERF_UTIL] = "util",
};

static void
apply_knobs(struct scx_A1349 *skel, const struct knobs *k, __u32 idle_pick)
{
	skel->rodata->slice_p_ns          = (__u64)k->slice_us * 1000;
	skel->rodata->slice_e_pct         = k->slice_e_pct;
	skel->rodata->quantum_ns          = (__u64)k->quantum_us * 1000;
	skel->rodata->budget_mul          = k->budget_mul;
	skel->rodata->replenish_div       = k->replenish_div;
	skel->rodata->starve_floor_pct    = k->starve_floor_pct;
	skel->rodata->starved_wait_slices = k->starved_wait_slices;
	skel->rodata->cluster_wait_slices = k->cluster_wait_slices;
	skel->rodata->w_bar_ewma_den      = k->w_bar_ewma_den;
	skel->rodata->idle_pick           = idle_pick;
	skel->rodata->revoke_neg          = k->revoke != 0;
	skel->rodata->revoke_min_ns       = (__u64)k->revoke_min_us * 1000;
	skel->rodata->fd_dispatch         = k->fd_dispatch != 0;
	skel->rodata->tie_k               = k->tie_k;
	skel->rodata->neutral_prior       = k->neutral_prior != 0;
	skel->rodata->cpuperf_mode        = k->cpuperf;
	skel->rodata->sync_local          = k->sync_local != 0;
	skel->rodata->sync_wait_ns        = (__u64)k->sync_wait_us * 1000;
	skel->rodata->revoke_hog_ns       = (__u64)k->revoke_hog_us * 1000;
	skel->rodata->wake_preempt        = k->wake_preempt != 0;
	skel->rodata->starved_bypass      = k->starved_bypass != 0;
	skel->rodata->hog_slices          = k->hog_slices;
	skel->rodata->hog_min_run_ns      = (__u64)k->hog_min_run_us * 1000;
}

static void
usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-p COST_P] [-e COST_E] [-d DELTA] [-v] [-h] [OPTIONS]\n"
		"\n"
		"  -p COST_P   per-quantum cost on tier 0 (default %u)\n"
		"  -e COST_E   per-quantum cost on the slowest tier (default:\n"
		"              auto-derive cost_p * cap_k / cap_0 to keep γ = σ)\n"
		"  -d DELTA    MDP discount factor δ ∈ (0,1) (default 0.98)\n"
		"  -v          print event counters every 5 s (always on exit)\n"
		"\n"
		"  --slice-us N       tier-0 dispatch slice, µs (default %u)\n"
		"  --slice-e-pct N    slice on slower tiers, %% of the tier-0\n"
		"                     slice (default %u)\n"
		"  --quantum-us N     φ length quantum, µs; wait bounds are in\n"
		"                     quanta (default: --slice-us)\n"
		"  --budget-mul N     budget cap B_max = weight · N (default %u)\n"
		"  --replenish-div N  budget += sleep_ns · weight / N (default %u)\n"
		"  --starve-floor N   enqueue to STARVED below N %% of B_max,\n"
		"                     0 disables (default %u)\n"
		"  --starved-wait N   STARVED head wait bound, quanta (default %u)\n"
		"  --cluster-wait N   tier DSQ wait bound, quanta (default %u)\n"
		"  --wbar-den N       \\bar W EWMA denominator (default %u)\n"
		"  --idle-pick MODE   wake-up CPU pick: pscan = lowest idle CPU of\n"
		"                     the fastest tiers, core = idle core by tier,\n"
		"                     SMT/wake-affine aware (default: core, or\n"
		"                     pscan when SMT is active%s)\n"
		"  --revoke 0|1       end a φ<=0 task's slice at the tick when a\n"
		"                     φ>0 bid this CPU would serve waits (default %u)\n"
		"  --revoke-min-us N  minimum run before revocation (default %u)\n"
		"  --fd-dispatch 0|1  serve φ>0 bids of other tiers and STARVED\n"
		"                     before φ<=0 work (default %u)\n"
		"  --tie-k N          prefer, among the head and the next N\n"
		"                     entries, one whose wake hint is this CPU:\n"
		"                     equal φ in tier DSQs, any in STARVED;\n"
		"                     0 = off, max 7 (default %u)\n"
		"  --neutral-prior 0|1  new tasks start with length 0 instead of\n"
		"                     one quantum (default %u)\n"
		"  --revoke-hog-us N  a task short by its burst history is revocable\n"
		"                     only after N µs of live burst (default and 0:\n"
		"                     two quanta)\n"
		"  --sync-local 0|1   WAKE_SYNC wake-up with no idle CPU runs next\n"
		"                     on the waker's CPU unless a queued task has\n"
		"                     waited longer than --sync-wait-us; the\n"
		"                     waker's slice is capped to that bound\n"
		"                     (default %u)\n"
		"  --sync-wait-us N   bound for --sync-local, µs (default %u)\n"
		"  --wake-preempt 0|1 an established φ>0 SCHED_NORMAL wake-up\n"
		"                     preempts a CPU running a sustained hog past\n"
		"                     hog-min-run-us (default %u)\n"
		"  --starved-bypass 0|1  serve non-hog STARVED tasks ahead of hog\n"
		"                     tier heads (default %u)\n"
		"  --hog-slices N     burst/EWMA length in quanta to classify as a\n"
		"                     sustained hog (default %u)\n"
		"  --hog-min-run-us N minimum uninterrupted run (µs) before a hog CPU\n"
		"                     can be preempted (default %u)\n"
		"  --cpuperf MODE     max = leave cpuperf at maximum, util = set it\n"
		"                     from CPU utilisation (schedutil) (default %s)\n"
		"  --cpu-cap SPEC     override CPU capacities: LIST=CAP[,LIST=CAP],\n"
		"                     LIST = N or N-M joined by '+', CAP 1..1024,\n"
		"                     e.g. 0-5=489,6-9=1024\n"
		"  --tier-gap-pct N   new tier below N %% of the tier's top\n"
		"                     capacity (default 90)\n"
		"  --max-tiers N      merge slower tiers beyond N, 1..%u (default %u)\n"
		"  --topology         print the detected topology and exit\n"
		"\n"
		"Pure VCG auction scheduler for heterogeneous CPUs (A1349 s4+).\n"
		"No virtual time / no EEVDF — tasks ranked by φ_κ = v − c_κ · l\n"
		"and paid the single-slot VCG payment\n"
		"  p = φ(j) + (δ^{m_j} − δ^{m_i}) · \\bar W_κ\n"
		"computed from a top-1 / top-2 peek of the tier DSQ at\n"
		"dispatch time.  Tasks that cannot afford the payment fall back\n"
		"to AUCTION_DSQ_STARVED, which is served oldest-first once its\n"
		"head has waited long enough or the tiers run dry.\n",
		basename((char *)prog), COST_P_DEF,
		SLICE_P_US_DEF, SLICE_E_PCT_DEF, BUDGET_MUL_DEF,
		REPLENISH_DIV_DEF, STARVE_FLOOR_PCT_DEF,
		STARVED_WAIT_SLICES_DEF, CLUSTER_WAIT_SLICES_DEF,
		W_BAR_EWMA_DEN_DEF, "", REVOKE_DEF, REVOKE_MIN_US_DEF,
		FD_DISPATCH_DEF, TIE_K_DEF, NEUTRAL_PRIOR_DEF, SYNC_LOCAL_DEF,
		SYNC_WAIT_US_DEF, WAKE_PREEMPT_DEF, STARVED_BYPASS_DEF,
		HOG_SLICES_DEF, HOG_MIN_RUN_US_DEF, "max", MAX_TIERS, MAX_TIERS);
}

static bool
same_tiers(const struct a1349_topo *a, const struct a1349_topo *b)
{
	if (a->nr_cpus != b->nr_cpus || a->nr_tiers != b->nr_tiers)
		return false;
	for (int c = 0; c < a->nr_cpus && c < A1349_TOPO_MAX_CPUS; c++)
		if (a->online[c] != b->online[c] || a->tier[c] != b->tier[c])
			return false;
	return true;
}

static bool
bad_cost_e(const struct a1349_topo *t, __u32 cost_p, __u32 cost_e,
	   bool cost_e_user)
{
	if (!cost_e_user || t->nr_tiers < 2 || (cost_e && cost_e < cost_p))
		return false;
	fprintf(stderr,
		"Error: need cost_p > cost_e > 0 "
		"(tier 0 must be strictly more expensive).\n");
	return true;
}

static bool
parse_mode(const char *s, const char *const *names, unsigned int n,
	   __u32 *out)
{
	for (unsigned int i = 0; i < n; i++)
		if (names[i] && !strcmp(s, names[i])) {
			*out = i;
			return true;
		}
	return false;
}

int
main(int argc, char **argv)
{
	struct scx_A1349 *skel;
	struct bpf_link   *link;
	int                opt;
	__u32              cost_p = COST_P_DEF;
	__u32              cost_e = 0;
	bool               cost_e_user = false;
	bool               verbose = false;
	bool               topo_only = false;
	bool               topo_changed;
	__u32              idle_pick;
	double             delta = 0.98;
	char              *end;
	char               err[256];
	unsigned int       refresh_tick;
	__u64              ecode;
	bool               ejected;
	struct a1349_topo_opts topts = {
		.root         = getenv("A1349_SYSFS_ROOT"),
		.cpu_cap      = NULL,
		.tier_gap_pct = 90,
		.max_tiers    = MAX_TIERS,
	};
	static struct a1349_topo topo, now_topo;
	struct knobs       k = {
		.slice_us            = SLICE_P_US_DEF,
		.slice_e_pct         = SLICE_E_PCT_DEF,
		.quantum_us          = 0,
		.budget_mul          = BUDGET_MUL_DEF,
		.replenish_div       = REPLENISH_DIV_DEF,
		.starve_floor_pct    = STARVE_FLOOR_PCT_DEF,
		.starved_wait_slices = STARVED_WAIT_SLICES_DEF,
		.cluster_wait_slices = CLUSTER_WAIT_SLICES_DEF,
		.w_bar_ewma_den      = W_BAR_EWMA_DEN_DEF,
		.idle_pick           = IDLE_PICK_AUTO,
		.revoke              = REVOKE_DEF,
		.revoke_min_us       = REVOKE_MIN_US_DEF,
		.fd_dispatch         = FD_DISPATCH_DEF,
		.tie_k               = TIE_K_DEF,
		.neutral_prior       = NEUTRAL_PRIOR_DEF,
		.cpuperf             = CPUPERF_MAX,
		.sync_local          = SYNC_LOCAL_DEF,
		.sync_wait_us        = SYNC_WAIT_US_DEF,
		.wake_preempt        = WAKE_PREEMPT_DEF,
		.starved_bypass      = STARVED_BYPASS_DEF,
		.hog_slices          = HOG_SLICES_DEF,
		.hog_min_run_us      = HOG_MIN_RUN_US_DEF,
	};
	__u32             *kp;

	signal(SIGINT,  sigint_handler);
	signal(SIGTERM, sigint_handler);

	while ((opt = getopt_long(argc, argv, "p:e:d:vh", long_opts,
				  NULL)) != -1) {
		switch (opt) {
		case OPT_SLICE_US:      kp = &k.slice_us;            goto knob;
		case OPT_SLICE_E_PCT:   kp = &k.slice_e_pct;         goto knob;
		case OPT_QUANTUM_US:    kp = &k.quantum_us;          goto knob;
		case OPT_BUDGET_MUL:    kp = &k.budget_mul;          goto knob;
		case OPT_REPLENISH_DIV: kp = &k.replenish_div;       goto knob;
		case OPT_STARVE_FLOOR:  kp = &k.starve_floor_pct;    goto knob;
		case OPT_STARVED_WAIT:  kp = &k.starved_wait_slices; goto knob;
		case OPT_CLUSTER_WAIT:  kp = &k.cluster_wait_slices; goto knob;
		case OPT_REVOKE:        kp = &k.revoke;              goto knob;
		case OPT_REVOKE_MIN_US: kp = &k.revoke_min_us;       goto knob;
		case OPT_FD_DISPATCH:   kp = &k.fd_dispatch;         goto knob;
		case OPT_TIE_K:         kp = &k.tie_k;               goto knob;
		case OPT_NEUTRAL_PRIOR: kp = &k.neutral_prior;       goto knob;
		case OPT_SYNC_LOCAL:    kp = &k.sync_local;          goto knob;
		case OPT_SYNC_WAIT_US:  kp = &k.sync_wait_us;        goto knob;
		case OPT_REVOKE_HOG_US: kp = &k.revoke_hog_us;       goto knob;
		case OPT_WAKE_PREEMPT:  kp = &k.wake_preempt;        goto knob;
		case OPT_STARVED_BYPASS: kp = &k.starved_bypass;     goto knob;
		case OPT_HOG_SLICES:    kp = &k.hog_slices;          goto knob;
		case OPT_HOG_MIN_RUN_US: kp = &k.hog_min_run_us;     goto knob;
		case OPT_TIER_GAP:      kp = &topts.tier_gap_pct;    goto knob;
		case OPT_MAX_TIERS:     kp = &topts.max_tiers;       goto knob;
		case OPT_IDLE_PICK:
			if (!parse_mode(optarg, idle_pick_names, 2, &k.idle_pick)) {
				fprintf(stderr, "Error: bad --idle-pick '%s'.\n",
					optarg);
				return 1;
			}
			break;
		case OPT_CPUPERF:
			if (!parse_mode(optarg, cpuperf_names, 2, &k.cpuperf)) {
				fprintf(stderr, "Error: bad --cpuperf '%s'.\n",
					optarg);
				return 1;
			}
			break;
		case OPT_CPU_CAP:
			topts.cpu_cap = optarg;
			break;
		case OPT_TOPOLOGY:
			topo_only = true;
			break;
		case OPT_WBAR_DEN:      kp = &k.w_bar_ewma_den;
		knob:
			if (!parse_u32(optarg, kp)) {
				fprintf(stderr, "Error: bad value '%s'.\n", optarg);
				return 1;
			}
			break;
		case 'p':
			if (!parse_u32(optarg, &cost_p)) {
				fprintf(stderr, "Error: bad -p value '%s'.\n", optarg);
				return 1;
			}
			break;
		case 'e':
			if (!parse_u32(optarg, &cost_e)) {
				fprintf(stderr, "Error: bad -e value '%s'.\n", optarg);
				return 1;
			}
			cost_e_user = true;
			break;
		case 'd':
			errno = 0;
			delta = strtod(optarg, &end);
			if (errno || end == optarg || *end) {
				fprintf(stderr, "Error: bad -d value '%s'.\n", optarg);
				return 1;
			}
			break;
		case 'v':
			verbose = true;
			break;
		default:
			usage(argv[0]);
			return opt != 'h';
		}
	}

	if (!k.quantum_us)
		k.quantum_us = k.slice_us;
	if (!k.revoke_hog_us)
		k.revoke_hog_us = 2 * k.quantum_us;

	if (cost_p == 0) {
		fprintf(stderr, "Error: cost_p must be > 0.\n");
		return 1;
	}
	if (!(delta > 0.0 && delta < 1.0)) {
		fprintf(stderr,
			"Error: delta must satisfy 0 < δ < 1 "
			"(got %.6f).\n", delta);
		return 1;
	}
	if (k.slice_us < 100 || k.slice_us > 500000 ||
	    k.quantum_us < 100 || k.quantum_us > 500000 ||
	    !k.slice_e_pct || k.slice_e_pct > 1000 ||
	    !k.budget_mul || !k.replenish_div || k.starve_floor_pct > 100 ||
	    !k.starved_wait_slices || !k.cluster_wait_slices ||
	    !k.w_bar_ewma_den || k.revoke > 1 || k.fd_dispatch > 1 ||
	    k.neutral_prior > 1 || k.tie_k > 7 || k.sync_local > 1 ||
	    !k.sync_wait_us || k.sync_wait_us > 500000 ||
	    !k.revoke_min_us || k.revoke_hog_us > 10000000 ||
	    k.wake_preempt > 1 || k.starved_bypass > 1 ||
	    !k.hog_slices || k.hog_slices > MAX_CONTRACT_LENGTH ||
	    !topts.tier_gap_pct || topts.tier_gap_pct > 100 ||
	    !topts.max_tiers || topts.max_tiers > MAX_TIERS) {
		fprintf(stderr,
			"Error: need 100 <= slice-us, quantum-us <= 500000, "
			"0 < slice-e-pct <= 1000, starve-floor <= 100, "
			"0 < tier-gap-pct <= 100, 1 <= max-tiers <= %u, "
			"1 <= hog-slices <= %u, "
			"tie-k <= 7, sync-wait-us <= 500000, "
			"revoke-hog-us <= 10000000, 0/1 switches, "
			"all other knobs > 0.\n",
			MAX_TIERS, MAX_CONTRACT_LENGTH);
		return 1;
	}

	if (a1349_topo_detect(&topts, &topo, err, sizeof(err))) {
		fprintf(stderr, "Error: topology: %s\n", err);
		return 1;
	}
	if (bad_cost_e(&topo, cost_p, cost_e, cost_e_user))
		return 1;
	if (topo_only) {
		print_topology(&topo, cost_p, cost_e, cost_e_user);
		return 0;
	}

restart:
	topo_changed = false;
	skel = scx_A1349__open();
	SCX_BUG_ON(!skel, "Failed to open BPF skeleton");

	skel->struct_ops.auction_ops->hotplug_seq = scx_hotplug_seq();
	if (a1349_topo_detect(&topts, &topo, err, sizeof(err))) {
		fprintf(stderr, "Error: topology: %s\n", err);
		scx_A1349__destroy(skel);
		return 1;
	}
	if (bad_cost_e(&topo, cost_p, cost_e, cost_e_user)) {
		scx_A1349__destroy(skel);
		return 1;
	}
	SCX_ENUM_INIT(skel);
	idle_pick = k.idle_pick != IDLE_PICK_AUTO ? k.idle_pick :
		    topo.smt_active == 1 ? IDLE_PICK_PSCAN : IDLE_PICK_CORE;
	apply_knobs(skel, &k, idle_pick);

	SCX_OPS_LOAD(skel, auction_ops, scx_A1349, uei);

	/*
	 * Order matters: delta_table and topology data must be in place
	 * before attach so that auction_init() observes consistent config
	 * the moment the struct_ops becomes active.
	 */
	if (populate_delta_table(skel, delta) ||
	    apply_topology(skel, &topo, cost_p, cost_e, cost_e_user)) {
		fprintf(stderr, "Error: map update failed: %s\n",
			strerror(errno));
		scx_A1349__destroy(skel);
		return 1;
	}
	print_topology(&topo, cost_p, cost_e, cost_e_user);

	printf("scx_A1349: delta=%.4f (table[1]=%.6f, table[%u]=%.6f)\n",
	       delta, pow(delta, 1.0), MAX_CONTRACT_LENGTH - 1,
	       pow(delta, (double)(MAX_CONTRACT_LENGTH - 1)));
	printf("scx_A1349: slice_us=%u slice_e_pct=%u quantum_us=%u "
	       "budget_mul=%u replenish_div=%u starve_floor=%u%% "
	       "starved_wait=%u cluster_wait=%u wbar_den=%u idle_pick=%s "
	       "revoke=%u revoke_min_us=%u revoke_hog_us=%u fd_dispatch=%u "
	       "tie_k=%u neutral_prior=%u sync_local=%u sync_wait_us=%u "
	       "wake_preempt=%u starved_bypass=%u hog_slices=%u "
	       "hog_min_run_us=%u cpuperf=%s\n",
	       k.slice_us, k.slice_e_pct, k.quantum_us, k.budget_mul,
	       k.replenish_div, k.starve_floor_pct, k.starved_wait_slices,
	       k.cluster_wait_slices, k.w_bar_ewma_den,
	       idle_pick_names[idle_pick], k.revoke, k.revoke_min_us,
	       k.revoke_hog_us, k.fd_dispatch, k.tie_k, k.neutral_prior,
	       k.sync_local, k.sync_wait_us, k.wake_preempt, k.starved_bypass,
	       k.hog_slices, k.hog_min_run_us, cpuperf_names[k.cpuperf]);

	link = SCX_OPS_ATTACH(skel, auction_ops, scx_A1349);

	printf("scx_A1349 auction scheduler attached.  Ctrl+C exits.\n");
	fflush(stdout);

	refresh_tick = 0;
	while (!exit_req && !UEI_EXITED(skel, uei)) {
		sleep(1);
		if ((++refresh_tick % 5) == 0) {
			if (!a1349_topo_detect(&topts, &now_topo, err,
					       sizeof(err)) &&
			    !a1349_topo_equal(&topo, &now_topo)) {
				if (!same_tiers(&topo, &now_topo)) {
					printf("scx_A1349: topology changed, "
					       "re-attaching\n");
					topo_changed = true;
					break;
				}
				if (!apply_topology(skel, &now_topo, cost_p,
						    cost_e, cost_e_user)) {
					topo = now_topo;
					print_topology(&topo, cost_p, cost_e,
						       cost_e_user);
				}
			}
			if (verbose)
				print_stats(skel, topo.nr_tiers);
		}
	}

	/*
	 * An exit recorded before we detach came from the kernel (watchdog,
	 * runtime error, hotplug); a user unregister is only recorded inside
	 * bpf_link__destroy().
	 */
	ejected = UEI_EXITED(skel, uei);

	print_stats(skel, topo.nr_tiers);
	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_A1349__destroy(skel);

	if ((topo_changed || UEI_ECODE_RESTART(ecode)) && !exit_req)
		goto restart;

	return ejected ? 1 : 0;
}
