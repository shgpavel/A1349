/* SPDX-License-Identifier: GPL-2.0 */
#include <bpf/bpf.h>
#include <scx/common.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "scx_A1349.h"
#include "topology.h"
#include "scx_A1349.bpf.skel.h"

#define EXIT_KIND_ERROR	1024

struct knob {
	const char *name;
	__u32 val, min, max;
	const char *help;
};

enum knob_id {
	K_SLICE_US,
	K_KAPPA,
	K_CPUPERF_UTIL,
	K_TIER_GAP_PCT,
	K_MAX_TIERS,
	K_NR,
};

static struct knob knobs[K_NR] = {
	[K_SLICE_US]     = { "slice-us", 20000, 2000, 500000, "slice on the fastest tier; slower tiers get the same work" },
	[K_KAPPA]        = { "kappa", 5, 0, 1000, "wait charged per unit of CPU time at nice 0" },
	[K_CPUPERF_UTIL] = { "cpuperf-util", 0, 0, 1, "1 = set CPU performance from utilisation, 0 = leave it at maximum" },
	[K_TIER_GAP_PCT] = { "tier-gap-pct", 90, 1, 100, "capacity gap that separates tiers" },
	[K_MAX_TIERS]    = { "max-tiers", MAX_TIERS, 1, MAX_TIERS, "most capacity tiers" },
};

static const char *const stat_names[STAT_NR] = {
#define X(id, name) [STAT_##id] = name,
	AUCTION_STATS(X)
#undef X
};

static volatile sig_atomic_t exit_req;

static void
on_signal(int sig)
{
	(void)sig;
	exit_req = 1;
}

static void
print_stats(struct scx_A1349 *skel)
{
	int fd = bpf_map__fd(skel->maps.stats), ncpu = libbpf_num_possible_cpus();
	__u64 vals[ncpu > 0 ? ncpu : 1];

	printf("scx_A1349 stats:");
	for (__u32 i = 0; i < STAT_NR; i++) {
		__u64 sum = 0;

		if (ncpu > 0 && !bpf_map_lookup_elem(fd, &i, vals))
			for (int c = 0; c < ncpu; c++)
				sum += vals[c];
		printf(" %s=%llu", stat_names[i], (unsigned long long)sum);
	}
	printf("\n");
	fflush(stdout);
}

static void
print_config(const struct a1349_topo *t)
{
	printf("scx_A1349: %s, %s\n",
	       t->nr_tiers > 1 ? "heterogeneous" : "homogeneous", t->source);
	for (int k = 0; k < t->nr_tiers; k++)
		printf("scx_A1349: tier%d cap=%u cpus=%u\n", k, t->tier_cap[k],
		       t->tier_cnt[k]);
	a1349_topo_print(t, stdout);
	printf("scx_A1349:");
	for (int i = 0; i < K_NR; i++)
		printf(" %s=%u", knobs[i].name, knobs[i].val);
	printf("\n");
	fflush(stdout);
}

static void
configure(struct scx_A1349 *skel, const struct a1349_topo *t)
{
	skel->rodata->slice_ns     = (__u64)knobs[K_SLICE_US].val * 1000;
	skel->rodata->kappa        = knobs[K_KAPPA].val;
	skel->rodata->cpuperf_util = knobs[K_CPUPERF_UTIL].val;
	skel->rodata->nr_tiers     = t->nr_tiers;
	skel->rodata->nr_ranked    = t->nr_ranked;
	for (int k = 0; k < t->nr_tiers; k++)
		skel->rodata->tier_speed[k] =
			(__u64)t->tier_cap[k] * SPEED_ONE / t->tier_cap[0] ?: 1;
	for (int i = 0; i < t->nr_ranked; i++) {
		skel->rodata->cpu_rank[i]           = t->rank[i];
		skel->rodata->cpu_tiers[t->rank[i]] = t->tier[t->rank[i]];
	}
}

static void
usage(const char *prog)
{
	fprintf(stderr, "Usage: %s [-v] [-h] [--topology] [--cpu-cap SPEC] [--KNOB N]\n\n"
		"  -v               print event counters every 5 s (always on exit)\n"
		"  --topology       print the detected topology and exit\n"
		"  --cpu-cap SPEC   override CPU capacities: LIST=CAP[,LIST=CAP]\n", prog);
	for (int i = 0; i < K_NR; i++)
		fprintf(stderr, "  --%-15s%s (%u, %u-%u)\n", knobs[i].name,
			knobs[i].help, knobs[i].val, knobs[i].min, knobs[i].max);
}

static bool
parse_knob(struct knob *k, const char *s)
{
	char *end;
	unsigned long v;

	errno = 0;
	v = strtoul(s, &end, 0);
	if (errno || end == s || *end || v < k->min || v > k->max) {
		fprintf(stderr, "Error: --%s needs %u-%u, got '%s'\n", k->name,
			k->min, k->max, s);
		return false;
	}
	k->val = v;
	return true;
}

int
main(int argc, char **argv)
{
	enum { OPT_KNOB = 256, OPT_CPU_CAP = OPT_KNOB + K_NR, OPT_TOPOLOGY };
	struct option opts[K_NR + 4] = {
		{ "cpu-cap", required_argument, NULL, OPT_CPU_CAP },
		{ "topology", no_argument, NULL, OPT_TOPOLOGY },
		{ "help", no_argument, NULL, 'h' },
	};
	struct a1349_topo_opts topts = { .root = getenv("A1349_SYSFS_ROOT") };
	static struct a1349_topo topo, now;
	bool verbose = false, topo_only = false, failed;
	int changed;
	struct scx_A1349 *skel;
	struct bpf_link *link;
	char err[256];
	__u64 ecode, seq;
	int opt;

	for (int i = 0; i < K_NR; i++)
		opts[i + 3] = (struct option){ knobs[i].name, required_argument,
					       NULL, OPT_KNOB + i };
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	while ((opt = getopt_long(argc, argv, "vh", opts, NULL)) != -1) {
		if (opt >= OPT_KNOB && opt < OPT_KNOB + K_NR) {
			if (!parse_knob(&knobs[opt - OPT_KNOB], optarg))
				return 1;
		} else if (opt == OPT_CPU_CAP) {
			topts.cpu_cap = optarg;
		} else if (opt == OPT_TOPOLOGY) {
			topo_only = true;
		} else if (opt == 'v') {
			verbose = true;
		} else {
			usage(argv[0]);
			return opt == 'h' ? 0 : 1;
		}
	}
	topts.tier_gap_pct = knobs[K_TIER_GAP_PCT].val;
	topts.max_tiers    = knobs[K_MAX_TIERS].val;
	if (libbpf_num_possible_cpus() > (int)MAX_CPUS) {
		fprintf(stderr, "Error: more than %u possible CPUs\n", MAX_CPUS);
		return 1;
	}

restart:
	seq = scx_hotplug_seq();
	if (a1349_topo_detect(&topts, &topo, err, sizeof(err))) {
		fprintf(stderr, "Error: topology: %s\n", err);
		return 1;
	}
	print_config(&topo);
	if (topo_only)
		return 0;

	skel = scx_A1349__open();
	SCX_BUG_ON(!skel, "Failed to open BPF skeleton");
	skel->struct_ops.auction_ops->hotplug_seq = seq;
	SCX_ENUM_INIT(skel);
	configure(skel, &topo);
	SCX_OPS_LOAD(skel, auction_ops, scx_A1349, uei);
	link = SCX_OPS_ATTACH(skel, auction_ops, scx_A1349);
	printf("scx_A1349: attached\n");
	fflush(stdout);

	changed = 0;
	for (unsigned int s = 1; !exit_req && !UEI_EXITED(skel, uei); s++) {
		sleep(1);
		if (s % 5)
			continue;
		if (verbose)
			print_stats(skel);
		if (!a1349_topo_detect(&topts, &now, err, sizeof(err)) &&
		    !a1349_topo_equal(&topo, &now))
			changed++;
		else
			changed = 0;
		if (changed == 2) {
			printf("scx_A1349: topology changed, re-attaching\n");
			break;
		}
	}

	failed = UEI_EXITED(skel, uei) && skel->data->uei.kind >= EXIT_KIND_ERROR;
	print_stats(skel);
	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_A1349__destroy(skel);
	if ((changed == 2 || UEI_ECODE_RESTART(ecode)) && !exit_req)
		goto restart;
	return failed;
}
