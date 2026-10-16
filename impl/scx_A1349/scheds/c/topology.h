#ifndef __A1349_TOPOLOGY_H
#define __A1349_TOPOLOGY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#define A1349_TOPO_MAX_CPUS	512
#define A1349_TOPO_MAX_TIERS	4
#define A1349_TOPO_UNKNOWN	0xff

struct a1349_topo_opts {
	const char *root;
	const char *cpu_cap;
	unsigned int tier_gap_pct;
	unsigned int max_tiers;
};

struct a1349_topo {
	int nr_cpus;
	unsigned char online[A1349_TOPO_MAX_CPUS];
	unsigned int cap[A1349_TOPO_MAX_CPUS];
	unsigned char tier[A1349_TOPO_MAX_CPUS];
	int llc[A1349_TOPO_MAX_CPUS];
	int nr_tiers;
	unsigned int tier_cap[A1349_TOPO_MAX_TIERS];
	unsigned int tier_cnt[A1349_TOPO_MAX_TIERS];
	int rank[A1349_TOPO_MAX_CPUS];
	int nr_ranked;
	int smt_active;
	char source[32];
	char note[192];
};

int a1349_topo_detect(const struct a1349_topo_opts *o, struct a1349_topo *t,
		      char *err, size_t errlen);
void a1349_topo_print(const struct a1349_topo *t, FILE *f);
bool a1349_topo_equal(const struct a1349_topo *a, const struct a1349_topo *b);

#endif
