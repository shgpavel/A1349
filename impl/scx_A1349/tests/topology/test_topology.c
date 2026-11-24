#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "topology.h"

struct tcase {
	const char *fixture;
	const char *cpu_cap;
	unsigned int gap;
	unsigned int max_tiers;
	const char *source;
	int nr_cpus;
	int smt;
	int nr_tiers;
	const char *tiers[A1349_TOPO_MAX_TIERS];
	unsigned int tier_cap[A1349_TOPO_MAX_TIERS];
	const char *llcs;
	bool note;
};

static const struct tcase cases[] = {
	{ "k265", NULL, 0, 0, "cpu_capacity", 20, 0,
	  2, { "0-7", "8-19" }, { 1024, 800 }, "0", false },
	{ "i7_1260p", NULL, 0, 0, "acpi_cppc", 16, 1,
	  2, { "0-7", "8-15" }, { 1024, 580 }, "0", false },
	{ "i7_1260p_nocppc", NULL, 0, 0, "cpufreq", 16, 1,
	  2, { "0-7", "8-15" }, { 1024, 740 }, "0", true },
	{ "i7_1260p_atom_only", NULL, 0, 0, "cpu_atom", 16, 1,
	  2, { "0-7", "8-15" }, { 1024, 512 }, "0", true },
	{ "amd_prefcore", NULL, 0, 0, "uniform", 16, 1,
	  1, { "0-15" }, { 1024 }, "0", false },
	{ "vm_uniform", NULL, 0, 0, "uniform", 8, -1,
	  1, { "0-7" }, { 1024 }, "none", false },
	{ "m1_t8103", NULL, 0, 0, "cpu_capacity", 8, 0,
	  2, { "4-7", "0-3" }, { 1024, 493 }, "0,4", false },
	{ "m4_t8132", NULL, 0, 0, "dt-compatible", 10, 0,
	  2, { "6-9", "0-5" }, { 1024, 489 }, "0,6", true },
	{ "m4_binned9", NULL, 0, 0, "dt-compatible", 9, 0,
	  2, { "6-8", "0-5" }, { 1024, 489 }, "0,6", true },
	{ "m4pro", NULL, 0, 0, "dt-compatible", 14, 0,
	  2, { "4-13", "0-3" }, { 1024, 489 }, "0,4,9", true },
	{ "m6_hypo_cap", NULL, 0, 0, "cpu_capacity", 12, 0,
	  3, { "10-11", "6-9", "0-5" }, { 1024, 800, 450 }, "0,6", false },
	{ "m6_hypo_dt", NULL, 0, 0, "dt-compatible", 12, 0,
	  3, { "10-11", "6-9", "0-5" }, { 1024, 896, 618 }, "0,6", true },
	{ "m6_hypo_nofreq", NULL, 0, 0, "dt-compatible", 12, 0,
	  2, { "6-11", "0-5" }, { 1024, 512 }, "0,6", true },
	{ "dt_tie", NULL, 0, 0, "uniform", 4, 0,
	  1, { "0-3" }, { 1024 }, "none", true },
	{ "mtl_3tier", NULL, 0, 0, "cpu_capacity", 22, 0,
	  3, { "0,2,4,6,8,10", "12-19", "20-21" }, { 1016, 700, 382 }, "0,20",
	  false },
	{ "m4_t8132", "0-5=560", 0, 0, "override+dt-compatible", 10, 0,
	  2, { "6-9", "0-5" }, { 1024, 560 }, "0,6", true },
	{ "m4_t8132", "0-5=560,6-9=1024", 0, 0, "override", 10, 0,
	  2, { "6-9", "0-5" }, { 1024, 560 }, "0,6", false },
	{ "m4_t8132", "6-9=1024,0+1+2-5=560", 0, 0, "override", 10, 0,
	  2, { "6-9", "0-5" }, { 1024, 560 }, "0,6", false },
	{ "vm_uniform", "0-3=1024,4-7=512", 0, 0, "override", 8, -1,
	  2, { "0-3", "4-7" }, { 1024, 512 }, "none", false },
	{ "k265", "8-19=1024", 0, 0, "override+cpu_capacity", 20, 0,
	  1, { "0-19" }, { 1024 }, "0", true },
	{ "i7_1260p", "8-15=1024", 0, 0, "override+acpi_cppc", 16, 1,
	  1, { "0-15" }, { 1024 }, "0", true },
	{ "m6_hypo_cap", NULL, 0, 2, "cpu_capacity", 12, 0,
	  2, { "10-11", "0-9" }, { 1024, 590 }, "0,6", false },
	{ "m6_hypo_cap", NULL, 50, 0, "cpu_capacity", 12, 0,
	  2, { "6-11", "0-5" }, { 874, 450 }, "0,6", false },
	{ "m6_hypo_cap", NULL, 100, 0, "cpu_capacity", 12, 0,
	  3, { "10-11", "6-9", "0-5" }, { 1024, 800, 450 }, "0,6", false },
	{ "mtl_3tier", NULL, 100, 0, "cpu_capacity", 22, 0,
	  4, { "0,2,8", "4,6,10", "12-15", "16-21" }, { 1024, 1009, 704, 592 },
	  "0,20", false },
	{ "mtl_3tier", NULL, 0, 1, "cpu_capacity", 22, 0,
	  1, { "0,2,4,6,8,10,12-21" }, { 779 }, "0,20", false },
};

struct ecase {
	const char *fixture;
	const char *cpu_cap;
	unsigned int gap;
	unsigned int max_tiers;
};

static const struct ecase errs[] = {
	{ "k265", "", 0, 0 },
	{ "k265", "0-5", 0, 0 },
	{ "k265", "0-5=", 0, 0 },
	{ "k265", "=5", 0, 0 },
	{ "k265", "5-3=100", 0, 0 },
	{ "k265", "0-5=0", 0, 0 },
	{ "k265", "0-5=1025", 0, 0 },
	{ "k265", "0-5=560,", 0, 0 },
	{ "k265", "0-5=560,,6=1", 0, 0 },
	{ "k265", "0--5=1", 0, 0 },
	{ "k265", "0-5=56x", 0, 0 },
	{ "k265", "0+0=1", 0, 0 },
	{ "k265", "0-5=560,5=100", 0, 0 },
	{ "k265", " 0=1", 0, 0 },
	{ "k265", "0=1 ", 0, 0 },
	{ "k265", "512=1", 0, 0 },
	{ "k265", "0-5=560;6-9=1024", 0, 0 },
	{ "k265", "0-5=+560", 0, 0 },
	{ "k265", "-1=5", 0, 0 },
	{ "k265", "0-=5", 0, 0 },
	{ "k265", "0+=5", 0, 0 },
	{ "k265", "+0=5", 0, 0 },
	{ "k265", "0x1=5", 0, 0 },
	{ "k265", "0=1=2", 0, 0 },
	{ "k265", "0,1=5", 0, 0 },
	{ "k265", "99999999999=5", 0, 0 },
	{ "k265", NULL, 101, 0 },
	{ "k265", NULL, 0, 5 },
	{ "no_such_fixture", NULL, 0, 0 },
};

static int failures;
static int checks;

static void
fail(const char *what, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void
fail(const char *what, const char *fmt, ...)
{
	va_list ap;

	failures++;
	fprintf(stderr, "FAIL %s: ", what);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

#define CHECK(cond, what, ...)				\
	do {						\
		checks++;				\
		if (!(cond))				\
			fail(what, __VA_ARGS__);	\
	} while (0)

static void
fmt_mask(const unsigned char *mask, int n, char *buf, size_t len)
{
	size_t off = 0;
	int c = 0, lo, w;

	buf[0] = '\0';
	while (c < n) {
		if (!mask[c]) {
			c++;
			continue;
		}
		lo = c;
		while (c + 1 < n && mask[c + 1])
			c++;
		w = lo == c ? snprintf(buf + off, len - off, "%s%d",
				       off ? "," : "", lo)
			    : snprintf(buf + off, len - off, "%s%d-%d",
				       off ? "," : "", lo, c);
		if (w < 0 || (size_t)w >= len - off)
			return;
		off += (size_t)w;
		c++;
	}
	if (!off)
		snprintf(buf, len, "none");
}

static void
tier_list(const struct a1349_topo *t, int k, char *buf, size_t len)
{
	unsigned char mask[A1349_TOPO_MAX_CPUS] = {0};

	for (int c = 0; c < t->nr_cpus; c++)
		mask[c] = t->online[c] && t->tier[c] == k;
	fmt_mask(mask, t->nr_cpus, buf, len);
}

static void
llc_list(const struct a1349_topo *t, char *buf, size_t len)
{
	unsigned char mask[A1349_TOPO_MAX_CPUS] = {0};

	for (int c = 0; c < t->nr_cpus; c++)
		if (t->online[c] && t->llc[c] >= 0)
			mask[t->llc[c]] = 1;
	fmt_mask(mask, A1349_TOPO_MAX_CPUS, buf, len);
}

static bool
read_u32(const char *root, int cpu, const char *file, unsigned int *v)
{
	char path[2048];
	FILE *f;
	bool ok;

	snprintf(path, sizeof(path), "%s/sys/devices/system/cpu/cpu%d/%s",
		 root, cpu, file);
	f = fopen(path, "r");
	if (!f)
		return false;
	ok = fscanf(f, "%u", v) == 1;
	fclose(f);
	return ok;
}

static void
old_caps(const char *root, const struct a1349_topo *t, unsigned int *caps)
{
	unsigned int perf[A1349_TOPO_MAX_CPUS] = {0};
	unsigned int max = 0, min = 0, hi = 0, lo = 0;
	char path[2048];

	for (int c = 0; c < t->nr_cpus; c++) {
		if (!t->online[c])
			continue;
		if (!read_u32(root, c, "cpu_capacity", &caps[c]))
			caps[c] = 1024;
		if (caps[c] > max)
			max = caps[c];
		if (!min || caps[c] < min)
			min = caps[c];
	}
	if (max != min)
		return;
	snprintf(path, sizeof(path), "%s/sys/devices/cpu_atom/cpus", root);
	if (access(path, F_OK))
		return;
	for (int c = 0; c < t->nr_cpus; c++) {
		if (!t->online[c])
			continue;
		if (!read_u32(root, c, "acpi_cppc/highest_perf", &perf[c]) ||
		    !perf[c])
			return;
		if (perf[c] > hi)
			hi = perf[c];
		if (!lo || perf[c] < lo)
			lo = perf[c];
	}
	if (hi == lo)
		return;
	for (int c = 0; c < t->nr_cpus; c++)
		if (t->online[c])
			caps[c] = (unsigned int)((unsigned long long)perf[c] * 1024 / hi);
}

static void
check_old_rule(const char *name, const struct a1349_topo *t)
{
	unsigned int max = 0;
	int p = 0, e = 0;

	for (int c = 0; c < t->nr_cpus; c++)
		if (t->online[c] && t->cap[c] > max)
			max = t->cap[c];
	for (int c = 0; c < t->nr_cpus; c++) {
		bool is_p;

		if (!t->online[c])
			continue;
		is_p = (unsigned long long)t->cap[c] * 100 >=
		       (unsigned long long)max * 90;
		p += is_p;
		e += !is_p;
		CHECK(t->tier[c] == (is_p ? 0 : 1), name,
		      "cpu%d tier %u, old rule says %s", c, t->tier[c],
		      is_p ? "P" : "E");
	}
	CHECK(t->nr_tiers == (e ? 2 : 1), name, "nr_tiers %d with p=%d e=%d",
	      t->nr_tiers, p, e);
	CHECK(t->tier_cnt[0] == (unsigned int)p, name, "tier0 count %u != p %d",
	      t->tier_cnt[0], p);
}

static void
run_case(const char *dir, const struct tcase *tc, bool show)
{
	struct a1349_topo t, t2;
	struct a1349_topo_opts o = {
		.cpu_cap = tc->cpu_cap,
		.tier_gap_pct = tc->gap,
		.max_tiers = tc->max_tiers,
	};
	unsigned int old[A1349_TOPO_MAX_CPUS] = {0};
	char root[1024], name[256], list[1024], err[256];
	int online = 0;

	snprintf(root, sizeof(root), "%s/%s", dir, tc->fixture);
	snprintf(name, sizeof(name), "%s%s%s gap=%u max=%u", tc->fixture,
		 tc->cpu_cap ? " cap=" : "", tc->cpu_cap ? tc->cpu_cap : "",
		 tc->gap, tc->max_tiers);
	o.root = root;

	if (a1349_topo_detect(&o, &t, err, sizeof(err))) {
		fail(name, "detect failed: %s", err);
		return;
	}
	if (show) {
		printf("== %s\n", name);
		a1349_topo_print(&t, stdout);
	}

	CHECK(!strcmp(t.source, tc->source), name, "source '%s' != '%s'",
	      t.source, tc->source);
	CHECK(t.nr_cpus == tc->nr_cpus, name, "nr_cpus %d != %d", t.nr_cpus,
	      tc->nr_cpus);
	CHECK(t.smt_active == tc->smt, name, "smt %d != %d", t.smt_active,
	      tc->smt);
	CHECK(t.nr_tiers == tc->nr_tiers, name, "nr_tiers %d != %d",
	      t.nr_tiers, tc->nr_tiers);
	for (int k = 0; k < tc->nr_tiers && k < t.nr_tiers; k++) {
		tier_list(&t, k, list, sizeof(list));
		CHECK(!strcmp(list, tc->tiers[k]), name, "tier%d cpus %s != %s",
		      k, list, tc->tiers[k]);
		CHECK(t.tier_cap[k] == tc->tier_cap[k], name,
		      "tier%d cap %u != %u", k, t.tier_cap[k], tc->tier_cap[k]);
	}
	llc_list(&t, list, sizeof(list));
	CHECK(!strcmp(list, tc->llcs), name, "llcs %s != %s", list, tc->llcs);
	CHECK(!!t.note[0] == tc->note, name, "note '%s' expected %s", t.note,
	      tc->note ? "set" : "empty");

	for (int c = 0; c < A1349_TOPO_MAX_CPUS; c++) {
		if (c < t.nr_cpus && t.online[c]) {
			online++;
			CHECK(t.cap[c] >= 1 && t.cap[c] <= 1024, name,
			      "cpu%d cap %u", c, t.cap[c]);
			CHECK(t.tier[c] < t.nr_tiers, name, "cpu%d tier %u", c,
			      t.tier[c]);
			continue;
		}
		CHECK(!t.online[c] && !t.cap[c] && t.tier[c] == A1349_TOPO_UNKNOWN &&
		      t.llc[c] == -1, name, "offline cpu%d not cleared", c);
	}
	CHECK(t.nr_ranked == online, name, "nr_ranked %d != online %d",
	      t.nr_ranked, online);
	for (int i = 1; i < t.nr_ranked; i++) {
		int a = t.rank[i - 1], b = t.rank[i];

		CHECK(t.tier[a] < t.tier[b] || (t.tier[a] == t.tier[b] && a < b),
		      name, "rank[%d]=%d before rank[%d]=%d", i - 1, a, i, b);
	}

	if (!tc->cpu_cap && (!strcmp(t.source, "cpu_capacity") ||
			     !strcmp(t.source, "acpi_cppc") ||
			     !strcmp(t.source, "uniform"))) {
		old_caps(root, &t, old);
		for (int c = 0; c < t.nr_cpus; c++)
			CHECK(!t.online[c] || t.cap[c] == old[c], name,
			      "cpu%d cap %u != old loader %u", c, t.cap[c], old[c]);
	}

	o.max_tiers = 2;
	o.tier_gap_pct = 90;
	if (a1349_topo_detect(&o, &t2, err, sizeof(err))) {
		fail(name, "max_tiers=2 detect failed: %s", err);
		return;
	}
	check_old_rule(name, &t2);

	o.max_tiers = tc->max_tiers;
	o.tier_gap_pct = tc->gap;
	if (a1349_topo_detect(&o, &t2, err, sizeof(err))) {
		fail(name, "re-detect failed: %s", err);
		return;
	}
	CHECK(a1349_topo_equal(&t, &t2), name, "re-detect not equal");
}

static void
run_err(const char *dir, const struct ecase *ec)
{
	struct a1349_topo t;
	struct a1349_topo_opts o = {
		.cpu_cap = ec->cpu_cap,
		.tier_gap_pct = ec->gap,
		.max_tiers = ec->max_tiers,
	};
	char root[1024], name[256], err[256] = "";
	int ret;

	snprintf(root, sizeof(root), "%s/%s", dir, ec->fixture);
	snprintf(name, sizeof(name), "error %s cap='%s' gap=%u max=%u",
		 ec->fixture, ec->cpu_cap ? ec->cpu_cap : "(null)", ec->gap,
		 ec->max_tiers);
	o.root = root;
	ret = a1349_topo_detect(&o, &t, err, sizeof(err));
	CHECK(ret == -1 && err[0], name, "ret %d err '%s'", ret, err);
}

static void
run_specific(const char *dir)
{
	struct a1349_topo a, b;
	struct a1349_topo_opts o = {0};
	char root[1024], err[256], list[256];
	int want_rank[] = { 6, 7, 8, 9, 0, 1, 2, 3, 4, 5 };

	snprintf(root, sizeof(root), "%s/m4pro", dir);
	o.root = root;
	CHECK(!a1349_topo_detect(&o, &a, err, sizeof(err)), "m4pro", "%s", err);
	CHECK(a.llc[2] == 0 && a.llc[5] == 4 && a.llc[8] == 4 &&
	      a.llc[9] == 9 && a.llc[13] == 9, "m4pro llc",
	      "llc 2=%d 5=%d 8=%d 9=%d 13=%d", a.llc[2], a.llc[5], a.llc[8],
	      a.llc[9], a.llc[13]);

	snprintf(root, sizeof(root), "%s/m4_t8132", dir);
	CHECK(!a1349_topo_detect(&o, &a, err, sizeof(err)), "m4", "%s", err);
	CHECK(a.nr_ranked == 10 && !memcmp(a.rank, want_rank, sizeof(want_rank)),
	      "m4 rank", "rank %d %d %d %d %d", a.rank[0], a.rank[1], a.rank[2],
	      a.rank[3], a.rank[4]);
	CHECK(a.cap[0] == 489 && a.cap[9] == 1024, "m4 caps", "%u %u",
	      a.cap[0], a.cap[9]);
	o.cpu_cap = "0-5=560";
	CHECK(!a1349_topo_detect(&o, &b, err, sizeof(err)), "m4 cap", "%s", err);
	CHECK(!a1349_topo_equal(&a, &b), "m4 equal", "override not detected");
	CHECK(b.cap[3] == 560 && b.cap[7] == 1024, "m4 cap", "%u %u",
	      b.cap[3], b.cap[7]);
	o.cpu_cap = "0-5=489";
	CHECK(!a1349_topo_detect(&o, &b, err, sizeof(err)), "m4 cap", "%s", err);
	CHECK(a1349_topo_equal(&a, &b), "m4 equal", "same caps compare unequal");
	o.cpu_cap = "100-200=300";
	CHECK(!a1349_topo_detect(&o, &b, err, sizeof(err)), "m4 offline cap",
	      "%s", err);
	CHECK(a1349_topo_equal(&a, &b) && !strcmp(b.source, "dt-compatible") &&
	      strstr(b.note, "ESTIMATED"), "m4 offline cap",
	      "source %s note '%s'", b.source, b.note);
	o.cpu_cap = NULL;

	snprintf(root, sizeof(root), "%s/i7_1260p", dir);
	CHECK(!a1349_topo_detect(&o, &a, err, sizeof(err)), "i7", "%s", err);
	CHECK(a.cap[0] == 1024 && a.cap[8] == 580 && a.cap[15] == 580,
	      "i7 caps", "%u %u %u", a.cap[0], a.cap[8], a.cap[15]);
	o.max_tiers = 1;
	CHECK(!a1349_topo_detect(&o, &b, err, sizeof(err)), "i7", "%s", err);
	CHECK(!a1349_topo_equal(&a, &b), "i7 equal", "tier change not detected");
	o.max_tiers = 0;

	snprintf(root, sizeof(root), "%s/m1_t8103", dir);
	CHECK(!a1349_topo_detect(&o, &a, err, sizeof(err)), "m1", "%s", err);
	CHECK(a.cap[0] == 493 && a.cap[4] == 1024, "m1 caps", "%u %u",
	      a.cap[0], a.cap[4]);

	snprintf(root, sizeof(root), "%s/m6_hypo_dt", dir);
	CHECK(!a1349_topo_detect(&o, &a, err, sizeof(err)), "m6_hypo_dt", "%s",
	      err);
	CHECK(a.cap[0] == 618 && a.cap[6] == 896 && a.cap[10] == 1024,
	      "m6_hypo_dt caps", "%u %u %u", a.cap[0], a.cap[6], a.cap[10]);

	snprintf(root, sizeof(root), "%s/mtl_3tier", dir);
	CHECK(!a1349_topo_detect(&o, &a, err, sizeof(err)), "mtl", "%s", err);
	fmt_mask(a.online, a.nr_cpus, list, sizeof(list));
	CHECK(!strcmp(list, "0,2,4,6,8,10,12-21"), "mtl online", "%s", list);
	CHECK(a.llc[12] == 0 && a.llc[20] == 20 && a.llc[1] == -1, "mtl llc",
	      "%d %d %d", a.llc[12], a.llc[20], a.llc[1]);
}

int
main(int argc, char **argv)
{
	const char *dir = argc > 1 ? argv[1] : "fixtures";
	bool live = argc > 2 && !strcmp(argv[2], "--live");

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		run_case(dir, &cases[i], !cases[i].cpu_cap && !cases[i].gap &&
			 !cases[i].max_tiers);
	for (size_t i = 0; i < sizeof(errs) / sizeof(errs[0]); i++)
		run_err(dir, &errs[i]);
	run_specific(dir);

	if (live) {
		struct a1349_topo t;
		char err[256];

		printf("== live system\n");
		if (a1349_topo_detect(NULL, &t, err, sizeof(err)))
			printf("detect failed: %s\n", err);
		else
			a1349_topo_print(&t, stdout);
	}

	printf("test_topology: %d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
