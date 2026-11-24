#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "topology.h"

#define TOPO_CPU		"/sys/devices/system/cpu"
#define TOPO_PATH_MAX		1024
#define TOPO_BUF_MAX		4096
#define TOPO_MAX_INDEX		16
#define TOPO_MAX_GROUPS		8
#define TOPO_COMPAT_MAX		128
#define TOPO_SCALE		1024u

struct topo_core {
	const char *compat;
	unsigned int dmips;
	unsigned int mhz;
	bool est;
};

static const struct topo_core topo_cores[] = {
	{ "apple,icestorm",   714, 2064, false },
	{ "apple,firestorm", 1024, 2988, false },
	{ "apple,blizzard",   756, 2424, false },
	{ "apple,avalanche", 1024, 3204, false },
	{ "apple,sawtooth",   756, 2748, true  },
	{ "apple,everest",   1024, 4056, true  },
	{ "apple,donan-e",    756, 2892, true  },
	{ "apple,donan-p",   1024, 4464, true  },
};

static const unsigned int topo_guess[] = { 1024, 512, 384, 256 };

struct topo_group {
	char compat[TOPO_COMPAT_MAX];
	const struct topo_core *core;
	unsigned int l2_kb;
	unsigned int khz;
	unsigned int cap;
};

static void
topo_err(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	if (!err || !errlen)
		return;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
}

static int
topo_vread(const char *root, char *buf, size_t len, const char *fmt,
	   va_list ap)
{
	char path[TOPO_PATH_MAX];
	size_t off = 0;
	int a, b, fd;

	buf[0] = '\0';
	a = snprintf(path, sizeof(path), "%s", root);
	if (a < 0 || (size_t)a >= sizeof(path))
		return -1;
	b = vsnprintf(path + a, sizeof(path) - (size_t)a, fmt, ap);
	if (b < 0 || (size_t)b >= sizeof(path) - (size_t)a)
		return -1;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	while (off + 1 < len) {
		ssize_t r = read(fd, buf + off, len - 1 - off);

		if (r < 0) {
			close(fd);
			buf[0] = '\0';
			return -1;
		}
		if (!r)
			break;
		off += (size_t)r;
	}
	close(fd);
	buf[off] = '\0';
	return (int)off;
}

static int
topo_read(const char *root, char *buf, size_t len, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = topo_vread(root, buf, len, fmt, ap);
	va_end(ap);
	return n;
}

static bool
topo_exists(const char *root, const char *path)
{
	char full[TOPO_PATH_MAX];
	int n;

	n = snprintf(full, sizeof(full), "%s%s", root, path);
	if (n < 0 || (size_t)n >= sizeof(full))
		return false;
	return !access(full, F_OK);
}

static const char *
topo_num(const char *s, unsigned int *v)
{
	unsigned long long x = 0;
	int i;

	for (i = 0; i < 10 && s[i] >= '0' && s[i] <= '9'; i++)
		x = x * 10 + (unsigned int)(s[i] - '0');
	if (!i || (s[i] >= '0' && s[i] <= '9') || x > UINT32_MAX)
		return NULL;
	*v = (unsigned int)x;
	return s + i;
}

static bool
topo_blank(const char *s)
{
	for (int i = 0; i < TOPO_BUF_MAX && s[i]; i++)
		if (s[i] != '\n' && s[i] != ' ' && s[i] != '\t')
			return false;
	return true;
}

static bool
topo_read_u32(const char *root, unsigned int *v, const char *fmt, ...)
{
	const char *end;
	char buf[64];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = topo_vread(root, buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0)
		return false;
	end = topo_num(buf, v);
	return end && topo_blank(end);
}

static bool
topo_range(const char **s, unsigned int *lo, unsigned int *hi)
{
	const char *p = topo_num(*s, lo);

	if (!p)
		return false;
	*hi = *lo;
	if (*p == '-') {
		p = topo_num(p + 1, hi);
		if (!p || *hi < *lo)
			return false;
	}
	*s = p;
	return true;
}

static int
topo_parse_list(const char *s, unsigned char *mask)
{
	unsigned int lo, hi;
	int n = 0;

	memset(mask, 0, A1349_TOPO_MAX_CPUS);
	if (topo_blank(s))
		return 0;
	for (int i = 0; i < TOPO_BUF_MAX; i++) {
		if (!topo_range(&s, &lo, &hi))
			return -1;
		for (unsigned int c = lo; c <= hi && c < A1349_TOPO_MAX_CPUS; c++) {
			n += !mask[c];
			mask[c] = 1;
		}
		if (*s != ',')
			return topo_blank(s) ? n : -1;
		s++;
	}
	return -1;
}

static int
topo_read_list(const char *root, unsigned char *mask, const char *fmt, ...)
{
	char buf[TOPO_BUF_MAX];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = topo_vread(root, buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return -1;
	return topo_parse_list(buf, mask);
}

static int
topo_parse_cap(const char *spec, unsigned int *ovr, char *err, size_t errlen)
{
	unsigned char mask[A1349_TOPO_MAX_CPUS];
	unsigned int lo, hi, cap;
	const char *s = spec, *q;
	size_t len;

	memset(ovr, 0, A1349_TOPO_MAX_CPUS * sizeof(*ovr));
	len = strnlen(spec, TOPO_BUF_MAX);
	if (!len || len >= TOPO_BUF_MAX) {
		topo_err(err, errlen, "cpu-cap: empty or too long");
		return -1;
	}

	for (size_t p = 0; p < len; p++) {
		memset(mask, 0, sizeof(mask));
		for (size_t r = 0; r < len; r++) {
			if (!topo_range(&s, &lo, &hi))
				goto bad;
			if (hi >= A1349_TOPO_MAX_CPUS) {
				topo_err(err, errlen,
					 "cpu-cap '%s': cpu %u out of range (max %d)",
					 spec, hi, A1349_TOPO_MAX_CPUS - 1);
				return -1;
			}
			for (unsigned int c = lo; c <= hi; c++) {
				if (mask[c] || ovr[c]) {
					topo_err(err, errlen,
						 "cpu-cap '%s': cpu %u listed twice",
						 spec, c);
					return -1;
				}
				mask[c] = 1;
			}
			if (*s != '+')
				break;
			s++;
		}
		if (*s != '=')
			goto bad;
		s++;
		q = topo_num(s, &cap);
		if (!q)
			goto bad;
		s = q;
		if (!cap || cap > TOPO_SCALE) {
			topo_err(err, errlen,
				 "cpu-cap '%s': capacity %u not in 1..%u",
				 spec, cap, TOPO_SCALE);
			return -1;
		}
		for (int c = 0; c < A1349_TOPO_MAX_CPUS; c++)
			if (mask[c])
				ovr[c] = cap;
		if (!*s)
			return 0;
		if (*s != ',')
			goto bad;
		s++;
	}
bad:
	topo_err(err, errlen,
		 "cpu-cap '%s': syntax error at offset %d, want LIST=CAP[,LIST=CAP...] "
		 "with LIST=N[-M][+N[-M]...], e.g. 0-5=560,6-9=1024",
		 spec, (int)(s - spec));
	return -1;
}

static bool
topo_cache_kb(const char *s, unsigned int *kb)
{
	const char *end;
	unsigned int v;

	end = topo_num(s, &v);
	if (!end)
		return false;
	if (*end == 'K') {
		*kb = v;
		end++;
	} else if (*end == 'M' && v <= UINT32_MAX / 1024) {
		*kb = v * 1024;
		end++;
	} else {
		*kb = v / 1024;
	}
	return topo_blank(end);
}

static unsigned int
topo_l2_kb(const char *root, int cpu)
{
	unsigned int lvl, kb, best = 0;
	char buf[64];

	for (int i = 0; i < TOPO_MAX_INDEX; i++) {
		if (!topo_read_u32(root, &lvl, TOPO_CPU "/cpu%d/cache/index%d/level",
				   cpu, i) || lvl != 2)
			continue;
		if (topo_read(root, buf, sizeof(buf),
			      TOPO_CPU "/cpu%d/cache/index%d/type", cpu, i) > 0 &&
		    !strncmp(buf, "Instruction", 11))
			continue;
		if (topo_read(root, buf, sizeof(buf),
			      TOPO_CPU "/cpu%d/cache/index%d/size", cpu, i) > 0 &&
		    topo_cache_kb(buf, &kb) && kb > best)
			best = kb;
	}
	return best;
}

static void
topo_llc(const char *root, struct a1349_topo *t)
{
	unsigned char mask[A1349_TOPO_MAX_CPUS];
	unsigned int lvl, top;
	int idx;

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		top = 0;
		idx = -1;
		for (int i = 0; i < TOPO_MAX_INDEX; i++) {
			if (topo_read_u32(root, &lvl,
					  TOPO_CPU "/cpu%d/cache/index%d/level",
					  cpu, i) && lvl > top) {
				top = lvl;
				idx = i;
			}
		}
		if (idx < 0 || topo_read_list(root, mask,
				TOPO_CPU "/cpu%d/cache/index%d/shared_cpu_list",
				cpu, idx) <= 0)
			continue;
		for (int c = 0; c < A1349_TOPO_MAX_CPUS; c++) {
			if (mask[c]) {
				t->llc[cpu] = c;
				break;
			}
		}
	}
}

static bool
topo_scale_perf(struct a1349_topo *t, const unsigned int *perf)
{
	unsigned int hi = 0, lo = 0;

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		if (!perf[cpu])
			return false;
		if (perf[cpu] > hi)
			hi = perf[cpu];
		if (!lo || perf[cpu] < lo)
			lo = perf[cpu];
	}
	if (!hi || hi == lo)
		return false;
	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		t->cap[cpu] = (unsigned int)((unsigned long long)perf[cpu] *
					     TOPO_SCALE / hi);
		if (!t->cap[cpu])
			t->cap[cpu] = 1;
	}
	return true;
}

static bool
topo_cppc(const char *root, struct a1349_topo *t)
{
	unsigned int perf[A1349_TOPO_MAX_CPUS] = {0};

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		if (!topo_read_u32(root, &perf[cpu],
				   TOPO_CPU "/cpu%d/acpi_cppc/highest_perf", cpu) ||
		    !perf[cpu])
			return false;
	}
	return topo_scale_perf(t, perf);
}

#if defined(__x86_64__) || defined(__i386__)
#define TOPO_MSR_PM_ENABLE        0x770
#define TOPO_MSR_HWP_CAPABILITIES 0x771

static bool
topo_hwp_msr(const char *root, struct a1349_topo *t)
{
	unsigned int perf[A1349_TOPO_MAX_CPUS] = {0};
	char path[TOPO_PATH_MAX];

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		uint64_t pm = 0, cap = 0;
		int n, fd;

		if (!t->online[cpu])
			continue;
		n = snprintf(path, sizeof(path), "%s/dev/cpu/%d/msr", root, cpu);
		if (n < 0 || (size_t)n >= sizeof(path))
			return false;
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			return false;
		if (pread(fd, &pm, sizeof(pm), TOPO_MSR_PM_ENABLE) != sizeof(pm) ||
		    !(pm & 1ULL) ||
		    pread(fd, &cap, sizeof(cap), TOPO_MSR_HWP_CAPABILITIES) != sizeof(cap)) {
			close(fd);
			return false;
		}
		close(fd);
		perf[cpu] = (unsigned int)(cap & 0xffULL);
		if (!perf[cpu])
			return false;
	}
	return topo_scale_perf(t, perf);
}
#endif

static bool
topo_hybrid_cpufreq(const char *root, struct a1349_topo *t)
{
	unsigned int perf[A1349_TOPO_MAX_CPUS] = {0};

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		if (!topo_read_u32(root, &perf[cpu],
				   TOPO_CPU "/cpu%d/cpufreq/cpuinfo_max_freq", cpu) ||
		    !perf[cpu])
			return false;
	}
	return topo_scale_perf(t, perf);
}

static bool
topo_hybrid_atom(const char *root, struct a1349_topo *t)
{
	unsigned char atom[A1349_TOPO_MAX_CPUS];
	bool any_atom = false, any_core = false;

	if (topo_read_list(root, atom, "/sys/devices/cpu_atom/cpus") <= 0)
		return false;
	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		if (atom[cpu])
			any_atom = true;
		else
			any_core = true;
	}
	if (!any_atom || !any_core)
		return false;
	for (int cpu = 0; cpu < t->nr_cpus; cpu++)
		if (t->online[cpu])
			t->cap[cpu] = atom[cpu] ? topo_guess[1] : TOPO_SCALE;
	return true;
}

static bool
topo_intel_hybrid(const char *root, struct a1349_topo *t)
{
	if (!topo_exists(root, "/sys/devices/cpu_atom/cpus"))
		return false;
	if (topo_cppc(root, t)) {
		snprintf(t->source, sizeof(t->source), "acpi_cppc");
		return true;
	}
#if defined(__x86_64__) || defined(__i386__)
	if (topo_hwp_msr(root, t)) {
		snprintf(t->source, sizeof(t->source), "hwp_msr");
		return true;
	}
#endif
	if (topo_hybrid_cpufreq(root, t)) {
		snprintf(t->source, sizeof(t->source), "cpufreq");
		snprintf(t->note, sizeof(t->note),
			 "acpi_cppc unavailable; sigma from cpuinfo_max_freq "
			 "only (IPC ignored, likely understated); set --cpu-cap");
		return true;
	}
	if (topo_hybrid_atom(root, t)) {
		snprintf(t->source, sizeof(t->source), "cpu_atom");
		snprintf(t->note, sizeof(t->note),
			 "WARNING: acpi_cppc and cpufreq unavailable; capacities "
			 "GUESSED from cpu_atom; set --cpu-cap");
		return true;
	}
	return false;
}

static const struct topo_core *
topo_core_find(const char *compat)
{
	for (size_t i = 0; i < sizeof(topo_cores) / sizeof(topo_cores[0]); i++)
		if (!strcmp(topo_cores[i].compat, compat))
			return &topo_cores[i];
	return NULL;
}

static int
topo_group_cmp(const struct topo_group *a, const struct topo_group *b)
{
	unsigned long long pa = 0, pb = 0;

	if (a->core)
		pa = (unsigned long long)a->core->dmips * a->core->mhz;
	if (b->core)
		pb = (unsigned long long)b->core->dmips * b->core->mhz;
	if (a->l2_kb != b->l2_kb)
		return a->l2_kb > b->l2_kb ? -1 : 1;
	if (a->khz != b->khz)
		return a->khz > b->khz ? -1 : 1;
	if (pa != pb)
		return pa > pb ? -1 : 1;
	return 0;
}

static void
topo_note_groups(struct a1349_topo *t, const struct topo_group *g,
		 const int *ord, int ng, const char *pre, const char *post)
{
	size_t len = sizeof(t->note), off;
	int n;

	n = snprintf(t->note, len, "%s", pre);
	off = n < 0 ? 0 : (size_t)n;
	for (int i = 0; i < ng && off < len; i++) {
		n = snprintf(t->note + off, len - off, " %s=%u",
			     g[ord[i]].compat, g[ord[i]].cap);
		if (n < 0)
			return;
		off += (size_t)n;
	}
	if (off < len)
		snprintf(t->note + off, len - off, "%s", post);
}

static bool
topo_dt(const char *root, struct a1349_topo *t)
{
	struct topo_group g[TOPO_MAX_GROUPS];
	unsigned char gid[A1349_TOPO_MAX_CPUS];
	unsigned long long perf[TOPO_MAX_GROUPS], top = 0;
	unsigned int khz, kmax = 0, kmin = 0;
	bool known = true, freq = true, est = false;
	char buf[TOPO_COMPAT_MAX];
	int ord[TOPO_MAX_GROUPS];
	int ng = 0, k, rank;

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		if (topo_read(root, buf, sizeof(buf),
			      TOPO_CPU "/cpu%d/of_node/compatible", cpu) <= 0 ||
		    !buf[0])
			return false;
		for (k = 0; k < ng; k++)
			if (!strcmp(g[k].compat, buf))
				break;
		if (k == ng) {
			if (ng == TOPO_MAX_GROUPS)
				return false;
			memset(&g[k], 0, sizeof(g[k]));
			snprintf(g[k].compat, sizeof(g[k].compat), "%s", buf);
			g[k].core = topo_core_find(buf);
			g[k].l2_kb = topo_l2_kb(root, cpu);
			ng++;
		}
		gid[cpu] = (unsigned char)k;
		if (topo_read_u32(root, &khz,
				  TOPO_CPU "/cpu%d/cpufreq/cpuinfo_max_freq", cpu) &&
		    khz > g[k].khz)
			g[k].khz = khz;
	}
	if (ng < 2)
		return false;

	for (k = 0; k < ng; k++) {
		ord[k] = k;
		if (!g[k].core)
			known = false;
		else if (g[k].core->est)
			est = true;
		if (!g[k].khz)
			freq = false;
		if (g[k].khz > kmax)
			kmax = g[k].khz;
		if (!kmin || g[k].khz < kmin)
			kmin = g[k].khz;
	}
	for (int i = 1; i < ng; i++) {
		for (int j = i; j > 0 && topo_group_cmp(&g[ord[j - 1]],
							&g[ord[j]]) > 0; j--) {
			int tmp = ord[j];

			ord[j] = ord[j - 1];
			ord[j - 1] = tmp;
		}
	}

	snprintf(t->source, sizeof(t->source), "dt-compatible");
	if (known) {
		for (k = 0; k < ng; k++) {
			perf[k] = (unsigned long long)g[k].core->dmips *
				  (freq ? g[k].khz : g[k].core->mhz * 1000ull);
			if (perf[k] > top)
				top = perf[k];
		}
		for (k = 0; k < ng; k++) {
			g[k].cap = (unsigned int)(perf[k] * TOPO_SCALE / top);
			if (!g[k].cap)
				g[k].cap = 1;
		}
		if (est)
			topo_note_groups(t, g, ord, ng, "ESTIMATED sigma:",
					 " (no capacity-dmips-mhz upstream for "
					 "these cores), check it or set --cpu-cap");
		else
			topo_note_groups(t, g, ord, ng,
					 "known cores, capacity-dmips-mhz x max freq:",
					 "");
	} else if (freq && kmax != kmin) {
		for (k = 0; k < ng; k++) {
			g[k].cap = (unsigned int)((unsigned long long)g[k].khz *
						  TOPO_SCALE / kmax);
			if (!g[k].cap)
				g[k].cap = 1;
		}
		topo_note_groups(t, g, ord, ng,
				 "unknown cores, sigma from cpuinfo_max_freq only "
				 "(IPC ignored, likely understated):",
				 "; set --cpu-cap");
	} else {
		rank = 0;
		for (int i = 0; i < ng; i++) {
			if (i && topo_group_cmp(&g[ord[i - 1]], &g[ord[i]]))
				rank++;
			g[ord[i]].cap = topo_guess[rank < 3 ? rank : 3];
		}
		if (!rank) {
			snprintf(t->note, sizeof(t->note),
				 "%d core types but no L2 or cpufreq difference "
				 "to order them, treated as uniform; set --cpu-cap",
				 ng);
			return false;
		}
		topo_note_groups(t, g, ord, ng,
				 "WARNING: unknown cores, no cpufreq, capacities "
				 "GUESSED by L2 order:",
				 "; sigma is a guess, set --cpu-cap");
	}

	for (int cpu = 0; cpu < t->nr_cpus; cpu++)
		if (t->online[cpu])
			t->cap[cpu] = g[gid[cpu]].cap;
	return true;
}

static void
topo_caps(const char *root, struct a1349_topo *t)
{
	unsigned int lo = 0, hi = 0;

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		if (!topo_read_u32(root, &t->cap[cpu],
				   TOPO_CPU "/cpu%d/cpu_capacity", cpu) ||
		    !t->cap[cpu])
			t->cap[cpu] = TOPO_SCALE;
		if (t->cap[cpu] > hi)
			hi = t->cap[cpu];
		if (!lo || t->cap[cpu] < lo)
			lo = t->cap[cpu];
	}
	if (lo != hi) {
		snprintf(t->source, sizeof(t->source), "cpu_capacity");
		return;
	}
	if (topo_intel_hybrid(root, t))
		return;
	if (topo_dt(root, t))
		return;
	for (int cpu = 0; cpu < t->nr_cpus; cpu++)
		if (t->online[cpu])
			t->cap[cpu] = TOPO_SCALE;
	snprintf(t->source, sizeof(t->source), "uniform");
}

static void
topo_override(struct a1349_topo *t, const unsigned int *ovr)
{
	char src[sizeof(t->source)], note[sizeof(t->note)];
	int set = 0, total = 0;

	for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
		if (!t->online[cpu])
			continue;
		total++;
		if (ovr[cpu]) {
			t->cap[cpu] = ovr[cpu];
			set++;
		}
	}
	memcpy(src, t->source, sizeof(src));
	memcpy(note, t->note, sizeof(note));
	if (!set) {
		snprintf(t->note, sizeof(t->note),
			 "cpu-cap names no online CPU, ignored%s%.150s",
			 note[0] ? "; " : "", note);
		return;
	}
	if (set == total) {
		snprintf(t->source, sizeof(t->source), "override");
		t->note[0] = '\0';
		return;
	}
	snprintf(t->source, sizeof(t->source), "override+%.22s", src);
	snprintf(t->note, sizeof(t->note), "cpu-cap covers %d/%d CPUs%s%.140s",
		 set, total, note[0] ? "; rest: " : "", note);
}

static void
topo_tier(struct a1349_topo *t, unsigned int gap, unsigned int max_tiers)
{
	int left = 0, k;

	for (int cpu = 0; cpu < t->nr_cpus; cpu++)
		left += t->online[cpu];
	for (k = 0; k < (int)max_tiers && left > 0; k++) {
		unsigned long long sum = 0;
		unsigned int top = 0, cnt = 0;

		for (int cpu = 0; cpu < t->nr_cpus; cpu++)
			if (t->online[cpu] && t->tier[cpu] == A1349_TOPO_UNKNOWN &&
			    t->cap[cpu] > top)
				top = t->cap[cpu];
		for (int cpu = 0; cpu < t->nr_cpus; cpu++) {
			if (!t->online[cpu] || t->tier[cpu] != A1349_TOPO_UNKNOWN)
				continue;
			if (k + 1 < (int)max_tiers &&
			    (unsigned long long)t->cap[cpu] * 100 <
			    (unsigned long long)top * gap)
				continue;
			t->tier[cpu] = (unsigned char)k;
			sum += t->cap[cpu];
			cnt++;
		}
		if (!cnt)
			break;
		left -= (int)cnt;
		t->tier_cnt[k] = cnt;
		t->tier_cap[k] = (unsigned int)(sum / cnt);
	}
	t->nr_tiers = k;

	t->nr_ranked = 0;
	for (k = 0; k < t->nr_tiers; k++)
		for (int cpu = 0; cpu < t->nr_cpus; cpu++)
			if (t->online[cpu] && t->tier[cpu] == k)
				t->rank[t->nr_ranked++] = cpu;
}

int
a1349_topo_detect(const struct a1349_topo_opts *o, struct a1349_topo *t,
		  char *err, size_t errlen)
{
	static const struct a1349_topo_opts defaults;
	unsigned int ovr[A1349_TOPO_MAX_CPUS];
	unsigned int gap, max_tiers, smt;
	const char *root;
	int n;

	if (err && errlen)
		err[0] = '\0';
	if (!t) {
		topo_err(err, errlen, "topology: no output buffer");
		return -1;
	}
	if (!o)
		o = &defaults;
	root = o->root ? o->root : "";
	gap = o->tier_gap_pct ? o->tier_gap_pct : 90;
	max_tiers = o->max_tiers ? o->max_tiers : A1349_TOPO_MAX_TIERS;
	if (gap > 100) {
		topo_err(err, errlen, "tier gap %u%% not in 1..100", gap);
		return -1;
	}
	if (max_tiers > A1349_TOPO_MAX_TIERS) {
		topo_err(err, errlen, "max tiers %u not in 1..%d", max_tiers,
			 A1349_TOPO_MAX_TIERS);
		return -1;
	}
	if (o->cpu_cap && topo_parse_cap(o->cpu_cap, ovr, err, errlen))
		return -1;

	memset(t, 0, sizeof(*t));
	memset(t->tier, A1349_TOPO_UNKNOWN, sizeof(t->tier));
	for (int cpu = 0; cpu < A1349_TOPO_MAX_CPUS; cpu++) {
		t->llc[cpu] = -1;
		t->rank[cpu] = -1;
	}

	n = topo_read_list(root, t->online, TOPO_CPU "/online");
	if (n < 0)
		n = topo_read_list(root, t->online, TOPO_CPU "/possible");
	if (n <= 0) {
		topo_err(err, errlen, "cannot read online CPUs from %s%s/online",
			 root, TOPO_CPU);
		return -1;
	}
	for (int cpu = 0; cpu < A1349_TOPO_MAX_CPUS; cpu++)
		if (t->online[cpu])
			t->nr_cpus = cpu + 1;

	t->smt_active = -1;
	if (topo_read_u32(root, &smt, TOPO_CPU "/smt/active"))
		t->smt_active = smt ? 1 : 0;

	topo_llc(root, t);
	topo_caps(root, t);
	if (o->cpu_cap)
		topo_override(t, ovr);
	topo_tier(t, gap, max_tiers);
	return 0;
}

static void
topo_fmt_list(const unsigned char *mask, int n, char *buf, size_t len)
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
		if (lo == c)
			w = snprintf(buf + off, len - off, "%s%d",
				     off ? "," : "", lo);
		else
			w = snprintf(buf + off, len - off, "%s%d-%d",
				     off ? "," : "", lo, c);
		if (w < 0 || (size_t)w >= len - off)
			return;
		off += (size_t)w;
		c++;
	}
	if (!off)
		snprintf(buf, len, "none");
}

void
a1349_topo_print(const struct a1349_topo *t, FILE *f)
{
	unsigned char mask[A1349_TOPO_MAX_CPUS];
	char list[TOPO_BUF_MAX];
	int n = t->nr_cpus, nr_online = 0, nr_llc = 0;

	if (n < 0 || n > A1349_TOPO_MAX_CPUS)
		n = A1349_TOPO_MAX_CPUS;
	memset(mask, 0, sizeof(mask));
	for (int cpu = 0; cpu < n; cpu++) {
		nr_online += !!t->online[cpu];
		if (t->online[cpu] && t->llc[cpu] >= 0 &&
		    t->llc[cpu] < A1349_TOPO_MAX_CPUS && !mask[t->llc[cpu]]) {
			mask[t->llc[cpu]] = 1;
			nr_llc++;
		}
	}
	topo_fmt_list(t->online, n, list, sizeof(list));
	fprintf(f, "topology: source=%s online=%s (%d) smt=%s tiers=%d llcs=%d\n",
		t->source, list, nr_online,
		t->smt_active < 0 ? "n/a" : t->smt_active ? "on" : "off",
		t->nr_tiers, nr_llc);

	for (int k = 0; k < t->nr_tiers && k < A1349_TOPO_MAX_TIERS; k++) {
		unsigned int lo = 0, hi = 0;

		for (int cpu = 0; cpu < n; cpu++) {
			mask[cpu] = t->online[cpu] && t->tier[cpu] == k;
			if (!mask[cpu])
				continue;
			if (t->cap[cpu] > hi)
				hi = t->cap[cpu];
			if (!lo || t->cap[cpu] < lo)
				lo = t->cap[cpu];
		}
		topo_fmt_list(mask, n, list, sizeof(list));
		fprintf(f, "  tier%d: cpus=%s n=%u cap=%u", k, list,
			t->tier_cnt[k], t->tier_cap[k]);
		if (lo != hi)
			fprintf(f, " (%u..%u)", lo, hi);
		fprintf(f, " sigma=%.3f\n", t->tier_cap[k] ?
			(double)t->tier_cap[0] / t->tier_cap[k] : 0.0);
	}
	if (t->note[0])
		fprintf(f, "  note: %s\n", t->note);
}

bool
a1349_topo_equal(const struct a1349_topo *a, const struct a1349_topo *b)
{
	if (a->nr_cpus != b->nr_cpus || a->nr_tiers != b->nr_tiers ||
	    a->nr_cpus < 0 || a->nr_cpus > A1349_TOPO_MAX_CPUS)
		return false;
	for (int cpu = 0; cpu < a->nr_cpus; cpu++)
		if (a->online[cpu] != b->online[cpu] || a->cap[cpu] != b->cap[cpu] ||
		    a->tier[cpu] != b->tier[cpu])
			return false;
	return true;
}
