/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LAT_MAX		16384u
#define PREEMPTED_NS	50000ull
#define SETUP_NS	500000000ull
#define CHURN_US	200

struct rec {
	uint64_t cpu, gap, n;
	uint32_t lat_us[LAT_MAX];
};

struct group {
	unsigned int nr;
	uint64_t run_us, sleep_us, mask;
	int nice;
};

static uint64_t
now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static uint64_t
sleep_until(uint64_t t)
{
	struct timespec ts = { t / 1000000000, t % 1000000000 };

	while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL))
		;
	return now_ns();
}

static long
set_mask(pid_t pid, uint64_t mask)
{
	return syscall(SYS_sched_setaffinity, pid, sizeof(mask), &mask);
}

static void
sample(struct rec *r, uint64_t ns)
{
	r->lat_us[r->n++ % LAT_MAX] = ns / 1000;
	if (ns > r->gap)
		r->gap = ns;
}

static uint64_t
spin(struct rec *r, uint64_t last, uint64_t budget, uint64_t end)
{
	uint64_t ran = 0, now, dt;

	for (; ran < budget && last < end; last = now) {
		now = now_ns();
		dt = now - last;
		if (dt < PREEMPTED_NS)
			ran += dt;
		else if (dt > r->gap)
			r->gap = dt;
	}
	r->cpu += ran;
	return last;
}

static void
child(const struct group *g, struct rec *r, uint64_t start, uint64_t end)
{
	static char *const args[] = { "true", NULL };
	uint64_t now = start, from;
	pid_t pid;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	prctl(PR_SET_TIMERSLACK, 1);
	if (setpriority(PRIO_PROCESS, 0, g->nice) || set_mask(0, g->mask))
		_exit(1);
	sleep_until(start);
	while (now < end) {
		if (!g->run_us) {
			from = now;
			if (posix_spawn(&pid, "/bin/true", NULL, NULL, args, NULL))
				_exit(1);
			waitpid(pid, NULL, 0);
			now = now_ns();
			sample(r, now - from);
		} else if (!g->sleep_us) {
			now = spin(r, now, ~0ull, end);
		} else {
			from = now + g->sleep_us * 1000;
			now  = sleep_until(from);
			sample(r, now - from);
			now  = spin(r, now, g->run_us * 1000, end);
		}
	}
	_exit(0);
}

static unsigned long
churn(const pid_t *pids, unsigned int nr, uint64_t all, uint64_t end)
{
	unsigned long ops = 0;

	while (now_ns() < end) {
		pid_t pid = pids[random() % nr];
		uint64_t mask = random() & random() & all;

		ops += random() & 1 ? !set_mask(pid, mask ? mask : all) :
				      !setpriority(PRIO_PROCESS, pid, random() % 20);
		usleep(CHURN_US);
	}
	return ops;
}

int
main(int argc, char **argv)
{
	unsigned int nr_groups = argc > 4 ? argc - 4 : 0, nr = 0, k = 0;
	struct group g[nr_groups + 1];
	uint64_t start, end, all = 0;
	int fd, status, bad = 0;
	struct rec *rec;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	for (unsigned int i = 0; i < nr_groups; i++) {
		if (sscanf(argv[i + 4], "%u,%lu,%lu,%d,%lx", &g[i].nr, &g[i].run_us,
			   &g[i].sleep_us, &g[i].nice, &g[i].mask) != 5)
			return 2;
		nr  += g[i].nr;
		all |= g[i].mask;
	}
	if (!nr)
		return 2;

	pid_t pids[nr];

	fd = open(argv[1], O_RDWR | O_CREAT, 0600);
	if (fd < 0 || ftruncate(fd, nr * sizeof(*rec)))
		return 1;
	rec = mmap(NULL, nr * sizeof(*rec), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (rec == MAP_FAILED)
		return 1;
	start = now_ns() + SETUP_NS;
	end   = start + strtoull(argv[2], NULL, 0) * 1000000;
	for (unsigned int i = 0; i < nr_groups; i++)
		for (unsigned int j = 0; j < g[i].nr; j++, k++) {
			pids[k] = fork();
			if (pids[k] < 0)
				return 1;
			if (!pids[k])
				child(&g[i], &rec[k], start, end);
		}
	if (atoi(argv[3])) {
		sleep_until(start);
		printf("%lu\n", churn(pids, nr, all, end));
	}
	while (wait(&status) > 0)
		bad |= status;
	return bad != 0;
}
