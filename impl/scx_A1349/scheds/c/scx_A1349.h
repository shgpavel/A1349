/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SCX_A1349_H
#define __SCX_A1349_H

#define MAX_TIERS	4u
#define MAX_CPUS	512u
#define SPEED_ONE	1024u

#define AUCTION_STATS(X)	\
	X(HANDOFF, "handoff")	\
	X(IDLE,    "idle")	\
	X(PREEMPT, "preempt")	\
	X(SHORT,   "short")	\
	X(LONG,    "long")	\
	X(TURN,    "turn")	\
	X(KEEP,    "keep")	\
	X(REVOKE,  "revoke")

enum auction_stat {
#define X(id, name) STAT_##id,
	AUCTION_STATS(X)
#undef X
	STAT_NR,
};

#endif
