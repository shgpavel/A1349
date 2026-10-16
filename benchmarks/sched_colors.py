"""
sched_colors.py - Colors for scheduler labels outside the fixed SCHED_COLORS
of visualize.py and compare_levels.py (tune.py configs, run_suite.py --sched
labels), so they don't all come out grey.

A label's slot in EXTRA_COLORS comes from a stable hash of the label (crc32;
Python's hash() is salted per process), so the same label gets the same
color in every plot and every session; a label whose slot is taken moves to
the next free one, labels being placed in sorted order so the result doesn't
depend on plotting order. Labels beyond EXTRA_COLORS take OVERFLOW_COLORS
in sorted order; labels beyond both stay grey.
"""

import zlib

# Picked to stay apart (OKLab distance >= 12.5) from each other and from the
# fixed tab10 blue/orange/brown/green of the known schedulers.
EXTRA_COLORS = ["#d62728", "#17becf", "#ce6dbd", "#393b79", "#bcbd22", "#6250d6", "#637939"]
# Taken in order once EXTRA_COLORS is used up (a 10-config tune stage):
# paler or closer to the rest (OKLab distance >= 10), still not shared.
OVERFLOW_COLORS = ["#f7b6d2", "#9edae5", "#c49c94", "#ffbb78", "#a55194", "#8ca252",
                   "#98df8a", "#7b4173"]
FALLBACK = "#7f7f7f"

_assigned = {}


def register(labels, fixed):
    """Give each label not in `fixed` (label -> color) and not yet assigned
    a color of its own."""
    taken = set(_assigned.values())
    n = len(EXTRA_COLORS)
    for s in sorted(set(labels) - set(fixed) - set(_assigned)):
        start = zlib.crc32(s.encode()) % n
        free = [EXTRA_COLORS[(start + k) % n] for k in range(n)
                if EXTRA_COLORS[(start + k) % n] not in taken]
        _assigned[s] = free[0] if free else next(
            (c for c in OVERFLOW_COLORS if c not in taken), FALLBACK)
        taken.add(_assigned[s])


def color(label, fixed):
    if label in fixed:
        return fixed[label]
    if label not in _assigned:
        register([label], fixed)
    return _assigned[label]
