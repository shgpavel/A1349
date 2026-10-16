#!/bin/sh
# CPU hog of overload.py: block once, so it wakes up like an interactive
# task, then spin forever (overload.py kills it; PR_SET_PDEATHSIG kills
# it if overload.py dies first).
sleep 0.3
while :; do :; done
