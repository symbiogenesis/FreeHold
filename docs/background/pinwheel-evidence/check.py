#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exact feasibility check for the pinwheel Kernel Conjecture counterexample.

A state records each task's age, the slots since its last execution, starting
from all zeros. Scheduling task j resets its age and increments the others; the
move is legal when every resulting age i is below a_i. An infinite schedule
meeting every window of a_i consecutive slots, the initial windows included,
exists exactly when an infinite legal path leaves the all-zero state. The check
enumerates the reachable states and repeatedly deletes states with no surviving
successor.
"""

import sys
from collections import deque
from fractions import Fraction
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from vos.pyversion import require_supported

type Vector = tuple[int, ...]
type Periods = tuple[int | Fraction, ...]

PREFIX = (3, 4, 5, 20, 22)

# Last period -> (feasible, reachable states from the all-zero start).
EXPECTED = {
    32: (False, 50881),
    35: (False, 56284),
    36: (True, 58085),
}

# A 36-slot periodic word for (3, 4, 5, 20, 22, 36); task indices from 0.
WITNESS = (
    0, 2, 1, 0, 1, 2, 0, 5, 1, 0, 2, 0, 1, 3, 0, 2, 1, 0,
    1, 2, 0, 4, 1, 0, 2, 0, 1, 2, 0, 3, 1, 0, 2, 0, 1, 4,
)

# Small instances with known answers.
CONTROLS = {
    (2, 3): True,
    (2, 4, 4): True,
    (3, 3, 3): True,
    (2, 3, 12): False,
}


def successors(state: Vector, periods: Vector) -> list[Vector]:
    out = []
    for j in range(len(periods)):
        nxt = tuple(0 if i == j else age + 1 for i, age in enumerate(state))
        if all(age < period for age, period in zip(nxt, periods, strict=True)):
            out.append(nxt)
    return out


def feasible(periods: Vector) -> tuple[bool, int]:
    start = tuple(0 for _ in periods)
    succ = {start: successors(start, periods)}
    queue = deque([start])
    while queue:
        for t in succ[queue.popleft()]:
            if t not in succ:
                succ[t] = successors(t, periods)
                queue.append(t)
    pred = {s: [] for s in succ}
    outdeg = {}
    for s, ns in succ.items():
        outdeg[s] = len(ns)
        for t in ns:
            pred[t].append(s)
    dead = deque(s for s, d in outdeg.items() if d == 0)
    removed = set()
    while dead:
        s = dead.popleft()
        if s in removed:
            continue
        removed.add(s)
        for p in pred[s]:
            if p not in removed:
                outdeg[p] -= 1
                if outdeg[p] == 0:
                    dead.append(p)
    return start not in removed, len(succ)


def word_serves(word: Vector, periods: Periods) -> bool:
    """Check all [rational service windows](README.md#rational-service-windows)."""
    n = len(word)
    if not n or any(type(task) is not int or not 0 <= task < len(periods) for task in word):
        return False
    for task, period in enumerate(periods):
        if type(period) not in (int, Fraction) or period < 1:
            return False
        slots = [t for t, x in enumerate(word) if x == task]
        m = len(slots)
        p, q = period.numerator, period.denominator
        if m * p < n * q:
            return False
        cyclic = slots + [t + n for t in slots]
        # Integer windows concatenate exactly, so checking one gap suffices.
        limit = 1 if q == 1 else m
        for k in range(1, limit + 1):
            if any((cyclic[i + k] - t - 1) * q >= k * p for i, t in enumerate(slots)):
                return False
    return True


def direct_windows(word: Vector, periods: Periods) -> bool:
    """Small-word oracle. Peel off whole frames and count each possible remainder."""
    n = len(word)
    doubled = word * 2
    for task, period in enumerate(periods):
        if word.count(task) * period < n:
            return False
        for length in range(1, n):
            minimum = length // period
            if any(doubled[i:i + length].count(task) < minimum for i in range(n)):
                return False
    return True


def rational_controls() -> list[str]:
    failures = []
    if not word_serves((0, 1, 0, 1, 1), (Fraction(5, 2), Fraction(5, 3))):
        failures.append("exact fractional rates")
    # Task zero has gaps 3, 3, 2, 2. Slots 1 through 5 contain only one zero.
    if word_serves((0, 1, 1, 0, 1, 1, 0, 1, 0, 1), (Fraction(5, 2), 2)):
        failures.append("two-visit window")
    if word_serves((0, 1, 1), (Fraction(5, 2), 2)):
        failures.append("insufficient mean rate")
    periods = (6, 6, 6, 9, 9, 9, Fraction(65, 2))
    witness = (0, 1, 3, 2, 6, 4, 0, 1, 5, 2, 6, 3, 0, 1, 4, 2, 6, 5)
    if not word_serves(witness, periods) or not direct_windows(witness, periods):
        failures.append("seven-task witness")
    choices = (Fraction(5, 3), 2, Fraction(5, 2), 3)
    for n in range(1, 7):
        for word in product((0, 1), repeat=n):
            for pair in product(choices, repeat=2):
                if word_serves(word, pair) != direct_windows(word, pair):
                    failures.append(f"window count disagreement on {word} with {pair}")
                    return failures
    return failures


def main() -> int:
    require_supported(ROOT)
    failures = rational_controls()
    print("rational service windows and direct counts agree:", not failures)
    for periods, want in CONTROLS.items():
        got = feasible(periods)[0]
        print(f"control {periods}: feasible={got}")
        if got != want:
            failures.append(f"control {periods}")
    for last, want in EXPECTED.items():
        got = feasible(PREFIX + (last,))
        print(f"{PREFIX + (last,)}: feasible={got[0]} reachable={got[1]}")
        if got != want:
            failures.append(f"b = {last}")
    if word_serves((0, 1), (2,)):
        failures.append("unknown task in periodic word")
    if word_serves((1, 0, 1), (2, 2)):
        failures.append("missed window across period boundary")
    serves = word_serves(WITNESS, PREFIX + (36,))
    if len(WITNESS) != 36 or not serves:
        failures.append("witness for b = 36")
    if word_serves(WITNESS, PREFIX + (35,)):
        failures.append("witness unexpectedly serves b = 35")
    print("witness serves b = 36:", serves)
    if failures:
        print("MISMATCH:", ", ".join(failures))
        return 1
    print("all results match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
