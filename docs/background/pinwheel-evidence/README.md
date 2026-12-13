# Exact check of the pinwheel Kernel Conjecture counterexample

This directory retains the independent check behind the counterexample recorded in
the [open mathematics survey](../open-math-conjectures.md#pinwheel-scheduling-certificates-and-complexity).
Gąsieniec, Smith and Wild's [Conjecture 2.3](https://arxiv.org/abs/2111.01784v1)
asserts that every schedulable sorted `k`-task instance `A` has a schedulable
instance `A' <= A` componentwise whose largest period is at most `2^(k-1)`.
The [counterexample repository](https://github.com/MathIsEvenEasier/pinwheel-kernel-counterexample/tree/08f48090c39bf665a0bce7a044e7fcab001f8e17)
proposes `(3,4,5,20,22,36)`; this check recomputes the finite facts it needs
without using that repository's code or certificates.

Run the check from the repository root with the Python minor declared in
[the tools project](../../../tools/pyproject.toml).

```console
python docs/background/pinwheel-evidence/check.py
```

After any prefix, task `i`'s age counts the trailing slots without `i`, including
the entire prefix if `i` has never run. All ages therefore start at zero. Each
step resets the chosen task's age and increments the others. Reaching age `a_i`
is exactly a missed window of length `a_i`, including the initial window.
Filling any idle slot with a task preserves all satisfied windows, so considering
only steps that run a task loses no feasible instance.

[The graph check](check.py#feasible) enumerates all reachable legal states.
There are at most `product_i a_i`. It repeatedly deletes states with no
remaining successor. By induction on deletion order, no deleted state can
start an infinite legal path. Conversely, every surviving state has a
surviving successor, so a schedule can continue forever from any survivor.
This decides feasibility by testing whether the all-zero state survives.

For the prefix `(3,4,5,20,22)`, the script requires infeasibility at last
periods 32 and 35 and feasibility at 36. It checks reachable state counts
and independently [checks the 36-slot word](check.py#word_serves) at 36 and
35. The gap from each task's last occurrence to its first in the next copy
is essential. The controls include a word that misses a window only across
that join and one with an invalid task label. Any mismatch fails the run.

Lowering a period only adds constraints, so infeasibility at `b = 35` covers every
`b <= 35`. Any proposed `A'` for the six-task witness would be componentwise
at most `(3,4,5,20,22,32)`, hence infeasible. Equivalently, dropping task six
from the word gives a periodic five-task schedule with an idle slot every 36
slots. If any such schedule had an idle slot in every 35-slot window,
assigning those slots to task six would contradict infeasibility at 35.
The finite check does not replay external Lean proofs or decide the general
complexity of pinwheel feasibility.

## A cover that misses a service deadline

[Tencent Hunyuan's HYM004 solution](https://github.com/Tencent-Hunyuan/Hyra-results/blob/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/Results%20of%20benchmark%20HYM140/52%20open%20mathematical%20problems%20solved%20by%20Hy4/HYM004/Solution.md)
gives a finite counterexample to [Klein's Conjecture 1](https://arxiv.org/pdf/2508.18062v1#page=2).
It also supplies the [schedule synthesis handoff](../../implementation/contracts/schedule-record.md#research-handoff-for-schedule-synthesis)
with a minimum-rest schedule that fails a maximum-gap requirement.

Save the [pinned raw solution](https://raw.githubusercontent.com/Tencent-Hunyuan/Hyra-results/c418ac717723e5d85bbfc80aa9e24d126dfe947a/AI4Science/Results%20of%20benchmark%20HYM140/52%20open%20mathematical%20problems%20solved%20by%20Hy4/HYM004/Solution.md)
outside the checkout without converting line endings. Run the following
command from the root with the project Python.

```console
python docs/background/pinwheel-evidence/cover.py PATH_TO_SOLUTION.md
```

The [replay](cover.py#replay) must bind the input by digest and read only the displayed
residue classes as data. Require distinct moduli with minimum 6 and maximum
below 168. Assign each slot in their least common period to the smallest
eligible modulus. Check full coverage and every minimum rest gap including
the join to the next period. Exhibit a missed service window and show that
the aggregate unit demand exceeds the frame length, so no alternative
tie-breaking can meet all maximum gaps. Refuse a changed input, an uncovered
slot and a rest violation confined to the frame join. A failed check must
exit nonzero. The replay supplies no platform admission verdict.

The check covered all 1,663,200 slots. Every grant to agent `m` belongs to
one residue class modulo `m`, so even across the join its gaps are multiples
of `m`. In slot 36, agent 6 takes precedence over agent 7. Agent 7 runs at
29 and 43, missing the entire seven-slot window from 30 through 36.

For the service problem, partition a frame of length `L` into disjoint
windows of length `m` separately for each task. Each task needs at least
`L/m` grants. The sum is 3,317,838, exceeding the available slots even
without overhead. The replay also rejected a one-bit input change, a cover
missing slot 3 modulo 4 and a word with too little rest only at the join.

## Rational service windows

For a finite word and exact rational periods `a ≥ 1`, require at least
`k` visits in every `ceil(k*a)` slots for **all** positive integers `k`.
The existing periodic word check must preserve integer results, reject
missing tasks and invalid labels, and evaluate the following finite test
without rounding periods. [Wu and Peng, §3](https://hexagonmath.org/pdf/2612.00093v2#page=3)

Let a task occur `m` times in a frame of length `P`, at positions `t_i`
extended by `t_(i+m) = t_i + P`. Require `m*a ≥ P` for the mean rate.
For each starting visit and each `1 ≤ k ≤ m`, require
`t_(i+k) − t_i − 1 < k*a`. The left side counts intervening slots,
the longest possible window with fewer than `k` visits for this start.
Increasing `k` by `m` adds `P` to the left and at least `P` to the right.
This covers every longer window and the join between frames.

Check a nonintegral positive example, a word meeting the mean and all
one-visit gaps but missing a two-visit window, and a word failing only
at longer lengths for lack of mean service. Compare small words against
direct cyclic window counts. Run these controls with the kernel example
using the command above. This checks supplied words only.

The [checker](check.py#rational_controls) agreed with direct counts on
all binary words of lengths one through six for all ordered pairs of
periods drawn from `5/3, 2, 5/2, 3`. It also checked an 18-slot word for
the [seven-task example](https://hexagonmath.org/pdf/2612.00093v2#page=2).
For a task of period `5/2`, cyclic gaps `3,3,2,2` meet the mean and the
three-slot limit, yet the five slots between the endpoints of the two
successive long gaps contain only one visit.
