# SPDX-License-Identifier: Apache-2.0
"""Unit tests for [`vos/seeded.py`](../vos/seeded.py) verdict accounting, `Seeded` protocol, and journals.

Verifies that:
- `SURVIVED`, `UNSEEDED`, and `UNDECIDED` verdicts fail the run and are counted
  separately from `KILLED` and `STILLBORN`.
- Both `mutate.Mutant` and `selftest.SeededDefect` satisfy the `Seeded` protocol.
- Incremental journals record scope before verdicts and close only when `summarize`
  completes.
"""

import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from vos import mutate, seeded
from vos.cli import selftest


def _mutant(line: int = 1) -> mutate.Mutant:
    return mutate.Mutant(ident=f"op/{line}", operator="op", path="f.sail", line=line,
                         start=0, end=1, before="a", after="b")


def _a_survivor_fails_the_run() -> None:
    """And says how it survived, which is what decides the repair: a run that reported
    nothing and a run that died before it could report look the same from the rule's
    side and are two different defects."""
    out: list[str] = []
    code = seeded.summarize(
        out, [seeded.Verdict(_mutant(), seeded.SURVIVED, "reproduced")], "f.sail", "test")
    ensure(code == 1, "a survivor did not fail the run")
    ensure(any("survived" in line for line in out), f"the report said {out}")
    ensure(any("reproduced" in line for line in out),
           f"the survivor was reported without how it survived: {out}")


def _a_stillborn_mutant_does_not_fail_the_run() -> None:
    """Nothing was decided about the oracle by a mutant that never compiled, so it is
    counted and reported and is not a finding."""
    out: list[str] = []
    code = seeded.summarize(out, [seeded.Verdict(_mutant(1), seeded.KILLED, "moved", 4),
                                  seeded.Verdict(_mutant(2), seeded.STILLBORN, "no build")],
                            "f.sail", "test")
    ensure(code == 0, f"a stillborn mutant beside a kill failed the run: {out}")
    ensure(any("1 killed, 0 survived, 1 stillborn" in line for line in out),
           f"the three verdicts were not counted apart: {out}")


def _an_unseeded_mutant_is_a_finding() -> None:
    """The verdict a stillborn mutant must not be merged with.

    A stillborn mutant is a fact about the subject: the seed applied and the result did
    not build. An unseeded one is a fact about the case: the seed did not apply, so the
    artifact it was written against has moved and nothing was asked of the oracle at
    all. Only the second is a defect in the population, and only the second fails.
    """
    out: list[str] = []
    code = seeded.summarize(out, [seeded.Verdict(_mutant(1), seeded.KILLED, "moved"),
                                  seeded.Verdict(_mutant(2), seeded.UNSEEDED, "moved off")],
                            "f.sail", "test")
    ensure(code == 1, f"an unseeded mutant beside a kill passed the run: {out}")
    ensure(any("seeded nothing" in line for line in out),
           f"the report does not say the oracle was never asked: {out}")
    ensure(any("1 unseeded" in line for line in out),
           f"the fourth verdict was not counted: {out}")


def _an_undecided_mutant_is_a_finding_and_no_kill() -> None:
    """A mutant whose compile the run stopped at its limit was asked and never answered:
    beside a kill it still fails the run, counted apart from the kills and named with
    why, and a run whose only verdicts are undecided says so rather than that every
    mutant was stillborn."""
    out: list[str] = []
    code = seeded.summarize(out, [seeded.Verdict(_mutant(1), seeded.KILLED, "moved", 2),
                                  seeded.Verdict(_mutant(2), seeded.UNDECIDED,
                                                 "the compile of f.v reached the limit")],
                            "f.sail", "test")
    ensure(code == 1, f"an undecided mutant beside a kill passed the run: {out}")
    ensure(any("1 killed, 0 survived, 0 stillborn, 1 undecided" in line for line in out),
           f"the undecided mutant was not counted apart from the kill: {out}")
    ensure(any(line.startswith("FAIL 1 of 2 mutant(s) went undecided") for line in out)
           and any("f.v reached the limit" in line for line in out),
           f"the report does not name the undecided mutant and why: {out}")
    ensure(seeded.findings_in([seeded.Verdict(_mutant(), seeded.UNDECIDED, "limit")]) == 1,
           "an undecided mutant alone is one finding")
    only: list[str] = []
    seeded.summarize(only, [seeded.Verdict(_mutant(), seeded.UNDECIDED, "limit")],
                     "f.sail", "test")
    ensure(not any("stillborn, so the" in line for line in only),
           f"an undecided run was reported as all stillborn: {only}")


def _a_journal_note_is_no_verdict() -> None:
    """What a verdict cost is written down beside the verdicts, every line of a note
    opening neither on a verdict's number nor on the head's or the close's `==`, as the
    head says, and counts as no verdict on the closing line, which counts an undecided
    verdict apart from the decided ones."""
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        journal = seeded.Journal(Path(td) / "run.journal")
        journal.start("f.sail", "test", seeded.Scope(population_size=2, sample_size=2))
        journal.note("t: compiled f.v in 1.25 s, exit 0")
        journal.record(seeded.Verdict(_mutant(1), seeded.KILLED, "moved"))
        journal.note("no baseline: f.v did not compile:\n3 errors")
        journal.record(seeded.Verdict(_mutant(2), seeded.UNDECIDED, "limit"))
        journal.close(1)
        lines = journal.path.read_text(encoding="utf-8").splitlines()
    ensure("`-- `" in lines[2] and lines[3] == "-- t: compiled f.v in 1.25 s, exit 0"
           and lines[5:7] == ["-- no baseline: f.v did not compile:", "-- 3 errors"]
           and lines[-1] == "== complete: 1 verdict(s) decided, 1 undecided, exit 1",
           f"a note's every line is not its own `-- ` line, or the close does not count "
           f"the undecided verdict apart: {lines}")


def _no_unseeded_verdict_is_reported_as_none() -> None:
    """A loop that cannot produce the verdict reports what it reported before this
    module carried it: the count is printed only where there is one."""
    out: list[str] = []
    seeded.summarize(out, [seeded.Verdict(_mutant(), seeded.KILLED, "moved")],
                     "f.sail", "test")
    ensure(not any("unseeded" in line for line in out),
           f"a run with no unseeded mutant named the verdict anyway: {out}")


def _an_all_stillborn_run_is_a_finding() -> None:
    """The vacuous pass every floor in this repository exists to catch: a population
    that never compiled measured the compiler and not the oracle."""
    out: list[str] = []
    code = seeded.summarize(
        out, [seeded.Verdict(_mutant(), seeded.STILLBORN, "no build")], "f.sail", "test")
    ensure(code == 1, "a run that decided nothing passed")
    ensure(any("decided nothing" in line for line in out), f"the report said {out}")


def _an_empty_population_is_a_finding() -> None:
    """The same floor one step lower, and the one the checker's oracle can reach: it
    produces no stillborn mutant ever, so nothing but an empty case table leaves it
    with no live population at all."""
    out: list[str] = []
    ensure(seeded.summarize(out, [], "f.sail", "test") == 1,
           f"a run over no mutants at all passed: {out}")


def _the_kill_span_is_reported() -> None:
    out: list[str] = []
    seeded.summarize(out, [seeded.Verdict(_mutant(1), seeded.KILLED, "moved", 4),
                           seeded.Verdict(_mutant(2), seeded.KILLED, "moved", 61579)],
                     "f.sail", "test")
    ensure(any("between 4 and 61579 lines" in line for line in out),
           f"the span R1a's standard is stated in is absent: {out}")


def _a_kill_on_no_measured_movement_claims_no_span() -> None:
    """An oracle whose answer is a rule firing has nothing to say beyond that it fired,
    so it reports `difference_count` as zero and the span line must not invent a unit for it."""
    out: list[str] = []
    seeded.summarize(out, [seeded.Verdict(_mutant(), seeded.KILLED, "reported")],
                     "f.sail", "test")
    ensure(not any("lines" in line for line in out),
           f"a kill that measured no movement was given a span: {out}")


def _a_sample_spreads_and_a_limit_takes_a_prefix() -> None:
    """A population is ordered by operator, so a prefix of it is one operator's
    mutants: `--limit` is for iterating and `--sample` is for measuring."""
    population = [_mutant(n) for n in range(100)]
    ensure([m.line for m in seeded.chosen(population, 3, 0)] == [0, 1, 2],
           "a limit did not take a prefix")
    spread = [m.line for m in seeded.chosen(population, 0, 4)]
    ensure(spread == [0, 25, 50, 75], f"a sample of four gave {spread}")
    ensure(len(seeded.chosen(population, 0, 0)) == 100,
           "neither flag should narrow the population")
    ensure(len(seeded.chosen(population, 0, 200)) == 100,
           "a sample larger than the population is the population")


def _an_authored_case_satisfies_the_protocol() -> None:
    """The other population `summarize` reports on, named from a row rather than a
    site. What a reader has to be able to do with a finding is go and look at it, and
    for an authored case that means the rule and the defect in words."""
    seeding = selftest.Seeding("K-42", "a bookmark the prose no longer declares")
    ensure(seeding.what == "K-42: a bookmark the prose no longer declares",
           f"an authored case names itself {seeding.what!r}")
    out: list[str] = []
    ensure(seeded.summarize(
        out, [seeded.Verdict(seeding, seeded.UNSEEDED, "the document has moved")],
        "tools/check-rules.md", "checker") == 1,
        f"an authored case's unseeded verdict passed: {out}")
    ensure(any("K-42" in line for line in out),
           f"the finding does not name the case it is about: {out}")


def _a_shard_partition_loses_nobody() -> None:
    """The property the whole concurrent path rests on, held at every awkward ratio:
    more parts than members, one part, a count that divides and a count that does not.
    A hand-assembled partition is exactly what this replaces, and the way that one
    failed was a whole operator in no part with nothing saying so."""
    for size in (0, 1, 5, 16, 17, 382):
        population = list(range(size))
        for parts in (1, 2, 3, 4, 7, 20):
            got = seeded.shard(population, parts)
            ensure(len(got) == parts, f"{size} into {parts} gave {len(got)} part(s)")
            flat = [m for part in got for m in part]
            ensure(sorted(flat) == population,
                   f"{size} into {parts} lost or duplicated: {sorted(flat)}")
            ensure(seeded.unshard(got) == population,
                   f"{size} into {parts} did not come back in order: "
                   f"{seeded.unshard(got)}")


def _a_stride_spreads_the_operators_across_the_parts() -> None:
    """Why the stride rather than contiguous blocks. A generated population is in
    operator order and the operators do not cost the same, so a contiguous split hands
    one part every member of the slowest one and the run waits on that part alone."""
    population = ["a"] * 8 + ["b"] * 8
    striped = seeded.shard(population, 4)
    ensure(all(set(part) == {"a", "b"} for part in striped),
           f"an operator did not reach every part: {striped}")
    blocked = [population[i * 4:(i + 1) * 4] for i in range(4)]
    ensure(any(len(set(part)) == 1 for part in blocked),
           "the contiguous split this avoids did not actually concentrate an operator")


def _a_partial_run_says_so_on_the_line_that_gets_quoted() -> None:
    """The closing `ok` line is what a completion note copies, so a run over part of a
    population has to carry its scope there and not only in the block above it. This is
    the defect the scope exists for: a green line quoted out of a narrowed run reads as
    a whole-population result at every later citation."""
    out: list[str] = []
    code = seeded.summarize(
        out, [seeded.Verdict(_mutant(), seeded.KILLED, "moved")], "f.sail", "test",
        seeded.Scope(population_size=382, sample_size=16, omitted_operators=("const-inc",)))
    ensure(code == 0, "a killed mutant failed the run")
    closing = out[-1]
    ensure(closing.startswith("ok "), f"the closing line was {closing!r}")
    ensure("16 of 382" in closing and "not the population" in closing,
           f"the closing line does not carry the scope: {closing!r}")
    ensure(any("const-inc" in line for line in out),
           f"an operator nothing asked about went unnamed: {out}")


def _a_whole_run_says_that_too() -> None:
    """Stated rather than left to silence. An absent scope line and a whole-population
    scope line would otherwise read the same, which puts the reader back to guessing
    which kind of run produced the number."""
    out: list[str] = []
    seeded.summarize(out, [seeded.Verdict(_mutant(), seeded.KILLED, "moved")],
                     "f.sail", "test", seeded.Scope(population_size=1, sample_size=1))
    ensure("whole population" in out[-1], f"the closing line was {out[-1]!r}")


def _a_loop_that_passes_no_scope_reports_what_it_did_before() -> None:
    """The scope is an addition to this report and never a silent change to one: the
    checker's authored oracle passes none and its output must not move."""
    out: list[str] = []
    seeded.summarize(out, [seeded.Verdict(_mutant(), seeded.KILLED, "moved")],
                     "f.sail", "test")
    ensure(out[-1] == "ok all 1 live mutant(s) were killed by the test oracle",
           f"a scopeless run's closing line moved: {out[-1]!r}")
    ensure(not any("scope" in line for line in out),
           f"a scopeless run printed a scope: {out}")


def _a_scope_is_partial_only_when_it_ran_less() -> None:
    ensure(not seeded.Scope(population_size=8, sample_size=8).is_partial, "a whole scope read as partial")
    ensure(seeded.Scope(population_size=8, sample_size=7).is_partial, "a partial scope read as whole")


def _a_scope_narrows_to_what_was_decided() -> None:
    """The one loop that can stop before the end of its own sample is the `$[test]`
    one, which stops the moment it cannot verify the restore of the file it mutated.
    Its closing line has to be about the verdicts printed under it and not about the
    population it set out to run, which is the same misquotation the scope exists for.
    """
    scope = seeded.Scope(population_size=382, sample_size=16, omitted_operators=("const-inc",))
    stopped = scope.with_run_count(9)
    ensure((stopped.population_size, stopped.sample_size) == (382, 9),
           f"a stopped run's scope reads {stopped}")
    ensure(stopped.omitted_operators == ("const-inc",), "the axis a reader can act on was dropped")
    ensure("9 of 382" in stopped.describe(), f"the clause says {stopped.describe()!r}")


def _the_finding_count_and_the_exit_code_agree() -> None:
    """Two callers read it now: the loops exit through `summarize`, and the quarantine's
    gate counts findings into a reporter carrying four other sections. Two readings of
    one arithmetic is the drift this module exists to remove."""
    populations: list[list[seeded.Verdict]] = [
        [],
        [seeded.Verdict(_mutant(), seeded.KILLED, "moved")],
        [seeded.Verdict(_mutant(), seeded.STILLBORN, "no build")],
        [seeded.Verdict(_mutant(1), seeded.KILLED, "moved"),
         seeded.Verdict(_mutant(2), seeded.SURVIVED, "reproduced")],
        [seeded.Verdict(_mutant(1), seeded.KILLED, "moved"),
         seeded.Verdict(_mutant(2), seeded.UNSEEDED, "moved off"),
         seeded.Verdict(_mutant(3), seeded.SURVIVED, "reproduced")],
        [seeded.Verdict(_mutant(), seeded.UNSEEDED, "moved off")],
        [seeded.Verdict(_mutant(1), seeded.KILLED, "moved"),
         seeded.Verdict(_mutant(2), seeded.UNDECIDED, "limit")],
    ]
    for verdicts in populations:
        out: list[str] = []
        code = seeded.summarize(out, verdicts, "f.sail", "test")
        found = seeded.findings_in(verdicts)
        ensure((code == 1) == (found > 0),
               f"exit {code} against {found} finding(s) over "
               f"{[v.outcome for v in verdicts]}")
    ensure(seeded.findings_in(populations[4]) == 2,
           "a survivor and an unseeded mutant are two findings")
    ensure(seeded.findings_in(populations[2]) == 1,
           "an all-stillborn population is one finding about the run")
    ensure(seeded.findings_in(populations[1]) == 0, "a kill is no finding")


def _a_journal_is_complete_up_to_where_the_run_stopped() -> None:
    """The whole point: a run killed at member three has the first three on disk, with
    no closing line, and the head says what population they are three of."""
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        journal = seeded.Journal(Path(td) / "deep" / "run.journal")
        banner = journal.start("f.sail", "test", seeded.Scope(population_size=382, sample_size=16))
        ensure(str(journal.path) in banner, f"the run is not told where the journal is: {banner}")
        for n in range(3):
            journal.record(seeded.Verdict(_mutant(n), seeded.KILLED, f"moved {n}"))
        lines = journal.path.read_text(encoding="utf-8").splitlines()
        ensure("16 of 382" in lines[1], f"the head does not carry the scope: {lines[:2]}")
        ensure(sum(1 for line in lines if "killed" in line) == 3,
               f"three decided verdicts are not all on disk: {lines}")
        ensure(not any(line.startswith("== complete") for line in lines),
               f"a run that has not finished wrote a closing line: {lines}")


def _a_finished_run_closes_its_journal() -> None:
    """And the closing line's absence is what makes the case above readable: without
    one, a truncated file and a finished file are the same file."""
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        journal = seeded.Journal(Path(td) / "run.journal")
        journal.start("f.sail", "test", seeded.Scope(population_size=2, sample_size=2))
        journal.record(seeded.Verdict(_mutant(1), seeded.SURVIVED, "reproduced"))
        journal.record(seeded.Verdict(_mutant(2), seeded.UNSEEDED, "moved off"))
        journal.close(1)
        lines = journal.path.read_text(encoding="utf-8").splitlines()
        ensure(lines[-1] == "== complete: 2 verdict(s) decided, exit 1",
               f"the closing line reads {lines[-1]!r}")
        ensure(any("survived" in line for line in lines)
               and any("unseeded" in line for line in lines),
               f"the two verdicts are not named apart in the journal: {lines}")


def _a_journal_names_the_verdict_it_hands_back() -> None:
    """`record` returns its verdict so a loop journals and keeps in one expression: two
    statements are where a verdict reaches the report and not the file, which is the
    defect the journal exists to prevent arriving inside the journal."""
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        journal = seeded.Journal(Path(td) / "run.journal")
        journal.start("f.sail", "test", seeded.Scope(population_size=1, sample_size=1))
        verdict = seeded.Verdict(_mutant(7), seeded.KILLED, "moved 4", 4)
        ensure(journal.record(verdict) is verdict, "record did not hand its verdict back")
        written = journal.path.read_text(encoding="utf-8")
        ensure(verdict.mutant.what in written and "moved 4" in written,
               f"the line does not name the defect or how it died: {written!r}")
        ensure(journal.record(verdict, "j1: mutant op/7") is verdict,
               "record did not hand its verdict back")
        lines = journal.path.read_text(encoding="utf-8").splitlines()
        ensure(lines[-2:] == ["-- j1: mutant op/7 is verdict 2",
                              f"    2  killed    {verdict.mutant.what}: moved 4"]
               and not any(line.startswith("--") for line in lines[:-2]),
               f"what a verdict is about is not named, by its number, directly before "
               f"it, or is named where none was given: {lines}")


def cases() -> list[Case]:
    return [
        Case("a shard partition loses nobody", _a_shard_partition_loses_nobody),
        Case("a stride spreads the operators across the parts",
             _a_stride_spreads_the_operators_across_the_parts),
        Case("a partial run says so on the quoted line",
             _a_partial_run_says_so_on_the_line_that_gets_quoted),
        Case("a whole run says that too", _a_whole_run_says_that_too),
        Case("a loop passing no scope is unmoved",
             _a_loop_that_passes_no_scope_reports_what_it_did_before),
        Case("a scope is partial only when it ran less",
             _a_scope_is_partial_only_when_it_ran_less),
        Case("a scope narrows to what was decided",
             _a_scope_narrows_to_what_was_decided),
        Case("the finding count and the exit code agree",
             _the_finding_count_and_the_exit_code_agree),
        Case("a journal is complete up to where the run stopped",
             _a_journal_is_complete_up_to_where_the_run_stopped),
        Case("a finished run closes its journal", _a_finished_run_closes_its_journal),
        Case("a journal names the verdict it hands back",
             _a_journal_names_the_verdict_it_hands_back),
        Case("a survivor fails the run", _a_survivor_fails_the_run),
        Case("a stillborn mutant does not", _a_stillborn_mutant_does_not_fail_the_run),
        Case("an unseeded mutant is a finding", _an_unseeded_mutant_is_a_finding),
        Case("an undecided mutant is a finding and no kill",
             _an_undecided_mutant_is_a_finding_and_no_kill),
        Case("a journal note is no verdict", _a_journal_note_is_no_verdict),
        Case("a run with none reports no unseeded count",
             _no_unseeded_verdict_is_reported_as_none),
        Case("an all-stillborn run is a finding", _an_all_stillborn_run_is_a_finding),
        Case("an empty population is a finding", _an_empty_population_is_a_finding),
        Case("the kill span is reported", _the_kill_span_is_reported),
        Case("a kill on no measured movement claims no span",
             _a_kill_on_no_measured_movement_claims_no_span),
        Case("a sample spreads where a limit takes a prefix",
             _a_sample_spreads_and_a_limit_takes_a_prefix),
        Case("an authored case satisfies the protocol",
             _an_authored_case_satisfies_the_protocol),
    ]
