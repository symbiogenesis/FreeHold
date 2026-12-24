# SPDX-License-Identifier: Apache-2.0
"""Mutation-run verdicts, scope accounting, journaling, and reporting.

Verdicts:
- `killed`: reached the oracle and changed its output.
- `survived`: reached the oracle without changing its output (finding).
- `stillborn`: failed to compile before reaching the oracle (counted separately, not a
  finding; live score excludes stillborn mutants).
- `unseeded`: authored seed did not apply to the target artifact (finding).
- `undecided`: oracle timed out, died on a signal, or produced an unclassifiable status
  (finding).
"""

from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Protocol

KILLED = "killed"
SURVIVED = "survived"
STILLBORN = "stillborn"
UNSEEDED = "unseeded"
UNDECIDED = "undecided"


class Seeded(Protocol):
    """Protocol for a generated or authored mutant."""

    @property
    def what(self) -> str: ...


@dataclass(frozen=True)
class Scope:
    """Planned sample size at launch and actual count in the final report."""

    population_size: int
    sample_size: int
    omitted_operators: tuple[str, ...] = ()

    @property
    def is_partial(self) -> bool:
        return self.sample_size < self.population_size

    def with_run_count(self, sample_size: int) -> Scope:
        """Return a copy updated with the count of mutants actually evaluated."""
        return Scope(population_size=self.population_size, sample_size=sample_size,
                     omitted_operators=self.omitted_operators)

    def describe(self) -> str:
        """Format the scope clause for summary headers and closing lines."""
        if not self.is_partial:
            return f"over the whole population of {self.population_size} mutant(s)"
        return (f"over {self.sample_size} of {self.population_size} mutant(s), which is a sample and "
                "not the population")


@dataclass(frozen=True)
class Verdict:
    """Oracle outcome for a single mutant."""

    mutant: Seeded
    outcome: str
    detail: str
    difference_count: int = 0


class Journal:
    """Incremental line-flushed verdict log for long-running mutation campaigns."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = Lock()
        self._verdict_count = 0
        self._undecided_count = 0

    def start(self, subject: str, oracle_name: str, scope: Scope) -> str:
        """Initialize the journal file with the run header and return a status banner."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._write("w", [f"== {subject} against the {oracle_name} oracle",
                          f"   scope: {scope.describe()}",
                          "   one line per verdict, as it is decided, and any note the "
                          "loop writes on lines opening `-- `; the closing line is "
                          "written only by a run that finished"])
        return (f"== every verdict is written to {self.path} as it is decided, so a "
                "run that does not finish still says what it decided")

    def record(self, verdict: Verdict, note: str = "") -> Verdict:
        """Record an optional note and the verdict, then return the verdict."""
        with self._lock:
            self._verdict_count += 1
            if verdict.outcome == UNDECIDED:
                self._undecided_count += 1
            self._write("a", [*([f"-- {note} is verdict {self._verdict_count}"] if note else []),
                              f"{self._verdict_count:>5}  {verdict.outcome:<9} "
                              f"{verdict.mutant.what}: {verdict.detail}"])
        return verdict

    def note(self, text: str) -> None:
        """Append `-- `-prefixed diagnostic note lines to the journal."""
        with self._lock:
            self._write("a", [f"-- {line}" for line in text.splitlines() or [""]])

    def close(self, code: int) -> None:
        """Write the completion footer line with decided/undecided counts and exit code."""
        undecided_clause = f", {self._undecided_count} undecided" if self._undecided_count else ""
        self._write("a", [f"== complete: {self._verdict_count - self._undecided_count} verdict(s) decided"
                          f"{undecided_clause}, exit {code}"])

    def _write(self, mode: str, lines: list[str]) -> None:
        with self.path.open(mode, encoding="utf-8", newline="\n") as handle:
            handle.write("".join(f"{line}\n" for line in lines))


def findings_in(verdicts: list[Verdict]) -> int:
    """Count failing verdicts (`survived`, `unseeded`, `undecided`), or 1 if none are live."""
    failure_count = sum(1 for verdict in verdicts if verdict.outcome in (SURVIVED, UNSEEDED, UNDECIDED))
    has_live_mutants = any(verdict.outcome in (KILLED, SURVIVED) for verdict in verdicts)
    return failure_count + (0 if has_live_mutants or failure_count else 1)


def chosen[T](population: list[T], limit: int, sample: int) -> list[T]:
    """Select a `--sample` stride or `--limit` prefix of `population`."""
    if sample and sample < len(population):
        step = len(population) / sample
        return [population[int(n * step)] for n in range(sample)]
    return population[:limit] if limit else population


def shard[T](population: list[T], parts: int) -> list[list[T]]:
    """Partition `population` into `parts` strided shards to balance operator cost."""
    return [population[i::parts] for i in range(parts)]


def unshard[T](parts: list[list[T]]) -> list[T]:
    """Reconstruct population order from strided shards produced by `shard`."""
    return [part[k] for k in range(max((len(p) for p in parts), default=0))
            for part in parts if k < len(part)]


def summarize(out: list[str], verdicts: list[Verdict], subject: str,
              oracle_name: str, scope: Scope | None = None) -> int:
    """Append the mutation summary report to `out` and return the exit code (0 or 1)."""
    killed = [verdict for verdict in verdicts if verdict.outcome == KILLED]
    survived = [verdict for verdict in verdicts if verdict.outcome == SURVIVED]
    stillborn = [verdict for verdict in verdicts if verdict.outcome == STILLBORN]
    unseeded = [verdict for verdict in verdicts if verdict.outcome == UNSEEDED]
    undecided = [verdict for verdict in verdicts if verdict.outcome == UNDECIDED]
    live_count = len(killed) + len(survived)

    out.append("")
    out.append(f"== {subject} against the {oracle_name} oracle")
    outcome_counts = (f"{len(killed)} killed, {len(survived)} survived, "
               f"{len(stillborn)} stillborn")
    out.append(f"   {len(verdicts)} mutant(s) run: {outcome_counts}"
               + (f", {len(unseeded)} unseeded" if unseeded else "")
               + (f", {len(undecided)} undecided" if undecided else ""))
    if scope is not None:
        out.append(f"   scope: {scope.describe()}")
        if scope.omitted_operators:
            out.append("   not asked about at all: " + ", ".join(scope.omitted_operators))
    if killed:
        difference_counts = [verdict.difference_count for verdict in killed if verdict.difference_count]
        difference_range = (f", on between {min(difference_counts)} and {max(difference_counts)} lines"
                if difference_counts else "")
        out.append(f"   every kill{difference_range}")
        out.extend(f"     {verdict.mutant.what}: {verdict.detail}" for verdict in killed)
    if stillborn:
        out.append(f"   {len(stillborn)} stillborn, which decide nothing about the oracle:")
        out.extend(f"     {verdict.mutant.what}: {verdict.detail}" for verdict in stillborn)
    out.append("")

    has_findings = bool(findings_in(verdicts))
    if unseeded:
        out.append(f"FAIL {len(unseeded)} of {len(verdicts)} mutant(s) seeded nothing, "
                   f"so the {oracle_name} oracle was never asked about them:")
        out.extend(f"       {verdict.mutant.what}: {verdict.detail}" for verdict in unseeded)
    if survived:
        out.append(f"FAIL {len(survived)} of {live_count} live mutant(s) survived the "
                   f"{oracle_name} oracle, so it does not reach the site:")
        out.extend(f"       {verdict.mutant.what}: {verdict.detail}" for verdict in survived)
    if undecided:
        out.append(f"FAIL {len(undecided)} of {len(verdicts)} mutant(s) went undecided, "
                   f"the {oracle_name} oracle giving no answer about them:")
        out.extend(f"       {verdict.mutant.what}: {verdict.detail}" for verdict in undecided)
    if not live_count and not unseeded and not undecided:
        out.append(f"FAIL every one of {len(verdicts)} mutant(s) was stillborn, so the "
                   f"{oracle_name} oracle decided nothing")
    if has_findings:
        return 1
    success_message = f"ok all {live_count} live mutant(s) were killed by the {oracle_name} oracle"
    out.append(success_message if scope is None else f"{success_message}, {scope.describe()}")
    return 0
