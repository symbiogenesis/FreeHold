#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile shipped proofs and audit the native environment, independent of footers.

Enumerates each module with Rocq `Search` (with search filters disabled), queries
`Print Assumptions` on every returned symbol, validates claim bindings and record
witnesses (`[R-05-166](../../../docs/requirements-register.md#r-05-166)`), compiles
under `STRICT` with zero diagnostics, and rechecks the environment with `rocqchk`.

Modules compile and audit concurrently once their `Require` dependencies finish,
reusing unchanged outputs and audits from content-matched receipts unless `--fresh`
is passed. Sources stage into the checkout's native guest build lane; successful
runs also publish a portable receipt (`proofs/proof-evidence.json`) in the checkout.
"""

import argparse
import hashlib
import heapq
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import cast

from vos import proofaudit, proofenv, python_dependencies, receipts
from vos import proofs as proofs_mod
from vos.corpus import find_root
from vos.proofs import STATEMENTS
from vos.proofs import sentences as _sentences

PROOFS = "proofs"
RECEIPT = "proofs/proof-evidence.json"
RECEIPT_SCHEMA = 2

# Treat default warnings as errors (exempting large nat literals so theorem types
# need not change), reject tactics acting on unfocused goals (`!`), and disallow
# `SProp` (preserving the M6.2b-0 exclusion of definitional proof irrelevance).
# `[proofaudit.pinned_overrides](../proofaudit.py#pinned_overrides)` rejects sources
# that reset these flags.
STRICT = ("-w", "+default,-abstract-large-number", "-set", "Default Goal Selector=!",
          "-disallow-sprop")


def workspace(root: Path) -> Path:
    """Return the persistent guest-native workspace owned by this proof gate."""
    target = (proofenv.lane_root(proofenv.lane_of(root)) / "proof-gate").resolve()
    if (target.is_relative_to(root.resolve())
            # Refused locations, not temporary-file destinations.
            or target.is_relative_to(Path("/tmp"))  # noqa: S108
            or target.is_relative_to(Path("/var/tmp"))  # noqa: S108
            or proofenv.filesystem(target)
            in proofenv.CROSS_OS_FILESYSTEMS | proofenv.VOLATILE_FILESYSTEMS):
        raise ValueError(f"proof outputs need persistent native storage outside the checkout: {target}")
    return target


def receipt_path(root: Path) -> Path:
    return workspace(root) / RECEIPT

# Carrier record `R` is witnessed by a closed top-level
# `Definition witness_R : R := <term>` in the artifact or a locally Required module
# (`[R-05-166](../../../docs/requirements-register.md#r-05-166)`). Rocq type-checks
# the ascription during compilation; this gate checks that the named constant is
# declared and ascribed at `R`.
WITNESS_PREFIX = "witness_"
WITNESS_CONVENTION = (f"a closed top-level `Definition {WITNESS_PREFIX}<Record> : "
                      "<Record> := ...` in the artifact or in one it Requires, whose "
                      "term is the artifact's own reference instance where it has one")

# Vernacular keywords carrying a name and type ascription. Only `Definition` may be
# a record witness.
DEFINERS = ("Definition", *STATEMENTS, "Instance")
# Section binders quantify every statement in their section.
SECTION_BINDERS = ("Variable", "Variables", "Context", "Hypothesis", "Hypotheses")

# Strip control prefixes when scanning records, statements, and section binders so
# decorated declarations still require witnesses; witness definitions themselves
# allow only undecorated `Definition` or `Program Definition`.
_RECORD = re.compile("^" + proofaudit.CONTROL_PREFIXES + r"(?:Record|Structure)\s+([\w']+)")
_DEFINER = re.compile("^(" + proofaudit.CONTROL_PREFIXES + ")(" + "|".join(DEFINERS)
                      + r")\s+([\w']+)(.*)", re.DOTALL)
_SECTION_BINDER = re.compile("^" + proofaudit.CONTROL_PREFIXES + "(" + "|".join(SECTION_BINDERS)
                             + r")\s+(.*)", re.DOTALL)
_BINDER = re.compile(r"[({]\s*[\w']+(?:\s+[\w']+)*\s*:\s*([^)}]*)[)}]")
_QUANTIFIER = re.compile(r"\b(?:forall|exists)\s+[\w']+(?:\s+[\w']+)*\s*:\s*([^,]*),")
_HEAD = re.compile(r"^([\w']+(?:\.[\w']+)*)")
_SECTION = re.compile("^" + proofaudit.CONTROL_PREFIXES + r"Section\s+([\w']+)")
_END = re.compile("^" + proofaudit.CONTROL_PREFIXES + r"End\s+([\w']+)")
_TOP_DELIMITERS = {mark: re.compile(r"[()\[\]{}]|" + re.escape(mark))
                   for mark in (":", ":=", "->")}
_REQUIRE_TOKEN = re.compile(r"\bRequire\b")


@dataclass(frozen=True)
class Witnesses:
    """Quantified carrier records, named witness constants, and unbuilt records for one source."""

    quantified: dict[str, int] = field(default_factory=dict)
    witnesses: dict[str, list[str]] = field(default_factory=dict)
    unbuilt: list[str] = field(default_factory=list)

    @property
    def witness_count(self) -> int:
        """Count of quantified records that have at least one witness."""
        return sum(1 for record in self.quantified if bool(self.witnesses.get(record)))


def _split_top(text: str, mark: str) -> tuple[str, str] | None:
    """Split `text` at the first top-level `mark` outside brackets (ignoring `:=`, `::`, `:>` for `:`)."""
    depth = 0
    for token in _TOP_DELIMITERS[mark].finditer(text):
        ch = token.group()
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            i = token.start()
            if mark == ":" and text[i + 1:i + 2] in ("=", ":", ">"):
                continue
            return text[:i], text[token.end():]
    return None


def _has_top_arrow(text: str) -> bool:
    return _split_top(text, "->") is not None


def _instance_head(typ: str) -> str | None:
    """Return the head identifier of `typ` if it is a direct record instance (not an arrow or binder)."""
    typ = typ.strip()
    if _has_top_arrow(typ):
        return None
    head = _HEAD.match(typ)
    if head is None:
        return None
    name = str(head.group(1))
    if name in ("forall", "exists", "fun", "let", "match"):
        return None
    return name


def _quantified_heads(text: str) -> set[str]:
    """Return every record head that a binder or quantifier in `text` ranges over."""
    found: set[str] = set()
    for pattern in (_BINDER, _QUANTIFIER):
        for hit in pattern.finditer(text):
            head = _instance_head(hit.group(1))
            if head is not None:
                found.add(head.rsplit(".", 1)[-1])
    return found


def scan_witnesses(text: str, imported: tuple[str, ...] = ()) -> Witnesses:
    """Check `[R-05-166](../../../docs/requirements-register.md#r-05-166)` record witnesses for one source.

    Quantified records are scanned from statements in `text`; record declarations
    and `Definition witness_<Record> : <Record>` constants are collected from `text`
    and locally Required `imported` sources.
    """
    return _combine_witnesses(_witness_facts(tuple(_sentences(text))),
                              tuple(_witness_facts(tuple(_sentences(source)))
                                    for source in imported))


@dataclass(frozen=True)
class _WitnessFacts:
    records: frozenset[str]
    witnesses: Mapping[str, tuple[str, ...]]
    quantified: Mapping[str, int]


def _witness_facts(statements: tuple[str, ...]) -> _WitnessFacts:
    """Parse a source's declarations once, before choosing an importing context."""
    records: set[str] = set()
    witnesses: dict[str, list[str]] = {}
    quantified: dict[str, int] = {}
    sections: list[str] = []
    pending: str | None = None
    for sentence in statements:
        if pending is not None and sentence in ("Defined", "Qed", "Abort", "Admitted"):
            if sentence in ("Defined", "Qed"):
                witnesses.setdefault(pending, []).append(WITNESS_PREFIX + pending)
            pending = None
            continue
        if section := _SECTION.match(sentence):
            sections.append(section.group(1))
            continue
        if end := _END.match(sentence):
            if sections and sections[-1] == end.group(1):
                sections.pop()
            continue
        record = _RECORD.match(sentence)
        if record:
            records.add(record.group(1))
            continue
        binder = _SECTION_BINDER.match(sentence)
        if binder:
            for head in _quantified_heads(f"({binder.group(2)})"):
                quantified[head] = quantified.get(head, 0) + 1
            continue
        definer = _DEFINER.match(sentence)
        if not definer:
            continue
        prefix, keyword, name, rest = definer.groups()
        split = _split_top(rest, ":")
        if split is None:
            continue
        binders, typ = split
        body = _split_top(typ, ":=")
        if body is not None:
            typ = body[0]
        if keyword in STATEMENTS:
            for head in _quantified_heads(f"{binders} {typ}"):
                quantified[head] = quantified.get(head, 0) + 1
        # Only a closed, correctly ascribed, undecorated Definition names a record witness.
        # Section variables can become implicit parameters at End, even when
        # the declaration has no explicit binders. Require a top-level term.
        if (sections or keyword != "Definition" or prefix.split() not in ([], ["Program"])
                or not name.startswith(WITNESS_PREFIX) or binders.strip()):
            continue
        claimed = str(name[len(WITNESS_PREFIX):])
        if _instance_head(typ) == claimed and name not in witnesses.get(claimed, []):
            if body is None:
                pending = claimed
            else:
                witnesses.setdefault(claimed, []).append(name)
    return _WitnessFacts(frozenset(records), MappingProxyType(
        {record: tuple(names) for record, names in witnesses.items()}),
        MappingProxyType(quantified))


def _combine_witnesses(own: _WitnessFacts, imported: tuple[_WitnessFacts, ...]) -> Witnesses:
    owners: dict[str, list[_WitnessFacts]] = {}
    witnesses: dict[str, list[str]] = {}
    for source in (own, *imported):
        for record in source.records:
            owners.setdefault(record, []).append(source)
        for record, names in source.witnesses.items():
            found = witnesses.setdefault(record, [])
            found.extend(name for name in names if name not in found)
    # A short name cannot disambiguate independently declared carriers. Require
    # each such owner to exhibit its own inhabitant, even for qualified uses.
    for record, sources in owners.items():
        if len(sources) > 1 and any(record not in source.witnesses for source in sources):
            witnesses.pop(record, None)
    ranged = {record: count for record, count in own.quantified.items() if record in owners}
    return Witnesses(quantified=ranged, witnesses=witnesses,
                     unbuilt=sorted(record for record in ranged if record not in witnesses))


@dataclass(frozen=True)
class ProofAnalysis:
    """Run-local analysis shared by scheduling, precompile checks and witness audits."""

    index: proofs_mod.SourceIndex
    witnesses: Mapping[Path, Witnesses]
    declarations: Mapping[Path, _WitnessFacts]

    @classmethod
    def read(cls, sources: list[Path]) -> ProofAnalysis:
        index = proofs_mod.SourceIndex.read(sources)
        facts = {source: _witness_facts(parsed) for source, parsed in index.statements.items()}
        witnesses = {source: _combine_witnesses(own, tuple(facts[path] for path in index.imports[source]))
                     for source, own in facts.items()}
        return cls(index, MappingProxyType(witnesses), MappingProxyType(facts))


def _check_local_witnesses(facts: _WitnessFacts, symbols: list[proofaudit.Symbol]) -> None:
    """Confirm each locally ascribed witness survives elaboration at the named carrier."""
    by_name: dict[str, set[str]] = {}
    for symbol in symbols:
        short = symbol["name"].rsplit(".", 1)[-1]
        if short in facts.records:
            by_name.setdefault(short, set()).add(symbol["name"])
    instances: dict[str, set[str]] = {}
    for symbol in symbols:
        short = symbol["name"].rsplit(".", 1)[-1]
        if not short.startswith(WITNESS_PREFIX):
            continue
        record = short[len(WITNESS_PREFIX):]
        if record not in facts.witnesses:
            continue
        head = _instance_head(symbol["type"].lstrip("@"))
        if head is None or head.rsplit(".", 1)[-1] != record:
            raise proofaudit.AuditError(f"{symbol['name']} is not a closed instance of {record}")
        instances.setdefault(record, set()).add(head)
    for record in facts.witnesses:
        carriers = by_name.get(record, set())
        if record not in instances or (record in facts.records and
                                       (not carriers or not carriers <= instances[record])):
            raise proofaudit.AuditError(f"missing compiled witness for {record}")


def _imported(source: Path, sources: list[Path]) -> tuple[str, ...]:
    """The text of every proof this source reaches through a local Require."""
    stems = {candidate.stem: candidate for candidate in sources}
    reach: set[str] = set()
    frontier = proofs_mod.local_requires(source, set(stems))
    while frontier:
        stem = frontier.pop()
        if stem in reach:
            continue
        reach.add(stem)
        frontier |= proofs_mod.local_requires(stems[stem], set(stems))
    return tuple(stems[stem].read_text(encoding="utf-8") for stem in sorted(reach))

# Required root statement artifact so an empty directory cannot pass green.
STATEMENT = "ApexTheorem.v"

# Declared assumption set (`[R-05-164](../../../docs/requirements-register.md#r-05-164)`).
DECLARED: set[str] = set()


def _hold(proofs: Path) -> int:
    """Acquire an exclusive `flock` on the lane's native proof workspace directory.

    Locks the directory descriptor itself so staged sources under `proofs/` can be
    replaced atomically without releasing the lock. Re-checks the directory's device
    and inode after locking in case lane retirement moved the directory aside while
    waiting. Guest-only (`win32` is rejected).
    """
    if sys.platform == "win32":
        raise RuntimeError("the proof workspace is held in the guest")
    import fcntl
    while True:
        proofs.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(proofs), os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        held = os.fstat(fd)
        try:
            named = proofs.stat()
        except FileNotFoundError:
            named = None
        if named is not None and (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino):
            return fd
        os.close(fd)


def _compile(root: Path, source: Path) -> subprocess.CompletedProcess[str]:
    # `-Q` roots the logical path so local `Require Import` resolves to the staged `.vo`.
    return subprocess.run(
        [*proofenv.rocq_command(), "-q", "-Q", PROOFS, "", *STRICT,
         source.relative_to(root).as_posix()],
        cwd=root, capture_output=True, text=True, encoding="utf-8", check=False)


def _recheck_joint(root: Path, sources: list[Path],
                   admitted: frozenset[str]) -> subprocess.CompletedProcess[str]:
    """Run `rocqchk -silent -o` over `sources`, admitting `admitted` roots.

    When `admitted` is non-empty, compiles a temporary joining module that `Require`s
    all `sources` so disconnected admitted roots are still loaded into the joint
    environment while non-admitted roots remain explicit check targets.
    """
    command = [*proofenv.rocqchk_command(), "-silent", "-o", "-Q", PROOFS, ""]
    changed = [source.stem for source in sources if source.stem not in admitted]
    if not admitted:
        return subprocess.run([*command, *changed], cwd=root, capture_output=True,
                              text=True, encoding="utf-8", check=False)
    with tempfile.TemporaryDirectory(prefix="kernel-", dir=root) as temporary:
        name = "FreeHoldProofClosure"
        stems = {source.stem for source in sources}
        while name in stems or (root / PROOFS / f"{name}.vo").exists():
            name += "_"
        join = Path(temporary) / f"{name}.v"
        join.write_text("".join(f"Require {source.stem}.\n" for source in sources),
                        encoding="utf-8", newline="")
        compiled = _compile(root, join)
        if compiled.returncode or compiled.stderr.strip():
            return compiled
        return subprocess.run(
            [*command, str(join.with_suffix(".vo")), *changed,
             *(arg for stem in sorted(admitted) for arg in ("-admit", stem))],
            cwd=root, capture_output=True, text=True, encoding="utf-8", check=False)


def _kernel_axioms(result: subprocess.CompletedProcess[str]) -> tuple[str, list[str]]:
    """Parse `rocqchk` output and return `(fault, undeclared_axioms)`."""
    if result.returncode or result.stdout.strip():
        diagnostic = (result.stderr.strip() or result.stdout.strip()) or "no diagnostic"
        return (f"exit {result.returncode}: {diagnostic}" if result.returncode
                else diagnostic), []
    try:
        axioms = proofaudit.kernel_context(result.stderr)
    except proofaudit.AuditError as err:
        return f"{err}\n{result.stderr.strip()}", []
    declared = {entry.split(" : ", 1)[0] for entry in DECLARED}
    return "", [axiom for axiom in axioms if axiom not in declared]


def _undeclared(axioms: list[str]) -> str:
    return ("the checked environment declares undeclared axioms: " + ", ".join(axioms)
            if axioms else "")


AdmittedAxioms = Callable[[list[Path], frozenset[str]], tuple[str, frozenset[str]]]


def _admitted_axioms(root: Path, roots: list[Path],
                     admitted: frozenset[str]) -> tuple[str, frozenset[str]]:
    """Return the undeclared axioms reported by `rocqchk` when loading `roots` as admitted."""
    fault, axioms = _kernel_axioms(_recheck_joint(root, roots, admitted))
    return fault, frozenset(axioms)


SealedReading = Callable[[list[Path], list[str]], tuple[str, dict[str, list[str]]]]


def _sealed_reading(root: Path, roots: list[Path],
                    names: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Query `Print Assumptions` for sealed-field `names` in an environment Requiring `roots`."""
    with tempfile.TemporaryDirectory(prefix="sealed-", dir=root) as temporary:
        try:
            output = _query(root, Path(temporary), "SealedFields",
                            proofaudit.sealed_field_query([path.stem for path in roots], names))
            return "", proofaudit.sealed_field_assumptions(output, names)
        except proofaudit.AuditError as err:
            return str(err), {}


def _worker_fault(sources: list[Path], admitted: frozenset[str],
                  result: subprocess.CompletedProcess[str],
                  admitted_axioms: AdmittedAxioms, sealed_reading: SealedReading, *,
                  local_stems: frozenset[str]) -> tuple[str, frozenset[str], frozenset[str]]:
    """Evaluate a `rocqchk` worker result and return `(fault, covered_by_admission, covered_by_reading)`.

    `rocqchk` reports fields of sealed modules in admitted installed libraries as
    axioms because their hidden bodies are not checked during an `-admit` load; those
    names are covered when a load-only pass over `admitted` reports them too.
    In checked installed libraries, `rocqchk` also lists alias-sealed and
    functor-sealed fields (`Module M : T := N` or `Module M : T := F X`) as axioms
    even after type-checking their implementations; those names are covered when
    `[proofaudit.sealed_field_query](../proofaudit.py#sealed_field_query)` confirms
    their implementations are closed (or depend only on `DECLARED` assumptions).
    Axioms under any local proof module's stem are never covered.
    """
    none = frozenset[str]()
    fault, undeclared = _kernel_axioms(result)
    installed = frozenset(axiom for axiom in undeclared if axiom.split(".", 1)[0] not in local_stems)
    if fault or not installed:
        return fault or _undeclared(undeclared), none, none
    by_admission = none
    if admitted:
        fault, named = admitted_axioms([source for source in sources if source.stem in admitted],
                                       admitted)
        if fault:
            return "the admitted roots' own context summary failed: " + fault, none, none
        by_admission = installed & named
    checked = sorted(installed - by_admission)
    by_reading = none
    if checked:
        fault, readings = sealed_reading(sources, checked)
        if fault:
            return ("the compiler's reading of the checked libraries' sealed fields failed: "
                    + fault, none, none)
        by_reading = frozenset(name for name in checked if name in readings
                               and all(entry in DECLARED for entry in readings[name]))
    covered = by_admission | by_reading
    return (_undeclared([axiom for axiom in undeclared if axiom not in covered]),
            by_admission, by_reading)


def _split_contiguous(items: list[Path], item_weights: list[float], parts: int) -> list[list[Path]]:
    """Partition `items` into `parts` non-empty contiguous slices minimizing max slice weight."""
    n = len(items)
    if parts <= 1:
        return [sorted(items)]
    if parts >= n:
        return [[item] for item in items]
    prefix = [0.0] * (n + 1)
    for idx, weight in enumerate(item_weights):
        prefix[idx + 1] = prefix[idx] + weight
    dp = [[float("inf")] * (n + 1) for _ in range(parts + 1)]
    cut = [[0] * (n + 1) for _ in range(parts + 1)]
    for j in range(1, n + 1):
        dp[1][j] = prefix[j]
    for p in range(2, parts + 1):
        for j in range(p, n - (parts - p) + 1):
            best_val = float("inf")
            best_m = p - 1
            for m in range(p - 1, j):
                cand = max(dp[p - 1][m], prefix[j] - prefix[m])
                if cand < best_val:
                    best_val = cand
                    best_m = m
            dp[p][j] = best_val
            cut[p][j] = best_m
    slices: list[list[Path]] = []
    end = n
    for p in range(parts, 0, -1):
        start = cut[p][end]
        slices.append(sorted(items[start:end]))
        end = start
    slices.reverse()
    return slices


def _kernel_batches(
    index: proofs_mod.SourceIndex,
    reused: frozenset[str],
    jobs: int,
    *,
    weights: Mapping[Path, float] | None = None,
    isolated: frozenset[str] = frozenset(),
) -> list[list[Path]]:
    """Partition changed modules in topological order across at most `jobs` ordinary batches,
    isolating modules named in `isolated` into singleton batches."""
    changed = {source for source in index.texts if source.stem not in reused}
    if not changed:
        return []
    if jobs <= 1 or len(changed) <= 1:
        return [sorted(changed)]
    topo = [source for wave in index.ordered for source in wave if source in changed]

    def item_weight(source: Path) -> float:
        if weights is not None and source in weights:
            return max(1e-3, float(weights[source]))
        return float(max(1, source.with_suffix(".vo").stat().st_size))

    segments: list[tuple[bool, list[Path], list[float]]] = []
    cur_items: list[Path] = []
    cur_weights: list[float] = []
    for source in topo:
        w = item_weight(source)
        if source.stem in isolated:
            if cur_items:
                segments.append((False, cur_items, cur_weights))
                cur_items = []
                cur_weights = []
            segments.append((True, [source], [w]))
        else:
            cur_items.append(source)
            cur_weights.append(w)
    if cur_items:
        segments.append((False, cur_items, cur_weights))

    ordinary_indices = [i for i, (is_iso, _, _) in enumerate(segments) if not is_iso]
    if not ordinary_indices:
        return [items for _, items, _ in segments]

    ordinary_total = sum(len(segments[i][1]) for i in ordinary_indices)
    target_ordinary = min(ordinary_total, max(len(ordinary_indices), jobs))
    counts = dict.fromkeys(ordinary_indices, 1)
    seg_totals = {i: sum(segments[i][2]) for i in ordinary_indices}
    while sum(counts.values()) < target_ordinary:
        splittable = [i for i in ordinary_indices if counts[i] < len(segments[i][1])]
        if not splittable:
            break
        best = min(splittable, key=lambda i: (-(seg_totals[i] / counts[i]), -len(segments[i][1]), i))
        counts[best] += 1

    batches: list[list[Path]] = []
    for i, (is_iso, items, item_weights) in enumerate(segments):
        if is_iso:
            batches.append(items)
        else:
            batches.extend(_split_contiguous(items, item_weights, counts[i]))
    return batches


def _recheck(
    root: Path,
    sources: list[Path],
    reused: frozenset[str] = frozenset(),
    *,
    jobs: int = 1,
    memory_budget_mib: int | None = None,
    weights: Mapping[Path, float] | None = None,
) -> str:
    """Recheck `sources` with `rocqchk`, returning a fault string or `""` when all batches pass.

    Changed modules are partitioned into a topological DAG sequence of batches (isolating
    heavy modules into singleton batches) and checked concurrently within `jobs` and
    `memory_budget_mib`. Each intermediate batch checks its targets with their transitive
    local imports as its only admitted roots. The final batch loads every module in
    `sources`, admitting all other batches and reused roots, to verify combined
    universe constraints and module identities without a separate consistency pass.
    """
    if jobs < 1:
        raise ValueError("kernel jobs must be positive")
    stems = frozenset(source.stem for source in sources)
    if not reused <= stems:
        raise ValueError("kernel reuse names modules outside the proof set")
    lock = threading.Lock()
    named: dict[frozenset[str], tuple[str, frozenset[str]]] = {}

    def admitted_axioms(roots: list[Path], admitted: frozenset[str]) -> tuple[str, frozenset[str]]:
        # Workers that admit the same roots share one load-only run.
        with lock:
            if admitted not in named:
                named[admitted] = _admitted_axioms(root, roots, admitted)
            return named[admitted]

    def sealed_reading(roots: list[Path], names: list[str]) -> tuple[str, dict[str, list[str]]]:
        return _sealed_reading(root, roots, names)

    def verdict(members: list[Path],
                admitted: frozenset[str]) -> tuple[str, frozenset[str], frozenset[str]]:
        return _worker_fault(members, admitted, _recheck_joint(root, members, admitted),
                             admitted_axioms, sealed_reading, local_stems=stems)

    def report(fault: str, by_admission: frozenset[str], by_reading: frozenset[str]) -> str:
        if not fault and by_admission:
            modules = sorted({name.rsplit(".", 1)[0] for name in by_admission})
            print(f"  kernel: {len(by_admission)} axiom name(s) from admitted installed "
                  "libraries are covered by the evidence that admitted them: "
                  f"{', '.join(modules)}", flush=True)
        if not fault and by_reading:
            modules = sorted({name.rsplit(".", 1)[0] for name in by_reading})
            print(f"  kernel: {len(by_reading)} sealed-field name(s) of checked installed "
                  "libraries are covered by the compiler's reading of what their seals "
                  f"hide: {', '.join(modules)}", flush=True)
        return fault

    index = proofs_mod.SourceIndex.read(sources)
    changed_count = len(stems - reused)
    if (jobs == 1 or changed_count < 2
            or any(_unread_require(stmts) for stmts in index.statements.values())):
        return report(*verdict(sources, reused))
    batch_target = (min(changed_count, jobs * 2)
                    if (memory_budget_mib is not None or changed_count >= 4 * jobs)
                    else min(changed_count, jobs))
    batches = _kernel_batches(
        index, reused, batch_target, weights=weights,
        isolated=frozenset(proofenv.PROOF_KERNEL_MODULE_MIB))
    if len(batches) < 2:
        return report(*verdict(sources, reused))
    assigned = [source for batch in batches for source in batch]
    if (any(not batch for batch in batches) or len(assigned) != len(set(assigned))
            or set(assigned) != {source for source in sources if source.stem not in reused}):
        raise ValueError("kernel batches must cover every changed module exactly once")
    batch_of = {source: idx for idx, batch in enumerate(batches) for source in batch}
    for idx, batch in enumerate(batches):
        for source in batch:
            for req in index.needs[source]:
                if req in batch_of and batch_of[req] > idx:
                    raise ValueError("kernel batches must respect Require dependency order")
    products = [source.with_suffix(".vo") for source in sources]
    before = receipts.snapshot(root, products)

    def batch_weight(batch: list[Path]) -> float:
        if weights is not None:
            return sum(max(1e-3, float(weights.get(s, 0.0))) for s in batch)
        return float(sum(max(1, s.with_suffix(".vo").stat().st_size) for s in batch))

    invocations: list[tuple[list[Path], frozenset[str], int, float]] = []
    for idx, batch in enumerate(batches):
        targets = set(batch)
        if idx == len(batches) - 1:
            members = set(sources)
        else:
            members = targets.union(*(index.imports[source] for source in batch))
        batch_admissions = frozenset(source.stem for source in members - targets)
        batch_memory_mib = proofenv.kernel_batch_memory_mib(source.stem for source in batch)
        invocations.append((sorted(members), batch_admissions, batch_memory_mib, batch_weight(batch)))

    pending = sorted(range(len(batches)),
                     key=lambda i: (-invocations[i][2], -invocations[i][3], i))
    max_workers = min(jobs, len(batches))
    verdicts: dict[int, tuple[str, frozenset[str], frozenset[str]]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        running: dict[Future[tuple[str, frozenset[str], frozenset[str]]], tuple[int, int]] = {}
        active_memory_mib = 0
        while pending or running:
            while pending and len(running) < max_workers:
                chosen_pos: int | None = None
                for pos, idx in enumerate(pending):
                    batch_memory_mib = invocations[idx][2]
                    if (memory_budget_mib is None or not running
                            or active_memory_mib + batch_memory_mib <= memory_budget_mib):
                        chosen_pos = pos
                        break
                if chosen_pos is None:
                    break
                idx = pending.pop(chosen_pos)
                batch_members, batch_admissions, batch_memory_mib, _ = invocations[idx]
                running[pool.submit(verdict, batch_members, batch_admissions)] = (idx, batch_memory_mib)
                active_memory_mib += batch_memory_mib
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in done:
                idx, batch_memory_mib = running.pop(future)
                active_memory_mib -= batch_memory_mib
                verdicts[idx] = future.result()

    ordered_verdicts = [verdicts[i] for i in range(len(batches))]
    for batch, (fault, _, _) in zip(batches, ordered_verdicts, strict=True):
        if fault:
            names = ", ".join(source.stem for source in batch)
            return f"kernel batch [{names}] failed:\n{fault}"
    if receipts.snapshot(root, products) != before:
        raise ValueError("compiled proof artifacts changed during parallel kernel checking")
    return report(
        "",
        frozenset[str]().union(*(by_admission for _, by_admission, _ in ordered_verdicts)),
        frozenset[str]().union(*(by_reading for _, _, by_reading in ordered_verdicts)),
    )


def _gate_modules(root: Path) -> list[Path]:
    """Return the transitive repository Python modules imported by this gate."""
    entry = "tools/" + __name__.replace(".", "/") + ".py"
    return [root / source for source in python_dependencies.sources(root, (entry,))]


def _inputs(root: Path, sources: list[Path]) -> dict[str, str]:
    return receipts.snapshot(root, [*sources, *_gate_modules(root),
                                    root / "docs" / "requirements-register.md"])


def _sources(root: Path) -> list[Path]:
    """The complete supported source set, refusing silently omitted subdirectories."""
    folder = root / PROOFS
    sources = sorted(folder.rglob("*.v"))
    nested = [source.relative_to(root).as_posix() for source in sources
              if source.parent != folder]
    if nested:
        raise proofaudit.AuditError("nested proof source paths need namespace-aware "
                                   "dependency support and cannot be omitted: "
                                   + ", ".join(nested))
    return sources


def _query(root: Path, directory: Path, name: str, text: str) -> str:
    query = directory / f"{name}.v"
    query.write_text(text, encoding="utf-8", newline="")
    done = subprocess.run(
        [*proofenv.rocq_command(), "-q", "-Q", str(root / PROOFS), "", str(query)],
        cwd=root, capture_output=True, text=True, encoding="utf-8", check=False)
    if done.returncode or done.stderr.strip():
        raise proofaudit.AuditError(
            f"{name} failed (exit {done.returncode}): "
            f"{done.stderr.strip() or done.stdout.strip() or 'no diagnostic'}")
    return done.stdout


@dataclass(frozen=True)
class Checked:
    source: Path
    symbols: list[proofaudit.Symbol] = field(default_factory=list)
    witnesses: Witnesses = field(default_factory=Witnesses)
    error: str = ""


def _check_source(root: Path, source: Path, sources: list[Path] | ProofAnalysis, *,
                  compiled: bool = False) -> Checked:
    try:
        text = (sources.index.texts[source] if isinstance(sources, ProofAnalysis)
                else source.read_text(encoding="utf-8"))
        audit = sources.index.statements[source] if isinstance(sources, ProofAnalysis) else text
        for reason, findings in proofaudit.precompile_refusals(audit):
            raise proofaudit.AuditError(reason + "; ".join(findings))
        if not compiled:
            done = _compile(root, source)
            if done.returncode or done.stderr.strip():
                raise proofaudit.AuditError(
                    f"compile exited {done.returncode}: "
                    f"{done.stderr.strip() or done.stdout.strip() or 'no diagnostic'}")
        with tempfile.TemporaryDirectory(prefix="audit-", dir=root) as temporary:
            directory = Path(temporary)
            output = _query(root, directory, "Inventory",
                            proofaudit.inventory_query(source.stem))
            symbols = proofaudit.inventory(output, source.stem)
            proofaudit.bind_claims(text, symbols)
            facts = (sources.declarations[source] if isinstance(sources, ProofAnalysis)
                     else _witness_facts(tuple(_sentences(text))))
            _check_local_witnesses(facts, symbols)
            output = _query(root, directory, "Assumptions",
                            proofaudit.assumption_query(source.stem, symbols))
            proofaudit.assumptions(output, symbols)
        undeclared = [(symbol["name"], assumption) for symbol in symbols
                      for assumption in symbol["assumptions"] if assumption not in DECLARED]
        if undeclared:
            raise proofaudit.AuditError("undeclared assumptions: " + "; ".join(
                f"{name}: {assumption}" for name, assumption in undeclared))
        witnesses = (sources.witnesses[source] if isinstance(sources, ProofAnalysis)
                     else scan_witnesses(text, _imported(source, sources)))
        if witnesses.unbuilt:
            raise proofaudit.AuditError(
                "quantified records have no named witness: " + ", ".join(witnesses.unbuilt))
        return Checked(source, symbols, witnesses)
    except (OSError, ValueError) as err:
        return Checked(source, error=str(err))


@dataclass(frozen=True)
class Span:
    """One module's compile and audit, in seconds from the phase's start."""

    start: float
    end: float


def _blocked(source: Path, failed: frozenset[Path]) -> Checked:
    return Checked(source, error="blocked by failed dependencies: "
                   + ", ".join(sorted(required.stem for required in failed)))


def _schedule(waves: Sequence[Sequence[Path]], needs: Mapping[Path, frozenset[Path]],
              check: Callable[[Path], Checked], jobs: int, *, started: float,
              quiet: frozenset[Path] = frozenset(), by_wave: bool = False,
              clock: Callable[[], float] = time.perf_counter
              ) -> tuple[list[Checked], dict[Path, Span]]:
    """Compile and audit each module once its `Require` prerequisites finish.

    Ready modules are prioritized by longest dependent chain, then wave and name
    order. With `by_wave=True` (used when a source contains a `Require` outside the
    plain dependency parser's grammar), each wave completes before the next starts.
    If a prerequisite fails, dependent modules are marked blocked and their stale
    `.vo` files are removed.
    """
    if jobs < 1:
        raise ValueError("compile/audit jobs must be positive")
    order = [source for wave in waves for source in wave]
    position = {source: index for index, source in enumerate(order)}
    if len(position) != len(order) or set(position) != set(needs) or any(
            not required <= position.keys() for required in needs.values()):
        raise ValueError("the compile schedule must cover every module and requirement once")
    waits: dict[Path, frozenset[Path]] = {}
    earlier: set[Path] = set()
    for wave in waves:
        for source in wave:
            waits[source] = (needs[source] | earlier) if by_wave else needs[source]
        earlier.update(wave)
    dependents: dict[Path, set[Path]] = {source: set() for source in order}
    for source, awaited in waits.items():
        for prerequisite in awaited:
            dependents[prerequisite].add(source)
    # The waves order every module after everything it waits for, so one reverse pass
    # sizes the chain each module heads.
    height: dict[Path, int] = {}
    for source in reversed(order):
        height[source] = 1 + max((height[dependent] for dependent in dependents[source]),
                                 default=0)
    unfinished = {source: len(waits[source]) for source in order}
    failed: set[Path] = set()
    checked: list[Checked] = []
    spans: dict[Path, Span] = {}
    ready: list[tuple[int, int, Path]] = []

    def release(source: Path) -> None:
        heapq.heappush(ready, (-height[source], position[source], source))

    def finish(done: Path) -> None:
        settled = [done]
        while settled:
            for dependent in sorted(dependents[settled.pop()], key=position.__getitem__):
                unfinished[dependent] -= 1
                if unfinished[dependent]:
                    continue
                blocked = needs[dependent] & failed
                if not blocked:
                    release(dependent)
                    continue
                dependent.with_suffix(".vo").unlink(missing_ok=True)
                failed.add(dependent)
                checked.append(_blocked(dependent, frozenset(blocked)))
                settled.append(dependent)

    def run(source: Path) -> tuple[Checked, Span]:
        start = clock() - started
        result = check(source)
        return result, Span(start, clock() - started)

    for source in order:
        if not waits[source]:
            release(source)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        running: dict[Future[tuple[Checked, Span]], Path] = {}
        while ready or running:
            while ready and len(running) < jobs:
                source = heapq.heappop(ready)[2]
                running[pool.submit(run, source)] = source
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in sorted(done, key=lambda future: position[running[future]]):
                source = running.pop(future)
                result, span = future.result()
                checked.append(result)
                spans[source] = span
                if source not in quiet:
                    print(f"  compile/audit {source.name}: {span.start:.2f}s to {span.end:.2f}s",
                          flush=True)
                if result.error:
                    failed.add(source)
                finish(source)
    if len(checked) != len(order):
        raise ValueError("the compile schedule left a module unchecked")
    return checked, spans


def wave_makespan(waves: Sequence[Sequence[float]], jobs: int) -> float:
    """Return the makespan in seconds of a wave-by-wave list schedule over `waves` at `jobs` workers."""
    if jobs < 1:
        raise ValueError("the replayed worker limit must be positive")
    total = 0.0
    for wave in waves:
        free = [0.0] * jobs
        last = 0.0
        for seconds in wave:
            if seconds < 0:
                raise ValueError("a module's compile and audit cannot take negative seconds")
            end = heapq.heappop(free) + seconds
            heapq.heappush(free, end)
            last = max(last, end)
        total += last
    return total


def _toolchain() -> dict[str, object]:
    compiler = Path(proofenv.rocq_command()[0]).resolve()
    checker = Path(proofenv.rocqchk_command()[0]).resolve()
    done = subprocess.run([*proofenv.rocq_command(), "--version"], capture_output=True,
                          text=True, encoding="utf-8", check=False)
    if done.returncode or not done.stdout.strip():
        raise proofaudit.AuditError("cannot identify the Rocq compiler version")
    version = re.search(r"\bversion\s+([^\s]+)", done.stdout)
    # Rocq 9.2.0 printed "9.2" and 9.3.0 prints "9.3.0". Only a zero patch may be
    # omitted: accepting an arbitrary prefix would also admit prereleases or a different
    # patch release.
    releases = {proofenv.ROCQ_VERSION}
    if proofenv.ROCQ_VERSION.endswith(".0"):
        releases.add(proofenv.ROCQ_VERSION.removesuffix(".0"))
    if version is None or version.group(1) not in releases:
        raise proofaudit.AuditError(f"Rocq version differs from pin {proofenv.ROCQ_VERSION}")
    return {"version": done.stdout.strip(), "pin": proofenv.ROCQ_VERSION,
            "compiler": {"path": str(compiler), "sha256": receipts.digest(compiler)},
            "checker": {"path": str(checker), "sha256": receipts.digest(checker)}}


def _record_symbols(filename: str, artifact: object) -> list[proofaudit.Symbol]:
    """Validate cached native audit data before any of it can authorize reuse."""
    if not isinstance(artifact, dict) or not isinstance(artifact.get("symbols"), list):
        raise TypeError(f"{filename} has no native symbol inventory")
    symbols = artifact["symbols"]
    names: set[str] = set()
    for symbol in symbols:
        if not isinstance(symbol, dict):
            raise TypeError(f"{filename} carries a malformed symbol")
        name, typ = symbol.get("name"), symbol.get("type")
        if (not isinstance(name, str) or not name.startswith(Path(filename).stem + ".")
                or name in names or not isinstance(typ, str) or not typ):
            raise ValueError(f"{filename} carries an invalid native symbol or type")
        if symbol.get("assumptions") != []:
            raise ValueError(f"{name} has no closed assumption verdict")
        claims = symbol.get("claims")
        if not isinstance(claims, list) or any(not isinstance(c, str) for c in claims):
            raise ValueError(f"{name} has malformed claims")
        names.add(name)
    return cast("list[proofaudit.Symbol]", symbols)


def _kernel_evidence(record: dict[str, object], stems: set[str]) -> None:
    evidence = record.get("kernel_evidence")
    if not isinstance(evidence, dict):
        raise TypeError("receipt has no kernel coverage evidence")
    checked, reused = evidence.get("checked"), evidence.get("reused")
    if (not isinstance(checked, list) or not isinstance(reused, list)
            or any(not isinstance(name, str) for name in [*checked, *reused])
            or len(set(checked + reused)) != len(checked + reused)
            or set(checked + reused) != stems):
        raise ValueError("kernel evidence does not cover exactly the proof set")
    basis = evidence.get("basis_sha256")
    if reused:
        if (evidence.get("mode") != "incremental" or not isinstance(basis, str)
                or re.fullmatch(r"[0-9a-f]{64}", basis) is None):
            raise ValueError("incremental kernel evidence has no prior receipt identity")
    elif evidence.get("mode") != "full" or basis is not None:
        raise ValueError("full kernel evidence has an invalid reuse declaration")


def _validate_receipt(root: Path, *, historical: bool = False) -> None:
    work = workspace(root)
    raw: object = json.loads((work / RECEIPT).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("receipt is not an object")
    record = cast("dict[str, object]", raw)
    if record.get("schema") != RECEIPT_SCHEMA or record.get("status") != "passed":
        raise ValueError("receipt has no supported successful verdict")
    sources = _sources(work if historical else root)
    inputs = record.get("inputs")
    if not isinstance(inputs, dict):
        raise TypeError("receipt has no input manifest")
    if not historical and inputs != _inputs(root, sources):
        raise ValueError("proof inputs or proof-gate implementation have changed")
    staged = [work / PROOFS / source.name for source in sources]
    recorded_sources = {name: digest for name, digest in inputs.items()
                        if isinstance(name, str) and name.startswith(PROOFS + "/")}
    if receipts.snapshot(work, staged) != recorded_sources:
        raise ValueError("staged proof sources differ from the recorded inputs")
    outputs = receipts.snapshot(work, (source.with_suffix(".vo") for source in staged))
    if record.get("outputs") != outputs:
        raise ValueError("compiled proof artifacts have changed")
    artifacts = record.get("artifacts")
    if not isinstance(artifacts, dict) or set(artifacts) != {source.name for source in sources}:
        raise ValueError("receipt does not enumerate the current proof artifacts")
    total = 0
    for filename, artifact in artifacts.items():
        if not isinstance(filename, str) or not isinstance(artifact, dict):
            raise TypeError("malformed artifact identity")
        total += len(_record_symbols(filename, artifact))
    if not total:
        raise ValueError("receipt has no native symbols")
    toolchain = record.get("toolchain")
    if not isinstance(toolchain, dict) or toolchain.get("pin") != proofenv.ROCQ_VERSION:
        raise ValueError("receipt does not identify the pinned toolchain")
    if record.get("declared_assumptions") != sorted(DECLARED):
        raise ValueError("receipt uses a different declared assumption set")
    if record.get("kernel_recheck") != "passed":
        raise ValueError("receipt has no successful kernel recheck")
    _kernel_evidence(record, {source.stem for source in sources})


def _json_digest(value: object) -> str:
    """Identity of a JSON value, independent of its on-disk indentation."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _portable_receipt(path: Path) -> dict[str, object]:
    """Project a validated native receipt without recording guest-specific paths."""
    raw = path.read_bytes()
    record = json.loads(raw)
    artifacts = {
        name: {"constants": len(artifact["symbols"]),
               "inventory_sha256": _json_digest(artifact["symbols"]),
               "requires": artifact["requires"], "witnesses": artifact["witnesses"]}
        for name, artifact in record["artifacts"].items()}
    toolchain = record["toolchain"]
    return {
        "format": "verifiedos-portable-proof-receipt", "schema": RECEIPT_SCHEMA,
        "native_receipt_sha256": hashlib.sha256(raw).hexdigest(),
        "status": record["status"], "kernel_recheck": record["kernel_recheck"],
        "kernel_evidence": record["kernel_evidence"],
        "inputs": record["inputs"], "outputs": record["outputs"],
        "toolchain": {"pin": toolchain["pin"], "version": toolchain["version"],
                      "compiler_sha256": toolchain["compiler"]["sha256"],
                      "checker_sha256": toolchain["checker"]["sha256"]},
        "cache_context_sha256": _json_digest(record["cache_context"]),
        "declared_assumptions": record["declared_assumptions"],
        "artifacts": artifacts, "timings": record["timings"],
        "reused_compilations": record["reused_compilations"],
        "reused_audits": record["reused_audits"]}


def _publish_receipt(root: Path, *, check: bool = False) -> None:
    target = root / RECEIPT
    portable = _portable_receipt(receipt_path(root))
    if check:
        if json.loads(target.read_text(encoding="utf-8")) != portable:
            raise ValueError("portable receipt differs from the completed native run")
    else:
        receipts.write(target, portable)


def _export(root: Path, *, check: bool = False) -> int:
    """Export historical evidence, never changing its recorded input identities."""
    try:
        held = _hold(workspace(root))
        try:
            _validate_receipt(root, historical=True)
            _publish_receipt(root, check=check)
        finally:
            os.close(held)
    except (OSError, KeyError, TypeError, ValueError) as err:
        print(f"FAIL: proof evidence export: {err}")
        return 1
    print(f"ok: {root / RECEIPT} {'matches' if check else 'records'} the completed native run; "
          "original input hashes retained; current checkout freshness is not asserted")
    return 0


def _status(root: Path) -> int:
    try:
        held = _hold(workspace(root))
        try:
            _validate_receipt(root)
        finally:
            os.close(held)
    except (OSError, TypeError, ValueError) as err:
        print(f"FAIL: proof evidence is absent or stale: {err}; run `run.py proofs`")
        return 1
    else:
        print(f"ok: {receipt_path(root)} matches all current proof inputs and compiled outputs; "
              "the guest toolchain identity is recorded, not re-probed")
        return 0


def _identity(root: Path) -> int:
    """Print the SHA-256 digest of the toolchain and installed-library context required for cache reuse."""
    try:
        work = workspace(root)
        work.mkdir(parents=True, exist_ok=True)
        context = _cache_context(work, _sources(root))
        toolchain = _toolchain()
    except (OSError, ValueError) as err:
        print(f"FAIL: proof identity: {err}", file=sys.stderr)
        return 1
    if context is None:
        print("FAIL: proof identity: this installed-library context cannot authorize reuse",
              file=sys.stderr)
        return 1
    print(_json_digest({"toolchain": toolchain, "cache_context": context}))
    return 0


# `ldd` names a loaded object `name => /path (0x...)`, or `/path (0x...)` for the loader.
_LOADED = re.compile(r"(?:=>|^)\s*(/\S+) \(0x[0-9a-f]+\)$")


def _shared_libraries(work: Path, objects: list[str]) -> dict[str, str] | None:
    """Return content digests of shared libraries linked by `objects`, or `None` if unresolved."""
    listed = subprocess.run(["ldd", *objects], cwd=work, capture_output=True,
                            text=True, encoding="utf-8", check=False)
    if listed.returncode or "not found" in listed.stdout:
        return None
    libraries: dict[str, str] = {}
    for line in listed.stdout.splitlines():
        found = _LOADED.search(line.strip())
        if found is not None:
            path = str(found.group(1))
            if path not in libraries:
                libraries[path] = receipts.digest(Path(path))
    return libraries or None


def _unread_require(sentences: Iterable[str]) -> bool:
    """Return True if any sentence contains `Require` outside the plain dependency parser's grammar."""
    return any("Require" in sentence and _REQUIRE_TOKEN.search(sentence)
               and not proofs_mod.REQUIRE.fullmatch(sentence) for sentence in sentences)


def _library_roots(paths: set[Path]) -> list[Path]:
    """Keep each resolved library tree once, even when LoadPath lists every subdirectory."""
    return sorted(path for path in paths if paths.isdisjoint(path.parents))


def _cache_context(work: Path, sources: list[Path]) -> dict[str, object] | None:
    """Hash installed libraries, shared objects, load paths, and environment variables for cache reuse."""
    source_sentences = [sentence for source in sources
                        for sentence in _sentences(source.read_text(encoding="utf-8"))]
    # Dependency parsing intentionally supports only plain Require sentences.
    # A wrapped Require must not hide an edge from incremental invalidation.
    if _unread_require(source_sentences):
        return None
    if any(proofaudit.DYNAMIC_SOURCE.match(sentence) for sentence in source_sentences):
        return None
    try:
        command = proofenv.rocq_command()
        config = subprocess.run([*command, "-config"], cwd=work, capture_output=True,
                                text=True, encoding="utf-8", check=False)
        where = subprocess.run([*proofenv.rocqchk_command(), "-where"], cwd=work,
                               capture_output=True, text=True, encoding="utf-8", check=False)
        paths = subprocess.run([*command[:-1], "top", "-q", "-quiet"], cwd=work,
                               input="Print LoadPath.\n", capture_output=True,
                               text=True, encoding="utf-8", check=False)
        if config.returncode or where.returncode or paths.returncode or not where.stdout.strip():
            return None
        settings = dict(line.split("=", 1) for line in config.stdout.splitlines() if "=" in line)
        roots = {Path(settings[key]).resolve() for key in ("COQLIB", "COQCORELIB")}
        roots.add(Path(where.stdout.strip()).resolve())
        listing = re.sub(r"\n\s+(/)", r" \1", paths.stdout).splitlines()
        if not listing or listing[0] != "Installed / Logical Path / Physical path:":
            return None
        workspace_path = work.resolve()
        for line in listing[1:]:
            found = re.fullmatch(r"\s*(?:i\s+)?(?:<>|[\w.]+)\s+(/.+)", line)
            if found is None:
                return None
            path = Path(found.group(1)).resolve()
            if path != workspace_path:
                roots.add(path)
        files: dict[str, str] = {}
        for directory in _library_roots(roots):
            if not directory.is_dir():
                return None
            for path in sorted(directory.rglob("*")):
                if path.is_symlink() and path.is_dir():
                    return None
                if path.is_file():
                    files[str(path)] = receipts.digest(path)
        if not files:
            return None
        libraries = _shared_libraries(work, [command[0], proofenv.rocqchk_command()[0],
                                             *(path for path in files
                                               if path.endswith((".so", ".cmxs")))])
        if libraries is None:
            return None
        return {"files": files, "shared_libraries": libraries, "config": config.stdout,
                "load_path": paths.stdout,
                "environment": {key: hashlib.sha256(
                                    value.encode("utf-8", "surrogateescape")).hexdigest()
                                for key, value in sorted(os.environ.items())
                                if key not in {"WSL_INTEROP", "SHLVL", "_"}}}
    except OSError, ValueError, KeyError:
        return None


@dataclass(frozen=True)
class Cached:
    sha256: str
    symbols: list[proofaudit.Symbol]


def _cache_receipt(work: Path) -> Path:
    current = work / RECEIPT
    return current if current.is_file() else work / "previous-proof-evidence.json"


def _named(names: list[str], limit: int = 3) -> str:
    shown = ", ".join(names[:limit])
    return shown + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _changed(before: object, after: Mapping[str, object]) -> str:
    """Which entries of two recorded identities differ, named but never valued."""
    if not isinstance(before, dict):
        return "no comparable record"
    parts: list[str] = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if isinstance(old, dict) and isinstance(new, dict):
            parts.append(f"{key}: " + _named(sorted(
                name for name in old.keys() | new.keys() if old.get(name) != new.get(name))))
        else:
            parts.append(str(key))
    return "; ".join(parts)


def _reusable(root: Path, work: Path, sources: list[Path], inputs: dict[str, str],
              toolchain: dict[str, object],
              context: dict[str, object] | None) -> tuple[dict[str, Cached], str]:
    """Return `(reusable_modules, refusal_reason)` from the prior workspace receipt.

    Reuses compiled `.vo` files and audits only when the toolchain, installed-library
    context, gate implementation, declared assumptions, source digest, and transitive
    local `Require` closure all match.
    """
    if context is None:
        return {}, "this installed-library context cannot authorize reuse"
    try:
        raw: object = json.loads(_cache_receipt(work).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, "no earlier successful run in this workspace"
    except (OSError, ValueError) as err:
        return {}, f"the earlier receipt is unreadable: {err}"
    try:
        if not isinstance(raw, dict):
            return {}, "the earlier receipt is not an object"
        record = cast("dict[str, object]", raw)
        previous, outputs, artifacts = (record.get("inputs"), record.get("outputs"),
                                        record.get("artifacts"))
        if (record.get("schema") != RECEIPT_SCHEMA or record.get("status") != "passed"
                or record.get("kernel_recheck") != "passed"
                or not isinstance(previous, dict) or not isinstance(outputs, dict)
                or not isinstance(artifacts, dict)):
            return {}, "the earlier receipt records no supported successful run"
        _kernel_evidence(record, {Path(name).stem for name in artifacts})

        def gate_inputs(values: Mapping[str, object]) -> dict[str, object]:
            return {name: value for name, value in values.items()
                    if not name.startswith(PROOFS + "/")
                    and name != "docs/requirements-register.md"}

        refusals = [f"{label} differs ({_changed(old, new)})" for label, old, new in (
            ("toolchain", record.get("toolchain"), toolchain),
            ("installed-library context", record.get("cache_context"), context),
            ("proof-gate implementation", gate_inputs(previous), gate_inputs(inputs)))
            if old != new]
        if record.get("declared_assumptions") != sorted(DECLARED):
            refusals.append("the declared assumption set differs")
        if refusals:
            return {}, "; ".join(refusals)
        reusable: dict[str, Cached] = {}
        index = proofs_mod.SourceIndex.read(sources)
        for wave in index.ordered:
            for source in wave:
                name = source.relative_to(root).as_posix()
                staged = work / PROOFS / source.name
                product = staged.with_suffix(".vo")
                needs = {required.stem for required in index.needs[source]}
                artifact = artifacts.get(source.name)
                if (previous.get(name) == inputs[name]
                        and isinstance(artifact, dict)
                        and artifact.get("requires") == sorted(needs)
                        and needs <= reusable.keys()
                        and staged.is_file() and not staged.is_symlink()
                        and product.is_file() and not product.is_symlink()
                        and receipts.digest(staged) == inputs[name]
                        and (product_hash := receipts.digest(product))
                        == outputs.get(product.relative_to(work).as_posix())):
                    reusable[source.stem] = Cached(product_hash,
                                                    _record_symbols(source.name, artifact))
    except (OSError, ValueError, TypeError) as err:
        return {}, f"the earlier receipt cannot authorize reuse: {err}"
    else:
        return reusable, ""


def _sized_from(workers: proofenv.Workers) -> str:
    """Format the CPU and `MemAvailable` basis for an automatic worker limit."""
    memory = ("no MemAvailable reading" if workers.mem_available_mib is None
              else f"MemAvailable {workers.mem_available_mib:,} MiB")
    return f"automatic, sized from {workers.cpus} usable CPU(s) and {memory}"


def _run_locked(root: Path, jobs: int | None, fresh: bool = False) -> int:
    started = time.perf_counter()
    work = workspace(root)
    folder = work / PROOFS
    if folder.is_symlink():
        raise ValueError(f"proof staging directory must not be a symlink: {folder}")
    sources = _sources(root)
    inputs = _inputs(root, sources)
    toolchain = _toolchain()
    context = _cache_context(work, sources)
    reusable: dict[str, Cached] = {}
    refusal = "--fresh was requested"
    if not fresh:
        reusable, refusal = _reusable(root, work, sources, inputs, toolchain, context)
    if refusal:
        print(f"  reuse: no earlier evidence applies: {refusal}", flush=True)
    if sources and len(reusable) == len(sources):
        try:
            _validate_receipt(root)
        except OSError, TypeError, ValueError:
            pass
        else:
            if (inputs == _inputs(root, _sources(root)) and toolchain == _toolchain()
                    and context == _cache_context(work, sources)):
                _validate_receipt(root)
                _publish_receipt(root)
                print(f"ok: reused previous kernel evidence for {len(sources)} proof(s); "
                      f"all input, output and toolchain hashes match ({time.perf_counter() - started:.2f}s); "
                      f"evidence: {root / RECEIPT}; use --fresh to rebuild and recheck")
                return 0
    basis = receipts.digest(_cache_receipt(work)) if reusable else None
    # Keep the last success as cache input, never as today's status. Failed runs
    # preserve unchanged staged objects, whose bytes this receipt can still bind.
    # Changed/absent outputs and their consumers must earn new evidence on retry.
    if reusable and (work / RECEIPT).is_file():
        (work / RECEIPT).replace(work / "previous-proof-evidence.json")
    (work / RECEIPT).unlink(missing_ok=True)
    # This private staging directory is the only subtree the gate replaces. The
    # lock lives in its parent, so replacing it never releases another gate.
    with tempfile.TemporaryDirectory(prefix="stage-", dir=work) as temporary:
        replacement = Path(temporary) / PROOFS
        replacement.mkdir()
        for source in sources:
            shutil.copyfile(source, replacement / source.name)
            if source.stem in reusable:
                product = source.with_suffix(".vo").name
                shutil.copyfile(folder / product, replacement / product)
                if receipts.digest(replacement / product) != reusable[source.stem].sha256:
                    raise ValueError(f"cached object changed while being staged: {product}")
        if folder.exists():
            shutil.rmtree(folder)
        replacement.replace(folder)
    staged = [folder / source.name for source in sources]
    source_inputs = {source.relative_to(root).as_posix(): inputs[source.relative_to(root).as_posix()]
                     for source in sources}
    if receipts.snapshot(work, staged) != source_inputs:
        raise ValueError("proof sources changed while being staged")
    compile_started = time.perf_counter()
    analysis = ProofAnalysis.read(staged)
    needs = {source.stem: {required.stem for required in required_sources}
             for source, required_sources in analysis.index.needs.items()}
    if jobs is None:
        sized = proofenv.proof_workers()
        compile_jobs, compile_basis = sized.jobs, _sized_from(sized)
    else:
        compile_jobs, compile_basis = jobs, "explicit"
    print(f"  compile/audit worker limit: {compile_jobs} ({compile_basis})", flush=True)

    def check(source: Path) -> Checked:
        if source.stem in reusable:
            return Checked(source, reusable[source.stem].symbols,
                           analysis.witnesses[source])
        return _check_source(work, source, analysis)

    checked, spans = _schedule(
        analysis.index.ordered, analysis.index.needs, check, compile_jobs,
        started=compile_started,
        quiet=frozenset(source for source in staged if source.stem in reusable),
        by_wave=any(map(_unread_require, analysis.index.statements.values())))
    if any(item.error for item in checked):
        for item in sorted(checked, key=lambda item: item.source.name):
            if item.error:
                print(f"FAIL: {item.source.name}: {item.error}")
        return 1
    total = sum(len(item.symbols) for item in checked)
    if not total:
        print("FAIL: native Rocq inventory contains no compiled constant")
        return 1
    compile_seconds = time.perf_counter() - compile_started
    outputs = receipts.snapshot(work, (source.with_suffix(".vo") for source in staged))
    if any(outputs[f"{PROOFS}/{stem}.vo"] != cached.sha256
           for stem, cached in reusable.items()):
        print("FAIL: previously checked object changed during compilation or auditing")
        return 1
    recheck_started = time.perf_counter()
    # Same-run kernel admissions need the installed-library identity too. Unknown
    # contexts retain the single-process recursive check, even on a fresh run.
    kernel_basis = ""
    kernel_budget_mib: int | None = None
    if context is None:
        kernel_jobs = 1
    elif jobs is None:
        sized = proofenv.proof_workers(kernel=True)
        kernel_jobs, kernel_basis = sized.jobs, f" ({_sized_from(sized)})"
        kernel_budget_mib = proofenv.kernel_memory_budget_mib(sized.mem_available_mib)
    else:
        kernel_jobs = jobs
    replayed = wave_makespan([[spans[source].end - spans[source].start for source in wave]
                              for wave in analysis.index.ordered], compile_jobs)
    print(f"  compile/audit: {compile_seconds:.2f}s; wave schedule replayed over these "
          f"modules' seconds at worker limit {compile_jobs}: {replayed:.2f}s; "
          f"{len(reusable)}/{len(staged)} compiled objects and audits reused; "
          f"starting {'incremental' if reusable else 'full'} kernel recheck "
          f"with worker limit {kernel_jobs}{kernel_basis}", flush=True)
    compile_weights = {source: spans[source].end - spans[source].start
                       for source in staged
                       if source in spans and source.stem not in reusable}
    fault = _recheck(work, staged, frozenset(reusable), jobs=kernel_jobs,
                     memory_budget_mib=kernel_budget_mib,
                     weights=compile_weights or None)
    recheck_seconds = time.perf_counter() - recheck_started
    if fault:
        print(f"FAIL: rocqchk recheck: {fault}")
        return 1
    if (inputs != _inputs(root, _sources(root)) or toolchain != _toolchain()
            or context != _cache_context(work, sources)
            or receipts.snapshot(work, staged) != source_inputs
            or outputs != receipts.snapshot(work, (source.with_suffix(".vo") for source in staged))):
        print("FAIL: proof inputs, compiled outputs or the toolchain changed during the run")
        return 1
    artifacts: dict[str, object] = {}
    witnessed = 0
    for item in sorted(checked, key=lambda item: item.source.name):
        witnesses = item.witnesses.witness_count
        witnessed += witnesses
        artifacts[item.source.name] = {
            "symbols": item.symbols,
            "requires": sorted(needs[item.source.stem]),
            "witnesses": item.witnesses.witnesses}
        print(f"  {item.source.name}: {len(item.symbols)} constant(s), "
              f"{witnesses} witness(es) over "
              f"{len(item.witnesses.quantified)} quantified record(s)")
    receipts.write(work / RECEIPT, {
        "schema": RECEIPT_SCHEMA, "status": "passed", "inputs": inputs,
        "outputs": outputs, "toolchain": toolchain, "artifacts": artifacts,
        "cache_context": context,
        "declared_assumptions": sorted(DECLARED), "kernel_recheck": "passed",
        "kernel_evidence": {"mode": "incremental" if reusable else "full",
                            "checked": sorted(source.stem for source in sources
                                              if source.stem not in reusable),
                            "reused": sorted(reusable), "basis_sha256": basis},
        "timings": {"compile_audit_seconds": compile_seconds,
                    "kernel_recheck_seconds": recheck_seconds,
                    "total_seconds": time.perf_counter() - started},
        "reused_compilations": len(reusable), "reused_audits": len(reusable)})
    _publish_receipt(root)
    print(f"  kernel recheck: {recheck_seconds:.2f}s; "
          f"total: {time.perf_counter() - started:.2f}s")
    print(f"ok: {total} constant(s), each enumerated by Rocq, closed under the "
          "global context and re-checked by rocqchk, which shares the kernel's "
          "lineage and whose context summary names no unsafe assumption and no "
          "undeclared axiom that an admission does not cover; "
          f"{witnessed} witness(es); evidence: {root / RECEIPT}; "
          f"full native receipt: {work / RECEIPT}")
    return 0


def _run(root: Path, jobs: int | None, fresh: bool = False) -> int:
    proofs = root / PROOFS
    if not (proofs / STATEMENT).exists():
        print(f"FAIL: {PROOFS}/{STATEMENT} is not in the repository")
        return 1
    try:
        descriptor = _hold(workspace(root))
    except (OSError, ValueError) as err:
        print(f"FAIL: proof gate: {err}")
        return 1
    try:
        result = _run_locked(root, jobs, fresh)
    except (OSError, ValueError) as err:
        print(f"FAIL: proof gate: {err}")
        return 1
    else:
        return result
    finally:
        os.close(descriptor)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "headers":
        from vos import proofheaders
        return proofheaders.main(args[1:])
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py proofs",
        description="Reuse content-matched proof evidence or compile each proof "
                    "incrementally, concurrently and once every proof it Requires "
                    "has compiled and been audited, logging each one's start and end "
                    "and the wave schedule's makespan replayed over them; enumerate "
                    "symbols, types and assumptions through Rocq; validate claims and "
                    "witnesses; recheck with rocqchk and record content-bound evidence.")
    parser.add_argument("command", nargs="?", choices=("run", "status", "export", "identity"),
                        default="run",
                        help="identity prints the toolchain and installed-library context "
                             "digest that reusable evidence must match, for keying caches")
    parser.add_argument("--check", action="store_true",
                        help="with export, compare the portable receipt without writing")
    parser.add_argument("--jobs", type=int,
                        help="maximum concurrent compilation, audit and kernel jobs "
                             "(default: available cores limited by each phase's memory budget; "
                             "an explicit value overrides automatic sizing)")
    parser.add_argument("--fresh", action="store_true",
                        help="recompile every source and run a fresh full kernel recheck")
    parsed = parser.parse_args(args)
    if parsed.jobs is not None and parsed.jobs < 1:
        parser.error("--jobs must be positive")
    if parsed.check and parsed.command != "export":
        parser.error("--check requires export")
    if parsed.fresh and parsed.command != "run":
        parser.error("--fresh requires run")
    root = find_root()
    if parsed.command == "export":
        return _export(root, check=parsed.check)
    if parsed.command == "identity":
        return _identity(root)
    return _status(root) if parsed.command == "status" else _run(root, parsed.jobs, parsed.fresh)
