# SPDX-License-Identifier: Apache-2.0
"""Check asserted document counts and derived numerical figures against their owning artifacts (`K-24`..`K-28` and the `counts_*.py` family rules).

This module defines the `counts` group entry point ([`run`](#run)), the `CLAIMS` and
`_quantities` tables, and `K-24`..`K-28`:
- `K-24` checks registered count claims (`CLAIMS`) against `_quantities` (rewriting them
  under `--fix` when the owner is non-zero).
- `K-25` checks that every crown-jewel inventory row's status classifies into
  `authored`, `partial`, or `unauthored`.
- `K-26` checks `COUNT_SCOPES` for unregistered count restatements.
- `K-27` and `K-28` check the `Coverage` table in
  [docs/requirements-register.md](../../../docs/requirements-register.md) against its
  per-section requirement counts (repairing `K-28` under `--fix`).

[`run`](#run) then invokes the `counts_*.py` family checks in dependency order so later
groups (such as [floors.py](floors.py) and [pins.py](pins.py)) can read the counts and
windows stored on [`Context`](__init__.py#Context).
"""

import bisect
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from vos import coread, figures
from vos import corpus as corpus_mod
from vos.checks.counts_fields import GRANULE_RE, PAYLOAD_RE
from vos.checks.counts_tagplane import TAG_PLANE, tag_plane
from vos.register import CJ_ROW_RE, REGISTER, cj_class, cj_status
lazy from vos.checks.counts_capcauses import cap_causes
lazy from vos.checks.counts_capformat import cap_format
lazy from vos.checks.counts_configs import (
    aperture_placements,
    device_region_executability,
    excluded_by_name_keys,
    shipped_configurations,
    vectorless_configurations,
)
lazy from vos.checks.counts_coreclass import core_classes
lazy from vos.checks.counts_delta import freeze_delta
lazy from vos.checks.counts_geometry import block_geometry
lazy from vos.checks.counts_model import citation_window, excluded_forms, model_citations
lazy from vos.checks.counts_owned import owned_figures
lazy from vos.cli import provision

if TYPE_CHECKING:
    from . import Context

__all__ = ["CLAIMS", "GRANULE_RE", "HEADING", "PAYLOAD_RE", "TAG_PLANE", "run"]

HEADING = "=== counts: every asserted figure against its artifact ==="

SPEC = "docs/spec.md"
TAL = "docs/languages/typed-assembly-language.md"
TOOLS_README = "tools/README.md"
PLAN = "PLAN.md"
# Historical landing measurements are deliberately not live repair targets.
LOG = "docs/implementation/completion-log.md"

# file, quantity, style, and the pattern that captures the stated figure alone
CLAIMS = [
    # the register states the shape of each enumeration it closes by conferral
    (REGISTER, "fc-conferrals", "words", r"[\w-]+(?= requirements confer a refusal)"),
    (REGISTER, "fc-seams", "words", r"(?<=and )[\w-]+(?= seams collect them)"),
    (REGISTER, "rot-fresh", "words", r"[\w-]+(?= requirements confer freshness)"),

    # the four unary invariants, owned by R-05-159's enumeration
    (REGISTER, "unary-invariants", "words", r"[\w-]+(?= unary invariants form the substrate)"),
    (REGISTER, "unary-invariants", "words", r"(?<=against the )[\w-]+(?= unary invariants)"),
    (SPEC, "unary-invariants", "words", r"(?<=the )[\w-]+(?= unary invariants that make)"),
    (SPEC, "unary-invariants", "words", r"(?<=against the )[\w-]+(?= unary invariants)"),
    (SPEC, "unary-invariants", "words", r"(?<=the )[\w-]+(?= invariants and the seam lemmas)"),

    # the nine seam lemmas, owned by R-05-160's semicolon list; the prose states the
    # list without its count, so the register's is the one count-word to hold
    (REGISTER, "seam-lemmas", "words", r"(?<=seam lemmas are exactly )[\w-]+(?=: NI)"),

    # the five-part admission test, owned by R-15-010's own markers
    (REGISTER, "admission-tests", "words", r"(?<=satisfies all )[\w-]+(?= tests)"),
    (REGISTER, "admission-tests", "words", r"(?<=carries )[\w-]+(?= recorded dispositions)"),
    (SPEC, "admission-tests", "words", r"(?<=satisfies all )[\w-]+(?= parts)"),
    (SPEC, "admission-tests", "words", r"(?<=passes all )[\w-]+(?= admission tests)"),

    # the TCB's item count, owned by the specification's own §6 list
    (REGISTER, "tcb-items", "words", r"(?<=exhaustively enumerated as )[\w-]+(?= items)"),
    (REGISTER, "tcb-items", "words", r"(?<=R-06-001's )[\w-]+(?=-item enumeration)"),

    # the assurance tiers, owned by the specification's own tier table
    (REGISTER, "assurance-tiers", "words", r"(?<=There are exactly )[\w-]+(?= assurance tiers)"),

    # the required-but-untrusted build artifacts, owned by their prose span's markers
    (REGISTER, "build-prereqs", "words", r"[\w-]+(?= artifacts are hard prerequisites)"),
    (REGISTER, "build-prereqs", "words", r"(?<=list has )[\w-]+(?= entries rather than five)"),
    (SPEC, "build-prereqs", "words", r"(?<=All )[\w-]+(?= are untrusted evidence-producing)"),

    # the one program logic's theories, owned by R-13-017's roster
    (REGISTER, "iris-theories", "words", r"(?<=program logic with )[\w-]+(?= theories, not five frameworks)"),

    # the machine-checked radio protocols, owned by the inventory-row span R-12-043e pins
    (REGISTER, "radio-protocols", "words", r"(?<=and for the )[\w-]+(?= radio protocols)"),
    (REGISTER, "radio-protocols", "words", r"(?<=narrowed for the )[\w-]+(?= radio protocols)"),
    (REGISTER, "radio-protocols", "words", r"(?<=analyzed models for the )[\w-]+(?= radio protocols)"),
    (SPEC, "radio-protocols", "words", r"(?<=for the )[\w-]+(?= radio protocols that layer)"),
]

# Trailing lookahead tolerates CRLF line endings.
COVERAGE_ROW_RE = r"(?m)^\| \*\*§(\d+) [^|]*\| \*\*extracted\*\* \| \*\*(\d+)\*\* \|(?=\r?$)"

# Patterns extracting owned enumerations from register entries and spec sections.
TYPE_OBLIGATIONS_RE = re.compile(r"obligations are exactly: ([^.]+)\.")
UNARY_INVARIANTS_RE = re.compile(
    r"unary invariants form the substrate every seam assumes: (.+)")
SEAM_LEMMAS_RE = re.compile(r"seam lemmas are exactly [\w-]+: ([^.]+)\.")
IRIS_THEORIES_RE = re.compile(r"theories, not five frameworks: (.+?), all instantiating")
ENUM_MARK_RE = re.compile(r"\(\d\)")
RADIO_ROWS_RE = re.compile(r"inventory rows (\d+)–(\d+)")
TCB_ITEM_RE = re.compile(r"^\d+\. ")
TIER_ROW_RE = re.compile(r"^\s*\| \*\*Tier \d")


_PARENTHETICAL_RE = re.compile(r"\([^)]*\)")

# Every quantity declares its source guard independently of whether prose repeats it.
# Required sources may not read empty. Optional buckets are bounded by a required
# parent, so a legitimate zero never disguises a missing inventory.
REQUIRED_COUNTS = {
    "requirements": "the requirements register",
    "lettered": "the register's permanent letter-suffixed entries",
    "sections": "the register's normative sections",
    "findings the plan records": "the findings register entries",
    "items whose findings the plan records": "the findings register raising items",
    "cj-targets": "the register's crown-jewel trace legend",
    "cj-specs": "the crown-jewel inventory",
    "cj-theorems": "the inventory's theorem-target table",
    "cj-conferring": "the requirements conferring crown-jewel membership",
    "fc-seams": "the fail-closed seam register",
    "fc-conferrals": "the requirements conferring refusals",
    "rot-fresh": "the requirements conferring freshness",
    "dispositions": "the reviewed candidate dispositions",
    "rot-cases": "the freshness candidate dispositions",
    "views": "the declared derived views",
    "boundaries": "the coverage matrix's boundary enumeration",
    "properties": "the coverage matrix's property enumeration",
    "cells": "the coverage matrix's cells",
    "model-facts": "the MODEL_FACTS value-window declaration",
    "type-obligations": "R-05-029's type-level obligation enumeration",
    "unary-invariants": "R-05-159's unary invariant enumeration",
    "seam-lemmas": "R-05-160's seam lemma enumeration",
    "frozen-absences": "the register's frozen-theory absence entries",
    "admission-tests": "R-15-010's admission test enumeration",
    "tcb-items": "the specification's TCB enumeration",
    "assurance-tiers": "the specification's assurance tier table",
    "build-prereqs": "the specification's R-06-024 prerequisite enumeration",
    "radio-protocols": "R-12-043e's inventory-row range",
    "iris-theories": "R-13-017's theory enumeration",
    "provision-facts": "the provisioner's FACTS declaration",
    "provision-switches": "the provisioner's switch rows",
}
OPTIONAL_COUNTS = {
    "cj-authored": "cj-specs",
    "cj-partial": "cj-specs",
    "cj-unauthored": "cj-specs",
    "cells-authored": "cells",
    "cells-partial": "cells",
    "cells-unauthored": "cells",
    "provision-uncommanded": "provision-facts",
}


def count_owner_findings(quantities: dict[str, int]) -> list[str]:
    """Reject missing owner readings and undeclared policies; allow bounded zeros."""
    findings = [f"{name} is computed without a declared owner guard"
                for name in sorted(quantities.keys() - REQUIRED_COUNTS.keys()
                                   - OPTIONAL_COUNTS.keys())]
    findings += [f"{name} has both required and optional owner policies"
                 for name in sorted(REQUIRED_COUNTS.keys() & OPTIONAL_COUNTS.keys())]
    for name, owner in REQUIRED_COUNTS.items():
        if quantities.get(name, 0) <= 0:
            findings.append(f"{name} reads no members from {owner}")
    for name, parent in OPTIONAL_COUNTS.items():
        if parent not in REQUIRED_COUNTS or parent not in quantities:
            findings.append(f"{name} names {parent}, which is not a recorded required owner")
        value = quantities.get(name)
        if value is None or not 0 <= value <= quantities.get(parent, 0):
            findings.append(f"{name} must be a recorded bucket within {parent}")
    return findings


# K-26 declares both the subject and the document in which it denotes a live
# inventory. Completion evidence is deliberately absent. Bare numbers or generic
# nouns in unrelated documents never become candidates when an inventory grows.
# A final field bounds the register introduction before normative entries begin.
# New subjects and document scopes need explicit registration and a regression.
_CROWN_SUBJECT = r"(?:crown[- ]jewel specifications|coarse targets|theorem targets|`CJ-` targets)"
COUNT_SCOPES = [
    (file, "crown-jewel inventory", _CROWN_SUBJECT, "")
    for file in ("README.md", REGISTER, SPEC, TAL, TOOLS_README, PLAN,
                 "docs/assurance/crown-jewels.md", "docs/background/critique.md",
                 "docs/assurance/coverage-matrix.md")
] + [
    (REGISTER, "register summary",
     r"(?:requirements|normative sections|letter-suffixed entries)", "## §1."),
    ("docs/assurance/coverage-matrix.md", "coverage product",
     r"(?:boundaries|properties|(?:boundary-property|coverage) (?:pairs|cells)|of their pairs)", ""),
    ("docs/assurance/differential-corpus.md", "differential corpus", r"purecap programs", ""),
    (TOOLS_README, "tool declarations", r"(?:files by path|opam switches)", ""),
] + [
    (file, "canonical type obligations", r"type-level obligations", "")
    for file in (REGISTER, SPEC, TAL)
]

# Word spellings are a fixed lexical grammar, not the current values of inventories.
# Digits have no upper bound; boundaries prevent reading a decimal, a version or one
# group of a comma-separated integer as an independent count.
_COUNT_WORDS = "|".join(sorted((figures.words(n) for n in range(100)),
                             key=len, reverse=True))
_COUNT_FORM = (r"(?<![\w,.-])(?P<count>(?:\d{1,3}(?:,\d{3})+|\d+|"
               + _COUNT_WORDS + r"))(?![\w-]|[,.]\d)")


@dataclass
class _CountText:
    """Offsets over one invocation's current bytes, shared by a file's scopes."""

    raw: str
    fenced: list[bool]
    lines: list[int]
    held_starts: list[int]
    held_ends: list[int]

    @classmethod
    def read(cls, file: str, raw: str,
             document: corpus_mod.Document | None = None) -> _CountText:
        # The same matches K-24 resolves, proposed by each pattern's literal phrase.
        spans = sorted(m.span() for f, _, _, pattern in CLAIMS if f == file
                       for m in figures.find_all(pattern, raw))
        # A containing interval can start before the nearest one. Prefix maxima
        # preserve that interval without scanning every claim for every count.
        held_ends: list[int] = []
        end = 0
        for _, finish in spans:
            end = max(end, finish)
            held_ends.append(end)
        lines = raw.splitlines()
        # splitlines recognizes separators the corpus's raw-offset API does not.
        # Reuse only exactly equal representations, including after a repair.
        shared = document is not None and document.raw == raw and document.lines == lines
        fenced = document.fenced if shared else corpus_mod.fence_lines(lines)
        starts = (document.starts if shared else
                  [0, *(m.end() for m in re.finditer("\n", raw))])
        return cls(raw, fenced, starts,
                   [start for start, _ in spans], held_ends)

    def holds(self, start: int, finish: int) -> bool:
        index = bisect.bisect_right(self.held_starts, start) - 1
        return index >= 0 and finish <= self.held_ends[index]


def _count_matches(raw: str, noun: str, end: int) -> Iterator[re.Match[str]]:
    """Propose subjects first; apply the complete count grammar at their token.

    The count alternation has no literal prefix and admits unbounded digits.
    Searching it at every character was the checker's largest scan. A subject
    proposes only the token immediately before its spaces and optional markup.
    Walking that token backwards supplies its start without copying a growing
    document prefix. The original grammar still decides the whole match, including
    Unicode words, numeric punctuation and the character before the count.
    """
    subject = re.compile(r"(?:" + noun + r")\b", re.IGNORECASE)
    pattern = re.compile(_COUNT_FORM + r"[*`]*[ \t]+(?:" + noun + r")\b",
                         re.IGNORECASE)
    for proposal in subject.finditer(raw, 0, end):
        start = proposal.start()
        while start and raw[start - 1] in " \t":
            start -= 1
        if start == proposal.start():
            continue
        while start and raw[start - 1] in "*`":
            start -= 1
        # These are exactly the count grammar's forbidden leading characters.
        # No later position inside the token can satisfy its left boundary.
        while start and (raw[start - 1].isalnum() or raw[start - 1] in "_,.-"):
            start -= 1
        if match := pattern.match(raw, start, end):
            yield match


def unheld_counts(ctx: Context) -> list[str]:
    """Find unregistered live counts in explicit subject/document scopes.

    Claims are found again on the current text so a preceding repair cannot leave
    stale offsets. Fenced examples are not assertions. Findings are deduplicated
    when a subject participates in more than one declared scope.
    """
    findings: dict[tuple[str, int], str] = {}
    documents: dict[str, _CountText] = {}
    for file, subject, noun, until in COUNT_SCOPES:
        if file not in documents:
            raw = ctx.text(file)
            if not raw:
                continue
            documents[file] = _CountText.read(file, raw, ctx.corpus.get(file))
        document = documents[file]
        raw = document.raw
        # The introduction is deliberately a bounded scope, not a keyword search
        # over the register's normative contract quantities.
        end = raw.find(until) if until else -1
        for match in _count_matches(raw, noun, end if end >= 0 else len(raw)):
            start, finish = match.span("count")
            line = bisect.bisect_right(document.lines, start) - 1
            if document.fenced[line] or document.holds(start, finish):
                continue
            findings[file, start] = (
                f"{file}:{line + 1} states '{match['count']}' where no claim holds it, "
                f"for {subject}")
    return list(findings.values())


def _enumeration(pattern: re.Pattern[str], text: str, sep: str = ",") -> int:
    """Count `sep`-delimited items in `pattern`'s capture group after stripping parentheticals."""
    m = pattern.search(text)
    if not m:
        return 0
    bare = _PARENTHETICAL_RE.sub("", m.group(1))
    return len([s for s in bare.split(sep) if s.strip()])


def _spec_lines(ctx: Context, lead: str, pattern: re.Pattern[str],
                until: str | None = None) -> int:
    """Count unfenced lines in [docs/spec.md](../../../docs/spec.md) matching `pattern` (optionally within `until`..next `## `)."""
    doc = ctx.corpus.get(SPEC)
    if doc is None:
        return 0
    inside = until is None
    n = 0
    for i, line in enumerate(doc.lines):
        if until is not None:
            if line.startswith(until):
                inside = True
                continue
            if inside and line.startswith("## "):
                break
        if inside and lead in line and not doc.fenced[i] and pattern.match(line):
            n += 1
    return n


def _anchor_span_marks(ctx: Context, ident: str) -> int:
    """Count `(n)` markers in bookmark `ident`'s co-read span in [docs/spec.md](../../../docs/spec.md)."""
    if SPEC not in ctx.corpus:
        return 0
    return len(ENUM_MARK_RE.findall(coread.spans(ctx.corpus).get(ident, "")))


def _radio_protocols(reg_accept: str) -> int:
    """Return the size of the crown-jewel inventory row span stated in `R-12-043e`."""
    m = RADIO_ROWS_RE.search(reg_accept)
    return int(m.group(2)) - int(m.group(1)) + 1 if m else 0


def _quantities(ctx: Context) -> dict[str, int]:
    requirements, artifacts, shared = ctx.requirements, ctx.artifacts, ctx.shared
    classes = [cj_class(row) for row in artifacts.cj_rows]
    return {
        "requirements": len(requirements.ids),
        "lettered": sum(1 for i in requirements.ids if i[-1].isalpha()),
        "sections": len(requirements.per_section),
        "cj-targets": len(requirements.cj_targets),
        "cj-specs": len(artifacts.cj_rows),
        "cj-authored": classes.count("authored"),
        "cj-partial": classes.count("partial"),
        "cj-unauthored": classes.count("unauthored"),
        "cj-theorems": sum(1 for ln in artifacts.cj_lines if CJ_ROW_RE.match(ln)),
        "cj-conferring": len(shared["cj_confer"]),
        "fc-seams": len(shared["fc_seams"]),
        "fc-conferrals": len(shared["fc_confer"]),
        "rot-fresh": len(shared["rf_confer"]),
        "dispositions": shared["dispositions"],
        "rot-cases": shared["rot_cases"],
        "views": len(ctx.views),
        "boundaries": len(artifacts.coverage_boundaries),
        "properties": len(artifacts.coverage_properties),
        "cells": len(artifacts.coverage_cells),
        "cells-authored": shared.get("cm_standing", {}).get("authored", 0),
        "cells-partial": shared.get("cm_standing", {}).get("partial", 0),
        "cells-unauthored": shared.get("cm_standing", {}).get("unauthored", 0),
        "model-facts": len(corpus_mod.MODEL_FACTS),
        "type-obligations": _enumeration(TYPE_OBLIGATIONS_RE,
                                         requirements.body.get("R-05-029", "")),
        "unary-invariants": _enumeration(UNARY_INVARIANTS_RE,
                                         requirements.body.get("R-05-159", "")),
        "seam-lemmas": _enumeration(SEAM_LEMMAS_RE, requirements.body.get("R-05-160", ""), ";"),
        "frozen-absences": sum(1 for b in requirements.body.values() if ": Absence (" in b),
        "admission-tests": len(ENUM_MARK_RE.findall(requirements.body.get("R-15-010", ""))),
        "tcb-items": _spec_lines(ctx, ". ", TCB_ITEM_RE, until="## 6. "),
        "assurance-tiers": _spec_lines(ctx, "| **Tier", TIER_ROW_RE),
        "build-prereqs": _anchor_span_marks(ctx, "r-06-024"),
        "radio-protocols": _radio_protocols(requirements.accept_text.get("R-12-043e", "")),
        "iris-theories": _enumeration(IRIS_THEORIES_RE, requirements.body.get("R-13-017", "")),
        "provision-facts": len(provision.FACTS),
        "provision-uncommanded": sum(1 for f in provision.FACTS if not f.install),
        "provision-switches": sum(1 for f in provision.FACTS
                                  if f.name.endswith("switch")),
    }


def run(ctx: Context) -> None:
    reporter, requirements, artifacts = ctx.reporter, ctx.requirements, ctx.artifacts
    ctx.quantities = _quantities(ctx)
    reporter.line(HEADING)

    def expected(quantity: str, style: str) -> str:
        value = ctx.quantities[quantity]
        return figures.words(value) if style == "words" else str(value)

    # Skip claims whose required owner count is 0 so `--fix` never overwrites
    # document counts with "zero" when an owner regex stops matching.
    missing_counts = {quantity for quantity in REQUIRED_COUNTS if not bool(ctx.quantities.get(quantity))}
    claimed = {quantity for _, quantity, _, _ in CLAIMS}
    missed: list[str] = [
        f"{quantity}'s owner no longer states its enumeration in a form this rule reads, "
        f"so its claims stand unresolved rather than repaired to zero"
        for quantity in sorted(missing_counts & claimed)]

    for file, quantity, style, pattern in CLAIMS:
        if quantity in missing_counts:
            continue
        try:
            expected_value = expected(quantity, style)
        except ValueError:
            missed.append(f"{quantity} is {ctx.quantities[quantity]}, which has no word form; "
                          f"the claim in {file} must state it in digits")
            continue
        claim = figures.resolve_claim(ctx, file, pattern, expected_value, quantity)
        if bool(claim.fixed):
            reporter.line(claim.fixed)
        if bool(claim.finding):
            missed.append(claim.finding)
    reporter.report("K-24", "asserted count(s) disagreeing with their artifact:", missed,
                    f"all {len(CLAIMS)} asserted counts agree")

    reporter.report("K-25", "crown-jewel row(s) whose status is in no class:",
                    [f"row {row.split('|')[1].strip()}: {cj_status(row)}"
                     for row in artifacts.cj_rows if not bool(cj_class(row))],
                    f"{ctx.quantities['cj-specs']} rows partition into {ctx.quantities['cj-authored']} authored, "
                    f"{ctx.quantities['cj-partial']} partial, {ctx.quantities['cj-unauthored']} not authored")

    reporter.report("K-26", "unheld restatement(s) of a counted figure:",
                    unheld_counts(ctx), "every count in a declared scope is held by a claim")

    register_raw = ctx.text(REGISTER)
    rows = list(re.finditer(COVERAGE_ROW_RE, register_raw))
    listed = [m.group(1) for m in rows]

    mismatched = [f"§{s} has no Coverage row" for s in requirements.per_section if s not in listed]
    mismatched += [f"Coverage row §{s} names no section" for s in listed
                   if s not in requirements.per_section]
    reporter.report("K-27", "Coverage row(s) not matching the section list:", mismatched,
                    f"{len(rows)} Coverage rows, one per section")

    def held(m: re.Match[str]) -> int | None:
        return requirements.per_section.get(m.group(1))

    wrong = [m for m in rows if int(m.group(2)) != held(m)]
    repairable = [m for m in wrong if held(m) is not None]

    repairing = ctx.fix and bool(repairable)
    if repairing:
        def repair(m: re.Match[str]) -> str:
            count = held(m)
            return (m.group() if count is None
                    else re.sub(r"\*\*\d+\*\* \|$", f"**{count}** |", m.group()))
        ctx.fixed[REGISTER] = re.sub(COVERAGE_ROW_RE, repair, register_raw)
        for m in repairable:
            reporter.line(f"fixed: Coverage §{m.group(1)}: {m.group(2)} -> {held(m)}")
        wrong = [m for m in wrong if held(m) is None]

    if wrong or not repairing:
        reporter.report("K-28", "Coverage row(s) disagreeing with the register:",
                        [f"§{m.group(1)} says {m.group(2)}, register holds "
                         f"{held(m) if held(m) is not None else 'no such section'}"
                         for m in wrong],
                        "every Coverage row matches the register")

    tag_plane(ctx)
    owned_figures(ctx)
    cap_format(ctx)
    cap_causes(ctx)
    block_geometry(ctx)
    freeze_delta(ctx)
    core_classes(ctx)
    window, faults = citation_window(ctx)
    ctx.shared["citation_window"] = window
    model_citations(ctx, window, faults)
    excluded_forms(ctx)
    shipped_configurations(ctx)
    vectorless_configurations(ctx)
    aperture_placements(ctx)
    excluded_by_name_keys(ctx)
    device_region_executability(ctx)
    reporter.line()
