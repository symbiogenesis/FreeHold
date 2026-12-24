# SPDX-License-Identifier: Apache-2.0
"""Check derived views against the requirements register (`K-14`..`K-17`, `K-29`, `K-49`, `K-74`, `K-76`, `K-95`).

Each derived view in `VIEWS` declares its governing requirement and membership criteria
(owned §15 subsections via `secs`, requirement body matches via `body`, coverage-matrix
cells, CSR bank rows, or `CJ-` targets). `K-49` verifies that every declared view file
exists, and `K-14`..`K-17` and `K-29` verify that each view carries every member its
criteria select. (Reverse citation resolution belongs to [names.py](names.py).)

For [docs/assurance/coverage-matrix.md](../../../docs/assurance/coverage-matrix.md):
- `K-74` verifies that every cell's discharge mode is in the matrix's declared
  vocabulary and that every `residual` cell cites a §17 entry (`R-17-001a`).
- `K-95` computes each cell's standing (`authored`, `partial`, or `not authored`) from
  the `CJ-` target rows in [docs/assurance/crown-jewels.md](../../../docs/assurance/crown-jewels.md)
  reached via requirement `Trace:` lines, and rewrites stale cells under `--fix`.

For [docs/hardware/absence-contract.md](../../../docs/hardware/absence-contract.md),
`K-76` checks bidirectional coverage between the contract's `A-*` identifiers and
[rtl/synthesis-provenance.md](../../../rtl/synthesis-provenance.md), and verifies every
named synthesis setting against the RTL configuration package (`R-15-103`).
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, NotRequired, TypedDict

from vos import provenance
from vos.corpus import from_text
from vos.register import (
    ABSENCE_CONTRACT,
    CJ_ROW_RE,
    CJ_TOKEN_RE,
    COVERAGE_MATRIX,
    CROWN_JEWELS,
    ISA_PROFILE,
    REQ_TOKEN_RE,
    Artifacts,
    Register,
    cj_class,
)

if TYPE_CHECKING:
    from . import Context

HEADING = "=== views: what each derived view carries, both directions ==="


class View(TypedDict):
    """Declaration of a derived view and its membership criteria in `VIEWS`."""

    file: str
    governing: str
    secs: NotRequired[list[str]]
    body: NotRequired[str]
    csr_rows: NotRequired[bool]
    targets: NotRequired[bool]
    cells: NotRequired[bool]


# Declared views; the floors group checks every register citation in this table.
VIEWS: list[View] = [
    View(file=ISA_PROFILE, governing="R-15-001a",
         secs=["15.1", "15.3", "15.4", "15.5", "15.6", "15.7", "15.8",
               "15.9", "15.10", "15.11", "15.12"],
         csr_rows=True),
    View(file=ABSENCE_CONTRACT, governing="R-15-100a", secs=["15.14"]),
    View(file=CROWN_JEWELS, governing="R-17-016a",
         body=r"crown.jewel spec", targets=True),
    View(file=COVERAGE_MATRIX, governing="R-17-001b", cells=True),
    # Entries deferring decisions to the freeze measurement or stating its gating artifacts.
    View(file="docs/implementation/contracts/freeze-measurement.md", governing="R-15-014a",
         body=r"R-15-014a|the freeze from measurement|re-derived at the freeze"),
    # Entries constraining the shared welded CBO block size, cache line, validity tag, and ECC codeword.
    View(file="docs/hardware/block-geometry-constraint.md", governing="R-15-014a",
         body=r"welded CBO block|CBO block of R-15-007q|allocates whole lines|"
              r"one validity tag per|atomic write unit is the ECC codeword"),
    # Entries governing second-class bank granularity, discharge/refresh schedule, and retention bounds.
    View(file="docs/hardware/bank-count-dse-contract.md", governing="R-15-247p",
         body=r"Bank granularity on the second class|"
              r"Bank discharge and refresh phases are fixed and staggered|"
              r"Retention figures are lower bounds|"
              r"repaired megabit-class macro|"
              r"whole-bound to islands"),
    # Entries fixing the second-class macro architecture feeding the R-15-247m measurement.
    View(file="docs/hardware/second-class-macro-architecture.md", governing="R-15-247m",
         body=r"Validity tags are native to each class's own array|"
              r"No sub-granule write exists at the array|"
              r"Discharge is realized through the cells' existing write devices|"
              r"Discharge completion is a fixed worst-corner dwell|"
              r"Bank discharge and refresh phases are fixed and staggered|"
              r"No instruction is added for discharge|"
              r"Per-class usable density, the retention floor"),
    # Entries consuming or bounding the R-15-241a TRNG physical source model.
    View(file="docs/hardware/trng-source-model-contract.md", governing="R-15-241a",
         body=r"start-up health tests over a fixed sample budget|"
              r"vetted non-keyed cryptographic conditioner|"
              r"instantiated from conditioned root output|"
              r"spanning at least two physical mechanisms|"
              r"start-up entropy health tests|"
              r"The entropy residual is subversion"),
]


# Discharge modes declared in §3 of the coverage matrix, and §17 residual bookings.
_CM_VOCAB_LEAD = "The modes are "
_CM_MODE_RE = re.compile(r"\*\*([a-z][a-z-]*)\*\* where")
_SEC17_RE = re.compile(r"R-17-\d")


def _discharge(lines: Iterable[str], cells: dict[str, str]) -> tuple[list[str], int, list[str]]:
    """Validate coverage-matrix discharge modes and §17 residual bookings (`K-74`).

    Returns `(vocab, residual_count, gaps)`. Every cell's mode must belong to the
    vocabulary declared in the matrix, and every cell with mode `residual` must cite at
    least one `R-17-*` entry (`R-17-001a`). Fails closed when the vocabulary or row
    columns cannot be parsed.
    """
    vocab: list[str] = []
    for line in lines:
        if _CM_VOCAB_LEAD in line:
            vocab = [str(mode) for mode in _CM_MODE_RE.findall(line)]
            break
    if not vocab:
        return [], 0, ["the matrix declares no discharge vocabulary this rule can read, "
                       "so no cell's mode is placed against one"]

    residual = 0
    gaps: list[str] = []
    for pair, row in cells.items():
        cols = [c.strip() for c in row.strip().strip("|").split("|")]
        if len(cols) != 6:
            gaps.append(f"{pair} is not the six columns the matrix's header declares, "
                        "so its mode and its citations are not read")
            continue
        modes = [m.strip() for m in cols[3].split("/")]
        stray = [m for m in modes if m not in vocab]
        if stray:
            gaps.append(f"{pair} is discharged {', '.join(stray)}, which the matrix's "
                        "own vocabulary does not declare")
        elif "residual" in modes:
            residual += 1
            if not _SEC17_RE.search(cols[4]):
                gaps.append(f"{pair} declares a residual and cites no §17 entry booking "
                            "it, so what the mode names as booked is booked nowhere")
    return vocab, residual, gaps


# A matrix row with its standing as the sixth column. The head is the five columns the
# other rules read and the standing is the one this rule writes; a row short of the
# sixth does not match, and is reported rather than widened, because the column is
# the header's to declare and K-38 already holds a row against its header.
_CM_ROW_RE = re.compile(
    r"^(?P<head>\| `B-\d\d` \| `P-\d` \|(?:[^|\r\n]*\|){3}) (?P<standing>[^|\r\n]*?) "
    r"\|[ \t]*$")
# The inventory's two tables, read by the shape each row opens with: a specification
# row by its number, a theorem row by its target, and a theorem's premises by the
# inventory rows its own last column names.
_CJ_SPEC_ROW_RE = re.compile(r"^\| (\d+) \|")
_CJ_PREMISE_RE = re.compile(r"\brows? ((?:\d+(?:, )?)+)")
# The inventory's three classes, spelled as its status column spells them.
_STANDING_OF = {"authored": "authored", "partial": "partial", "unauthored": "not authored"}


@dataclass
class Standing:
    """What K-95 decided about the matrix, and what it rewrote."""

    classes: dict[str, int] = field(default_factory=dict)   # standing class -> cells
    rows_reached: int = 0                                     # inventory rows some cell reaches
    premises: int = 0                                         # theorem targets resolved to rows
    gaps: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    text: str | None = None                                   # the matrix, rewritten


def _inventory(artifacts: Artifacts) -> tuple[dict[str, list[int]], dict[int, str | None], int]:
    """Map each `CJ-` target to its inventory rows and each row to its status class.

    Specification targets map directly to the inventory rows naming them; theorem
    targets map to the premise rows listed in the theorem table's last column. The
    third return value counts how many theorem targets resolved to at least one row.
    """
    rows_of: dict[str, list[int]] = {}
    status: dict[int, str | None] = {}
    for row in artifacts.cj_rows:
        cols = [c.strip() for c in row.strip().strip("|").split("|")]
        m = _CJ_SPEC_ROW_RE.match(row)
        if m is None or len(cols) < 3:
            continue
        number = int(m.group(1))
        status[number] = cj_class(row)
        for target in CJ_TOKEN_RE.findall(cols[2]):
            rows_of.setdefault(target, []).append(number)

    premises = 0
    for line in artifacts.cj_lines:
        m = CJ_ROW_RE.match(line)
        if m is None:
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        named = [int(n) for hit in _CJ_PREMISE_RE.findall(cols[-1])
                 for n in re.findall(r"\d+", hit)] if len(cols) >= 3 else []
        if named:
            premises += 1
        rows_of.setdefault(m.group(1), []).extend(n for n in named if n in status)
    return rows_of, status, premises


def _standing(ctx: Context, requirements: Register, artifacts: Artifacts) -> Standing:
    """Compute each coverage-matrix cell's standing from the crown-jewel inventory (`K-95`).

    Joins each cell's cited requirements to their `Trace:` targets and the inventory
    rows those targets reach: all `authored` -> `authored`, neither `authored` nor
    `partial` -> `not authored`, otherwise `partial`. Rewrites stale standing cells
    when `ctx.fix` is set.
    """
    result = Standing()
    rows_of, status, result.premises = _inventory(artifacts)
    if not status:
        result.gaps.append("the crown-jewel inventory yields no specification row this "
                           "rule can read, so no cell's standing is decided")
        return result

    counts = {"authored": 0, "partial": 0, "unauthored": 0}
    reached_any: set[int] = set()
    matrix = (from_text(ctx.fixed[COVERAGE_MATRIX], COVERAGE_MATRIX)
              if COVERAGE_MATRIX in ctx.fixed else ctx.corpus.by_name[COVERAGE_MATRIX])
    lines = matrix.raw.split("\n")
    for i, m in matrix.unfenced("|", _CM_ROW_RE):
        cols = [c.strip() for c in m.group("head").strip().strip("|").split("|")]
        pair = f"{cols[0].strip('`')} by {cols[1].strip('`')}"
        reached = {n for ident in REQ_TOKEN_RE.findall(cols[4])
                   for target in CJ_TOKEN_RE.findall(requirements.trace_of.get(ident, ""))
                   for n in rows_of.get(target, [])}
        if not reached:
            result.gaps.append(f"{pair} cites requirements constraining no inventory "
                               "row, so its standing is decided by nothing")
            continue
        reached_any |= reached
        classes = {status[n] for n in reached}
        if None in classes:
            # K-25's finding, at the row; a standing lifted over it would be a class
            # this rule invented
            continue
        if classes == {"authored"}:
            cls = "authored"
        elif "authored" not in classes and "partial" not in classes:
            cls = "unauthored"
        else:
            cls = "partial"
        counts[cls] += 1
        want = _STANDING_OF[cls]
        found = m.group("standing")
        if found == want:
            continue
        if ctx.fix:
            start, end = m.span("standing")
            lines[i] = lines[i][:start] + want + lines[i][end:]
            result.fixed.append(f"fixed: {COVERAGE_MATRIX}: {pair}'s standing "
                                f"{found} -> {want}")
        else:
            result.gaps.append(f"{pair} stands {found}, and the inventory's rows its "
                               f"requirements constrain make it {want}")

    result.classes = counts
    result.rows_reached = len(reached_any)
    if result.fixed:
        result.text = "\n".join(lines)
    return result


def _provenance(ctx: Context) -> list[str]:
    """Check bidirectional bindings between the absence contract, provenance record, and RTL config (`K-76`).

    Verifies that every `A-*` identifier in
    [docs/hardware/absence-contract.md](../../../docs/hardware/absence-contract.md) is
    bound in [rtl/synthesis-provenance.md](../../../rtl/synthesis-provenance.md), every
    provenance row names a declared absence and a valid binding (`setting = value` or
    grounded `n/a`), and every named setting matches the RTL configuration package.
    """
    record = provenance.read(ctx.root)
    declared = dict.fromkeys(ctx.artifacts.absence_ids)
    ctx.shared["absence_ids"] = len(declared)
    ctx.shared["provenance_rows"] = len(record.rows)

    if not record.present:
        return [f"{provenance.RECORD} is not in the repository, so no absence is "
                "bound to a build and R-15-103's provenance half is discharged by "
                "nothing"]
    if not declared:
        return [f"{ABSENCE_CONTRACT} declares no absence this rule can find, so the "
                "record is held against nothing"]

    stated = dict.fromkeys(provenance.stated_ids(record))
    gaps = [f"{ident} is claimed by the contract and the record binds it to nothing"
            for ident in declared if ident not in stated]
    gaps += [f"{ident} is bound by the record and the contract declares no such "
             "absence" for ident in stated if ident not in declared]
    gaps += [f"{provenance.RECORD}:{row.line}: {row.subject} needs a comma-separated "
             "list of `Name = value` settings or `n/a` with a reason"
             for row in record.rows if not row.is_bound]

    config = ctx.root / provenance.CONFIG
    if not config.is_file():
        return [*gaps, f"{provenance.CONFIG} is not in the repository, so no setting "
                       "the record names is held against the build that takes it"]

    fields = provenance.config_literals(config.read_text(encoding="utf-8"))
    for subject, name, value in record.settings:
        if name not in fields:
            gaps.append(f"{subject} binds `{name}`, which {provenance.CONFIG} does "
                        "not state")
        elif fields[name] != provenance.decimal(value):
            gaps.append(f"{subject} binds `{name} = {value}` and "
                        f"{provenance.CONFIG} states it as "
                        f"{fields[name] or 'no unique decimal literal'}")
    return gaps


def run(ctx: Context) -> None:
    reporter, requirements, artifacts, corpus = ctx.reporter, ctx.requirements, ctx.artifacts, ctx.corpus
    ctx.views = VIEWS
    reporter.line(HEADING)

    # A view that is not there and a view that is there and short of a member fail
    # differently and are repaired differently, so they are two rules: the first is
    # whether the artifact a requirement obliges exists at all, and it is decided once
    # over the whole table rather than once per view.
    reporter.report("K-49", "declared view(s) not in the repository:",
                    [f"{v['file']}, which {v['governing']} requires, is not in the repository"
                     for v in VIEWS if v["file"] not in corpus],
                    f"all {len(VIEWS)} views the register obliges exist")

    for view in VIEWS:
        reporter.line(f"{view['file']} (per {view['governing']})")
        doc = corpus.get(view["file"])
        if doc is None:
            continue

        # a view declares what it must carry either by owning subsections or by a
        # pattern over the entry bodies; which of the two it is changes only where the
        # members come from, so the membership test itself is stated once
        if bool(view.get("secs")) or bool(view.get("body")):
            cited = {ident for line in doc.unfenced_lines() if "R-" in line
                     for ident in REQ_TOKEN_RE.findall(line)}
            if bool(view.get("secs")):
                bearing = [i for i in requirements.ids if requirements.subsection.get(i) in view["secs"]]
            else:
                pattern = re.compile(view["body"], re.IGNORECASE)
                bearing = [i for i in requirements.ids if pattern.search(requirements.body[i])]
            reporter.report("K-14", "bearing requirement(s) not carried:",
                            sorted(i for i in bearing if i not in cited),
                            f"all {len(bearing)} bearing requirements are carried", "  ")

        # a matrix view is bearing over a product rather than a subsection: what it
        # must carry is every pair of its own two enumerations, each resting on a
        # requirement
        if bool(view.get("cells")):
            boundaries = artifacts.coverage_boundaries
            properties = artifacts.coverage_properties
            expected = [f"{boundary} by {prop}" for boundary in boundaries for prop in properties]
            gaps = [f"{pair} has no cell" for pair in expected if pair not in artifacts.coverage_cells]
            gaps += [f"{pair} names no enumerated boundary or property"
                     for pair in artifacts.coverage_cells if pair not in expected]
            gaps += artifacts.duplicate_cell_findings
            reporter.report("K-15", "uncovered or unaccounted cell(s):", gaps,
                            f"all {len(boundaries)} by {len(properties)} cells present, exactly once",
                            "  ")
            reporter.report("K-16", "cell(s) resting on no requirement:",
                            [pair for pair, row in artifacts.coverage_cells.items()
                             if not REQ_TOKEN_RE.search(row)],
                            "every cell cites a requirement", "  ")

            modes, residual, unanswered = _discharge(doc.unfenced_lines(), artifacts.coverage_cells)
            ctx.shared["cm_modes"] = len(modes)
            ctx.shared["cm_residual"] = residual
            reporter.report("K-74", "cell(s) whose mode its own citations do not answer:",
                            unanswered,
                            f"every cell's discharge mode names one of the {len(modes)} the "
                            f"matrix declares, and each of the {residual} booking a residual "
                            "cites the §17 entry that books it", "  ")

            standing = _standing(ctx, requirements, artifacts)
            ctx.shared["cm_standing"] = standing.classes
            ctx.shared["cm_standing_rows"] = standing.rows_reached
            ctx.shared["cm_theorem_premises"] = standing.premises
            if standing.text is not None:
                ctx.fixed[COVERAGE_MATRIX] = standing.text
            for line in standing.fixed:
                reporter.line(line)
            n = standing.classes
            reporter.report("K-95", "cell(s) whose standing is not the inventory's:",
                            standing.gaps,
                            f"every cell stands as the inventory's rows its requirements "
                            f"constrain make it, {n.get('authored', 0)} authored, "
                            f"{n.get('partial', 0)} partial, {n.get('unauthored', 0)} not "
                            f"authored, over the {standing.rows_reached} rows the cells reach",
                            "  ")

        # the profile's CSR bank is the one table in a derived view whose rows are
        # decided one at a time rather than carried wholesale from a subsection, so
        # each row owes the requirement that admits or excludes it, as a cell does
        if bool(view.get("csr_rows")):
            uncited = [f"§{sec}: {row.split('|')[1].strip()} cites no requirement"
                       for sec, rows in artifacts.csr_rows.items() for row in rows
                       if not REQ_TOKEN_RE.search(row)]
            total = sum(len(rows) for rows in artifacts.csr_rows.values())
            reporter.report("K-29", "CSR row(s) resting on no requirement:", uncited,
                            f"all {total} rows of the CSR bank cite a governing requirement", "  ")

        # a view standing in for the CJ- vocabulary must account for every target
        if bool(view.get("targets")):
            targets = {target for line in artifacts.cj_lines if "CJ-" in line
                       for target in CJ_TOKEN_RE.findall(line)}
            reporter.report("K-17", "CJ- target(s) unaccounted for:",
                            [t for t in requirements.cj_targets if t not in targets],
                            f"all {len(requirements.cj_targets)} CJ- targets accounted for", "  ")

    # The absence contract is the one view whose discharge has a second half living
    # outside the document corpus: a configuration that takes each absence in a
    # build. The record binding the two is held here rather than in a group of its
    # own, because what it is held against is this view's own enumeration.
    gaps = _provenance(ctx)
    reporter.report("K-76", "absence(s) bound to nothing, or bound to a build that is "
                    "not this one:", gaps,
                    f"all {ctx.shared.get('absence_ids', 0)} absences the contract "
                    f"enumerates are bound by the provenance record's "
                    f"{ctx.shared.get('provenance_rows', 0)} rows, and every setting "
                    "they name is the one the configuration package states")
    reporter.line()
