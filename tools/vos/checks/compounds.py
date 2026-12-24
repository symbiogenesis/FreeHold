# SPDX-License-Identifier: Apache-2.0
"""Check compounded performance figures and two-class memory placement (`K-30`..`K-33`, `K-56`, `K-111`, `K-112`).

In [docs/performance/performance-estimates.md](../../../docs/performance/performance-estimates.md):
- `K-30` checks that every figure cell in the main estimate table matches `SHAPE_RE`.
- `K-31`..`K-33` verify that the dominant terms in `TERMS` resolve to rows (`K-31`),
  that the general-scalar compounded product matches those rows (`K-32`, repairable via
  `--fix`), and that the stated credit equals the gap between the archetype band and
  the product (`K-33`, never auto-repaired because choosing between adjusting the credit
  and moving the band is an editorial judgment).
- `K-111` and `K-112` check the Wasm coverage and scalar performance models against
  their marked input blocks and the native scalar band, repairing stale derived cells
  under `--fix`.

For two-class memory placement (`K-56`), each region class in `PLACEMENT` must appear in
exactly one class list in `R-15-247s`, match its governing requirement (`GOVERNS`), not
appear on the opposite side in [docs/spec.md](../../../docs/spec.md), and partition every
physical byte class charged by `R-08-045` (either by name or via `R-15-247s`'s
by-criterion clause).
"""

import math
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import Context

HEADING = "=== compounds: the archetype band against the product of the rows it rests on ==="

PERF = "docs/performance/performance-estimates.md"

# Shape of the `Est. Δ perf` column: semicolon-separated range clauses or `n/a`.
_POINT = r"≈?[−+]?\d+%"
_CLAUSE = rf"{_POINT}( to {_POINT})?( \([^)]*\))?( [^;]+)?"
SHAPE_RE = re.compile(rf"^(n/a|{_CLAUSE}(; {_CLAUSE})*)$")

# Dominant terms entering the general-scalar product: `(row_label, clause_scope)`.
TERMS = [
    ("In-order issue, no speculation/OoO", ""),
    ("Static-only branch prediction", ""),
    ("No hardware caches, flat SRAM", ""),
    ("Fixed modest clocks, no turbo", "sustained"),
    ("No MMU / single address space", ""),
    ("Macro-op fusion", ""),
]

# Signed percentage range (`−X% to −Y%` or `+X% to +Y%`).
RANGE_RE = re.compile(r"([−+])(\d+)% to \1(\d+)%")

BAND_RE = re.compile(r"(?m)^\| General scalar[^|]*\| \*\*−(\d+)% to −(\d+)%\*\*")
CREDIT_RE = re.compile(r"(?m)^\| (Better|Worse) \| −(\d+)% \| (\d+) points (optimistic|conservative) \|")

SPEC = "docs/spec.md"

# Two-class placement list sentence shared by R-15-247s and docs/spec.md.
LISTS_RE = re.compile(
    r"(?i)the first class carries ([^.\r\n]*?); the second carries ([^.\r\n]*)")

# `(region_label, regex_pattern, expected_class, governing_req_id)`.
PLACEMENT: list[tuple[str, str, str, str]] = [
    ("the scalar working set", r"scalar working set", "first", "R-15-247"),
    ("cycle-critical arrays", r"cycle-critical array", "first", "R-15-247"),
    ("kernel objects", r"kernel objects", "first", "R-15-247s"),
    ("stacks", r"\bstacks\b", "first", "R-15-247s"),
    ("register-save areas", r"register-save areas", "first", "R-15-247s"),
    ("DMA windows", r"DMA windows", "first", "R-15-247s"),
    ("rings", r"\brings\b", "first", "R-15-247s"),
    ("grant slots", r"grant slots", "first", "R-15-247s"),
    ("quarantine entries", r"quarantine entries", "first", "R-15-247s"),
    ("recovery workspaces", r"recovery workspaces", "first", "R-15-247s"),
    ("the servers' scalar working sets", r"servers' scalar working sets", "first", "R-15-247s"),
    ("hard-task and hot code", r"hard-task", "first", "R-15-247j"),
    ("bulk by volume", r"bulk by volume", "second", "R-15-247"),
    ("framebuffers", r"framebuffers", "second", "R-15-247s"),
    ("images", r"\bimages\b", "second", "R-15-247s"),
    ("vector and matrix extents", r"vector and matrix extents", "second", "R-15-247s"),
    ("bulk interpreter object arenas", r"bulk interpreter object arenas", "second", "R-14-015"),
    ("bounded hot guest data", r"bounded hot guest data", "first", "R-14-015"),
    ("media buffers", r"media buffers", "second", "R-15-247s"),
    ("cold statically-placed code", r"cold statically-placed code", "second", "R-15-247s"),
    ("model weights", r"model weights", "second", "R-15-247s"),
]

# Physical byte classes enumerated by R-08-045.
CHARGE_RE = re.compile(r"every physical byte \(([^)]*)\)")

# Terms placed by criterion rather than by name in R-15-247s.
BY_CRITERION_RE = re.compile(
    r"the boundary places ([^,;:.]+?) by criterion and not by name")

# Literal phrases required in governing entries outside R-15-247s.
GOVERNS: list[tuple[str, str]] = [
    ("R-15-247", "the scalar working set and every cycle-critical array"),
    ("R-15-247j", "all [§11](#11-updates) hard-task code and all hot code on the first class"),
    ("R-14-015", "Bulk arena backing uses the **second class** by default and the "
                 "interpreter body is **first-class**"),
    ("R-14-015", "every extent and pool draw keeps its composition-fixed memory "
                 "class, bank grants and timing charge, with no runtime relocation "
                 "or automatic tiering"),
]


def _lists(text: str) -> tuple[str, str] | None:
    """Return `(first_class_list, second_class_list)` from `text`, or `None` if unmatched."""
    m = LISTS_RE.search(text)
    if not m:
        return None
    return str(m.group(1)), str(m.group(2))


def _placement(ctx: Context) -> None:
    """K-56: every region class carries exactly one latency class, in three readings,
    and every physical byte the charge names is placed exactly once."""
    reporter, requirements = ctx.reporter, ctx.requirements
    ctx.shared["placement_terms"] = 0
    ctx.shared["charged_terms"] = 0

    accept = requirements.accept_text.get("R-15-247s", "")
    register = _lists(accept)
    spec = _lists(ctx.text(SPEC))
    if register is None or spec is None:
        reporter.report("K-56", "two-class placement reading(s) that have moved:", [
            None if register else
            "R-15-247s's criterion no longer states two class lists this rule can split",
            None if spec else
            f"{SPEC} no longer restates the two class lists in the register's own shape",
        ])
        return

    findings: list[str] = []
    for what, pattern, want, governing in PLACEMENT:
        rx = re.compile(pattern)
        where = [name for name, lst in (("first", register[0]), ("second", register[1]))
                 if rx.search(lst)]
        if len(where) != 1:
            findings.append(
                f"R-15-247s places {what} on {len(where)} of the two classes; a region "
                "on both or on neither is a boundary that has stopped being a partition")
            continue
        if where[0] != want:
            findings.append(f"R-15-247s places {what} on the {where[0]} class, "
                            f"{governing} puts it on the {want}")
            continue

        # the spec restates the pair, and need not carry every term: what it may not do
        # is carry one on the other side
        said = [name for name, lst in (("first", spec[0]), ("second", spec[1]))
                if rx.search(lst)]
        if said and said != [want]:
            findings.append(f"{SPEC} places {what} on {' and '.join(said)}, the register "
                            f"places it on the {want}")

    for ident, literal in GOVERNS:
        entry = requirements.body.get(ident, "") + requirements.accept_text.get(ident, "")
        if literal not in entry:
            findings.append(f"{ident} no longer states the placement R-15-247s "
                            f"attributes to it, which this rule reads as '{literal}'")

    # the charge, and the terms the criterion answers without naming
    charge = CHARGE_RE.search(requirements.body.get("R-08-045", ""))
    unnamed = BY_CRITERION_RE.search(accept)
    charged = [term.strip() for term in charge.group(1).split(",")] if charge else []
    by_criterion = {part.strip().lower()
                    for part in unnamed.group(1).split(" and ")} if unnamed else set()

    if charge is None:
        findings.append("R-08-045 no longer enumerates the physical bytes it charges in "
                        "a form this rule reads, so the placement has nothing to be "
                        "total over but its own words")

    for term in charged:
        rx = re.compile(rf"\b{re.escape(term)}\b")
        placed = [name for name, lst in (("the first class", register[0]),
                                         ("the second class", register[1]))
                  if rx.search(lst)]
        if term.lower() in by_criterion:
            placed.append("the criterion's clause for what it places by criterion")
        if len(placed) == 1:
            continue
        findings.append(
            f"R-08-045 charges {term} and R-15-247s places it nowhere; a byte the "
            "composition pays for lies on one of the two classes or is answered by "
            "the clause that says why it lies on neither"
            if not placed else
            f"R-08-045 charges {term} and R-15-247s places it on "
            f"{' and '.join(placed)}, which is one charge placed twice")

    ctx.shared["placement_terms"] = len(PLACEMENT)
    ctx.shared["charged_terms"] = len(charged)
    reporter.report("K-56", "term(s) the two-class placement does not place exactly once:",
                    findings,
                    f"all {len(PLACEMENT)} region classes carry exactly one latency class, "
                    f"{len(GOVERNS)} of them held at the entries that decide them, and all "
                    f"{len(charged)} physical bytes R-08-045 charges are placed, "
                    f"{len(by_criterion)} of them by criterion rather than by name")


def _band(ctx: Context) -> None:
    """K-30 through K-33: the archetype band against the product of its rows."""
    reporter = ctx.reporter

    doc = ctx.corpus.get(PERF)
    if doc is None:
        reporter.report("K-30", "missing artifact:", [f"{PERF} is not in the repository"])
        ctx.shared["performance_term_ranges"] = []
        return
    raw = ctx.text(PERF)

    misshapen = []
    for line in doc.lines:
        if not line.startswith("|"):
            continue
        cells = line.split("|")
        if len(cells) < 8:                      # the big table alone is this wide
            continue
        figure = re.sub(r"^\*\*|\*\*$", "", cells[4].strip())
        if figure in ("Est. Δ perf", "---") or not figure:
            continue
        if SHAPE_RE.match(figure):
            continue
        label = re.sub(r"\s*\(\[?§.*$", "", cells[2].strip())
        misshapen.append(f"{label}: '{figure}'")
    reporter.report("K-30", "figure cell(s) outside the column's declared shape:", misshapen,
                    "every figure is a range over its scope, or n/a")

    unread: list[str] = []
    term_ranges: list[tuple[bool, int, int]] = []
    for row, scope in TERMS:
        hits = [ln for ln in doc.lines if ln.startswith("|") and row in ln]
        if len(hits) != 1:
            unread.append(f"'{row}': {len(hits)} big-table row(s) match")
            continue
        # the figure cell is clauses joined by '; ', each a range over the scope it names
        clauses = [c for c in hits[0].split("|")[4].split("; ") if scope in c]
        if len(clauses) != 1:
            unread.append(f"'{row}': {len(clauses)} figure clause(s) scoped '{scope}'")
            continue
        m = RANGE_RE.search(clauses[0])
        if not m:
            unread.append(f"'{row}': the clause '{clauses[0].strip()}' states no range")
            continue
        term_ranges.append((m.group(1) == "+", int(m.group(2)), int(m.group(3))))
    reporter.report("K-31", "dominant term(s) whose row or figure the big table no longer carries:",
                    unread, f"all {len(TERMS)} dominant terms read their own row")
    ctx.shared["performance_term_ranges"] = term_ranges

    band_match = BAND_RE.search(raw)
    credit_rows = list(CREDIT_RE.finditer(raw))

    if unread:
        # reported above; without every term there is no product to compare against
        return
    if not band_match or len(credit_rows) != 2:
        reporter.report("K-32", "unreadable compound(s):",
                        ["the general-scalar band or its credit table is not in the form "
                         "this check reads"])
        return

    # the better end takes every term's smaller figure and the worse end every term's
    # larger, gains included: the pairing rule, not a choice of which end to be kind at
    product: dict[str, int] = {}
    for end in ("Better", "Worse"):
        throughput_ratio = 1.0
        for is_gain, low_pct, high_pct in term_ranges:
            change_pct = low_pct if end == "Better" else high_pct
            throughput_ratio *= (1 + change_pct / 100) if is_gain else (1 - change_pct / 100)
        product[end] = round((1 - throughput_ratio) * 100)
    band = {"Better": int(band_match.group(1)), "Worse": int(band_match.group(2))}

    stale = [credit for credit in credit_rows if int(credit.group(2)) != product[credit.group(1)]]
    if stale and ctx.fix:
        def repair(m: re.Match[str]) -> str:
            end = m.group(1)
            return f"| {end} | −{product[end]}% | {m.group(3)} points {m.group(4)} |"
        ctx.fixed[PERF] = CREDIT_RE.sub(repair, raw)
        for credit in stale:
            reporter.line(f"fixed: {credit.group(1)} product: {credit.group(2)}% -> {product[credit.group(1)]}%")
    else:
        reporter.report("K-32", "product cell(s) disagreeing with the rows they compound:",
                        [f"{credit.group(1)}: the table says {credit.group(2)}%, the rows compound to "
                         f"{product[credit.group(1)]}%" for credit in stale],
                        f"the general-scalar band stands {product['Better']}% to "
                        f"{product['Worse']}% by its rows")

    # the band is optimistic where it is nearer zero than the product and conservative
    # where it is further, so neither the gap nor its sense is free to state
    miscredited: list[str] = []
    for credit in credit_rows:
        end = credit.group(1)
        gap_points = abs(band[end] - product[end])
        expected_credit = "optimistic" if band[end] < product[end] else "conservative"
        if int(credit.group(3)) != gap_points or credit.group(4) != expected_credit:
            miscredited.append(
                f"{end}: the table credits {credit.group(3)} points {credit.group(4)}, "
                f"the band stands {gap_points} points {expected_credit} of the product")
    reporter.report("K-33", "credit(s) the band and the product do not support:", miscredited,
                    "every credit is the gap between the band and its product")


WASM_CASES = ("Broad coverage", "Very high coverage")
WASM_INPUT_HEADER = (
    "| Case | f | w better / worse | h better / worse |\n"
    "| --- | --- | --- | --- |")
WASM_RESULT_HEADER = (
    "| Case | Unaccelerated interpreter vs same-machine native | "
    "Selected path vs same-machine native | Selected path vs conventional scalar native |\n"
    "| --- | --- | --- | --- |")
WASM_ARCHETYPE_RE = re.compile(
    r"(?m)^(\| Wasm applications covered by whole-loop handlers or native-service batches \| )"
    r"\*\*[^|\n]+\*\*( \| [^\n]+)$")


def _wasm(ctx: Context) -> None:
    """K-111: authored assumptions, generated arithmetic; fixed sites fail closed.

    Both case names, both marked blocks and the two archetype sites are required.
    Missing/duplicate/malformed inputs refuse repair, so this enumeration needs
    no separate floor. This checks a model, never its empirical plausibility.
    """
    raw = ctx.text(PERF)
    problems: list[str] = []
    blocks: dict[str, re.Match[str]] = {}
    for kind in ("inputs", "results"):
        start, end = f"<!-- wasm-model-{kind} -->", f"<!-- /wasm-model-{kind} -->"
        matches = list(re.finditer(re.escape(start) + r"\n(.*?)\n" + re.escape(end),
                                   raw, re.DOTALL))
        if raw.count(start) != 1 or raw.count(end) != 1 or len(matches) != 1:
            problems.append(f"Wasm model requires one complete {kind} block")
        else:
            blocks[kind] = matches[0]
    bands = list(BAND_RE.finditer(raw))
    archetypes = list(WASM_ARCHETYPE_RE.finditer(raw))
    if len(bands) != 1 or len(archetypes) != 1:
        problems.append("Wasm model requires one native scalar band and one Wasm archetype")
    cases: dict[str, tuple[float, float, float, float, float]] = {}
    if "inputs" in blocks:
        lines = blocks["inputs"].group(1).splitlines()
        if "\n".join(lines[:2]) != WASM_INPUT_HEADER:
            problems.append("Wasm model input header is missing or malformed")
        for line in lines[2:]:
            cells = [cell.strip() for cell in line.split("|")]
            if len(cells) != 6 or cells[0] or cells[-1]:
                problems.append("Wasm model input row must have four cells")
                continue
            name = cells[1]
            if name not in WASM_CASES or name in cases:
                problems.append(f"unknown or duplicate Wasm model case: {name}")
                continue
            try:
                coverage = float(cells[2])
                min_slowdown, max_slowdown = (float(cell) for cell in cells[3].split(" / "))
                min_overhead, max_overhead = (float(cell) for cell in cells[4].split(" / "))
            except ValueError:
                problems.append(f"{name}: nonnumeric Wasm model assumption")
                continue
            assumptions = (coverage, min_slowdown, max_slowdown, min_overhead, max_overhead)
            if (not all(math.isfinite(value) for value in assumptions)
                    or not 0 <= coverage <= 1
                    or not 1 <= min_slowdown <= max_slowdown
                    or not 0 <= min_overhead <= max_overhead
                    or not math.isfinite(coverage + (1 - coverage) * max_slowdown + max_overhead)):
                problems.append(f"{name}: invalid Wasm model domain or endpoint ordering")
                continue
            cases[name] = assumptions
        if set(cases) != set(WASM_CASES):
            problems.append("Wasm model must contain each declared coverage case exactly once")
    if len(bands) == 1:
        native_better, native_worse = (int(v) for v in bands[0].groups())
        if not 0 <= native_better <= native_worse < 100:
            problems.append("Wasm model native scalar penalties must be ordered in [0, 100)")
    if problems:
        ctx.reporter.report("K-111", "unreadable Wasm performance model:", problems)
        return

    native_ratios = tuple(1 - int(v) / 100 for v in bands[0].groups())
    rows = [WASM_RESULT_HEADER]
    conventional_penalties: list[int] = []

    def penalty_pct(ratio: float) -> int:
        return round(100 * (1 - ratio))

    def format_band(values: tuple[int, int]) -> str:
        return f"−{values[0]}% to −{values[1]}%"

    for name in WASM_CASES:
        coverage, min_slowdown, max_slowdown, min_overhead, max_overhead = cases[name]
        min_time = coverage + (1 - coverage) * min_slowdown + min_overhead
        max_time = coverage + (1 - coverage) * max_slowdown + max_overhead
        unaccelerated = (penalty_pct(1 / min_slowdown), penalty_pct(1 / max_slowdown))
        selected = (penalty_pct(1 / min_time), penalty_pct(1 / max_time))
        vs_conventional = (penalty_pct(native_ratios[0] / min_time),
                           penalty_pct(native_ratios[1] / max_time))
        conventional_penalties.extend(vs_conventional)
        rows.append(f"| {name} | {format_band(unaccelerated)} | {format_band(selected)} | "
                    f"{format_band(vs_conventional)} |")
    expected_table = "\n".join(rows)
    summary = (archetypes[0].group(1)
               + f"**{format_band((min(conventional_penalties), max(conventional_penalties)))}**"
               + archetypes[0].group(2))
    stale: list[str] = []
    repaired = raw
    if blocks["results"].group(1) != expected_table:
        stale.append("Wasm result table disagrees with authored assumptions/native band")
        result_block = blocks["results"]
        repaired = repaired[:result_block.start(1)] + expected_table + repaired[result_block.end(1):]
    if archetypes[0].group() != summary:
        stale.append("Wasm archetype band disagrees with modeled coverage cases")
        repaired = WASM_ARCHETYPE_RE.sub(lambda _: summary, repaired)
    if stale and ctx.fix:
        ctx.fixed[PERF] = repaired
        ctx.reporter.line("fixed: Wasm modeled penalties from authored assumptions and native band")
        stale = []
    ctx.reporter.report("K-111", "stale Wasm modeled penalties:", stale,
                        "Wasm modeled penalties follow their assumptions and comparator")


WASM_SCALAR_HEADER = (
    "| Reference penalty better / worse (%) | Incremental gain better / worse |\n"
    "| --- | --- |")
WASM_SCALAR_SITES = (
    re.compile(r"(?m)^(\| Core µarch \| Prepared Wasm scalar execution \(\[§14\]\(\.\./spec\.md#14-userland\)\) \| "
               r"Substituted \| )\*\*[^|\n]+\*\*( \| [^\n]+)$"),
    re.compile(r"(?m)^(\| Wasm scalar execution, unchanged Core 3\.0 modules "
               r"\(conditional target\) \| )\*\*[^|\n]+\*\*( \| [^\n]+)$"),
)


def _wasm_scalar(ctx: Context) -> None:
    """K-112: incremental scalar target, with no second hardware multiplication.

    The input block, native comparator and both output sites are mandatory and
    unique. Missing/malformed sites refuse repair; no enumeration floor is needed.
    Arithmetic does not qualify the authored performance assumptions.
    """
    raw = ctx.text(PERF)
    start, end = "<!-- wasm-scalar-inputs -->", "<!-- /wasm-scalar-inputs -->"
    blocks = list(re.finditer(re.escape(start) + r"\n(.*?)\n" + re.escape(end),
                              raw, re.DOTALL))
    native_bands = list(BAND_RE.finditer(raw))
    sites = [list(pattern.finditer(raw)) for pattern in WASM_SCALAR_SITES]
    problems: list[str] = []
    if raw.count(start) != 1 or raw.count(end) != 1 or len(blocks) != 1:
        problems.append("scalar Wasm target requires one complete input block")
    if len(native_bands) != 1 or any(len(matches) != 1 for matches in sites):
        problems.append("scalar Wasm target requires one native band and both headline sites")
    if problems:
        ctx.reporter.report("K-112", "unreadable scalar Wasm target:", problems)
        return
    lines = blocks[0].group(1).splitlines()
    if len(lines) != 3 or "\n".join(lines[:2]) != WASM_SCALAR_HEADER:
        ctx.reporter.report("K-112", "unreadable scalar Wasm target:",
                            ["scalar Wasm input header or single assumption row is malformed"])
        return
    cells = [cell.strip() for cell in lines[2].split("|")]
    if len(cells) != 4 or cells[0] or cells[-1]:
        ctx.reporter.report("K-112", "unreadable scalar Wasm target:", ["expected two cells"])
        return
    try:
        min_penalty, max_penalty = (float(cell) for cell in cells[1].split(" / "))
        max_gain, min_gain = (float(cell) for cell in cells[2].split(" / "))
        min_native, max_native = (int(value) for value in native_bands[0].groups())
    except ValueError as exc:
        ctx.reporter.report("K-112", "unreadable scalar Wasm target:", [str(exc)])
        return
    if (not all(math.isfinite(value) for value in (min_penalty, max_penalty, max_gain, min_gain))
            or not 0 <= min_native <= max_native < 100 or not 0 <= min_penalty <= max_penalty < 100
            or not 1 <= min_gain <= max_gain or min_penalty < min_native or max_penalty < max_native):
        ctx.reporter.report("K-112", "unreadable scalar Wasm target:",
                            ["invalid domain, endpoint order or reference/native relation"])
        return
    endpoints = ((min_native, min_penalty, max_gain), (max_native, max_penalty, min_gain))
    penalties = [round(100 * (1 - min(1 - native_pct / 100, (1 - reference_pct / 100) * gain)))
                 for native_pct, reference_pct, gain in endpoints]
    expected_headline = f"**−{penalties[0]}% to −{penalties[1]}%**"
    repaired = raw
    stale: list[str] = []
    for pattern, matches in zip(WASM_SCALAR_SITES, sites, strict=True):
        match = matches[0]
        replacement = match.group(1) + expected_headline + match.group(2)
        if match.group() != replacement:
            stale.append("scalar Wasm headline disagrees with incremental target/native ceiling")
            repaired = pattern.sub(lambda _, value=replacement: value, repaired)
    if stale and ctx.fix:
        ctx.fixed[PERF] = repaired
        ctx.reporter.line("fixed: scalar Wasm headline targets from authored inputs and native ceiling")
        stale = []
    ctx.reporter.report("K-112", "stale scalar Wasm targets:", stale,
                        "scalar Wasm headlines follow their inputs without double-counting hardware")


def run(ctx: Context) -> None:
    ctx.reporter.line(HEADING)
    _band(ctx)
    _placement(ctx)
    _wasm(ctx)
    _wasm_scalar(ctx)
    ctx.reporter.line()
