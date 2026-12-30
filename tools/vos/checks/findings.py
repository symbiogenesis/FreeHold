# SPDX-License-Identifier: Apache-2.0
"""Reconcile the [findings index](../../../docs/assurance/findings-register.md)
with the plan and [completion log](../../../docs/implementation/completion-log.md).

K-82 checks both directions and can repair the index totals. K-113 checks the
[summary and link format](../../../PLAN.md#checklist-conventions) for items
that remain in the plan.
"""

from typing import TYPE_CHECKING

from vos import figures, findings

if TYPE_CHECKING:
    from . import Context

HEADING = "=== findings: the findings register against the plan's notes ==="

# Derived summary counts in docs/assurance/findings-register.md, registered in `ctx.quantities`.
ENTRY_COUNT = "findings the plan records"
ITEM_COUNT = "items whose findings the plan records"
CLAIMS: list[tuple[str, str, str, str]] = [
    (findings.REGISTER, ENTRY_COUNT, "digits",
     r"(?<=The plan records )[\d,]+(?= of them across)"),
    (findings.REGISTER, ITEM_COUNT, "digits",
     r"(?<=of them across )[\d,]+(?= items)"),
]


def run(ctx: Context) -> None:
    """Run `K-82` and `K-113` over the parsed findings register, plan, and completion log."""
    reporter = ctx.reporter
    reporter.line(HEADING)

    # Read from the tracked corpus (`ctx.corpus`), never directly from untracked disk files.
    index = findings.parse(ctx.text(findings.REGISTER)
                           if findings.REGISTER in ctx.corpus else "")
    plan_text = ctx.text(findings.PLAN) if findings.PLAN in ctx.corpus else ""
    read = findings.plan(plan_text,
                         ctx.text(findings.LOG)
                         if findings.LOG in ctx.corpus else "")

    items = sorted({e.raised for e in index.entries})
    ctx.shared["findings the register indexes"] = len(index.entries)
    ctx.shared["findings the plan's notes count"] = sum(b.size for b in read.blocks)
    ctx.shared["landed items the completion log carries an entry for"] = len(read.log_items)
    ctx.quantities[ENTRY_COUNT] = len(index.entries)
    ctx.quantities[ITEM_COUNT] = len(items)

    found = findings.disagreements(index, read)
    for file, quantity, _, pattern in CLAIMS:
        result = figures.resolve_claim(ctx, file, pattern, str(ctx.quantities[quantity]),
                                       quantity)
        if bool(result.fixed):
            reporter.line(result.fixed)
        if bool(result.finding):
            found.append(result.finding)

    opened = sum(1 for e in index.entries
                 if e.kind == "owed-act" and e.disposition == "open")
    reporter.report("K-82", "finding(s) the register and the plan's notes disagree on:",
                    found,
                    f"the register indexes {len(index.entries)} findings across "
                    f"{len(items)} items, one for each of the "
                    f"{sum(b.size for b in read.blocks)} the notes count and "
                    f"{sum(1 for e in index.entries if e.in_prose)} more they state in "
                    f"prose, the log covers {len(read.done)} landed checklist items and "
                    f"{len(read.archived)} archived items, and {opened} open owed acts stand "
                    "where S1 reads them")
    clean = (f"each of the plan's {len(read.done)} landed items keeps its header, one "
             "summary line and a link to its own completion-log entry" if read.done else
             "the plan keeps no summaries for the archived items")
    reporter.report("K-113", "landed item(s) keeping more than one summary line and the link "
                    "to its completion-log entry:", findings.shapes(plan_text, read), clean)
    reporter.line()
