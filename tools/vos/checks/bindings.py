# SPDX-License-Identifier: Apache-2.0
"""Compare the [field bindings](../../../docs/assurance/field-bindings.md) with
the [apex theorem](../../../proofs/ApexTheorem.v#Vocabulary) for K-42 through K-44.

Each Prop field of Vocabulary needs one row in declaration order. The
[parser](../apex.py) must account for the whole record and identify each
field's consumers. Pending instantiations use `none yet`.
"""

import re
from typing import TYPE_CHECKING

from vos import apex, fieldbindings
from vos.fieldbindings import BINDINGS

if TYPE_CHECKING:
    from . import Context

HEADING = "=== bindings: the apex statement's fields against the view that binds them ==="

_LINK_RE = re.compile(r"\]\([^)]+\)")


def run(ctx: Context) -> None:
    reporter, corpus = ctx.reporter, ctx.corpus
    reporter.line(HEADING)

    apex_path = ctx.root / apex.APEX
    missing = []
    if not apex_path.exists():
        missing.append(f"{apex.APEX} is not in the repository")
    if BINDINGS not in corpus:
        missing.append(f"{BINDINGS} is not in the repository")
    if missing:
        reporter.report("K-42", "missing artifact(s):", missing)
        ctx.shared.update(apex=None, row_order=[])
        reporter.line()
        return

    # Shared parse used by both this check and [vos/cli/blast.py](../cli/blast.py).
    record = apex.read(apex_path)

    # Shared table parse from [vos/fieldbindings.py](../fieldbindings.py).
    raw = corpus.by_name[BINDINGS].raw
    table = fieldbindings.rows(raw)
    by_field = {row.field: row for row in table}
    row_order = [row.field for row in table]

    # Report any unparsed declarations from `ApexTheorem.v` before checking row
    # correspondence so a narrowed parse cannot pass silently.
    problems = list(record.unread)
    problems += [f"the row '{line}' is too narrow to carry the view's cells"
                 for line in fieldbindings.malformed(raw)]
    problems += [f"{f} has no row" for f in record.fields if f not in by_field]
    problems += [f"{f} is no Prop field of the record" for f in row_order
                 if f not in record.field_set]
    if not problems and row_order != record.fields:
        problems.append("the rows are not in the record's declaration order")
    reporter.report("K-42", "field row(s) disagreeing with the record:", problems,
                    f"the view carries the record's {len(record.fields)} Prop fields, in "
                    f"declaration order; the record makes {record.declarations} declarations "
                    "and this run read them all")

    wrong = []
    for f in row_order:
        if f not in record.field_set:
            continue
        stated = by_field[f].consumers.replace("`", "")
        computed = ", ".join(sorted(record.consumers[f])) or "none"
        if stated != computed:
            wrong.append(f"{f}: the view says '{stated}', the statement gives '{computed}'")
    reporter.report("K-43", "consumer cell(s) disagreeing with the statement:", wrong,
                    "every consumer cell restates the statement exactly")

    bad = []
    for f in row_order:
        if f not in record.field_set:
            continue
        cell = by_field[f].instantiated_by
        if cell != "none yet" and not _LINK_RE.search(cell):
            bad.append(f"{f}: '{cell}' is neither 'none yet' nor a link to the "
                       "instantiating artifact")
    reporter.report("K-44", "instantiation cell(s) in no readable form:", bad,
                    "every instantiation cell is 'none yet' or a link the links group resolves")

    ctx.shared.update(apex=record, row_order=row_order)
    reporter.line()
