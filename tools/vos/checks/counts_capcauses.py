# SPDX-License-Identifier: Apache-2.0
"""Check and regenerate the Sail adapter's capability exception section (`K-104`, via [vos/capcauses.py](../capcauses.py))."""

from typing import TYPE_CHECKING

from vos import capcauses

if TYPE_CHECKING:
    from . import Context


def _require_tracked(ctx: Context) -> None:
    for name in (capcauses.ADAPTER, *capcauses.OWNERS):
        if name not in ctx.corpus.tracked:
            raise capcauses.CauseError(f"the index does not carry {name}")


def cap_causes(ctx: Context) -> None:
    faults: list[str] = []
    try:
        _require_tracked(ctx)
        actual = (ctx.root / capcauses.ADAPTER).read_bytes().decode("utf-8")
        expected = capcauses.replace(actual, capcauses.emit(ctx.root))
        if actual != expected:
            if ctx.fix:
                ctx.fixed[capcauses.ADAPTER] = expected
                ctx.reporter.line(f"fixed: {capcauses.ADAPTER} generated capability exceptions")
            else:
                faults.append(f"{capcauses.ADAPTER}: generated exception section is stale; "
                              "run tools/run.py check --fix")
    except (capcauses.CauseError, OSError, UnicodeError) as exc:
        faults.append(str(exc))
    ctx.reporter.report("K-104", "stale or unreadable capability exception section(s):", faults,
                        "the adapter's exception section is regenerated from its Sail owners")
