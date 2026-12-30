# SPDX-License-Identifier: Apache-2.0
"""Compare the [co-read ledger](../../co-read.json) with
[current digests](../coread.py#current) for K-61.

Only a [joint review](../../../AGENTS.md#before-editing-a-document)
can resolve changed entries or prose.
"""

from typing import TYPE_CHECKING

from vos import coread

if TYPE_CHECKING:
    from . import Context

HEADING = "=== coread: every entry and its prose, read together as they now stand ==="


def run(ctx: Context) -> None:
    reporter = ctx.reporter
    reporter.line(HEADING)

    try:
        ledger = coread.read_ledger(ctx.root, strict=True)
    except (OSError, ValueError) as error:
        reporter.report("K-61", "unreadable co-read ledger:", [f"{coread.LEDGER}: {error}"])
        reporter.line()
        return
    live = coread.current(ctx.corpus, ctx.requirements)
    empty = coread.digest("")

    findings: list[str] = []
    for ident, (prose, entry) in live.items():
        # A pair whose prose side is empty would agree with every other empty one
        # forever, so the rule would read a populated ledger and have stopped deciding
        # anything about these entries. Reported instead, as the absence it is.
        if prose == empty:
            findings.append(
                f"{ident} reaches no prose: its trace resolves, and there is no text "
                f"under the bookmark for the entry to be read against"
            )
            continue

        was = ledger.get(ident)
        if was is None:
            findings.append(
                f"{ident} is in no ledger row: the entry and the prose it cites have "
                f"not been recorded as read together"
            )
            continue

        moved = [side for side, now, before in
                 (("the prose behind it", prose, was[0]), ("the entry", entry, was[1]))
                 if now != before]
        if moved:
            findings.append(
                f"{ident}: {' and '.join(moved)} changed since the pair was last read; "
                f"read the two against each other and record it with "
                f"`python tools/run.py coread --bless {ident}`"
            )

    findings += [
        f"{ident} has a ledger row and is no requirement the register declares; a "
        f"recorded co-read of a retired entry is a reading nothing is owed"
        for ident in sorted(ledger)
        if ident not in live
    ]

    reporter.report("K-61", "requirement(s) owed a reading against their prose:", findings,
                    f"all {len(live)} entries and the prose they cite were last read "
                    f"together as they now stand")
    reporter.line()
