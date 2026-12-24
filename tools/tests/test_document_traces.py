# SPDX-License-Identifier: Apache-2.0
"""Check target presence, declaration and written-out prose bookmarks independently."""

from pathlib import Path

from tests.harness import Case, ensure
from vos import corpus
from vos.checks import Context, names, traces
from vos.register import REGISTER, read_artifacts, read_register
from vos.report import Reporter


def _check(trace: str) -> Reporter:
    register = ("| `CJ-T` | Apex |\n\n**R-01-001** MUST: fixture.\n"
                f"· Accept: fixture.\n{trace}\n")
    prose = ('## 1. Scope\n\nClaim. <a id="r-01-001"></a>\n\n'
             'Other claim. <a id="related"></a>\n')
    docs = [corpus.from_text(register, REGISTER), corpus.from_text(prose, corpus.PROSE)]
    tree = corpus.Corpus(Path(), docs, {}, [REGISTER, corpus.PROSE])
    ctx = Context(tree.root, tree, read_register(tree), read_artifacts(tree), Reporter())
    traces.run(ctx)
    names.run(ctx)
    return ctx.reporter


def _target_presence() -> None:
    for trace in ("", "· Trace: ", "· Trace: [§1](spec.md#related)",
                  "· Trace: XCJ-T, CJ-T2, CJ-T_suffix"):
        rep = _check(trace)
        ensure(rep.findings == 1 and any("FAIL K-05:" in line for line in rep.out),
               f"a trace lacking a complete target must fail K-05: {trace!r}, {rep.out!r}")
    unknown = _check("· Trace: CJ-UNKNOWN")
    ensure(unknown.findings == 1 and any("FAIL K-11:" in line for line in unknown.out),
           "K-11 resolves a syntactically complete target against the declaration table")
    ensure(_check("· Trace: CJ-T").findings == 0, "a valid target can derive its bookmark")


def _explicit_bookmarks() -> None:
    valid = "· Trace: CJ-T · [§1](spec.md#related)"
    ensure(_check(valid).findings == 0, "an explicit live bookmark must resolve")
    for fragment, reason in (("missing", "missing from the prose"), ("1-scope", "heading")):
        rep = _check(f"{valid} · [§1](spec.md#{fragment})")
        ensure(rep.findings == 1 and any("FAIL K-01:" in line for line in rep.out)
               and any(f"#{fragment}" in line and reason in line for line in rep.out),
               f"each explicit link needs a live bookmark: {rep.out!r}")


def cases() -> list[Case]:
    return [
        Case("trace-target-presence", _target_presence),
        Case("explicit-bookmarks", _explicit_bookmarks),
    ]
