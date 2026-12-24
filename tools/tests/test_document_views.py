# SPDX-License-Identifier: Apache-2.0
"""Distinguish live view citations, declarations and repairs from displayed examples."""

from tests.harness import Case, ensure, sandbox_tree
from vos import corpus
from vos.checks import Context, views
from vos.register import (
    ABSENCE_CONTRACT,
    COVERAGE_MATRIX,
    CROWN_JEWELS,
    ISA_PROFILE,
    REGISTER,
    read_artifacts,
    read_register,
)
from vos.report import Reporter

_REGISTER = """\
| `CJ-T` | Apex |
| `CJ-TAL-SOUND` | Soundness |

**R-01-001** MUST: a crown-jewel spec.
· Accept: fixture.
· Trace: CJ-T
"""

_INVENTORY = """\
| 1 | Statement | `CJ-TAL-SOUND` | R-01-001 | authored |
| `CJ-T` | Theorem | row 1 |

~~~
| 2 | Example | `CJ-T` | R-01-001 | not authored |
| `CJ-T` | Example | row 2 |
~~~
"""


def _views(files: dict[str, str], *, fix: bool = False) -> Context:
    with sandbox_tree({REGISTER: _REGISTER, **files}) as root:
        docs = corpus.load(root)
        ctx = Context(root, docs, read_register(docs), read_artifacts(docs), Reporter(), fix=fix)
        views.run(ctx)
        return ctx


def _citations() -> None:
    example = ("`CJ-TAL-SOUND`, XCJ-T, CJ-T2, CJ-T_suffix.\n\n"
               "~~~\nCJ-T R-01-001\n~~~\n")
    missing = _views({CROWN_JEWELS: example})
    for rule in ("K-14", "K-17"):
        ensure(any(f"FAIL {rule}: 1 " in line for line in missing.reporter.out),
               f"{rule} must ignore fenced citations and identifier prefixes: {missing.reporter.out}")
    present = _views({CROWN_JEWELS: example + "(CJ-T), R-01-001.\n"})
    for rule in ("K-14", "K-17"):
        ensure(any(f"ok {rule}:" in line for line in present.reporter.out),
               f"{rule} must accept complete citations: {present.reporter.out}")


def _companion_rows() -> None:
    ctx = _views({
        ABSENCE_CONTRACT: "| **A-01** | real |\n~~~\n| **A-02** | example |\n~~~\n",
        ISA_PROFILE: ("### 5.1 Bank\n~~~\n## 6. Example\n| `hidden` | sample |\n~~~\n"
                      "| `real` | R-01-001 |\n## 6. Excluded\n"
                      "~~~\n| demo | sample |\n~~~\n| real | item |\n"),
    })
    ensure(ctx.artifacts.absence_ids == ["A-01"], "a displayed absence cannot require a binding")
    ensure(ctx.artifacts.csr_rows == {"5.1": ["| `real` | R-01-001 |"]},
           "a fenced heading cannot end the active CSR section")
    ensure(ctx.artifacts.exclusion_rows == ["| real | item |"], "only live exclusions count")


def _matrix_repair() -> None:
    body = ("| `B-01` | Boundary |\n| `P-1` | Property |\n"
            "~~~\nThe modes are **example** where shown.\n"
            "| `B-02` | Example |\n| `P-2` | Example |\n"
            "| `B-01` | `P-1` | example | example | R-01-001 | partial |\n~~~\n"
            "The modes are **proved** where established.\n")
    cell = "| `B-01` | `P-1` | live | proved | R-01-001 | partial |  \n"
    missing = _views({CROWN_JEWELS: _INVENTORY, COVERAGE_MATRIX: body})
    ensure(any("B-01 by P-1 has no cell" in line for line in missing.reporter.out),
           "a fenced cell cannot fill a missing boundary and property pair")
    for newline in ("\n", "\r\n"):
        raw = (body + cell).replace("\n", newline)
        ctx = _views({CROWN_JEWELS: _INVENTORY, COVERAGE_MATRIX: raw}, fix=True)
        ensure(ctx.artifacts.coverage_boundaries == ["B-01"]
               and ctx.artifacts.coverage_properties == ["P-1"]
               and not ctx.artifacts.duplicate_cell_findings,
               "fenced examples cannot expand or duplicate the matrix")
        ensure(len(ctx.artifacts.cj_rows) == 1 and ctx.shared["cm_theorem_premises"] == 1,
               "only live specifications and theorem premises determine the standing")
        ensure(any("ok K-74:" in line for line in ctx.reporter.out),
               "a fenced discharge vocabulary cannot override the live vocabulary")
        expected = (body + cell.replace("partial", "authored")).replace("\n", newline)
        ensure(ctx.fixed.get(COVERAGE_MATRIX) == expected,
               "repair must preserve example bytes, trailing spaces and line endings")


def cases() -> list[Case]:
    return [
        Case("complete-view-citations", _citations),
        Case("companion-rows", _companion_rows),
        Case("matrix-repair", _matrix_repair),
    ]
