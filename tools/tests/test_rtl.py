# SPDX-License-Identifier: Apache-2.0
"""Check complete synthesis bindings and their configuration literals under K-76."""

from tests.harness import Case, ensure, sandbox_tree
from vos import corpus, provenance
from vos.checks import Context, views
from vos.register import ABSENCE_CONTRACT, Register, read_artifacts
from vos.report import Reporter

_RECORD = """\
# The Synthesis-Configuration Provenance Record

## 1. How to read this

Prose that mentions `Thing = 3` and must not be read as a row.

## 2. The absences the contract enumerates

| Absence | Structure | Binding | Elaborated result |
| --- | --- | --- | --- |
| A-01 | Something | n/a: the core never had one | none elaborates |
| A-04 | A predictor | `BHTEntries = 0` | `bht` absent |
| A-14 | A walker | `MmuPresent = 0`, `RVS = 0` | four modules absent |
| A-99 | Bound to nothing | it just is not there | none |

Prose after the table, with a stray | pipe that is not a row.

~~~
| A-88 | A display example | `RVS = 0` | none |
~~~

## 3. The profile's ISA-visible removals, and the parameters that take them

| Removal | Binding | Elaborated result |
| --- | --- | --- |
| The `C` extension | `RVC = 0` | `compressed_decoder` absent |

## 4. What no parameter reaches

More prose.
"""

_CONFIG = """\
package cva6_config_pkg;
  localparam config_pkg::cva6_user_cfg_t cva6_cfg = '{
      BHTEntries: unsigned'(0),
      MmuPresent: bit'(0),
      RVS: bit'(1),
      RVC: bit'(0)
  };
endpackage
"""


def _tables_found() -> None:
    with sandbox_tree({provenance.RECORD: _RECORD}) as root:
        record = provenance.read(root)
    ensure(record.present, "a record that is on disk must read as present")
    ensure([r.subject for r in record.absences] == ["A-01", "A-04", "A-14", "A-99"],
           f"the absence table read back as {[r.subject for r in record.absences]}")
    ensure([r.subject for r in record.removals] == ["The `C` extension"],
           f"the removal table read back as {[r.subject for r in record.removals]}")


def _binding_forms_told_apart() -> None:
    with sandbox_tree({provenance.RECORD: _RECORD}) as root:
        record = provenance.read(root)
    by_id = {row.subject: row for row in record.absences}
    ensure(by_id["A-01"].is_na and by_id["A-01"].is_bound,
           "an `n/a` cell with a ground is bound and carries no setting")
    ensure(by_id["A-04"].settings == (("BHTEntries", "0"),),
           f"one setting read back as {by_id['A-04'].settings!r}")
    ensure(by_id["A-14"].settings == (("MmuPresent", "0"), ("RVS", "0")),
           f"two settings read back as {by_id['A-14'].settings!r}")
    # The edge the whole grammar exists for: a cell that binds nothing and states no
    # ground must be unbound, not an empty list of settings that reads as satisfied.
    ensure(not by_id["A-99"].is_bound,
           "a cell that is neither a setting nor `n/a` must read as unbound")


def _identifiers_selected() -> None:
    with sandbox_tree({provenance.RECORD: _RECORD}) as root:
        record = provenance.read(root)
    ensure(provenance.stated_ids(record) == ("A-01", "A-04", "A-14", "A-99"),
           f"the identifiers read back as {provenance.stated_ids(record)!r}")
    # A removal row's subject is prose rather than an identifier, so it must not join
    # the set K-76 holds against the contract's own enumeration.
    ensure(all(not s.startswith("The") for s in provenance.stated_ids(record)),
           "a removal row's subject is not an absence identifier")


def _whole_binding_required() -> None:
    invalid = ("", "n/a", "n/a:", "n/a,", "n/anything", "n/a: `RVS = 0`",
               "`RVS = bad`", "`RVS = 1'`", "`RVS = 0`,", "`RVS = 0` and more",
               "`MmuPresent = 0`, `RVS = bad`", "RVS = 0, `MmuPresent = 0`")
    valid = ("n/a, as above", "n/a **authoring work**", "`MmuPresent=0`, `RVS = 0`")
    lines = [f"| A-{i} | fixture | {text} | none |"
             for i, text in enumerate((*invalid, *valid))]
    with sandbox_tree({provenance.RECORD: _RECORD.replace(
            "| A-99 | Bound to nothing | it just is not there | none |", "\n".join(lines))}) as root:
        rows = provenance.read(root).absences[3:]
    ensure([row.binding_text for row in rows if not row.is_bound] == list(invalid),
           f"only complete settings or a grounded n/a may bind: {rows!r}")
    ensure([row.binding_text for row in rows if row.is_bound] == list(valid),
           "valid settings and the record's rationale forms must still bind")


def _config_values_read() -> None:
    fields = provenance.config_literals(_CONFIG + """
        Count: int'(1_024), // A-14
        Plain: 0, /* 2 */
        /* Example:
        Hidden: bit'(1),
        */
        Expression: !bit'(0),
        Identifier: NO_CACHE_0,
        RVC: bit'(0)
    """)
    ensure(fields == {"BHTEntries": "0", "MmuPresent": "0", "RVS": "1", "RVC": None,
                      "Count": "1024", "Plain": "0", "Expression": None, "Identifier": None},
           f"only a unique literal can supply a binding: {fields!r}")


def _binding_findings() -> None:
    contract = ("A prose mention of **A-88**.\n\n"
                + "".join(f"| **{name}** | fixture |\n" for name in ("A-01", "A-04", "A-14", "A-99")))
    files = {ABSENCE_CONTRACT: contract, provenance.CONFIG: _CONFIG,
             provenance.RECORD: _RECORD.replace("it just is not there", "`Bad = value`")}
    with sandbox_tree(files) as root:
        docs = corpus.load(root)
        ctx = Context(root, docs, Register(), read_artifacts(docs), Reporter())
        gaps = views._provenance(ctx)
    ensure(len(gaps) == 2 and "A-99" in gaps[0] and "A-14 binds `RVS = 0`" in gaps[1],
           f"a malformed binding must leave the other rows checked: {gaps!r}")


def _absent_record_reported() -> None:
    with sandbox_tree({"README.md": "nothing here\n"}) as root:
        record = provenance.read(root)
    ensure(not record.present, "a record that is not on disk must read as absent")
    ensure(record.rows == (), "an absent record carries no rows to pass over")


def cases() -> list[Case]:
    return [
        Case("tables-found-by-heading", _tables_found),
        Case("binding-forms-told-apart", _binding_forms_told_apart),
        Case("whole-binding-required", _whole_binding_required),
        Case("identifiers-selected", _identifiers_selected),
        Case("config-values-read", _config_values_read),
        Case("binding-findings", _binding_findings),
        Case("absent-record-reported", _absent_record_reported),
    ]
