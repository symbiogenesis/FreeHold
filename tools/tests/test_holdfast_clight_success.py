# SPDX-License-Identifier: Apache-2.0
"""Exercise the [Clight success reader](../vos/holdfast_clight_success.py#verify_success)."""

from tests.harness import Case, ensure
from tests.test_holdfast_clight_header import _fixture
from vos.holdfast_clight_success import _operations, _theorem_assumptions


def _payload_laws() -> None:
    _, _, _, dump = _fixture(extended=True)
    nodes = [
        "builtin - __vos_typed_63_16 void(*u8,u8) destination byte",
        "builtin 322 __vos_typed_63_17 u64(u64) counter",
        "builtin 347 __vos_typed_77_1 *struct#1(*struct#1) &payloadView",
        "builtin 348 __vos_typed_77_2 *struct#1(*struct#1) destination",
    ]
    rows = _operations("copy", nodes, dump.decode("ascii"))
    ensure([(row["token"], row["primitive"]) for row in rows] == [
        ("__vos_typed_63_17", "Move64"), ("__vos_typed_63_16", "Store8"),
        ("__vos_typed_77_2", "MoveCap"), ("__vos_typed_77_1", "FieldAddr"),
    ], "payload byte stores and local address laws differ")
    ensure(rows[1]["operation"] == {"name": "store", "payload_kind": "I32", "width": 1},
           "prefix copy needs a one-byte store")


def _publication_laws() -> None:
    _, _, _, dump = _fixture(extended=True)
    text = dump.decode("ascii")
    nodes = [
        "builtin - __vos_typed_94_143 void(*u64,u64) result count",
        "builtin 503 __vos_typed_94_147 *struct#1(*struct#1) field",
        "builtin - __vos_typed_94_154 void(*i32,i32) view writable",
    ]
    rows = _operations("publication", nodes, text)
    ensure([row["primitive"] for row in rows] == ["StoreWord", "Address", "StoreFlag"],
           "publication count, view address and permission use different rules")
    try:
        _operations("publication", [nodes[-1].replace("94_154", "94_999")], text)
    except ValueError as error:
        ensure("missing builtin" in str(error), "refusal should identify the absent builtin")
    else:
        raise AssertionError("accepted a publication builtin absent from the verified dump")


def _assumptions() -> None:
    publication = _theorem_assumptions("publication")
    ensure(not publication["observed_publication_ops"], "observer equality should be closed")
    ensure("compcert.common.Events.external_functions_sem" in publication["framing_to_success"],
           "successful return depends on the external call semantics")
    copy = _theorem_assumptions("copy")
    ensure(copy["copy_store_types"] == ["compcert.riscV.Archi.ptr64"], "wrong store type premise")
    ensure(copy["framing_to_publication"] == publication["framing_to_success"],
           "copy and publication depend on the same external semantics")


def cases() -> list[Case]:
    return [
        Case("Clight copy distinguishes descriptor addresses and byte stores", _payload_laws),
        Case("Clight publication binds count, view and permissions to printed builtins", _publication_laws),
        Case("Clight success records external semantics as a premise", _assumptions),
    ]
