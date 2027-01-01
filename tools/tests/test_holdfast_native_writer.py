# SPDX-License-Identifier: Apache-2.0
"""Compare the writer and nested call with original Sail effects and changed copies."""

from copy import deepcopy

from tests.harness import Case, ensure
from vos import holdfast_native_link, holdfast_native_writer, holdfast_packet_placement, receipts

_SAIL = {
    0: "df0c5cd65680378c23ed02c18bce80175b9a33243e8f554396eca54c242b7dff",
    0x0180FF7E: "cddc2c37c948b35724fefff8e22a3cfd91fd4737bcea7923ffc646062c6c1c43",
    0xFFFFFFFF: "ecadd61f945028be820548bdbf0db2e1a9f7c354c7526a4da176f44eb64f3760",
}
_NESTED_SAIL = "65fe1d4ace92784a2a8b70b8349bda72400031bcff1ebab40ae0c4f221e6b622"


def _writer() -> None:
    parts = holdfast_native_link._image("copy_service", {"WriteU32": ["LowByte"] * 4})["write_u32"]
    ensure(tuple(_SAIL) == holdfast_native_writer._VALUES, "writer cases differ from the Sail comparison")
    for value, digest in _SAIL.items():
        _, records = holdfast_native_writer._predict(parts, value)
        ensure(receipts.digest_bytes("\n".join(records).encode("ascii")) == digest, "writer effects differ from Sail")
        tagged = next(i for i, line in enumerate(records) if line.startswith("W ") and " 8 1 " in line)
        changed = records.copy()
        changed[tagged] = records[tagged].replace(" 8 1 ", " 8 0 ")
        try:
            holdfast_packet_placement._match_records(changed, records)
        except ValueError:
            continue
        raise AssertionError("writer accepted a lost stack tag")


def _changes() -> None:
    parts = holdfast_native_link._image("copy_service", {"WriteU32": ["LowByte"] * 4})["write_u32"]
    for original, reason in (
        (holdfast_native_link._word("sb", 5, 2, 7), "stores"),
        (holdfast_native_link._word("sd", 0, 0, 2), "uncleared"),
    ):
        changed = deepcopy(parts)
        block = next(p["words"] for p in reversed(changed) if original in p["words"])
        block[block.index(original)] = holdfast_native_link._word("addi", 0, 0, 0)
        try:
            holdfast_native_writer._predict(changed, 0x0180FF7E)
        except ValueError as error:
            ensure(reason in str(error), str(error))
            continue
        raise AssertionError(f"writer accepted a missing operation for {reason}")


def _nested() -> None:
    words = holdfast_native_link._nested()
    _, records, digest = holdfast_native_writer._predict_nested(words)
    ensure(digest == _NESTED_SAIL, "nested call effects differ from Sail")
    # Lose the tag on just the saved return link, keeping its bits and every other effect.
    link = next(line.split()[-1] for line in records if line.startswith("X 1 1 "))
    changed = records.copy()
    save = next(i for i, line in enumerate(records) if line.startswith("W ") and line.endswith(f" 8 1 {link}"))
    changed[save] = records[save].replace(" 8 1 ", " 8 0 ")
    try:
        holdfast_packet_placement._match_records(changed, records)
    except ValueError:
        return
    raise AssertionError("nested call accepted a lost return tag")


def _nested_changes() -> None:
    words = holdfast_native_link._nested()
    nop = holdfast_native_link._word("addi", 0, 0, 0)
    for index, replacement, reason in (
        (16, holdfast_native_link._word("cjal", 1, 24), "path"),
        (19, holdfast_native_link._word("lc", 1, 40, 2), "link"),
        (17, holdfast_native_link._word("cincoffsetimm", 2, 2, -32), "stack depth"),
        (18, nop, "frame cursor"),
        (25, holdfast_native_link._word("ld", 9, 0, 2), "returned pointer"),
        (6, nop, "restoration"),
        *((i, nop, "uncleared") for i in (8, 9, 20, 21, 26)),
    ):
        changed = words.copy()
        changed[index] = replacement
        try:
            holdfast_native_writer._predict_nested(changed)
        except ValueError as error:
            ensure(reason in str(error), str(error))
            continue
        raise AssertionError(f"nested call accepted changed word {index} for {reason}")


def cases() -> list[Case]:
    return [Case("writer-sail-effects", _writer), Case("writer-stores-and-scrubs", _changes),
            Case("nested-sail-effects", _nested), Case("nested-links-and-scrubs", _nested_changes)]
