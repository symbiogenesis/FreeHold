# SPDX-License-Identifier: Apache-2.0
"""Compare linked writer execution with original Sail effects and changed writer copies."""

from copy import deepcopy

from tests.harness import Case, ensure
from vos import holdfast_native_link, holdfast_native_writer, holdfast_packet_placement, receipts

_SAIL = {
    0: "df0c5cd65680378c23ed02c18bce80175b9a33243e8f554396eca54c242b7dff",
    0x0180FF7E: "cddc2c37c948b35724fefff8e22a3cfd91fd4737bcea7923ffc646062c6c1c43",
    0xFFFFFFFF: "ecadd61f945028be820548bdbf0db2e1a9f7c354c7526a4da176f44eb64f3760",
}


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


def cases() -> list[Case]:
    return [Case("writer-sail-effects", _writer), Case("writer-stores-and-scrubs", _changes)]
