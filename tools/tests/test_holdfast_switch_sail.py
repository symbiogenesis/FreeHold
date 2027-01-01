# SPDX-License-Identifier: Apache-2.0
"""Compare switch predictions to the Sail runs and check altered transfers with the same host exit."""

from unittest.mock import patch

from tests.harness import Case, ensure
from vos import holdfast_packet_history, holdfast_packet_placement, holdfast_switch_sail, receipts
from vos.holdfast_packet_switch import Switch

_SAIL = {
    "even": "dbb174a8287fc47a2c02a74e7cd98c6e0947d015125b3f6481ab5f236fac3b13",
    "odd": "e12d94bb6a3d3ae0106fe60e4bc8dbefb7f9bc1a687648b1c817ac163bc1ed05",
    "sentry": "c6789abec82a12d9d9585c911dc57427cc0efc83fd6fe39f03794cae91b7fec3",
}


def _traces() -> None:
    ensure(_SAIL.keys() == holdfast_switch_sail._MASKS.keys(), "missing switch mask")
    for case, digest in _SAIL.items():
        _, records = holdfast_switch_sail._predict(case)
        ensure(receipts.digest_bytes("\n".join(records).encode("ascii")) == digest, "switch differs from Sail")
        reads = [line for line in records if line.startswith("R ")]
        ensure(len(reads) == 62 and reads[30:] == [
            f"R {holdfast_switch_sail._BASE + offset:016X} 8 0 0000000000000000" for offset in range(0, 256, 8)
        ], "switch did not read back the complete cleared window")
        tagged = next(line for line in reads if " 8 1 " in line)
        for before, after in (
            (tagged, tagged.replace(" 8 1 ", " 8 0 ")),
            (reads[1], reads[0]),
            ("X 31 0 0000000000000000", "X 30 0 0000000000000000"),
            (reads[-1], reads[-1][:-1] + "1"),
        ):
            changed = records.copy()
            changed[records.index(before)] = after
            try:
                holdfast_packet_placement._match_records(changed, records)
            except ValueError:
                continue
            raise AssertionError(f"accepted altered switch trace at {before}")


def _blocks() -> None:
    for fault, diagnostic in (
        ("wrong slot", "restoration"), ("scalar reload", "restoration"),
        ("partial clear", "register clear"), ("short scrub", "erased window"),
    ):
        block = Switch(holdfast_packet_history.Decoder(), holdfast_switch_sail._BASE)
        if fault == "wrong slot":
            block.load[1] = ("ld", [1, 16, 31]), ("lc", [1, 16, 31])
        elif fault == "scalar reload":
            block.load[1] = (block.load[1][0], block.load[1][0])
        elif fault == "partial clear":
            block.clear.pop(0)
        else:
            block.scrub.pop()
        with patch("vos.holdfast_packet_switch.Switch", return_value=block):
            try:
                holdfast_switch_sail._predict("sentry")
            except ValueError as error:
                ensure(diagnostic in str(error), str(error))
                continue
            raise AssertionError(f"accepted {fault} in the packet switch")


def cases() -> list[Case]:
    return [Case("switch-sail-traces-and-readback", _traces), Case("switch-sail-block-controls", _blocks)]
