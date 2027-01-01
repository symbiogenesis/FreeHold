# SPDX-License-Identifier: Apache-2.0
"""Changed Stage 0 relocation copies must fail even when the call graph is unchanged."""

from collections import Counter
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_native_ir as ir
from vos import holdfast_native_link as link


def _fixture(name: str) -> tuple[link.Routes, link.Row, link.Row]:
    if name == "first_slice":
        routes = {"PrepareAndValidatePacket": ["ComputePacketChecksum", "CopyPacketToDst"]}
    else:
        routes = {
            "StepSlotTransition": ["CanTransitionSlot"],
            "WriteU32": ["LowByte"] * 4,
            "HasLiveRequestId": ["DecodeSlotState", "ReadU32"],
            "CanSubmit": ["PayloadLimit", "HasLiveRequestId", "DecodeSlotState"],
            "Submit": ["CanSubmit", "DecodeSlotState", "StepSlotTransition", "SlotStateCode", "WriteSlotStateBytes",
                       "WriteU32", "WriteU32", "UsizeToU32", "WriteU32", "StepSlotTransition", "StepSlotTransition",
                       "SlotStateCode", "WriteSlotStateBytes"],
            "CanTake": ["DecodeSlotState", "ReadU32"],
            "Take": ["CanTake", "ReadU32", "ReadU32", "DecodeSlotState", "StepSlotTransition", "StepSlotTransition",
                     "CopyStagedPrefix", "StepSlotTransition", "WriteU32", "WriteU32", "WriteU32", "SlotStateCode",
                     "WriteSlotStateBytes"],
        }
    frames = {}
    functions = {}
    for fn in ir._CLIENTS[name][1]:
        calls = routes.get(fn, []) + (["SlotIndex"] if fn == "HasLiveRequestId" else [])
        frames[fn] = {"callees": dict(Counter(calls))}
        # Put an outer call first in the tree while its inner operand finishes first.
        sites = [{"op": "call_static", "callee": callee, "span": [0, i + 1]} for i, callee in enumerate(calls)]
        functions[fn] = {"frame": sites[::-1]}
    return routes, functions, frames


def _live(name: str) -> None:
    routes, functions, frames = _fixture(name)
    original = link._image(name, routes)
    observed = link.observe(name, functions, {"relocations": original})
    ensure(link.verify(name, observed, frames) == observed, "offline relocation check changed the routes")

    def refuse(changed: dict[str, Any]) -> None:
        try:
            link.observe(name, functions, {"relocations": changed})
        except ValueError as error:
            ensure("instruction or target" in str(error), str(error))
            return
        raise AssertionError("changed relocation was accepted")

    for field in ("ordinal", "address", "target", "dispatch_id", "word"):
        changed = deepcopy(original)
        changed["calls"][-1][field] ^= 4
        refuse(changed)
    for table in ("pushes", "pops", "adjustments"):
        changed = deepcopy(original)
        changed["control_frame"][table].pop()
        refuse(changed)
    if name == "first_slice":
        for position in (4, 16, -1):
            changed = deepcopy(original)
            changed["nested_text"][position] ^= 1
            refuse(changed)
    else:
        for table in ("low_byte", "write_u32"):
            for i, part in enumerate(original[table]):
                changed = deepcopy(original)
                segment = changed[table][i]
                if part["words"]:
                    segment["words"][-1] ^= 1
                else:
                    segment["address"] += 4
                refuse(changed)


def _retained() -> None:
    name = "copy_service"
    routes, functions, frames = _fixture(name)
    observation = link.observe(name, functions, {"relocations": link._image(name, routes)})
    for field in ("static_calls", "targets", "relocations_sha256", "frames"):
        copy = deepcopy(observation)
        altered = deepcopy(frames)
        if field == "static_calls":
            copy[field] += 1
        elif field == "targets":
            copy[field]["CanSubmit"].reverse()
        elif field == "frames":
            altered["WriteU32"]["callees"]["LowByte"] -= 1
        else:
            copy[field] = "0" * 64
        try:
            link.verify(name, copy, altered)
        except ValueError:
            continue
        raise AssertionError(f"accepted changed relocation {field}")


def cases() -> list[Case]:
    return [
        Case("native-link-nested", lambda: _live("first_slice")),
        Case("native-link-writer", lambda: _live("copy_service")),
        Case("native-link-retained", _retained),
    ]
