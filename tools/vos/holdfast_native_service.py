# SPDX-License-Identifier: Apache-2.0
"""Connect the service proof's static dispatch table to the executed copy-service frames."""

import json
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any, Final

from vos.receipts import digest_bytes

PROJECTION: Final = "2cd42d0596272fc1fd15505258a9e72d53c44753e395190081e782ca0add5cf1"
_CALLS: Final = "5a0462bc7b8a9eae3233bba339a679adff10a2a5aa8eca9151f834c302ce5593"
_SCALARS: Final = (
    "CanTransitionSlot", "StepSlotTransition", "DecodeSlotState", "RingOccupancy", "LowByte",
    "SlotIndex", "PayloadLimit", "SlotStateCode", "UsizeToU32",
)
FUNCTIONS: Final = (
    *_SCALARS, "ReadU32", "WriteU32", "WriteSlotStateBytes", "HasLiveRequestId", "CanSubmit", "CanTake",
    "CopyStagedPrefix", "Submit", "Take", "InitGeneration",
)
# ViewValid has its own frame certificate outside the service dispatch graph.
FRAME_FUNCTIONS: Final = (*_SCALARS, "ViewValid", *FUNCTIONS[len(_SCALARS):])
HISTORY: Final = (
    "reconstruct", "submit_preserves", "take_preserves", "empty_ring", "projection_exact",
    "successive_calls", "wrapped_history",
)
UNITS: Final = {
    "native_service": (
        "scan_execution", "scan_membership", "scan_wrapped", "service_round_trip", "service_refusals",
        "generation_execution", "generation_exits", "service_counter_wrap",
    ),
    "native_service_guards": (
        "can_take", "can_submit", "submission_law", "retrieval_law", "submit_refused", "take_refused",
    ),
    "native_service_copy": ("transfer",),
    "native_service_execution": ("take_success", "submit_success"),
    "native_service_queue": ("submit_queue", "take_queue", "staged_round_trip"),
}


def _check_calls(graph: Mapping[str, object]) -> None:
    # The same digest binds caller, callee and multiplicity on each side.
    encoded = json.dumps(graph, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if digest_bytes(encoded) != _CALLS:
        raise ValueError("service static calls differ from the reviewed projection")


def verify_frames(frames: Mapping[str, Any]) -> None:
    """Require the exact scope of the proof on the independently observed call graph."""
    reached: set[str] = set()
    pending = {"Submit", "Take", "InitGeneration"}
    while pending:
        name = pending.pop()
        reached.add(name)
        pending.update(frames[name]["callees"].keys() - reached)
    if reached != set(FUNCTIONS):
        raise ValueError("service proof does not cover the reachable functions")
    _check_calls({name: frames[name]["callees"] for name in reached})


def mask_reuse(calls: Mapping[str, Mapping[str, int]]) -> dict[str, bool]:
    """A changed SlotIndex body invalidates the provider and the callers that inlined it."""
    if calls.keys() != set(FRAME_FUNCTIONS) or calls["ViewValid"] != {"RingOccupancy": 1}:
        raise ValueError("incomplete service reuse graph")
    return {name: name != "SlotIndex" and "SlotIndex" not in targets for name, targets in calls.items()}


def verify_projection(projection: bytes, slots: bytes, *, reuse: Mapping[str, object] | None = None) -> None:
    """Read the exact projected call indices and result registers before leaving native storage."""
    if not slots or not projection.startswith(slots + b"\n"):
        raise ValueError("service proof embeds a different slot projection")
    definitions, marker, table = projection.decode("ascii").partition(
        "Definition service_calls : FuncEnv := fun id => match id with\n",
    )
    if not marker:
        raise ValueError("missing service call table")
    lines = definitions.splitlines()
    calls: dict[str, Counter[str]] = {}
    for index, name in enumerate(FUNCTIONS):
        prefix, result = ("emitted", 6) if name in _SCALARS else ("service", 22)
        dispatch = f"| {index} => ([], {prefix}_{name}, {result})\n"
        if not table.startswith(dispatch):
            raise ValueError(f"service dispatch mismatch at {name}")
        table = table[len(dispatch):]
        # The loop body lives in its own definition. Other lines in the
        # slot prefix can use different dispatch tables for isolated proofs.
        labels = [f"{prefix}_{name}"]
        if name == "HasLiveRequestId":
            labels.append("scan_step")
        calls[name] = Counter()
        for label in labels:
            bodies = [line for line in lines if line.startswith(f"Definition {label} ")]
            if len(bodies) != 1:
                raise ValueError(f"missing or repeated service definition {label}")
            for target in re.findall(r"\bIRCall ([0-9]+) ", bodies[0]):
                if int(target) >= len(FUNCTIONS):
                    raise ValueError("unknown service dispatch index")
                calls[name][FUNCTIONS[int(target)]] += 1
    if table != "| _ => ([], IRUnknownOp id, 0)\nend.\n":
        raise ValueError("unexpected service dispatch fallback")
    _check_calls(calls)
    if reuse is not None:
        # The independent ViewValid frame sits outside the dispatcher.
        view = [line for line in lines if line.startswith("Definition emitted_ViewValid ")]
        if len(view) != 1 or re.findall(r"\bIRCall ([0-9]+) ", view[0]) != [str(FUNCTIONS.index("RingOccupancy"))]:
            raise ValueError("invalid ViewValid projection for service reuse")
        calls["ViewValid"] = Counter({"RingOccupancy": 1})
        expected = mask_reuse(calls)
        if reuse.keys() != expected.keys() or any(reuse[fn] is not decision for fn, decision in expected.items()):
            raise ValueError("projected service reuse after SlotIndex mask change differs")
