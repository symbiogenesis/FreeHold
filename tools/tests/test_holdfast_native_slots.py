# SPDX-License-Identifier: Apache-2.0
"""Q25iv evidence and mutations of the selected copy-service memory accesses."""

from collections.abc import Callable

from tests.harness import Case, ensure
from vos import holdfast_native_slots as slots
from vos.holdfast_native_execution import Node

INDEPENDENT_CASES = True


def _refuse(run: Callable[[], object], message: str) -> None:
    try:
        run()
    except ValueError as error:
        ensure(message in str(error), f"expected {message!r}, got {error}")
        return
    raise AssertionError(f"accepted {message}")


def _proof_identity() -> None:
    source, erased = "1" * 64, "2" * 64
    report = {
        "accepted": True, "scope": "stage0-schema2-copy-slot-replay", "production_admission": False,
        "source_sha256": source, "erased_ir_sha256": erased, "projection_sha256": slots._PROJECTION,
        "functions": list(slots._FUNCTIONS), "fragment": "Take: metadata reads through the reclamation guard",
        "theorems": list(slots._THEOREMS), "axioms": [],
    }
    ensure(slots.verify(report, source, erased, records=False)["slot_theorems"] == 11, "missing slot proofs")
    current = report | {
        "projection_sha256": slots._RECORD_PROJECTION, "functions": list(slots._RECORD_FUNCTIONS),
        "fragment": "Take reclamation guard and the Submit and Take metadata commits after payload copy",
        "theorems": list(slots._RECORD_THEOREMS),
    }

    def check(value: object) -> dict[str, object]:
        return slots.verify(value, source, erased, records=True)

    ensure(check(current)["slot_theorems"] == 33 and len(slots._RECORD_FUNCTIONS) == 13,
           "missing metadata or scalar proofs")
    _refuse(lambda: check(report), "inventory")
    _refuse(lambda: slots.verify(current, source, erased, records=False), "inventory")
    for key, value in (
        ("source_sha256", erased), ("erased_ir_sha256", source), ("projection_sha256", "3" * 64),
        ("theorems", list(slots._RECORD_THEOREMS[:-1])), ("functions", list(slots._RECORD_FUNCTIONS[:-1])),
        ("projection_sha256", slots._PROJECTION),
        ("fragment", "Take"), ("axioms", ["unproved"]), ("artifact_accepted", True),
    ):
        _refuse(lambda changed=current | {key: value}: check(changed), "inventory")
    for key, value in (("accepted", 1), ("production_admission", 0), ("production_admission", True)):
        _refuse(lambda changed=current | {key: value}: check(changed), "development evidence")
    _refuse(lambda: check(None), "development evidence")


def _stores_and_guard() -> None:
    def load(dest: str, index: int) -> Node:
        return {"op": "val_assign", "dst": dest,
                "expr": {"op": "mem_read", "cap": _var("metaView"), "index": _number(index)}}

    # Only the guard's loads and exit are needed to check the memory oracle.
    readers, state = load("readers", 13), load("state", 12)
    condition = {"op": "scalar_binary", "operator": "!=", "left": _var("readers"), "right": _number(0)}
    refusal = {"op": "ret", "loans_restored": True, "value": {"op": "const_bool", "literal": False}}
    guard = {"op": "branch", "cond": condition, "then": refusal, "else": {"op": "nop"}}
    statements = [{"op": "nop"}] * 11 + [readers, state, {"op": "val_assign", "dst": "tmp", "expr": _number(1)}, guard]
    width = _number(16)
    narrow = {"op": "cap_narrow", "cap": _var("meta"), "args": [_var("offset"), width],
              "bounds_checked": True, "widens_bounds": False}
    first = {"op": "mem_write", "cap": _var("sub"), "index": _number(12), "value": _var("code")}
    second = first | {"index": _number(13), "value": _var("readers")}
    stores = [{"op": "cap_move", "dst": "sub", "expr": narrow}, first, second]
    functions: dict[str, Node] = {
        "WriteSlotStateBytes": {
            "parameters": [{"name": name, "mode": "ref" if name == "meta" else "byval"}
                           for name in ("meta", "offset", "code", "readers")],
            "result_type": "Unit", "frame": {"body": {"op": "seq", "stmts": stores}},
        },
        "Take": {"frame": {"body": {"op": "seq", "stmts": statements}}},
    }
    ensure(slots.exercise(functions, records=False) == {"stores": 2, "short_spans": 2, "reclamation": 256, "unreadable": 1},
           "missing slot comparisons")
    mutations: tuple[tuple[Node, str, object, str], ...] = (
        (first, "value", _var("readers"), "store footprint"),
        (width, "literal", 15, "slice refusal"),
        (readers["expr"], "index", _number(12), "reader or state load"),
        (condition, "operator", "==", "reclamation guard"),
    )
    for target, field, value, reason in mutations:
        saved = target[field]
        target[field] = value
        _refuse(lambda: slots.exercise(functions, records=False), reason)
        target[field] = saved


def _var(name: str) -> Node:
    return {"op": "var", "name": name}


def _number(n: int) -> Node:
    return {"op": "const_nat", "literal": n}


def _binary(op: str, left: Node, right: Node) -> Node:
    return {"op": "scalar_binary", "operator": op, "left": left, "right": right}


def _function(names: tuple[str, ...], statements: list[Node]) -> Node:
    return {"parameters": [{"name": name, "mode": "ref" if name == "buf" else "byval"} for name in names],
            "result_type": "Unit", "frame": {"body": {"op": "seq", "stmts": statements}}}


def _words() -> dict[str, Node]:
    narrow = {"op": "cap_narrow", "cap": _var("buf"), "args": [_var("off"), _number(4)],
              "bounds_checked": True, "widens_bounds": False}
    move = {"op": "cap_move", "dst": "sub", "expr": narrow}
    writes: list[Node] = [move]
    result = _number(0)
    for i in range(4):
        byte = {"op": "scalar_intrinsic", "intrinsic": "ShiftRight", "target": _var("word"), "args": [_number(8 * i)]}
        writes.append({"op": "mem_write", "cap": _var("sub"), "index": _number(i),
                       "value": _binary("&", byte, _number(255))})
        load = {"op": "mem_read", "cap": _var("sub"), "index": _number(i)}
        result = _binary("|", result, byte | {"intrinsic": "ShiftLeft", "target": load})
    return {
        "WriteU32": _function(("buf", "off", "word"), writes),
        "ReadU32": _function(("buf", "off"), [move, {"op": "ret", "value": result, "loans_restored": True}]),
    }


def _short_or_denied_word() -> None:
    functions = _words()
    for write in (True, False):
        for short in (True, False):
            slots._word_refusal(functions, 1020, write=write, short=short)
    # A late bounds trap after three writes must fail even though the exception matches.
    body = functions["WriteU32"]["frame"]["body"]["stmts"]
    body[0]["expr"]["args"][1] = _number(3)
    _refuse(lambda: slots._word_refusal(functions, 0, write=True, short=True), "before refusal")
    body.clear()
    _refuse(lambda: slots._word_refusal(functions, 0, write=True, short=False), "missing metadata word refusal")


def _metadata_commit() -> None:
    def call(name: str, *args: Node) -> Node:
        return {"op": "call_static", "callee": name, "args": list(args)}

    def step(index: int, destination: str, value: int) -> Node:
        return {"op": "val_assign", "slot": index, "dst": destination, "expr": call("StepSlotTransition", _number(value))}

    def word(delta: int, value: Node) -> Node:
        off = _binary("+", _var("metaOff"), _number(delta))
        return {"op": "eval_stmt", "expr": call("WriteU32", _var("meta"), off, value)}

    def state(offset: int, value: Node) -> Node:
        return {"op": "mem_write", "cap": _var("buf"), "index": _binary("+", _var("off"), _number(offset)), "value": value}

    def store(name: str) -> Node:
        return {"op": "eval_stmt", "expr": call("state", _var("meta"), _var("metaOff"), _var(name))}

    submit: list[Node] = [{"op": "nop"}] * 17 + [
        {"op": "eval_stmt", "expr": {"op": "mem_copyprefix"}},
        word(0, _var("requestId")), word(4, _var("op")), word(8, _var("length")),
        step(1, "stSubmitted", 2), step(2, "stAccepted", 3), store("stAccepted"),
        {"op": "place_write", "place": "ring.Produced"},
    ]
    take: list[Node] = [{"op": "nop"}] * 15 + [
        {"op": "eval_stmt", "expr": call("CopyStagedPrefix")}, step(1, "stFree", 0),
        word(0, _number(0)), word(4, _number(0)), word(8, _number(0)), store("stFree"),
        {"op": "place_write", "place": "ring.Consumed"},
    ]
    functions = _words()
    functions["state"] = _function(("buf", "off", "code"), [state(12, _var("code")), state(13, _number(0))])
    functions["StepSlotTransition"] = _function(("to",), [{"op": "ret", "value": _var("to"), "loans_restored": True}])
    functions["Submit"] = _function((), submit)
    functions["Take"] = _function((), take)
    for fn, names in (("Submit", ("metaOff", "stSubmitted", "stAccepted")), ("Take", ("metaOff", "stFree"))):
        functions[fn]["frame"]["spill_slots"] = [
            {"name": name, "slot": i, "type": "SlotState" if i else "usize"} for i, name in enumerate(names)
        ]
    for offset in (0, 1008):
        slots._commit(functions, offset, submit=True)
        slots._commit(functions, offset, submit=False)
    mutations: tuple[tuple[bool, Node, str, object, str], ...] = (
        (True, submit[24], "place", "ring.Consumed", "commit boundary"),
        (False, take[15]["expr"], "callee", "WriteU32", "commit boundary"),
        (True, submit[22], "dst", "metaOff", "transition destinations"),
        (False, take[16], "slot", 0, "transition slot"),
        (True, submit[20]["expr"]["args"][1], "right", _number(4), "stores or frame"),
        (True, submit[23]["expr"]["args"][2], "name", "stSubmitted", "stores or frame"),
        (False, take[18]["expr"]["args"][2], "literal", 1, "stores or frame"),
        (False, functions["ReadU32"]["frame"]["body"]["stmts"][1], "value", _number(0), "readback"),
    )
    for publish, target, field, value, reason in mutations:
        saved = target[field]
        target[field] = value
        _refuse(lambda mode=publish: slots._commit(functions, 1008, submit=mode), reason)
        target[field] = saved


def cases() -> list[Case]:
    return [
        Case("holdfast-native-slots-proof-identity", _proof_identity),
        Case("holdfast-native-slots-store-and-reclamation", _stores_and_guard),
        Case("holdfast-native-slots-short-and-denied-word", _short_or_denied_word),
        Case("holdfast-native-slots-metadata-commit", _metadata_commit),
    ]
