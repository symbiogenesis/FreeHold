# SPDX-License-Identifier: Apache-2.0
"""Synthetic controls for the bounded Stage 0 copy-service interpreter."""

from collections.abc import Callable

from tests.harness import Case, ensure
from vos import holdfast_native_execution as execution
from vos.holdfast_native_execution import Machine, Node, PolicyRefusalError, Ref, Span

INDEPENDENT_CASES = True


def _reject(action: Callable[[], object], reason: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason!r}, got {error}")
    else:
        raise AssertionError(f"accepted invalid Stage 0 execution: {reason}")


def _literal(value: int) -> Node:
    return {"op": "const_nat", "literal": value}


def _var(name: str) -> Node:
    return {"op": "var", "name": name}


def _ret(value: Node) -> Node:
    return {"op": "ret", "value": value, "loans_restored": True}


def _arm(ctor: str, value: Node, *bindings: Node | None) -> Node:
    return {"op": "branch_arm", "pattern_kind": "constructor_pattern", "loans_restored": True,
            "ctor": ctor, "bindings": list(bindings), "body": _ret(value)}


def _conversion_arms() -> None:
    for rep, limit in (("u8", 256), ("u32", 1 << 32)):
        target = {"op": "scalar_intrinsic", "intrinsic": "TryFrom", "target": _var(rep), "args": [_var("n")]}
        payload = {"name": "x", "slot": 1, "slot_kind": "int", "type": rep}
        ok, err = _arm("Ok", _var("x"), payload), _arm("Err", _literal(19), None)
        body = {"op": "branch_match", "scrutinee": target, "arms": [err, ok]}
        routine = {"parameters": [{"name": "n", "mode": "byval"}], "frame": {"body": body}}
        machine = Machine({"convert": routine}, bytearray())
        ensure(machine.call("convert", limit - 1) == limit - 1, "largest unsigned value must bind")
        ensure(machine.call("convert", limit) == 19, "overflow must select the fallback")
        payload["type"] = "usize"
        _reject(lambda m=machine: m.call("convert", 0), "conversion binding")
        payload["type"] = rep
        err["bindings"] = []
        _reject(lambda m=machine, n=limit: m.call("convert", n), "conversion arms")
        err["bindings"] = [None]
        ok["body"] = {"op": "nop"}
        _reject(lambda m=machine: m.call("convert", 0), "fell through")


def _slot_arms() -> None:
    states = ("Free", "Writing", "Submitted", "Accepted", "Terminal", "Reclaimed")
    arms = [_arm(state, _literal(i)) for i, state in enumerate(states)]
    match_node = {"op": "branch_match", "scrutinee": _var("state"), "arms": arms}
    routine = {"parameters": [{"name": "state", "mode": "byval"}], "frame": {"body": match_node}}
    machine = Machine({"code": routine}, bytearray())
    arms.reverse()
    for i, state in enumerate(states):
        ensure(machine.call("code", state) == i, "matching must use constructors in any arm order")
    _reject(lambda: machine.call("code", "unknown"), "scrutinee")
    arms[0]["loans_restored"] = 1
    _reject(lambda: machine.call("code", "Free"), "branch_match arm")
    arms[0]["loans_restored"] = True
    arms[0]["ctor"] = "Free"
    _reject(lambda: machine.call("code", "Free"), "branch_match arm")
    arms.pop(0)
    _reject(lambda: machine.call("code", "Free"), "state arms")
    test = {"op": "pattern_test", "pattern_kind": "constructor_pattern",
            "value": _var("state"), "bindings": [], "ctor": "Writing"}
    both = {"op": "short_circuit_branch", "operator": "&&", "left": test, "right": _var("guard")}
    ensure(machine._expr(both, {"state": "Free"}) is False, "failed pattern must short circuit")
    ensure(machine._expr(both, {"state": "Writing", "guard": True}) is True, "guarded match")
    _reject(lambda: machine._expr(both, {"state": "Writing", "guard": 1}), "boolean")
    test["bindings"] = [None]
    _reject(lambda: machine._expr(test, {"state": "Free"}), "pattern_test")


def _scalar_effects() -> None:
    updated = {"op": "scalar_intrinsic", "intrinsic": "WrappingAdd", "target": _literal(0xFFFFFFFF),
               "args": [_literal(1)]}
    write = {"op": "place_write", "operator": "=", "place": "ring.Produced", "value": updated}
    shift = {"op": "scalar_intrinsic", "intrinsic": "ShiftRight", "target": _literal(0xAB123456),
             "args": [_literal(24)]}
    signal = write | {"place": "signal", "value": shift}
    body = {"op": "seq", "stmts": [write, signal, _ret(_var("signal"))]}
    output = {"name": "signal", "type": "u32", "mode": "ref"}
    ring_param = {"name": "ring", "mode": "ref"}
    fn = {"parameters": [ring_param, output], "frame": {"body": body}}
    machine = Machine({"write": fn}, bytearray())
    ring, cell = {"Produced": 19}, Ref(11)
    ensure(machine.call("write", ring, cell) == 0xAB, "unsigned shift and reference read")
    ensure(ring == {"Produced": 0} and cell.value == 0xAB, "output stores must reach the caller")
    ensure(machine.field_writes == ["ring.Produced", "signal"], "store order")
    output["mode"] = "in"
    _reject(lambda: machine.call("write", ring, cell), "reference binding")
    output["mode"] = "ref"
    ring_param["mode"] = "in"
    _reject(lambda: machine.call("write", ring, cell), "unsupported Stage 0 place")
    ring_param["mode"] = "ref"
    shift["args"] = [_literal(32)]
    _reject(lambda: machine.call("write", ring, cell), "5-bit")
    signal["value"] = _literal(1 << 32)
    _reject(lambda: machine.call("write", ring, cell), "32-bit")
    ensure(cell.value == 0xAB, "failed scalar operations must not truncate into the output")


def _entry_guards() -> None:
    def field(name: str) -> Node:
        return {"op": "read_field", "target": _var("meta"), "field": name}

    size = _literal(1024) | {"constant": "META_BYTES", "type": "usize"}
    comparison = {"op": "scalar_binary", "operator": ">=", "left": field("Length"), "right": size}
    rights = {"op": "short_circuit_branch", "operator": "&&", "left": field("CanRead"), "right": field("CanWrite")}
    guard = rights | {"left": rights, "right": comparison}
    frame = {"body": _ret(guard)}
    functions: dict[str, Node] = {}
    for name, arity in (("Submit", 9), ("Take", 5)):
        parameters = [{"name": key, "mode": "ref"} for key in ("ring", "meta")]
        parameters.extend({"name": str(i), "mode": "byval"} for i in range(arity - 2))
        if name == "Take":
            parameters.append({"name": "outLength", "mode": "ref", "type": "usize"})
        parameters.append({"name": "signal" if name == "Submit" else "outRequestId", "mode": "ref", "type": "u32"})
        functions[name] = {"parameters": parameters, "frame": frame}
    results = execution.copy_entry_checks(functions, schema2=True)
    ensure(results["Submit"] == results["Take"] == [
        "refused_no_rights", "refused_write_only", "refused_read_only", "refused_short_metadata",
    ], "each denial must stop at the first failing descriptor field")
    size["literal"] = 1023
    _reject(lambda: execution.copy_entry_checks(functions, schema2=True), "permission verdict")
    comparison["right"] = _var("META_BYTES")
    _reject(lambda: execution.copy_entry_checks(functions, schema2=True), "unbound")


def _loan_ranges() -> None:
    """Compare half-open intervals with the sets of bytes they cover, including empty interior slices."""
    machine = Machine({}, bytearray(range(4)))
    spans = [(Span(start, end - start, writable), set(range(start, end)))
             for start in range(5) for end in range(start, 5) for writable in (False, True)]
    for first, left in spans:
        with machine.reserve(first):
            prior = machine.loans
            for second, right in spans:
                conflict = bool(left & right) and (first.writable or second.writable)
                try:
                    with machine.reserve(second):
                        ensure(not conflict, "overlapping exclusive loan was granted")
                        expected = tuple(span for span in (second, first) if span.length)
                        ensure(machine.loans == expected, "loan order, empties or multiplicity changed")
                except PolicyRefusalError:
                    ensure(conflict, "denied compatible loans")
                ensure(machine.loans == prior, "nested loan changed its caller")
    ensure(not machine.loans and not machine.events, "range acquisition affected execution")

    def acquire(*batch: Span) -> None:
        with machine.reserve(*batch):
            raise AssertionError("accepted invalid batch")

    with machine.reserve(Span(3, 1, False)):
        saved = machine.loans
        _reject(lambda: acquire(Span(0, 2, False), Span(1, 2, True)), "overlapping")
        _reject(lambda: acquire(Span(0, 2, False), Span(3, 1, True)), "overlapping")
        _reject(lambda: acquire(Span(0, 2, True), Span(4, 1, False)), "leaves the arena")
        ensure(machine.loans == saved, "failed batch left a partial loan")
        with machine.reserve(Span(1, 2, True)):
            _reject(lambda: machine._load(1), "read conflicts")
            _reject(lambda: machine._store(2, 99), "write conflicts")
        _reject(lambda: machine._store(3, 99), "write conflicts")
        machine._store(2, 99)
    machine._store(3, 88)
    ensure(machine.events == [("W", 2, 99), ("W", 3, 88)] and machine.arena == bytes((0, 1, 99, 88)),
           "post-release stores or denied access history differ")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-execution-conversion-arms", _conversion_arms),
        Case("holdfast-native-execution-slot-arms", _slot_arms),
        Case("holdfast-native-execution-scalar-effects", _scalar_effects),
        Case("holdfast-native-execution-metadata-rights", _entry_guards),
        Case("holdfast-native-execution-mixed-loan-ranges", _loan_ranges),
    ]
