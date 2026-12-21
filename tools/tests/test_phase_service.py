# SPDX-License-Identifier: Apache-2.0
"""Check joint acceptance, ordering and closure beyond the first schedule frame."""

import hashlib
import json
import tempfile
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import cast
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import phase_completion, phase_service
from vos.cli import phase_service as cli
from vos.phase_service import Contract, check, scenarios

# Contracts cited by the store-buffer comparison, grouped by expected verdict.
CONTRACTS = TOOLS.parent / "docs" / "implementation" / "phase-service"


def _counterexamples() -> None:
    contracts = scenarios()
    gap = check(contracts["average-gap"])
    ensure(not gap.zero_wait and gap.failure == (1, (0,), ()), "grant gap must fail")
    joint = check(contracts["joint-bank-conflict"])
    ensure(not joint.zero_wait and len(joint.trace[-1]) == 2, "joint grant overspend")
    wrap = check(contracts["frame-wrap"])
    ensure(not wrap.zero_wait and len(wrap.trace) == 3
           and wrap.failure == (0, (1,), ()), "occupancy must survive frame wrap")
    quiet = check(contracts["restricted-arrivals"])
    ensure(quiet.zero_wait and quiet.drain == 0, "checked quiet phase allows drain")
    ensure(check(contracts["independent-banks"]).zero_wait, "independent banks issue together")


def _first_visits() -> None:
    # Either choice reaches the same next boundary. Only the first wins the tie.
    frame = 128
    request = ((0, 1),)
    closed = Contract((1,) * frame, ((request, ()),) * frame)
    blocked = replace(closed, grants=(*closed.grants[:-1], 0))
    for module in (phase_service, phase_completion):
        with patch.object(module, "_trace", wraps=module._trace) as trace:
            ensure(module.check(closed).states == frame and trace.call_count == 0,
                   "a closed frame must visit every phase without building a trace")
            result = module.check(blocked)
            ensure(result.states == frame and result.reason == "arrival-blocked"
                   and result.trace == (request,) * frame and trace.call_count == 1,
                   "the last issue must follow the first-discovered path")
            history = trace.call_args.args[0]
            states = list(history)
            ensure(len(states) == frame and history[states[0]] is None
                   and all(history[state] == (states[i - 1], request)
                           for i, state in enumerate(states[1:], 1)),
                   "retain one predecessor and batch per noninitial boundary")


def _long_residue() -> None:
    # A three-cycle write must conflict with the next write two cycles later,
    # even when the intervening phase excludes arrivals.
    result = check(Contract((1, 1), (((),), (((0, 3),),))))
    ensure(not result.zero_wait and len(result.trace) == 4, "multi-frame residue lost")
    ensure(not check(Contract((1,), ((((0, 1), (1, 1)),),), banks=2)).zero_wait,
           "independent banks still share injection capacity")


def _invalid() -> None:
    for contract in (Contract((), ()), Contract((1,), ((),)),
                     Contract((1,), ((((1, 1),),),)),
                     Contract((1,), ((((0, 0),),),)),
                     Contract((1,), ((((0, 1, -1),),),)),
                     Contract((1,), ((((0, 1, 0, 0),),),)),
                     Contract((1,), ((((0,),),),)),
                     Contract((1,), (((),),), refresh=((), ())),
                     Contract((1,), (((),),), refresh=(((),),)),
                     Contract((1,), (((),),), refresh=(((1, 1),),)),
                     Contract((1,), (((),),), refresh=(((0, 0),),)),
                     Contract((1,), (((),),), refresh=(((0, 1, 0),),)),
                     Contract((1,), (((),),), refresh=(((0, 1), (0, 1)),)),
                     Contract((1,), (((),),), paths=(0, 0)),
                     Contract((1,), (((),),), paths=(-1,))):
        try:
            check(contract)
        except ValueError:
            continue
        raise AssertionError(f"invalid contract accepted: {contract}")


def _refresh() -> None:
    contracts = scenarios()
    arrival = check(contracts["refresh-arrival"])
    ensure(not arrival.zero_wait and arrival.trace == (((0, 1),),),
           "refresh must reserve the issue cycle")
    overlap = check(contracts["refresh-write-overlap"])
    ensure(not overlap.zero_wait and overlap.reason == "refresh-overlap"
           and overlap.failure == (0, (1,), ()) and overlap.trace == ((), ((0, 2),)),
           "refresh cannot preempt a write across frame wrap, even without arrivals")
    wrap = check(contracts["refresh-wrap"])
    ensure(not wrap.zero_wait and wrap.reason == "arrival-blocked"
           and len(wrap.trace) == 3 and wrap.failure == (0, (1,), ()),
           "refresh residue must survive frame wrap")
    ensure(check(contracts["refresh-quiet-window"]).zero_wait,
           "arrival at refresh completion must issue")
    ensure(check(contracts["refresh-other-bank"]).zero_wait,
           "refresh must not block unrelated banks or consume injection grants")
    repeated = check(Contract((0,), (((),),), refresh=(((0, 2),),)))
    ensure(not repeated.zero_wait and repeated.reason == "refresh-overlap",
           "refresh cannot overlap an earlier refresh")


def _paths() -> None:
    contracts = scenarios()
    order = check(contracts["path-order"])
    ensure(not order.zero_wait and order.reason == "order-inverted"
           and order.trace == (((0, 1),), ((1, 1),))
           and order.failure == (1, (0, 0), ((0, 2, 1, 0),)),
           "a shorter path to a later bank inverts one hart's acceptance order")
    equal = check(contracts["path-equal"])
    ensure(equal.zero_wait and equal.drain == 1,
           "equal paths keep order and leave one cycle in flight at every boundary")
    other = check(contracts["path-other-hart"])
    ensure(other.zero_wait and other.drain == 2,
           "another hart's earlier request carries no ordering obligation")
    busy = check(contracts["path-bank-busy"])
    ensure(not busy.zero_wait and busy.reason == "path-blocked"
           and busy.trace == (((0, 2),), ((0, 1),))
           and busy.failure == (0, (1,), ((0, 1, 1, 0),)),
           "a request that leaves the core and finds its bank taken is a fabric queue")
    # Within one batch, tuple order is issue order: a path-zero request after a
    # longer-path request of the same hart is accepted first.
    inverted = check(Contract((2,), ((((0, 1), (1, 1)),),), banks=2, paths=(1, 0)))
    ensure(not inverted.zero_wait and inverted.reason == "order-inverted"
           and len(inverted.trace) == 1, "batch order is issue order")
    ordered = check(Contract((2,), ((((1, 1), (0, 1)),),), banks=2, paths=(1, 0)))
    ensure(ordered.zero_wait and ordered.drain == 1, "the near bank first is in order")
    # Two harts' requests reaching one bank in the same cycle cannot both be
    # accepted there, whatever the injection grant allowed at issue.
    same = check(Contract((2,), ((((0, 1, 0), (0, 1, 1)),),), paths=(1,)))
    ensure(not same.zero_wait and same.reason == "path-blocked" and len(same.trace) == 1,
           "one acceptance port per bank holds for arrivals from the fabric")
    front = check(Contract((1, 1), ((((0, 1, 0),),), (((0, 1, 1),),)), paths=(0,)))
    ensure(front.zero_wait and front.drain == 0, "path zero is the former behaviour")


def _report() -> None:
    output = StringIO()
    with redirect_stdout(output):
        code = cli.main(["--json"])
    report = json.loads(output.getvalue())
    ensure(code == 0 and report["passed"], "synthetic regression verdict")
    ensure(report["target_comparison"] == "open" and "schedule" in report["open_because"],
           "no target qualification from fixtures, and no schedule artifact to read")
    flags = report["inputs"]
    ensure(all(isinstance(flags[name], bool) for name in
               ("first_class_qualified", "second_class_qualified", "timing_qualified",
                "core_class_c_frozen")),
           "the receipt reads the composition's own flags rather than stating them")
    ensure(report["cases"]["frame-wrap"]["failure"] == [0, [1], []], "trace evidence retained")
    ensure(report["cases"]["refresh-write-overlap"]["reason"] == "refresh-overlap"
           and report["cases"]["refresh-wrap"]["contract"]["refresh"] == [[], [[0, 2]]],
           "report binds refresh reservations and distinguishes schedule failures")
    ensure(report["cases"]["path-order"]["reason"] == "order-inverted"
           and report["cases"]["path-equal"]["drain"] == 1
           and report["cases"]["path-order"]["drain"] is None,
           "report carries the ordering verdict and the drain bound of a closed set")
    config_hash = hashlib.sha256((TOOLS.parent / cli.CONFIG).read_bytes()).hexdigest()
    ensure(report["sources_sha256"][cli.CONFIG] == config_hash,
           "receipt binds the configuration supplying qualification and frozen flags")
    decoder_hash = hashlib.sha256((TOOLS / "vos" / "jsonutil.py").read_bytes()).hexdigest()
    ensure(report["sources_sha256"]["tools/vos/jsonutil.py"] == decoder_hash,
           "receipt binds the shared decoder enforcing unambiguous contract fields")


def _contract_file() -> None:
    contract = {"grants": [1, 1], "arrivals": [[[[0, 1]]], [[[1, 1]]]],
                "banks": 2, "paths": [2, 0]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "contract.json"
        path.write_text(json.dumps(contract), encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            code = cli.main(["--contract", str(path), "--json"])
        report = json.loads(output.getvalue())
        ensure(code == 1 and report["result"]["reason"] == "order-inverted"
               and report["result"]["contract"]["paths"] == [2, 0],
               "a supplied contract is checked and its refutation exits 1")
        ensure(report["contract_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest(),
               "receipt binds the raw bytes parsed as the supplied contract")
        path.write_text(json.dumps({**contract, "paths": [1, 1]}), encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            code = cli.main(["--contract", str(path)])
        ensure(code == 0 and "zero_wait=True" in output.getvalue()
               and "drain=1" in output.getvalue(), "a closed contract exits 0")
        path.write_text(json.dumps({**contract, "paths": [1]}), encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            code = cli.main(["--contract", str(path), "--json"])
        ensure(code == 2 and "error" in json.loads(output.getvalue()),
               "a malformed contract is refused with a reason")
        path.write_text('{"grants": [1], "arrivals": [[[]]], "banks": true}', encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            code = cli.main(["--contract", str(path)])
        ensure(code == 2 and "malformed" in output.getvalue(), "a boolean bank count is refused")


def _unsupported_contracts() -> None:
    contract = {"grants": [0], "arrivals": [[[]]]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "contract.json"
        for extra in ({"refresh": [[[]]]}, {"modes": []}, {"transitions": []},
                      {"refesh": [[[0, 1]]]}):
            path.write_text(json.dumps({**contract, **extra}), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                code = cli.main(["--contract", str(path), "--json"])
            report = json.loads(output.getvalue())
            ensure(code == 2 and "error" in report and "result" not in report,
                   f"unsupported or malformed input was silently accepted: {extra}")
        for unreadable in (Path(tmp) / "missing.json", Path(tmp)):
            output = StringIO()
            with redirect_stdout(output):
                code = cli.main(["--contract", str(unreadable), "--json"])
            report = json.loads(output.getvalue())
            ensure(code == 2 and "error" in report and "result" not in report,
                   "missing or unreadable input must produce a structured exit-2 refusal")


def _ambiguous_contracts() -> None:
    # Last-key-wins decoding hides the grant-gap counterexample with a second
    # grant table. No repeated field may select which contract the receipt means.
    gap = b'{"grants":[2,0],"arrivals":[[[],[[0,1]]],[[],[[0,1]]]]}'
    ensure(not check(cli._parse_contract(gap)).zero_wait,
           "the original grant-gap contract must still refute zero wait")
    ambiguous = gap[:-1] + b',"grants":[2,2]}'
    fields = {"grants": [0], "arrivals": [[[]]], "banks": 1,
              "refresh": [[]], "paths": [0]}
    duplicates = [ambiguous]
    encoded = json.dumps(fields).encode("utf-8")
    duplicates.extend(encoded[:-1] + b"," + json.dumps({key: value}).encode("utf-8")[1:]
                      for key, value in fields.items())
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "contract.json"
        for raw in duplicates:
            path.write_bytes(raw)
            output = StringIO()
            with redirect_stdout(output):
                code = cli.main(["--contract", str(path), "--completion", "--json"])
            report = json.loads(output.getvalue())
            ensure(code == 2 and "duplicate JSON key" in report.get("error", "")
                   and "result" not in report and "completion" not in report,
                   "ambiguous contract fields must refuse before either exploration")
            ensure(report["contract_sha256"] == hashlib.sha256(raw).hexdigest(),
                   "refusal must retain the supplied ambiguous byte identity")
        path.write_bytes(b'{/* declared quiet phase */"grants":[0],"arrivals":[[[]]]}')
        output = StringIO()
        with redirect_stdout(output):
            code = cli.main(["--contract", str(path), "--completion", "--json"])
        report = json.loads(output.getvalue())
        ensure(code == 0 and report["result"]["zero_wait"] and report["completion"]["ordered"],
               "unambiguous commented contracts must keep their existing accepted decisions")


def _numeric_contracts() -> None:
    # Programmatic callers reach the same finite predicate without the JSON
    # reader. Numeric aliases must not create fractional cycles or hart IDs.
    base = Contract((1, 0), ((((0, 1, 0),),), ((),)))
    ensure(check(base).zero_wait and phase_completion.check(base).ordered is True,
           "the integer companion must remain accepted by both predicates")
    for value in (False, True, 0.5, 1.0, float("nan"), float("inf"), "1", None):
        invalid = cast(int, value)
        contracts = (
            replace(base, banks=invalid),
            replace(base, grants=(invalid, 0)),
            replace(base, arrivals=((((invalid, 1, 0),),), ((),))),
            replace(base, arrivals=((((0, invalid, 0),),), ((),))),
            replace(base, arrivals=((((0, 1, invalid),),), ((),))),
            replace(base, refresh=(((invalid, 1),), ())),
            replace(base, refresh=(((0, invalid),), ())),
            replace(base, paths=(invalid,)),
        )
        for contract in contracts:
            for validate in (check, phase_completion.check):
                try:
                    validate(contract)
                except ValueError:
                    continue
                raise AssertionError(f"non-integer contract field accepted: {contract}")


def _scope_limits() -> None:
    # The first request is accepted in cycle zero and occupies its bank for three
    # cycles. The same hart's later request is accepted and finishes in cycle one.
    # The contract still closes: acceptance order is not completion order.
    contract = Contract((1, 1, 0), ((((0, 3),),), (((1, 1),),), ((),)), banks=2)
    result = check(contract)
    ensure(result.zero_wait and result.drain == 0,
           "acceptance closure and zero fabric drain do not certify bank completion")


# The verdict the comparison document publishes for each refuted contract.
REFUTED_REASONS = {
    "average-gap-grant-2-0.json": "arrival-blocked",
    "joint-two-harts-one-bank.json": "arrival-blocked",
    "frame-wrap-final-write.json": "arrival-blocked",
    "multi-frame-residue.json": "arrival-blocked",
    "path-order-inversion.json": "order-inverted",
    "second-class-refresh-slot.json": "arrival-blocked",
    "shared-island-rotation.json": "arrival-blocked",
}


def _tracked_contracts() -> None:
    """Each cited contract decides as the directory holding it says it does.

    `refuted/` holds the arrival histories a candidate admission test must fail on and
    `closed/` the restricted and structurally discharged cases it must accept. Both
    sides are floored: a directory that has lost its files would otherwise satisfy this
    vacuously, and a refutation that names no reason is a verdict with no trace behind
    it. Each refutation's reason is pinned to the one the comparison document
    publishes, so a fixture or checker change cannot move a row silently.
    """
    for folder, zero_wait in (("refuted", False), ("closed", True)):
        files = sorted((CONTRACTS / folder).glob("*.json"))
        ensure(bool(files), f"{folder} holds no contract to decide")
        if not zero_wait:
            ensure({path.name for path in files} == set(REFUTED_REASONS),
                   "every refuted contract needs its published reason pinned")
        for path in files:
            result = check(cli.load_contract(path))
            ensure(result.zero_wait is zero_wait,
                   f"{folder}/{path.name} decided zero_wait={result.zero_wait}")
            ensure(zero_wait or result.reason == REFUTED_REASONS[path.name],
                   f"{folder}/{path.name} refutes with reason {result.reason}")
            ensure(not zero_wait or result.drain is not None,
                   f"{folder}/{path.name} closes without reporting a drain bound")


def cases() -> list[Case]:
    return [Case("counterexamples", _counterexamples), Case("long-residue", _long_residue),
            Case("first-visits", _first_visits),
            Case("invalid", _invalid), Case("refresh", _refresh), Case("paths", _paths),
            Case("report", _report), Case("contract-file", _contract_file),
            Case("unsupported-contracts", _unsupported_contracts),
            Case("ambiguous-contracts", _ambiguous_contracts), Case("numeric-contracts", _numeric_contracts),
            Case("scope-limits", _scope_limits),
            Case("tracked-contracts", _tracked_contracts)]
