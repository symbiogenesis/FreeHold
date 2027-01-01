# SPDX-License-Identifier: Apache-2.0
"""Controls for statement and transfer limits in both projected clients."""

from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_native_registers as registers
from vos import holdfast_native_service as service
from vos import holdfast_native_work as work


def _fixture() -> tuple[dict[str, registers.Term], dict[str, Any]]:
    terms = dict.fromkeys(service.FRAME_FUNCTIONS, registers.parse("IRFrame [SlotInt] IRNop"))
    budgets: dict[str, Any] = {name: {"statement_visit_bound": [2, 2]} for name in terms}
    terms["scan_step"] = registers.parse(
        "IRSeq (IRCall 2 [0%nat] 0) (IRSeq (IRCall 5 [0%nat] 1) IRNop)")
    terms["Submit"] = registers.parse(
        "IRFrame [SlotInt] (IRBranch (EVar 0) IRNop (IRLoop 4 (EVar 1) scan_step))")
    # Each original iteration costs ten including the loop test. Inlining and
    # dropping the trailing no-op and its join save four visits per iteration.
    budgets["Submit"]["statement_visit_bound"] = [43, 27]
    return terms, budgets


def _limits() -> None:
    terms, budgets = _fixture()
    work.verify(terms, budgets)
    for name, body in (
        ("Submit", "IRFrame [SlotInt] (IRBranch (EVar 0) IRNop (IRLoop 5 (EVar 1) scan_step))"),
        ("scan_step", "IRSeq (IRCall 2 [0%nat] 0) (IRSeq (IRCall 2 [0%nat] 1) IRNop)"),
        ("Submit", f"IRCall {service.FUNCTIONS.index('Submit')} [0%nat] 0"),
        ("Submit", f"IRCall {len(service.FUNCTIONS)} [0%nat] 0"),
    ):
        _refuse(terms | {name: registers.parse(body)}, budgets)
    for pair in ([43, 28], [42, 27], [43, 27.0]):
        changed = deepcopy(budgets)
        changed["Submit"]["statement_visit_bound"] = pair
        _refuse(terms, changed)
    del budgets["ViewValid"]
    _refuse(terms, budgets)


def _refuse(terms: dict[str, registers.Term], budgets: dict[str, Any]) -> None:
    try:
        work.verify(terms, budgets)
    except ValueError:
        return
    raise AssertionError("accepted changed service work")


def _masks() -> None:
    terms, budgets = _fixture()
    for op, mask, reg, reduced in (("BLt", 63, 1, True), ("BLe", 64, 1, True),
                                    ("BLt", 64, 1, False), ("BLt", 63, 0, False)):
        terms["Take"] = registers.parse(
            f"IRSeq (IRValAssign 1 (EBin BAnd (EVar 0) (EConst {mask}))) "
            f"(IRBranch (EBin {op} (EVar {reg}) (EConst 64)) (IRValAssign 2 (EVar 0)) (IRCall 2 [0%nat] 1))")
        budgets["Take"]["statement_visit_bound"] = [6, 3 if reduced else 6]
        work.verify(terms, budgets)
    ensure(work._visits(terms, optimized=True)["Take"] == 6, "guard tests a different register")


def _row(span: tuple[int, int], original: tuple[int, int] = (0, 0), optimized: tuple[int, int] = (0, 0)) -> dict[str, Any]:
    return {
        "register_span": list(span), "before_optimization": {"call_word_bound": list(original)},
        "call_word_bound": list(optimized),
    }


def _refuse_routes(
    terms: dict[str, registers.Term], rows: dict[str, Any], budgets: dict[str, Any], *, client: str,
) -> None:
    try:
        work.verify_routes(terms, rows, budgets, client=client)
    except ValueError:
        return
    raise AssertionError("accepted changed native route")


def _service_routes() -> None:
    terms, visits = _fixture()
    rows = {name: _row((1, 1)) for name in service.FRAME_FUNCTIONS}
    rows["DecodeSlotState"] = _row((40, 25))
    rows["SlotIndex"] = _row((7, 7))
    # Each iteration costs 130 or 88 words for decoding. Inlining saves the
    # other 81 or 69 words. Both transfers use Submit's window in scan_step.
    rows["Submit"] = _row((30, 20), (844, 628), (520, 352))
    budgets = {"0": visits}
    work.verify_routes(terms, rows, budgets, client="copy_service")
    for stage in (rows["Submit"], rows["Submit"]["before_optimization"]):
        for i in range(2):
            stage["call_word_bound"][i] -= 1
            _refuse_routes(terms, rows, budgets, client="copy_service")
            stage["call_word_bound"][i] += 1
    # Replacing a leaf by another of equal statement count changes its transfer charge.
    terms["scan_step"] = registers.parse("IRSeq (IRCall 1 [0%nat] 0) (IRSeq (IRCall 5 [0%nat] 1) IRNop)")
    _refuse_routes(terms, rows, budgets, client="copy_service")


def _linked_routes() -> None:
    terms, visits = _fixture()
    rows = {name: _row((1, 1)) for name in service.FRAME_FUNCTIONS}
    rows["DecodeSlotState"] = _row((40, 25))
    rows["SlotIndex"] = _row((7, 7))
    rows["Submit"] = _row((30, 20), (844, 628), (520, 352))
    for row in rows.values():
        row.update(call_count_bound=0, peak_private_bytes=[32, 16],
                   linked_calls={"depth_bound": 0, "private_byte_bound": [32, 16], "word_bound": [0, 0]})
    # The four iterations reuse a single frame. The inlined SlotIndex no longer branches.
    submitted = rows["Submit"]
    submitted.update(call_count_bound=4, linked_calls={
        "depth_bound": 1, "private_byte_bound": [48, 32], "word_bound": [564, 396],
    })

    def check() -> None:
        work.verify_routes(terms, rows, {"0": visits}, client="copy_service", linked=True)

    check()
    for field, wrong in (
        ("depth_bound", 4), ("depth_bound", True), ("word_bound", [564, 352]),
        ("word_bound", [564.0, 396]), ("private_byte_bound", [96, 80]),
    ):
        linked = submitted["linked_calls"]
        good, linked[field] = linked[field], wrong
        try:
            check()
        except ValueError as error:
            ensure("linked" in str(error), str(error))
        else:
            raise AssertionError(f"accepted a substituted linked {field}")
        linked[field] = good
    # No amount of internally consistent repricing can change the actual loop count.
    submitted.update(call_count_bound=8)
    submitted["linked_calls"]["word_bound"] = [608, 440]
    try:
        check()
    except ValueError as error:
        ensure("linked call count" in str(error), str(error))
    else:
        raise AssertionError("accepted an inlined call as a transfer")


def _packet_routes() -> None:
    terms = {
        "ComputePacketChecksum": registers.parse("IRFrame [SlotInt] (IRLoop 4 (EConst 1) (IRRead 1 0 (EConst 0)))"),
        "CopyPacketToDst": registers.parse(
            "IRFrame [SlotCap] (width_case 0 (fun n => IRLoop n (EConst 1) (IRWrite 0 (EConst 0) (EVar 1))))"),
        "PrepareSliceHeader": registers.parse("IRFrame [SlotCap] (IRLoop capacity (EVar 0) IRNop)"),
        "PrepareAndValidatePacket": registers.parse(
            "IRFrame [SlotCap] (IRBranch (EVar 0) (IRCall 0 [0%nat] 1) (IRCall 1 [0%nat] 1))"),
    }
    # The copy arm has more statements. The checksum arm spills more registers.
    rows = {
        "ComputePacketChecksum": _row((30, 25)), "CopyPacketToDst": _row((7, 7)),
        "PrepareSliceHeader": _row((3, 3)), "PrepareAndValidatePacket": _row((10, 10), (68, 58), (68, 58)),
    }
    budgets = {
        str(capacity): {
            name: {"statement_visit_bound": pair}
            for name, pair in zip(terms, ([10, 8], [15, 13], [2 + 2 * capacity] * 2, [18, 16]), strict=True)
        }
        for capacity in (3, 9)
    }
    work.verify_routes(terms, rows, budgets, client="first_slice")
    for pair in ([39, 39], [68, 58.0], [58, 68]):
        changed = deepcopy(rows)
        changed["PrepareAndValidatePacket"]["call_word_bound"] = pair
        _refuse_routes(terms, changed, budgets, client="first_slice")
    _refuse_routes(terms, rows, {"3": budgets["3"]}, client="first_slice")
    _refuse_routes(terms, rows, {"3": budgets["3"], "9": budgets["3"]}, client="first_slice")
    terms["ComputePacketChecksum"] = registers.parse("IRFrame [SlotInt] (IRLoop 4 (EVar 0) (IRRead 1 0 (EConst 0)))")
    _refuse_routes(terms, rows, budgets, client="first_slice")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-work-loops-and-calls", _limits),
        Case("holdfast-native-work-branch-elimination", _masks),
        Case("holdfast-native-work-scan-transfers", _service_routes),
        Case("holdfast-native-work-packet-capacities", _packet_routes),
        Case("holdfast-native-work-linked-iteration-costs", _linked_routes),
    ]
