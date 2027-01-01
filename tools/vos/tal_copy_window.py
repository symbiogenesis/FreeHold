# SPDX-License-Identifier: Apache-2.0
"""Check the [live request window](../../docs/implementation/contracts/production-admission.md#the-live-request-window-at-submission).

The [argument reader](tal_copy_origins.py#check) supplies the request
guards and [counter analysis](tal_copy_induction.py#infer) supplies the
zero seed, unsigned exit test and protected unit step. Check the rest of
this lowering against those same block boundaries and decoded operands.
"""

from typing import TYPE_CHECKING

from vos.tal_copy_induction import _body

if TYPE_CHECKING:
    from vos.copy_service import Config
    from vos.tal_copy_certificate import Block, Certificate
    from vos.tal_copy_cost import Loop
    from vos.tal_copy_decode import Word
    from vos.tal_copy_induction import _Pattern


_RETURN = (("lc", (1, 8, 2)), ("lc", (2, 0, 2)), ("cjalr", (0, 1, 0)))
_FRAME = (("cmove", (30, 2)), ("cincoffsetimm", (2, 2, -16)), ("sc", (30, 0, 2)), ("sc", (1, 8, 2)))
_FENCE = ("fence", (3, 3))
_RET = ("cjalr", (0, 1, 0))
_RESTORE = (("lc", (1, 0, 2)), ("lc", (2, 8, 2)), _RET)
_IO = ("fence", (15, 15))


def _call(block: Block) -> int:
    if block.kind != "call":
        raise ValueError(f"{block.start:#x}: expected a direct copy call")
    return block.targets[0]


def _group(blocks: dict[int, Block], start: int, count: int) -> list[Block]:
    result = []
    for _ in range(count):
        if start not in blocks:
            raise ValueError(f"{start:#x}: incomplete copy window")
        result.append(blocks[start])
        start = blocks[start].end
    return result


def _view(code: dict[int, Word], blocks: dict[int, Block], valid: int, count: int, config: Config) -> None:
    """Both occupancy calls must use (produced + span - consumed) modulo span."""
    span = config.span
    if (span & (span - 1) or config.capacity & (config.capacity - 1)
            or not 0 < config.capacity < span <= 256):
        raise ValueError("copy window requires power-of-two cursor and slot bounds")
    if _body(blocks[count], code) != (
            *_FRAME, ("cmove", (11, 10)), ("addi", (14, 0, 0)), ("cincoffset", (13, 11, 14)),
            ("lw", (11, 0, 13)), ("cmove", (15, 10)), ("addi", (12, 0, 4)), ("cincoffset", (12, 15, 12)),
            ("lw", (12, 0, 12)), ("subw", (6, 11, 12)), ("addiw", (6, 6, span)),
            ("andi", (10, 6, span - 1)), *_RETURN):
        raise ValueError("wrong modular copy occupancy")

    head, tail, invalid, gate, call, compared, failed, done = _group(blocks, valid, 8)
    if (_body(head, code) != (
            *_FRAME, ("cmove", (12, 10)), ("addi", (13, 0, 0)), ("cincoffset", (13, 12, 13)),
            ("lw", (11, 0, 13)), ("addiw", (31, 0, span)), ("bgeu", (11, 31, invalid.start)))
            or _body(tail, code) != (
                ("cmove", (13, 10)), ("addi", (11, 0, 4)), ("cincoffset", (11, 13, 11)),
                ("lw", (15, 0, 11)), ("sltiu", (14, 15, span)), ("cjal", (0, gate.start)))
            or _body(invalid, code) != (("addiw", (14, 0, 0)),)
            or _body(gate, code) != (("addi", (11, 14, 0)), ("beq", (11, 0, failed.start)))
            or _body(call, code) != (("cmove", (10, 10)), ("cjal", (1, count)))
            or _body(compared, code) != (
                ("addi", (6, 10, 0)), ("addiw", (31, 0, config.capacity)), ("sltu", (6, 31, 6)),
                ("xori", (6, 6, 1)), ("cjal", (0, done.start)))
            or _body(failed, code) != (("addiw", (6, 0, 0)),)
            or _body(done, code) != (("addi", (10, 6, 0)), *_RETURN)):
        raise ValueError("invalid copy view guard")


def _batch(code: dict[int, Word], blocks: dict[int, Block], entries: dict[str, int],
           batch: Loop, config: Config) -> None:
    """Tie the counted loop to the declared bound and both independent output arrays."""
    gate, frame, head, item, latch, done, refuse = _group(blocks, entries["vos_copy_submit_batch"], 7)
    if (head.start != batch.header or latch.start != batch.latch
            or _body(gate, code) != (("addiw", (5, 0, config.batch)), ("bltu", (5, 12, refuse.start)))
            or _body(frame, code) != (
                ("cmove", (5, 2)), ("cincoffsetimm", (2, 2, -96)), ("sc", (1, 0, 2)), ("sc", (5, 8, 2)),
                ("sc", (10, 16, 2)), ("sc", (11, 24, 2)), ("sd", (12, 32, 2)), ("sc", (13, 40, 2)),
                ("sc", (14, 48, 2)), ("sd", (0, 56, 2)))
            or _body(head, code) != (
                ("ld", (5, 56, 2)), ("ld", (6, 32, 2)), ("beq", (5, 6, done.start)))):
        raise ValueError("wrong batch limit, frame or count")
    entry = entries["vos_copy_submit"]
    if _body(item, code) != (
            ("lc", (5, 24, 2)), ("lwu", (11, 0, 5)), ("lwu", (12, 4, 5)), ("lwu", (13, 8, 5)),
            ("lc", (14, 16, 5)), ("ld", (15, 24, 5)), ("ld", (16, 32, 5)), ("sw", (0, 64, 2)),
            ("cincoffsetimm", (17, 2, 64)), ("lc", (10, 16, 2)), ("cjal", (1, entry))):
        raise ValueError("wrong batch submission or request fields")
    if (_body(latch, code) != (
            ("lc", (5, 40, 2)), ("sw", (10, 0, 5)), ("cincoffsetimm", (5, 5, 4)), ("sc", (5, 40, 2)),
            ("lc", (5, 48, 2)), ("lwu", (6, 64, 2)), ("sw", (6, 0, 5)),
            ("cincoffsetimm", (5, 5, 4)), ("sc", (5, 48, 2)),
            ("lc", (5, 24, 2)), ("cincoffsetimm", (5, 5, 40)), ("sc", (5, 24, 2)),
            ("ld", (5, 56, 2)), ("addi", (5, 5, 1)), ("sd", (5, 56, 2)), ("cjal", (0, head.start)))
            or _body(done, code) != (("addiw", (10, 0, 1)), *_RESTORE)
            or _body(refuse, code) != (("addiw", (10, 0, 0)), _RET)):
        raise ValueError("wrong batch outcomes, iteration or exit")


def _activation(code: dict[int, Word], blocks: dict[int, Block], entries: dict[str, int],
                config: Config, init: Loop) -> None:
    default, test, clear, done, refuse = _group(blocks, entries["vos_copy_init"], 5)
    if (test.start != entries["vos_copy_init_generation"]
            or _body(default, code) != (("addiw", (11, 0, config.generation)),)
            or _body(test, code) != (("beq", (11, 0, refuse.start)),)
            or _body(refuse, code) != (("addiw", (10, 0, 0)), _RET)):
        raise ValueError("wrong default generation or zero-generation refusal")
    reset = blocks[_call(clear)]
    if (_body(clear, code) != (
            ("cmove", (5, 2)), ("cincoffsetimm", (2, 2, -16)), ("sc", (1, 0, 2)), ("sc", (5, 8, 2)),
            _FENCE, ("sb", (0, 0, 10)), ("sb", (0, 1, 10)), ("sw", (0, 4, 10)), _FENCE,
            ("cjal", (1, reset.start)))
            or reset.end != init.header or _body(reset, code) != (
                *_FRAME, ("cmove", (15, 10)), ("addi", (13, 0, 8)), ("cincoffset", (13, 15, 13)),
                ("addi", (12, 11, 0)), ("sw", (12, 0, 13)), ("addiw", (5, 0, 0)))
            or _body(done, code) != (("addiw", (10, 0, 1)), *_RESTORE)):
        raise ValueError("wrong cursor reset or generation store")
    if _body(blocks[entries["vos_copy_prepare_sleep"]], code) != (
            ("addiw", (5, 0, 1)), _FENCE, ("sw", (5, 4, 10)), _FENCE,
            ("lbu", (5, 0, 10)), ("lbu", (6, 1, 10)), _FENCE,
            ("sub", (10, 5, 6)), ("sltiu", (10, 10, 1)), _RET):
        raise ValueError("wrong arm or empty recheck")


def interrupts(code: dict[int, Word], proof: Certificate, identities: int) -> None:
    """Check every [interrupt-file guard and effect](../../components/copy-service/README.md#notification-device-adapter)."""
    blocks = {b.start: b for b in proof.blocks}
    entries = dict(proof.entries)
    if not 1 < identities <= 64:
        raise ValueError("unsupported copy interrupt-file width")
    for name, count in (("vos_copy_notify", 7), ("vos_copy_poll", 4)):
        zero, limit, *body, refuse = _group(blocks, entries[name], count)
        if (_body(zero, code) != (("beq", (11, 0, refuse.start)),)
                or _body(limit, code) != (("addiw", (5, 0, identities)), ("bgeu", (11, 5, refuse.start)))):
            raise ValueError(f"wrong {name} interrupt identity guard")
        if name == "vos_copy_notify":
            signal, quiet, send, done = body
            if (_body(signal, code) != (("addiw", (5, 0, 1)), ("bltu", (5, 12, refuse.start)))
                    or _body(quiet, code) != (("beq", (12, 0, done.start)),)
                    or _body(send, code) != (_IO, ("sd", (11, 0, 10)), _IO)
                    or _body(done, code) != (("addiw", (10, 0, 1)), _RET)
                    or _body(refuse, code) != (("addiw", (10, 0, 0)), _RET)):
                raise ValueError("wrong copy notification decision or store")
        elif (_body(body[0], code) != (
                _IO, ("ld", (5, 0, 10)), _IO, ("srl", (5, 5, 11)), ("andi", (10, 5, 1)), _RET)
                or _body(refuse, code) != (("addiw", (10, 0, -1)), _RET)):
            raise ValueError("wrong copy pending read or bit selection")


def _adapter(code: dict[int, Word], blocks: dict[int, Block], entry: int) -> int:
    snapshot, guard, publish, restore = _group(blocks, entry, 4)
    target = _call(snapshot)
    if _body(snapshot, code) != (
            ("cmove", (5, 2)), ("cincoffsetimm", (2, 2, -96)), ("sc", (1, 0, 2)), ("sc", (5, 8, 2)),
            ("sc", (10, 16, 2)), ("sc", (17, 24, 2)), ("sw", (11, 32, 2)), ("sw", (12, 36, 2)),
            ("sw", (13, 40, 2)), ("sc", (14, 48, 2)), ("sd", (15, 56, 2)), ("sd", (16, 64, 2)),
            _FENCE, ("lbu", (5, 0, 10)), ("lbu", (6, 1, 10)), _FENCE,
            ("sw", (5, 72, 2)), ("sw", (6, 76, 2)), ("cincoffsetimm", (11, 2, 32)),
            ("cincoffsetimm", (12, 2, 72)), ("cjal", (1, target))):
        raise ValueError("incorrect submission cursor snapshot or arguments")
    if (_body(guard, code) != (("beq", (10, 0, restore.start)),)
            or _body(publish, code) != (
                ("lc", (5, 16, 2)), ("lwu", (6, 72, 2)), _FENCE, ("sb", (6, 0, 5)), _FENCE,
                ("cincoffsetimm", (5, 5, 4)), ("amoswap.w.aqrl", (6, 0, 5)), _FENCE,
                ("lc", (5, 24, 2)), ("sw", (6, 0, 5)))
            or _body(restore, code) != _RESTORE):
        raise ValueError("wrong submit refusal or publication adapter")
    return target


def _arguments() -> _Pattern:
    """The private snapshot receives a request assembled in the adapter's frame."""
    result: list[tuple[str, tuple[int, ...]]] = []
    for offset, saved, base, delta, address, value, load, store in (
            (0, 20, 12, 14, 13, 13, "lw", "sw"), (4, 48, 14, 10, 13, 13, "lw", "sw"),
            (8, 16, 10, 15, 14, 15, "lw", "sw"), (16, 64, 13, 12, 10, 12, "lc", "sc"),
            (24, 56, 13, 10, 12, 14, "ld", "sd"), (32, 32, 14, 13, 12, 14, "ld", "sd")):
        result.extend((("cmove", (base, 11)), ("addi", (delta, 0, offset)),
                       ("cincoffset", (address, base, delta)), (load, (value, 0, address)),
                       (store, (value, saved, 2))))
    return tuple(result)


def _guards(code: dict[int, Word], blocks: dict[int, Block], snapshot: int, count: int,
            config: Config, operation: tuple[int, int]) -> int:
    """Only the matching generation and a non-full view can reach the operation guard."""
    first, branch, generation, invalid, checked, call, room, failed, gate = _group(blocks, snapshot, 9)
    valid = _call(first)
    _view(code, blocks, valid, count, config)
    if _body(first, code) != (
            ("cmove", (30, 2)), ("cincoffsetimm", (2, 2, -80)), ("sc", (30, 0, 2)),
            ("sc", (1, 8, 2)), ("sc", (12, 24, 2)), ("sc", (10, 40, 2)), *_arguments(),
            ("lc", (14, 24, 2)), ("cmove", (10, 14)), ("cjal", (1, valid))):
        raise ValueError("wrong private copy snapshot")
    if (_body(branch, code) != (("addi", (14, 10, 0)), ("beq", (14, 0, invalid.start)))
            or _body(generation, code) != (
                ("lw", (15, 20, 2)), ("addi", (14, 15, 0)), ("lc", (10, 40, 2)),
                ("cmove", (15, 10)), ("addi", (13, 0, 8)), ("cincoffset", (15, 15, 13)),
                ("lw", (10, 0, 15)), ("xor", (11, 14, 10)), ("sltu", (11, 0, 11)),
                ("cjal", (0, checked.start)))
            or _body(invalid, code) != (("addiw", (11, 0, 1)),)
            or _body(checked, code) != (("addi", (15, 11, 0)), ("bne", (15, 0, failed.start)))):
        raise ValueError("wrong copy generation guard")
    if (_body(call, code) != (("lc", (12, 24, 2)), ("cmove", (10, 12)), ("cjal", (1, count)))
            or _body(room, code) != (
                ("addi", (12, 10, 0)), ("addiw", (31, 0, config.capacity)), ("sltu", (13, 12, 31)),
                ("xori", (13, 13, 1)), ("cjal", (0, gate.start)))
            or _body(failed, code) != (("addiw", (13, 0, 1)),)
            or gate.targets != operation
            or _body(gate, code) != (("addi", (11, 13, 0)), ("bne", (11, 0, operation[1])))):
        raise ValueError("wrong full ring guard")
    return valid


def _take_adapter(code: dict[int, Word], blocks: dict[int, Block], entry: int) -> int:
    snapshot, guard, consume, restore = _group(blocks, entry, 4)
    target = _call(snapshot)
    if (_body(snapshot, code) != (
            ("cmove", (5, 2)), ("cincoffsetimm", (2, 2, -48)), ("sc", (1, 0, 2)),
            ("sc", (5, 8, 2)), ("sc", (10, 16, 2)), _FENCE,
            ("lbu", (5, 0, 10)), ("lbu", (6, 1, 10)), _FENCE, ("sw", (5, 24, 2)),
            ("sw", (6, 28, 2)), ("cincoffsetimm", (15, 2, 24)), ("cjal", (1, target)))
            or _body(guard, code) != (("beq", (10, 0, restore.start)),)
            or _body(consume, code) != (
                ("lc", (5, 16, 2)), ("lwu", (6, 28, 2)), _FENCE, ("sb", (6, 1, 5)), _FENCE)
            or _body(restore, code) != _RESTORE):
        raise ValueError("wrong take snapshot, refusal or consumption adapter")
    return target


def _commit(code: dict[int, Word], blocks: dict[int, Block], snapshot: int, *, taking: bool) -> int:
    """Every normal snapshot exit must either refuse or follow the single cursor call."""
    pending = [snapshot]
    seen: set[int] = set()
    incoming: dict[int, set[int]] = {}
    returns = set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        block = blocks[pc]
        if block.kind == "return":
            returns.add(pc)
        for target in block.targets[1:] if block.kind == "call" else block.targets:
            incoming.setdefault(target, set()).add(pc)
            pending.append(target)
    if len(returns) != 1:
        raise ValueError("expected one snapshot epilogue")
    restore, = returns
    successes = [pc for pc in incoming.get(restore, ()) if _body(blocks[pc], code) != (
        ("addiw", (10, 0, 0)), ("cjal", (0, restore)))]
    if (len(successes) != 1 or _body(blocks[restore], code) != _RETURN
            or _body(blocks[successes[0]], code) != (("addiw", (10, 0, 1)),)
            or len(incoming.get(successes[0], ())) != 1):
        raise ValueError("wrong snapshot success or refusal path")
    before, = incoming[successes[0]]
    target = _call(blocks[before])
    reg = 11 if taking else 12
    if _body(blocks[before], code) != (("lc", (reg, 24, 2)), ("cmove", (10, reg)), ("cjal", (1, target))):
        raise ValueError("wrong cursor call at snapshot success")
    return target


def _cursor(code: dict[int, Word], blocks: dict[int, Block], entry: int, valid: int, count: int,
            config: Config, *, taking: bool) -> None:
    """Check both [cursor updates](../../docs/implementation/contracts/production-admission.md#publication-and-consumption-at-wrap)."""
    view, guard, call, test, failed, gate, refuse, advance, done = _group(blocks, entry, 9)
    field = 4 if taking else 0
    stop = ((("sltiu", (11, 10, 1)),) if taking else (
        ("addiw", (31, 0, config.capacity)), ("sltu", (11, 10, 31)), ("xori", (11, 11, 1))))
    if (_body(view, code) != (
            ("cmove", (30, 2)), ("cincoffsetimm", (2, 2, -32)), ("sc", (30, 0, 2)), ("sc", (1, 8, 2)),
            ("sc", (10, 16, 2)), ("lc", (10, 16, 2)), ("cmove", (10, 10)), ("cjal", (1, valid)))
            or _body(guard, code) != (("addi", (14, 10, 0)), ("beq", (14, 0, failed.start)))
            or _body(call, code) != (("lc", (13, 16, 2)), ("cmove", (10, 13)), ("cjal", (1, count)))
            or _body(test, code) != (("addi", (10, 10, 0)), *stop, ("cjal", (0, gate.start)))
            or _body(failed, code) != (("addiw", (11, 0, 1)),)
            or _body(gate, code) != (("addi", (11, 11, 0)), ("beq", (11, 0, advance.start)))
            or _body(refuse, code) != (("addiw", (10, 0, 0)), ("cjal", (0, done.start)))):
        raise ValueError("wrong cursor advancement guard")
    if (_body(advance, code) != (
            ("lc", (11, 16, 2)), ("cmove", (13, 11)), ("addi", (12, 0, field)), ("cincoffset", (13, 13, 12)),
            ("lc", (12, 16, 2)), ("cmove", (10, 12)), ("addi", (14, 0, field)), ("cincoffset", (15, 10, 14)),
            ("lw", (14, 0, 15)), ("addiw", (15, 14, 1)), ("andi", (14, 15, config.span - 1)),
            ("sw", (14, 0, 13)), ("addiw", (10, 0, 1)))
            or _body(done, code) != _RETURN):
        raise ValueError("wrong cursor field, step or wrap")


def _stride(index: int, temp: int, config: Config) -> _Pattern:
    """Zero-extend the masked index, then multiply by the complete slot size."""
    high, low = divmod(24 + config.maximum + 2048, 4096)
    return (("slli", (index, index, 32)), ("srli", (index, index, 32)),
            ("lui", (temp, high)), ("addi", (temp, temp, low - 2048)), ("mul", (index, index, temp)))


def check(code: dict[int, Word], proof: Certificate, init: Loop, scan: Loop, batch: Loop, config: Config,
          operation: tuple[int, int], length_branch: int) -> None:
    blocks = {b.start: b for b in proof.blocks}
    entries = dict(proof.entries)
    submit = entries["vos_copy_submit"]
    _activation(code, blocks, entries, config, init)
    _batch(code, blocks, entries, batch, config)
    snapshot = _adapter(code, blocks, submit)
    head, test, compare, duplicate, latch, producer = _group(blocks, scan.header, 6)
    count = _call(head)
    valid = _guards(code, blocks, snapshot, count, config, operation)
    # The counter reader already checks the test and step. In addition
    # require a read-only count of the same saved view on every visit.
    if (latch.start != scan.latch or test.targets != (compare.start, producer.start)
            or _body(head, code) != (("lc", (15, 24, 2)), ("cmove", (10, 15)), ("cjal", (1, count)))
            or _body(latch, code) != (
                ("lw", (15, 16, 2)), ("addi", (14, 15, 0)), ("addiw", (10, 14, 1)),
                ("sw", (10, 16, 2)), ("cjal", (0, head.start)))):
        raise ValueError("wrong live request scan bounds")
    mask = config.capacity - 1
    if _body(compare, code) != (
            ("lc", (15, 40, 2)), ("cmove", (11, 15)), ("addi", (14, 0, 16)), ("cincoffset", (10, 11, 14)),
            ("cmove", (10, 10)), ("lc", (11, 24, 2)), ("cmove", (12, 11)), ("addi", (11, 0, 4)),
            ("cincoffset", (13, 12, 11)), ("lw", (12, 0, 13)), ("lw", (11, 16, 2)), ("addi", (15, 11, 0)),
            ("addw", (15, 12, 15)), ("andi", (11, 15, mask)), *_stride(11, 13, config),
            ("cincoffset", (15, 10, 11)), ("addi", (11, 0, 0)), ("cincoffset", (13, 15, 11)),
            ("addi", (14, 0, 12)), ("cincoffset", (15, 13, 14)), ("lw", (13, 0, 15)),
            ("lw", (12, 48, 2)), ("addi", (14, 12, 0)), ("bne", (13, 14, latch.start))):
        raise ValueError("wrong live request scan or comparison")
    failure = blocks[length_branch + 4]
    if (duplicate.kind != "jump" or _body(failure, code) != _body(duplicate, code)
            or _body(duplicate, code) != (("addiw", (10, 0, 0)), ("cjal", (0, duplicate.targets[0])))
            or _body(blocks[duplicate.targets[0]], code) != _RETURN):
        raise ValueError("wrong live request refusal")
    selection = (
        ("lc", (11, 40, 2)), ("cmove", (11, 11)), ("addi", (12, 0, 16)), ("cincoffset", (11, 11, 12)),
        ("cmove", (12, 11)), ("lc", (13, 24, 2)), ("cmove", (14, 13)), ("addi", (15, 0, 0)),
        ("cincoffset", (10, 14, 15)), ("lw", (11, 0, 10)), ("andi", (13, 11, mask)),
        *_stride(13, 14, config), ("cincoffset", (10, 12, 13)), ("sc", (10, 16, 2)))
    if _body(producer, code)[:len(selection)] != selection:
        raise ValueError("wrong producer slot selection")
    consume = _take_adapter(code, blocks, entries["vos_copy_take"])
    for target, taking in ((snapshot, False), (consume, True)):
        helper = _commit(code, blocks, target, taking=taking)
        _cursor(code, blocks, helper, valid, count, config, taking=taking)
