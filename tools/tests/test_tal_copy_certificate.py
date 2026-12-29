# SPDX-License-Identifier: Apache-2.0
"""Independent checks for the [copy trial](../admission/README.md#copy-block-certificates)."""

from collections import Counter
from dataclasses import replace
from functools import partial
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import asm, copy_replay, dialect, encoding_sites
from vos import tal_copy_certificate as cert
from vos import tal_copy_checker as producer
from vos import tal_copy_decode as machine
from vos.receipts import digest_bytes

_BASE = 0x80000000
_EXPORTS = {"_start": _BASE}


def _assemble(body: str) -> bytes:
    program = asm.Assembler(".text\n_start:\n" + body + "\n", "certificate", text_base=_BASE)
    (text, _), _, _ = program.assemble()
    return bytes(text.data)


def _replace(proof: cert.Certificate, index: int, block: cert.Block) -> cert.Certificate:
    items = list(proof.blocks)
    items[index] = block
    return replace(proof, blocks=tuple(items))


def _decode_forms() -> None:
    """Exercise the operand fields of every emitted form at their limits."""
    product = copy_replay._load(TOOLS.parent, {})
    population = set(product.record["service_words"]["opcodes_by_word"])
    for op in population:
        slots = dialect.TABLE[op].slots
        for high in (False, True):
            args: list[int] = []
            for index, slot in enumerate(slots):
                if slot.kind == "reg":
                    # Distinguish the roles even when several operands are registers.
                    value = (31 - index) if high else (1 + index)
                else:
                    limit = 1 << (slot.width - int(slot.signed))
                    value = limit - slot.align if high else (-limit if slot.signed else 0)
                    if slot.kind == "sym":
                        value += _BASE
                args.append(value)
            raw = dialect.encode(op, args, _BASE)
            word = machine.decode(_BASE, raw)
            ensure((word.op, word.args) == (op, tuple(args)), f"decode changed {op}: {word}")
            use = producer._classify_reg_use(op, tuple(args))
            ensure(use.reads == frozenset(word.reads) and use.writes == frozenset({word.dest} - {0}),
                   f"register roles differ for {op}")
    lc = dialect.encode("lc", [1, 0, 2], _BASE)
    _refused(partial(machine.decode, _BASE, lc & ~(31 << 7)), "reserved")
    for op, values in (("srai", [3, 4, 5]), ("amoswap.w", [8, 9, 10]), ("cspecialrw", [2, 0, 0])):
        _refused(partial(machine.decode, _BASE, dialect.encode(op, values, _BASE)), "unsupported")
    for text, base in ((b"", 0), (bytes(2), 0), (bytes(4), 2), (bytes(4), -4), (bytes(8), 2**64 - 4)):
        _refused(partial(machine.extent, text, base), "invalid RV64")


def _partition() -> None:
    code = _assemble("addi x5, x10, 0\nbne x5, x0, done\naddi x6, x0, 1\ndone:\ncjalr c0, c1, 0\nebreak")
    proof = producer.produce(code, _BASE, _EXPORTS)
    check = partial(cert.verify, code, _BASE, _EXPORTS)
    with (patch.object(dialect, "encode", side_effect=AssertionError),
          patch.object(encoding_sites, "inspect_text", side_effect=AssertionError),
          patch.object(producer, "_successors", side_effect=AssertionError)):
        check(proof)
    head, fall, join, guard = proof.blocks
    for first, reason in (
        (replace(head, start=head.start + 4), "partition"),
        (replace(head, end=head.end - 2), "partition"),
        (replace(head, end=fall.end), "partition"),
        (replace(head, targets=head.targets[:1]), "wrong branch"),
        (replace(head, targets=head.targets + (guard.start,)), "wrong branch"),
        (replace(head, targets=head.targets[::-1]), "wrong branch"),
        (replace(head, kind="call"), "wrong branch"),
        (replace(head, incoming=head.incoming | {5}), "overclaimed"),
        (replace(head, outgoing=head.outgoing | {6}), "incorrect register transfer"),
        (replace(head, incoming=head.incoming | {32}), "invalid register set"),
    ):
        _refused(partial(check, _replace(proof, 0, first)), reason)
    _refused(partial(check, replace(proof, blocks=proof.blocks[:-1])), "incomplete block")
    _refused(partial(check, replace(proof, blocks=(replace(head, end=fall.end), join, guard))), "inside block")
    _refused(partial(check, _replace(proof, 3, replace(guard, incoming=head.incoming))), "isolated guard")
    for register in (6, 31):
        claimed = replace(join, incoming=join.incoming | {register}, outgoing=join.outgoing | {register})
        _refused(partial(check, _replace(proof, 2, claimed)), "unjustified entry")
    more = {**_EXPORTS, "second": _BASE + 4}
    _refused(partial(cert.verify, code, _BASE, more, proof), "binding")
    changed = replace(proof, entries=tuple(sorted(more.items())))
    _refused(partial(cert.verify, code, _BASE, more, changed), "entry must start")
    _refused(partial(check, replace(proof, base=_BASE + 4)), "binding")


def _call_edges() -> None:
    body = "call nested\naddi x10, x11, 0\ncjalr c0, c1, 0\nnested:\ncjalr c0, c1, 0"
    code = _assemble(body)
    proof = producer.produce(code, _BASE, _EXPORTS)
    check = partial(cert.verify, code, _BASE, _EXPORTS)
    check(proof)
    call, resume, callee = proof.blocks
    ensure(call.targets == (callee.start, resume.start), "call and continuation reversed")
    changed = replace(resume, incoming=resume.incoming | {12}, outgoing=resume.outgoing | {12})
    _refused(partial(check, _replace(proof, 1, changed)), "unjustified entry")
    for old, new, reason in (
            ("x11", "x12", "uninitialized register"),
            ("cjalr c0, c1, 0", "cjalr c0, c10, 0", "invalid indirect transfer"),
            ("call nested", "cjal c1, .+4", "invalid direct call"),
            ("call nested", "cjal c0, nested", "wrong jump")):
        updated = _assemble(body.replace(old, new))
        replay = partial(cert.verify, updated, _BASE, _EXPORTS)
        _refused(partial(replay, proof), "binding")
        _refused(partial(replay, replace(proof, text_sha256=digest_bytes(updated))), reason)
    for extra, reason in (
        ("other:\nj other", "unrooted code"),
        ("cmove c10, c2\naddi x10, x5, 0\ncjalr c0, c1, 0", "uninitialized register"),
    ):
        other = _assemble(body + "\n" + extra)
        _refused(partial(cert.verify, other, _BASE, _EXPORTS, producer.produce(other, _BASE, _EXPORTS)), reason)


def _physical_product() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    for name in ("lower", "upper"):
        layout = product.record["layouts"][name]
        base = layout["loads"][2]["base"]
        exports = layout["public_abi_addresses"]
        code = product.body
        proof = producer.produce(code, base, exports)
        checked = cert.verify(code, base, exports, proof)
        counts = Counter(block.kind for block in proof.blocks)
        ensure(len(checked) * 4 == len(code) and all(counts[k] for k in ("call", "return", "branch")),
               f"missing checked routines for {name}")
        index, block = next((i, b) for i, b in enumerate(proof.blocks) if b.kind == "branch")
        changed = _replace(proof, index, replace(block, targets=block.targets[:-1]))
        _refused(partial(cert.verify, code, base, exports, changed), "wrong branch")
        offset = block.end - 4 - base
        original = checked[block.end - 4]
        replacement = dialect.encode(original.op, [*original.args[:2], block.end - 4], block.end - 4)
        altered = code[:offset] + replacement.to_bytes(4, "little") + code[offset + 4:]
        ensure(code != altered, "physical branch control must change")
        changed = replace(proof, text_sha256=digest_bytes(altered))
        _refused(partial(cert.verify, altered, base, exports, changed), "wrong branch")


def cases() -> list[Case]:
    return [
        Case("copy emitted operand extrema and register roles", _decode_forms),
        Case("copy block coverage and edge-local register evidence", _partition),
        Case("copy call clobbers, coherent substitutions and private roots", _call_edges),
        Case("copy certificates on both physical bodies", _physical_product),
    ]
