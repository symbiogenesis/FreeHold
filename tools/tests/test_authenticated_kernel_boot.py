# SPDX-License-Identifier: Apache-2.0
"""Check the signed wrapper against installed regions, symbols and substitutions."""

import hashlib
import struct
from collections.abc import Callable

from tests.harness import TOOLS, Case, ensure
from vos import authenticated_kernel_boot as akb
from vos import boot_chain, boot_crypto, boot_crypto_target, image, package_artifacts

_ROOT = TOOLS.parent


def _reject(action: Callable[[], object], diagnostic: str) -> None:
    try:
        action()
    except ValueError as error:
        ensure(diagnostic in str(error), f"unexpected refusal: {error}")
    else:
        raise AssertionError(f"accepted invalid input ({diagnostic})")


def _case(payload: bytes) -> boot_crypto.Case:
    message = akb._message(payload, akb._decode(payload))
    return boot_crypto.Case("assembly", boot_chain.MLDSA, bytes(2592), message, b"", bytes(4627), False)


def _envelope_and_layout() -> None:
    payload = akb._fixture_payload(_ROOT, "pass")
    layout = akb._decode(payload)
    case = _case(payload)
    ensure(struct.unpack("<8sQQQ", case.message[:32]) == (b"VOSKERN2", akb.MMODE_BASE,
           akb.TOHOST_BASE, len(payload)), "signed layout differs")
    ensure(case.message[32:] == hashlib.shake_256(payload).digest(32), "unsigned ELF bytes")
    for base in (akb.KERNEL_BASE, akb.SUP_BASE, akb.DATA_BASE, akb.MANIFEST_BASE):
        mutated = akb._flip_load(payload, base)
        _reject(lambda m=mutated: akb._wrap(m, akb._decode(m), case, None), "signed scalar message")
    _, streams = boot_crypto_target.staged(_ROOT)
    for stream in (None, streams[boot_chain.MLDSA]):
        wrapper = akb._wrap(payload, layout, case, stream)
        package_artifacts.verify_observation_symbol(wrapper, (".data", akb.TOHOST_BASE))
        loads = image.read_fixed_loads(wrapper)
        ensure(loads.entry == akb.ENTRY, "wrong boot entry")
        ensure(set(image.read_fixed_loads(payload).segments) <= set(loads.segments), "changed load")
        ensure(image.read_only_section(wrapper, ".boot_snapshot").data == payload, "wrong snapshot")
        if stream is not None:
            ensure(image.read_only_section(wrapper, ".boot_header").data == case.message, "wrong prefix")


def _layout_refusals() -> None:
    payload = akb._fixture_payload(_ROOT, "pass")
    layout = akb._decode(payload)
    _reject(lambda: akb._decode(payload + b"\0"), "noncanonical")
    _reject(lambda: akb._decode(image.elf_bytes(layout.sections, layout.symbols, akb.DATA_BASE)),
            "executable word")
    _reject(lambda: akb._decode(image.elf_bytes(layout.sections, {}, layout.entry)), "aligned tohost")
    misplaced = {"tohost": (".text.kernel", akb.KERNEL_BASE)}
    _reject(lambda: akb._decode(image.elf_bytes(layout.sections, misplaced, layout.entry)),
            "writable initializer")
    collision = image.FixedSection(".contested", akb.ENTRY, bytes(8))
    _reject(lambda: akb._decode(image.elf_bytes([*layout.sections, collision], layout.symbols,
                                              layout.entry)), "boot window")
    _reject(lambda: akb._decode(image.elf_bytes([s for s in layout.sections if s != layout.manifest],
                                              layout.symbols, layout.entry)), "physical supervisor")


def _comparison_coverage() -> None:
    # Exercise both the 8-byte loop and the final byte comparisons.
    text = image.FixedSection(".text", 0x80001000, bytes(range(11)), executable=True)
    data = image.FixedSection(".data", 0x80010000, bytes(8), writable=True)
    manifest = image.FixedSection(".manifest", akb.MANIFEST_BASE, bytes(512))
    payload = image.elf_bytes((text, data, manifest), {"tohost": (".data", data.addr)}, text.addr)
    start = f"I 0 {akb.ENTRY:016X} 00000013"
    transfer = f"I 1 {text.addr:016X} 00000013"
    reads = []
    for number, section in enumerate((text, data, manifest)):
        # Read physical program offsets independently of the wrapper's section table.
        origin, = struct.unpack_from("<Q", payload, image.EHDR_SIZE + number * image.PHDR_SIZE + 8)
        for index in range(0, len(section.data), 8):
            chunk = section.data[index:index + 8]
            stride = 8 if len(chunk) == 8 else 1
            for pos in range(0, len(chunk), stride):
                value = int.from_bytes(chunk[pos:pos + stride], "little")
                reads.extend(f"R {base + index + pos:X} {stride} 0 {value:X}"
                             for base in (section.addr, akb.SNAPSHOT + origin))

    def observe(records: list[str]) -> dict[str, int]:
        observer = akb.ComparisonObserver(payload)
        for line in records:
            observer.feed(line)
        return observer.finish()

    summary = observe([start, *reads, transfer])
    ensure(summary == {"compared_bytes": 531, "read_pairs": 69}, "lost scalar comparison bytes")
    _reject(lambda: observe([start, *reads[:-1], transfer]), "complete installed-byte")
    _reject(lambda: observe([start, reads[1], reads[0], transfer]), "unexpected scalar comparison")
    _reject(lambda: observe([start, "W 80010000 8 0 1", transfer]), "unexpected effect")
    _reject(lambda: observe([*reads, transfer]), "unexpected scalar transfer")


def cases() -> list[Case]:
    return [Case("signed scalar ELF and staged verification", _envelope_and_layout),
            Case("signed scalar read coverage", _comparison_coverage),
            Case("signed scalar placement refusals", _layout_refusals)]
