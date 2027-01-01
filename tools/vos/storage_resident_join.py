# SPDX-License-Identifier: Apache-2.0
"""Compile two isolated resident clients with live protected crypto calls.

The [resident exchange](../../components/storage/resident-reads.md#typed-receipt-replay-on-purecap)
supplies public test vectors. The authenticated client looks up and opens its
own successor. Keep crypto code out of storage and bind sentries to the current instance.
"""

import hmac
import json
import struct
from collections import Counter
from dataclasses import dataclass
from functools import cache, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, override

from vos import (
    asm,
    compiler_diff,
    compiler_provenance,
    composition_packet,
    copy_activation,
    copy_switch,
    image,
    kernel_target,
    receipts,
    storage_resident_tree,
)
from vos import storage_resident_pio as pio
from vos.holdfast_packet_caller import _data_capability
from vos.storage_target_join import EXCHANGE, PLACEMENT, PROFILE, _load_fixture

if TYPE_CHECKING:
    from collections.abc import Callable

_STACK = 32768
_SERVICE_STACK = 4096
_ROUNDS = 2
_READS_SOURCE = Path("src/resident_reads.c")
_CRYPTO_SOURCE = Path("src/crypto_core.c")
_READS_INCLUDE = f'#include "{_READS_SOURCE.name}"'


def _rows(root: Path, *, authenticated: bool = False) -> tuple[bytes, tuple[bytes, ...]]:
    """Project the payload and receipt fields of both retained replacements."""
    core, slots = _load_fixture(root)
    record = json.loads((root / EXCHANGE / "crypto.json").read_bytes())
    rows = []
    for index, line in enumerate(record["native"].splitlines()):
        fields = line.split()
        slot, owner, epoch, context, generation, pin = map(int, fields[:6])
        key, data, mac, extent, cipher, digest = map(bytes.fromhex, fields[6:])
        if ((slot, owner, epoch, context, generation, pin) !=
                (index // 2, 7, 1, 1, 2 + index % 2, int(index == 2))
                or tuple(map(len, (key, data, mac, extent, cipher, digest))) != (48, 39, 32, 96, 39, 32)):
            raise ValueError("unexpected resident input")
        header = struct.pack("<8s4Q3I", b"VOSTRES2", owner, epoch, context, generation, slot, len(data), pin)
        row = data.ljust(64, b"\0") + header + key + mac + extent[64:] + digest
        if index % 2 == 0 and (row[64:228], digest) != (slots[slot]["record"], slots[slot]["root"]):
            raise ValueError("resident fixture changed")
        if authenticated:
            block, size, node, version, epoch, kind = struct.unpack("<4Q2I", extent[8:48])
            if (extent[:8] != b"VOSEXT01" or size != len(data) or version != generation or
                    node >= 1 << 24 or epoch != 1 or kind > 1):
                raise ValueError("unexpected resident extent")
            nonce = struct.pack("<Q", version) + node.to_bytes(3, "little") + bytes([epoch * 2 + kind])
            aad = struct.pack("<8s5Q2I", b"VOSEXTA1", int.from_bytes(key[:8], "big"), epoch,
                              block, node, version, kind, 0)
            row += extent[48:64] + cipher + nonce + aad
        rows.append(row.ljust(384, b"\0"))
    if len(rows) != 4 or any(a[:39] != b[:39] or a[196:228] == b[196:228]
                              for a, b in zip(rows[:2], rows[2:], strict=True)):
        raise ValueError("resident domain separation")
    prepared = bytearray(core)
    struct.pack_into("<2Q", prepared, 1536, 1, 1)  # Two active domain contexts.
    struct.pack_into("<Q", prepared, 1576, 1)  # Fixture counter ceiling.
    return bytes(prepared), tuple(rows)


def _owner(storage: Path, *, paired: bool = False, authenticated: bool = False,
           read: Callable[[Path], str] | None = None, redo: bool = False) -> str:
    """Select the real owner and PIO verifier with the requested lookup."""
    @cache
    def load(path: str) -> str:
        source = storage / path
        return source.read_text(encoding="utf-8") if read is None else read(source)

    def part(path: str, first: str, after: str) -> str:
        source = load(path)
        if source.count(first) != 1 or source.count(after) != 1:
            raise ValueError(f"ambiguous storage source selection: {first}")
        start = source.index(first)
        return source[start:source.index(after, start)]

    pio = "src/storage_typed_pio.c"
    publish = "src/storage_publish.c"
    fixture = "test/resident_pio_target.c"
    codec = part("src/typed_entry.c", "static void put_word(", "static int valid_extent(")
    if paired:
        if authenticated:
            codec = "\n".join((
                "#define VOS_RESIDENT_TREE",
                "enum { TREE_CHECKPOINT_BYTES = CHECKPOINT_HEADER_BYTES + 24 + 3 * CHECKPOINT_AUTH_BYTES };",
                '#include "resident_open.h"',
                '#include "typed_entry.c"',
                part("src/node_image.c", "static int geometry_ok(", "static int shape_ok("),
                part("src/node_image.c", "static void put_integer(", "static uint64_t get_integer("),
                part("src/node_image.c", "int vos_node_derive_nonce(", "int vos_node_decode_nonce("),
                part(publish, "#define TYPED_EXTENT_AAD_TAG", "#define TYPED_PAYLOAD_MANIFEST_TAG"),
                part(publish, "#define TYPED_NODE_AAD_TAG", "#define BLOCK_CHECKPOINT_TAG"),
                part(publish, "static void build_node_aad_common(", "static int fresh_region_allows("),
                part(publish, "static int open_node_block_crypto(", "static int valid_domain_init_args("),
                part(publish, "static int derive_extent_nonce_and_aad(", "DEFINE_STORAGE_FRAME_OPS(typed_,"),
                part("src/typed_tree.c", "#define TYPED_NODE_MAGIC", "struct typed_update {"),
            ))
            client = load("test/resident_tree_target.c")
            if redo:
                codec += "\n#define VOS_RESIDENT_REDO\n" + part(
                    "src/storage_typed_device.c", "#define TYPED_DEVICE_JOURNAL_MAGIC", "enum {")
                codec += part(publish, "#define TYPED_PAYLOAD_MANIFEST_TAG", "#define TYPED_NODE_AAD_TAG")
            client += part(publish, "int vos_storage_typed_read_extent(",
                           "size_t vos_storage_wire_serialize_typed_checkpoint(")
            client += part(fixture, "struct service {", "static int delivery(")
        else:
            client = part(fixture, "/* Project the length", "static int delivery(")
        client += load("test/resident_traffic_target.c")
    else:
        if authenticated:
            raise ValueError("authenticated lookup requires the standalone paired client")
        client = part(fixture, "/* Project the length", "int resident_exchange(")
        if client.count("round < 3u") != 1:
            raise ValueError("unexpected resident workload")
        client = client.replace("round < 3u", f"round < {_ROUNDS}u")
    return "\n".join((
        _READS_INCLUDE,
        '#include "vos_storage_wire.h"',
        codec,
        part(pio, "/* Use only stable private links",
             "#ifdef VOS_STORAGE_FIXED_TYPED_PIO\nint vos_storage_typed_pio_bound("),
        part(pio, "static uint32_t resident_pinned(", "static int publish_resident("),
        part(pio, "static int matches_admission(", "int vos_storage_typed_replace_resident_pio("),
        part(pio, "static int verify_resident(", "int vos_storage_typed_reserve_pio("),
        part(publish, "static int object_digest_common(", "enum {\n    MANIFEST_ITEM_BYTES"),
        part(publish, "int vos_storage_typed_object_digest(", "int vos_storage_typed_seal_extent("),
        '#include "resident_exchange.h"',
        part(fixture, "struct vos_crypto_core {", "/* Project the length"),
        client,
        """int resident_entry(const uint8_t *pair, uint32_t slot, struct service *service,
                   struct vos_storage_typed_store *store, struct vos_storage_typed_medium *medium)
{
    return run_pair(pair, slot, service, store, medium);
}""",
    ))


def _compile(root: Path, work: Path, compiler: Path, source: Path) -> str:
    storage = root / "components/storage"
    flags = [str(compiler), "-Werror", "-fverifiedos-typed", "-DVOS_STORAGE_TARGET",
             *(f"-I{storage / path}" for path in ("include", "src", "test")),
             "-fverifiedos-profile", str(root / PROFILE), "-fverifiedos-composition", str(root / PLACEMENT)]
    compiled = compiler_diff.compile_c(flags, source, work / source.stem, timeout=180)
    if compiled.stream is None:
        raise ValueError(f"{source.name}: {compiled.diagnostics}")
    return compiler_diff.normalize(compiled.stream)


_BIND = "vos_crypto_core_domain_binding"
_DIGEST = "vos_crypto_core_keyed_digest"
_VERIFY = "vos_crypto_core_verify_commit_mac"
_OPEN = "resident_open"


def _client_stream(raw: str, imports: str, *, authenticated: bool = False, redo: bool = False) -> str:
    """Link the explicit ABI imports in place of the transcript definitions.

    Q39 refuses externals. Preserve all other instructions and check each
    direct call. This assembly adaptation still needs correspondence.
    """
    begin, end = f".globl {_BIND}\n", ".globl vos_storage_typed_lookup\n"
    if raw.count(begin) != 1 or raw.count(end) != 1:
        raise ValueError("ambiguous storage imports")
    before, tail = raw.split(begin)
    removed, after = tail.split(end)
    other = [_DIGEST, _VERIFY, _OPEN] if authenticated else [_DIGEST]
    if ([line for line in removed.splitlines() if line.startswith(".globl ")] != [f".globl {name}" for name in other]
            or not removed.startswith(f"{_BIND}:\n") or any(removed.count(f"{name}:\n") != 1 for name in other)):
        raise ValueError("unexpected compiled transcript definitions")
    remainder = before + end + after
    expected = {_BIND: 3, _DIGEST: 3, _VERIFY: 1, _OPEN: 1} if authenticated else {_BIND: 2, _DIGEST: 1}
    if redo:
        expected[_VERIFY] += 2
    for target, count in expected.items():
        sites = [line.strip() for line in remainder.splitlines() if target in line]
        if sites != [f"cjal cra, {target}"] * count:
            raise ValueError(f"unexpected call sites for {target}")
    return f".equ stack_bytes, {_STACK}\n" + imports + "\n" + remainder


def _assemble(source: str, base: int, *, reservation: int = 0x10000) -> copy_activation.Controller:
    sections, symbols, entry = asm.Assembler(source, "resident", text_base=base).assemble()
    if sections[1].data or entry != base or not 0 < len(sections[0].data) < reservation:
        raise ValueError("unexpected resident code layout")
    return copy_activation.Controller(source, copy_activation.padded(bytes(sections[0].data), base), b"", symbols)


def _check_caller(client: copy_activation.Controller, label: str) -> list[str]:
    return ["cspecialrw c31, mtdc, cnull", *copy_switch._check(0, 0), *copy_switch._check(8, 1),
            *copy_switch._check(304, 0), "lc c7, 32(c31)", "bne x2, x7, refuse",
            "cgettag x7, c2", "beqz x7, refuse", f"li x7, {copy_switch.client_link(client, label)}",
            "bne x1, x7, refuse", "cgettag x7, c1", "beqz x7, refuse"]


def _narrow(reg: int, length: str, mask: int) -> list[str]:
    return [f"csetbounds c{reg}, c{reg}, {length}", f"li x5, {mask}",
            f"candperm c{reg}, c{reg}, x5", f"cgettag x5, c{reg}", "beqz x5, refuse",
            f"cgetlen x5, c{reg}", f"bne x5, {length}, refuse"]


def _verify_lengths(redo: bool) -> tuple[int, ...]:
    lengths = tuple(storage_resident_tree.CHECKPOINT_SIZES.values())
    return (*lengths, storage_resident_tree.FRAME_BYTES, storage_resident_tree.MANIFEST_BYTES) if redo else lengths


def _edge(client: copy_activation.Controller, edge: str, *, authenticated: bool = False, redo: bool = False) -> list[str]:
    lines = [f"edge_{edge}:", *_check_caller(client, f"resume_{edge}"),
             "cgettag x7, c11", "bnez x7, refuse", "ld x7, 16(c31)", "bne x11, x7, refuse",
             "li x6, 32"]
    if edge == "verify":
        lines += ["cgettag x7, c13", "bnez x7, refuse"]
        for size in _verify_lengths(redo):
            lines += [f"li x7, {size}", "beq x13, x7, verify_length_ok"]
        lines += ["j refuse", "verify_length_ok:", *_narrow(12, "x13", 2), *_narrow(14, "x6", 2)]
    elif edge == "open":
        lines += ["cgettag x7, c13", "bnez x7, refuse", "li x6, 39", f"li x7, {storage_resident_tree.OPEN_REQUEST}",
                  "beq x13, x7, open_length_ok", f"li x7, {storage_resident_tree.NODE_REQUEST}", "bne x13, x7, refuse",
                  f"li x6, {storage_resident_tree.BLOCK}", "open_length_ok:", *_narrow(12, "x13", 2), *_narrow(14, "x6", 6)]
    elif edge == "digest":
        lines += ["cgettag x7, c13", "bnez x7, refuse", "li x7, 39", "beq x13, x7, length_ok",
                  *([f"li x7, {storage_resident_tree.BLOCK}", "beq x13, x7, length_ok"] if authenticated else []),
                  "li x7, 164", "bne x13, x7, refuse", "length_ok:",
                  *_narrow(12, "x13", 2), *_narrow(14, "x6", 6)]
    else:
        lines += [*_narrow(12, "x6", 6), "li x13, 0", "cmove c14, cnull"]
    code, offset = {"binding": (0, 48), "digest": (1, 56), "verify": (2, 184), "open": (3, 192)}[edge]
    return [*lines, f"li x6, {code}", f"lc c7, {offset}(c31)", "j invoke"]


def _kernel(base: int, client: copy_activation.Controller, core: copy_activation.Controller,
            tohost: int, successor: int | None, domain: int,
            sweep: tuple[tuple[int, int], ...] = (), *, delayed: bool = False,
            authenticated: bool = False, device: tuple[int, int, bytes] | None = None,
            redo: bool = False) -> copy_activation.Controller:
    """Bootstrap the service, then each owner from disjoint per-slot grants."""
    lines = [".text", "_start:", "cmove c4, c1"]

    def grant(reg: int, address: int, length: int, mask: int) -> None:
        lines.extend([f"li x5, {address}", f"csetaddr c{reg}, c4, x5", f"li x5, {length}",
                      f"csetbounds c{reg}, c{reg}, x5", f"li x5, {mask}", f"candperm c{reg}, c{reg}, x5"])

    def code(address: int, extent: int, target: int | str, mask: int = 0x102) -> None:
        lines.extend(["auipcc c7, 0", f"li x5, {address}", "csetaddr c7, c7, x5", f"li x5, {extent}",
                      "csetbounds c7, c7, x5", f"li x5, {target}", "csetaddr c7, c7, x5",
                      f"li x5, {mask}", "candperm c7, c7, x5"])

    grant(31, base + _PRIVATE, 512, 0xfe)
    lines += ["cspecialrw cnull, mtdc, c31", "sc c4, 80(c31)"]
    if successor is not None:
        lines += ["auipcc c7, 0", f"li x5, {successor}", "csetaddr c7, c7, x5", "csealentry c7, c7",
                  "sc c7, 88(c31)"]
    for address, length, mask, offset in ((base + _CRYPTO_STACK, _SERVICE_STACK, 0xfe, 24),
                                           (tohost, 8, 6, 40), (base + _KEYS, 2048, 2, 64),
                                           (base + _PRIVATE + 512, 32, 6, 72)):
        grant(7, address, length, mask)
        lines += [f"sc c7, {offset}(c31)"]
    if device:
        grant(9, device[0], device[1], 6)
        if redo:
            lines += ["sc c9, 216(c31)"]
            grant(7, base + _READBACK, 2 * pio.VOLUME, 6)
            lines += ["sc c7, 224(c31)"]
            grant(7, base + _READBACK + 2 * pio.VOLUME, pio.SECTOR, 6)
            lines += ["sc c7, 232(c31)"]
        for slot in range(2):
            grant(10, base + _BANK * (slot + 1) + _ROWS + 768, pio.REDO_SNAPSHOT if redo else pio.SNAPSHOT, 6)
            lines += pio.bootstrap(slot, redo=redo)
        lines += ["cmove c9, cnull", "cmove c13, cnull", "cmove c10, cnull", "cmove c17, cnull"]
    for slot in range(2):
        bank = base + _BANK * (slot + 1)
        for offset, length, mask, index in _grants(authenticated, redo=redo):
            grant(7, _service(slot) if sweep and index == 1 else bank + offset, length, mask)
            lines += [f"sc c7, {96 + slot * 40 + index * 8}(c31)"]
    imports = [(_BIND, 48), (_DIGEST, 56)]
    if authenticated:
        imports.extend(((_VERIFY, 184), (_OPEN, 192)))
    for name, offset in imports:
        code(base + _CRYPTO, len(core.text), core.symbols[name][1])
        lines += ["csealentry c7, c7", f"sc c7, {offset}(c31)"]
    entry = client.symbols["_start"][1]
    code(entry, len(client.text), entry)
    lines += ["csealentry c7, c7", "sc c7, 176(c31)"]
    span = _DEVICE_SWITCH_BYTES if device else _SWITCH_BYTES
    code(base, span, "trap", 0x9ca)
    lines += ["cspecialrw cnull, mtcc, c7", "cmove c5, cnull", "cspecialrw cnull, mepcc, c5",
              "lc c2, 24(c31)", *copy_switch._scrub("prepare_boot", 2, _SERVICE_STACK),
              "lc c10, 64(c31)", "li x11, 0", "lc c12, 72(c31)", "lc c1, 48(c31)",
              "cclear 0, 0xe3f9", "cclear 1, 0xffff", "call_ready:", "cjalr c1, c1, 0",
              "return_ready:", "cspecialrw c31, mtdc, cnull", "li x5, 1", "bne x10, x5, refuse",
              "lc c7, 72(c31)", "ld x6, 0(c7)", f"li x5, {domain}", "bne x6, x5, refuse",
              "ld x6, 16(c7)", "li x5, 1", "bne x6, x5, refuse",
              "lc c2, 24(c31)", *copy_switch._scrub("cleanup_boot", 2, _SERVICE_STACK),
              "li x11, 0", "dispatch:", "sd x11, 16(c31)", "li x5, 1", "sd x5, 8(c31)",
              "li x5, 40", "mul x5, x5, x11", "cincoffset c6, c31, x5",
              "lc c10, 96(c6)", "lc c12, 104(c6)", "lc c13, 112(c6)", "lc c14, 120(c6)",
              "lc c2, 128(c6)", "sc c2, 32(c31)"]
    targets = [(0, "edge_binding"), (8, "edge_digest"), (16, "done")]
    if authenticated:
        targets.extend(((24, "edge_verify"), (48, "edge_open")))
    for offset, target in targets:
        code(base, span, target, 0x9cb)
        lines += ["csealentry c7, c7", f"sc c7, {offset}(c2)"]
    lines += ["lc c7, 176(c31)", "cclear 0, 0x837b", "cclear 1, 0xffff", "enter_client:", "cjr c7",
              *_edge(client, "binding"), *_edge(client, "digest", authenticated=authenticated),
              *(_edge(client, "verify", redo=redo) if authenticated else []),
              *(_edge(client, "open") if authenticated else []),
              "invoke:", "cincoffsetimm c30, c31, 256", "li x5, 1", "sd x5, 0(c31)",
              "sc c2, 0(c30)", "sc c1, 8(c30)", "sd x6, 16(c30)", "sd x5, 24(c30)",
              "sd x5, 40(c30)", "sd x5, 48(c30)", "lc c2, 24(c31)", "sc c2, 56(c30)",
              "sc c7, 64(c30)", "li x7, 2", "sd x7, 32(c30)",
              *copy_switch._scrub("prepare", 2, _SERVICE_STACK),
              "la c7, local_call", "li x5, 0xffe", "candperm c7, c7, x5", "cjr c7",
              "local_call:", "li x5, 2", "sd x5, 8(c31)", "sd x5, 48(c30)",
              "lc c10, 64(c31)", "lc c1, 64(c30)", "cclear 0, 0x83f9", "cclear 1, 0xffff",
              "call_core:", "cjalr c1, c1, 0", "return_core:", "cspecialrw c31, mtdc, cnull"]
    for position, expected in ((0, 1), (8, 2), (280, 1), (288, 2), (296, 1), (304, 2)):
        lines += copy_switch._check(position, expected)
    lines += ["cgettag x7, c10", "bnez x7, refuse", "cincoffsetimm c30, c31, 256",
              "li x5, 3", "sd x5, 48(c30)", "sd x10, 72(c30)", "lc c2, 24(c31)",
              *copy_switch._scrub("cleanup", 2, _SERVICE_STACK),
              "lc c2, 0(c30)", "lc c1, 8(c30)", "ld x10, 72(c30)",
              *copy_switch._scrub("pop", 30, 256), "li x5, 1", "sd x5, 8(c31)", "sd x0, 0(c31)",
              "cclear 0, 0xfbf9", "cclear 1, 0xffff", "restore:", "ret",
              "done:", *_check_caller(client, "stop")]
    if redo:
        lines += ["cgettag x7, c10", "bnez x7, refuse", "ld x11, 16(c31)", "bnez x11, second_result",
                  "sd x10, 200(c31)", "li x11, 1", "j dispatch", "second_result:", "sd x10, 208(c31)", "j repair"]
    else:
        lines += ["bnez x10, finish", "ld x11, 16(c31)", "bnez x11, finish", "li x11, 1", "j dispatch"]
    lines += ["trap:", "li x10, 111", "j finish",
              "refuse:", "li x10, 91", "finish:", "cspecialrw c31, mtdc, cnull",
              "lc c7, 40(c31)", "lc c1, 80(c31)", "lc c6, 88(c31)",
              "lc c2, 24(c31)", *copy_switch._scrub("discard", 2, _SERVICE_STACK)]
    for slot in range(2):
        lines += [f"lc c2, {128 + slot * 40}(c31)", *copy_switch._scrub(f"clear_{slot}", 2, _STACK)]
    lines += ["cmove c5, cnull", "cspecialrw cnull, mtdc, c5",
              *copy_switch._scrub("erase", 31, 512), "cclear 0, 0xfb3d", "cclear 1, 0xffff"]
    if successor is not None:
        lines += ["bnez x10, failed", "cmove c7, cnull", "advance:", "cjr c6",
                  "failed:", "cclear 0, 0xfb7f"]
    if sweep:
        lines += _reclaim(base, sweep, delayed=delayed, device=device is not None)
    lines += ["report:", "slli x10, x10, 1", "ori x10, x10, 1", "sd x10, 0(c7)", "halt:", "j halt"]
    if device:
        lines += pio.reader()
    if redo:
        lines += pio.repair()
    result = _assemble("\n".join(lines) + "\n", base)
    if len(result.text) > span:
        raise ValueError("storage switcher exceeds reservation")
    return result


_SWITCH_BYTES = 4096
_DEVICE_SWITCH_BYTES = 8192
_CRYPTO = 0x10000
_CLIENT = 0x20000
_PRIVATE = 0x30000
_CRYPTO_STACK = 0x31000
_KEYS = 0x32000
_READBACK = 0x34000
_BANK = 0x100000
_SERVICES = 0xc0000
_ROWS = 0xc2000
_CLIENT_STACK = 0xd0000
_GRANTS = ((_ROWS, 1024, 2, 0), (_SERVICES, 8192, 0xfe, 1), (0, 524288, 0xfe, 2),
           (0x80000, 262144, 0xfe, 3), (_CLIENT_STACK, _STACK, 0xfe, 4))


def _grants(authenticated: bool, *, redo: bool = False) -> tuple[tuple[int, int, int, int], ...]:
    size = pio.REDO_SNAPSHOT if redo else pio.SNAPSHOT
    return ((_ROWS, 768 + size, 2, 0), *_GRANTS[1:]) if authenticated else _GRANTS


def _tree_inputs(old: bytes, new: bytes, tree: bytes) -> bytes:
    """Keep the predecessor and admission metadata. The bootstrap supplies ciphertext and MAC."""
    successor = bytes(96) + new[96:104] + bytes(12) + new[116:164] + bytes(384 - 164)
    cp, block = storage_resident_tree.CHECKPOINT, storage_resident_tree.BLOCK
    data = old + successor
    exposed = data + tree[cp + block:]
    if (len(tree) != cp + block + storage_resident_tree.VOLUME or len(data) != 768 or
            len(data) + max(pio.SNAPSHOT, pio.REDO_SNAPSHOT) > _CLIENT_STACK - _ROWS or tree[cp:cp + block] in exposed or
            any(value in exposed for value in (new[:39], new[196:228], new[228:260]))):
        raise ValueError("unexpected successor plaintext or invalid resident input size")
    return data


def _service(slot: int) -> int:
    return 0x80008000 + 8192 * slot


def _swept_regions(base: int, *, device: bool = False) -> list[tuple[int, int]]:
    regions = [(base + _PRIVATE, 576), (base + _CRYPTO_STACK, _SERVICE_STACK)]
    for slot in range(2):
        for offset, length, mask, index in _grants(device):
            if mask != 2 or device:
                regions.append((_service(slot) if index == 1 else base + (1 + slot) * _BANK + offset, length))
    return regions


def _reclaim(base: int, sweep: tuple[tuple[int, int], ...], *, delayed: bool = False, device: bool = False) -> list[str]:
    """The returned root in c1 is the only data authority apart from HTIF.

    Check the storage C client's saved crypto and persistence links in its
    typed store. Both point into the service allocation, the latter at an
    interior cursor. Refuse release while those stored tags survive.
    """
    lines = ["bnez x10, report", "publish:"]
    for slot, (word, mask) in enumerate(sweep):
        lines += [f"li x5, {word}", "csetaddr c13, c1, x5", "ld x6, 0(c13)", "bnez x6, unsafe",
                  f"li x6, {mask}", "sd x6, 0(c13)", "fence rw, rw", "ld x5, 0(c13)", "bne x5, x6, unsafe",
                  f"li x5, {base + (slot + 1) * _BANK + 64}", "csetaddr c12, c1, x5",
                  f"before_{slot}:", "cloadtags x11, (c12)", "li x5, 3", "bne x11, x5, unsafe"]
    for i, (start, size) in enumerate(_swept_regions(base, device=device)):
        if delayed and start == base + 2 * _BANK:
            continue
        lines += [f"li x5, {start}", "csetaddr c12, c1, x5", f"li x6, {size // 64}",
                  f"scan_{i}:", "creclaim x11, (c12)", "cincoffsetimm c12, c12, 64",
                  "addi x6, x6, -1", f"bnez x6, scan_{i}"]
    for slot in range(2):
        lines += [f"li x5, {base + (slot + 1) * _BANK + 64}", "csetaddr c12, c1, x5",
                  f"after_{slot}:", "cloadtags x11, (c12)", "bnez x11, unsafe"]
    for slot, (word, _) in enumerate(sweep):
        lines += [f"li x5, {_service(slot)}", "csetaddr c12, c1, x5", "li x6, 1024",
                  f"zero_{slot}:", "sd x0, 0(c12)", "cincoffsetimm c12, c12, 8",
                  "addi x6, x6, -1", f"bnez x6, zero_{slot}", "fence rw, rw",
                  f"li x5, {word}", "csetaddr c13, c1, x5", "sd x0, 0(c13)", "fence rw, rw",
                  "ld x5, 0(c13)", "bnez x5, unsafe",
                  f"li x5, {base + (slot + 1) * _BANK + 64}", "csetaddr c12, c1, x5",
                  "lc c6, 0(c12)", "cgettag x5, c6", "bnez x5, unsafe",
                  "lc c6, 8(c12)", "cgettag x5, c6", "bnez x5, unsafe",
                  f"li x5, {_service(slot)}", "csetaddr c12, c1, x5", "li x6, 8192",
                  "csetbounds c12, c12, x6", "ld x5, 0(c12)", "bnez x5, unsafe",
                  f"li x5, {42 + slot}", "sd x5, 0(c12)"]
    return [*lines, "j report", "unsafe:", "li x10, 92"]


@dataclass(frozen=True)
class Product:
    entry: int
    crypto_entry: int
    storage_entry: int
    sections: tuple[image.FixedSection, ...]
    symbols: dict[str, tuple[str, int]]
    rows: tuple[bytes, ...]
    compiler_sha256: str
    source_sha256: str
    trees: tuple[bytes, ...] = ()
    device: tuple[int, int, bytes] | None = None
    redo: bool = False


_TRAFFIC_DEFECTS = {
    "reacquire": "o->common.reservation[holder].live = 1u;",
    "replacement": "o->common.last_version++;",
    "counter": "o->common.next_token++; o->common.next_token--;",
}


def build(root: Path, work: Path, compiler: Path, *, base: int, successor: int | None = None,
          tohost: int | None = None, control: str | None = None, paired: bool = False,
          reclaim: bool = False, trees: tuple[bytes, ...] = ()) -> Product:
    """Build a development image with the store root in c1 on entry and success."""
    return _build(root, work, compiler, lock=root / compiler_provenance.LOCK, base=base, successor=successor,
                  tohost=tohost, control=control, paired=paired, reclaim=reclaim, trees=trees)


def _build(root: Path, work: Path, compiler: Path, *, lock: Path, base: int, successor: int | None,
           tohost: int | None, control: str | None = None, paired: bool = False, reclaim: bool = False,
           trees: tuple[bytes, ...] = (), recovery: bool = False, redo: bool = False) -> Product:
    """Share storage construction with the replay of the sealed development roster."""
    if base % _BANK or control not in (None, "slot", "length", "output", "delayed", *_TRAFFIC_DEFECTS):
        raise ValueError("unexpected storage placement or control")
    if control == "delayed" and not reclaim:
        raise ValueError("delayed holder requires the sweep campaign")
    provenance, files = compiler_provenance.read(compiler, lock)
    storage = root / "components/storage"
    work.mkdir(parents=True, exist_ok=True)
    source = work / "resident.c"
    if trees and (successor is not None or tohost is not None or not paired):
        raise ValueError("authenticated lookup requires a standalone paired image")
    if redo and not recovery:
        raise ValueError("redo requires checkpoint recovery")
    text = _owner(storage, paired=paired, authenticated=bool(trees), redo=redo)
    if control in _TRAFFIC_DEFECTS:
        text = text.replace(_READS_INCLUDE, (storage / _READS_SOURCE).read_text(encoding="utf-8"))
        if text.count("/* BEGIN_TRAFFIC:") != 1:
            raise ValueError("ambiguous storage traffic control")
        text = text.replace("/* BEGIN_TRAFFIC:", _TRAFFIC_DEFECTS[control] + "\n    /* BEGIN_TRAFFIC:")
    source.write_text(text, encoding="utf-8")
    raw = _compile(root, work, compiler, source)
    imports = (storage / "test/resident_imports.s").read_text(encoding="utf-8")
    if trees:
        imports += "\n" + (storage / "test/resident_verify_import.s").read_text(encoding="utf-8")
    if recovery:
        if not trees or reclaim or control is not None or imports.count("call resident_entry") != 1:
            raise ValueError("checkpoint selection requires the authenticated standalone client")
        # The observer reads each actual selector result before the switcher
        # advances to the other volume, including on a refusal.
        probe = "resident_redo_probe" if redo else "resident_checkpoint_probe"
        imports = imports.replace("call resident_entry", f"call {probe}\ncheckpoint_result:" +
                                  ("" if redo else "\n    li x10, 0"))
    if control in ("slot", "length", "output"):
        site = "lc c5, 8(c2)"
        if imports.count(site) != 1:
            raise ValueError("ambiguous storage digest control")
        mutation = {"slot": "xori x11, x11, 1", "length": "addi x13, x13, 1", "output": "cmove c14, cnull"}
        imports = imports.replace(site, site + "\n    " + mutation[control])
    client_base = base + (0x40000 if trees else _CLIENT)
    client = _assemble(_client_stream(raw, imports, authenticated=bool(trees), redo=redo), client_base,
                       reservation=0x20000 if trees else 0x10000)
    crypto_source = storage / ("test/resident_open_target.c" if trees else _CRYPTO_SOURCE)
    crypto = _assemble(_compile(root, work, compiler, crypto_source), base + _CRYPTO)
    if compiler_provenance.read(compiler, lock) != (provenance, files):
        raise ValueError("storage compiler changed")
    keys, rows = _rows(root, authenticated=bool(trees))
    if trees:
        keys = storage_resident_tree.provision(keys, trees, rows)
    report = base + _PRIVATE + 544 if tohost is None else tohost
    if reclaim and (not paired or successor is not None or tohost is not None):
        raise ValueError("reclamation requires standalone paired clients")
    sweep = tuple(kernel_target.revocation_window(root, _service(i)) for i in range(2)) if reclaim else ()
    device = pio.device(root / PROFILE, trees) if trees else None
    kernel = _kernel(base, client, crypto, report, successor, int.from_bytes(rows[0][116:124], "big"), sweep,
                     delayed=control == "delayed", authenticated=bool(trees), device=device, redo=redo)
    switcher = kernel.text.ljust(_DEVICE_SWITCH_BYTES if device else _SWITCH_BYTES, b"\0")
    sections = [
        image.FixedSection(".storage.switch", base, switcher, executable=True),
        image.FixedSection(".storage.crypto", base + _CRYPTO, crypto.text, executable=True),
        image.FixedSection(".storage.client", client_base, client.text, executable=True),
        image.FixedSection(".storage.private", base + _PRIVATE, bytes(576 if reclaim else 552), writable=True),
        image.FixedSection(".storage.stack", base + _CRYPTO_STACK, bytes(_SERVICE_STACK), writable=True),
        image.FixedSection(".storage.fixture", base + _KEYS, keys),
    ]
    for slot in range(2):
        for offset, size, mask, index in _grants(bool(trees), redo=redo):
            data = b"".join(rows[2 * slot:2 * slot + 2]) if offset == _ROWS else b""
            if trees and offset == _ROWS:
                data = _tree_inputs(rows[2 * slot], rows[2 * slot + 1], trees[slot])
            address = _service(slot) if reclaim and index == 1 else base + (slot + 1) * _BANK + offset
            sections.append(image.FixedSection(f".storage.{slot}.{index}", address, data.ljust(size, b"\0"),
                                               writable=mask != 2 or device is not None))
    symbols: dict[str, tuple[str, int]] = {}
    if redo:
        sections.append(image.FixedSection(".storage.readback", base + _READBACK,
                                           bytes(2 * pio.VOLUME + pio.SECTOR), writable=True))
        symbols["storage.switch.repair"] = (".storage.switch", kernel.symbols["repair"][1])
    if recovery:
        symbols["storage.client.checkpoint_result"] = (".storage.client", client.symbols["checkpoint_result"][1])
    if trees:
        for image_name, program, names in (("switch", kernel, ("edge_verify", "edge_open")),
                                           ("client", client, ("resume_verify", "resume_open", "vos_typed_tree_lookup",
                                                               "vos_storage_typed_read_extent", "vos_resident_publish",
                                                               "vos_resident_replace", "vos_resident_retire_predecessor")),
                                           ("crypto", crypto, (_VERIFY, _OPEN, "vos_crypto_core_open"))):
            for label in names:
                symbols[f"storage.{image_name}.{label}"] = (f".storage.{image_name}", program.symbols[label][1])
    if reclaim:
        for label, (_, pc) in kernel.symbols.items():
            if label.startswith(("before_", "scan_", "after_", "zero_")) or label == "publish":
                symbols[f"storage.switch.{label}"] = (".storage.switch", pc)
    lifecycle = ("vos_resident_admit", "vos_resident_close", "vos_resident_generation", "vos_resident_grants",
                 "vos_resident_crash", "vos_resident_renew", "vos_resident_retire") if paired else ()
    for name, program, labels in (
        ("switch", kernel, ("_start", "call_ready", "return_ready", "edge_binding", "edge_digest", "call_core",
                            "return_core", "prepare", "cleanup", "cleanup_boot", "pop", "restore", "done",
                            "finish", "refuse", "advance" if successor is not None else "report")),
        ("client", client, ("_start", "read_window", "vos_resident_begin", "vos_resident_complete",
                            "vos_storage_typed_lookup", "vos_storage_typed_verify_retained_pio",
                            "vos_storage_typed_verify_resident_pio", "resume_digest", "resume_binding", *lifecycle)),
        ("crypto", crypto, (_BIND, _DIGEST)),
    ):
        for label in labels:
            symbols[f"storage.{name}.{label}"] = (f".storage.{name}", program.symbols[label][1])
    if tohost is None:
        symbols["tohost"] = (".storage.private", report)
    return Product(base, crypto.symbols[_BIND][1], client_base, tuple(sections), symbols, rows,
                   str(provenance["compiler_sha256"]), receipts.digest_bytes(text.encode()), trees, device, redo)


class Observer:
    """Observe just the storage span of one shared physical commit trace."""

    def __init__(self, product: Product) -> None:
        self.product = product
        self.base = product.entry
        self.labels = {pc: name.split(".")[-1] for name, (_, pc) in product.symbols.items()}
        self.keys = next(s.data for s in product.sections if s.name == ".storage.fixture")
        self.words = {s.addr + 4 * i: word for s in product.sections if s.executable
                      for i, (word,) in enumerate(struct.iter_unpack("<I", s.data))}
        self.registers: dict[int, tuple[int, int]] = {}
        self.pc = 0
        self.order: int | None = None
        self.entered = self.finished = False
        self.expected_exit = 0
        self.slot = -1
        self.bank = 0
        self.service = 0
        self.windows: list[dict[str, Any]] = []
        self.active = False
        self.input_address = self.output_address = self.digest_bytes = 0
        self.payload: dict[int, int] = {}
        self.reply: dict[int, int] = {}
        self.rounds: list[bytes] = []
        self.auth_events: list[tuple[str, bool]] = []
        self.opens: list[bool] = []
        self.node_opens: list[bool] = []
        self.node_address: int | None = None
        self.edge = self.kind = ""
        self.counts: Counter[str] = Counter()
        self.calls: Counter[str] = Counter()
        self.output: list[tuple[int, int]] = []
        self.bounds = (0, 0)
        self.start = self.private = self.common = 0
        self.stack_cleared = self.frame_cleared = 0

    def feed(self, kind: str, order: int | None, fields: tuple[int, ...]) -> None:
        if kind == "I":
            pc, word = fields
            if pc == self.base:
                if self.entered:
                    raise ValueError("duplicate storage entry")
                self.entered = True
            if not self.entered or self.finished:
                if pc in self.words and "storage.switch.advance" in self.product.symbols:
                    raise ValueError("storage execution outside its activation")
                return
            if order is None or (self.order is not None and order != self.order + 1) or self.words.get(pc) != word:
                raise ValueError("storage instruction order or loaded word")
            self.order, self.pc = order, pc
            if pc in self.labels:
                self._visit(self.labels[pc], order)
        elif self.entered and not self.finished:
            if kind == "T":
                raise ValueError("unexpected storage trap")
            if kind == "X":
                register, tag, value = fields
                if 10 <= register <= 14:
                    self.registers[register] = tag, value
            elif kind in ("R", "W"):
                self._memory(kind, fields)

    def _visit(self, name: str, order: int) -> None:
        if self.pc == self.product.storage_entry:
            self.slot += 1
            if (self.slot >= 2 or self.counts["done"] != self.slot or self.counts["return_ready"] != 1
                    or self.registers[11] != (0, self.slot) or self.stack_cleared != _SERVICE_STACK):
                raise ValueError("storage instance entry before crypto readiness or wrong slot")
            self.bank = self.base + (self.slot + 1) * _BANK
            self.service = (_service(self.slot) if "storage.switch.publish" in self.product.symbols
                            else self.bank + _SERVICES)
            for offset, size, mask, index in _grants(bool(self.product.trees), redo=self.product.redo)[:4]:
                reg = (10, 12, 13, 14)[index]
                address = self.service if index == 1 else self.bank + offset
                if self.registers[reg] != (1, _data_capability(address, size, 1 if mask == 2 else 9)):
                    raise ValueError("storage cross-instance grant")
        if name in ("edge_binding", "edge_digest", "edge_verify", "edge_open", "call_ready"):
            if self.edge or self.kind:
                raise ValueError("nested storage call")
            self.edge = {"edge_digest": _DIGEST, "edge_verify": _VERIFY, "edge_open": _OPEN}.get(name, _BIND)
            self.stack_cleared = self.frame_cleared = 0
        elif name in (_BIND, _DIGEST, _VERIFY, _OPEN):
            self._entry(name)
        elif name in ("return_ready", "return_core"):
            self._returned()
        elif name in ("resume_binding", "resume_digest", "resume_verify", "resume_open") and self.edge:
            # All imports reach the common restore at the digest link.
            if (self.edge != {"resume_binding": _BIND, "resume_digest": _DIGEST,
                              "resume_verify": _VERIFY, "resume_open": _OPEN}[name]
                    or self.kind or (self.stack_cleared, self.frame_cleared) != (_SERVICE_STACK, 256)):
                raise ValueError("incomplete crypto return cleanup")
            self.edge = ""
        elif name == "done":
            if self.edge or self.kind or self.registers[10] != (0, 0) or len(self.windows) != self.slot + 1:
                raise ValueError("incomplete resident delivery")
        elif name in ("report", "advance"):
            if self.registers[10] != (0, self.expected_exit):
                raise ValueError("storage failed")
            self.finished = True
        elif name == "read_window":
            self._window(order)
        self.counts[name] += 1
        if self.active:
            self.calls[name] += 1

    def _entry(self, name: str) -> None:
        slot = max(0, self.slot)
        if self.kind or self.edge != name or self.registers[11] != (0, slot):
            raise ValueError("crypto edge or slot mismatch")
        if self.registers[10] != (1, _data_capability(self.base + _KEYS, 2048, 1)):
            raise ValueError("crypto grant mismatch")
        self.kind = name
        if name in (_DIGEST, _VERIFY, _OPEN):
            widths = (39, 164)
            if self.product.trees:
                widths = {_VERIFY: _verify_lengths(self.product.redo),
                          _OPEN: (storage_resident_tree.OPEN_REQUEST, storage_resident_tree.NODE_REQUEST),
                          _DIGEST: (*widths, storage_resident_tree.BLOCK)}[name]
            tag, self.digest_bytes = self.registers[13]
            self.input_address = self.registers[12][1] & 0xffffffff
            if (tag or self.digest_bytes not in widths or
                    self.registers[12] != (1, _data_capability(self.input_address, self.digest_bytes, 1))):
                raise ValueError("resident input grant")
            self.payload.clear()
            self.reply.clear()
            self.output_address = self.registers[14][1] & 0xffffffff
            length = self._open_length() if name == _OPEN else 32
            if self.registers[14] != (1, _data_capability(self.output_address, length, 1 if name == _VERIFY else 2)):
                raise ValueError("resident output grant")
            if name == _OPEN and self.digest_bytes == storage_resident_tree.NODE_REQUEST:
                if (not self.bank <= self.output_address <= self.bank + _GRANTS[2][1] - length or
                        self.node_address not in (None, self.output_address)):
                    raise ValueError("root opening outside the selected store or changed reply")
                self.node_address = self.output_address
            if (name == _DIGEST and self.digest_bytes == storage_resident_tree.BLOCK and
                    (self.input_address != self.node_address or
                     self.node_opens != ([True] if self.product.redo else [False, True]))):
                raise ValueError("root digest must use the authenticated leaf")

    def _returned(self) -> None:
        if self.kind == _VERIFY:
            self._verified_checkpoint()
        elif self.kind == _OPEN:
            if self.digest_bytes == storage_resident_tree.NODE_REQUEST:
                self._opened_node()
            else:
                self._opened_extent()
        elif not self.kind or self.registers[10] != (0, 1):
            raise ValueError("unsuccessful crypto return")
        if self.kind == _DIGEST:
            if len(self.payload) != self.digest_bytes or len(self.reply) != 32:
                raise ValueError("missing digest input or reply bytes")
            payload = bytes(self.payload[i] for i in range(self.digest_bytes))
            pos = self.slot * 384
            key = self.keys[pos + 56:pos + 88]
            data = b"VOSKDIG1" + self.keys[pos + 8:pos + 16] + len(payload).to_bytes(8, "little") + payload
            if hmac.digest(key, data, "sha256") != bytes(self.reply[i] for i in range(32)):
                raise ValueError("wrong protected digest")
            if self.digest_bytes == storage_resident_tree.BLOCK:
                self._auth_event("root", payload)
            elif self.active:
                self.rounds.append(payload)
        if self.slot == -1:
            self.edge = ""
        self.kind = ""

    def _open_length(self) -> int:
        return storage_resident_tree.BLOCK if self.digest_bytes == storage_resident_tree.NODE_REQUEST else 39

    def _opened_node(self) -> None:
        tree = self.product.trees[self.slot]
        cp, size = storage_resident_tree.CHECKPOINT, storage_resident_tree.BLOCK
        expected = bytearray(storage_resident_tree.node_request(tree))
        valid = bool(self.node_opens)
        if not valid:
            expected[16] ^= 1
        if (self.active or self.opens or len(self.node_opens) >= 2 or
                self.auth_events != [("checkpoint", True)] * (len(self.node_opens) + 1) or
                self.payload != dict(enumerate(expected)) or self.registers[10] != (0, int(valid)) or
                self.reply != dict(enumerate(tree[cp:cp + size] if valid else bytes(size)))):
            raise ValueError("unexpected root open request, checkpoint, verdict or output")
        self.node_opens.append(valid)

    def _opened_extent(self) -> None:
        row = self.product.rows[self.slot * 2 + 1]
        expected = bytearray(row[260:260 + storage_resident_tree.OPEN_REQUEST])
        valid = bool(self.opens)
        if not valid:
            expected[16] ^= 1
        if (self.active or len(self.opens) >= 2 or self.payload != dict(enumerate(expected)) or
                self.registers[10] != (0, int(valid)) or
                self.reply != dict(enumerate(row[:39] if valid else bytes(39)))):
            raise ValueError("unexpected extent open request, verdict or output")
        self.opens.append(valid)

    def _auth_event(self, kind: str, payload: bytes) -> None:
        tree = self.product.trees[self.slot]
        cp = storage_resident_tree.CHECKPOINT
        expected = tree[:cp] if kind == "checkpoint" else tree[cp:cp + storage_resident_tree.BLOCK]
        damaged = bytearray(expected)
        damaged[184 if kind == "checkpoint" else 128] ^= 1
        if payload != expected and payload != damaged:
            raise ValueError(f"unexpected {kind} bytes")
        self.auth_events.append((kind, payload == expected))

    def _verified_checkpoint(self) -> None:
        if len(self.payload) != storage_resident_tree.CHECKPOINT or len(self.reply) != 32:
            raise ValueError("missing checkpoint bytes")
        payload = bytes(self.payload[i] for i in range(self.digest_bytes))
        expected = bytes(self.reply[i] for i in range(32))
        pos = self.slot * 384
        valid = hmac.digest(self.keys[pos + 88:pos + 120], payload, "sha256") == expected
        if self.registers[10] != (0, int(valid)) or expected != self.product.rows[2 * self.slot + 1][164:196]:
            raise ValueError("wrong protected checkpoint verdict or expected MAC")
        self._auth_event("checkpoint", payload)

    def _window(self, order: int) -> None:
        args = [self.registers[i] for i in range(10, 15)]
        start, output, end, slot, opening = (value for _, value in args)
        if (any(tag for tag, _ in args) or opening != int(not self.active)
                or slot != self.slot or slot != len(self.windows) or end != output or output - start != 96
                or not self.service <= start < output <= self.service + 8192 - 39):
            raise ValueError("resident read window shape")
        self.active = bool(opening)
        if opening:
            self.bounds = (start, output)
            self.start = order
            self.output.clear()
            self.rounds.clear()
            self.calls.clear()
            self.common = self.private = 0
            return
        self._check_window(slot, start, output, order)

    def _check_window(self, slot: int, start: int, output: int, order: int) -> None:
        old, new = self.product.rows[2 * slot:2 * slot + 2]
        expected: list[tuple[int, int]] = []
        for payload in (b"", b"", old[1:39] if slot else b"", new[:39]):
            expected.append((0, 0xa5))
            expected.extend(enumerate(payload))
        per_round = (old, old, new) if slot else (new,)
        if (self.bounds != (start, output) or self.output != expected * _ROUNDS or
                self.rounds != [data for row in per_round for data in (row[:39], row[64:228])] * _ROUNDS):
            raise ValueError("wrong resident payload, receipt or output")
        expected_calls = {"vos_resident_begin": slot + 1, "vos_resident_complete": 4,
                          "vos_storage_typed_verify_resident_pio": slot + 1,
                          "vos_storage_typed_verify_retained_pio": slot + 1,
                          "vos_storage_typed_lookup": len(per_round), _DIGEST: 2 * len(per_round)}
        if not self.private or any(self.calls[name] != n * _ROUNDS for name, n in expected_calls.items()):
            raise ValueError("incomplete resident workload")
        self.windows.append({"slot": slot, "open_order": self.start, "close_order": order,
                             "payload_bytes": len(self.output) - 4 * _ROUNDS,
                             "common_stores": self.common, "private_stores": self.private,
                             "calls": {name: self.calls[name] for name in (*expected_calls, _BIND)}})

    def _memory(self, kind: str, fields: tuple[int, ...]) -> str | None:
        address, width, tag, value = fields
        limit = address + width
        if self.base + _KEYS <= address < self.base + _KEYS + 1536:
            slot = self.base + _KEYS + 384 * max(0, self.slot)
            if not self.kind or kind != "R" or not slot <= address < limit <= slot + 384:
                raise ValueError("crypto slot access outside assigned domain")
        if self.kind == _VERIFY and kind == "R":
            for target, length, observed in ((self.input_address, self.digest_bytes, self.payload),
                                              (self.output_address, 32, self.reply)):
                if target <= address < target + length:
                    if width != 1 or tag:
                        raise ValueError("unexpected checkpoint memory width")
                    observed[address - target] = value
        if self.kind == _DIGEST:
            target = self.input_address if kind == "R" else self.output_address
            if target <= address < target + (self.digest_bytes if kind == "R" else 32):
                if width != 1 or tag:
                    raise ValueError("unexpected digest memory width")
                (self.payload if kind == "R" else self.reply)[address - target] = value
        if self.kind == _OPEN:
            if kind == "R" and self.input_address <= address < self.input_address + self.digest_bytes:
                index = address - self.input_address
                if width != 1 or tag or self.payload.setdefault(index, value) != value:
                    raise ValueError("unexpected protected extent input")
            stack = self.base + _CRYPTO_STACK
            if kind == "W" and not stack <= address < limit <= stack + _SERVICE_STACK:
                if (width != 1 or tag or address != self.output_address + len(self.reply) or
                        len(self.reply) >= self._open_length()):
                    raise ValueError("unexpected protected extent output")
                self.reply[len(self.reply)] = value
        if kind != "W":
            return None
        label = self.labels.get(self.pc)
        if label in ("cleanup", "cleanup_boot", "pop"):
            frame = label == "pop"
            expected = self.base + (_PRIVATE + 256 + self.frame_cleared if frame
                                    else _CRYPTO_STACK + self.stack_cleared)
            if fields != (expected, 8, 0, 0):
                raise ValueError("inexact storage scrub")
            if frame:
                self.frame_cleared += 8
            else:
                self.stack_cleared += 8
        if not self.active:
            return None
        start, output = self.bounds
        if self.base + _PRIVATE <= address < limit <= self.base + _PRIVATE + 512:
            if not self.base <= self.pc < self.base + (_DEVICE_SWITCH_BYTES if self.product.device else _SWITCH_BYTES):
                raise ValueError("storage private frame write")
            return "switch"
        if self.base + _CRYPTO_STACK <= address < limit <= self.base + _CRYPTO_STACK + _SERVICE_STACK:
            return "crypto_stack"
        if self.bank + _CLIENT_STACK <= address < limit <= self.bank + _CLIENT_STACK + _STACK:
            return "client_stack"
        if start <= address < limit <= output:
            self.private += 1
            return "private"
        if output <= address < limit <= output + 39 and width == 1 and not tag:
            self.output.append((address - output, value))
            return "reply"
        if self.service <= address < limit <= start:
            self.common += 1
            return "common"
        raise ValueError("undeclared resident write")

    def finish(self) -> dict[str, Any]:
        self._check_returns()
        if len(self.windows) != 2:
            raise ValueError("incomplete protected storage trace")
        if any(window["common_stores"] for window in self.windows):
            raise ValueError("common owner writes during resident reads")
        return {"windows": self.windows, "live_digests": self.counts[_DIGEST],
                "live_domain_queries": self.counts[_BIND], "scrubbed_returns": self.counts["restore"],
                "compiler_sha256": self.product.compiler_sha256, "owner_source_sha256": self.product.source_sha256,
                "native_successor_lookup": not self.product.trees, "production_admission": False}

    def _check_returns(self) -> None:
        if (not self.finished or self.active or self.counts["done"] != 2
                or self.counts["return_core"] != self.counts["restore"]
                or self.counts["return_core"] + 1 != sum(self.counts[k] for k in (_BIND, _DIGEST, _VERIFY, _OPEN))):
            raise ValueError("incomplete protected storage trace")


@lru_cache(maxsize=16384)
def _store(word: int) -> tuple[int, int, int, int, bool] | None:
    """Classify the paired image's retired instructions with the scalar dialect.

    Reject unreviewed memory writers such as atomics, block zero and indexed
    stores. The bounded workload uses immediate stores only.
    """
    for row in composition_packet._scalar_profile_rows_by_opcode()[word & 127]:
        if not composition_packet._row_matches_word(word, row):
            continue
        if row.ctor in ("StoreCapImm", "STORE"):
            value, offset, base = (composition_packet._decode_slot(word, s) for s in row.slots)
            return value, offset, base, composition_packet._STORE_WIDTHS[row], row.ctor == "StoreCapImm"
        if row.ctor not in {"CIndexedStore", "CReclaim"}:
            return None
        break
    raise ValueError(f"unsupported instruction in resident read window: {word:#010x}")


class PairedObserver(Observer):
    """Attribute every retired store and verify both holders' fixed-reservation prefixes."""

    def __init__(self, product: Product) -> None:
        super().__init__(product)
        self.registers[0] = (0, 0)
        self.expected_write: tuple[int, ...] | None = None
        self.writers: Counter[str] = Counter()
        self.charges: Counter[str] = Counter()
        self.private_writes: list[tuple[int, ...]] = []
        self.prefixes: list[dict[str, Any]] = []
        self.cuts: Counter[str] = Counter()
        self.late_output: list[tuple[int, int]] = []
        self.after_replace: list[tuple[str, tuple[tuple[int, int], ...], int]] = []
        self.open_output: tuple[int, int] | None = None
        self.admission: list[tuple[bytes, bytes]] = []
        self.open_writes: list[tuple[int, ...]] = []
        self.published = False
        self.device_events: list[pio.Effect] = []
        self.repair_events: list[pio.Effect] = []
        self.repairing = False
        self.device_blocks: list[int] = []
        self.copies: list[bool] = []
        self.snapshot_addresses = (self.base + _BANK + _ROWS + 768, self.base + 2 * _BANK + _ROWS + 768)
        self.fence_after: int | None = None
        self.last_pc = 0

    @override
    def _returned(self) -> None:
        admission = self.open_output is not None and self.kind == _DIGEST and self.digest_bytes in (39, 164)
        super()._returned()
        if admission:
            self.admission.append((bytes(self.payload[i] for i in range(self.digest_bytes)),
                                   bytes(self.reply[i] for i in range(32))))

    @override
    def _verified_checkpoint(self) -> None:
        if not self.product.device or len(self.copies) == 2:
            super()._verified_checkpoint()
            return
        offset = len(self.copies) * storage_resident_tree.CHECKPOINT_SPAN
        start = self.snapshot_addresses[self.slot] + offset
        volume = self.product.trees[self.slot][-storage_resident_tree.VOLUME:]
        at = storage_resident_tree.CHECKPOINT_SECTOR * storage_resident_tree.SECTOR + offset
        generation = int.from_bytes(volume[at + 32:at + 40], "little")
        size = storage_resident_tree.CHECKPOINT_SIZES.get(generation, storage_resident_tree.CHECKPOINT)
        payload, mac = volume[at:at + size], volume[at + size:at + size + 32]
        key = self.slot * 384 + 88
        valid = hmac.digest(self.keys[key:key + 32], payload, "sha256") == mac
        if (self.digest_bytes != size or self.input_address != start or self.output_address != start + size or
                self.payload != dict(enumerate(payload)) or self.reply != dict(enumerate(mac)) or
                self.registers[10] != (0, int(valid))):
            raise ValueError("checkpoint copy grant, bytes or verdict mismatch")
        self.copies.append(valid)

    @override
    def feed(self, kind: str, order: int | None, fields: tuple[int, ...]) -> None:
        if kind == "I" and self.expected_write is not None:
            raise ValueError("missing retired resident store")
        if kind == "I" and (self.slot < 0 or self.repairing):
            self.last_pc = self.pc
            if self.fence_after is not None and fields != (self.fence_after, pio.FENCE):
                raise ValueError("missing device trailing fence")
            self.fence_after = None
        if kind == "X":
            reg, tag, value = fields
            if reg == 0 or reg > 31:
                raise ValueError("unexpected resident register")
            self.registers[reg] = (tag, value)
        super().feed(kind, order, fields)
        if self.active and kind == "I" and (store := _store(fields[1])) is not None:
            source, offset, base, width, capability = store
            if source not in self.registers or base not in self.registers or not self.registers[base][0]:
                raise ValueError("missing resident store operand")
            tag, value = self.registers[source]
            address = (self.registers[base][1] & ((1 << 36) - 1)) + offset
            self.expected_write = (address, width, tag if capability else 0, value & ((1 << (8 * width)) - 1))

    @override
    def _memory(self, kind: str, fields: tuple[int, ...]) -> str | None:
        if self.product.device:
            device, size, _ = self.product.device
            address, width, tag, value = fields
            mmio = device < address + width and address < device + size
            readback = self.base + _READBACK
            capture = (self.product.redo and kind == "W" and
                       readback < address + width and address < readback + 2 * pio.VOLUME)
            snapshot = pio.REDO_SNAPSHOT if self.product.redo else pio.SNAPSHOT
            if mmio or capture:
                if (((self.slot >= 0 or capture) and not self.repairing) or tag or width != 8 or
                        not self.base <= self.pc < self.base + _DEVICE_SWITCH_BYTES):
                    raise ValueError("unexpected storage device access or snapshot change")
                if mmio:
                    if self.pc != self.last_pc + 4 or self.words[self.last_pc] != pio.FENCE:
                        raise ValueError("missing device leading fence")
                    self.fence_after = self.pc + 4
                (self.repair_events if self.repairing else self.device_events).append((kind, address, value))
            elif kind == "W" and any(start - 768 < address + width and address < start + snapshot
                                     for start in self.snapshot_addresses):
                if self.slot >= 0 or tag or width != 8:
                    raise ValueError("unexpected storage device access or snapshot change")
                self.device_events.append((kind, address, value))
        if self.open_output is not None and kind == "W":
            out, length = self.open_output
            address, width, _, _ = fields
            if any(address < at + size and at < address + width for at, size in ((out, 39), (length, 8))):
                self.open_writes.append(fields)
        if self.active and kind == "W":
            if fields != self.expected_write:
                raise ValueError(f"unexpected resident store {fields}, expected {self.expected_write}")
            self.expected_write = None
        region = super()._memory(kind, fields)
        if region is not None:
            self.writers[region] += 1
            self.charges[region] += fields[1]
            if region == "private":
                self.private_writes.append((fields[0] - self.bounds[0], *fields[1:]))
        elif (kind == "W" and self.slot >= 0 and self.slot + 1 == len(self.windows)
              and self.counts["done"] == self.slot):
            output = self.bounds[1]
            address, width, tag, value = fields
            if address < output + 39 and output < address + width:
                if width != 1 or tag:
                    raise ValueError("invalid resident output after read window")
                self.late_output.append((address - output, value))
        return region

    @override
    def _visit(self, name: str, order: int) -> None:
        if self.active and name == "vos_resident_begin" and self.calls[name] in (2, 4):
            self._prefix()
        super()._visit(name, order)
        if self.pc == self.product.storage_entry:
            if self.slot == 0 and self.product.device:
                self.device_blocks = pio.verify(self.device_events, self.product.device[0],
                                                self.snapshot_addresses, self.product.trees, redo=self.product.redo)
            self.cuts.clear()
            self.copies.clear()
            self.auth_events.clear()
            self.opens.clear()
            self.node_opens.clear()
            self.node_address = None
            self.published = False
            self.late_output.clear()
            self.after_replace.clear()
        if name == "vos_storage_typed_read_extent":
            out, length = (self.registers[i][1] & ((1 << 36) - 1) for i in (15, 17))
            stack = self.bank + _CLIENT_STACK
            if (self.published or self.node_opens != [False, True] or self.open_writes or self.registers[14] != (0, 39) or
                    self.registers[16] != (0, 39) or not self.registers[15][0] or not self.registers[17][0] or
                    not stack + 56 <= out <= stack + _STACK - 39 or not stack + 56 <= length <= stack + _STACK - 8 or
                    not (out + 39 <= length or length + 8 <= out) or
                    self.counts[name] != len(self.opens) + 1 + 2 * self.slot or
                    (self.open_output is not None and self.open_output != (out, length))):
                raise ValueError("extent reader changed outputs on refusal or used wrong arguments")
            self.open_output = out, length
        if name == "edge_open" and self.product.device and self.copies != [True, True]:
            raise ValueError("missing primary or mirrored checkpoint verification")
        if name == "vos_crypto_core_open" and (
                self.kind != _OPEN or self.counts[name] != len(self.node_opens) + len(self.opens) + 1 + 4 * self.slot):
            raise ValueError("unexpected crypto core open call")
        if name == "vos_resident_publish" and not self.published:
            self._publication()
        if name.startswith("vos_resident_"):
            self.cuts[name.removeprefix("vos_resident_")] += 1
        if self.cuts["replace"] and name in ("vos_resident_complete", "vos_resident_grants"):
            end = 18 if name == "vos_resident_complete" else 12
            args = tuple(self.registers[reg] for reg in range(10, end))
            self.after_replace.append((name, args, len(self.late_output)))
        if name == "read_window" and self.active:
            if self.product.trees:
                if (not self.published or self.cuts.pop("publish", 0) != 1 or
                        self.auth_events != [("checkpoint", True)] * 2 + [("checkpoint", True), ("root", True)] * 2):
                    raise ValueError("missing authenticated extent admission")
                self.auth_events.clear()
            if self.cuts != {"admit": 2}:
                raise ValueError("paired reservations must precede all reads")
            self.writers.clear()
            self.charges.clear()
            self.private_writes.clear()
            self.prefixes = []
        if name == "done":
            expected = {"admit": 3, "renew": 3, "close": 2, "grants": 2, "crash": 1, "retire": 1,
                        "begin": 10, "complete": 12}
            failures = 4
            predecessor: list[tuple[int, int]] = []
            if self.product.trees:
                expected.update({"admit": 5, "begin": 12, "complete": 21, "grants": 4,
                                 "replace": 1, "retire_predecessor": 1, "publish": 1})
                failures += 2
                checks = [("checkpoint", True), ("root", True)] * 6
                checks.extend([("checkpoint", False), ("checkpoint", True), ("root", False),
                               ("checkpoint", True), ("root", True)])
                old, current = self.product.rows[2 * self.slot:2 * self.slot + 2]
                self._check_replacement(int.from_bytes(current[116:124], "big"))
                predecessor.append((0, 0xa5))
                predecessor.extend(enumerate(current[1:39]))
                predecessor.append((0, 0xa5))
                checks.extend([("checkpoint", True), ("root", True)])
                if self.slot:
                    checks.extend([("checkpoint", True), ("root", True)] * 2)
                    predecessor.extend(enumerate(old[1:39]))
                else:
                    expected["generation"] = 1
                if self.auth_events != checks:
                    raise ValueError("missing checkpoint or root fault and recovery")
                self.windows[self.slot]["authentication"] = self.auth_events.copy()
                self.windows[self.slot]["predecessor_bytes"] = 38 if self.slot else 0
                self.windows[self.slot]["replacement_bytes"] = 38
                self.windows[self.slot]["replacement_calls"] = self.after_replace.copy()
                self.windows[self.slot]["extent_open_verdicts"] = self.opens.copy()
                self.windows[self.slot]["node_open_verdicts"] = self.node_opens.copy()
            peer = self.product.rows[2 * self.slot + 1][1]
            replies = [(0, 0xa5)] * failures + [(0, peer)] + [(0, 0xa5)] * 2 + predecessor
            if self.cuts != expected or self.late_output != replies:
                raise ValueError("incomplete paired resident lifecycle or late output")
            self.windows[self.slot]["lifecycle_calls"] = dict(self.cuts)

    def _check_replacement(self, domain: int) -> None:
        """Bind both outstanding requests to distinct handles and receipts on the same owner."""
        if len(self.after_replace) != 9:
            raise ValueError("incomplete replacement history")
        first, second = (self.after_replace[i][1] for i in (0, 1))
        if len(first) != 8 or len(second) != 8:
            raise ValueError("wrong replacement entry")
        owner, prior, receipt, destination = (first[i] for i in (0, 1, 6, 7))
        fresh, successor = second[1], second[6]
        if (not all(grant[0] for grant in (owner, prior, receipt, destination, fresh, successor)) or
                (prior[1] ^ fresh[1]) & ((1 << 36) - 1) == 0 or
                (receipt[1] ^ successor[1]) & ((1 << 36) - 1) == 0 or
                destination[1] & ((1 << 36) - 1) != self.bounds[1]):
            raise ValueError("wrong replacement grants")
        writes = self.after_replace[0][2]

        def complete(handle: tuple[int, int], caller: int, now: int, policy: int, proof: tuple[int, int],
                     added: int = 0) -> tuple[str, tuple[tuple[int, int], ...], int]:
            args = owner, handle, (0, caller), (0, 1), (0, now), (0, policy), proof, destination
            return "vos_resident_complete", args, writes + added

        if self.after_replace != [
            complete(prior, domain, 3, 1, receipt),
            complete(fresh, domain ^ 1, 4, 1, successor),
            complete(fresh, domain, 4, 1, receipt),
            complete(prior, domain, 4, 2, successor),
            ("vos_resident_grants", (owner, (0, 2)), writes),
            complete(prior, domain, 4, 2, receipt),
            complete(fresh, domain, 4, 1, successor),
            ("vos_resident_grants", (owner, (0, 3)), writes + 38),
            complete(prior, domain, 5, 2, receipt, 39),
        ]:
            raise ValueError("replacement request, authority or reply order mismatch")

    def _publication(self) -> None:
        if (self.open_output is None or self.node_opens != [False, True] or self.opens != [False, True] or
                self.counts["vos_storage_typed_read_extent"] != 2 * (self.slot + 1) or
                self.counts["vos_crypto_core_open"] != 4 * (self.slot + 1)):
            raise ValueError("missing live protected extent calls")
        out, length = self.open_output
        row = self.product.rows[2 * self.slot + 1]
        data = row[:39]
        expected = [(out + i, 1, 0, byte) for i, byte in enumerate(data)]
        if (self.open_writes != [*expected, (length, 8, 0, 39)] or self.registers[13] != (0, 39)
                or not self.registers[12][0] or self.registers[12][1] & ((1 << 36) - 1) != out):
            raise ValueError("extent publication differs from authenticated reader output")
        if self.admission != [(data, row[196:228])] * 2 + [(row[64:228], row[228:260])]:
            raise ValueError("successor admission differs from native publication")
        self.admission.clear()
        self.open_output = None
        self.open_writes.clear()
        self.published = True

    def _prefix(self) -> None:
        completed = self.calls["vos_resident_complete"]
        self.prefixes.append({"reads": completed, "stores": dict(self.writers), "bytes_written": dict(self.charges),
                              "payload_bytes": len(self.output) - completed})

    @override
    def _check_window(self, slot: int, start: int, output: int, order: int) -> None:
        self._prefix()
        row = self.product.rows[2 * slot + 1]
        expected = []
        for data in (row[1:39], row[:39], row[38:39], row[38:39], b"", b""):
            expected.append((0, 0xa5))
            expected.extend(enumerate(data))
        if (self.bounds != (start, output) or self.output != expected or
                self.rounds != [row[:39], row[64:228]] * 6):
            raise ValueError("wrong paired resident payload, receipt or output")
        expected_calls = {"vos_resident_begin": 6, "vos_resident_complete": 6,
                          "vos_storage_typed_verify_resident_pio": 6,
                          "vos_storage_typed_verify_retained_pio": 0, "vos_storage_typed_lookup": 6,
                          _DIGEST: 12, _BIND: 6}
        if self.product.trees:
            expected_calls.update({_VERIFY: 6, _DIGEST: 18, _BIND: 12, "vos_typed_tree_lookup": 6})
            if self.auth_events != [("checkpoint", True), ("root", True)] * 6:
                raise ValueError("incomplete paired tree authentication")
        forbidden = ("admit", "renew", "close", "grants", "crash", "generation", "retire")
        if (any(self.calls[k] != v for k, v in expected_calls.items()) or
                any(self.calls["vos_resident_" + name] for name in forbidden) or
                [(p["reads"], p["payload_bytes"]) for p in self.prefixes] != [(2, 77), (4, 79), (6, 79)]):
            raise ValueError(f"unexpected paired workload: {self.calls}")
        sequences = [write for write in self.private_writes if write[0] >= 80]
        if sequences != [(80 + 8 * holder, 8, 0, seq) for seq in (1, 2, 3) for holder in (0, 1)]:
            raise ValueError("missing independent holder sequences")
        self.windows.append({"slot": slot, "open_order": self.start, "close_order": order,
                             "payload_bytes": len(self.output) - 6, "common_stores": self.common,
                             "private_stores": self.private, "prefixes": self.prefixes, "calls": expected_calls})

    @override
    def finish(self) -> dict[str, Any]:
        if self.expected_write is not None:
            raise ValueError("missing retired resident store")
        result = super().finish()
        if self.product.device:
            if not self.device_blocks:
                raise ValueError("missing device reads")
            result["device_blocks"] = self.device_blocks
        return result


class CheckpointObserver(PairedObserver):
    """Observe the selector return before proceeding to the peer even on failure."""

    def __init__(self, product: Product, expected: tuple[int, int]) -> None:
        super().__init__(product)
        self.expected = expected
        self.selections: list[dict[str, Any]] = []

    @override
    def _visit(self, name: str, order: int) -> None:
        if name == "checkpoint_result":
            if (self.slot != len(self.selections) or self.edge or self.kind or len(self.copies) != 2 or
                    self.auth_events != ([("checkpoint", True)] if self.expected[self.slot] else []) or
                    self.registers[10] != (0, self.expected[self.slot])):
                raise ValueError("unexpected checkpoint selection or missing copy verdict")
            self.selections.append({"slot": self.slot, "macs": self.copies.copy(),
                                    "selected": ("refusal", "primary", "mirror")[self.registers[10][1]],
                                    "order": order})
        elif name == "done":
            if (self.edge or self.kind or self.registers[10] != (0, 0) or
                    len(self.selections) != self.slot + 1 or self.counts[name] != self.slot):
                raise ValueError("incomplete checkpoint return")
            self.counts[name] += 1
        elif name in ("read_window", "vos_resident_publish", "edge_open", "edge_digest"):
            raise ValueError("resident activity in a selection-only run")
        else:
            super()._visit(name, order)

    @override
    def finish(self) -> dict[str, Any]:
        self._check_returns()
        checks = 4 + sum(bool(x) for x in self.expected)
        if (len(self.selections) != 2 or not self.device_blocks or
                self.counts[_BIND] != 1 + checks or self.counts[_VERIFY] != checks or self.windows):
            raise ValueError("missing protected checkpoint selection")
        return {"device_blocks": self.device_blocks, "selections": self.selections}


class RedoObserver(PairedObserver):
    """Follow one active transaction on each volume through the caller's first read."""

    def __init__(self, product: Product, case: str) -> None:
        super().__init__(product)
        # The intact peer must run the entire read even if the other client's
        # protected import refused earlier in the same execution.
        self.failures = {
            "redo": (None, None),
            "redo-manifest": ("manifest", "manifest"),
            "redo-ciphertext": ("frame", "frame"),
            "redo-mac": ("frame", "frame"),
            "redo-system-mac": ("frame", None),
            "redo-user-extent": (None, "extent"),
        }[case]
        self.macs: list[bool] = []
        self.results: list[dict[str, Any]] = []
        self.deliverable = False

    @property
    def expected_macs(self) -> list[bool]:
        failure = self.failures[self.slot]
        return [False] if failure == "frame" else [True, failure != "manifest"]

    @override
    def _verified_checkpoint(self) -> None:
        if self.digest_bytes in storage_resident_tree.CHECKPOINT_SIZES.values():
            super()._verified_checkpoint()
            return
        frame, mac, manifest, commitment = storage_resident_tree.redo_records(self.product.trees[self.slot])
        if self.macs == []:
            payload, expected = frame, mac
            at = (self.snapshot_addresses[self.slot] + 2 * storage_resident_tree.CHECKPOINT_SPAN +
                  storage_resident_tree.SECTOR)
            if (self.input_address, self.output_address) != (at, at + len(frame)):
                raise ValueError("redo verification outside the frame snapshot")
        elif self.macs == [True]:
            payload, expected = manifest, commitment
            stack = self.bank + _CLIENT_STACK
            if (not stack + 56 <= self.input_address <= stack + _STACK - len(manifest) or
                    not self.bank <= self.output_address <= self.bank + _GRANTS[2][1] - 32):
                raise ValueError("redo manifest outside the client stack or store")
        else:
            raise ValueError("unexpected redo verification")
        key = self.slot * 384 + 88
        valid = hmac.digest(self.keys[key:key + 32], payload, "sha256") == expected
        if (self.copies != [True, True] or self.auth_events or self.digest_bytes != len(payload) or
                self.payload != dict(enumerate(payload)) or self.reply != dict(enumerate(expected)) or
                self.registers[10] != (0, int(valid))):
            raise ValueError("wrong redo record, MAC or verdict")
        self.macs.append(valid)

    @override
    def _opened_node(self) -> None:
        tree = self.product.trees[self.slot]
        cp = storage_resident_tree.CHECKPOINT
        if (self.node_opens or self.macs != [True, True] or self.auth_events != [("checkpoint", True)] or
                self.payload != dict(enumerate(storage_resident_tree.node_request(tree, redo=True))) or
                self.reply != dict(enumerate(tree[cp:cp + storage_resident_tree.BLOCK])) or
                self.registers[10] != (0, 1)):
            raise ValueError("wrong journal leaf or protection order")
        self.node_opens.append(True)

    @override
    def _opened_extent(self) -> None:
        row = self.product.rows[self.slot * 2 + 1]
        expected = bytearray(row[260:260 + storage_resident_tree.OPEN_REQUEST])
        valid = self.failures[self.slot] is None
        if not valid:
            expected[16] ^= 1
        if (self.opens or self.node_opens != [True] or self.registers[10] != (0, int(valid)) or
                self.auth_events != [("checkpoint", True)] * 2 + [("root", True)] or
                self.payload != dict(enumerate(expected)) or
                self.reply != dict(enumerate(row[:39] if valid else bytes(39)))):
            raise ValueError("wrong recovered extent or protection order")
        self.opens.append(valid)

    @override
    def _returned(self) -> None:
        delivery = self.kind == _DIGEST and self.digest_bytes == 39
        super()._returned()
        if delivery:
            row = self.product.rows[self.slot * 2 + 1]
            if (self.opens != [True] or self.payload != dict(enumerate(row[:39])) or
                    self.reply != dict(enumerate(row[196:228]))):
                raise ValueError("wrong recovered payload digest")
            self.deliverable = True

    @override
    def _memory(self, kind: str, fields: tuple[int, ...]) -> str | None:
        if kind == "W":
            address, width, tag, value = fields
            for slot in range(2):
                out = self.base + (slot + 1) * _BANK + _SERVICES
                if address < out + 39 and out < address + width:
                    if (not self.deliverable or slot != self.slot or len(self.results) != slot or
                            self.kind or self.edge or width != 1 or tag):
                        raise ValueError("premature or unexpected redo delivery")
                    self.output.append((address - out, value))
        return super()._memory(kind, fields)

    @override
    def _visit(self, name: str, order: int) -> None:
        if name == "checkpoint_result":
            failure = self.failures[self.slot]
            admitted = failure is None
            opened = admitted or failure == "extent"
            returned = self.product.rows[2 * self.slot + 1][:39] if admitted else b""
            if (len(self.results) != self.slot or self.edge or self.kind or self.copies != [True, True] or
                    self.macs != self.expected_macs or self.deliverable != admitted or
                    self.node_opens != ([True] if opened else []) or self.opens != ([admitted] if opened else []) or
                    self.registers[10] != (0, len(returned)) or self.output != list(enumerate(returned))):
                raise ValueError("wrong redo delivery or incomplete authorization")
            self.results.append({"slot": self.slot, "checkpoint_macs": self.copies.copy(),
                                 "redo_macs": self.macs.copy(), "extent_opens": self.opens.copy(),
                                 "payload_bytes": len(returned), "order": order})
            self.macs.clear()
            self.output.clear()
            self.deliverable = False
        elif name == "done":
            if len(self.results) != self.slot + 1 or self.registers[10] != (0, self.results[self.slot]["payload_bytes"]):
                raise ValueError("incomplete redo return")
            self.counts[name] += 1
        elif name == "repair":
            if self.repairing or self.counts["done"] != 2 or self.edge or self.kind:
                raise ValueError("premature or repeated redo repair")
            self.repairing = True
        elif name == "vos_storage_typed_read_extent":
            if (self.node_opens != [True] or self.registers[15][1] & 0xffffffff != self.service or
                    not self.registers[15][0] or self.registers[16] != (0, 39)):
                raise ValueError("wrong redo caller destination")
            self.counts[name] += 1
        elif name == "vos_crypto_core_open":
            if self.kind != _OPEN:
                raise ValueError("unprotected redo open")
            self.counts[name] += 1
        elif name in ("read_window", "vos_resident_publish") or (name == "edge_open" and self.macs != [True, True]):
            raise ValueError("unexpected activity before redo verification")
        else:
            super()._visit(name, order)

    @override
    def finish(self) -> dict[str, Any]:
        self._check_returns()
        reads = sum(failure in (None, "extent") for failure in self.failures)
        checks = 4 + sum(1 if failure == "frame" else 2 for failure in self.failures)
        expected = {_VERIFY: checks + 2 * reads, _OPEN: 2 * reads, _DIGEST: reads + self.failures.count(None),
                    "vos_crypto_core_open": 2 * reads, "vos_storage_typed_read_extent": reads,
                    "vos_storage_typed_lookup": reads, "vos_typed_tree_lookup": reads}
        if (len(self.results) != 2 or not self.device_blocks or not self.repairing or self.fence_after is not None or
                any(self.counts[key] != count for key, count in expected.items())):
            raise ValueError("incomplete protected redo replay")
        return {"device_blocks": self.device_blocks, "redo": self.results, "repair_events": self.repair_events}


class SweepObserver(PairedObserver):
    """Replay the complete writable inventory after both paired clients stop."""

    def __init__(self, product: Product, root: Path, *, delayed: bool = False) -> None:
        super().__init__(product)
        self.delayed = delayed
        self.expected_exit = 92 if delayed else 0
        self.bitmap = [kernel_target.revocation_window(root, _service(i)) for i in range(2)]
        layout = sorted((s.addr, len(s.data)) for s in product.sections if s.writable)
        regions = _swept_regions(self.base, device=product.device is not None)
        if sorted(regions) != layout:
            raise ValueError("sweep does not cover the writable storage inventory")
        self.blocks = iter((i, address) for i, (start, size) in enumerate(regions)
                           if not delayed or start != self.base + 2 * _BANK
                           for address in range(start, start + size, 64))
        self.sweeping = False
        self.group: list[tuple[str, tuple[int, ...]]] = []
        self.events: list[tuple[str, tuple[int, ...]]] = []
        self.stale: dict[int, int] = {}
        self.scanned = 0

    def _group(self, label: str, result: tuple[int, ...]) -> None:
        i, address = next(self.blocks, (-1, -1))
        if label != f"scan_{i}":
            raise ValueError("wrong sweep region")
        effects = iter(self.group)
        live = 0
        for index in range(8):
            at = address + 8 * index
            row = next(effects, None)
            if row is None or row[0] != "R" or row[1][:2] != (at, 8):
                raise ValueError(f"missing resident scan at {at:#x}: {row}")
            tag, value = row[1][2:]
            cursor = value & ((1 << 36) - 1)
            if tag and _service(0) <= cursor < _service(2):
                if next(effects, None) != ("W", (at, 8, 0, value)):
                    raise ValueError("retired resident alias survived or changed data")
                self.stale[at] = value
            else:
                live |= tag << index
        if next(effects, None) is not None or result != (11, 0, live):
            raise ValueError("unexpected resident scan effects or surviving tags")
        self.scanned += 64
        self.group.clear()

    @override
    def feed(self, kind: str, order: int | None, fields: tuple[int, ...]) -> None:
        super().feed(kind, order, fields)
        label = self.labels.get(self.pc, "")
        if kind == "I" and label == "publish":
            if self.counts["done"] != 2 or self.sweeping:
                raise ValueError("premature or repeated resident retirement")
            self.sweeping = True
        if not self.sweeping or self.finished:
            return
        if label.startswith("scan_"):
            if kind in ("R", "W"):
                if len(self.events) != 8:
                    raise ValueError("resident scan outside published quarantine")
                self.group.append((kind, fields))
            elif kind == "X":
                self._group(label, fields)
        elif label.startswith(("before_", "after_")):
            if kind == "X":
                if label == "after_0" and (self.group or next(self.blocks, None) is not None):
                    raise ValueError("release before complete resident scan")
                self.events.append((label, fields))
            elif kind == "W":
                raise ValueError("unexpected store in resident tag check")
        elif kind in ("R", "W"):
            self.events.append((kind, fields))

    @override
    def finish(self) -> dict[str, Any]:
        report = super().finish()
        if self.group or next(self.blocks, None) is not None:
            raise ValueError("incomplete resident sweep")
        expected: list[tuple[str, tuple[int, ...]]] = []
        for slot, (word, mask) in enumerate(self.bitmap):
            expected.extend([("R", (word, 8, 0, 0)), ("W", (word, 8, 0, mask)),
                             ("R", (word, 8, 0, mask)), (f"before_{slot}", (11, 0, 3))])
        expected.extend([("after_0", (11, 0, 0)), ("after_1", (11, 0, 3 if self.delayed else 0))])
        if self.delayed:
            if self.events != expected:
                raise ValueError("delayed holder did not preserve quarantine")
            return {**report, "sweep": {"scanned_bytes": self.scanned, "cleared_tags": len(self.stale),
                                       "zeroed_bytes": 0, "reused_services": []}}
        for slot, (word, _) in enumerate(self.bitmap):
            service = _service(slot)
            expected.extend(("W", (service + offset, 8, 0, 0)) for offset in range(0, 8192, 8))
            expected.extend([("W", (word, 8, 0, 0)), ("R", (word, 8, 0, 0))])
            store = self.base + (slot + 1) * _BANK
            for offset in (64, 72):
                at = store + offset
                if at not in self.stale or not service <= (self.stale[at] & ((1 << 36) - 1)) < service + 8192:
                    raise ValueError("missing saved resident grant")
                expected.append(("R", (at, 8, 0, self.stale[at])))
            expected.extend([("R", (service, 8, 0, 0)), ("W", (service, 8, 0, 42 + slot))])
        if self.events != expected:
            raise ValueError("resident retirement, zeroing or fresh use mismatch")
        return {**report, "sweep": {"scanned_bytes": self.scanned, "cleared_tags": len(self.stale),
                                   "zeroed_bytes": 16384, "reused_services": [_service(0), _service(1)]}}
