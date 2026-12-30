# SPDX-License-Identifier: Apache-2.0
"""Mutate the [installed storage handoff](../vos/roster_storage.py#inspect) below the signature check."""

from copy import deepcopy
from dataclasses import replace
from functools import partial
from typing import TYPE_CHECKING

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import (
    composition_copy,
    dialect,
    receipts,
    roster_rebuild,
    roster_storage,
)
from vos import storage_resident_join as resident

if TYPE_CHECKING:
    from pathlib import Path

    from vos import image


def _handoff() -> None:
    root = TOOLS.parent
    inputs: dict[Path, bytes] = {}
    report, payload, layout, grants = roster_rebuild._retained(root, inputs)
    result = roster_storage.inspect(root, inputs, report, layout, grants)
    composition_copy._stable(inputs)
    sections = {s.name: s for s in layout.sections}
    for name, label in (("storage", "client"), ("crypto_core", "crypto"), ("switcher", "switch")):
        region = result["regions"][".storage." + label]
        at = region["payload_offset"]
        raw = result["switcher_hex"] if name == "switcher" else result[name]["text_hex"]
        ensure(bytes.fromhex(raw) == payload[at:at + region["bytes"]], "export lost installed code")
    ensure(result["storage_proof_route"] == "unresolved" and not result["compiled_symbol_comparison"],
           "development export upgraded a proof route or compiler claim")
    resident_code = result["storage"]
    client = sections[".storage.client"]
    source = inputs[root / "components/storage/test/resident_imports.s"].decode()
    imports = resident_code["imports"]

    def mutate(section: image.FixedSection, pc: int, op: str, *args: int) -> image.FixedSection:
        offset = pc - section.addr
        raw = bytearray(section.data)
        raw[offset:offset + 4] = dialect.encode(op, list(args), pc).to_bytes(4, "little")
        ensure(bytes(raw) != section.data, "unchanged instruction control")
        return replace(section, data=bytes(raw))

    for name, pcs in resident_code["calls"].items():
        other = resident._BIND if name == resident._DIGEST else resident._DIGEST
        for pc in pcs:
            moved = mutate(client, pc, "cjal", 1, imports[other])
            _refuse(partial(roster_storage._client, moved, source), "import call population")
    _refuse(partial(roster_storage._client, client, source.replace("lc c5, 8(c2)", "lc c5, 0(c2)")), "adapter")
    redirected = mutate(client, resident_code["calls"][resident._DIGEST][0], "cjal", 1, imports[resident._BIND] + 4)
    _refuse(partial(roster_storage._client, redirected, source), "outside body")
    core = sections[".storage.crypto"]
    entries = result["crypto_core"]["entries"]
    for entry in entries.values():
        extra = mutate(core, entry, "ecall")
        _refuse(partial(roster_storage._code, extra, entries), "unexpected ecall")
    alias = entries | {"digest": entries["binding"]}
    _refuse(partial(roster_storage._code, core, alias), "aliased")
    padded = entries | {"digest": core.addr + len(core.data) - 4}
    _refuse(partial(roster_storage._code, core, padded), "outside executable body")


def _sources() -> None:
    root = TOOLS.parent
    report, _ = roster_rebuild.retained(root, {})
    storage = "components/storage/"
    captured = report["inputs"]
    stale = "0" * 64
    for unit in ("src/crypto_core.c", "src/resident_reads.c", "src/typed_entry.c", "src/storage_typed_pio.c",
                 "src/storage_publish.c", "include/vos_storage_wire.h", "test/resident_pio_target.c",
                 "test/resident_exchange.h", "test/resident_imports.s"):
        name = storage + unit
        altered = report | {"inputs": captured | {name: stale}}
        _refuse(partial(roster_storage._sources, root, {}, altered), "retained digest")
    _refuse(partial(roster_storage._sources, root, {}, report | {"storage_source_sha256": stale}), "resident owner")
    incomplete = dict(captured)
    del incomplete[storage + "src/typed_entry.c"]
    _refuse(partial(roster_storage._sources, root, {}, report | {"inputs": incomplete}), "missing retained")
    tree = storage + "src/typed_tree.c"
    altered = report | {"inputs": captured | {tree: stale}}
    inputs: dict[Path, bytes] = {}
    sources, changed = roster_storage._sources(root, inputs, altered)
    ensure(sources[tree] == stale and changed[tree] == receipts.digest_bytes(inputs[root / tree]),
           "lost the distinction between the directory capture and the scalar build")
    composition_copy._stable(inputs)


def _instances() -> None:
    root = TOOLS.parent
    report, _, layout, _ = roster_rebuild._retained(root, {})
    sections = {s.name: s for s in layout.sections}
    observed = report["observations"]["resident"]
    pair = roster_storage._instances(root, sections, observed)
    ensure([row["slot"] for row in pair] == [0, 1], "lost a resident domain")
    for instance in pair:
        slot = instance["slot"]
        for name in instance["regions"]:
            section = sections[name]
            altered = replace(section, data=section.data[:-1] + bytes([section.data[-1] ^ 1]))
            _refuse(partial(roster_storage._instances, root, sections | {name: altered}, observed), name)
        name = f".storage.{slot}.0"
        peer = sections[f".storage.{1 - slot}.0"]
        swapped = replace(sections[name], data=peer.data)
        _refuse(partial(roster_storage._instances, root, sections | {name: swapped}, observed), name)
        for operation in instance["window"]["calls"]:
            changed = deepcopy(observed)
            changed["windows"][slot]["calls"][operation] -= 1
            _refuse(partial(roster_storage._instances, root, sections, changed), "workload")
        changed = deepcopy(observed)
        changed["windows"][slot]["payload_bytes"] -= 1
        _refuse(partial(roster_storage._instances, root, sections, changed), "workload")
    fixture = sections[".storage.fixture"]
    empty = replace(fixture, data=bytes(len(fixture.data)))
    _refuse(partial(roster_storage._instances, root, sections | {fixture.name: empty}, observed), "fixture")


def cases() -> list[Case]:
    return [Case("installed resident imports, crypto entries and code boundaries", _handoff),
            Case("signed scalar sources and standalone tree inputs", _sources),
            Case("installed storage banks and workload history", _instances)]
