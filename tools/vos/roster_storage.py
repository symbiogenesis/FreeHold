# SPDX-License-Identifier: Apache-2.0
"""Bind the [two resident clients](../../components/storage/resident-reads.md#protected-calls-during-purecap-resident-completion)
to their installed imports, switcher, isolated buffers and crypto code.
"""

from typing import TYPE_CHECKING, Any

from vos import (
    asm,
    composition_copy,
    copy_activation,
    encoding_sites,
    receipts,
    storage_target_join,
    tal_copy_checker,
)
from vos import storage_resident_join as resident

if TYPE_CHECKING:
    from pathlib import Path

    from vos import authenticated_kernel_boot, image


def _code(section: image.FixedSection, entries: dict[str, int], *,
          prefix: bytes = b"", imports: dict[str, int] | None = None) -> dict[str, Any]:
    """Separate final alignment traps and require direct edges to stay within the installed body."""
    body = section.data
    end = len(body)
    while end >= 4 and body[end - 4:end] == bytes.fromhex("73001000"):
        end -= 4
    if not body.startswith(prefix) or copy_activation.padded(body[:end], section.addr) != body:
        raise ValueError(f"{section.name} import adapter or executable padding differs")
    start = section.addr + len(prefix)
    sites = encoding_sites.inspect_text(body[len(prefix):end], start, {})
    if len(set(entries.values())) != len(entries) or any(pc not in sites for pc in entries.values()):
        raise ValueError(f"{section.name} entry outside executable body or aliased")
    imports = imports or {}
    calls: dict[str, list[int]] = {name: [] for name in imports}
    by_address = {addr: name for name, addr in imports.items()}
    successors = {}
    for pc, (op, operands) in sites.items():
        if op == "ebreak" or op in tal_copy_checker.FORBIDDEN_CONTAINED_OPS:
            raise ValueError(f"{section.name} unexpected {op} at {pc:#x}")
        if op == "cjal" and operands[0] == 1 and operands[1] in by_address:
            calls[by_address[operands[1]]].append(pc)
            targets = (pc + 4,)
        else:
            targets = tal_copy_checker._successors(pc, op, operands)
        if any(target not in sites for target in targets):
            raise ValueError(f"{section.name} control transfer outside body at {pc:#x}")
        successors[pc] = targets
    seen: set[int] = set()
    pending = list(entries.values())
    while pending:
        pc = pending.pop()
        if pc not in seen:
            seen.add(pc)
            pending.extend(successors[pc])
    if imports and ({name: len(pcs) for name, pcs in calls.items()} != {resident._BIND: 2, resident._DIGEST: 1}
                    or any(pc not in seen for pcs in calls.values() for pc in pcs)):
        raise ValueError("resident import call population or direct reachability differs")
    return {"address": start, "instructions": len(sites), "directly_reachable": len(seen), "entries": entries,
            "padding_bytes": len(body) - end, "imports": imports, "calls": calls, "text_hex": body.hex()}


def _client(client: image.FixedSection, source: str) -> dict[str, Any]:
    # The [switcher reader](roster_wiring.py#_resident_links) validates the entry sequence first.
    sites = encoding_sites.inspect_text(client.data[:12], client.addr, {})
    op, args = sites[client.addr + 8]
    if op != "cjal" or args[0] != 1:
        raise ValueError("expected the resident entry call")
    entry = {"resident_entry": args[1]}
    program = asm.Assembler(source, text_base=client.addr, externals=entry | {"stack_bytes": resident._STACK})
    (code, data), _, start = program.assemble()
    if data.data or start != client.addr:
        raise ValueError("unexpected resident adapter layout")
    imports = {name: program.symbols[name] for name in (resident._BIND, resident._DIGEST)}
    result = _code(client, entry, prefix=bytes(code.data), imports=imports)
    result["resumes"] = {role: program.symbols["resume_" + role] for role in ("binding", "digest")}
    return result


def _instances(root: Path, regions: dict[str, image.FixedSection], observation: dict[str, Any]) -> list[dict[str, Any]]:
    """Recover both initial states and check each workload against its own input pair."""
    fixture, rows = resident._rows(root)
    if regions[".storage.fixture"].data != fixture:
        raise ValueError("installed crypto fixture differs from the retained exchange")
    if observation["native_successor_lookup"] is not True or observation["production_admission"] is not False:
        raise ValueError("unexpected storage evidence boundary")
    instances = []
    base = regions[".storage.switch"].addr
    rounds = resident._ROUNDS
    for slot, window in zip(range(2), observation["windows"], strict=True):
        pair = rows[2 * slot:2 * slot + 2]
        bank = base + (slot + 1) * resident._BANK
        names = []
        for offset, size, mask, index in resident._grants(False):
            section = regions[f".storage.{slot}.{index}"]
            data = b"".join(pair) if index == 0 else b""
            if (section.addr != bank + offset or section.writable != (mask != 2) or section.executable
                    or section.data != data.ljust(size, b"\0")):
                raise ValueError(f"slot {slot} placement or initializer differs at {section.name}")
            names.append(section.name)
        old, new = pair
        # The user-data case also returns the predecessor from byte one.
        lengths = [int.from_bytes(row[108:112], "little") for row in (old, new)]
        expected = rounds * (lengths[1] + slot * (lengths[0] - 1))
        lookups = rounds * (1 + 2 * slot)
        checks = rounds * (slot + 1)
        calls = {"vos_resident_begin": checks, "vos_resident_complete": 4 * rounds,
                 "vos_storage_typed_verify_resident_pio": checks, "vos_storage_typed_verify_retained_pio": checks,
                 "vos_storage_typed_lookup": lookups, resident._DIGEST: 2 * lookups,
                 resident._BIND: rounds * (1 + 3 * slot)}
        if (window["slot"] != slot or window["payload_bytes"] != expected or window["common_stores"] != 0
                or window["private_stores"] <= 0 or window["calls"] != calls):
            raise ValueError(f"slot {slot} workload differs from the installed resident inputs")
        instances.append({"slot": slot, "bank": bank, "regions": names, "window": window,
                          "input_pair_sha256": receipts.digest_bytes(old + new)})
    return instances


def _sources(root: Path, inputs: dict[Path, bytes], report: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Bind the scalar build's actual sources and distinguish other units in the directory snapshot."""
    storage = root / "components/storage"
    captured = report["inputs"]
    sources: dict[str, str] = {}
    changed: dict[str, str] = {}

    def required(path: Path) -> bytes:
        name = path.relative_to(root).as_posix()
        if name not in captured:
            raise ValueError(f"missing retained storage input: {name}")
        sources[name] = captured[name]
        return composition_copy._capture(inputs, path, sources[name])

    owner = resident._owner(storage, read=lambda path: required(path).decode())
    if receipts.digest_bytes(owner.encode()) != report["storage_source_sha256"]:
        raise ValueError("resident owner differs from the signed capture")
    for unit in (resident._READS_SOURCE, resident._CRYPTO_SOURCE, "test/resident_imports.s", "test/resident_exchange.h"):
        required(storage / unit)
    for name, sha in captured.items():
        if name in sources:
            continue
        if name.startswith("components/storage/src/") and name.endswith(".c"):
            # The capture inventories even units used only by the standalone authenticated client.
            sources[name] = sha
            current = receipts.digest_bytes(composition_copy._capture(inputs, root / name))
            if current != sha:
                changed[name] = current
        elif name.startswith(("components/storage/src/", "components/storage/include/")):
            required(root / name)
    return sources, changed


def inspect(root: Path, inputs: dict[Path, bytes], report: dict[str, Any], layout: authenticated_kernel_boot._Payload,
            grants: list[dict[str, int | str]]) -> dict[str, Any]:
    """Consume the pinned payload and its checked storage grant witnesses."""
    regions = {}
    inventory = {}
    for section, offset in zip(layout.sections, layout.offsets, strict=True):
        if section.name.startswith(".storage."):
            regions[section.name] = section
            inventory[section.name] = {"payload_offset": offset, "address": section.addr,
                                      "bytes": len(section.data), "flags": section.p_flags,
                                      "sha256": receipts.digest_bytes(section.data)}
    source_files, changed = _sources(root, inputs, report)
    files = ("manifest.json", "crypto.json")
    exchange = {name: receipts.digest_bytes(composition_copy._capture(inputs, root / storage_target_join.EXCHANGE / name))
                for name in files}
    descriptors = {}
    for member in ("storage", "crypto-core"):
        path = f"tools/composer/packages/{member}.json"
        current = receipts.digest_bytes(composition_copy._capture(inputs, root / path))
        descriptors[member] = {"path": path, "capture_sha256": report["inputs"][path],
                               "current_sha256": current, "unchanged": current == report["inputs"][path]}
    observation = report["observations"]["resident"]
    instances = _instances(root, regions, observation)
    names = {".storage." + name for name in ("switch", "private", "stack", "fixture", "client", "crypto")}
    if set(regions) != names.union(*(instance["regions"] for instance in instances)):
        raise ValueError("unexpected storage load population")
    client = _client(regions[".storage.client"], inputs[root / "components/storage/test/resident_imports.s"].decode())
    entries = {str(g["role"]): int(g["cursor"]) for g in grants if g["role"] in ("binding", "digest")}
    if set(entries) != {"binding", "digest"} or entries["binding"] != report["entries"]["crypto-core"]:
        raise ValueError("expected the installed crypto binding and digest sentries")
    crypto = _code(regions[".storage.crypto"], entries)
    return {"regions": inventory, "switcher_hex": regions[".storage.switch"].data.hex(),
            "storage": client, "crypto_core": crypto, "instances": instances, "grants": grants,
            "observed": observation, "captured_source_inputs": source_files, "descriptors": descriptors,
            "changed_uncompiled_sources": changed,
            "resident_owner_sha256": report["storage_source_sha256"], "exchange": exchange,
            "storage_proof_route": "unresolved", "native_successor_lookup": True,
            "post_compilation_imports": True, "compiled_symbol_comparison": False}
