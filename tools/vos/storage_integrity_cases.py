# SPDX-License-Identifier: Apache-2.0
"""Reopen the [native stores](../../components/storage/host/storage_integrity.c) and challenge the isolated reader."""

import hashlib
import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

from vos import checked_state_tx, package_admission, receipts

SOURCES = (
    *(f"components/storage/src/{name}.c" for name in (
        "storage_base_extent", "storage_integrity", "storage_publish", "crypto_core", "node_image",
        "tree_image", "tree_update", "typed_entry", "typed_tree", "resident_reads")),
    "components/transactor/src/transactor.c", "components/storage/host/storage_integrity.c",
)
INCLUDES = ("components/storage/include", "components/transactor/include")
STRIDE = 4096
WITNESS = 128
OBJECTS = 704
REPLY = 3584
REPLY_BYTES = 264


def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _object(payload: bytes, child: bytes = b"") -> bytes:
    return struct.pack("<8sII", b"VOSTXOB1", len(payload), int(bool(child))) + payload + child


def _proposal(image: bytes, profile: bytes) -> bytes:
    """One synthetic checked pair. Only the native signing and storage steps run here."""
    image_id = _hash(image)
    generation = _hash(b"integrity-reader 3")
    snapshot = package_admission._encode(frozenset({(image_id.hex(), _hash(profile).hex())}))
    record = checked_state_tx.GenerationRootRecord(3, image_id.hex(), generation.hex(),
                                                    _hash(snapshot).hex(), None)
    return record.publication_payload() + snapshot + image_id + generation


@dataclass(frozen=True)
class Case:
    slot: int
    name: str
    boot: bytes
    target: bytes
    steps: tuple[bytes, ...]
    objects: tuple[bytes, ...]
    status: int
    hashes: int
    output: bytes = b""
    depth: int = 2
    capacity: int = 256

    def row(self) -> bytes:
        """Independent policy grants, untrusted witness and objects, poisoned reply."""
        row = bytearray(STRIDE)
        struct.pack_into("<32s32s4q", row, 0, self.boot, self.target, self.depth, len(self.objects),
                         self.capacity, self.status)
        struct.pack_into("<I", row, WITNESS, len(self.steps))
        for index, step in enumerate(self.steps):
            struct.pack_into("<32s", row, WITNESS + 4 + index * 32, step)
        for index, obj in enumerate(self.objects):
            struct.pack_into("<I784s", row, OBJECTS + index * 788, len(obj), obj)
        row[REPLY:REPLY + REPLY_BYTES] = b"\xa5" * REPLY_BYTES
        return bytes(row)

    def writes(self) -> list[tuple[int, int, int, int]]:
        if self.status:
            return []
        return [*((8 + i, 1, 0, value) for i, value in enumerate(self.output)), (0, 8, 0, len(self.output))]


def _flip(obj: bytes, index: int) -> bytes:
    return obj[:index] + bytes([obj[index] ^ 1]) + obj[index + 1:]


def cases(export: str, proposal: bytes) -> list[Case]:
    lines = export.splitlines()
    if len(lines) != 3 or lines[-1] != "storage integrity: ok":
        raise ValueError("incomplete native reader export")
    result: list[Case] = []
    for slot, line in enumerate(lines[:2]):
        fields = line.split()
        if len(fields) != 8 or fields[0] != str(slot):
            raise ValueError("unexpected native volume or path population")
        live, fallback, target, parent, leaf, other, update = map(bytes.fromhex, fields[1:])
        payload = bytes((7, 0, 4, 3))
        if (leaf != _object(payload) or target != _hash(leaf) or parent != _object(b"", target)
                or fallback != _hash(parent) or update != _object(proposal[:112], fallback)
                or live != _hash(update) or other != _object(bytes([42]))):
            raise ValueError("native selection or reopened objects disagree with the proposed path")
        route = (fallback, target)
        path = (update, parent, leaf)
        outside = _hash(other)
        result.extend((
            Case(slot, "committed", live, target, route, path, 0, 3, payload),
            Case(slot, "root", live, live, (), (update,), 0, 1, proposal[:112]),
            Case(slot, "checked", live, target, route, (_flip(update, 16 + 80), parent, leaf), -3, 1),
            Case(slot, "parent", live, target, route, (update, _flip(parent, 16), leaf), -3, 2),
            Case(slot, "leaf", live, target, route, (update, parent, _flip(leaf, 16)), -3, 3),
            Case(slot, "wrong-root", fallback, target, route, path, -3, 1),
            Case(slot, "wrong-target", live, outside, route, path, -5, 3),
            Case(slot, "unlinked", live, outside, (fallback, outside), (update, parent, other), -4, 2),
            Case(slot, "depth", live, target, route, path, -7, 0, depth=1),
            Case(slot, "missing", live, target, route, path[:2], -2, 0),
            Case(slot, "capacity", live, target, route, path, -8, 3, capacity=len(payload) - 1),
            Case(slot, "fallback", fallback, target, (target,), (parent, leaf), 0, 2, payload),
        ))
    return result


def campaigns(export: str, proposal: bytes) -> tuple[list[Case], list[Case]]:
    """Compare each reopened reply with the acknowledged baseline and both signed roots."""
    lines = export.splitlines()
    if len(lines) != 13:
        raise ValueError("incomplete deletion cut population")
    baseline = cases("\n".join((lines[0], lines[6], lines[-1])), proposal)
    recovered: list[Case] = []
    cuts = ((1, "reserved"), (2, "partial"), (3, "journal"), (5, "checkpoint"), (0, "acknowledged"))
    for slot, start in enumerate((0, 6)):
        live, fallback, target, *expected = map(bytes.fromhex, lines[start].split()[1:])
        for (cut, name), line in zip(cuts, lines[start + 1:start + 6], strict=True):
            deleted = cut in (5, 0)
            fields = line.split()
            if fields[:6] != ["cut", str(slot), str(cut), "3" if cut == 0 else "0", "3" if deleted else "2", "3"]:
                raise ValueError("wrong recovered volume, cut, acknowledgment, checkpoint or reservation")
            observed = list(map(bytes.fromhex, fields[6:]))
            if observed != (expected[:3] if deleted else expected):
                raise ValueError("reopened deletion prefix changed authenticated replies")
            parent, leaf, _ = observed[:3]
            available = (parent, leaf)
            payload = leaf[16:]
            if deleted:
                # The complete old path remains valid only under its own selected root.
                recovered.extend((
                    Case(slot, f"{name}-missing", live, target, (fallback, target), available, -2, 0),
                    Case(slot, f"{name}-substitution", live, target, (target,), available, -3, 1),
                ))
            else:
                recovered.append(Case(slot, f"{name}-successor", live, target, (fallback, target),
                                      (observed[3], *available), 0, 3, payload))
            recovered.append(Case(slot, f"{name}-fallback", fallback, target, (target,), available, 0, 2, payload))
    return baseline, recovered


def publish(root: Path, work: Path, reader: bytes, profile: bytes) -> tuple[list[Case], list[Case], dict[str, str]]:
    cc = shutil.which("cc")
    if cc is None:
        raise FileNotFoundError("native reader needs cc")
    compiler = receipts.digest(Path(cc))
    producer = work / "export"
    build = subprocess.run([cc, "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes",
                            "-pedantic", *(f"-I{root / p}" for p in INCLUDES),
                            *(root / p for p in SOURCES), "-o", producer],
                           cwd=work, capture_output=True, text=True, timeout=90, check=False)
    if build.returncode:
        raise ValueError(f"native reader build failed: {build.stderr}")
    identity = receipts.digest(producer)
    proposal = _proposal(reader, profile)
    path = work / "proposal"
    path.write_bytes(proposal)
    completed = subprocess.run([producer, path, "--export-path"], cwd=work, capture_output=True, text=True,
                               timeout=30, check=False)
    if (completed.returncode or path.read_bytes() != proposal or identity != receipts.digest(producer)
            or compiler != receipts.digest(Path(cc))):
        raise ValueError(f"native export failed or inputs changed: {completed.stderr}")
    baseline, recovered = campaigns(completed.stdout, proposal)
    return baseline, recovered, {
        "cc_sha256": compiler, "producer_sha256": identity, "proposal_sha256": _hash(proposal).hex(),
        "export_sha256": _hash(completed.stdout.encode()).hex(),
    }
