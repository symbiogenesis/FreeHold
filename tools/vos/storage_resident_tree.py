# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the typed successor checkpoint and leaf from the native publisher."""

import hmac
import json
import shutil
import struct
import subprocess
from pathlib import Path

from vos import receipts
from vos.jsonutil import unique_object
from vos.storage_target_join import EXCHANGE

BLOCK = 320
CHECKPOINT = 348
# Original, replacement and deletion in the [two-volume publication](../../components/storage/resident-reads.md#publication-and-recovery-on-the-modeled-device).
CHECKPOINT_SIZES = {2: 300, 3: CHECKPOINT, 4: 380}
OPEN_REQUEST = 16 + 39 + 12 + 56
NODE_REQUEST = 16 + BLOCK + 12 + 48
SECTOR = 128
VOLUME = 32 * SECTOR
CHECKPOINT_SECTOR = 2
CHECKPOINT_SPAN = 4 * SECTOR
ROOT_SECTOR = 15
EXTENT_SECTOR = 28
READS = ((CHECKPOINT_SECTOR, 8), (ROOT_SECTOR, 3), (EXTENT_SECTOR, 1))
REDO_SECTOR = 20
REDO_READS = ((CHECKPOINT_SECTOR, 8), (1, 1), (REDO_SECTOR, 4), (EXTENT_SECTOR, 1))
FRAME_BYTES = 96 + BLOCK
MANIFEST_BYTES = 104
_INCLUDE = ("components/storage/include", "kernel/include", "components/supervisor/include")
_SOURCES = ("node_image", "tree_image", "tree_update", "typed_tree", "resident_scalar", "crypto_core",
            "storage_publish", "storage_typed_device", "storage_pio", "typed_entry", "storage_typed_pio",
            "resident_reads")


def _sources(root: Path) -> list[Path]:
    return [
        *(root / "components/storage/src" / f"{name}.c" for name in _SOURCES),
        *(root / "components/storage/host" / f"{name}.c" for name in ("typed_device", "resident_sweep")),
        *(root / "kernel/src" / f"{name}.c" for name in ("context", "effects")),
        *(root / "components/supervisor/src" / f"{name}.c" for name in ("supervisor", "effects", "manifest")),
    ]


def inputs(root: Path) -> list[Path]:
    return [
        *_sources(root),
        *(path for folder in (*_INCLUDE, "components/storage/host") for path in (root / folder).glob("*.h")),
        root / "components/storage/test/resident_tree_target.c",
        root / "components/storage/test/resident_open_target.c",
        root / "components/storage/test/resident_open.h",
        root / "components/storage/test/resident_verify_import.s",
        root / "tools/vos/storage_resident_tree.py",
        root / "tools/vos/storage_resident_pio.py",
    ]


def provision(core: bytes, trees: tuple[bytes, ...], rows: tuple[bytes, ...]) -> bytes:
    """Check both MACs independently under the native campaign's public fixture key."""
    if len(trees) != 2 or len(rows) != 4:
        raise ValueError("both domain trees and all resident rows required")
    slots = bytearray(core)
    master = bytes.fromhex("57190e").ljust(32, b"\0")
    for slot, tree in enumerate(trees):
        pos = slot * 384
        domain_epoch = core[pos + 8:pos + 24]
        key = hmac.digest(master, b"VOSCMIT1" + domain_epoch, "sha256")
        checkpoint, block = tree[:CHECKPOINT], tree[CHECKPOINT:CHECKPOINT + BLOCK]
        if (len(tree) != CHECKPOINT + BLOCK + VOLUME or checkpoint[16:32] != domain_epoch
                or hmac.digest(key, checkpoint, "sha256") != rows[2 * slot + 1][164:196]):
            raise ValueError("wrong native successor checkpoint")
        message = b"VOSKDIG1" + domain_epoch[:8] + BLOCK.to_bytes(8, "little") + block
        if hmac.digest(core[pos + 56:pos + 88], message, "sha256") != checkpoint[120:152]:
            raise ValueError("wrong native successor root block")
        slots[pos + 88:pos + 120] = key
        slots[pos + 24:pos + 56] = hmac.digest(master, b"VOSAEAD1" + domain_epoch, "sha256")
    return bytes(slots)


def node_request(tree: bytes, *, redo: bool = False) -> bytes:
    """Independently reconstruct the target request from the authenticated leaf coordinates."""
    if len(tree) != CHECKPOINT + BLOCK + VOLUME:
        raise ValueError("incomplete native successor")
    checkpoint = tree[:CHECKPOINT]
    domain, epoch, generation, root = struct.unpack_from("<4Q", checkpoint, 16)
    valid, kind, birth = struct.unpack_from("<IIQ", checkpoint, CHECKPOINT - 32)
    if (root, epoch, valid, kind, birth) != (2, 1, 1, 0, generation):
        raise ValueError("unexpected native leaf coordinates")
    nonce = struct.pack("<Q", generation) + root.to_bytes(3, "little") + bytes([epoch * 2 + kind])
    aad = struct.pack("<8s4Q2I", b"VOSTNAD1", domain, epoch, root, generation, kind, 0)
    start = CHECKPOINT + BLOCK + (REDO_SECTOR * SECTOR + 96 if redo else ROOT_SECTOR * SECTOR)
    return checkpoint[-16:] + tree[start:start + BLOCK] + nonce + aad


def redo_records(tree: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Build the one-leaf manifest independently from the selected native checkpoint."""
    cp = tree[:CHECKPOINT]
    volume = tree[-VOLUME:]
    domain, epoch, generation, target = struct.unpack_from("<4Q", cp, 16)
    info = struct.pack("<IIQ", 0, 0, target)
    identities = cp[-16:] + cp[120:152]
    manifest = struct.pack("<8sQQII", b"VOSTPMN1", domain, generation, 1, 0)
    manifest += info + struct.pack("<Q", generation) + identities
    header = struct.pack("<8sQQQ", b"VOSTJFR1", domain, epoch, generation) + info + identities
    at = REDO_SECTOR * SECTOR
    frame = volume[at:at + FRAME_BYTES]
    home = ROOT_SECTOR * SECTOR
    if (len(tree) != CHECKPOINT + BLOCK + VOLUME or
            (epoch, generation, target, int.from_bytes(cp[52:56], "little")) != (1, 3, 2, 1) or
            volume[SECTOR:2 * SECTOR] != b"VOSTJST1\x01".ljust(SECTOR, b"\0") or
            volume[2 * SECTOR:2 * SECTOR + CHECKPOINT] != cp or
            int.from_bytes(volume[6 * SECTOR + 32:6 * SECTOR + 40], "little") != 2 or
            not frame.startswith(header) or frame[len(header):] == volume[home:home + BLOCK]):
        raise ValueError("expected active committed redo before home installation")
    return frame, volume[at + FRAME_BYTES:at + FRAME_BYTES + 32], manifest, cp[184:216]


def publish(root: Path, work: Path, *, capture: bool = False) -> tuple[tuple[bytes, ...], dict[str, str]]:
    """Run the native two-volume transaction and match every historical admission byte."""
    cc = shutil.which("cc")
    if cc is None:
        raise FileNotFoundError("native storage publisher requires cc")
    producer = receipts.digest(Path(cc))
    binary = work / "publisher"
    build = subprocess.run([cc, "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes",
                            "-pedantic", "-DVOS_HOST_MODEL", "-DVOS_STORAGE_FIXED_TYPED_PIO",
                            *(f"-I{root / folder}" for folder in _INCLUDE), *_sources(root), "-o", binary],
                           cwd=work, capture_output=True, text=True, timeout=90, check=False)
    if build.returncode:
        raise ValueError(f"native storage publication build failed: {build.stderr}")
    identity = receipts.digest(binary)
    command = "replacement-export" if capture else "tree-export"
    result = subprocess.run([binary, command], cwd=work, capture_output=True, text=True,
                            timeout=30, check=False)
    if result.returncode or receipts.digest(binary) != identity or receipts.digest(Path(cc)) != producer:
        raise ValueError(f"native storage publication failed or changed: {result.stderr}")
    lines = result.stdout.splitlines()
    previous = json.loads((root / EXCHANGE / "crypto.json").read_bytes(), object_pairs_hook=unique_object)
    if len(lines) != 6 or lines[:2] + lines[3:5] != previous["native"].splitlines():
        raise ValueError("native publication disagrees with the admitted versions")
    trees = []
    for index in (2, 5):
        cp, block, volume = map(bytes.fromhex, lines[index].split())
        if len(cp) != CHECKPOINT or len(block) != BLOCK or len(volume) != VOLUME:
            raise ValueError("unexpected successor checkpoint or leaf length")
        _, _, mac, extent, cipher, _ = map(bytes.fromhex, lines[index - 1].split()[6:])
        start = CHECKPOINT_SECTOR * SECTOR
        if (volume[start:start + 2 * CHECKPOINT_SPAN] != (cp + mac).ljust(CHECKPOINT_SPAN, b"\0") * 2 or
                int.from_bytes(extent[8:16], "little") != len(trees) * 32 + EXTENT_SECTOR or
                volume[EXTENT_SECTOR * SECTOR:EXTENT_SECTOR * SECTOR + len(cipher)] != cipher):
            raise ValueError("durable volume differs from checkpoint or extent")
        trees.append(cp + block + volume)
    return tuple(trees), {"cc_sha256": producer, "publisher_sha256": identity,
                          "export_sha256": receipts.digest_bytes(result.stdout.encode())}
