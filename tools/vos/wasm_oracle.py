# SPDX-License-Identifier: Apache-2.0
"""Bounded decoding for the [native Wasm oracle](../wasm-oracle/README.md#pinned-environment)."""

import hashlib
import struct
from collections.abc import Callable
from pathlib import Path

from vos import compiler_component as cc
from vos import receipts

_CELL = struct.Struct("<III")


def binding_digest(package: Path) -> str:
    """Bind every Python and native module, including additions to the wheel."""
    digest = hashlib.sha256()
    for path in sorted(package.rglob("*"), key=Path.as_posix):
        if path.is_symlink():
            raise ValueError("indirect Wasmtime package entry")
        if path.suffix in {".py", ".so"}:
            digest.update(path.relative_to(package).as_posix().encode() + b"\0")
            digest.update(bytes.fromhex(receipts.digest(path)))
    return digest.hexdigest()


def boolean(raw: int) -> bool:
    if type(raw) is not int or raw not in (1, 3):
        raise ValueError("invalid CertiRocq Boolean")
    return raw == 3


def vector(ids: tuple[str, ...], pointer: int, size: int, read: Callable[[int, int], bytes]) -> str:
    """Decode the exported little-endian cells without copying the entire memory."""
    if (not ids or not all(isinstance(name, str) and name for name in ids)
            or len(ids) != len(set(ids))):
        raise ValueError("missing or duplicate observation identity")
    seen: set[int] = set()
    values: list[bool] = []
    while pointer != 1:
        if (pointer < 0 or pointer % 4 or pointer > size - _CELL.size or pointer in seen
                or len(values) >= len(ids)):
            raise ValueError("malformed, cyclic or oversized Boolean list")
        seen.add(pointer)
        cell = read(pointer, pointer + _CELL.size)
        if len(cell) != _CELL.size:
            raise ValueError("short Wasm memory read")
        tag, raw, link = _CELL.unpack(cell)
        pointer = int(link)
        if tag:
            raise ValueError("invalid CertiRocq list tag")
        values.append(boolean(raw))
    first = next((i for i, value in enumerate(values, 1) if not value), 0)
    return cc.encode(ids, tuple(values), first)
