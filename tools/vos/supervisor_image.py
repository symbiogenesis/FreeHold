# SPDX-License-Identifier: Apache-2.0
"""Bind a composed image's manifest reservation to the checked projection.

The caller supplies the image identity and reservation from the checked
composition, not from a search for matching bytes in the image. This accounts
for physical ELF loads only; runtime authority and authenticated entry remain
separate acceptance obligations.
"""

import hashlib
import json
from pathlib import Path

from vos import image, package_artifacts, supervisor
from vos.supervisor_manifest import manifest_bytes as manifest_bytes


def _placed_manifest(blob: bytes, *, address: int, size: int, expected: bytes) -> bytes:
    if (type(address) is not int or type(size) is not int or
            address < 0 or size < len(expected) or not expected or
            address + size > package_artifacts.ADDRESS_LIMIT):
        raise ValueError("invalid supervisor manifest physical reservation")
    loads = image.read_fixed_loads(blob, allow_empty_loads=True)
    for segment in loads.segments:
        offset = address - segment.address
        if offset >= 0 and offset + size <= len(segment.data):
            if segment.flags != image.PF_R:
                raise ValueError("supervisor manifest reservation is not read-only and non-executable")
            data = segment.data[offset:offset + size]
            if not data.startswith(expected) or any(data[len(expected):]):
                raise ValueError("supervisor manifest reservation differs from the checked layout or padding")
            return data
    raise ValueError("supervisor manifest reservation has no complete physical load")


def verify(root: Path, blob: bytes, *, image_sha256: str, address: int, size: int,
           checked_snapshot: dict[str, bytes] | None = None,
           section_name: str | None = None) -> dict[str, object]:
    """Check the exact image identity, M8a manifest policy, extent and zero padding."""
    digest = hashlib.sha256(blob).hexdigest()
    if digest != image_sha256:
        raise ValueError("supervisor manifest image differs from the declared image identity")
    snapshot = supervisor.checked_manifest(root)
    if checked_snapshot is not None and snapshot != checked_snapshot:
        raise ValueError("supervisor manifest projection changed since target preparation")
    expected = manifest_bytes(json.loads(snapshot["manifest.json"])["payload"])
    data = _placed_manifest(blob, address=address, size=size, expected=expected)
    if section_name is not None:
        section = image.read_only_section(blob, section_name)
        if section.addr != address or bytes(section.data) != data:
            raise ValueError("supervisor manifest section differs from the declared reservation")
    return {
        "image_sha256": digest,
        "production_manifest": {name: hashlib.sha256(raw).hexdigest() for name, raw in snapshot.items()},
        "expected_manifest_sha256": hashlib.sha256(expected).hexdigest(),
        "manifest_load": {"base": address, "bytes": size, "permissions": "r",
                          "sha256": hashlib.sha256(data).hexdigest()},
        "authenticated_boot": False,
        "production_admission": False,
    }
