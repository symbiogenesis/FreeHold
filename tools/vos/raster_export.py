# SPDX-License-Identifier: Apache-2.0
"""Independent [visible pixel projection](../../components/trusted-screen/README.md#visible-pixels-trial)."""

import struct
from dataclasses import dataclass

_HEADER = struct.Struct("<BBB9sHHBB")
type Crop = tuple[int, int, int, int]


@dataclass(frozen=True)
class Raster:
    width: int
    height: int
    rgb: bytes

    def __post_init__(self) -> None:
        if (not _fits(self.width, self.height) or type(self.rgb) is not bytes or
                len(self.rgb) != 3 * self.width * self.height):
            raise ValueError("invalid RGB extent")

    def canonical(self) -> bytes:
        return _HEADER.pack(0, 0, 2, bytes(9), self.width, self.height, 24, 32) + _reverse(self.rgb)


def _fits(width: int, height: int) -> bool:
    return all(type(n) is int and 1 <= n <= 64 for n in (width, height))


def _reverse(channels: bytes) -> bytes:
    return b"".join(channels[i:i+3][::-1] for i in range(0, len(channels), 3))


def decode_export(wire: bytes) -> Raster:
    """Reject even ignorable data in a result, including a second image."""
    if (len(wire) < 18 or wire[:12] != bytes.fromhex("000002") + bytes(9)
            or wire[16:18] != bytes((24, 32))):
        raise ValueError("noncanonical export header")
    width = int.from_bytes(wire[12:14], "little")
    height = int.from_bytes(wire[14:16], "little")
    if not _fits(width, height) or len(wire) != 18 + width * height * 3:
        raise ValueError("noncanonical export extent")
    rgb = bytes(code for b, g, r in struct.iter_unpack("BBB", wire[18:]) for code in (r, g, b))
    return Raster(width, height, rgb)


def project(source: bytes, crop: Crop) -> Raster:
    if len(source) < _HEADER.size:
        raise ValueError("missing header")
    skip, palette, kind, reserved, width, height, depth, flags = _HEADER.unpack_from(source)
    if ((palette, kind, reserved, depth) != (0, 2, bytes(9), 32)
            or flags not in (8, 24, 40, 56) or not _fits(width, height)):
        raise ValueError("unsupported source profile")
    start = _HEADER.size + skip
    end = start + width * height * 4
    if not end <= len(source) <= end + 256:
        raise ValueError("invalid pixel extent")
    left, top, columns, rows = crop
    if (not _fits(columns, rows) or type(left) is not int or type(top) is not int
            or not 0 <= left <= width - columns or not 0 <= top <= height - rows):
        raise ValueError("invalid crop")

    # Normalize complete scan lines before cropping. The native path instead
    # addresses the selected pixels in the source orientation.
    lines = list(struct.iter_unpack(f"{width * 4}s", source[start:end]))
    if not flags & 32:
        lines.reverse()
    visible = bytearray()
    for (line,) in lines[top:top + rows]:
        pixels = list(struct.iter_unpack("BBBB", line))
        if flags & 16:
            pixels.reverse()
        for blue, green, red, alpha in pixels[left:left + columns]:
            visible.extend(255 - alpha + (alpha * code + 127) // 255
                           for code in (red, green, blue))
    return Raster(columns, rows, bytes(visible))
