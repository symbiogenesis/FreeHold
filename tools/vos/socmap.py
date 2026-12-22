# SPDX-License-Identifier: Apache-2.0
"""Generate [vos_soc_map_pkg.sv](../../rtl/vos_soc_map_pkg.sv) from the composition and modeled revocation geometry.

Emits memory regions (`memory.regions`) and supported MMIO apertures (`platform.*`
entries carrying a boolean `supported` and integer `base`) for the SoC top (R-15-002b).
Apertures are discovered by shape. The revocation sidecar takes its extent from
[revocation_bitmap_bytes](../../model/model/core/revocation.sail#revocation_bitmap_bytes).
[K-88](checks/generated.py) verifies that the tracked package matches `emit()`.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Self, cast

from . import jsonc, sailbundle
from .jsonc import Json
from .jsonutil import unique_object

ARTIFACT = "rtl/vos_soc_map_pkg.sv"
COMPOSITION = "model/config/verifiedos.json"
REVOCATION_MODEL = "model/model/core/revocation.sail"
PACKAGE = "vos_soc_map_pkg"

REPAIR = "python tools/run.py check --fix"


class MapError(ValueError):
    """Raised when `verifiedos.json` lacks required SoC map fields."""


def _int(node: dict[str, Json], key: str) -> int:
    """Read required integer field `key` from `node` (rejecting booleans)."""
    if key not in node:
        raise MapError(f"{COMPOSITION} carries no {key}")
    found = node[key]
    if isinstance(found, bool) or not isinstance(found, int):
        raise MapError(f"{COMPOSITION}'s {key} is not a whole number")
    return found


def _bitvector(node: Json, name: str) -> int:
    """Parse a `{"len": n, "value": "0x..."}` bitvector literal into an `int`."""
    if not isinstance(node, dict) or "value" not in node:
        raise MapError(f"{COMPOSITION}'s {name} is not a bitvector literal")
    raw = node["value"]
    if not isinstance(raw, str):
        raise MapError(f"{COMPOSITION}'s {name} states no value")
    try:
        return int(raw, 0)
    except ValueError as exc:
        raise MapError(f"{COMPOSITION}'s {name} is {raw!r}, "
                       f"which is not a numeral") from exc


def _flag(node: dict[str, Json], key: str, where: str) -> bool:
    """Read required boolean PMA attribute `key` from `node`."""
    if key not in node:
        raise MapError(f"{COMPOSITION}'s {where} states no {key}")
    found = node[key]
    if not isinstance(found, bool):
        raise MapError(f"{COMPOSITION}'s {where}.{key} is not a boolean")
    return found


def _identifier(key: str) -> str:
    """Convert `snake_case` composition key `key` to `PascalCase`."""
    return "".join(part.capitalize() for part in key.split("_"))


@dataclass(frozen=True, slots=True)
class Region:
    """A declared physical memory region and its PMA attributes."""

    base: int
    size: int
    io: bool
    first_class: bool
    executable: bool
    readable: bool
    writable: bool

    @classmethod
    def from_json(cls, index: int, node: Json) -> Self:
        where = f"memory.regions[{index}]"
        if not isinstance(node, dict):
            raise MapError(f"{COMPOSITION}'s {where} is not a region")
        base = _bitvector(node.get("base"), f"{where}.base")
        size = _bitvector(node.get("size"), f"{where}.size")
        attributes = node.get("attributes")
        if not isinstance(attributes, dict):
            raise MapError(f"{COMPOSITION}'s {where} declares no attributes")
        kind = attributes.get("mem_type")
        if kind not in ("IOMemory", "MainMemory"):
            raise MapError(f"{COMPOSITION}'s {where}.attributes.mem_type is "
                           f"{kind!r}, which is neither of the two kinds a region is")
        placement = attributes.get("memory_class")
        io = kind == "IOMemory"
        if io:
            if placement != {"None": None}:
                raise MapError(f"{where} device memory must carry no class")
        elif placement not in ({"Some": "FirstClass"}, {"Some": "SecondClass"}):
            raise MapError(f"{where} main memory needs one known memory class")
        return cls(base=base, size=size, io=io, first_class=placement == {"Some": "FirstClass"},
                   executable=_flag(attributes, "executable", f"{where}.attributes"),
                   readable=_flag(attributes, "readable", f"{where}.attributes"),
                   writable=_flag(attributes, "writable", f"{where}.attributes"))


@dataclass(frozen=True, slots=True)
class Aperture:
    """A declared MMIO window (`size` is `None` when unsized in the composition)."""

    key: str
    base: int
    size: int | None
    covered: tuple[int, int] | None = None

    @property
    def name(self) -> str:
        return _identifier(self.key)

    @classmethod
    def from_json(cls, key: str, node: dict[str, Json]) -> Self:
        return cls(key=key, base=_int(node, "base"),
                   size=_int(node, "size") if "size" in node else None)


def revocation_size(root: Path, bundle: sailbundle.Bundle | None = None) -> int:
    """Return the modeled register window size in bytes."""
    try:
        if bundle is None:
            bundle = sailbundle.load(root)
        if bundle is None:
            raise MapError("revocation size requires the Sail bundle")
        source = (root / REVOCATION_MODEL).read_bytes()
        if bundle.owners().get(REVOCATION_MODEL) != hashlib.md5(source, usedforsecurity=False).hexdigest():
            raise MapError(f"{REVOCATION_MODEL}: Sail bundle is stale")
        granules = re.fullmatch(r"type log2_revocation_granules : Int = ([0-9]{1,2})",
                                bundle.type_text("log2_revocation_granules"))
        bitmap = re.fullmatch(r"type revocation_bitmap_bytes : Int = 2 \^ \(log2_revocation_granules - ([0-9]{1,2})\)",
                              bundle.type_text("revocation_bitmap_bytes"))
        for name in ("log2_revocation_granules", "revocation_bitmap_bytes"):
            if bundle.let_value(name) != f"sizeof({name})":
                raise MapError(f"{REVOCATION_MODEL}: unsupported value binding for {name}")
    except (OSError, sailbundle.BundleError) as exc:
        raise MapError(f"cannot read modeled revocation size: {exc}") from exc
    if granules is None or bitmap is None:
        raise MapError(f"{REVOCATION_MODEL}: unsupported revocation bitmap size declaration")
    exponent = int(granules[1]) - int(bitmap[1])
    if not 0 <= exponent < 64:
        raise MapError(f"{REVOCATION_MODEL}: revocation bitmap size exceeds the address map's range")
    return 1 << exponent


def _apertures(root: Path, platform: Json, bundle: sailbundle.Bundle | None,
               regions: list[Region], width: int) -> list[Aperture]:
    """Discover enabled MMIO apertures in `platform` by `{supported: true, base: int}` shape."""
    if not isinstance(platform, dict):
        raise MapError(f"{COMPOSITION} declares no platform")
    found: list[Aperture] = []
    modeled: list[Aperture] = []
    for key, node in platform.items():
        if not isinstance(node, dict):
            continue
        supported = node.get("supported")
        base = node.get("base")
        if not isinstance(supported, bool) or isinstance(base, bool):
            continue
        if not isinstance(base, int):
            continue
        if not supported:
            continue
        aperture = Aperture.from_json(key, node)
        if key != "revocation":
            found.append(aperture)
            continue
        size = revocation_size(root, bundle)
        if aperture.size is not None and aperture.size != size:
            raise MapError(f"{COMPOSITION}'s revocation size disagrees with {REVOCATION_MODEL}")
        if (not 1 <= width <= 64 or aperture.base < 0 or aperture.base % 8
                or size < 8 or aperture.base + size > 1 << width):
            raise MapError(f"{COMPOSITION}'s revocation register window cannot hold aligned words")
        start = _int(node, "interval_base")
        length = _int(node, "interval_size")
        # One bit per eight-byte capability granule (R-08-005a).
        if (start < 0 or start % 64 or length <= 0 or length % 64 or length > size * 64
                or start + length > 1 << width
                or not any(not r.io and r.base <= start and start + length <= r.base + r.size
                           for r in regions)):
            raise MapError(f"{COMPOSITION}'s revocation interval must fit main memory and the bitmap")
        modeled.append(Aperture(key=key, base=aperture.base, size=size, covered=(start, length)))
    if not found and not modeled:
        raise MapError(f"{COMPOSITION} declares no aperture at all, so a map "
                       "emitted from it would state a die with no device on it")
    return [*found, *modeled]


def _hex64(value: int) -> str:
    """Format `value` as a 64-bit SystemVerilog hex literal grouped by 16-bit nibbles."""
    digits = f"{value:016x}"
    return "64'h" + "_".join(digits[i:i + 4] for i in range(0, 16, 4))


def _bit(flag: bool) -> str:
    return "1'b1" if flag else "1'b0"


_HEADER = f"""\
// SPDX-License-Identifier: Apache-2.0
//
// The SoC address map.
//
// Generated by `{REPAIR}`. K-88 checks the emitted bytes.
// {COMPOSITION} fixes aperture placement (R-15-002b).
// The Sail declaration supplies the revocation aperture size.
// [revocation_bitmap_bytes](../model/model/core/revocation.sail#revocation_bitmap_bytes)
//
// Two things this package deliberately is not. It is not a device list: what a
// window's device does at these addresses is not stated by the composition and is
// not invented here. And it is not a permission decision: the three PMA bits per
// region are the composition's own, and what an access to an address no aperture
// claims should do is owned by docs/hardware/platform-device-contracts.md and
// applied by vos_device_route. This package supplies geometry; vos_soc_decode
// reports the unclaimed case without embedding the route policy.
"""


def _regions(regions: list[Region]) -> list[str]:
    """Render the `VosRegions` table."""
    out = [
        "  // The memory regions this composition declares, in its own order. A region",
        "  // is where an access is decided before any aperture is consulted: the model",
        "  // runs `pmaCheck` over exactly these attributes ahead of the fall-through",
        "  // (model/model/sys/mem.sail), and an address outside every region is claimed",
        "  // by nothing at all.",
        f"  localparam int unsigned VosRegionCount = {len(regions)};",
        "",
        "  typedef struct packed {",
        "    logic [63:0] base;",
        "    logic [63:0] size;",
        "    logic        io;          // IOMemory rather than MainMemory",
        "    logic        first_class; // Only first-class memory can enter the SRAM FIFO",
        "    logic        executable;",
        "    logic        readable;",
        "    logic        writable;",
        "  } vos_soc_region_t;",
        "",
        "  localparam vos_soc_region_t VosRegions [VosRegionCount] = '{",
    ]
    rows = [
        f"    '{{ base: {_hex64(r.base)}, size: {_hex64(r.size)}, io: {_bit(r.io)}, "
        f"first_class: {_bit(r.first_class)}, executable: {_bit(r.executable)}, readable: {_bit(r.readable)}, "
        f"writable: {_bit(r.writable)} }}"
        for r in regions
    ]
    out += [row + ("," if i + 1 < len(rows) else "") for i, row in enumerate(rows)]
    out.append("  };")
    return out


def _aperture_table(apertures: list[Aperture]) -> list[str]:
    """Render the `VosApertures` table and any unsized window base constants."""
    sized = [(a, size) for a in apertures if (size := a.size) is not None]
    unsized = [a for a in apertures if a.size is None]
    out = [
        "  // Composition-sized windows retain their order and indices.",
        "  // The modeled revocation window follows them.",
        f"  localparam int unsigned VosApertureCount = {len(sized)};",
        "",
        "  typedef struct packed {",
        "    logic [63:0] base;",
        "    logic [63:0] size;",
        "  } vos_soc_aperture_t;",
        "",
        "  localparam vos_soc_aperture_t VosApertures [VosApertureCount] = '{",
    ]
    rows = [f"    '{{ base: {_hex64(a.base)}, size: {_hex64(size)} }}"
            for a, size in sized]
    out += [row + ("," if i + 1 < len(rows) else "") for i, row in enumerate(rows)]
    out += ["  };", ""]
    out += ["  // The index each window sits at, so that a reader naming one window in",
            "  // this package can find it in the composition under the same name."]
    out += [f"  localparam int unsigned VosAp{a.name} = {i};"
            for i, (a, _) in enumerate(sized)]
    for aperture in apertures:
        if aperture.covered is not None:
            start, length = aperture.covered
            out += ["", "  // Main memory covered by the bitmap behind the register aperture.",
                    f"  localparam logic [63:0] VosRevocationBase = {_hex64(start)};",
                    f"  localparam logic [63:0] VosRevocationBytes = {_hex64(length)};"]
    if unsized:
        # Keep the emitted comment generic over any unsized window rather than naming a
        # specific device, since windows are discovered by shape.
        out += ["",
                "  // The window or windows whose extent the composition does not state.",
                "  // An extent that is not a configuration key is a fact some other",
                "  // artifact owns, and inventing one here would be the unowned derived",
                "  // fact this repository refuses, so each is carried as a base alone and",
                "  // is outside the table above; a decoder over this package reaches one",
                "  // not at all rather than wrongly. Which artifact sizes a given window",
                "  // is read at that window and is deliberately not named here, this",
                "  // emitter finding windows by shape and knowing no window's name."]
        out += [f"  localparam int unsigned VosApertureCountUnsized = {len(unsized)};"]
        out += [f"  localparam logic [63:0] VosAp{a.name}Base = {_hex64(a.base)};"
                for a in unsized]
    return out


def composition(raw: bytes) -> tuple[dict[str, Json], dict[str, Json], list[Region]]:
    """Read a single composition snapshot and check its physical region ownership."""
    try:
        text = jsonc.strip_comments(raw.decode("utf-8"))
        loaded = cast("Json", json.loads(text, object_pairs_hook=unique_object))
    except ValueError as exc:
        raise MapError(f"{COMPOSITION} does not parse: {exc}") from exc
    if not isinstance(loaded, dict):
        raise MapError(f"{COMPOSITION} is not a composition")

    memory = loaded.get("memory")
    if not isinstance(memory, dict):
        raise MapError(f"{COMPOSITION} declares no memory")
    raw_regions = memory.get("regions")
    if not isinstance(raw_regions, list) or not raw_regions:
        raise MapError(f"{COMPOSITION} declares no memory region")
    regions = [Region.from_json(i, node) for i, node in enumerate(raw_regions)]
    width = _int(memory, "physaddr_bits")
    if not 1 <= width <= 64:
        raise MapError(f"{COMPOSITION} has an invalid physical address width")
    end = 0
    for region in sorted(regions, key=lambda row: row.base):
        if region.base < end or not 0 < region.size < 1 << 64 or region.base + region.size > 1 << width:
            raise MapError(f"{COMPOSITION} has invalid or overlapping physical regions")
        end = region.base + region.size
    return loaded, memory, regions


def dtb_address(memory: dict[str, Json]) -> int:
    """Read the first byte of the device tree in the composition's ROM region."""
    return _bitvector(memory.get("dtb_address"), "memory.dtb_address")


def emit(root: Path, bundle: sailbundle.Bundle | None = None) -> str:
    """Render the SoC map package from the composition and modeled revocation size."""
    path = root / COMPOSITION
    if not path.is_file():
        raise MapError(f"{COMPOSITION} is not in this checkout")
    loaded, memory, regions = composition(path.read_bytes())
    width = _int(memory, "physaddr_bits")
    apertures = _apertures(root, loaded.get("platform"), bundle, regions, width)

    lines = [_HEADER, f"package {PACKAGE};", ""]
    lines += [
        "  // R-15-002a: one physical address space, this wide. Every base and size",
        "  // below is stated at 64 bits and lies inside it.",
        f"  localparam int unsigned VosPhysAddrBits = {width};",
        "",
        "  // Where the attested devicetree is written (R-09-007). It shares the ROM",
        "  // region with the boot ROM and the two are held apart at composition and",
        "  // again where the blob is written, which is the only point its size is",
        "  // known (model/model/postlude/validate_config.sail).",
        f"  localparam logic [63:0] VosDtbAddress = "
        f"{_hex64(dtb_address(memory))};",
        "",
    ]
    lines += _regions(regions)
    lines.append("")
    lines += _aperture_table(apertures)
    lines += ["", f"endpackage : {PACKAGE}", ""]
    return "\n".join(lines)
