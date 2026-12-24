# SPDX-License-Identifier: Apache-2.0
"""Input coverage for the SoC address map emitter.

K-88 already decides that the tracked package is the bytes this emitter writes, so
what is worth pinning here is not the bytes but what the emitter *reads*, which is
the half a byte comparison cannot see: a generator that quietly stopped finding half
the map would agree with a tracked artifact that had quietly lost half the map.

**Apertures are found by shape and never by a list of names.** That is the whole
reason this generator exists rather than a hand-written package: the model's own
whole-map check is a list somebody maintains, and a window it gains joins that list
only when a row is added (K-94 is what holds the omission loud). A generator carrying
a list of names would be the same defect one language over, so a window added to a
composition must arrive in the package with no edit here, and a window switched off
must leave it.

**A composition this emitter cannot read is refused rather than half-emitted.** A map
emitted from a partial reading is a package that compiles and states a machine nobody
composed, which is worse than no package: the fail-closed ground the generated group
already states, met at the generator rather than at the rule.

**The revocation aperture uses the modeled bitmap size.** Changes to the modeled
geometry must reach the output. Stale and unreadable owners must refuse.

**Only first-class main memory may be buffered.** Placement follows the region
attributes. Ambiguous, missing and incompatible classifications must refuse.
"""

import hashlib
import json
import re

from tests.harness import Case, ensure, sandbox_tree
from vos import corpus as corpus_mod
from vos import provenance, sailbundle, socmap

# A composition carrying the least this emitter reads: one region and one window.
_MINIMAL: dict[str, object] = {
    "memory": {
        "physaddr_bits": 36,
        "dtb_address": {"len": 64, "value": "0x1000"},
        "regions": [
            {"base": {"len": 64, "value": "0x2000000"},
             "size": {"len": 64, "value": "0x10000000"},
             "attributes": {"mem_type": "IOMemory", "executable": False, "memory_class": {"None": None},
                            "readable": True, "writable": True}},
        ],
    },
    "platform": {
        "uart": {"supported": True, "base": 41943040, "size": 4096},
    },
}


def _written(config: object, extra: dict[str, str] | None = None) -> str:
    """What the emitter writes from one composition, in a tree of its own."""
    with sandbox_tree({socmap.COMPOSITION: json.dumps(config), **(extra or {})}) as root:
        return socmap.emit(root)


def _refused(config: object, why: str, extra: dict[str, str] | None = None) -> None:
    """The emitter must refuse this composition and refuse it as its own error."""
    try:
        _written(config, extra)
    except socmap.MapError:
        return
    raise AssertionError(why)


def _a_window_added_to_a_composition_arrives_with_no_edit() -> None:
    # The defect this case exists for: a generator carrying `("clint", "uart", ...)`
    # emits exactly what its author remembered, and a twelfth window is silently
    # outside the map the SoC top decodes over.
    before = _written(_MINIMAL)
    ensure("VosApUart = 0" in before,
           f"the one declared window must be in the map; got:\n{before}")
    ensure("VosApertureCount = 1" in before,
           f"a one-window composition must emit one aperture; got:\n{before}")

    grown = json.loads(json.dumps(_MINIMAL))
    grown["platform"]["mailbox"] = {"supported": True, "base": 44040192, "size": 4096}
    after = _written(grown)
    ensure("VosApMailbox = 1" in after,
           f"a window the composition gained must arrive with no edit here; got:\n"
           f"{after}")
    ensure("VosApertureCount = 2" in after,
           f"the count must follow the composition; got:\n{after}")


def _a_window_switched_off_leaves_the_map() -> None:
    # The map this package states is the map the composed die has, so an unsupported
    # window is not one: emitting it would put an address in the decoder for a device
    # this composition does not have.
    off = json.loads(json.dumps(_MINIMAL))
    off["platform"]["blkdev"] = {"supported": False, "base": 42991616, "size": 4096}
    text = _written(off)
    ensure("VosApBlkdev" not in text,
           f"a window a composition switches off must not be in the map; got:\n{text}")
    ensure("VosApertureCount = 1" in text,
           f"and must not be counted either; got:\n{text}")


def _revocation_owner(granules: int, expression: str = "2 ^ (log2_revocation_granules - 3)") -> dict[str, str]:
    definitions = {"log2_revocation_granules": str(granules), "revocation_bitmap_bytes": expression}
    types = {name: f"type {name} : Int = {rhs}" for name, rhs in definitions.items()}
    bindings = {name: f"sizeof({name})" for name in definitions}
    source = "\n".join([*types.values(), *(f"let {name} = {rhs}" for name, rhs in bindings.items())])
    bundle = {
        "version": sailbundle.VERSION,
        "embedding": {},
        "hashes": {"core/revocation.sail": {"md5": hashlib.md5(source.encode(), usedforsecurity=False).hexdigest()}},
        "functions": {}, "mappings": {}, "vals": {}, "registers": {}, "anchors": [], "spans": [],
        "types": {name: {"type": {"contents": text}} for name, text in types.items()},
        "lets": {name: {"let": {"exp": {"contents": text}}} for name, text in bindings.items()},
    }
    return {socmap.REVOCATION_MODEL: source, sailbundle.BUNDLE: json.dumps(bundle)}


def _the_revocation_window_uses_the_modeled_size() -> None:
    unsized = json.loads(json.dumps(_MINIMAL))
    unsized["memory"]["regions"].append({
        "base": {"len": 64, "value": "0x80000000"}, "size": {"len": 64, "value": "0x20000"},
        "attributes": {"mem_type": "MainMemory", "memory_class": {"Some": "FirstClass"},
                       "executable": False, "readable": True, "writable": True},
    })
    unsized["platform"] = {
        "revocation": {"supported": True, "base": 35651584,
                       "interval_base": 2147516416, "interval_size": 32768},
        **unsized["platform"],
    }
    for granules, size in [(12, "0200"), (13, "0400")]:
        text = _written(unsized, _revocation_owner(granules))
        ensure("VosApUart = 0" in text, "the modeled aperture must preserve composition-sized endpoint indices")
        ensure("VosApRevocation = 1" in text and "VosApertureCount = 2" in text,
               f"the revocation aperture must join the sized windows; got:\n{text}")
        ensure(f"base: 64'h0000_0000_0220_0000, size: 64'h0000_0000_0000_{size}" in text,
               f"the aperture extent must follow the modeled bitmap; got:\n{text}")
        ensure("VosRevocationBase = 64'h0000_0000_8000_8000;" in text
               and "VosRevocationBytes = 64'h0000_0000_0000_8000;" in text,
               "the covered interval must follow the composition even with spare bitmap bits")

    for key, value in (("interval_base", 0x80008001), ("interval_base", 0x2000100),
                       ("interval_base", 0x8001ffc0), ("interval_size", 0), ("interval_size", 8),
                       ("interval_size", 32768 + 64), ("interval_size", True), ("base", 0x2200001),
                       ("base", 1 << 36)):
        invalid = json.loads(json.dumps(unsized))
        invalid["platform"]["revocation"][key] = value
        _refused(invalid, f"accepted invalid {key}={value}", _revocation_owner(12))

    _refused(unsized, "accepted a revocation window without the model bundle")
    _refused(unsized, "accepted unsupported revocation size syntax", _revocation_owner(12, "512"))
    stale = _revocation_owner(12)
    stale[socmap.REVOCATION_MODEL] = _revocation_owner(13)[socmap.REVOCATION_MODEL]
    _refused(unsized, "accepted a stale bundle after the owner changed", stale)

    unsized["platform"]["revocation"]["size"] = 32768
    _refused(unsized, "accepted a revocation size in conflict with the model owner", _revocation_owner(12))


def _sram_placement() -> None:
    config = json.loads(json.dumps(_MINIMAL))
    region = config["memory"]["regions"][0]
    attrs = region["attributes"]
    ensure("first_class: 1'b0" in _written(config), "device permitted in SRAM")
    attrs["memory_class"] = {"Some": "FirstClass"}
    _refused(config, "accepted first-class IO")
    attrs["mem_type"] = "MainMemory"
    ensure("first_class: 1'b1" in _written(config), "first-class placement lost")
    attrs["memory_class"] = {"Some": "SecondClass"}
    ensure("first_class: 1'b0" in _written(config), "second-class placement permitted in SRAM")
    for bad in ({"None": None}, {"Some": "FirstClass", "None": None}, {"Some": "fast"}, None):
        attrs["memory_class"] = bad
        _refused(config, f"accepted invalid memory class {bad!r}")
    del attrs["memory_class"]
    _refused(config, "accepted missing main memory class")
    attrs["memory_class"] = {"Some": "FirstClass"}
    raw = json.dumps(config).replace('"Some":', '"Some": "SecondClass", "Some":')
    with sandbox_tree({socmap.COMPOSITION: raw}) as root:
        try:
            socmap.emit(root)
        except socmap.MapError as error:
            ensure("duplicate JSON key" in str(error), "expected duplicate class rejection")
        else:
            raise AssertionError("accepted repeated class key")
    device = json.loads(json.dumps(_MINIMAL))["memory"]["regions"][0]
    config["memory"]["regions"].append(device)
    _refused(config, "accepted a physical device and SRAM alias")
    config["memory"]["regions"] = [region]
    for width, size in ((36, "0"), (36, "0x1000000000"), (64, "0x10000000000000000")):
        config["memory"]["physaddr_bits"] = width
        region["base"]["value"] = "0" if width == 64 else "1"
        region["size"]["value"] = size
        _refused(config, f"accepted size {size} at physical width {width}")


def _a_composition_this_cannot_read_is_refused() -> None:
    shapes: dict[str, object] = {
        "no memory at all": {"platform": _MINIMAL["platform"]},
        "no regions": {"memory": {"physaddr_bits": 36,
                                  "dtb_address": {"len": 64, "value": "0x1000"},
                                  "regions": []},
                       "platform": _MINIMAL["platform"]},
        "no platform": {"memory": _MINIMAL["memory"]},
        "no window at all": {"memory": _MINIMAL["memory"], "platform": {}},
    }
    for why, config in shapes.items():
        _refused(config, f"the emitter accepted a composition with {why}")

    for missing in ("mem_type", "memory_class", "executable", "readable", "writable"):
        broken = json.loads(json.dumps(_MINIMAL))
        del broken["memory"]["regions"][0]["attributes"][missing]
        _refused(broken, f"the emitter accepted a region stating no {missing}")

    unread = json.loads(json.dumps(_MINIMAL))
    unread["memory"]["regions"][0]["attributes"]["mem_type"] = "Scratchpad"
    _refused(unread, "the emitter accepted a region of a kind it does not read")

    literal = json.loads(json.dumps(_MINIMAL))
    literal["memory"]["dtb_address"] = {"len": 64, "value": "the ROM region's base"}
    _refused(literal, "the emitter accepted an address that is not a numeral")


def _the_tracked_map_is_this_checkout_s_composition() -> None:
    # The one case over the real tree: the emitter reads a live composition rather than
    # only the shapes above, and the boot ROM lands in the ROM region's upper half.
    root = corpus_mod.find_root()
    text = socmap.emit(root)
    ensure("VosApBootRom" in text and "VosApUart" in text and "VosApBlkdev" in text,
           f"the three windows R1c-i declared must be in the map; got:\n{text}")
    ensure("VosApRevocation =" in text,
           "the revocation window must be available to the aperture decoder")
    ensure(text == (root / socmap.ARTIFACT).read_text(encoding="utf-8", newline=""),
           f"the tracked {socmap.ARTIFACT} is not what this emitter writes; "
           f"regenerate it with `{socmap.REPAIR}`")


def _scalar_execute_regions() -> None:
    root = corpus_mod.find_root()
    _, _, regions = socmap.composition((root / socmap.COMPOSITION).read_bytes())
    executable = [(r.base, r.size) for r in regions if r.executable]
    config = (root / provenance.CONFIG).read_text(encoding="utf-8")
    count = provenance.config_literals(config)["NrExecuteRegionRules"]
    ensure(count == str(len(executable)), "the scalar core must cover every executable region")

    def words(field: str) -> list[int]:
        values, = re.findall(rf"^\s*{field}:\s*1024'\(\{{([^}}]+)\}}\),", config, re.MULTILINE)
        # Rule zero is the least significant word of CVA6's packed fields.
        return [int(value.strip().removeprefix("64'h"), 16) for value in reversed(values.split(","))]

    rules = list(zip(words("ExecuteRegionAddrBase"), words("ExecuteRegionLength"), strict=True))
    ensure(sorted(rules) == sorted(executable), f"scalar execute windows disagree with PMA: {rules!r}")


def cases() -> list[Case]:
    return [
        Case("scalar-execute-regions", _scalar_execute_regions),
        Case("a-window-added-to-a-composition-arrives-with-no-edit",
             _a_window_added_to_a_composition_arrives_with_no_edit),
        Case("a-window-switched-off-leaves-the-map",
             _a_window_switched_off_leaves_the_map),
        Case("the-revocation-window-uses-the-modeled-size",
             _the_revocation_window_uses_the_modeled_size),
        Case("only-first-class-main-memory-may-enter-the-sram-fifo", _sram_placement),
        Case("a-composition-this-cannot-read-is-refused",
             _a_composition_this_cannot_read_is_refused),
        Case("the-tracked-map-is-this-checkouts-composition",
             _the_tracked_map_is_this_checkout_s_composition),
    ]
