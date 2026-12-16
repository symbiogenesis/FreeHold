# SPDX-License-Identifier: Apache-2.0
"""Controls for the composition island map and its devicetree projection."""

import json
import subprocess
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case
from vos import island_binding, source_bindings

ROOT = Path(__file__).resolve().parents[2]


def fixture() -> dict[str, Any]:
    """A private macro and a shared macro in a tier, with synthetic addresses."""
    return {
        "schema_version": 1,
        "islands": [{"id": "trusted", "assurance": "high"}, {"id": "blue", "assurance": "mid"},
                    {"id": "red", "assurance": "low"}],
        "tiers": ["lower"],
        "macros": [{"id": "private", "tier": "lower", "memory_class": "first_class"},
                   {"id": "shared", "tier": "lower", "memory_class": "second_class"}],
        "banks": [{"id": "boot", "macro": "private", "island": "trusted",
                   "ranges": [{"base": 0, "size": 16}]},
                  {"id": "media0", "macro": "shared", "island": "red",
                   "ranges": [{"base": 16, "size": 16}]},
                  {"id": "media1", "macro": "shared", "island": "blue",
                   "ranges": [{"base": 32, "size": 16}, {"base": (1 << 36) - 16, "size": 16}]}],
        "domain_extents": [{"domain": "shell", "island": "trusted", "base": 0, "size": 9},
                           {"domain": "media", "island": "red", "base": 24, "size": 8},
                           {"domain": "media", "island": "blue", "base": 32, "size": 8}],
    }


def _project(data: dict[str, Any], *, standalone: bool = False) -> bytes:
    return island_binding.project(ROOT, json.dumps(data).encode(), standalone=standalone)


class Checks(unittest.TestCase):
    def test_projection_stable(self) -> None:
        data = fixture()
        node = _project(data)
        self.assertIn(b"  memory-island-binding {\n", node)
        self.assertIn(b"<0x0000000f 0xfffffff0 0x00000000 0x00000010>", node)
        self.assertNotIn(b"shell", node)
        self.assertEqual(_project(data, standalone=True), b"/dts-v1/;\n\n/ {\n" + node + b"};\n")
        del data["domain_extents"]
        for key in ("islands", "banks", "macros"):
            data[key].reverse()
        data["banks"][0]["ranges"].reverse()
        self.assertEqual(_project(data), node)

    def test_native_devicetree(self) -> None:
        result = subprocess.run(["dtc", "-I", "dts", "-O", "dtb"], input=_project(fixture(), standalone=True),
                                capture_output=True, check=False, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout[:4], bytes.fromhex("d00dfeed"))

    def test_double_bank_binding(self) -> None:
        data = fixture()
        data["banks"].append({**data["banks"][0], "island": "red"})
        with self.assertRaisesRegex(ValueError, "duplicate bank id: boot"):
            _project(data)

    def test_duplicate_bank_on_disjoint_range(self) -> None:
        data = fixture()
        data["banks"].append({**data["banks"][0], "ranges": [{"base": 48, "size": 16}]})
        with self.assertRaisesRegex(ValueError, "duplicate bank id: boot"):
            _project(data)

    def test_high_assurance_sharing(self) -> None:
        data = fixture()
        data["banks"][1]["macro"] = "private"
        with self.assertRaisesRegex(ValueError, "high-assurance island shares macro: private"):
            _project(data)

    def test_cross_island_granule(self) -> None:
        data = fixture()
        data["domain_extents"][1]["size"] = 16
        with self.assertRaisesRegex(ValueError, "domain media granule is outside island red"):
            _project(data)
        data["banks"][1]["ranges"][0]["size"] = 12
        data["banks"][2]["ranges"][0] = {"base": 28, "size": 20}
        data["domain_extents"][1]["size"] = 4
        with self.assertRaisesRegex(ValueError, "domain media granule is outside island red"):
            _project(data)
        del data["domain_extents"]
        with self.assertRaisesRegex(ValueError, "has a split capability granule"):
            _project(data)

    def test_two_domains_in_granule(self) -> None:
        data = fixture()
        data["domain_extents"][1]["size"] = 4
        data["domain_extents"].append({"domain": "guest", "island": "red", "base": 28, "size": 4})
        with self.assertRaisesRegex(ValueError, "domains guest and media share a granule"):
            _project(data)

    def test_bad_shapes(self) -> None:
        data = fixture()
        data["banks"][0]["ranges"][0]["size"] = 16.0
        with self.assertRaisesRegex(ValueError, "is not of type 'integer'"):
            _project(data)
        data["banks"][0]["ranges"][0]["size"] = 16
        data["banks"][0]["id"] = "boot\n"
        with self.assertRaisesRegex(ValueError, "does not match"):
            _project(data)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            island_binding.project(ROOT, b'{"schema_version":1,"schema_version":2}')

    def test_bad_references_and_ranges(self) -> None:
        data = fixture()
        data["banks"][1]["macro"] = "missing"
        with self.assertRaisesRegex(ValueError, "bank media0 names unknown macro"):
            _project(data)
        data["banks"][1]["macro"] = "shared"
        data["banks"][1]["ranges"][0]["base"] = 8
        with self.assertRaisesRegex(ValueError, "overlapping physical bank range"):
            _project(data)
        data["banks"][1]["ranges"][0]["base"] = (1 << 36) - 8
        with self.assertRaisesRegex(ValueError, "range exceeds the physical address space"):
            _project(data)

    def test_bad_address_width(self) -> None:
        for width in (None, 12, 65):
            with self.subTest(width=width), patch.object(island_binding.config, "integer", return_value=width) as read:
                with self.assertRaisesRegex(ValueError, "missing or invalid memory.physaddr_bits"):
                    _project(fixture())
                read.assert_called_once_with(ROOT / island_binding.CONFIGURATION, "memory", "physaddr_bits")

    def test_package_source_binding(self) -> None:
        sources = source_bindings.sources("composer-package", root=ROOT)
        self.assertIn("tools/vos/island_binding.py", sources)
        self.assertIn(island_binding.SCHEMA.as_posix(), sources)
        self.assertIn(island_binding.CONFIGURATION.as_posix(), sources)


def cases() -> list[Case]:
    checks = Checks()
    return [
        Case("canonical-binding-projection", checks.test_projection_stable),
        Case("double-bank-binding-refused", checks.test_double_bank_binding),
        Case("duplicate-bank-on-disjoint-range-refused", checks.test_duplicate_bank_on_disjoint_range),
        Case("high-assurance-macro-sharing-refused", checks.test_high_assurance_sharing),
        Case("cross-island-granule-refused", checks.test_cross_island_granule),
        Case("cross-domain-granule-refused", checks.test_two_domains_in_granule),
        Case("invalid-schema-refused", checks.test_bad_shapes),
        Case("bad-reference-and-range-refused", checks.test_bad_references_and_ranges),
        Case("bad-physical-address-width-refused", checks.test_bad_address_width),
        Case("package-binds-schema-and-reader", checks.test_package_source_binding),
        Case("native-devicetree-compiles", checks.test_native_devicetree, lane="toolchain"),
    ]
