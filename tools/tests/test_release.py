# SPDX-License-Identifier: Apache-2.0
"""Release metadata must account for the actual shipped set and proof bytes."""

import json
import shutil
import sys
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import receipts
from vos.cli import release


def release_manifest() -> None:
    with (patch.dict(sys.modules, {"jsonschema": None, "referencing": None}),
          tempfile.TemporaryDirectory(prefix="vos-release-") as prefix):
        stage = Path(prefix) / "stage"
        stage.mkdir()
        (stage / "image.bin").write_bytes(b"image")
        (stage / "proof.vo").write_bytes(b"proof")
        inventory = {
            "schema": 1, "name": "FreeHold", "version": "fixture",
            "components": {"field": {"name": "field", "version": "fixture", "source": "generated",
                                     "depends_on": []}},
            "files": {"image.bin": {"sha256": receipts.digest(stage / "image.bin"), "kind": "payload",
                                    "components": ["field"]},
                      "proof.vo": {"sha256": receipts.digest(stage / "proof.vo"), "kind": "proof",
                                   "components": []}},
        }
        path = Path(prefix) / "inventory.json"
        receipts.write(path, inventory)
        args = ["--stage", str(stage), "--inventory", str(path)]
        ensure(release.main(["emit", *args]) == 0 and release.main(["check", *args]) == 0,
               "the emitted release manifest should check")
        manifest = json.loads((stage / release.MANIFEST).read_text(encoding="utf-8"))
        sbom = json.loads((stage / release.SBOM).read_text(encoding="utf-8"))
        ensure(manifest["name"] == sbom["metadata"]["component"]["name"] == inventory["name"]
               and sbom["components"][0]["properties"] == [{"name": "freehold:source", "value": "generated"}],
               "the release and SBOM must identify the project and its component sources")
        ensure(manifest["sbom"]["sha256"] == receipts.digest(stage / release.SBOM)
               and manifest["proofs"]["proof.vo"] == receipts.digest(stage / "proof.vo"),
               "the release manifest must bind the SBOM and actual proof")
        # A producer bug can leave both output files and the manifest hash in agreement.
        sbom["components"][0]["type"] = "unknown"
        receipts.write(stage / release.SBOM, sbom)
        manifest["sbom"]["sha256"] = receipts.digest(stage / release.SBOM)
        receipts.write(stage / release.MANIFEST, manifest)
        with patch.object(release, "render", return_value=(sbom, manifest)):
            ensure(release.main(["check", *args]) == 1, "check trusted a malformed producer")
            (stage / release.SBOM).unlink()
            (stage / release.MANIFEST).unlink()
            ensure(release.main(["emit", *args]) == 1 and not (stage / release.SBOM).exists()
                   and not (stage / release.MANIFEST).exists(), "emit published an invalid SBOM")
        ensure(release.main(["emit", *args]) == 0, "could not restore a valid release")
        (stage / release.SBOM).write_bytes(b"{}")
        ensure(release.main(["check", *args]) == 1, "a substituted SBOM was accepted")
        (stage / "proof.vo").write_bytes(b"altered")
        ensure(release.main(["emit", *args]) == 1, "a substituted proof was accepted by the producer")
        (stage / "proof.vo").write_bytes(b"proof")
        (stage / "extra.bin").write_bytes(b"extra")
        ensure(release.main(["check", *args]) == 1, "an extra shipped file escaped accounting")
        (stage / "extra.bin").unlink()
        (stage / "proof.vo").unlink()
        ensure(release.main(["emit", *args]) == 1, "a missing proof was accepted")


def offline_schema() -> None:
    test = TestCase()
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"licenses": [{"license": {"id": "Apache-2.0"}}]},
            "signature": {"algorithm": "urn:example:fixture", "value": "fixture"}}
    with (patch("socket.getaddrinfo", side_effect=AssertionError("unexpected network lookup")),
          patch.dict(sys.modules, {"jsonschema": None, "referencing": None})):
        release._validate_sbom(sbom)
        release._validate_sbom({**sbom, "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79\n"})
        release._validate_sbom({**sbom, "version": 1.0})
        with test.assertRaisesRegex(ValueError, r"CycloneDX 1\.5 \$\.metadata\.licenses:"):
            release._validate_sbom({**sbom, "metadata": {"licenses": [{"license": {"id": "unknown-id"}}]}})
        with test.assertRaisesRegex(ValueError, r"CycloneDX 1\.5 \$\.signature:"):
            release._validate_sbom({**sbom, "signature": {"algorithm": "urn:example:fixture"}})
        # Without format assertions the enum and string branches both match RS256.
        with test.assertRaisesRegex(ValueError, r"CycloneDX 1\.5 \$\.signature:"):
            release._validate_sbom({**sbom, "signature": {"algorithm": "RS256", "value": "fixture"}})
        with test.assertRaises(ValueError) as caught:
            release._validate_sbom({"version": 0, **sbom, "bomFormat": "bad"})
        test.assertEqual(str(caught.exception), "CycloneDX 1.5 $.bomFormat: 'bad' is not one of ['CycloneDX']")
        with test.assertRaisesRegex(ValueError, "CycloneDX 1.5"):
            release._validate_sbom({**sbom, "specVersion": "1.6"})

    with tempfile.TemporaryDirectory(prefix="vos-release-schema-") as prefix:
        schemas = shutil.copytree(release._SCHEMAS, Path(prefix) / "schemas")
        with patch.object(release, "_SCHEMAS", schemas):
            for name in release._SCHEMA_HASHES:
                path = schemas / name
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with test.assertRaisesRegex(ValueError, "schema digest differs"):
                    release._validate_sbom(sbom)
                path.unlink()
                with test.assertRaises(FileNotFoundError):
                    release._validate_sbom(sbom)
                path.write_bytes(original)

            # Even a freshly pinned revision must close every reference offline.
            bom = schemas / release._BOM_SCHEMA
            bom.write_bytes(bom.read_bytes().replace(b'"spdx.schema.json"', b'"urn:freehold:missing"'))
            with (patch.dict(release._SCHEMA_HASHES, {bom.name: receipts.digest(bom)}),
                  test.assertRaisesRegex(ValueError, "unresolved offline CycloneDX reference")):
                release._validate_sbom(sbom)
            bom.write_bytes(b'{"type":"object","type":"string"}')
            with (patch.dict(release._SCHEMA_HASHES, {bom.name: receipts.digest(bom)}),
                  test.assertRaisesRegex(ValueError, "duplicate JSON key")):
                release._validate_sbom(sbom)


def native_refusals() -> None:
    test = TestCase()
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5"}
    with patch.dict(sys.modules, {"jsonschema": None, "referencing": None}):
        for bad in ({"components": ()}, {"version": float("nan")}, {"version": 1e20}):
            with test.assertRaisesRegex(ValueError, "unsupported producer value"):
                release._validate_sbom({**sbom, **bad})
        with test.assertRaisesRegex(ValueError, "cannot validate producer data"):
            release._validate_sbom({**sbom, "serialNumber": "\ud800"})
        # Even without a compatible message, keep the path and reject the SBOM.
        with (patch.object(release.schema_diagnostics, "translate", return_value=None),
              test.assertRaisesRegex(ValueError, r"CycloneDX 1\.5 \$\.components\[0\]\.type:")):
            release._validate_sbom({**sbom, "components": [{"name": "x", "type": "unknown"}]})


def cases() -> list[Case]:
    return [Case("release-binds-shipped-population", release_manifest),
            Case("release-pinned-offline-schema-closure", offline_schema),
            Case("release-native-refusals-without-legacy-imports", native_refusals)]
