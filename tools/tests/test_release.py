# SPDX-License-Identifier: Apache-2.0
"""Release metadata must account for the actual shipped set and proof bytes."""

import json
import tempfile
from pathlib import Path

from tests.harness import Case, ensure
from vos import receipts
from vos.cli import release


def release_manifest() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-release-") as prefix:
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


def cases() -> list[Case]:
    return [Case("release-binds-shipped-population", release_manifest)]
