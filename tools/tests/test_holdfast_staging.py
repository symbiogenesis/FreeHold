# SPDX-License-Identifier: Apache-2.0
"""Controls for joining partial replay scopes before HoldFast pin publication."""

import gzip
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import holdfast_pin, holdfast_pin_replay, holdfast_staging
from vos.cli import holdfast_pin as cli

_OLD, _NEW = "a" * 40, "b" * 40


def _write(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(obj).encode())


def _fixture(root: Path) -> list[Path]:
    driver = holdfast_staging._DRIVER
    _write(root / driver, "driver")
    prior = {"path": "prior/manifest.json", "sha256": "d" * 64}
    _write(root / holdfast_pin.PIN_FILE, {
        "schema": holdfast_pin.SCHEMA, "revision": _OLD, "replays": dict.fromkeys(holdfast_pin.REPLAY_KINDS, prior),
    })
    fields = {
        "q35": {"holdfast": {"revision": _NEW, "previous_revision": _OLD},
                "previous_handoff_manifest_sha256": prior["sha256"]},
        "q25ba": {"producer_revision": _NEW, "previous_revision": _OLD, "previous_manifest_sha256": prior["sha256"]},
        "q25bb": {"holdfast_revision": _NEW, "previous_holdfast_revision": _OLD,
                  "previous_manifest": {**prior, "path": f"{holdfast_pin.EVIDENCE_REL}/{prior['path']}"}},
    }
    paths: list[Path] = []
    for kind, identity in fields.items():
        path = root / "out" / "join" / f"{kind}.json"
        prefix = "q25bb-pin" if kind == "q25bb" else kind
        name = f"holdfast-{prefix}-{_NEW[:7]}-20261227"
        report = "report.json" if kind == "q35" else "comparison.json"
        mode = {} if kind == "q35" else {"replay_mode": "full"}
        _write(path.parent / name / report, {
            **identity, **mode, "driver_path": driver, "driver_sha256": hashlib.sha256((root / driver).read_bytes()).hexdigest(),
        })
        members = [{"source_rel": f"{name}/{report}", "path": report, "encoding": "identity"}]
        tools = {"binary_sha256": {"menhir": "c" * 64}}
        if kind == "q25ba":
            packet = {"parser": {"toolchain": tools}, "parser_outputs": {"holdfast-parser": "e" * 64}}
            receipt = "qualification.json.gz"
            (path.parent / name / receipt).write_bytes(gzip.compress(json.dumps(packet).encode()))
            members.append({"source_rel": f"{name}/{receipt}", "path": receipt, "encoding": "gzip"})
        elif kind == "q25bb":
            for lock in ("original.lock", "reordered.lock"):
                _write(path.parent / name / lock, {"producer": {"parser_toolchain": tools, "parser_sha256": "e" * 64}})
                members.append({"source_rel": f"{name}/{lock}", "path": lock, "encoding": "identity"})
        _write(path, {
            "schema": "verifiedos-holdfast-pin-staging/1", "previous_revision": _OLD, "target_revision": _NEW,
            "licenses_tree_oid": "1" * 40, "menhir_fork_revision": "2" * 40, "reuse_toml_sha256": "3" * 64,
            "results": {kind: mode}, "bundles": {kind: {
                "bundle_name": name, "label": kind,
                "note_rel": "docs/assurance/sail-memory-bindings.md" if kind == "q35" else "PLAN.md",
                "members": members,
            }},
        })
        paths.append(path)
    return paths


def _publish() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        paths = _fixture(root)
        with holdfast_staging.joined(root, paths[:1]) as single:
            ensure(single == paths[0], "single manifest must pass through")
        with holdfast_staging.joined(root, paths) as staged:
            full = json.loads(staged.read_bytes())
        ensure(not staged.exists(), "temporary manifest survived publication")
        first = json.loads(paths[0].read_bytes())
        for key in ("results", "bundles"):
            first[key]["q25bb"] = full[key]["q25bb"]
        _write(paths[0], first)

        def publish(base: Path, path: Path, *, keep_staging: bool) -> dict[str, Any]:
            ensure(base == root and keep_staging and path.parent == paths[0].parent, "wrong publication options")
            ensure(json.loads(path.read_bytes()) == full, "two manifests must yield the same complete replay")
            return {}

        with (patch.object(cli, "find_root", return_value=root),
              patch.object(holdfast_pin_replay, "publish_staged", side_effect=publish) as publisher):
            args = ["publish", "--staging", str(paths[0]), "--staging", str(paths[1]), "--keep-staging"]
            ensure(cli.main(args) == 0, "joined publication failed")
            publisher.assert_called_once()


def _refusals() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        paths = _fixture(root)
        directory = paths[0].parent

        def reject(selected: list[Path], reason: str) -> None:
            try:
                with holdfast_staging.joined(root, selected):
                    raise AssertionError(f"accepted {reason}")
            except ValueError as error:
                ensure(reason in str(error), f"wrong refusal: {error}")

        reject(paths[:2], "incomplete")
        reject([paths[0], paths[0]], "disjoint")
        reject(paths * 2, "two or three")
        _write(root / "outside.json", {})
        reject([root / "outside.json", paths[0]], "under out/")
        reject([paths[0], root / "outside.json"], "share one directory")
        first = json.loads(paths[0].read_bytes())
        for field, value, reason in (
            ("menhir_fork_revision", _NEW, "mismatched"), ("previous_revision", "c" * 40, "current pin"),
            ("results", {}, "matching staged"),
        ):
            _write(paths[0], {**first, field: value})
            reject(paths, reason)
        member = first["bundles"]["q35"]["members"][0]
        report = directory / member["source_rel"]
        member["source_rel"] = "../outside.json"
        _write(paths[0], first)
        reject(paths, "invalid staged q35 member")
        _fixture(root)
        original = json.loads(report.read_bytes())
        for field, value, reason in (
            ("driver_path", "other.py", "live replay driver"), ("driver_sha256", "0" * 64, "live replay driver"),
            ("previous_handoff_manifest_sha256", "0" * 64, "pin and target"),
        ):
            _write(report, {**original, field: value})
            reject(paths, reason)
        _fixture(root)
        packet = json.loads(paths[1].read_bytes())
        packet["results"]["q25ba"]["replay_mode"] = "reused"
        _write(paths[1], packet)
        reject(paths, "replay mode")
        comparison = directory / packet["bundles"]["q25ba"]["members"][0]["source_rel"]
        _write(comparison, {**json.loads(comparison.read_bytes()), "replay_mode": "reused"})
        packet["bundles"]["q25ba"]["members"].pop()
        _write(paths[1], packet)
        with holdfast_staging.joined(root, paths) as reused:
            ensure(reused.exists(), "reused packet has no fresh qualification to compare")
        _fixture(root)
        receipt = comparison.parent / "qualification.json.gz"
        receipt.write_bytes(b"invalid")
        reject(paths, "invalid staged q25ba")
        for member in json.loads(paths[2].read_bytes())["bundles"]["q25bb"]["members"][1:]:
            lock = directory / member["source_rel"]
            for field in ("menhir", "parser"):
                _fixture(root)
                doc = json.loads(lock.read_bytes())
                if field == "menhir":
                    doc["producer"]["parser_toolchain"]["binary_sha256"]["menhir"] = "9" * 64
                else:
                    doc["producer"]["parser_sha256"] = "9" * 64
                _write(lock, doc)
                reject(paths, f"{lock.name} differs from the packet")
        ensure(all(path.exists() for path in paths), "failed joins must preserve staged input")


def cases() -> list[Case]:
    return [Case("publish-complementary-scopes", _publish), Case("refuse-mismatched-staging", _refusals)]
