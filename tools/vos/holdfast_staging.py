# SPDX-License-Identifier: Apache-2.0
"""Join complementary HoldFast replay scopes before advancing the pin."""

import gzip
import hashlib
import json
import re
import tempfile
import zlib
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from vos import holdfast_pin, retained_evidence
from vos.holdfast_readiness import _as_dict, _json_object, _require_hex

_DRIVER = "tools/vos/holdfast_pin_replay.py"
_FIELDS = {"target_revision", "previous_revision", "licenses_tree_oid", "menhir_fork_revision", "reuse_toml_sha256"}


def _report(directory: Path, kind: str, bundle: dict[str, Any], target: str) -> dict[str, Any]:
    prefix = "q25bb-pin" if kind == "q25bb" else kind
    name = bundle.get("bundle_name")
    note = "docs/assurance/sail-memory-bindings.md" if kind == "q35" else "PLAN.md"
    if (not isinstance(name, str) or not re.fullmatch(rf"holdfast-{prefix}-{target[:7]}-[0-9]{{8}}", name)
            or bundle.get("note_rel") != note or not isinstance(bundle.get("label"), str)
            or not isinstance(bundle.get("members"), list)):
        raise ValueError(f"invalid staged {kind} bundle")
    required = "report.json" if kind == "q35" else "comparison.json"
    names: set[str] = set()
    for raw in bundle["members"]:
        member = _as_dict(raw, kind)
        path = member.get("path")
        if (not isinstance(path, str) or path in names or member.get("source_rel") != f"{name}/{path}"
                or member.get("encoding") not in ("identity", "gzip")
                or (path == required and member["encoding"] != "identity")):
            raise ValueError(f"invalid staged {kind} member {path!r}")
        source = directory / name / retained_evidence._portable(path)
        retained_evidence._no_links(source)
        if not source.is_file():
            raise ValueError(f"missing staged member {source}")
        names.add(path)
    if required not in names or len({name.casefold() for name in names}) != len(names):
        raise ValueError(f"missing staged {kind} {required}")
    report = directory / name / required
    return _json_object(report, report.read_bytes(), None)


def _check_generators(directory: Path, bundles: dict[str, Any]) -> None:
    """Check both provider builds before a partial replay can replace the active pin."""
    def read(kind: str, name: str) -> dict[str, Any]:
        bundle = bundles[kind]
        encoding = "gzip" if name.endswith(".gz") else "identity"
        if not any(m["path"] == name and m["encoding"] == encoding for m in bundle["members"]):
            raise ValueError(f"missing staged {kind} {name} with {encoding} encoding")
        path = directory / bundle["bundle_name"] / name
        data = path.read_bytes()
        if encoding == "gzip":
            try:
                data = gzip.decompress(data)
            except (OSError, EOFError, zlib.error) as error:
                raise ValueError(f"invalid staged {kind} {name}") from error
        return _json_object(path, data, None)

    packet = read("q25ba", "qualification.json.gz")
    parser = _as_dict(packet.get("parser"), "packet parser")
    tools = _as_dict(parser.get("toolchain"), "packet toolchain")
    binaries = _as_dict(tools.get("binary_sha256"), "packet binaries")
    outputs = _as_dict(packet.get("parser_outputs"), "packet outputs")
    generator = _require_hex(binaries.get("menhir"), holdfast_pin._HEX64_RE, "packet Menhir")
    executable = _require_hex(outputs.get("holdfast-parser"), holdfast_pin._HEX64_RE, "packet parser")
    for name in ("original.lock", "reordered.lock"):
        producer = _as_dict(read("q25bb", name).get("producer"), name)
        tools = _as_dict(producer.get("parser_toolchain"), name)
        binaries = _as_dict(tools.get("binary_sha256"), name)
        if binaries.get("menhir") != generator or producer.get("parser_sha256") != executable:
            raise ValueError(f"{name} differs from the packet Menhir or parser. Replay Q25bb in the pilot lane.")


def _join(root: Path, directory: Path, paths: list[Path]) -> dict[str, Any]:
    pin = holdfast_pin.load_pin(root)
    driver = hashlib.sha256((root / _DRIVER).read_bytes()).hexdigest()
    header: dict[str, Any] = {}
    results: dict[str, Any] = {}
    bundles: dict[str, Any] = {}
    for path in paths:
        retained_evidence._no_links(path)
        if path.resolve(strict=True).parent != directory:
            raise ValueError("all staging manifests must share one directory")
        doc = _json_object(path, path.read_bytes(), None)
        partial = _as_dict(doc.pop("bundles", None), "bundles")
        values = _as_dict(doc.pop("results", None), "results")
        if (doc.get("schema") != "verifiedos-holdfast-pin-staging/1" or set(doc) != _FIELDS | {"schema"}
                or (header and doc != header)):
            raise ValueError("invalid or mismatched staging headers")
        header = doc
        for key in _FIELDS:
            _require_hex(doc[key], holdfast_pin._HEX64_RE if key == "reuse_toml_sha256" else holdfast_pin._HEX40_RE, key)
        previous, target = doc["previous_revision"], doc["target_revision"]
        if previous != pin["revision"] or previous == target:
            raise ValueError("staging does not advance the current pin")
        if (not partial or partial.keys() != values.keys() or partial.keys() & bundles.keys()
                or not partial.keys() <= set(holdfast_pin.REPLAY_KINDS)):
            raise ValueError("expected disjoint scopes and matching staged results and bundles")
        for kind, spec in partial.items():
            _as_dict(values[kind], kind)
            report = _report(directory, kind, _as_dict(spec, kind), target)
            if report.get("driver_path") != _DRIVER or report.get("driver_sha256") != driver:
                raise ValueError(f"{kind} differs from the live replay driver")
            prior = pin["replays"][kind]
            if kind == "q35":
                identity = _as_dict(report.get("holdfast"), "holdfast")
                matched = (identity.get("previous_revision") == previous and identity.get("revision") == target
                           and report.get("previous_handoff_manifest_sha256") == prior["sha256"])
            elif kind == "q25bb":
                matched = (report.get("holdfast_revision") == target and report.get("previous_holdfast_revision") == previous
                           and report.get("previous_manifest") == {"path": f"{holdfast_pin.EVIDENCE_REL}/{prior['path']}",
                                                                  "sha256": prior["sha256"]})
            else:
                matched = (report.get("producer_revision") == target and report.get("previous_revision") == previous
                           and report.get("previous_manifest_sha256") == prior["sha256"])
            if not matched:
                raise ValueError(f"{kind} staging report does not bind the pin and target")
            if kind != "q35":
                mode = report.get("replay_mode")
                if mode not in ("full", "reused") or mode != values[kind].get("replay_mode"):
                    raise ValueError(f"invalid staged {kind} replay mode")
        bundles.update(partial)
        results.update(values)
    if bundles.keys() != set(holdfast_pin.REPLAY_KINDS):
        raise ValueError("incomplete staged replay coverage")
    if all(results[kind]["replay_mode"] == "full" for kind in ("q25ba", "q25bb")):
        _check_generators(directory, bundles)
    return {**header, "results": results, "bundles": bundles}


@contextmanager
def joined(root: Path, paths: list[Path]) -> Generator[Path]:
    """Keep original manifests intact until the normal publisher succeeds."""
    if len(paths) == 1:
        yield paths[0]
        return
    if len(paths) not in (2, 3):
        raise ValueError("expected two or three partial replay manifests")
    directory = paths[0].resolve(strict=True).parent
    out = root.resolve() / "out"
    if directory == out or not directory.is_relative_to(out):
        raise ValueError("partial replay manifests require a staging directory under out/")
    doc = _join(root, directory, paths)
    with tempfile.NamedTemporaryFile(dir=directory, suffix=".json", delete=False) as pending:
        path = Path(pending.name)
    try:
        path.write_bytes(json.dumps(doc).encode("utf-8"))
        yield path
    finally:
        path.unlink(missing_ok=True)
