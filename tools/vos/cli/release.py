# SPDX-License-Identifier: Apache-2.0
"""Bind the shipped files, CycloneDX SBOM and proof artifacts to a release manifest."""

import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Never

from filelock import FileLock, Timeout

from vos import receipts, schema, schema_diagnostics
from vos.jsonutil import unique_object

SBOM = "release.cdx.json"
MANIFEST = "release-manifest.json"
_OUTPUTS = {SBOM, MANIFEST}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
CYCLONEDX_REVISION = "52dc6af1178c975df9b4e880ed34fee682daa7de"
_SCHEMAS = Path(__file__).resolve().parents[2] / "cyclonedx"
_BOM_SCHEMA = "bom-1.5.schema.json"
_SCHEMA_HASHES = {
    _BOM_SCHEMA: "2d956c1d05c092695457a91f3b5c57c749793c013ec224a0935807cfc8ae4480",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
}


def _refuse_reference(uri: str) -> Never:
    """Registry construction can follow references before the validator is bound."""
    raise ValueError(f"unresolved offline CycloneDX reference: {uri}")


def _validate_sbom(sbom: dict[str, Any]) -> None:
    """Check the producer independently against the pinned offline schema closure."""
    import jsonschema_rs

    # The upstream schema only requires a string for specVersion.
    if sbom.get("specVersion") != "1.5":
        raise ValueError("expected a CycloneDX 1.5 document")
    schemas: dict[str, dict[str, Any]] = {}
    for name, expected in _SCHEMA_HASHES.items():
        raw = (_SCHEMAS / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError(f"CycloneDX schema digest differs: {name}")
        schemas[name] = json.loads(raw, object_pairs_hook=unique_object)
    resources = [(doc["$id"], doc) for doc in schemas.values()]
    try:
        local = jsonschema_rs.Registry(resources, draft=jsonschema_rs.Draft7,
                                       retriever=_refuse_reference)
        compiled = jsonschema_rs.Draft7Validator(
            schemas[_BOM_SCHEMA], registry=local, offline=True, validate_formats=False,
            keywords={"pattern": schema._PythonPattern})
    except jsonschema_rs.ReferencingError as exc:
        raise ValueError(f"unresolved offline CycloneDX reference: {exc}") from exc

    # The producer emits plain JSON. Refuse values the binding could coerce,
    # such as tuples to arrays or nonfinite numbers to null.
    if schema._domain(sbom) is None:
        raise ValueError("CycloneDX 1.5: unsupported producer value")
    try:
        if compiled.is_valid(sbom):
            return
        errors = list(compiled.iter_errors(sbom))
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError(f"CycloneDX 1.5: cannot validate producer data: {exc}") from exc
    if not errors:
        raise ValueError("CycloneDX 1.5: validator rejected producer data without a diagnostic")
    findings = schema_diagnostics.translate(schemas[_BOM_SCHEMA], sbom, errors,
                                            compiled=compiled, resources=schemas)
    # A new schema keyword can lack a translation. Preserve the native refusal
    # and its location even then.
    if findings is not None and findings:
        first = findings[0]
    else:
        first = schema_diagnostics.Finding(tuple(errors[0].instance_path), errors[0].message)
    raise ValueError(f"CycloneDX 1.5 {first.json_path}: {first.message}")


def _object(value: object, label: str, keys: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict) or (keys is not None and value.keys() != keys):
        raise ValueError(f"{label}: invalid object fields")
    return value


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label}: expected nonempty text")
    return value


def _relative(value: str) -> str:
    path = PurePosixPath(value)
    if (not path.parts or path.is_absolute() or path.as_posix() != value or ".." in path.parts
            or any(char in value for char in ("\\", ":", "\0", "\n", "\r")) or value in _OUTPUTS):
        raise ValueError(f"unsafe or reserved release path: {value!r}")
    return value


def _fail_walk(exc: OSError) -> None:
    raise exc


def _population(root: Path) -> set[str]:
    result = set()
    for directory, subdirs, files in root.walk(on_error=_fail_walk):
        for name in subdirs:
            path = directory / name
            if path.is_symlink() or path.is_junction():
                raise ValueError(f"release directory is redirected: {path}")
        for name in files:
            path = directory / name
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError(f"release input must be a regular file: {path}")
            result.add(path.relative_to(root).as_posix())
    return result


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode()


def render(root: Path, inventory: object) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct both release documents from the exact ordinary files and producer inventory."""
    source = _object(inventory, "release inventory", {"schema", "name", "version", "components", "files"})
    if type(source["schema"]) is not int or source["schema"] != 1:
        raise ValueError("unsupported release inventory schema")
    name = _text(source["name"], "release name")
    version = _text(source["version"], "release version")
    components = _object(source["components"], "release components")
    component_rows = []
    dependencies: dict[str, set[str]] = {}
    for key, raw in sorted(components.items()):
        if not _COMPONENT.fullmatch(key):
            raise ValueError(f"invalid component identity: {key!r}")
        row = _object(raw, key, {"name", "version", "depends_on", "source"})
        if (not isinstance(edges := row["depends_on"], list)
                or not all(isinstance(dep, str) and dep in components and dep != key for dep in edges)
                or len(set(edges)) != len(edges)):
            raise ValueError(f"{key}: invalid component dependency population")
        dependencies[key] = set(edges)
        component_rows.append({"type": "library", "bom-ref": f"component:{key}",
                               "name": _text(row["name"], key), "version": _text(row["version"], key),
                               "properties": [{"name": "freehold:source", "value": _text(row["source"], key)}]})

    files = _object(source["files"], "release files")
    actual = _population(root) - _OUTPUTS
    expected = {_relative(relative) for relative in files}
    if len({relative.casefold() for relative in actual}) != len(actual):
        raise ValueError("release contains case-colliding paths")
    if actual != expected:
        raise ValueError(f"release file population differs: missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")
    proof_files: dict[str, str] = {}
    payload_files: dict[str, str] = {}
    roots: set[str] = set()
    graph = []
    for relative, raw in sorted(files.items()):
        row = _object(raw, relative, {"sha256", "kind", "components"})
        sha = _text(row["sha256"], relative)
        if not _SHA256.fullmatch(sha) or receipts.digest(root / relative) != sha:
            raise ValueError(f"release artifact digest differs: {relative}")
        if row["kind"] == "proof":
            proof_files[relative] = sha
        elif row["kind"] == "payload":
            payload_files[relative] = sha
        else:
            raise ValueError(f"{relative}: expected payload or proof")
        if (not isinstance(refs := row["components"], list)
                or not all(isinstance(ref, str) and ref in components for ref in refs)
                or len(set(refs)) != len(refs)):
            raise ValueError(f"{relative}: invalid file component population")
        roots.update(refs)
        component_rows.append({"type": "file", "bom-ref": f"file:{relative}", "name": relative,
                               "hashes": [{"alg": "SHA-256", "content": sha}]})
        graph.append({"ref": f"file:{relative}", "dependsOn": [f"component:{ref}" for ref in sorted(refs)]})
    if not proof_files or not payload_files:
        raise ValueError("release must carry both payload and proof artifacts")
    reached: set[str] = set()
    while roots:
        current = roots.pop()
        reached.add(current)
        roots.update(dependencies[current] - reached)
    if reached != components.keys():
        raise ValueError(f"unshipped release components: {sorted(components.keys() - reached)}")
    graph.extend({"ref": f"component:{key}", "dependsOn": [f"component:{dep}" for dep in sorted(refs)]}
                 for key, refs in sorted(dependencies.items()))
    graph.append({"ref": "release", "dependsOn": [f"file:{relative}" for relative in sorted(files)]})
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": "release", "name": name,
                                       "version": version}}, "components": component_rows, "dependencies": graph}
    manifest = {"schema": 1, "name": name, "version": version, "payload": payload_files, "proofs": proof_files,
                "inventory_sha256": hashlib.sha256(_json_bytes(source)).hexdigest(),
                "sbom": {"path": SBOM, "sha256": hashlib.sha256(_json_bytes(sbom)).hexdigest()}}
    return sbom, manifest


def _release(stage: Path, inventory_path: Path, *, emit: bool) -> dict[str, Any]:
    root = stage.resolve(strict=True)
    if not root.is_dir() or inventory_path.resolve(strict=True).is_relative_to(root):
        raise ValueError("requires a release directory and a producer inventory outside it")
    with FileLock(str(root.with_name(f".{root.name}.release.lock")), timeout=30):
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        sbom, manifest = render(root, inventory)
        _validate_sbom(sbom)
        if emit:
            receipts.write(root / SBOM, sbom)
            if render(root, inventory) != (sbom, manifest):
                raise ValueError("release changed while writing the SBOM")
            receipts.write(root / MANIFEST, manifest)
        for output, expected in ((SBOM, sbom), (MANIFEST, manifest)):
            if (root / output).read_bytes() != _json_bytes(expected):
                raise ValueError(f"release metadata differs: {output}")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run.py release", description=__doc__)
    parser.add_argument("action", choices=("emit", "check"))
    parser.add_argument("--stage", type=Path, required=True, help="already populated release staging directory")
    parser.add_argument("--inventory", type=Path, required=True, help="producer inventory JSON outside staging")
    args = parser.parse_args(argv)
    try:
        manifest = _release(args.stage, args.inventory, emit=args.action == "emit")
    except (OSError, Timeout, ValueError) as exc:
        print(f"release {args.action} failed: {exc}", file=sys.stderr)
        return 1
    print(f"release {args.action} verified {len(manifest['payload'])} payload and {len(manifest['proofs'])} proof artifacts")
    return 0
