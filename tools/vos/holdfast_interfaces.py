# SPDX-License-Identifier: Apache-2.0
"""Publish a [fixed interface snapshot](../README.md#offline-holdfast-interface-export)."""

import json
import tempfile
from pathlib import Path
from typing import Final

from vos import (
    composition_packet,
    copy_service,
    device_registers,
    holdfast_interface_review,
    receipts,
    retained_evidence,
    ring,
    sailbundle,
    socmap,
)
from vos.jsonutil import unique_object

_MAPPINGS: Final = (
    (ring.DECLARATION, "FreeHold.Ring", "freehold-ring-v1"),
    (device_registers.DECLARATION, "FreeHold.Registers", "freehold-registers-v1"),
    (composition_packet.CALL_LAYOUT_REL, "FreeHold.Packet", "freehold-packet-v1"),
)
_SUPPORT: Final = (device_registers.SCHEMA, sailbundle.BUNDLE, socmap.COMPOSITION,
                   *device_registers.MODEL_SOURCES)
_MAX_DECLARATION: Final = 65_536
_MAX_LEVELS: Final = 24
_MAX_VALUES: Final = 8192
_MAX_SUPPORT: Final = 1024 * 1024
_PACKAGE: Final = Path("freehold/v1")


def _manifest() -> bytes:
    inputs = [Path(source).name for source, _, _ in _MAPPINGS]
    lines = ['# SPDX-License-Identifier: Apache-2.0', 'name = "freehold"', 'revision = "v1"',
             'edition = "math-2"', 'target = "rocq-gallina"', f"inputs = {json.dumps(inputs)}",
             'modules = {}', 'dependencies = {}', '', '[mappings]']
    lines.extend(f'"{module}" = {{ input = "{Path(source).name}", decoder = "{decoder}" }}'
                 for source, module, decoder in _MAPPINGS)
    return ("\n".join(lines) + "\n").encode("ascii")


def _read(path: Path, limit: int) -> bytes:
    retained_evidence._no_links(path)
    if not path.is_file():
        raise ValueError(f"missing or irregular input: {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"input exceeds {limit} bytes: {path}")
    return data


def _decode(data: bytes) -> object:
    """Count the root and every value, including containers. Keys must be Unicode scalars too."""
    def reject_number(value: str) -> int:
        raise ValueError(f"non-integer JSON number: {value}")

    remaining = _MAX_VALUES

    def visit(value: object, depth: int) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise ValueError(f"declaration exceeds {_MAX_VALUES} JSON values")
        if isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, (list, dict)):
            if depth >= _MAX_LEVELS:
                raise ValueError(f"declaration exceeds {_MAX_LEVELS} container levels")
            if isinstance(value, dict):
                for key in value:
                    key.encode("utf-8")
            for child in value.values() if isinstance(value, dict) else value:
                visit(child, depth + 1)

    try:
        result: object = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                                    parse_constant=reject_number, parse_float=reject_number)
    except RecursionError as error:
        raise ValueError(f"declaration exceeds {_MAX_LEVELS} container levels") from error
    visit(result, 0)
    return result


def _check_ring(root: Path, header: object) -> None:
    if (not isinstance(header, dict) or header.get("schema") != "vos.idl.ring/2"
            or type(header.get("profile_version")) is not int or header["profile_version"] != 1
            or header.get("profile") != "docs/languages/idl-profile.md"):
        raise ValueError("unsupported ring schema or IDL profile")
    config = copy_service.configuration(root)
    worlds = ring.declaration(root)["worlds"]
    world = worlds[0]
    fields = world["operation_record_fields"]
    names = [op["name"] for op in world["operations"]]
    if (len(worlds) > 64 or any(len(w["world"]) > 64 for w in worlds)
            or config.span != 256 or len(fields) > 64 or len(set(fields)) != len(fields)
            or any(not 1 <= len(field) <= 64 for field in fields)
            or len(set(names)) != len(names)
            or set(names) != holdfast_interface_review.COPY_OPERATIONS
            or any(not 0 <= value < 2**32 for op in world["operations"] for value in op["record"])):
        raise ValueError("unsupported ring_reference operations or wire bounds")


def _check_registers(root: Path) -> None:
    layout = device_registers.read(root)
    registers = {reg.name: reg for dev in layout.devices if dev.name == "blkdev" for reg in dev.registers}
    expected = {"version": "ro", "block_bytes": "ro", "block_count": "ro", "status": "ro",
                "result": "ro", "block": "rw", "command": "wo", "ack": "wo", "data": "rw"}
    if {name: reg.access for name, reg in registers.items()} != expected:
        raise ValueError("unsupported block register inventory or access modes")
    if any(reg.offset > registers["data"].offset or reg.offset >= 2**32 for reg in registers.values()):
        raise ValueError("unsupported block register offsets")


def _validate(inputs: dict[str, bytes]) -> dict[str, bytes]:
    declarations = {}
    for name, _, _ in _MAPPINGS:
        try:
            declarations[name] = _decode(inputs[name])
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error
    # Give path-based owners exactly the captured bytes, including the reviewed Sail inputs.
    with tempfile.TemporaryDirectory(prefix="holdfast-inputs-") as scratch:
        root = Path(scratch)
        for name, data in inputs.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        _check_ring(root, declarations[ring.DECLARATION])
        _check_registers(root)
        composition_packet._call_layout_digest(inputs[composition_packet.CALL_LAYOUT_REL])
    return {"holdfast-package.toml": _manifest(),
            **{Path(source).name: inputs[source] for source, _, _ in _MAPPINGS}}


def _check_tree(workspace: Path, files: dict[str, bytes]) -> None:
    package = workspace / _PACKAGE
    for directory, expected in ((workspace, {"freehold"}), (package.parent, {"v1"}), (package, set(files))):
        retained_evidence._no_links(directory)
        if not directory.is_dir():
            raise ValueError(f"missing interface package directory: {directory}")
        for item in directory.iterdir():
            if item.name not in expected:
                raise ValueError(f"unexpected interface package inventory at {item}")
            expected.remove(item.name)
        if expected:
            raise ValueError(f"incomplete interface package inventory at {directory}: {sorted(expected)}")
    for name, data in files.items():
        path = package / name
        if _read(path, len(data)) != data or path.stat().st_nlink != 1:
            raise ValueError(f"stale or aliased interface export: {path}")


def run(root: Path, destination: str, *, check: bool,
        comparison: tuple[str, str] | None = None, client: tuple[str, str] | None = None,
        copy_source: str | None = None, client_build: str | None = None,
        client_bundle: str | None = None, reviewed_revision: str | None = None) -> dict[str, object]:
    """Validate the local owners, then check or atomically publish one workspace."""
    relative = Path(retained_evidence._portable(destination))
    if relative.parent != Path("out"):
        raise ValueError("expected a destination of the form out/<workspace>")
    target = root / relative
    retained_evidence._no_links(target)
    if client is not None and comparison is None:
        raise ValueError("client comparison requires the standalone lock and report")
    if client_build is not None and client is None:
        raise ValueError("linked build requires the client lock and assurance report")
    if client_bundle is not None and client_build is None:
        raise ValueError("linked bundle requires the client build report")
    if copy_source is not None and comparison is None:
        raise ValueError("copy source comparison requires the standalone lock and report")
    if reviewed_revision is not None and comparison is None:
        raise ValueError("reviewed revision requires the standalone lock and report")
    if comparison is not None and not check:
        raise ValueError("comparison requires an existing export")
    if not check and target.exists():
        raise FileExistsError(f"interface destination already exists: {target}")
    inputs = {source: _read(root / source, _MAX_DECLARATION) for source, _, _ in _MAPPINGS}
    for path in _SUPPORT:
        inputs[path] = _read(root / path, 16 * _MAX_SUPPORT if path == sailbundle.BUNDLE else _MAX_SUPPORT)
    files = _validate(inputs)
    result: dict[str, object] = {"status": "checked" if check else "exported"}
    optional = (copy_source, client_build, client_bundle)
    returned = (comparison or ()) + (client or ()) + tuple(x for x in optional if x is not None)
    if comparison is not None:
        for name in returned:
            path = Path(retained_evidence._portable(name))
            if Path("out") not in path.parents or path.is_relative_to(relative):
                raise ValueError("comparison inputs must be under out/ outside the interface workspace")
            inputs[name] = _read(root / path, _MAX_DECLARATION if name == copy_source else _MAX_SUPPORT)
        lock, report = (inputs[name] for name in comparison)
        review = (inputs[client[0]], _decode(inputs[client[1]])) if client is not None else None
        source = inputs[copy_source] if copy_source is not None else None
        build = _decode(inputs[client_build]) if client_build is not None else None
        if client_build is not None and not isinstance(build, dict):
            raise ValueError("expected a linked client build report object")
        bundle = _decode(inputs[client_bundle]) if client_bundle is not None else None
        if client_bundle is not None and not isinstance(bundle, dict):
            raise ValueError("expected a linked client bundle object")
        result = holdfast_interface_review.compare(files, lock, _decode(lock), _decode(report), client=review,
                                                   copy_source=source, client_build=build, client_bundle=bundle,
                                                   reviewed_revision=reviewed_revision)

    def verify(workspace: Path) -> None:
        _check_tree(workspace, files)
        for name, captured in inputs.items():
            if _read(root / name, len(captured)) != captured:
                raise ValueError(f"interface input changed during validation: {name}")
            if name in returned and (root / name).stat().st_nlink != 1:
                raise ValueError(f"aliased interface comparison file: {name}")

    if check:
        verify(target)
    else:
        target.parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent, prefix=".holdfast-") as directory:
            pending = Path(directory) / "workspace"
            package = pending / _PACKAGE
            package.mkdir(parents=True)
            for name, data in files.items():
                (package / name).write_bytes(data)
            verify(pending)
            retained_evidence._publish(pending, target)
    return {**result, "workspace": relative.as_posix(),
            "inputs_sha256": {key: receipts.digest_bytes(raw) for key, raw in inputs.items()},
            "files_sha256": {(_PACKAGE / key).as_posix(): receipts.digest_bytes(raw) for key, raw in files.items()}}
