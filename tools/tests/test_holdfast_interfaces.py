# SPDX-License-Identifier: Apache-2.0
"""Host checks for the [offline interface export](../README.md#offline-holdfast-interface-export)."""

import json
import tempfile
import tomllib
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import composition_packet, device_registers, holdfast_interfaces, receipts, ring
from vos.jsonutil import unique_object

_WORKSPACE = "out/inputs"
_RING = ring.DECLARATION
_REGISTERS = device_registers.DECLARATION
_PACKET = composition_packet.CALL_LAYOUT_REL


@contextmanager
def _fixture() -> Generator[Path]:
    with tempfile.TemporaryDirectory(prefix="holdfast-interfaces-test-") as scratch:
        root = Path(scratch).resolve()
        for rel in (_RING, _REGISTERS, _PACKET, *holdfast_interfaces._SUPPORT):
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((TOOLS.parent / rel).read_bytes())
        yield root


def _refuses(root: Path, message: str, *, check: bool = False, destination: str = _WORKSPACE) -> None:
    try:
        holdfast_interfaces.run(root, destination, check=check)
    except (ValueError, OSError) as exc:
        ensure(message in str(exc), f"unexpected refusal: {exc}")
    else:
        raise AssertionError(f"expected refusal containing {message!r}")


def _exact_workspace() -> None:
    with _fixture() as root:
        export = holdfast_interfaces.run(root, _WORKSPACE, check=False)
        replay = holdfast_interfaces.run(root, _WORKSPACE, check=True)
        repeat = holdfast_interfaces.run(root, "out/other", check=False)
        ensure(export["status"] == "exported" and replay["status"] == "checked", "wrong verdicts")
        package = root / _WORKSPACE / "freehold/v1"
        manifest = tomllib.loads((package / "holdfast-package.toml").read_text(encoding="utf-8"))
        expected = {"name": "freehold", "revision": "v1", "edition": "math-2", "target": "rocq-gallina",
                    "inputs": ["ring-reference.json", "device-registers.json", "holdfast-packet-call.json"],
                    "modules": {}, "dependencies": {}, "mappings": {
                        "FreeHold.Ring": {"input": "ring-reference.json", "decoder": "freehold-ring-v1"},
                        "FreeHold.Registers": {"input": "device-registers.json", "decoder": "freehold-registers-v1"},
                        "FreeHold.Packet": {"input": "holdfast-packet-call.json", "decoder": "freehold-packet-v1"},
                    }}
        ensure(manifest == expected, "unexpected package contract")
        for source in (_RING, _REGISTERS, _PACKET):
            path = package / Path(source).name
            ensure(path.read_bytes() == (root / source).read_bytes(), f"changed {source} bytes")
        inputs = {rel: receipts.digest(root / rel) for rel in (_RING, _REGISTERS, _PACKET, *holdfast_interfaces._SUPPORT)}
        files = {f"freehold/v1/{path.name}": receipts.digest(path) for path in package.iterdir()}
        for report in (export, replay, repeat):
            ensure(report["files_sha256"] == files and report["inputs_sha256"] == inputs, "identity drift")
        _refuses(root, "already exists")


def _refuse_drift() -> None:
    with _fixture() as root:
        holdfast_interfaces.run(root, _WORKSPACE, check=False)
        package = root / _WORKSPACE / "freehold/v1"
        packet = package / Path(_PACKET).name
        original = packet.read_bytes()
        packet.write_bytes(original.replace(b"read-only", b"read-none"))
        _refuses(root, "stale", check=True)
        packet.unlink()
        _refuses(root, "inventory", check=True)
        packet.hardlink_to(root / _PACKET)
        _refuses(root, "aliased", check=True)
        packet.unlink()
        packet.write_bytes(original)
        extra = package / "Injected.hf"
        extra.write_bytes(b"")
        _refuses(root, "inventory", check=True)
        extra.unlink()
        (root / _PACKET).write_bytes(original + b"\n")
        _refuses(root, "stale", check=True)
        ensure(packet.read_bytes() == original, "check repaired stale output")


def _refuse_invalid_inputs() -> None:
    with _fixture() as root:
        for rel, before, after, reason in (
            (_RING, b'"capacity": 64', b'"capacity": 63', "bounded C"),
            (_RING, b'"capacity": 64', b'"capacity": 64, "capacity": 64', "duplicate"),
            (_RING, b'"profile_version": 1', b'"profile_version": true', "schema or IDL profile"),
            (_RING, b'"profile_version": 1', b'"profile_version": 1, "extra": NaN', "non-integer"),
            (device_registers.PLATFORM, b" ", b"  ", "model bundle is stale"),
            (_RING, b'"read_extent"', b'"write_extent"', "unsupported ring_reference"),
            (_REGISTERS, b'"name": "status"', b'"name": "mutant"', "review complete field coverage"),
            (_PACKET, b'"read-only"', b'"read-write"', "protected ABI"),
            (_PACKET, b'"bytes": 40', b'"bytes": 32', "protected ABI"),
        ):
            source = root / rel
            raw = source.read_bytes()
            ensure(before in raw, f"mutation site missing in {rel}")
            source.write_bytes(raw.replace(before, after, 1))
            _refuses(root, reason)
            source.write_bytes(raw)
        source = root / _REGISTERS
        registers = json.loads(source.read_bytes(), object_pairs_hook=unique_object)
        block = registers["platform"]["blkdev"]["registers"]
        next(reg for reg in block if reg["name"] == "status")["access"] = "wo"
        registers["reviewed_layout_sha256"] = device_registers.coverage_fingerprint(
            registers["platform"], registers["harness"])
        source.write_bytes(json.dumps(registers).encode())
        _refuses(root, "access modes")
        source.unlink()
        _refuses(root, "missing")
        ensure(not (root / _WORKSPACE).exists(), "published invalid inputs")


def _decoder_limits() -> None:
    # An object, an array and 8,190 elements exactly consume the value budget.
    holdfast_interfaces._decode(b'{"items":[' + b'0,' * 8189 + b'0]}')
    holdfast_interfaces._decode(b'[' * 24 + b'"\\ud83d\\udd0d"' + b']' * 24)
    with _fixture() as root:
        for rel in (_RING, _REGISTERS, _PACKET):
            source = root / rel
            original = source.read_bytes()
            source.write_bytes(original.ljust(65_537))
            _refuses(root, "exceeds 65536 bytes")
            source.write_bytes(original.ljust(65_536))
        holdfast_interfaces.run(root, _WORKSPACE, check=False)
        for rel, malformed, reason in (
            (_RING, b'[' * 25 + b'0' + b']' * 25, "24 container levels"),
            (_REGISTERS, b'{"items":[' + b'0,' * 8190 + b'0]}', "8192 JSON values"),
            (_PACKET, b'{"key":null,"key":true}', "duplicate"),
            (_PACKET, b'{"number":1.0}', "non-integer"),
            (_REGISTERS, b'{"number":1e2}', "non-integer"),
            (_RING, b'{"key":"\\ud800"}', "surrogates"),
            (_REGISTERS, b'{"\\udc00":false}', "surrogates"),
            (_PACKET, b'{"key":"\xff"}', "utf-8"),
        ):
            source = root / rel
            original = source.read_bytes()
            source.write_bytes(malformed)
            _refuses(root, reason, check=True)
            source.write_bytes(original)


def _refuse_path_or_input_race() -> None:
    with _fixture() as root:
        _refuses(root, "out/<workspace>", destination="interfaces/exports")
        _refuses(root, "traversing", destination="out/../escape")
        _refuses(root, "absolute", destination=root.as_posix())
        check = holdfast_interfaces._check_tree

        def change_input(workspace: Path, files: dict[str, bytes]) -> None:
            check(workspace, files)
            source = root / _RING
            source.write_bytes(source.read_bytes().replace(b"4096", b"4095", 1))

        with patch.object(holdfast_interfaces, "_check_tree", change_input):
            _refuses(root, "changed during validation")
        ensure(not any((root / "out").iterdir()), "partial workspace survived refusal")


def cases() -> list[Case]:
    return [Case("exact-workspace", _exact_workspace),
            Case("refuse-drift", _refuse_drift),
            Case("decoder-limits", _decoder_limits),
            Case("refuse-invalid-inputs", _refuse_invalid_inputs),
            Case("refuse-path-or-input-race", _refuse_path_or_input_race)]
