# SPDX-License-Identifier: Apache-2.0
"""Host comparisons bind the exact guest bytes, runner settings and outcomes."""

import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.harness import TOOLS, Case, ensure
from vos.wasm_fixture import load_fixture

_TRIAL = TOOLS / "wah-trial"


def _inputs() -> tuple[bytes, bytes]:
    return (_TRIAL / "suspended-import.json").read_bytes(), (_TRIAL / "resume.c").read_bytes()


def _refuses(manifest: bytes, source: bytes, reason: str, *, expected: str | None = None) -> None:
    try:
        load_fixture(manifest, source, expected_manifest_sha256=expected)
    except ValueError as exc:
        ensure(reason in str(exc), f"expected {reason!r}, got {exc}")
    else:
        raise AssertionError(f"fixture failed to refuse {reason}")


def _replay() -> None:
    manifest_bytes, source = _inputs()
    identity = sha256(manifest_bytes).hexdigest()
    manifest, module = load_fixture(manifest_bytes, source, expected_manifest_sha256=identity)
    ensure(len(module) == 71 and module.startswith(b"\x00asm\x01\x00\x00\x00"), "wrong Wasm payload")
    command = [sys.executable, "-m", "vos.wasm_fixture", "--manifest-sha256", identity]
    report = subprocess.run(command, cwd=TOOLS, capture_output=True, check=True, timeout=10)
    ensure(json.loads(report.stdout) == {"manifest_sha256": identity, "fixture": manifest},
           "CLI lost the fixture identity or settings")
    emitted = subprocess.run([*command, "--wasm"], cwd=TOOLS, capture_output=True, check=True, timeout=10)
    ensure(emitted.stdout == module and not emitted.stderr, "CLI did not emit the exact module bytes")


def _source_and_module_drift() -> None:
    manifest, source = _inputs()
    changed = source.replace(b"0x41, 40,", b"0x41, 39,", 1)
    ensure(changed != source, "control did not change the guest instruction")
    _refuses(manifest, changed, "comparison source SHA-256 differs")

    rebound = json.loads(manifest)
    rebound["provenance"]["resume_source_sha256"] = sha256(changed).hexdigest()
    _refuses(json.dumps(rebound).encode(), changed, "Wasm module SHA-256 differs")


def _manifest_drift() -> None:
    manifest, source = _inputs()
    identity = sha256(manifest).hexdigest()
    for before, after in (
        (b'"numeric_profile": "DET"', b'"numeric_profile": "nondeterministic"'),
        (b'"field": "p"', b'"field": "other"'),
        (b'"heap_bytes": 0', b'"heap_bytes": 1'),
        (b'"result_i32": 42', b'"result_i32": 41'),
    ):
        changed = manifest.replace(before, after, 1)
        ensure(changed != manifest, f"control did not change {before!r}")
        _refuses(changed, source, "manifest SHA-256 differs", expected=identity)
    duplicate = manifest.replace(b'"schema_version": 1,', b'"schema_version": 1, "schema_version": 1,')
    ensure(duplicate != manifest, "control did not duplicate the schema version")
    _refuses(duplicate, source, "duplicate JSON key: schema_version")


def _session() -> None:
    def run(*args: str, success: bool = True) -> bytes:
        result = subprocess.run([sys.executable, "-m", "vos.wasm_fixture", "--session", *args],
                                cwd=TOOLS, capture_output=True, timeout=10, check=False)
        ensure(result.returncode == (0 if success else 1), f"session CLI: {result.stderr!r}")
        if not success:
            ensure(not result.stdout and result.stderr.startswith(b"fixture:"), "failure emitted a result")
        return result.stdout

    report = json.loads(run())
    manifest = report["fixture"]
    identity = sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    ensure(report["manifest_sha256"] == identity, "session manifest identity differs")
    observed = manifest["expected"]
    module = run("--wasm", "--manifest-sha256", identity)
    ensure(sha256(module).hexdigest() == observed["module_sha256"], "session module identity differs")
    run("--wasm", "--manifest-sha256", "0" * 64, success=False)
    calls, failed = observed["runs"]
    ensure([entry["outcome"] for entry in calls] == ["ready", 12, 42, "unreachable"]
           and [entry["outcome"] for entry in failed] == ["unreachable"], "wrong session outcomes")
    with TemporaryDirectory() as directory:
        trace = Path(directory) / "observation.json"
        trace.write_text(json.dumps(observed), encoding="utf-8")
        run("--compare", str(trace))
        trace.write_text('{"runs": [], ' + json.dumps(observed)[1:], encoding="utf-8")
        run("--compare", str(trace), success=False)
        calls[-1]["page_sha256"] = calls[-2]["page_sha256"]
        trace.write_text(json.dumps(observed), encoding="utf-8")
        run("--compare", str(trace), success=False)


def cases() -> list[Case]:
    return [
        Case("shared suspended-import fixture emits its original bytes and bound settings", _replay),
        Case("suspended-import fixture refuses source drift and rebound module drift", _source_and_module_drift),
        Case("suspended-import fixture refuses changed settings, results and duplicate keys", _manifest_drift),
        Case("Wasm session exports bound bytes and checks external observations", _session),
    ]
