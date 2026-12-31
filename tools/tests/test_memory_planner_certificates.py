# SPDX-License-Identifier: Apache-2.0
"""Check the native certificate binding, receipt policy and host command."""

import hashlib
import json
import subprocess
import tempfile
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from tests.harness import Case, ensure
from vos import arenaplan_pin
from vos.cli import memory_planner_certificates as cli
from vos.planner import certificates, core

ROOT = Path(__file__).resolve().parents[2]
INSTANCE = {"name": "encoding-test", "pools": [{"id": "a", "capacity": 2}],
            "buffers": [{"id": "x", "size": 1, "allowed_pools": ["a"], "intervals": [[0, 2]]}]}


def _native_receipt() -> None:
    """The same backend rechecks local source pins and native tools on every use."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        output = root / "native"
        executables = {"checker": output / "lrat_isa/code/lrat_isa", "producer": output / "cadical/build/cadical"}
        source = output / "lrat_isa/code/checker.ll"
        harness, manifest = root / cli.HARNESS, root / cli.MANIFEST
        for path in (source, harness, manifest, *executables.values()):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())

        def sha(path: Path) -> str:
            return hashlib.sha256(path.read_bytes()).hexdigest()

        pins = {"checker": "checker-pin", "producer": "producer-pin"}
        manifest.write_text(json.dumps({"producer": {"commit": pins["producer"]}, "checker": {
            "commit": pins["checker"], "proof_endpoint": "native",
            "files": [{"path": "code/checker.ll", "sha256": sha(source)}]}}), encoding="utf-8")
        receipt = {"manifest_sha256": sha(manifest), "pins": pins, "harness_sha256": sha(harness),
                   "checker_endpoint": "native",
                   "executables": {key: {"path": str(path), "sha256": sha(path)}
                                   for key, path in executables.items()}}
        record = output / "toolchain.json"
        record.write_text(json.dumps(receipt), encoding="utf-8")
        with patch.object(cli, "workspace", return_value=output):
            backend = cli._backend(root)
            ensure(backend.tools() == receipt, "the matching fixture toolchain was rejected")
            for path in (manifest, harness, source, *executables.values(), record):
                data = path.read_bytes()
                path.write_bytes(json.dumps({**receipt, "checker_endpoint": "forged"}).encode()
                                 if path == record else data + b" ")
                try:
                    backend.tools()
                except certificates.CertificateError:
                    path.write_bytes(data)
                    continue
                raise AssertionError(f"changed checker input accepted: {path}")


def _encode_cli_contract() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "instance.json"
        path.write_text(json.dumps(INSTANCE), encoding="utf-8")
        stream = StringIO()
        with redirect_stdout(stream):
            code = cli.main(["encode", "--instance", str(path), "--bound", "0", "--dimacs"])
        ensure(code == 0 and stream.getvalue().startswith("p cnf "), "host encode route did not emit DIMACS")


def _receipt_scope_and_provenance() -> None:
    """Exercise both CLI routes with a protocol fixture in place of native LRAT."""
    checker = Mock(return_value=subprocess.CompletedProcess([], 0, "s VERIFIED UNSAT\n", ""))
    toolchain = {"checker_endpoint": "fixture", "executables": {"checker": {"path": "test-checker"}}}
    backend = replace(cli._backend(ROOT), process=checker)
    with (tempfile.TemporaryDirectory() as temporary,
          patch.object(cli, "_backend", return_value=backend),
          patch.object(cli, "_tools", return_value=toolchain),
          patch.object(cli, "workspace", return_value=Path(temporary))):
        directory = Path(temporary)
        instance, candidate = directory / "instance", directory / "plan"
        proof, saved = directory / "proof", directory / "receipt"
        instance.write_text(json.dumps(INSTANCE), encoding="utf-8")
        candidate.write_bytes(b'[{"id":"x","pool":"a","offset":0}]')
        proof.write_bytes(b"protocol fixture")
        stream = StringIO()
        with redirect_stdout(stream):
            code = cli.main(["certify", "--instance", str(instance), "--candidate", str(candidate),
                             "--lrat", str(proof)])
        ensure(code == 0, f"certificate fixture failed: {stream.getvalue()}")
        result = json.loads(stream.getvalue())
        evidence = result["evidence"]
        sources, scope = evidence["source_sha256"], evidence["scope"]
        command = "tools/vos/cli/memory_planner_certificates.py"
        for name in (command, cli.MANIFEST, cli.HARNESS, arenaplan_pin.MANIFEST,
                     f"{arenaplan_pin.PLANNER}/certificates.py", "tools/vos/jsonutil.py"):
            ensure(sources[name] == hashlib.sha256((ROOT / name).read_bytes()).hexdigest(),
                   f"certificate receipt lost input identity: {name}")
        ensure(any("R-05-011b/R-15-094" in text for text in evidence["assumptions"]),
               "receipt dropped FreeHold's admission boundary")
        for field in ("admitted_verdict", "grounds_refinement", "instance_lrat_replayed_by_rocq"):
            ensure(scope[field] is False, f"unexpected certificate scope: {field}")
        for change in ({}, {"scope": {**scope, "admitted_verdict": True}},
                       {"source_sha256": {**sources, command: "0" * 64}}, {"proof_endpoint": "forged"}):
            saved.write_text(json.dumps({**result, "evidence": {**evidence, **change}}), encoding="utf-8")
            with redirect_stdout(StringIO()):
                code = cli.main(["verify", "--instance", str(instance), "--evidence", str(saved)])
            ensure(code == (1 if change else 0), f"wrong replay verdict for {list(change)}")
        ensure(checker.call_count == 2, "only certification and unchanged replay should reach the checker")


def _strict_json_and_input_identity() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        instance = directory / "instance.json"
        instance.write_text(json.dumps(INSTANCE), encoding="utf-8")
        other = directory / "other.json"
        for role in ("instance", "candidate", "pool-limits", "evidence"):
            for malformed in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{"a":1e999}'):
                other.write_text(malformed, encoding="utf-8")
                action = "verify" if role == "evidence" else "encode"
                argv = [action, "--instance", str(other if role == "instance" else instance)]
                if role != "instance":
                    argv.extend(["--" + role, str(other)])
                stream = StringIO()
                with redirect_stdout(stream):
                    code = cli.main(argv)
                result = json.loads(stream.getvalue())
                ensure(code == 1 and any("duplicate JSON" in text or "nonfinite JSON" in text
                                        for text in result["findings"]),
                       f"{role} accepted ambiguous JSON")
                ensure(result["input_sha256"][str(other)] == hashlib.sha256(other.read_bytes()).hexdigest(),
                       "rejected input lost the identity of the actual parsed bytes")
        for role in ("candidate", "pool-limits"):
            other.write_text("null", encoding="utf-8")
            with redirect_stdout(StringIO()):
                code = cli.main(["encode", "--instance", str(instance), "--" + role, str(other)])
            ensure(code == 1, "explicit null input silently changed the query")
        results = []
        for indent in (None, 2):
            instance.write_text(json.dumps(INSTANCE, indent=indent), encoding="utf-8")
            stream = StringIO()
            with redirect_stdout(stream):
                code = cli.main(["encode", "--instance", str(instance), "--bound", "0"])
            ensure(code == 0, "valid strict JSON failed encoding")
            results.append(json.loads(stream.getvalue()))
        ensure(results[0]["encoding_sha256"] == results[1]["encoding_sha256"] and
               results[0]["input_sha256"] != results[1]["input_sha256"],
               "raw source identity was confused with normalized model identity")


def _encoding_roundtrip() -> None:
    for capacity, version in ((4, "one-hot"), (4096, "bit-vector")):
        instance = core.parse_instance({**INSTANCE, "pools": [{"id": "a", "capacity": capacity}]})
        query = certificates.encode(instance, objective_bound=capacity)
        ensure(version in query.version, "unexpected finite query encoding")
        rows = [{"id": "x", "pool": "a", "offset": capacity - 1}]
        witness = list(certificates.assignment_for_placement(instance, query, rows))
        ensure(certificates.decode_assignment(instance, query, witness) == rows,
               "encoding lost the candidate at the capacity boundary")
        for invalid in (witness[:-1], [*witness, -witness[0]]):
            try:
                certificates.decode_assignment(instance, query, invalid)
            except certificates.CertificateError:
                continue
            raise AssertionError("accepted an incomplete or contradictory witness")


def cases() -> list[Case]:
    return [Case("native receipt rechecks pinned sources and binaries", _native_receipt),
            Case("placement witnesses round trip through both encodings", _encoding_roundtrip),
            Case("host DIMACS command", _encode_cli_contract),
            Case("receipt rejects forged scope and checker provenance", _receipt_scope_and_provenance),
            Case("strict external JSON and exact input byte identity", _strict_json_and_input_identity)]
