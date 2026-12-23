# SPDX-License-Identifier: Apache-2.0
"""Check the native certificate binding, receipt policy and host command."""

import hashlib
import json
import subprocess
import tempfile
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import asdict
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

from arenaplan import certificates
from arenaplan import core as planner

from tests.harness import Case, ensure
from vos import arenaplan_pin
from vos import memory_planner_certificates as cert
from vos.cli import memory_planner_certificates as cli

ROOT = Path(__file__).resolve().parents[2]


def _instance(buffers: list[dict[str, Any]], capacity: int = 4, **extra: object) -> planner.Instance:
    return planner.parse_instance({"name": "encoding-test", "pools": [{"id": "a", "capacity": capacity}],
                                   "buffers": buffers, **extra})


def _buffer(identifier: str, size: int, **extra: object) -> dict[str, Any]:
    return {"id": identifier, "size": size, "allowed_pools": ["a"],
            "intervals": [[0, 2]], **extra}


def _encoding_identity_and_staging() -> None:
    instance = _instance([_buffer("x", 1)], 2)
    placement = [{"id": "x", "pool": "a", "offset": 1}]
    encoding = certificates.encode(instance, objective_bound=1)
    dimacs = b"p cnf 4 7\n1 2 0\n-1 -2 0\n3 4 0\n-3 -4 0\n-1 -3 0\n-2 -3 0\n-2 -4 0\n"
    expected = asdict(encoding)
    expected.update(version=certificates.ENCODING_VERSION, scope=certificates.evidence_scope(),
                    cnf_sha256=hashlib.sha256(dimacs).hexdigest())
    expected["encoding_sha256"] = hashlib.sha256(cert._json(expected)).hexdigest()
    identity = encoding.identity()
    ensure(identity == expected and identity["clauses"] is encoding.clauses,
           "identity changed or rebuilt the immutable clauses")

    def tamper(command: list[str], directory: Path, log: str, *,
               timeout: int, file_limit: int) -> subprocess.CompletedProcess[str]:
        cnf = Path(command[1])
        ensure(cnf.read_bytes() == dimacs and (directory / "encoding.json").read_bytes() == cert._json(expected),
               "staging changed the formula or its canonical binding")
        cnf.write_bytes(b"p cnf 0 0\n")
        return subprocess.CompletedProcess(command, 0, "s VERIFIED UNSAT\n", "")

    toolchain = {"executables": {"checker": {"path": "test-checker"}}}
    output_dir = ROOT / "out"
    output_dir.mkdir(exist_ok=True)
    with (tempfile.TemporaryDirectory(dir=output_dir) as temporary,
          patch.object(cert, "workspace", return_value=Path(temporary)),
          patch.object(cert, "_tools", return_value=toolchain),
          patch.object(cert, "_process", side_effect=tamper),
          patch.object(certificates.Encoding, "dimacs", autospec=True, side_effect=certificates.Encoding.dimacs) as render):
        proof = Path(temporary) / "test.lrat"
        proof.write_bytes(b"test fixture")
        result = cert.certify(instance, placement, ROOT, certificate_path=proof)
        render.assert_called_once()
        ensure(result["evidence"]["reason"] == "checker input changed during verification"
               and result["placement"] == placement and result["evidence"]["certificate_status"] == "unknown",
               "staged formula mutation escaped the independent post-check")


def _encode_cli_contract() -> None:
    output_dir = ROOT / "out"
    output_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        path = Path(temporary) / "instance.json"
        path.write_text(json.dumps(asdict(_instance([_buffer("x", 1)], 1))), encoding="utf-8")
        stream = StringIO()
        with redirect_stdout(stream):
            code = cli.main(["encode", "--instance", str(path), "--bound", "0", "--dimacs"])
        ensure(code == 0 and stream.getvalue().startswith("p cnf "), "host encode route did not emit DIMACS")


def _receipt_scope_and_provenance() -> None:
    instance = _instance([_buffer("x", 1)], 1)
    placement = [{"id": "x", "pool": "a", "offset": 0}]
    encoding = certificates.encode(instance, objective_bound=0)
    toolchain = {"checker_endpoint": "metadata-test endpoint", "pins": {"checker": "test pin"}}
    output_dir = ROOT / "out"
    output_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        proof = Path(temporary) / "metadata-only.lrat"
        proof.write_bytes(b"metadata test only; not an LRAT proof")
        report: dict[str, Any] = {"placement": placement, "evidence": {
            "scope": certificates.evidence_scope(), "status": "checked optimal",
            "certificate_status": "checked LRAT refutation", "checker_returncode": 0,
            "checker_output": "s VERIFIED UNSAT\n", "instance_digest": planner.instance_digest(instance),
            "encoding_version": certificates.ENCODING_VERSION, "source_sha256": cert._source_identity(ROOT),
            "limits": asdict(certificates.DEFAULT_LIMITS), "timeout_seconds": 1,
            "objective": {"metric": "sum-pool-extents-in-bytes", "pool_limits": {"a": 1},
                          "strictly_better_query_bound": 0},
            "pool_heights": {"a": 1},
            "encoding_sha256": encoding.identity()["encoding_sha256"],
            "cnf_sha256": encoding.identity()["cnf_sha256"],
            "toolchain": toolchain, "proof_endpoint": toolchain["checker_endpoint"],
            "artifacts": {"lrat": str(proof)},
            "certificate_sha256": hashlib.sha256(proof.read_bytes()).hexdigest(),
        }}
        # This checks metadata only. The guest demo must still invoke real LRAT.
        with patch.object(cert, "_tools", return_value=toolchain), \
                patch.object(cert, "workspace", return_value=Path(temporary)), \
                patch.object(certificates, "certify", return_value={"rechecked": True}) as native:
            ensure(cert.replay(instance, report, ROOT) == {"rechecked": True},
                   "valid scoped metadata did not reach native revalidation")
            native.assert_called_once()
            native.reset_mock()
            sources = report["evidence"]["source_sha256"]
            core = f"{arenaplan_pin.package(ROOT)}/core.py"
            ensure({arenaplan_pin.MANIFEST, core, cert.HARNESS} <= sources.keys(),
                   "the replay identity includes the ArenaPlan pin and checker")
            mutations: list[tuple[str, object]] = [
                ("source_sha256", {**sources, core: "0" * 64}),
                ("scope", None), ("scope", {**certificates.evidence_scope(), "admitted_verdict": True}),
                ("scope", {**certificates.evidence_scope(), "grounds_refinement": 0}),
                ("scope", {**certificates.evidence_scope(), "instance_lrat_replayed_by_rocq": True}),
                ("certificate_status", "unknown"), ("checker_returncode", False),
                ("checker_output", "s VERIFIED UNSAT\nextra acceptance\n"),
                ("proof_endpoint", "Rocq kernel rechecked this LRAT"),
                ("toolchain", {**toolchain, "pins": {"checker": "different pin"}}),
                ("limits", []), ("objective", None),
                ("objective", {**report["evidence"]["objective"], "strictly_better_query_bound": False}),
                ("pool_heights", {"a": 1.0}), ("artifacts", []),
            ]
            for field, value in mutations:
                changed = deepcopy(report)
                changed["evidence"][field] = value
                try:
                    cert.replay(instance, changed, ROOT)
                except cert.CertificateError:
                    continue
                raise AssertionError(f"forged or malformed receipt field reached replay: {field}")
            native.assert_not_called()


def _strict_json_and_input_identity() -> None:
    output_dir = ROOT / "out"
    output_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        directory = Path(temporary)
        instance = directory / "instance.json"
        raw_instance = asdict(_instance([_buffer("x", 1)], 2))
        instance.write_text(json.dumps(raw_instance), encoding="utf-8")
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
            instance.write_text(json.dumps(raw_instance, indent=indent), encoding="utf-8")
            stream = StringIO()
            with redirect_stdout(stream):
                code = cli.main(["encode", "--instance", str(instance), "--bound", "0"])
            ensure(code == 0, "valid strict JSON failed encoding")
            results.append(json.loads(stream.getvalue()))
        ensure(results[0]["encoding_sha256"] == results[1]["encoding_sha256"] and
               results[0]["input_sha256"] != results[1]["input_sha256"],
               "raw source identity was confused with normalized model identity")


def cases() -> list[Case]:
    return [Case("immutable encoding identity and single DIMACS staging", _encoding_identity_and_staging),
            Case("host DIMACS command", _encode_cli_contract),
            Case("receipt rejects forged scope and checker provenance", _receipt_scope_and_provenance),
            Case("strict external JSON and exact input byte identity", _strict_json_and_input_identity)]
