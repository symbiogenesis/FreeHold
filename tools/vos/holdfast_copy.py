# SPDX-License-Identifier: Apache-2.0
"""Check Q25bb package cases and both retained host-native provider links."""

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any, Final

from vos import copy_q25bb_client, holdfast_handoff_census, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object

type Document = dict[str, Any]

# The provider objects and linked images stay outside the repository. Compare
# the observations against the reviewed links, even if both variants and all
# enclosing digests change together. Package locks are rebuilt separately.
_CALLER: Final = "holdfast-q25bb-pin-d52b107-20261206/retained-native-caller.json"
_CALLER_SHA: Final = "72d3798750c4efc06defcd2365e814e41172838260f74976e468541e524d3c3e"
_STALE: Final = "stale package lock: inputs for copy-service@original changed"
_VARIANTS: Final = ("original", "reordered")
_RENAME_REVISION: Final = holdfast_handoff_census.RECONSTRUCTION_REVISION
_PARSER_INPUTS: Final = {
    "tools/opam/menhir.lock",
    *(f"tools/toolchain/{name}.py" for name in (
        "_isolated_worker", "atomic", "hashing", "jsonutil", "menhir_fork", "parser", "proofenv",
    )),
    *(f"tools/toolchain/parser/{name}" for name in ("ast.ml", "lexer.mll", "main.ml", "parser.mly")),
}

# Independent scope of the reviewed package frontend. A new producer input
# needs review before its digest can authorize the same lock format.
_FRONTEND: Final = (
    "run.py", "pyproject.toml", "uv.lock", "opam/rocq.lock", "opam/menhir.lock",
    *(f"rocq/graded_{stem}.v" for stem in ("pure", "domains", "domain_exprs", "core", "core_source")),
    *(f"toolchain/{stem}.py" for stem in (
        "__init__", "ast", "authoring", "compiler_trace", "concrete", "documentation", "facts", "remarks",
        "hashing", "jsonutil", "loans", "regions", "source", "surface_syntax", "trace_runtime", "elaborate",
        "elaborate_types", "elaborate_protocol", "elaborate_whnf", "elaboration_trace", "borrow_origins",
        "elaborate_patterns", "elaborate_proofs", "elaborate_holes", "elaborate_statements", "elaborate_strings",
        "elaborate_solver", "elaborate_intrinsics", "elaborate_borrows", "elaborate_declarations", "elaborate_graded",
        "elaborate_contract_lints", "elaborate_descriptor_lints", "elaborate_flow_lints", "elaborate_lints",
        "elaborate_resource_lints", "graded_domains", "graded_ir", "graded_lowerer", "graded_replay",
        "graded_source", "graded_inference", "graded_combinators", "graded_demand_graph", "graded_synthesis",
        "rocq_cache", "slotted_egraph", "source_file", "package_navigation", "proof_certificates",
        "atomic", "cli/__init__", "cli/holdfast_parser", "packages", "commands", "pyversion", "toolenv",
        "corpus", "env", "proofenv", "mathematical", "mathematical_authoring",
    )),
)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _encoded(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _equal(value: object, expected: object, label: str) -> None:
    if _encoded(value) != _encoded(expected):
        raise ValueError(f"q25bb {label} mismatch")


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError(f"q25bb invalid {label} digest")
    return value


def _producer(packet: Document, closure: Mapping[str, Any], lock: Document) -> Document:
    parser = packet["parser"]
    tools = parser["toolchain"]
    execution = packet["execution_inputs"]
    parser_inputs = parser["inputs"]
    if not isinstance(parser_inputs, dict) or parser_inputs.keys() != _PARSER_INPUTS:
        raise ValueError("q25bb parser input inventory differs")
    for path, digest in parser_inputs.items():
        _equal(digest, _digest(closure[path], path), "parser input " + path)
    parser_sha = _digest(parser["generated_sha256"]["holdfast-parser"], "parser")
    _equal(parser_sha, packet["parser_outputs"]["holdfast-parser"], "parser output")
    binary = tools["binary_sha256"]
    _equal(sorted(binary), ["menhir", "ocamlc", "ocamllex", "ocamlrun"], "parser tool inventory")
    for key, value in binary.items():
        _digest(value, key)
    # Different replay lanes can use different native build roots.
    path = PurePosixPath(lock["producer"]["parser_toolchain"]["menhir_executable"])
    expected = PurePosixPath(tools["menhir_executable"])
    if (not path.is_absolute() or ".." in path.parts or path.parts[-3:] != expected.parts[-3:]
            or path.name != "menhir"):
        raise ValueError("q25bb provider Menhir executable location differs")
    frontend = _FRONTEND
    if holdfast_handoff_census.handoff_project(packet["producer_revision"]) == "freehold":
        frontend += ("toolchain/elaborate_ranges.py",)
        if packet["producer_revision"] != _RENAME_REVISION:
            frontend += ("toolchain/elaborate_search.py",)
        if holdfast_handoff_census.requires_native_v2(packet["producer_revision"]):
            frontend += ("toolchain/elaborate_quantifiers.py", "toolchain/elaborate_existentials.py", "toolchain/nat_laws.py")
        if holdfast_handoff_census.uses_mapped_frontend(packet["producer_revision"]):
            frontend += ("toolchain/content_mapping.py", "toolchain/freehold_inputs.py")
    sources = {name: _digest(closure["tools/" + name], name) for name in frontend}
    return {"frontend_sha256": _sha(_encoded(sources)), "parser_inputs": parser_inputs,
            "parser_toolchain": tools | {"menhir_executable": str(path)}, "parser_sha256": parser_sha,
            "ocamlrun_sha256": binary["ocamlrun"], "python": execution["python_version"],
            "python_sha256": _digest(execution["files"]["python"]["sha256"], "Python")}


def _lock(variant: str, source: str, producer: Document) -> Document:
    # Rebuild the dependency-free identity from the
    # [provider workspace](holdfast_pin_replay.py#_replay_provider_locks).
    manifest = (
        f'name = "copy-service"\nrevision = "{variant}"\nedition = "math-2"\ntarget = "rocq-gallina"\n'
        'inputs = ["target.cfg"]\n[modules]\n"Examples.CopyService" = "CopyService.hf"\n[dependencies]\n'
    )
    entry: Document = {
        "revision": variant, "edition": "math-2", "target": "rocq-gallina", "dependencies": {},
        "manifest_sha256": _sha(manifest.encode("ascii")), "modules": {"Examples.CopyService": "CopyService.hf"},
        "files": {"CopyService.hf": source, "target.cfg": _sha(b"q25bb-copy-service-trial")},
    }
    entry["instance"] = _sha(_encoded(["copy-service", entry, {}]))
    return {"schema": 1, "root": ["copy-service", variant], "packages": {"copy-service": entry},
            "producer": producer}


def _packages(
    cases: Document, qualified: Document, comparison: Document, closure: Mapping[str, Any], digest: str,
) -> int:
    example = qualified["source_example"]
    source = _digest(closure["examples/copy_service.hf"], "copy service")
    lowered = example["lowered_receipt"]
    module = "Examples.CopyService"
    gallina = _digest(example["gallina_sha256"], "copy Gallina")
    for identity in (example, lowered):
        _equal((identity["module"], identity["source_sha256"], identity["gallina_sha256"]),
               (module, source, gallina), "qualified source and lowering")
    _equal((example["rocq_replayed"], example["rocq_axioms"]), (True, []), "copy source proof")
    empty = {"stdout": "", "stdout_sha256": _sha(b""), "returncode": 0}
    native = {
        "kind": "native", "endpoint": "native-c11-observation", "name": "copy-service-observations",
        "source_sha256": source, "lowering_receipt": lowered,
        "harness_sha256": _digest(closure["examples/copy_service_cases/observations.c"], "package harness"),
        "observations": {
            "module": module, "stdout": "", "optimizations": {"-O0": empty, "-O2": empty},
            "compcert_sail": {
                "available": True, "exit_code": 0, "ccomp": qualified["frozen_c_client"]["compcert"]["ccomp"],
                "assembly_line_count": 10, "output": "",
                "assembly_sha256": "bfb2c2dc8660eefcab8a1f4c40b4d0314cfb18c365e265c3ad93cd52820b5dab",
            },
        },
    }
    proof = {
        "name": "copy-service-replay", "endpoint": "emitted-gallina", "kind": "replay",
        "source_sha256": source, "gallina_sha256": {"PackageCaseSource.v": gallina},
        "checked_claims": 111, "kernel_assumptions": [],
    }
    diagnostic = {"kind": "type", "column": 26, "line": 15,
                  "message": "cannot prove Span slice loan 'src' is disjoint from argument 2"}
    if holdfast_handoff_census.uses_mapped_frontend(comparison["holdfast_revision"]):
        diagnostic["rule"] = "loan.span-argument-disjointness"
    refusal = {
        "name": "overlapping-spans", "endpoint": "source-diagnostic", "kind": "reject",
        "source_sha256": _digest(closure["examples/copy_service_cases/overlapping.hf"], "overlap case"),
        "diagnostic": diagnostic,
    }
    _equal(cases, {"cases": [native, proof, refusal], "schema": 1, "listed": False,
                   "manifest_sha256": _digest(closure["examples/copy_service.cases.toml"], "package manifest")},
           "package observations, replay or refusal")
    _equal(comparison["holdfast_package_cases"], {"receipt_sha256": digest, "kernel_assumptions": [],
                                                  "checked_claims": proof["checked_claims"]},
           "package receipt summary")
    return int(cases["cases"][1]["checked_claims"])


def _provider_sources(comparison: Document, packet: Document, reference: Document) -> None:
    """Apply only the two reviewed provenance changes to each frozen native link."""
    revision = comparison["holdfast_revision"]
    project = holdfast_handoff_census.handoff_project(revision)
    _equal(holdfast_handoff_census.handoff_project(packet["producer_revision"]), project, "provider frontend generation")
    original = reference["providers"]["original"]
    previous = {key: original[key] for key in ("source_sha256", "gallina_sha256")}
    if project == "freehold":
        original.update(
            source_sha256=holdfast_handoff_census.RECONSTRUCTION_SOURCES["examples/copy_service.hf"],
            gallina_sha256=holdfast_handoff_census.COPY_GALLINA_TRANSITION[1],
        )
        reference["providers"]["reordered"].update(
            source_sha256="153c75042e0466b1e721bc21c763e8cd73d42cf9c9c3257e84ed1bd33fde269a",
            gallina_sha256="977d55ff362dbe733a8497342df2a06972da117f0977a6205e6ba9a793cc1faa",
        )
    summary = comparison["holdfast_local_qualification"]
    expected: Document
    if revision == _RENAME_REVISION:
        _equal(comparison["previous_holdfast_revision"], holdfast_handoff_census.REVIEWED_REVISION,
               "provider rename baseline")
        expected = {"source_example_changes": {
            f"copy_service.{key}": {"previous_sha256": digest, "current_sha256": original[key]}
            for key, digest in previous.items()
        }}
    else:
        expected = {"matching_gallina_sha256": original["gallina_sha256"]}
    _equal({key: summary[key] for key in ("source_example_changes", "matching_gallina_sha256") if key in summary},
           expected, "native comparison source and Gallina")


def _verify(
    documents: Mapping[str, Document], digests: Mapping[str, str], closure: Mapping[str, Any],
) -> dict[str, object]:
    comparison = documents["comparison.json"]
    qualified = documents["holdfast-qualification.json"]
    caller = documents["retained-native-caller.json"]
    _equal((qualified["schema"], qualified["item"], qualified["accepted"]), (1, "Q25bb", True),
           "local qualification")
    _equal((comparison["installed_entry"], comparison["production_admission"], comparison["trial_acceptance"],
            comparison["qualified_producer"]), (None, False, False, False), "comparison scope")
    claims = _packages(documents["package-cases.json"], qualified, comparison, closure, digests["package-cases.json"])
    raw = (find_root() / holdfast_pin.EVIDENCE_REL / _CALLER).read_bytes()
    _equal(_sha(raw), _CALLER_SHA, "reviewed native caller receipt")
    reference = json.loads(raw, object_pairs_hook=unique_object)
    _provider_sources(comparison, documents["packet-qualification"], reference)
    producer = _producer(documents["packet-qualification"], closure, documents["original.lock"])
    locks = {}
    for variant in _VARIANTS:
        provider = reference["providers"][variant]
        name = f"{variant}.lock"
        lock = _lock(variant, provider["source_sha256"], producer)
        _equal(documents[name], lock, f"{variant} provider lock or instance")
        locks[variant] = _sha(_encoded(lock) + b"\n")
        _equal(digests[name], locks[variant], f"{variant} lock digest")
        provider["lock_sha256"] = locks[variant]
        _equal(caller["providers"][variant]["linked_call_destinations"], provider["linked_call_destinations"],
               f"{variant} linked call destinations")
        _equal(caller["providers"][variant], provider, f"{variant} caller, image or provider provenance")
    _equal(caller, reference, "host-native caller ABI, tools or refusal inventory")
    for path, key in ((copy_q25bb_client.HOLDFAST_CLIENT_C, "client_c_sha256"),
                      (copy_q25bb_client.HOLDFAST_CLIENT_H, "client_h_sha256")):
        expected = caller["caller_input_sha256"][PurePosixPath(path).name]
        _equal((closure[path], qualified["frozen_c_client"][key]), (expected, expected), "native caller inputs")
    original = caller["providers"]["original"]
    lowered = qualified["source_example"]["lowered_receipt"]
    for key in ("source_sha256", "gallina_sha256", "lowered_c_sha256"):
        _equal(original[key], lowered[key], "original provider " + key)
    log = _sha(f"FAIL holdfast-parser: {_STALE}\n".encode("ascii"))
    _equal(digests["stale-provider-lock.log"], log, "stale provider lock diagnostic")
    _equal(comparison["holdfast_retained_native_caller"], {
        "caller_object_sha256": caller["caller_object_sha256"], "abi_sha256": caller["abi_sha256"],
        "independent_stale_provider_lock_log_sha256": log, "provider_lock_sha256": locks,
        "receipt_sha256": digests["retained-native-caller.json"],
    }, "retained native caller comparison")
    return {
        "endpoint": caller["endpoint"], "caller_object_sha256": caller["caller_object_sha256"],
        "abi_sha256": caller["abi_sha256"], "provider_lock_sha256": locks, "checked_claims": claims,
        "image_sha256": {variant: caller["providers"][variant]["image_sha256"] for variant in _VARIANTS},
        "linked_calls_per_provider": sum(map(len, original["linked_call_destinations"].values())),
        "refusals": sorted(caller["refusals"]), "proof_replayed": False, "images_replayed": False,
        "production_admission": False, "trial_acceptance": False,
    }


def verify_providers(
    documents: Mapping[str, dict[str, Any]], digests: Mapping[str, str], closure: Mapping[str, Any],
) -> dict[str, object]:
    """Join authenticated Q25bb members to the Q25ba parser and committed source closure."""
    try:
        return _verify(documents, digests, closure)
    except (KeyError, TypeError, IndexError, OSError) as error:
        raise ValueError(f"q25bb malformed or missing provider evidence: {error}") from error
