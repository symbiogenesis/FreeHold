# SPDX-License-Identifier: Apache-2.0
"""Check Q25bb package evolution, package cases and both host-native provider links."""

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any, Final

from vos import copy_q25bb_client, holdfast_frontend, holdfast_handoff_census, holdfast_pin
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

type Document = dict[str, Any]

# The provider objects and linked images stay outside the repository. Compare
# the observations against the reviewed links, even if both variants and all
# enclosing digests change together. Package locks are rebuilt separately.
_REFERENCE: Final = "holdfast-q25bb-pin-d52b107-20261206"
_CALLER_SHA: Final = "72d3798750c4efc06defcd2365e814e41172838260f74976e468541e524d3c3e"
_QUALIFICATION_SHA: Final = "3bc4665a2c9a3888780331bb08705caff66b13608dc559b978955f8541638122"
# The baseline API uses InternalQueue. Only the refactored API and its
# private SlotTable module have source digests in the release effects report.
_BASELINE_API_SHA: Final = "a76dab37ca467caeb6f2da3ef007d02edc43715922f33133126d9514da37d2d7"
_STALE: Final = "stale package lock: inputs for copy-service@original changed"
_VARIANTS: Final = ("original", "reordered")
POSTCONDITION_REVISIONS: Final = (holdfast_handoff_census.HANDOFF_REVISION, holdfast_handoff_census.SCHEDULE_REVISION)
_POSTCONDITION_BASE: Final = "holdfast-q25bb-pin-fd5e173-20261229"
_POSTCONDITION_BASE_SHA: Final = "3503cda0be56c846f346d4e6e8a9e16efb0543b794d58da293a7fccb2bc99b4d"
# The rewritten table keeps the eight decision thresholds and allocation rules.
ACCOUNTING_TEXT: Final = {
    "previous_sha256": "8a0668eea0befe0cbdcf0aa2cff98b78895ffd01e188ccf010b44b62725c9736",
    "current_sha256": "d0d0d644d658c1ff2d6ec84de47a41839dfd4cdce3d4afc4b20fa175436659ae",
}
NATIVE_OBSERVATIONS: Final = (
    "wire-wrap", "payload-limits", "view-bounds", "zero-generation-refused", "submitted",
    "busy-renewal-refused", "short-buffer-refused", "refusal-preserved-outputs", "retry-succeeded",
    "staged-snapshot-delivered", "destination-suffix-preserved", "drained-renewal-succeeded",
)
POSTCONDITION_CLAIMS: Final = 113
_RENAME_REVISION: Final = holdfast_handoff_census.RECONSTRUCTION_REVISION
_ORDERED_LOWERING_REVISION: Final = holdfast_handoff_census.PACKET_SUCCESS_REVISION
_ORDERED_LOWERING_MENHIR: Final = (
    "451de84cb546b2343c02418cebcf36a8abf26db5bdb9423e08153bc79f6fb162",
    "df8c1d2bd2979e79b52daffd94907f8eb89ec06313db5900a6dcc08c7a660658",
)
_HANDOFF_MENHIR: Final = (
    "c792aebaf4ea5fafcffe86111919572be095223efd8538935d6a9702c24436df",
    "d5b9b0b19bcac52d2c3c7803a4309bdab5bf7e335d70ccc2736aa0b54d20bba4",
)
_ORDERED_LOWERING_DESTINATIONS: Final = {
    "holdfast_copy_trial_storage": 13652,
    "vos_copy_init_generation": 12364,
    "vos_copy_payload_limit": 12336,
    "vos_copy_submit": 12636,
    "vos_copy_take": 13148,
}
_ORDERED_LOWERING_PROVIDERS: Final = {
    "original": {
        "image_sha256": "284b40909698bc5228563e7a3d0265de76dffc22004385a1be7784ee57820af3",
        "lowered_c_sha256": "cf53a7ab4bc183edb036a2bf0cb4ff375abd1e351331f0a2563de453cfb06024",
        "provider_c_sha256": "0c26255544268a1313efaae849d2e3f416c709f62d4861c8c3ffe8f683cdaae3",
        "provider_object_sha256": "f1fd1045bd0c3da02a78807ab25ee80418cfef9015cd8f91e001a3f3725dfd97",
    },
    "reordered": {
        "image_sha256": "aaff065cd6933086e0445ee392e39c7df290ac121d031c28e655e9558efeaaa8",
        "lowered_c_sha256": "7bd0ed1c013e865bce0a48e853b5f99e9581e6e8763181b0085e5cb006a45fdd",
        "provider_c_sha256": "92c30f83399ad91c23499a7aa622cab34972ef0ec65bfe9cb6dc14a6b9041afb",
        "provider_object_sha256": "f25c31cae5b2ef39da7e7c35fa3ba5da2ba9b977808fc469cbe4f5b0f9d11e7a",
    },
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


def _reviewed(name: str, digest: str, *, bundle: str = _REFERENCE) -> Document:
    raw = read_record(find_root() / holdfast_pin.EVIDENCE_REL / bundle / name)
    _equal(_sha(raw), digest, "reviewed " + name)
    return json.loads(raw, object_pairs_hook=unique_object)


def postcondition_receipt() -> Document:
    """Reconstruct the new lowering from the earlier executable operations and two source insertions."""
    reference = _reviewed("holdfast-qualification.json", _POSTCONDITION_BASE_SHA, bundle=_POSTCONDITION_BASE)
    lowered: Document = reference["source_example"]["lowered_receipt"]
    lowered.update(
        source_sha256=holdfast_handoff_census.SCHEDULE_SOURCES["examples/copy_service.hf"],
        syntax_sha256="49b4fdce3179a5cb039282edad223797a3fd26b854a0b2ae4398a93bbeb01294",
        gallina_sha256=holdfast_handoff_census.COPY_POSTCONDITIONS_GALLINA,
        source_map_sha256="e02fec4ebb043e2201edb89bb45f49950a9ffa40f3ab2bf67105f8d36836cae5",
    )
    for field in ("erased_proof_sites", "executable_signatures", "operation_receipts", "resolved_calls"):
        for site in lowered[field]:
            if "source_line" in site:
                site["source_line"] += holdfast_frontend.copy_position(site["span"][0])[1]
            for key in ("span", "callee_span"):
                if key in site:
                    site[key] = [holdfast_frontend.copy_position(offset)[0] for offset in site[key]]
    return lowered


def native_results() -> Document:
    """Require each monitored copy operation exactly once in each successful C11 run."""
    return {opt: {"stdout": "", "stdout_sha256": _sha(b""), "returncode": 0,
                  "observation_counts": dict.fromkeys(NATIVE_OBSERVATIONS, 1)} for opt in ("-O0", "-O2")}


def frontend_inputs(revision: str, closure: Mapping[str, Any]) -> dict[str, str]:
    """Rebuild the exact input map for the copy and interface locks."""
    frontend = _FRONTEND
    if holdfast_handoff_census.handoff_project(revision) == "freehold":
        frontend += ("toolchain/elaborate_ranges.py",)
        if revision != _RENAME_REVISION:
            frontend += ("toolchain/elaborate_search.py",)
        if holdfast_handoff_census.requires_native_v2(revision):
            frontend += ("toolchain/elaborate_quantifiers.py", "toolchain/elaborate_existentials.py", "toolchain/nat_laws.py")
        if holdfast_handoff_census.uses_mapped_frontend(revision):
            frontend += ("toolchain/content_mapping.py", "toolchain/freehold_inputs.py")
        if holdfast_handoff_census.requires_operation_coverage(revision):
            frontend += ("toolchain/import_reads.py",)
        if holdfast_handoff_census.uses_loan_saturation(revision):
            frontend += ("toolchain/loan_saturation.py",)
    ordered_lowering = holdfast_handoff_census.requires_packet_success(revision)
    if ordered_lowering:
        frontend += ("toolchain/elaborate_pairs.py", "toolchain/paired_network.v")
    sources = {name: _digest(closure["tools/" + name], name) for name in frontend}
    if ordered_lowering:
        # Keep the lock producer's literal fingerprint key and use the committed path in the handoff.
        sources["toolchain/../rocq/paired_sort.v"] = _digest(closure["tools/rocq/paired_sort.v"], "paired sort")
    return sources


def frontend_digest(revision: str, closure: Mapping[str, Any]) -> str:
    """Hash the input map with the producer's literal keys."""
    return _sha(_encoded(frontend_inputs(revision, closure)))


def _producer(packet: Document, closure: Mapping[str, Any], lock: Document) -> Document:
    parser = packet["parser"]
    tools = parser["toolchain"]
    execution = packet["execution_inputs"]
    runtime, digest = holdfast_frontend.parser_runtime(packet, closure)
    parser_sha = _digest(parser["generated_sha256"]["holdfast-parser"], "parser")
    _equal(parser_sha, packet["parser_outputs"]["holdfast-parser"], "parser output")
    binary = tools["binary_sha256"]
    # Different replay lanes can use different native build roots.
    path = PurePosixPath(lock["producer"]["parser_toolchain"]["menhir_executable"])
    expected = PurePosixPath(tools["menhir_executable"])
    if (not path.is_absolute() or ".." in path.parts or path.parts[-3:] != expected.parts[-3:]
            or path.name != "menhir"):
        raise ValueError("q25bb provider Menhir executable location differs")
    frontend = frontend_digest(packet["producer_revision"], closure)
    # Match independently built generators only for the reviewed handoffs.
    # The generated parser, runtime and remaining toolchain inputs must still match.
    separate = {
        _ORDERED_LOWERING_REVISION: ("ordered lowering", _ORDERED_LOWERING_MENHIR),
        holdfast_handoff_census.HANDOFF_REVISION: ("callback handoff", _HANDOFF_MENHIR),
    }.get(packet["producer_revision"])
    if separate is not None:
        label, (packet_menhir, copy_menhir) = separate
        _equal(binary["menhir"], packet_menhir, f"{label} packet Menhir identity")
        binary = binary | {"menhir": copy_menhir}
    return {"frontend_sha256": frontend, "parser_inputs": parser["inputs"],
            "parser_toolchain": tools | {"menhir_executable": str(path), "binary_sha256": binary}, "parser_sha256": parser_sha,
            f"{runtime}_sha256": digest, "python": execution["python_version"],
            "python_sha256": _digest(execution["files"]["python"]["sha256"], "Python")}


def _entry(
    name: str, revision: str, sources: dict[str, tuple[str, str]], dependencies: dict[str, Document],
) -> Document:
    """Rebuild one package with its dependency revisions and resolved instances."""
    modules = {module: path for module, (path, _) in sources.items()}
    revisions = {dep: entry["revision"] for dep, entry in dependencies.items()}
    instances = {dep: entry["instance"] for dep, entry in dependencies.items()}
    manifest = (
        f'name = "{name}"\nrevision = "{revision}"\nedition = "math-2"\ntarget = "rocq-gallina"\n'
        'inputs = ["target.cfg"]\n[modules]\n'
        + "".join(f'"{module}" = "{path}"\n' for module, path in sorted(modules.items()))
        + "[dependencies]\n"
        + "".join(f'{dep} = "{rev}"\n' for dep, rev in sorted(revisions.items()))
    )
    entry: Document = {
        "revision": revision, "edition": "math-2", "target": "rocq-gallina", "dependencies": revisions,
        "manifest_sha256": _sha(manifest.encode("ascii")), "modules": modules,
        "files": dict(sources.values()) | {"target.cfg": _sha(b"q25bb-copy-service-trial")},
    }
    entry["instance"] = _sha(_encoded([name, entry, instances]))
    return entry


def _lock(variant: str, source: str, producer: Document) -> Document:
    # Rebuild the dependency-free identity from the
    # [provider workspace](holdfast_pin_replay.py#_replay_provider_locks).
    entry = _entry("copy-service", variant, {"Examples.CopyService": ("CopyService.hf", source)}, {})
    return {"schema": 1, "root": ["copy-service", variant], "packages": {"copy-service": entry},
            "producer": producer}


def _client_lock(modules: Document, producer: Document, *, refactored: bool) -> str:
    """Keep the client and limits fixed while changing the private queue representation."""
    limits = _entry("copy-limits", "v1", {
        "CopyService.Limits": ("limits.hf", modules["CopyService.Limits"]["source_sha256"]),
    }, {})
    api: dict[str, tuple[str, str]] = {"CopyService.API": ("service.hf", _BASELINE_API_SHA)}
    if refactored:
        api = {
            "CopyService.API": ("service.hf", modules["CopyService.API"]["source_sha256"]),
            "CopyService.SlotTable": ("slot_table.hf", modules["CopyService.SlotTable"]["source_sha256"]),
        }
    service = _entry("copy-service", "v1", api, {"copy-limits": limits})
    client = _entry("copy-client", "v1", {
        "CopyService.Client": ("client.hf", modules["CopyService.Client"]["source_sha256"]),
    }, {"copy-service": service})
    packages = {"copy-limits": limits, "copy-service": service, "copy-client": client}
    if refactored:
        for module in modules.values():
            _equal(module["package_instance"], packages[module["package"]]["instance"], "release package instance")
    lock = {"schema": 1, "root": ["copy-client", "v1"], "packages": packages, "producer": producer}
    return _sha(_encoded(lock) + b"\n")


def _evolution(qualified: Document, comparison: Document, producer: Document) -> Document:
    """Bind the reviewed effects, call graph and contract controls to the current package producer."""
    reference = _reviewed("holdfast-qualification.json", _QUALIFICATION_SHA)
    _equal(qualified["fault_controls"], reference["fault_controls"], "caller fault controls")
    _equal(comparison["holdfast_local_qualification"]["fault_controls"], sorted(reference["fault_controls"]),
           "caller fault control inventory")
    expected = reference["package_evolution"]
    effects = expected["release_effects"]
    graph = effects["effect_correspondence"]
    modules = graph["modules"]
    baseline = _client_lock(modules, producer, refactored=False)
    candidate = _client_lock(modules, producer, refactored=True)
    expected["preserving_refactor"].update(baseline_lock_sha256=baseline, candidate_lock_sha256=candidate)
    if holdfast_handoff_census.handoff_project(comparison["holdfast_revision"]) == "freehold":
        pending = effects["pending_external_producers"]
        pending["Q25aq"] = pending["Q25aq"].replace("VerifiedOS", "FreeHold")
    if holdfast_handoff_census.requires_packet_schedule(comparison["holdfast_revision"]):
        expected["overlapping_sibling_refused"] = (
            "module 'OverlappingProbe': cannot prove Span slice loan 'src' is disjoint from argument 4. "
            "argument 3 'in src' at 9:43 uses arena[0..2), argument 4 'ref dst' at 9:51 uses arena[1..3), "
            "overlapping bytes arena[1..2)"
        )
    effects["lock_sha256"] = graph["lock_sha256"] = candidate
    for module in modules.values():
        for declaration in module["declarations"]:
            declaration["lock_sha256"] = candidate
    for edge in graph["cross_module_call_targets"]:
        edge["lock_sha256"] = candidate
    effects["correspondence_sha256"] = _sha(_encoded(graph))
    _equal(qualified["package_evolution"], expected, "package evolution, release effects or refusal controls")
    return {
        "baseline_lock_sha256": baseline, "candidate_lock_sha256": candidate,
        "correspondence_sha256": effects["correspondence_sha256"],
        "cross_module_calls": len(graph["cross_module_call_targets"]),
        "dropped_witnesses": expected["tightened_limit_exclusion"]["dropped_witnesses"],
        "dependency_path": expected["transitive_premise_injection"]["dependency_path"],
    }


def check_packages(
    cases: Document, qualified: Document, comparison: Document, closure: Mapping[str, Any], digest: str,
) -> int:
    """Check the complete C11 observations, kernel claims and overlap diagnostic against reviewed inputs."""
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
    native: Document = {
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
    summary: Document = {"receipt_sha256": digest, "kernel_assumptions": []}
    if holdfast_handoff_census.requires_packet_schedule(comparison["holdfast_revision"]):
        _equal(lowered, postcondition_receipt(), "postcondition lowering")
        native["required_observations"] = summary["required_observations"] = list(NATIVE_OBSERVATIONS)
        native["observations"]["optimizations"] = native_results()
        proof["checked_claims"] = POSTCONDITION_CLAIMS
        diagnostic["message"] = (
            "cannot prove Span slice loan 'src' is disjoint from argument 2. argument 1 'in src' at 15:26 "
            "uses arena[0..2), argument 2 'ref dst' at 15:34 uses arena[1..3), overlapping bytes arena[1..2)"
        )
    refusal = {
        "name": "overlapping-spans", "endpoint": "source-diagnostic", "kind": "reject",
        "source_sha256": _digest(closure["examples/copy_service_cases/overlapping.hf"], "overlap case"),
        "diagnostic": diagnostic,
    }
    _equal(cases, {"cases": [native, proof, refusal], "schema": 1, "listed": False,
                   "manifest_sha256": _digest(closure["examples/copy_service.cases.toml"], "package manifest")},
           "package observations, replay or refusal")
    _equal(comparison["holdfast_package_cases"], summary | {"checked_claims": proof["checked_claims"]},
           "package receipt summary")
    return int(cases["cases"][1]["checked_claims"])


def _provider_sources(comparison: Document, packet: Document, reference: Document) -> None:
    """Apply the reviewed provenance and lowering changes to each frozen native link."""
    revision = comparison["holdfast_revision"]
    project = holdfast_handoff_census.handoff_project(revision)
    _equal(holdfast_handoff_census.handoff_project(packet["producer_revision"]), project, "provider frontend generation")
    _equal(holdfast_handoff_census.requires_operation_coverage(packet["producer_revision"]),
           holdfast_handoff_census.requires_operation_coverage(revision), "provider import tracking generation")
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
    if holdfast_handoff_census.requires_packet_success(revision):
        _equal(packet["producer_revision"], revision, "ordered lowering packet revision")
        for variant, identities in _ORDERED_LOWERING_PROVIDERS.items():
            provider = reference["providers"][variant]
            destinations = provider["linked_call_destinations"]
            provider.update(identities, linked_call_destinations={
                name: [_ORDERED_LOWERING_DESTINATIONS[name]] * len(calls) for name, calls in destinations.items()
            })
    if holdfast_handoff_census.requires_packet_schedule(revision):
        previous = {key: original[key] for key in previous}
        original.update(
            source_sha256=holdfast_handoff_census.SCHEDULE_SOURCES["examples/copy_service.hf"],
            gallina_sha256=holdfast_handoff_census.COPY_POSTCONDITIONS_GALLINA,
        )
        reference["providers"]["reordered"].update(
            source_sha256="5b4afb010016ed06a07320034ad705a83fb3305e72fb6193e75d3298b4fdf776",
            gallina_sha256="b8d04080d6cffe3cf1eae324f9d8ed940fc5044e3cc3386fe733ba91bacaa6c5",
        )
    summary = comparison["holdfast_local_qualification"]
    expected: Document
    if revision == holdfast_handoff_census.SCHEDULE_REVISION:
        _equal(comparison["previous_holdfast_revision"], holdfast_handoff_census.HANDOFF_REVISION,
               "copy postcondition baseline")
        _equal(comparison["accounting_threshold_section_changes"], ACCOUNTING_TEXT, "accounting thresholds")
        if "unchanged_accounting_threshold_section_sha256" in comparison:
            raise ValueError("q25bb changed accounting text marked unchanged")
    if revision == _RENAME_REVISION:
        _equal(comparison["previous_holdfast_revision"], holdfast_handoff_census.REVIEWED_REVISION,
               "provider rename baseline")
    if revision in (_RENAME_REVISION, holdfast_handoff_census.SCHEDULE_REVISION):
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
    claims = check_packages(documents["package-cases.json"], qualified, comparison, closure, digests["package-cases.json"])
    reference = _reviewed("retained-native-caller.json", _CALLER_SHA)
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
        "package_evolution": _evolution(qualified, comparison, producer),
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
