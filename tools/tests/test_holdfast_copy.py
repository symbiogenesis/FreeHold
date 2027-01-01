# SPDX-License-Identifier: Apache-2.0
"""Rehash Q25bb receipts after substitutions so the independent joins decide."""

import gzip
import hashlib
import json
import tempfile
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from tests.retained import HOLDFAST_FIXTURES
from vos import holdfast_copy, holdfast_handoff_census, holdfast_pin, holdfast_pin_replay
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True
type Documents = dict[str, dict[str, Any]]
type Fixture = tuple[Documents, dict[str, str], dict[str, Any]]


def _fixture(bundle: str = "d52b107-20261206") -> Fixture:
    evidence = find_root() / holdfast_pin.EVIDENCE_REL
    # The provider baseline and the early native IR tests use complete packet bundles.
    if bundle in {"d52b107-20261206", "6bd3175-20261213", "a7980fc-20261214", "fd5e173-20261229"}:
        packet = evidence / f"holdfast-q25ba-{bundle}"
    else:
        packet = HOLDFAST_FIXTURES / f"q25ba-{bundle}"
    directory = (evidence / f"holdfast-q25bb-pin-{bundle}" if bundle in {"d52b107-20261206", "fd5e173-20261229"}
                 else HOLDFAST_FIXTURES / f"q25bb-{bundle}")
    members = ("holdfast-qualification.json", "retained-native-caller.json", "comparison.json",
               "package-cases.json", "original.lock", "reordered.lock")
    records = {name: read_record(directory / name) for name in (*members, "stale-provider-lock.log")}
    documents = {name: json.loads(records[name], object_pairs_hook=unique_object) for name in members}
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in records.items()}

    def read(name: str) -> dict[str, Any]:
        return json.loads(gzip.decompress((packet / name).read_bytes()), object_pairs_hook=unique_object)

    documents["packet-qualification"] = read("qualification.json.gz")
    return documents, digests, read("verifiedos-handoff.json.gz")["source_closure"]


def _rehash(documents: Documents, digests: dict[str, str]) -> None:
    comparison = documents["comparison.json"]
    summary = comparison["holdfast_retained_native_caller"]
    caller = documents["retained-native-caller.json"]

    def update(name: str) -> str:
        data = (json.dumps(documents[name], sort_keys=True, indent=2) + "\n").encode()
        digests[name] = hashlib.sha256(data).hexdigest()
        return digests[name]

    for variant in ("original", "reordered"):
        name = variant + ".lock"
        lock = documents[name]
        entry = lock["packages"]["copy-service"]
        subject = ["copy-service", {k: v for k, v in entry.items() if k != "instance"}, {}]
        entry["instance"] = hashlib.sha256(json.dumps(subject, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        data = json.dumps(lock, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        digests[name] = hashlib.sha256(data).hexdigest()
        caller["providers"][variant]["lock_sha256"] = digests[name]
        summary["provider_lock_sha256"][variant] = digests[name]
    for field in ("caller_object_sha256", "abi_sha256"):
        summary[field] = caller[field]
    summary["receipt_sha256"] = update("retained-native-caller.json")
    summary["independent_stale_provider_lock_log_sha256"] = digests["stale-provider-lock.log"]
    comparison["holdfast_local_qualification"]["receipt_sha256"] = update("holdfast-qualification.json")
    comparison["holdfast_package_cases"]["receipt_sha256"] = update("package-cases.json")
    update("comparison.json")


def _refuse(fixture: Fixture, expected: str) -> None:
    documents, digests, _ = fixture
    _rehash(documents, digests)
    try:
        holdfast_copy.verify_providers(*fixture)
    except ValueError as error:
        ensure(expected in str(error), f"expected {expected}, got {error}")
    else:
        raise AssertionError(f"accepted substituted {expected}")


def _links() -> None:
    baseline = _fixture()
    result = holdfast_copy.verify_providers(*baseline)
    ensure(result["checked_claims"] == 111 and result["linked_calls_per_provider"] == 24,
           "host-native observations and package claims")
    ensure(result["production_admission"] is result["images_replayed"] is result["proof_replayed"] is False,
           "offline provider joins must retain the development boundary")
    changes: tuple[tuple[str, Callable[[dict[str, Any]], object]], ...] = (
        ("linked call destinations", lambda p: p["linked_call_destinations"]["vos_copy_submit"].pop()),
        ("linked call destinations", lambda p: p["linked_call_destinations"].update(vos_copy_payload_limit=[12316])),
        ("provenance", lambda p: p.update(image_sha256="a" * 64)),
        ("provenance", lambda p: p.update(caller_object_sha256="b" * 64)),
        ("provenance", lambda p: p.update(kernel_assumptions=["unreviewed"])),
        ("provenance", lambda p: p.update(exit_code=False)),
    )
    for message, change in changes:
        altered = deepcopy(baseline)
        for row in altered[0]["retained-native-caller.json"]["providers"].values():
            change(row)
        _refuse(altered, message)
    for mutation in ("abi", "refusal", "scope"):
        altered = deepcopy(baseline)
        caller = altered[0]["retained-native-caller.json"]
        if mutation == "abi":
            caller["abi_sha256"] = caller["caller_input_sha256"]["vos_copy_service.h"] = "f" * 64
        elif mutation == "refusal":
            del caller["refusals"]["wrong_abi"]
        else:
            caller["production_admission"] = True
        _refuse(altered, "host-native caller")


def _locks() -> None:
    baseline = _fixture()
    for mutation in ("source", "producer", "parser", "root", "target"):
        altered = deepcopy(baseline)
        lock = altered[0]["reordered.lock"]
        if mutation == "source":
            lock["packages"]["copy-service"]["files"]["CopyService.hf"] = "0" * 64
        elif mutation == "producer":
            lock["producer"]["frontend_sha256"] = "1" * 64
        elif mutation == "parser":
            lock["producer"]["parser_toolchain"]["binary_sha256"]["menhir"] = "2" * 64
        elif mutation == "root":
            lock["root"][1] = "original"
        else:
            lock["packages"]["copy-service"]["files"]["target.cfg"] = "3" * 64
        _refuse(altered, "reordered provider lock")
    altered = deepcopy(baseline)
    altered[1]["stale-provider-lock.log"] = hashlib.sha256(b"unrelated parse failure\n").hexdigest()
    _refuse(altered, "stale provider lock diagnostic")
    altered = deepcopy(baseline)
    altered[2]["tools/toolchain/elaborate.py"] = "4" * 64
    _refuse(altered, "original provider lock")


def _renamed_providers() -> None:
    old = _fixture()
    renamed = _fixture("6bd3175-20261213")
    previous = holdfast_copy.verify_providers(*old)
    current = holdfast_copy.verify_providers(*renamed)
    ensure(previous["provider_lock_sha256"] != current["provider_lock_sha256"], "the rename changes provider locks")
    for field in ("caller_object_sha256", "abi_sha256", "image_sha256", "linked_calls_per_provider"):
        ensure(previous[field] == current[field], f"the rename changed {field}")

    for key in ("copy_service.source_sha256", "copy_service.gallina_sha256"):
        for side in ("previous_sha256", "current_sha256"):
            altered = deepcopy(renamed)
            summary = altered[0]["comparison.json"]["holdfast_local_qualification"]
            summary["source_example_changes"][key][side] = "f" * 64
            _refuse(altered, "native comparison source and Gallina")
    altered = deepcopy(renamed)
    summary = altered[0]["comparison.json"]["holdfast_local_qualification"]
    summary["matching_gallina_sha256"] = summary["source_example_changes"]["copy_service.gallina_sha256"]["current_sha256"]
    _refuse(altered, "native comparison source and Gallina")
    altered = deepcopy(renamed)
    altered[0]["comparison.json"]["previous_holdfast_revision"] = "a" * 40
    _refuse(altered, "rename baseline")
    altered = deepcopy(renamed)
    altered[0]["packet-qualification"] = old[0]["packet-qualification"]
    _refuse(altered, "frontend generation")
    altered = deepcopy(renamed)
    altered[2]["tools/toolchain/elaborate_ranges.py"] = "a" * 64
    _refuse(altered, "original provider lock")
    altered = deepcopy(renamed)
    documents = altered[0]
    # Even consistent omissions across both locks and the packet parser must fail.
    missing = "tools/toolchain/parser/lexer.mll"
    del documents["packet-qualification"]["parser"]["inputs"][missing]
    for variant in ("original", "reordered"):
        del documents[f"{variant}.lock"]["producer"]["parser_inputs"][missing]
    _refuse(altered, "parser input inventory")

    for variant in ("original", "reordered"):
        for key in ("gallina_sha256", "provider_object_sha256", "image_sha256"):
            altered = deepcopy(renamed)
            altered[0]["retained-native-caller.json"]["providers"][variant][key] = "f" * 64
            _refuse(altered, "provenance")
        altered = deepcopy(renamed)
        old_source = old[0]["retained-native-caller.json"]["providers"][variant]["source_sha256"]
        altered[0]["retained-native-caller.json"]["providers"][variant]["source_sha256"] = old_source
        altered[0][f"{variant}.lock"]["packages"]["copy-service"]["files"]["CopyService.hf"] = old_source
        _refuse(altered, f"{variant} provider lock")


def _search_frontend() -> None:
    baseline = _fixture("6bd3175-20261213")
    current = _fixture("724b317-20261213")
    prior = holdfast_copy.verify_providers(*baseline)
    reviewed = holdfast_copy.verify_providers(*current)
    ensure(prior["image_sha256"] == reviewed["image_sha256"], "frontend changed linked images")
    for variant in ("original", "reordered"):
        ensure(baseline[1][variant + ".lock"] != current[1][variant + ".lock"],
               "frontend change did not reach the provider lock")
    current[2]["tools/toolchain/elaborate_search.py"] = "0" * 64
    _refuse(current, "original provider lock")


def _quantified_frontend() -> None:
    current = _fixture("a7980fc-20261214")
    holdfast_copy.verify_providers(*current)
    for stem in ("elaborate_quantifiers", "elaborate_existentials", "nat_laws"):
        altered = deepcopy(current)
        altered[2][f"tools/toolchain/{stem}.py"] = "0" * 64
        _refuse(altered, "original provider lock")


def _mapped_frontend() -> None:
    current = _fixture("e817759-20261220")
    holdfast_copy.verify_providers(*current)
    for stem in ("content_mapping", "freehold_inputs"):
        altered = deepcopy(current)
        altered[2][f"tools/toolchain/{stem}.py"] = "0" * 64
        _refuse(altered, "original provider lock")
    altered = deepcopy(current)
    del altered[0]["package-cases.json"]["cases"][2]["diagnostic"]["rule"]
    _refuse(altered, "package observations")


def _import_reads() -> None:
    old = _fixture("6827a59-20261221")
    holdfast_copy.verify_providers(*old)
    documents, _, closure = old
    revision = holdfast_handoff_census.COVERAGE_REVISION
    documents["comparison.json"]["holdfast_revision"] = revision
    _refuse(old, "provider import tracking generation")
    documents["packet-qualification"]["producer_revision"] = revision
    # Neither omitting the new producer input nor retaining locks that
    # predate its addition can authorize the next frontend.
    _refuse(old, "import_reads.py")
    closure["tools/toolchain/import_reads.py"] = "f" * 64
    _refuse(old, "original provider lock")


def _ordered_lowering() -> None:
    baseline = _fixture("5a30781-20261221")
    documents, _, closure = baseline
    packet = documents["packet-qualification"]
    revision = holdfast_handoff_census.PACKET_SUCCESS_REVISION
    documents["comparison.json"]["holdfast_revision"] = revision
    _refuse(baseline, "ordered lowering packet revision")

    packet["producer_revision"] = revision
    packet["parser"]["toolchain"]["binary_sha256"]["menhir"] = (
        "451de84cb546b2343c02418cebcf36a8abf26db5bdb9423e08153bc79f6fb162"
    )
    for path in ("tools/toolchain/elaborate_pairs.py", "tools/toolchain/paired_network.v", "tools/rocq/paired_sort.v"):
        closure.pop(path, None)
        _refuse(baseline, path)
        closure[path] = "0" * 64
    _refuse(baseline, "original provider lock")
    packet["parser"]["toolchain"]["binary_sha256"]["menhir"] = "0" * 64
    _refuse(baseline, "ordered lowering packet Menhir identity")

    successor = holdfast_handoff_census.PACKET_INSTANCE_REVISION
    documents["comparison.json"]["holdfast_revision"] = successor
    _refuse(baseline, "ordered lowering packet revision")
    packet["producer_revision"] = successor
    _refuse(baseline, "original provider lock")
    result = holdfast_copy._producer(packet, closure, documents["original.lock"])
    ensure(result["parser_toolchain"]["binary_sha256"] == packet["parser"]["toolchain"]["binary_sha256"],
           "single-lane provider must use the same Menhir binary as the packet")

    for successor in (holdfast_handoff_census.PACKET_EXECUTION_REVISION, holdfast_handoff_census.ROUNDTRIP_REVISION):
        documents["comparison.json"]["holdfast_revision"] = successor
        _refuse(baseline, "ordered lowering packet revision")
        packet["producer_revision"] = successor
        _refuse(baseline, "parser input inventory")


def _package_frontend() -> None:
    """Check the package source projection separately from the generated parser."""
    documents, _, closure = _fixture("fd5e173-20261229")
    revision = documents["packet-qualification"]["producer_revision"]
    expected = holdfast_copy.frontend_digest(revision, closure)
    for name in ("original.lock", "reordered.lock"):
        ensure(documents[name]["producer"]["frontend_sha256"] == expected, f"wrong frontend for {name}")
    for path in ("tools/toolchain/elaborate_intrinsics.py", "tools/toolchain/elaborate_statements.py",
                 "tools/toolchain/cli/holdfast_parser.py", "tools/rocq/paired_sort.v"):
        ensure(holdfast_copy.frontend_digest(revision, closure | {path: "0" * 64}) != expected,
               f"frontend omitted {path}")
    ensure(holdfast_copy.frontend_digest(revision, closure | {"tools/toolchain/parser/parser.mly": "0" * 64}) == expected,
           "syntax-only parser inputs have their own lock field")
    key = "toolchain/loan_saturation.py"
    census = holdfast_handoff_census
    closure = closure | {"tools/" + key: census.BUNDLE_SOURCES["tools/" + key]}
    substituted = closure | {"tools/" + key: "0" * 64}
    prior = holdfast_copy.frontend_inputs(census.INSPECTION_REVISION, closure)
    for rev in (census.OWNER_REVISION, census.INSPECTION_REVISION, census.BUNDLE_REVISION, "1" * 40):
        inputs = holdfast_copy.frontend_inputs(rev, closure)
        current = rev not in (census.OWNER_REVISION, census.INSPECTION_REVISION)
        ensure(inputs == (prior | {key: closure["tools/" + key]} if current else prior), "wrong solver input set")
        ensure((holdfast_copy.frontend_digest(rev, closure) != holdfast_copy.frontend_digest(rev, substituted)) == current,
               "wrong loan solver fingerprint boundary")


def _separate_generators() -> None:
    baseline = _fixture("fd5e173-20261229")
    holdfast_copy.verify_providers(*baseline)
    packet, provider = holdfast_copy._HANDOFF_MENHIR
    for first, second, reason in (
        (provider, packet, "callback handoff packet Menhir identity"),
        ("0" * 64, provider, "callback handoff packet Menhir identity"),
        (packet, packet, "original provider lock"),
        (packet, "0" * 64, "original provider lock"),
    ):
        altered = deepcopy(baseline)
        docs = altered[0]
        docs["packet-qualification"]["parser"]["toolchain"]["binary_sha256"]["menhir"] = first
        for name in ("original.lock", "reordered.lock"):
            docs[name]["producer"]["parser_toolchain"]["binary_sha256"]["menhir"] = second
        _refuse(altered, reason)
    for field in ("parser_sha256", "parser_runtime_sha256"):
        altered = deepcopy(baseline)
        for name in ("original.lock", "reordered.lock"):
            altered[0][name]["producer"][field] = "d" * 64
        _refuse(altered, "original provider lock")


def _native_parser() -> None:
    baseline = _fixture("5a30781-20261221")
    documents, _, closure = baseline
    packet = documents["packet-qualification"]
    revision = holdfast_handoff_census.PACKET_EXECUTION_REVISION
    packet["producer_revision"] = documents["comparison.json"]["holdfast_revision"] = revision
    for path in ("tools/toolchain/elaborate_pairs.py", "tools/toolchain/paired_network.v", "tools/rocq/paired_sort.v"):
        closure[path] = "1" * 64
    parser = packet["parser"]
    toolchain = parser["toolchain"]
    del toolchain["bytecode_interpreter"]
    del toolchain["binary_sha256"]["ocamlrun"]
    toolchain["ocamlopt"] = toolchain["ocamlc"]
    toolchain["binary_sha256"]["ocamlopt"] = "2" * 64
    path = "tools/toolchain/native_runtime.py"
    parser["inputs"][path] = closure[path] = "3" * 64
    parser.update(schema=2, runtime_sha256="4" * 64)
    for command in parser["commands"]:
        if command[0] == "ocamlc":
            command[0] = "ocamlopt"
    parser["commands"][-1] = ["ocamlopt", "-o", "holdfast-parser", "ast.cmx", "parser.cmx", "lexer.cmx", "main.cmx"]
    result = holdfast_copy._producer(packet, closure, documents["original.lock"])
    ensure("ocamlrun_sha256" not in result and result["parser_runtime_sha256"] == parser["runtime_sha256"],
           "native parser runtime must reach the provider independently of the compiler digest")
    _refuse(baseline, "original provider lock")
    for name in ("original.lock", "reordered.lock"):
        documents[name]["producer"] = result
    # Rebuild each outer receipt after changing the parser and its two locks together.
    for change, reason in (
        ("schema", "parser build"), ("runtime", "native parser runtime"),
        ("version", "native parser runtime"), ("bytecode", "parser tool inventory"),
        ("link", "native parser commands"), ("source", "parser input differs"),
    ):
        altered = deepcopy(baseline)
        build = altered[0]["packet-qualification"]["parser"]
        tools = build["toolchain"]
        if change == "schema":
            build["schema"] = 1
        elif change == "runtime":
            build["runtime_sha256"] = None
        elif change == "version":
            tools["ocamlopt"] = "other"
        elif change == "bytecode":
            tools["binary_sha256"]["ocamlrun"] = tools["binary_sha256"]["ocamlopt"]
        elif change == "link":
            build["commands"][-1][-1] = "main.cmo"
        else:
            build["inputs"][path] = "0" * 64
        _refuse(altered, reason)


def _evolution() -> None:
    baseline = _fixture("6827a59-20261221")
    result = holdfast_copy.verify_providers(*baseline)
    summary = result["package_evolution"]
    ensure(isinstance(summary, dict) and summary["cross_module_calls"] == 6
           and summary["baseline_lock_sha256"] != summary["candidate_lock_sha256"]
           and summary["dropped_witnesses"] == ["query-geometry-boundary-64"]
           and summary["dependency_path"] == ["copy-client", "copy-service", "copy-limits"],
           "source contract, preserving refactor and transitive fault")
    for mutation in ("baseline", "candidate", "assumption", "replay", "stale", "overlap", "weaken", "tighten", "trust"):
        altered = deepcopy(baseline)
        evolution = altered[0]["holdfast-qualification.json"]["package_evolution"]
        refactor = evolution["preserving_refactor"]
        if mutation == "baseline":
            refactor["baseline_lock_sha256"] = "0" * 64
        elif mutation == "candidate":
            refactor["candidate_lock_sha256"] = refactor["baseline_lock_sha256"]
        elif mutation == "assumption":
            refactor["kernel_assumptions"].append("unreviewed")
        elif mutation == "replay":
            refactor["candidate_client_replayed"] = 1
        elif mutation == "stale":
            evolution["stale_lock_refusal"]["refusal_reasons"] = ["unrelated error"]
        elif mutation == "overlap":
            del evolution["overlapping_sibling_refused"]
        elif mutation == "weaken":
            evolution["weakened_law_refusal"]["candidate_client_replayed"] = True
        elif mutation == "tighten":
            evolution["tightened_limit_exclusion"]["dropped_witnesses"] = []
        else:
            evolution["transitive_premise_injection"]["dependency_path"].pop()
        _refuse(altered, "package evolution")
    altered = deepcopy(baseline)
    altered[0]["holdfast-qualification.json"]["fault_controls"]["mutated_staged_prefix"]["observed_o2"] = 0
    _refuse(altered, "caller fault controls")
    altered = deepcopy(baseline)
    altered[0]["comparison.json"]["holdfast_local_qualification"]["fault_controls"].pop()
    _refuse(altered, "fault control inventory")


def _release_effects() -> None:
    baseline = _fixture("6827a59-20261221")
    for mutation in ("rebind", "target", "writes", "call", "scope", "proof", "dependency"):
        altered = deepcopy(baseline)
        evolution = altered[0]["holdfast-qualification.json"]["package_evolution"]
        effects = evolution["release_effects"]
        graph = effects["effect_correspondence"]
        api = graph["modules"]["CopyService.API"]
        if mutation == "rebind":
            stale = evolution["preserving_refactor"]["baseline_lock_sha256"]
            evolution["preserving_refactor"]["candidate_lock_sha256"] = stale
            effects["lock_sha256"] = graph["lock_sha256"] = stale
            for module in graph["modules"].values():
                for declaration in module["declarations"]:
                    declaration["lock_sha256"] = stale
            for edge in graph["cross_module_call_targets"]:
                edge["lock_sha256"] = stale
        elif mutation == "target":
            graph["cross_module_call_targets"][0]["target_declaration"] = "BoundedStep"
        elif mutation == "writes":
            api["declarations"][-1]["writes"].append("src")
        elif mutation == "call":
            api["declarations"][-1]["body_call_targets"].clear()
        elif mutation == "scope":
            api["lowering_scope"] = "standalone-sync-c11"
        elif mutation == "proof":
            effects["rocq_axioms"].append("unreviewed")
        else:
            del effects["pending_external_producers"]["Q25aq"]
        encoded = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
        effects["correspondence_sha256"] = hashlib.sha256(encoded).hexdigest()
        _refuse(altered, "release effects")


def _packages() -> None:
    baseline = _fixture()
    for mutation in ("harness", "observations", "claims", "diagnostic", "lowering"):
        altered = deepcopy(baseline)
        native, proof, refusal = altered[0]["package-cases.json"]["cases"]
        if mutation == "harness":
            native["harness_sha256"] = "c" * 64
        elif mutation == "observations":
            native["observations"]["optimizations"]["-O2"]["returncode"] = False
        elif mutation == "claims":
            proof["checked_claims"] -= 1
            altered[0]["comparison.json"]["holdfast_package_cases"]["checked_claims"] = proof["checked_claims"]
        elif mutation == "diagnostic":
            refusal["diagnostic"]["message"] = "unrelated refusal"
        else:
            native["lowering_receipt"]["resolved_calls"].pop()
        _refuse(altered, "package observations")


def _postconditions() -> Fixture:
    """Project the previous package through the two new postconditions."""
    fixture = _fixture("fd5e173-20261229")
    documents, digests, closure = fixture
    closure.update(holdfast_handoff_census.SCHEDULE_SOURCES)
    closure["examples/copy_service_cases/observations.c"] = "e14732dac5a73b319a3e319bee54bb94ee013191df73aed6972cb11d453768ed"
    closure["examples/copy_service_cases/overlapping.hf"] = "a5e2c1eda21f489445860a1ca2e3d81d90e9b72edb3df7e31acf8aa018b7e48c"
    expected = holdfast_copy.postcondition_receipt()
    # Bind all relocated operations and call sites to the independently emitted package.
    encoded = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii")
    ensure(hashlib.sha256(encoded).hexdigest() == "cf545065e0621747592e1cb82c0ec5dd11137233ef3e650378c234cf6a4b91f2",
           "postcondition projection differs from the reviewed producer")
    example = documents["holdfast-qualification.json"]["source_example"]
    case_report = documents["package-cases.json"]
    case_report["manifest_sha256"] = closure["examples/copy_service.cases.toml"]
    native, proof, refusal = case_report["cases"]
    example["lowered_receipt"] = expected
    native["lowering_receipt"] = deepcopy(expected)
    native["source_sha256"] = proof["source_sha256"] = example["source_sha256"] = expected["source_sha256"]
    proof["gallina_sha256"]["PackageCaseSource.v"] = example["gallina_sha256"] = expected["gallina_sha256"]
    native["harness_sha256"] = closure["examples/copy_service_cases/observations.c"]
    native["required_observations"] = list(holdfast_copy.NATIVE_OBSERVATIONS)
    for result in native["observations"]["optimizations"].values():
        result["observation_counts"] = dict.fromkeys(native["required_observations"], 1)
    refusal["source_sha256"] = closure["examples/copy_service_cases/overlapping.hf"]
    refusal["diagnostic"]["message"] += (
        ". argument 1 'in src' at 15:26 uses arena[0..2), argument 2 'ref dst' at 15:34 uses arena[1..3), "
        "overlapping bytes arena[1..2)"
    )
    comparison = documents["comparison.json"]
    comparison["holdfast_revision"] = holdfast_handoff_census.SCHEDULE_REVISION
    summary = comparison["holdfast_package_cases"]
    proof["checked_claims"] = summary["checked_claims"] = 113
    summary["required_observations"] = list(native["required_observations"])
    _rehash(documents, digests)
    return fixture


def _staged_observations() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "package-cases.json"
        raw = b'{"observation_counts": {"staged-snapshot-delivered": 1}}\n'
        path.write_bytes(raw)
        parsed, checked = holdfast_pin_replay._read_copy_report(path)
        ensure(parsed == json.loads(raw) and checked == raw, "staging changed the original observation bytes")
        path.write_bytes(raw.replace(b'": 1', b'": 0, "staged-snapshot-delivered": 1'))
        try:
            holdfast_pin_replay._read_copy_report(path)
        except ValueError as error:
            ensure("duplicate JSON key: staged-snapshot-delivered" in str(error), str(error))
        else:
            raise AssertionError("staging collapsed duplicate observation counts")


def _observations() -> None:
    baseline = _postconditions()
    docs, digests, closure = baseline
    ensure(holdfast_copy.check_packages(docs["package-cases.json"], docs["holdfast-qualification.json"],
                                        docs["comparison.json"], closure, digests["package-cases.json"]) == 113,
           "new postconditions should retain every named native observation")
    for opt in ("-O0", "-O2"):
        for fault in ("drop", "duplicate", "substitute", "boolean"):
            altered = deepcopy(baseline)
            native = altered[0]["package-cases.json"]["cases"][0]
            counts = native["observations"]["optimizations"][opt]["observation_counts"]
            label = "staged-snapshot-delivered"
            if fault == "drop":
                del counts[label]
            elif fault == "duplicate":
                counts[label] = 2
            elif fault == "substitute":
                counts["different"] = counts.pop(label)
            else:
                counts[label] = True
            _refuse(altered, "package observations")
    altered = deepcopy(baseline)
    native = altered[0]["package-cases.json"]["cases"][0]
    label = native["required_observations"].pop()
    altered[0]["comparison.json"]["holdfast_package_cases"]["required_observations"].remove(label)
    for result in native["observations"]["optimizations"].values():
        del result["observation_counts"][label]
    _refuse(altered, "package observations")
    for field in ("operation_receipts", "executable_signatures", "resolved_calls", "erased_proof_sites"):
        altered = deepcopy(baseline)
        lowered = altered[0]["holdfast-qualification.json"]["source_example"]["lowered_receipt"]
        lowered[field][0]["callee_span" if field == "resolved_calls" else "span"][1] += 1
        altered[0]["package-cases.json"]["cases"][0]["lowering_receipt"] = deepcopy(lowered)
        _refuse(altered, "postcondition lowering")


def _transition() -> None:
    baseline = _fixture("fd5e173-20261229")
    previous = baseline[0]["holdfast-qualification.json"]
    current = _postconditions()[0]["holdfast-qualification.json"]
    binding = current["source_example"]["live_id_binding"]
    laws = holdfast_handoff_census.SCHEDULE_SOURCES["tools/rocq/copy_service_laws.v"]
    binding["laws_sha256"] = laws
    revisions = holdfast_copy.POSTCONDITION_REVISIONS
    holdfast_pin_replay._check_copy_live_id_laws(*revisions, previous, current, laws)
    for name in ("binding_sha256", "laws_sha256"):
        bad = deepcopy(current)
        bad["source_example"]["live_id_binding"][name] = "a" * 64
        try:
            holdfast_pin_replay._check_copy_live_id_laws(*revisions, previous, bad, laws)
        except ValueError as error:
            ensure("live-ID binding" in str(error), f"unexpected live-ID refusal {error}")
        else:
            raise AssertionError("copy postconditions authorized an unrelated live-ID change")
    prior = baseline[0]["comparison.json"]["unchanged_holdfast_client_closure_sha256"]
    path = "tools/toolchain/__init__.py"
    client = prior | {path: holdfast_handoff_census.SCHEDULE_SOURCES[path]}
    ensure(set(holdfast_pin_replay._check_q25bb_client_closure(*revisions, prior, client)) == {path},
           "the copy transition permits only the reviewed diagnostic helper change")
    change = dict(holdfast_copy.ACCOUNTING_TEXT)
    policy = {"accounting_threshold_section_changes": change}
    ensure(holdfast_pin_replay._policy_sha(baseline[0]["comparison.json"]) == change["previous_sha256"]
           and holdfast_pin_replay._policy_sha(policy) == change["current_sha256"],
           "future comparisons must start at the reviewed accounting text")
    for name in change:
        bad = {"accounting_threshold_section_changes": change | {name: "f" * 64}}
        try:
            holdfast_pin_replay._policy_sha(bad)
        except ValueError as error:
            ensure("accounting text" in str(error), f"unexpected accounting refusal {error}")
        else:
            raise AssertionError("accepted an unrelated change to the frozen accounting rules")
    for digest in (False, None, "invalid", "A" * 64):
        try:
            holdfast_pin_replay._policy_sha({"unchanged_accounting_threshold_section_sha256": digest})
        except ValueError as error:
            ensure("accounting text digest" in str(error), str(error))
        else:
            raise AssertionError("accepted a malformed original accounting digest")


def cases() -> list[Case]:
    return [
        Case("holdfast-copy-native-links-and-controls", _links),
        Case("holdfast-copy-provider-locks", _locks),
        Case("holdfast-copy-renamed-providers", _renamed_providers),
        Case("holdfast-copy-search-frontend", _search_frontend),
        Case("holdfast-copy-quantified-frontend", _quantified_frontend),
        Case("holdfast-copy-mapped-frontend", _mapped_frontend),
        Case("holdfast-copy-import-reads", _import_reads),
        Case("holdfast-copy-ordered-lowering", _ordered_lowering),
        Case("holdfast-copy-native-parser", _native_parser),
        Case("holdfast-copy-package-frontend", _package_frontend),
        Case("holdfast-copy-separate-generators", _separate_generators),
        Case("holdfast-copy-package-evolution", _evolution),
        Case("holdfast-copy-release-effects", _release_effects),
        Case("holdfast-copy-package-receipts", _packages),
        Case("holdfast-copy-named-observations", _observations),
        Case("holdfast-copy-staged-observations", _staged_observations),
        Case("holdfast-copy-postcondition-transition", _transition),
    ]
