# SPDX-License-Identifier: Apache-2.0
"""Focused independent census and packet core receipt refusal controls."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from tests.retained import HOLDFAST_FIXTURES
from vos import holdfast_handoff_census
from vos.corpus import find_root
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True
_SOURCE = HOLDFAST_FIXTURES / "q25ba-6d4c8a2-20261206"
_PRIOR = HOLDFAST_FIXTURES / "q25ba-8cb76e0-20261206"
_COPY = HOLDFAST_FIXTURES / "q25bb-8cb76e0-20261206"


def _historical() -> tuple[dict[str, Any], dict[str, Any]]:
    return (
        json.loads(gzip.decompress((_SOURCE / "verifiedos-handoff.json.gz").read_bytes())),
        json.loads((_SOURCE / "core.json").read_bytes()),
    )


def _prior() -> tuple[dict[str, Any], dict[str, Any]]:
    return (
        json.loads(gzip.decompress((_PRIOR / "verifiedos-handoff.json.gz").read_bytes())),
        json.loads((_PRIOR / "core.json").read_bytes()),
    )


def _copy_qualification() -> dict[str, Any]:
    return json.loads(read_record(_COPY / "holdfast-qualification.json"))


def _copy_live_coverage() -> dict[str, Any]:
    qual = _copy_qualification()
    source = qual["source_example"]
    return {
        "ran": True, "check": "copy-service-source-laws", "accepted": qual["accepted"],
        "rocq_laws_verified": qual["rocq_laws_verified"], "rocq_laws_axioms": qual["rocq_laws_axioms"],
        "rocq_laws_theorems": qual["rocq_laws_theorems"],
        "source_example": {field: source[field] for field in (
            "source_sha256", "gallina_sha256", "solver_ledger", "rocq_replayed", "rocq_axioms", "live_id_binding",
        )},
    }


def _current() -> tuple[dict[str, Any], dict[str, Any]]:
    # Start with the real retained reviewed scope, substitute the reviewed new
    # producer/proof identities, add the erasure unit and project the unchanged
    # copy-law qualification from the earlier pin. This is not a new replay.
    handoff, core = _prior()
    handoff["git_revision"] = "d52b107d1c88472550222fc8b609388a6b385e6a"
    handoff["source_closure"].update({
        "tools/toolchain/verifiedos_handoff.py": "dc67cd48e545021c2962933b1f6811497e0a15a3c6ed9e8abaa65b5e5e58daea",
        "tools/toolchain/core_soundness.py": "5d33302e8b451ea178331bbfe83dd3fac62d37f91352c11bcc3ab3f0530197f1",
        "tools/rocq/sync_core.v": "24a1d90b45b61b410679812eb4ec25a20c8424057ba180f38c871e4cf0b3ae03",
        "tools/toolchain/copy_service_trial.py": "64f02e8a0f186dc4e97c7f2dec5ef75c9ec19a316fafb4504d9d36eab9fa2646",
    })
    entry = handoff["local_producers"]["Q25as"]
    entry["module_sha256"] = handoff["source_closure"]["tools/toolchain/core_soundness.py"]
    core["rocq_units"].append("packet_core_erasure")
    entry["live_check"] = {"ran": True, "check": "packet-core-model", **deepcopy(core)}
    copy = handoff["local_producers"]["Q25bb"]
    copy["module_sha256"] = handoff["source_closure"]["tools/toolchain/copy_service_trial.py"]
    copy["live_check"] = _copy_live_coverage()
    return handoff, core


def _refuses(mutate: Callable[[dict[str, Any], dict[str, Any]], object], expected: str) -> None:
    handoff, core = _current()
    mutate(handoff, core)
    try:
        holdfast_handoff_census.validate_handoff_census(handoff, core_report=core)
    except ValueError as error:
        ensure(expected in str(error), f"expected {expected!r} in census refusal: {error}")
        return
    raise AssertionError(f"census accepted inconsistent evidence ({expected})")


def _reviewed_and_historical() -> None:
    old, old_core = _historical()
    holdfast_handoff_census.validate_handoff_census(old, core_report=old_core)
    prior, prior_core = _prior()
    holdfast_handoff_census.validate_handoff_census(prior, core_report=prior_core)
    ensure(not holdfast_handoff_census.has_copy_source_law_coverage(prior["git_revision"]), "prior copy-law scope")
    ensure(not holdfast_handoff_census.has_copy_source_law_coverage(old["git_revision"]), "historical copy-law scope")
    current, core = _current()
    ensure(len(current["local_producers"]) == 39, "positive fixture must retain the full census")
    ensure(holdfast_handoff_census.has_copy_source_law_coverage(current["git_revision"]), "new copy-law scope")
    holdfast_handoff_census.validate_handoff_census(current, core_report=core)
    holdfast_handoff_census.validate_handoff_census(current)
    # A later revision needs the caller read theorem and packet contract producer.
    current["git_revision"] = holdfast_handoff_census.REVIEWED_REVISION
    try:
        holdfast_handoff_census.validate_handoff_census(current, core_report=core)
    except ValueError as error:
        ensure("unreviewed source_closure" in str(error), "later revision retained old source identities")
    else:
        raise AssertionError("new handoff reused the earlier core checker without the caller read theorem")
    closure = current["source_closure"]
    closure.update(holdfast_handoff_census._REVIEWED_SOURCES)
    producers = current["local_producers"]
    producers["Q25as"]["module_sha256"] = closure["tools/toolchain/core_soundness.py"]
    producer = "tools/toolchain/packet_source_core.py"
    producers["Q25at"]["optional_sibling_modules"][producer] = closure[producer]
    try:
        holdfast_handoff_census.validate_handoff_census(current, core_report=core)
    except ValueError as error:
        ensure("rocq_units" in str(error), f"expected missing caller units: {error}")
    else:
        raise AssertionError("new handoff reused the old erasure proof without the generated caller")
    core["rocq_units"][-1:-1] = ["packet_span_layout", "packet_authored_core", "packet_caller"]
    producers["Q25as"]["live_check"]["rocq_units"] = list(core["rocq_units"])
    holdfast_handoff_census.validate_handoff_census(current, core_report=core)
    producers["Q25fg"]["live_check"]["rocq_replayed"] = False
    try:
        holdfast_handoff_census.validate_handoff_census(current, core_report=core)
    except ValueError as error:
        ensure("Q25fg" in str(error), "expected skipped opaque loan proof refusal")
    else:
        raise AssertionError("new handoff accepted skipped opaque loan proof replay")
    # But later revisions cannot select either prior compatibility path by
    # omitting the newly checked evidence or claiming older proof identities.
    for handoff, retained in ((old, old_core), (prior, prior_core)):
        for revision in ("d52b107d1c88472550222fc8b609388a6b385e6a", "1" * 40):
            handoff["git_revision"] = revision
            try:
                holdfast_handoff_census.validate_handoff_census(handoff, core_report=retained)
            except ValueError:
                continue
            raise AssertionError("unreviewed later revision received historical exception")


def _reconstruction_census() -> None:
    # Project just the census fields onto the last packet-file handoff.
    # The retained report is still the earlier producer's core replay.
    source = find_root() / "docs/implementation/retained-evidence/holdfast-q25ba-ad7cbdb-20261212"
    handoff = json.loads(gzip.decompress(read_record(source / "verifiedos-handoff.json.gz")))
    core = json.loads(read_record(source / "core.json"))
    holdfast_handoff_census.validate_handoff_census(handoff, core_report=core)
    handoff["git_revision"] = holdfast_handoff_census.SENTRY_REVISION
    ensure(holdfast_handoff_census.requires_packet_reconstruction(handoff["git_revision"]),
           "later pins require the reconstructed packet")

    def reject(changed: dict[str, Any], field: str) -> None:
        try:
            holdfast_handoff_census.validate_handoff_census(changed, core_report=core)
        except ValueError as error:
            ensure(field in str(error), f"expected {field} in reconstruction refusal: {error}")
        else:
            raise AssertionError(f"census accepted changed {field}")

    reject(handoff, "source_closure")
    closure = handoff["source_closure"]
    del closure["tools/toolchain/verifiedos_handoff.py"]
    closure.update(holdfast_handoff_census.SENTRY_SOURCES)
    graded = handoff["local_producers"]["Q25fd"]
    graded.update(module_path="tools/toolchain/graded_core_closure.py", optional_sibling_modules={},
                  live_check={"ran": True, "accepted": True, "rocq_replayed": True})
    pools = handoff["local_producers"]["Q25bx"]["live_check"]
    pools.update({"case_count": 5, "rocq_replayed": True})
    loan = handoff["local_producers"]["Q25fg"]
    loan["local_status"] = "closed"
    sibling = "tools/toolchain/loan_pair_routes.py"
    loan["optional_sibling_modules"] = {sibling: closure[sibling]}
    loan["live_check"]["siblings"] = {
        sibling: {"accepted": True, "entrypoint": None, "module": "toolchain.loan_pair_routes"},
    }
    for entry in handoff["local_producers"].values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    example = _copy_live(handoff)["source_example"]
    example["source_sha256"] = closure["examples/copy_service.hf"]
    example["live_id_binding"]["laws_sha256"] = closure["tools/rocq/copy_service_laws.v"]
    reject(handoff, "gallina_sha256")
    example["gallina_sha256"] = holdfast_handoff_census.COPY_GALLINA_TRANSITION[1]
    holdfast_handoff_census.validate_handoff_census(handoff, core_report=core)
    changed = deepcopy(handoff)
    changed["local_producers"]["Q25fg"]["optional_sibling_modules"].clear()
    reject(changed, "optional_sibling_modules")
    changed = deepcopy(handoff)
    changed["local_producers"]["Q25fg"]["live_check"]["siblings"][sibling]["accepted"] = False
    reject(changed, "siblings")
    changed = deepcopy(handoff)
    changed["local_producers"]["Q25bx"]["live_check"]["rocq_replayed"] = False
    reject(changed, "Q25bx rocq_replayed")
    changed = deepcopy(handoff)
    changed["local_producers"]["Q25fd"]["live_check"]["rocq_replayed"] = False
    reject(changed, "Q25fd rocq_replayed")
    for path in (
        "tools/cheriasm-pin.json", "tools/cheriasm/pin.py", "tools/cheriasm/image.py", "tools/toolchain/dialect.py",
        "tools/rocq/packet_guard_execution.v", "tools/rocq/packet_sentry.v", "tools/rocq/packet_sentry_switch.v",
        "tools/rocq/native_stage0_guard.v", "tools/rocq/native_stage0_entry.v", "tools/rocq/native_stage0_control.v",
        "tools/rocq/native_stage0_erasure.v", "tools/rocq/native_stage0_depth.v", "tools/toolchain/native_stage0_frames.py",
        "tools/rocq/packet_execution.v", "tools/rocq/packet_session.v", "tools/rocq/packet_frame_integrity.v",
        "tools/toolchain/native_runtime.py", "tools/toolchain/packet_flow.py", "tools/rocq/native_stage0_frames.v",
        "tools/toolchain/native_service_driver.ml", "tools/rocq/native_service_history.v",
        "tools/toolchain/__init__.py", "tools/toolchain/hashing.py", "tools/toolchain/commit_trace.py",
        "tools/toolchain/source.py", "tools/toolchain/elaborate_protocol.py", "tools/toolchain/elaborate.py",
        "tools/toolchain/elaborate_types.py", "tools/toolchain/native_stage0_ir.py",
        "tools/toolchain/sync_lowering.py", "tools/toolchain/first_slice.py",
        "tools/toolchain/parser/parser.mly", "tools/toolchain/parser/lexer.mll",
        "tools/toolchain/native_slot_replay.py", "tools/rocq/native_slot_check.v", "tools/rocq/native_stage0_ir.v",
        "tools/toolchain/cli/holdfast_parser.py", "tools/toolchain/packet_clight_nodes.py",
        "tools/toolchain/packet_clight_observer.py", "tools/toolchain/packet_clight_representation.py",
        "tools/toolchain/PacketObserver.ml", "tools/toolchain/PacketClightMemory.v",
        "tools/toolchain/PacketDecision.ml", "tools/toolchain/PacketClightDecision.v",
        "tools/rocq/packet_guarded_resources.v", "tools/rocq/packet_result_storage.v",
        "tools/toolchain/packet_entry.py", "tools/toolchain/packet_protected.py",
        "tools/toolchain/PacketClightGuards.v", "tools/toolchain/PacketClightLink.v",
        "tools/toolchain/PacketClightDisjoint.v", "tools/toolchain/PacketClightFill.v",
        "tools/toolchain/PacketClightReject.v", "tools/toolchain/PacketReject.ml",
        "tools/toolchain/PacketClightCoverage.v", "tools/toolchain/packet_clight_coverage.py",
        "tools/toolchain/PacketClightWrite.v", "tools/toolchain/packet_clight_write.py",
        "tools/toolchain/PacketClightCopy.v", "tools/toolchain/packet_clight_copy.py",
        "tools/toolchain/PacketClightPublish.v", "tools/toolchain/packet_clight_publish.py",
        "tools/toolchain/import_reads.py", "tools/toolchain/c11_oracle.py", "tools/toolchain/copy_service_trial.py",
        "tools/toolchain/bounded_pool.py", "tools/rocq/pool_links.v", "examples/pool_links.hf",
        "tools/toolchain/packet_clight_binding.py", "tools/toolchain/packet_clight_reject.py",
        "tools/toolchain/native_packet_replay.py", "tools/toolchain/native_payload_replay.py",
        "tools/rocq/native_packet.v", "tools/rocq/native_payload.v",
        "tools/toolchain/PacketHeader.ml", "tools/toolchain/PacketClightHeader.v",
        "tools/toolchain/packet_clight_header.py", "tools/toolchain/content_mapping.py",
        "tools/toolchain/freehold_inputs.py", "tools/toolchain/packages.py",
        "tools/toolchain/package_cases.py", "examples/copy_service.cases.toml",
        "tools/toolchain/freehold_pilot.py",
        "tools/toolchain/packet_clight_decision.py", "tools/toolchain/lowering_inspection.py",
        "tools/toolchain/packet_clight.py", "tools/toolchain/packet_clight_sites.py", "tools/toolchain/packet_clight_dump.py",
        "tools/toolchain/freehold_handoff.py", "tools/toolchain/packet_entry_audit.py",
        "tools/rocq/packet_entry_bridge.v", "tools/rocq/packet_entry_exclusion.v", "tools/rocq/packet_span_layout.v",
        "tools/rocq/packet_contract.v", "tools/rocq/packet_auxiliary.v", "tools/rocq/packet_laws.v",
        "tools/rocq/packet_resources.v", "tools/rocq/copy_service_laws.v", "examples/copy_service.hf",
    ):
        changed = deepcopy(handoff)
        changed["source_closure"][path] = "f" * 64
        reject(changed, f"unreviewed source_closure input {path}")
    for item in ("Q25ap", "Q25at", "Q25ba", "Q25bb", "Q25dd"):
        changed = deepcopy(handoff)
        changed["local_producers"][item]["live_check"]["accepted"] = item == "Q25ba"
        reject(changed, item)
    handoff["local_producers"]["Q25ba"]["live_check"]["missing_deployed_claims"].pop()
    reject(handoff, "missing_deployed_claims")


def _roundtrip_census() -> None:
    source = find_root() / "docs/implementation/retained-evidence/holdfast-q25ba-b8b4875-20261229"
    handoff = json.loads(gzip.decompress(read_record(source / "verifiedos-handoff.json.gz")))
    census = holdfast_handoff_census
    census.validate_handoff_census(handoff)
    ensure(not census.requires_packet_roundtrip(handoff["git_revision"]), "earlier assembler was tracked")

    def reject(reason: str) -> None:
        try:
            census.validate_handoff_census(handoff)
        except ValueError as error:
            ensure(reason in str(error), f"unexpected roundtrip refusal: {error}")
        else:
            raise AssertionError(f"expected roundtrip refusal: {reason}")

    # Preserve the producer results and update the reviewed sources and their references together.
    handoff["git_revision"] = census.ROUNDTRIP_REVISION
    reject("tracked CheriAsm")
    closure = {p: d for p, d in handoff["source_closure"].items() if not p.startswith("tools/cheriasm/")}
    handoff["source_closure"] = closure
    reject("unreviewed source_closure")
    closure.update(census.ROUNDTRIP_SOURCES)
    for entry in handoff["local_producers"].values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    ensure(not census.requires_packet_handoff(census.ROUNDTRIP_REVISION), "original roundtrip has no handoff")
    census.validate_handoff_census(handoff)
    handoff["git_revision"] = census.HANDOFF_REVISION
    reject("unreviewed source_closure")
    closure.update(census.HANDOFF_SOURCES)
    for entry in handoff["local_producers"].values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    census.validate_handoff_census(handoff)
    ensure(not census.requires_packet_schedule(census.HANDOFF_REVISION), "earlier handoff has no schedule")
    handoff["git_revision"] = census.SCHEDULE_REVISION
    reject("unreviewed source_closure")
    closure.update(census.SCHEDULE_SOURCES)
    producers = handoff["local_producers"]
    for entry in producers.values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    siblings = producers["Q25aw"]["optional_sibling_modules"]
    siblings.update({path: closure[path] for path in ("tools/toolchain/utf8_scan.py", "tools/toolchain/utf8_scan.c")})
    example = producers["Q25bb"]["live_check"]["source_example"]
    example["source_sha256"] = closure["examples/copy_service.hf"]
    example["gallina_sha256"] = census.COPY_POSTCONDITIONS_GALLINA
    example["live_id_binding"]["laws_sha256"] = closure["tools/rocq/copy_service_laws.v"]
    ensure(not census.requires_packet_verdict(census.SCHEDULE_REVISION), "schedule predates physical verdicts")
    census.validate_handoff_census(handoff)
    handoff["git_revision"] = census.VERDICT_REVISION
    reject("unreviewed source_closure")
    closure.update(census.VERDICT_SOURCES)
    for entry in producers.values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    census.validate_handoff_census(handoff)
    ensure(not census.requires_packet_storage(census.VERDICT_REVISION), "verdicts predate storage replay")
    handoff["git_revision"] = census.STORAGE_REVISION
    reject("unreviewed source_closure")
    closure.update(census.STORAGE_SOURCES)
    for entry in producers.values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    census.validate_handoff_census(handoff)
    ensure(not census.requires_packet_owner(census.STORAGE_REVISION), "storage predates packed owner replay")
    handoff["git_revision"] = census.OWNER_REVISION
    reject("unreviewed source_closure")
    closure.update(census.OWNER_SOURCES)
    for entry in producers.values():
        entry["module_sha256"] = closure[entry["module_path"]]
        for sibling in entry["optional_sibling_modules"]:
            entry["optional_sibling_modules"][sibling] = closure[sibling]
    census.validate_handoff_census(handoff)
    for revision, sources in ((census.INSPECTION_REVISION, census.INSPECTION_SOURCES),
                              (census.BUNDLE_REVISION, census.BUNDLE_SOURCES)):
        handoff["git_revision"] = revision
        reject("unreviewed source_closure")
        closure.update(sources)
        for entry in producers.values():
            entry["module_sha256"] = closure[entry["module_path"]]
            for sibling in entry["optional_sibling_modules"]:
                entry["optional_sibling_modules"][sibling] = closure[sibling]
        census.validate_handoff_census(handoff)
    for revision in (census.BUNDLE_REVISION, "1" * 40):
        ensure(census.requires_packet_owner(revision), "new pins require packed owner proofs")
        ensure(census.requires_packet_storage(revision), "new pins require storage proofs")
        ensure(census.requires_packet_verdict(revision), "new pins require physical verdicts")
        ensure(census.requires_packet_schedule(revision), "new pins require packet schedules")
        ensure(census.requires_packet_handoff(revision), "new pins require callback and placement proofs")
        handoff["git_revision"] = revision
        ensure(census.requires_packet_roundtrip(revision), "new pins require caller and compiler pass evidence")
        census.validate_handoff_census(handoff)
        for name in ("tools/cheriasm", "tools/cheriasm/asm.py", "tools/cheriasm/new.py"):
            closure[name] = "1" * 64
            reject("tracked CheriAsm")
            del closure[name]
    for sibling in tuple(siblings):
        del siblings[sibling]
        reject("Q25aw optional_sibling_modules")
        siblings[sibling] = closure[sibling]
    for path, digest in census.BUNDLE_SOURCES.items():
        if any(digest != tier.get(path) for tier in (
            census.INSPECTION_SOURCES, census.OWNER_SOURCES, census.STORAGE_SOURCES, census.VERDICT_SOURCES, census.SCHEDULE_SOURCES,
            census.HANDOFF_SOURCES, census.ROUNDTRIP_SOURCES,
        )):
            prior = census.INSPECTION_SOURCES.get(path)
            closure[path] = prior if prior is not None and prior != digest else "1" * 64
            reject(f"unreviewed source_closure input {path}")
            closure[path] = digest
    for path in ("tools/cheriasm-pin.json", "tools/toolchain/cheriasm_pin.py", "tools/rocq/packet_startup.v",
                 "tools/rocq/packet_roundtrip.v", "tools/toolchain/native_stage0_pipeline.py",
                 "tools/rocq/native_stage0_inline.v", "tools/rocq/native_stage0_loops.v",
                 "tools/rocq/native_stage0_specialize.v", "tools/rocq/native_stage0_pipeline.v"):
        closure[path] = "1" * 64
        reject(f"unreviewed source_closure input {path}")
        closure[path] = census.BUNDLE_SOURCES[path]
    for entry in handoff["local_producers"].values():
        path = entry["module_path"]
        closure[path] = entry["module_sha256"] = "1" * 64
        reject(f"unreviewed source_closure input {path}")
        closure[path] = entry["module_sha256"] = census.BUNDLE_SOURCES[path]
        for sibling in entry["optional_sibling_modules"]:
            closure[sibling] = entry["optional_sibling_modules"][sibling] = "1" * 64
            reject(f"unreviewed source_closure input {sibling}")
            closure[sibling] = entry["optional_sibling_modules"][sibling] = census.BUNDLE_SOURCES[sibling]


def _native_export_transition() -> None:
    source = find_root() / "docs/implementation/retained-evidence/holdfast-q25ba-0e19e94-20261214"
    handoff = json.loads(gzip.decompress(read_record(source / "verifiedos-handoff.json.gz")))
    revision = handoff["git_revision"]
    ensure(holdfast_handoff_census.requires_representation(revision), "historical Clight representation required")
    ensure(not holdfast_handoff_census.requires_native_v2(revision), "historical native export uses schema 1")
    holdfast_handoff_census.validate_handoff_census(handoff)

    # Keep the old exporter and its matching producer digest together while
    # projecting every other reviewed input onto the new scope.
    handoff["git_revision"] = holdfast_handoff_census.NATIVE_V2_REVISION
    ensure(holdfast_handoff_census.requires_native_v2(handoff["git_revision"]), "new exports require schema 2")
    exporter = "tools/toolchain/native_stage0_ir.py"
    closure = handoff["source_closure"]
    closure.update({k: v for k, v in holdfast_handoff_census.NATIVE_V2_SOURCES.items() if k != exporter})
    elaborator = "tools/toolchain/elaborate.py"
    handoff["local_producers"]["Q25at"]["optional_sibling_modules"][elaborator] = closure[elaborator]
    try:
        holdfast_handoff_census.validate_handoff_census(handoff)
    except ValueError as error:
        ensure(f"unreviewed source_closure input {exporter}" in str(error), f"unexpected refusal: {error}")
    else:
        raise AssertionError("new handoff accepted the historical Q25dd exporter")
    closure[exporter] = holdfast_handoff_census.NATIVE_V2_SOURCES[exporter]
    handoff["local_producers"]["Q25dd"]["module_sha256"] = closure[exporter]
    holdfast_handoff_census.validate_handoff_census(handoff)
    decision = holdfast_handoff_census.requires_packet_decision
    ensure(not decision(holdfast_handoff_census.SLOT_REVISION), "first loop replay predates validator decision")
    ensure(decision("1" * 40), "new pins require the validator decision")
    header = holdfast_handoff_census.requires_packet_header
    ensure(not header(holdfast_handoff_census.DECISION_REVISION), "first decision predates the header replay")
    ensure(header("1" * 40), "future pins must preserve header coverage")
    rejections = holdfast_handoff_census.requires_rejections
    ensure(not rejections(holdfast_handoff_census.HEADER_REVISION), "first header predates guard execution")
    for revision in (holdfast_handoff_census.REJECTION_REVISION, "1" * 40):
        ensure(rejections(revision), "new pins require all four rejection exits")
    coverage = holdfast_handoff_census.requires_operation_coverage
    ensure(not coverage(holdfast_handoff_census.REJECTION_REVISION), "original rejection replay predates coverage")
    for revision in (holdfast_handoff_census.COVERAGE_REVISION, "1" * 40):
        ensure(coverage(revision), "new pins require an exact operation inventory")
    success = holdfast_handoff_census.requires_packet_success
    ensure(not success(holdfast_handoff_census.COVERAGE_REVISION), "first inventory predates success execution")
    for revision in (holdfast_handoff_census.PACKET_SUCCESS_REVISION, "1" * 40):
        ensure(success(revision), "new pins require writer, copy and publication proofs")
    instance = holdfast_handoff_census.requires_packet_instance
    ensure(not instance(holdfast_handoff_census.PACKET_SUCCESS_REVISION), "success predates instantiated operations")
    for revision in (holdfast_handoff_census.PACKET_INSTANCE_REVISION, "1" * 40):
        ensure(instance(revision), "new pins require the checked instance and all protected exits")
    execution = holdfast_handoff_census.requires_packet_execution
    ensure(not execution(holdfast_handoff_census.PACKET_INSTANCE_REVISION), "instance predates execution")
    for revision in (holdfast_handoff_census.PACKET_EXECUTION_REVISION, "1" * 40):
        ensure(execution(revision), "new pins require checked caller and native trace evidence")
    sentry = holdfast_handoff_census.requires_packet_sentry
    ensure(not sentry(holdfast_handoff_census.PACKET_EXECUTION_REVISION), "linked execution predates the sentry laws")
    for revision in (holdfast_handoff_census.SENTRY_REVISION, "1" * 40):
        ensure(sentry(revision), "new pins require sentry and pre-erasure evidence")
    for requires in (holdfast_handoff_census.requires_packet_loop, holdfast_handoff_census.requires_slots):
        ensure(not requires(handoff["git_revision"]), "first schema 2 pin predates the new replays")
        ensure(requires("1" * 40), "future pins must retain the caller, loop and slot checks")
    handoff["git_revision"] = "1" * 40
    try:
        holdfast_handoff_census.validate_handoff_census(handoff)
    except ValueError as error:
        ensure("unreviewed source_closure input" in str(error), f"unexpected refusal: {error}")
    else:
        raise AssertionError("new handoff accepted the original schema 2 source closure")


def _inventory_refusals() -> None:
    _refuses(lambda h, _: h.update({"local_producers": []}), "local_producers must be an object")
    _refuses(lambda h, _: h["local_producers"].update({1: {}}), "local_producers must have string keys")
    _refuses(lambda h, _: h["local_producers"].pop("Q25fg"), "item inventory")
    _refuses(lambda h, _: h["local_producers"].update({"Q25zz": h["local_producers"]["Q25fg"]}), "item inventory")
    _refuses(lambda h, _: h["local_producers"]["Q25bi"].update({"item": "Q25bg"}), "Q25bi item")
    _refuses(lambda h, _: h["local_producers"]["Q25bi"].update({"module_path": "tools/toolchain/graded_source.py"}),
             "Q25bi module_path")
    _refuses(lambda h, _: h["local_producers"]["Q25au"].update({"local_status": "local-qualified-pending-external"}),
             "Q25au local_status")
    _refuses(lambda h, _: h["local_producers"]["Q25au"].update({"cli_command": "not-the-reviewed-command"}),
             "Q25au cli_command")
    _refuses(lambda h, _: h["local_producers"]["Q25au"].update({"present": 1}), "Q25au present")
    _refuses(lambda h, _: h["local_producers"]["Q25au"].update({"module_sha256": "1" * 64}), "Q25au module_sha256")
    _refuses(lambda h, _: h["local_producers"]["Q25au"]["live_check"].update({"ran": False}), "Q25au live_check")

    def false_absence(h: dict[str, Any], _: dict[str, Any]) -> None:
        h["source_closure"].pop("tools/toolchain/diagnostic_session.py")
        h["local_producers"]["Q25au"].update({"present": False, "module_sha256": None, "live_check": None})

    _refuses(false_absence, "source_closure lacks a valid SHA-256 for tools/toolchain/diagnostic_session.py")


def _sibling_refusals() -> None:
    _refuses(lambda h, _: h["local_producers"]["Q25at"]["optional_sibling_modules"].pop("tools/toolchain/elaborate.py"),
             "Q25at optional_sibling_modules")
    _refuses(lambda h, _: h["local_producers"]["Q25at"]["optional_sibling_modules"].update({
        "tools/toolchain/elaborate.py": "1" * 64,
    }), "Q25at optional_sibling_modules")

    def omit_both(h: dict[str, Any], _: dict[str, Any]) -> None:
        h["source_closure"].pop("tools/toolchain/lending_loop_lowering.py")
        h["local_producers"]["Q25cf"]["optional_sibling_modules"].clear()

    _refuses(omit_both, "source_closure lacks a valid SHA-256 for tools/toolchain/lending_loop_lowering.py")

    def extra_sibling(h: dict[str, Any], _: dict[str, Any]) -> None:
        h["source_closure"]["tools/toolchain/loop_borrowing.py"] = "1" * 64
        h["local_producers"]["Q25cf"]["optional_sibling_modules"]["tools/toolchain/loop_borrowing.py"] = "1" * 64

    _refuses(extra_sibling, "unreviewed Q25cf optional sibling")


def _core_source_refusals() -> None:
    _refuses(lambda h, _: h["source_closure"].pop("tools/rocq/sync_core.v"), "source_closure lacks a valid SHA-256")
    _refuses(lambda h, _: h["source_closure"].update({"tools/rocq/sync_core.v": "1" * 64}),
             "unreviewed source_closure input tools/rocq/sync_core.v")
    _refuses(lambda h, _: h["source_closure"].update({"tools/toolchain/verifiedos_handoff.py": "1" * 64}),
             "unreviewed source_closure input tools/toolchain/verifiedos_handoff.py")

    def consistent_but_unreviewed(h: dict[str, Any], _: dict[str, Any]) -> None:
        h["source_closure"]["tools/toolchain/core_soundness.py"] = "1" * 64
        h["local_producers"]["Q25as"]["module_sha256"] = "1" * 64

    _refuses(consistent_but_unreviewed, "unreviewed source_closure input tools/toolchain/core_soundness.py")
    _refuses(lambda h, _: h.update({"replay_rocq": False}), "requires live checks and producer Rocq replay")


def _live(h: dict[str, Any]) -> dict[str, Any]:
    return h["local_producers"]["Q25as"]["live_check"]


def _core_claim_refusals() -> None:
    _refuses(lambda h, _: _live(h)["negative_controls"].update({"write_shared_pkt": "undeclared write effect"}),
             "Q25as negative_controls")
    _refuses(lambda h, _: _live(h)["negative_controls"].pop("dropped_error_loan_restore"), "Q25as negative_controls")
    _refuses(lambda h, _: _live(h)["positive_cases"].pop(), "Q25as positive_cases")
    _refuses(lambda h, _: _live(h)["packet_outcomes"].update({"protocol_error": "ValidatedPacket"}),
             "Q25as packet_outcomes")
    _refuses(lambda h, _: _live(h).update({"rocq_verified": 1}), "Q25as rocq_verified")
    _refuses(lambda h, _: _live(h)["rocq_units"].__setitem__(6, "unrelated_unit"), "Q25as rocq_units")
    _refuses(lambda h, _: _live(h)["rocq_units"].pop(), "Q25as rocq_units")
    _refuses(lambda h, _: _live(h).update({"proof_erasure_verified": False}), "Q25as proof_erasure_verified")
    _refuses(lambda h, _: _live(h).update({"accepted": False}), "Q25as accepted")
    _refuses(lambda h, _: _live(h).update({"production_admission": True}), "Q25as report inventory")
    _refuses(lambda _, c: c["negative_controls"].update({"write_shared_pkt": "undeclared write effect"}),
             "Q25as negative_controls")
    _refuses(lambda _, c: c["rocq_units"].reverse(), "Q25as rocq_units")
    _refuses(lambda _, c: c.update({"proof_erasure_verified": 1}), "Q25as proof_erasure_verified")


def _copy_live(h: dict[str, Any]) -> dict[str, Any]:
    return h["local_producers"]["Q25bb"]["live_check"]


def _copy_law_refusals() -> None:
    ensure(holdfast_handoff_census.copy_source_law_coverage(_copy_qualification()) == _copy_live_coverage(),
           "retained qualification must project the new live source-law report")
    _refuses(lambda h, _: h["local_producers"]["Q25bb"].update({
        "live_check": {"ran": True, "accepted": True, "rocq_laws_verified": True},
    }), "Q25bb report inventory")
    _refuses(lambda h, _: _copy_live(h).update({"rocq_laws_verified": 1}), "Q25bb rocq_laws_verified")
    _refuses(lambda h, _: _copy_live(h).update({"accepted": False}), "Q25bb accepted")
    _refuses(lambda h, _: _copy_live(h).update({"rocq_laws_axioms": ["not_closed"]}), "Q25bb rocq_laws_axioms")
    _refuses(lambda h, _: _copy_live(h)["rocq_laws_theorems"].pop(), "Q25bb rocq_laws_theorems")
    _refuses(lambda h, _: _copy_live(h)["rocq_laws_theorems"].__setitem__(3, "unrelated"), "Q25bb rocq_laws_theorems")
    _refuses(lambda h, _: _copy_live(h)["source_example"].update({"source_sha256": "1" * 64}),
             "Q25bb source_example source_sha256")
    _refuses(lambda h, _: _copy_live(h)["source_example"].update({"gallina_sha256": "1" * 64}),
             "Q25bb source_example gallina_sha256")
    _refuses(lambda h, _: _copy_live(h)["source_example"].update({"solver_ledger": ["not_closed"]}),
             "Q25bb source_example solver_ledger")
    _refuses(lambda h, _: _copy_live(h)["source_example"].update({"rocq_replayed": 1}),
             "Q25bb source_example rocq_replayed")
    _refuses(lambda h, _: _copy_live(h)["source_example"]["live_id_binding"].update({"rocq_replayed": 1}),
             "Q25bb source_example live_id_binding rocq_replayed")
    _refuses(lambda h, _: _copy_live(h)["source_example"]["live_id_binding"]["theorems"].pop(),
             "Q25bb source_example live_id_binding theorems")
    _refuses(lambda h, _: _copy_live(h)["source_example"]["live_id_binding"].update({"binding_sha256": "1" * 64}),
             "Q25bb source_example live_id_binding binding_sha256")
    _refuses(lambda h, _: _copy_live(h)["source_example"]["live_id_binding"].update({"laws_sha256": "1" * 64}),
             "Q25bb source_example live_id_binding laws_sha256")
    _refuses(lambda h, _: h["source_closure"].pop("tools/toolchain/copy_live_id_binding.py"),
             "source_closure lacks a valid SHA-256")

    def substitute_subject(h: dict[str, Any], _: dict[str, Any]) -> None:
        h["source_closure"]["tools/rocq/copy_service_laws.v"] = "1" * 64
        _copy_live(h)["source_example"]["live_id_binding"]["laws_sha256"] = "1" * 64

    _refuses(substitute_subject, "unreviewed source_closure input tools/rocq/copy_service_laws.v")


def cases() -> list[Case]:
    return [
        Case("holdfast-handoff-census-reviewed-and-historical", _reviewed_and_historical),
        Case("holdfast-handoff-census-packet-reconstruction", _reconstruction_census),
        Case("holdfast-handoff-census-resumed-caller-and-producer-bindings", _roundtrip_census),
        Case("holdfast-handoff-census-native-export-transition", _native_export_transition),
        Case("holdfast-handoff-census-item-and-module-inventory", _inventory_refusals),
        Case("holdfast-handoff-census-optional-sibling-inventory", _sibling_refusals),
        Case("holdfast-handoff-census-core-source-binding", _core_source_refusals),
        Case("holdfast-handoff-census-core-claim-inventory", _core_claim_refusals),
        Case("holdfast-handoff-census-copy-source-laws", _copy_law_refusals),
    ]
